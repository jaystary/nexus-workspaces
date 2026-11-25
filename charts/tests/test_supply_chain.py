#!/usr/bin/env python3
# Feature: WS1a
"""Offline supply-chain, maintenance-gate, W32 OSS-compliance, and U18 matrix tests."""

from __future__ import annotations

import copy
from datetime import date, datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPS_PATH = REPO_ROOT / "deps.txt"
PINS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_PIN_RE = re.compile(r"@(sha256:[0-9a-f]{64})$")
EXACT_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
MINOR_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+$")
ARCHIVE_SHA_LINE_RE = re.compile(
    r"^#\s*archive-sha256:\s*([A-Za-z0-9._-]+)\s+([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\s+(sha256:[0-9a-f]{64})\s*$"
)


def _load_check_rules() -> Any:
    spec = importlib.util.spec_from_file_location("nexus_check_rules", CHECK_RULES_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CHECK_RULES_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_check_rules()


def load_ring_defaults(path: Path = PINS_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse as a YAML mapping")
    return data


def parse_chart_archive_digests(deps_path: Path = DEPS_PATH) -> dict[tuple[str, str], str]:
    """Parses machine-checked `# archive-sha256: <chart> <version> sha256:<hex>` lines from deps.txt."""
    digests: dict[tuple[str, str], str] = {}
    for line in deps_path.read_text(encoding="utf-8").splitlines():
        match = ARCHIVE_SHA_LINE_RE.match(line.strip())
        if match:
            digests[(match.group(1), match.group(2))] = match.group(3)
    return digests


def build_approved_images(pins: dict[str, Any]) -> dict[str, list[tuple[str, str]]]:
    """Builds allow-lists of `(canonical_repository, sha256_digest)` tuples from ring defaults and U18."""
    approved: dict[str, list[tuple[str, str]]] = {
        "all": [],
        "vcluster": [],
        "kubernetes": [],
        "coredns": [],
        "rewriteHosts": [],
    }
    default_images = pins.get("defaultRing", {}).get("images", {})
    for role in ("vcluster", "kubernetes", "coredns", "rewriteHosts"):
        spec = default_images.get(role)
        if isinstance(spec, dict):
            repo = spec.get("repository")
            digest = spec.get("digest")
            if isinstance(repo, str) and isinstance(digest, str):
                pair = (repo, digest)
                if pair not in approved[role]:
                    approved[role].append(pair)
                if pair not in approved["all"]:
                    approved["all"].append(pair)

    vk_images = pins.get("kubernetesCompatibilityMatrix", {}).get("virtualKubernetesImages", {})
    if isinstance(vk_images, dict):
        for spec in vk_images.values():
            if isinstance(spec, dict):
                repo = spec.get("repository")
                digest = spec.get("digest")
                if isinstance(repo, str) and isinstance(digest, str):
                    pair = (repo, digest)
                    if pair not in approved["kubernetes"]:
                        approved["kubernetes"].append(pair)
                    if pair not in approved["all"]:
                        approved["all"].append(pair)

    prev_rel = pins.get("vclusterChart", {}).get("previousSupportedRelease")
    if isinstance(prev_rel, dict):
        prev_digest = prev_rel.get("imageDigest")
        if isinstance(prev_digest, str) and SHA256_RE.match(prev_digest):
            pair = ("loft-sh/vcluster-oss", prev_digest)
            if pair not in approved["vcluster"]:
                approved["vcluster"].append(pair)
            if pair not in approved["all"]:
                approved["all"].append(pair)

    return approved


def _repo_matches(candidate: str, canonical_repo: str) -> bool:
    """Segment-boundary repository match allowing mirror prefixes without partial-segment spoofing."""
    return candidate == canonical_repo or candidate.endswith(f"/{canonical_repo}")


def _extract_repo_and_digest(image_ref: str) -> tuple[str, str | None]:
    """Extracts `(repository_path_without_tag, sha256_digest_or_None)` from an image ref string."""
    digest_match = DIGEST_PIN_RE.search(image_ref)
    digest = digest_match.group(1) if digest_match else None
    without_digest = image_ref[: digest_match.start()] if digest_match else image_ref
    # Strip :tag if colon appears after the final slash.
    last_slash = without_digest.rfind("/")
    last_colon = without_digest.rfind(":")
    repo_part = without_digest[:last_colon] if last_colon > last_slash else without_digest
    return repo_part, digest


def _resolve_dotted(doc: Any, path: str) -> tuple[bool, Any]:
    cur = doc
    for seg in path.split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _match_path_pattern(doc: Any, pattern: str) -> list[tuple[str, Any]]:
    """Resolves exact or `*`-wildcard dotted paths in a nested YAML mapping."""
    segments = pattern.split(".")
    matches: list[tuple[str, Any]] = []

    def _walk(node: Any, idx: int, trail: list[str]) -> None:
        if idx == len(segments):
            matches.append((".".join(trail), node))
            return
        if not isinstance(node, dict):
            return
        seg = segments[idx]
        if seg == "*":
            for key in sorted(node.keys()):
                _walk(node[key], idx + 1, trail + [str(key)])
        elif seg in node:
            _walk(node[seg], idx + 1, trail + [seg])

    _walk(doc, 0, [])
    return matches


def _find_all_sync_patches(doc: Any) -> list[tuple[str, Any]]:
    """Finds every `patches` key nested anywhere under `sync.toHost` or `sync.fromHost`."""
    found: list[tuple[str, Any]] = []

    def _walk(node: Any, trail: list[str]) -> None:
        if not isinstance(node, dict):
            return
        for key in sorted(node.keys()):
            val = node[key]
            next_trail = trail + [str(key)]
            if key == "patches":
                found.append((".".join(next_trail), val))
            elif isinstance(val, dict):
                _walk(val, next_trail)

    for root_path in ("sync.toHost", "sync.fromHost"):
        exists, sub = _resolve_dotted(doc, root_path)
        if exists and isinstance(sub, dict):
            _walk(sub, root_path.split("."))
    return found


def _is_disabled_struct(val: Any) -> bool:
    """Returns True only if a struct value explicitly disables or leaves empty every option."""
    if val is None:
        return True
    if not isinstance(val, dict):
        return False
    for key, sub in val.items():
        if sub is None:
            continue
        if isinstance(sub, bool):
            if sub is not False or key not in {"enabled", "central"}:
                return False
        elif isinstance(sub, str):
            if sub != "":
                return False
        elif isinstance(sub, list):
            if len(sub) != 0:
                return False
        elif isinstance(sub, dict):
            if not _is_disabled_struct(sub):
                return False
        else:
            return False
    return True


def _extract_image_entries(values: Any) -> list[tuple[str, str, bool]]:
    """Extracts `(path, image_ref, has_repository)` for every structured or string image in a values overlay."""
    refs: list[tuple[str, str, bool]] = []

    def _record_dict_image(node: dict[str, Any], trail: list[str]) -> None:
        registry = node.get("registry", "")
        repository = node.get("repository")
        tag = node.get("tag", "")
        has_repo = isinstance(repository, str) and bool(repository.strip())
        repo_str = repository.strip() if has_repo else ""
        reg_str = registry.strip() if isinstance(registry, str) else ""
        tag_str = tag.strip() if isinstance(tag, str) else ""
        prefix = f"{reg_str}/{repo_str}" if (reg_str and repo_str) else (repo_str or reg_str)
        combined = f"{prefix}:{tag_str}" if (prefix and tag_str) else (tag_str or prefix)
        refs.append((".".join(trail), combined, has_repo))

    def _walk(node: Any, trail: list[str]) -> None:
        if isinstance(node, dict):
            is_image_key = bool(trail) and trail[-1] == "image"
            has_repo_key = "repository" in node
            if is_image_key or has_repo_key:
                _record_dict_image(node, trail)
            for key in sorted(node.keys()):
                val = node[key]
                next_trail = trail + [str(key)]
                if key == "image" and isinstance(val, str) and val.strip():
                    refs.append((".".join(next_trail), val.strip(), True))
                elif key == "defaultImageRegistry" and isinstance(val, str) and val.strip():
                    refs.append((".".join(next_trail), val.strip(), True))
                elif isinstance(val, (dict, list)):
                    _walk(val, next_trail)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, trail + [f"[{idx}]"])

    _walk(values, [])
    return refs


def _image_matches_forbidden(image_ref: str, forbidden_patterns: list[str]) -> str | None:
    lowered = image_ref.lower()
    for pat in forbidden_patterns:
        token = pat.lower()
        pattern = re.compile(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])")
        if pattern.search(lowered):
            return pat
    return None


def _matches_approved_pair(image_ref: str, approved_pairs: list[tuple[str, str]]) -> bool:
    repo_part, digest = _extract_repo_and_digest(image_ref)
    if digest is None:
        return False
    for canonical_repo, approved_digest in approved_pairs:
        if digest == approved_digest and _repo_matches(repo_part, canonical_repo):
            return True
    return False


def audit_vcluster_values(
    values: dict[str, Any],
    compliance: dict[str, Any],
    approved_images: dict[str, list[tuple[str, str]]] | None = None,
) -> list[str]:
    """Audits authored or template-rendered vCluster Helm values overlays for W32 OSS-only and pin compliance."""
    violations: list[str] = []
    if not isinstance(values, dict):
        return ["W32_INVALID_VALUES: vCluster values must be a YAML mapping"]

    forbidden_patterns = [str(p) for p in compliance.get("forbiddenImagePatterns", [])]
    if not forbidden_patterns:
        violations.append("W32_POLICY_EMPTY: ossCompliance.forbiddenImagePatterns must be non-empty")

    # 1. Required explicit OSS / non-telemetry / boundary-isolation keys.
    required_values = compliance.get("requiredValues", {})
    if not isinstance(required_values, dict) or not required_values:
        violations.append("W32_POLICY_EMPTY: ossCompliance.requiredValues must be non-empty")
    else:
        for req_path, expected in sorted(required_values.items()):
            exists, actual = _resolve_dotted(values, req_path)
            if not exists:
                violations.append(
                    f"W32_REQUIRED_MISSING {req_path}: must be explicitly set to {expected!r}"
                )
            elif type(actual) is not type(expected) or actual != expected:
                violations.append(
                    f"W32_REQUIRED_VALUE {req_path}: expected {expected!r}, found {actual!r}"
                )

    # 2. Explicit control-plane OSS image guard (upstream chart defaults to loft-sh/vcluster-pro).
    cp_exists, cp_img = _resolve_dotted(values, "controlPlane.statefulSet.image")
    if not cp_exists or not isinstance(cp_img, dict):
        violations.append(
            "W32_VCLUSTER_IMAGE_MISSING controlPlane.statefulSet.image: must explicitly pin loft-sh/vcluster-oss"
        )
    else:
        repo = cp_img.get("repository")
        if not isinstance(repo, str) or not _repo_matches(repo, "loft-sh/vcluster-oss"):
            violations.append(
                f"W32_VCLUSTER_IMAGE_REPO controlPlane.statefulSet.image.repository: "
                f"expected `loft-sh/vcluster-oss` (or mirror prefix), found {repo!r}"
            )

    # 3. Explicit Kubernetes distro image guard when k8s distro is enabled.
    k8s_enabled_exists, k8s_enabled = _resolve_dotted(values, "controlPlane.distro.k8s.enabled")
    if k8s_enabled_exists and k8s_enabled is True:
        k8s_exists, k8s_img = _resolve_dotted(values, "controlPlane.distro.k8s.image")
        if not k8s_exists or not isinstance(k8s_img, dict):
            violations.append(
                "W32_K8S_IMAGE_MISSING controlPlane.distro.k8s.image: must pin loft-sh/kubernetes by digest"
            )
        else:
            k8s_repo = k8s_img.get("repository")
            if not isinstance(k8s_repo, str) or not _repo_matches(k8s_repo, "loft-sh/kubernetes"):
                violations.append(
                    f"W32_K8S_IMAGE_REPO controlPlane.distro.k8s.image.repository: "
                    f"expected `loft-sh/kubernetes` (or mirror prefix), found {k8s_repo!r}"
                )

    # 4. rewriteHosts initContainer image guard (upstream chart defaults to enabled + EOL alpine:3.20).
    rw_enabled_exists, rw_enabled = _resolve_dotted(values, "sync.toHost.pods.rewriteHosts.enabled")
    if not rw_enabled_exists or rw_enabled is not False:
        rw_img_exists, rw_img = _resolve_dotted(values, "sync.toHost.pods.rewriteHosts.initContainer.image")
        if not rw_img_exists or not isinstance(rw_img, dict):
            violations.append(
                "W32_REWRITEHOSTS_IMAGE_MISSING sync.toHost.pods.rewriteHosts.initContainer.image: "
                "must pin rewriteHosts image by digest or set rewriteHosts.enabled: false"
            )

    role_by_path = {
        "controlPlane.statefulSet.image": "vcluster",
        "controlPlane.distro.k8s.image": "kubernetes",
        "sync.toHost.pods.rewriteHosts.initContainer.image": "rewriteHosts",
    }

    # 5. Scan every image reference in values for commercial repos, missing repos, mutable tags, and approved pins.
    for img_path, img_ref, has_repo in _extract_image_entries(values):
        matched = _image_matches_forbidden(img_ref, forbidden_patterns)
        if matched is not None:
            violations.append(
                f"W32_FORBIDDEN_IMAGE {img_path}: image `{img_ref}` matches forbidden commercial pattern `{matched}`"
            )
        if img_path.endswith("defaultImageRegistry"):
            continue
        if not has_repo:
            violations.append(
                f"W32_IMAGE_MISSING_REPO {img_path}: structured image dict must declare non-empty `repository`"
            )
        if not DIGEST_PIN_RE.search(img_ref):
            violations.append(
                f"W32_UNPINNED_IMAGE {img_path}: image `{img_ref}` must be pinned with `@sha256:<64-hex>`"
            )
        elif approved_images is not None:
            expected_role = role_by_path.get(img_path, "all")
            allowed_pairs = approved_images.get(expected_role, [])
            if not _matches_approved_pair(img_ref, allowed_pairs):
                violations.append(
                    f"W32_UNAPPROVED_IMAGE {img_path}: image `{img_ref}` does not match any approved pinned "
                    f"({expected_role}) repository and digest"
                )

    # 6. Check all declared forbidden product:"pro" and licence-gated keys.
    for rule in compliance.get("forbiddenProKeys", []):
        path = rule["path"]
        kind = rule["kind"]
        source_ref = rule.get("sourceRef", "upstream vCluster")
        for matched_path, val in _match_path_pattern(values, path):
            if kind == "presence":
                if val is not None:
                    violations.append(
                        f"W32_PRO_KEY {matched_path}: licence-gated key must be absent ({source_ref})"
                    )
            elif kind == "bool_false_only":
                if val is not False:
                    violations.append(
                        f"W32_PRO_KEY {matched_path}: licence-gated flag must be false or absent, found {val!r} ({source_ref})"
                    )
            elif kind == "empty_only":
                if val not in (None, [], {}):
                    violations.append(
                        f"W32_PRO_KEY {matched_path}: licence-gated option must be empty or absent, found {val!r} ({source_ref})"
                    )
            elif kind == "disabled_struct":
                if not _is_disabled_struct(val):
                    violations.append(
                        f"W32_PRO_KEY {matched_path}: licence-gated block must be disabled or absent, found {val!r} ({source_ref})"
                    )
            else:
                violations.append(f"W32_POLICY_INVALID {path}: unknown rule kind `{kind}`")

    # 7. Catch any deeply nested `patches` key anywhere under sync.toHost or sync.fromHost.
    seen_patch_paths: set[str] = set()
    for patch_path, val in _find_all_sync_patches(values):
        if patch_path in seen_patch_paths:
            continue
        seen_patch_paths.add(patch_path)
        if val not in (None, [], {}):
            msg = f"W32_PRO_KEY {patch_path}: sync translate patches are licence-gated (pkg/pro/patches.go)"
            if not any(v.startswith(f"W32_PRO_KEY {patch_path}:") for v in violations):
                violations.append(msg)

    return sorted(violations)


def audit_ring_pins(
    pins: dict[str, Any],
    dep_entries: list[Any],
    today: date,
    chart_archive_digests: dict[tuple[str, str], str] | None = None,
) -> list[str]:
    """Audits charts/pins/vcluster-ring-defaults.yaml for deps.txt parity, W32, and U18 integrity."""
    violations: list[str] = []
    deps_by_kind_name = {(e.kind, e.name): e for e in dep_entries}
    archive_digests = (
        chart_archive_digests if chart_archive_digests is not None else parse_chart_archive_digests()
    )

    compliance = pins.get("ossCompliance", {})
    forbidden_patterns = [str(p) for p in compliance.get("forbiddenImagePatterns", [])]

    def _check_dep_entry(kind: str, dep_name: str, expected_pin: str, context: str) -> Any:
        entry = deps_by_kind_name.get((kind, dep_name))
        if entry is None:
            violations.append(f"PIN_DEPS_MISSING {context}: ({kind}, {dep_name}) missing from deps.txt")
            return None
        if entry.pin != expected_pin:
            violations.append(
                f"PIN_DEPS_MISMATCH {context}: pin `{expected_pin}` differs from deps.txt `{entry.pin}`"
            )
        if entry.status != "pass":
            violations.append(
                f"PIN_DEPS_STATUS {context}: deps.txt status `{entry.status}` must be `pass`"
            )
        if entry.stars < 1000:
            violations.append(
                f"PIN_DEPS_STARS {context}: deps.txt stars {entry.stars} < 1000"
            )
        if CHECK_RULES.license_is_forbidden(entry.license):
            violations.append(
                f"PIN_DEPS_LICENSE {context}: forbidden licence `{entry.license}`"
            )
        if entry.release_date > today:
            violations.append(
                f"PIN_DEPS_DATE_FUTURE {context}: release_date {entry.release_date.isoformat()} > {today.isoformat()}"
            )
        elif today - entry.release_date < timedelta(days=7):
            violations.append(
                f"PIN_DEP_TOO_NEW {context}: release_date {entry.release_date.isoformat()} younger than 7 days on {today.isoformat()}"
            )
        return entry

    # 1. Chart pin and archive SHA-256 parity against deps.txt.
    chart = pins.get("vclusterChart", {})
    chart_name = chart.get("name", "")
    chart_ver = chart.get("version", "")
    chart_sha = chart.get("archiveSha256", "")
    layer_sha = chart.get("ociChartLayerDigest", "")
    if chart_name != "vcluster":
        violations.append(f"PIN_CHART_NAME: expected `vcluster`, found {chart_name!r}")
    if not isinstance(chart_ver, str) or not EXACT_SEMVER_RE.match(chart_ver):
        violations.append(f"PIN_CHART_VERSION: invalid semver {chart_ver!r}")
    if not isinstance(chart_sha, str) or not SHA256_RE.match(chart_sha):
        violations.append(f"PIN_CHART_SHA256: invalid archiveSha256 {chart_sha!r}")
    if layer_sha != chart_sha:
        violations.append("PIN_CHART_LAYER_MISMATCH: ociChartLayerDigest must match archiveSha256")
    archive_url = chart.get("upstreamArchiveUrl", "")
    if (
        not isinstance(archive_url, str)
        or not archive_url.startswith("https://")
        or not archive_url.endswith(f"/vcluster-{chart_ver}.tgz")
    ):
        violations.append(f"PIN_CHART_ARCHIVE_URL: invalid upstreamArchiveUrl {archive_url!r}")
    chart_entry = _check_dep_entry("chart", chart_name, chart_ver, "vclusterChart")
    if chart_entry is not None and chart.get("releaseDate") != chart_entry.release_date.isoformat():
        violations.append(
            f"PIN_CHART_DATE_MISMATCH: releaseDate `{chart.get('releaseDate')}` differs from deps.txt `{chart_entry.release_date.isoformat()}`"
        )
    ledger_archive_sha = archive_digests.get((chart_name, chart_ver))
    if ledger_archive_sha is None:
        violations.append(
            f"PIN_CHART_SHA256_MISSING: deps.txt missing `# archive-sha256: {chart_name} {chart_ver} sha256:...`"
        )
    elif chart_sha != ledger_archive_sha:
        violations.append(
            f"PIN_CHART_SHA256_MISMATCH: archiveSha256 `{chart_sha}` differs from deps.txt `{ledger_archive_sha}`"
        )

    # 1b. Previous supported release parity against deps.txt (fail-closed whenever present).
    if "previousSupportedRelease" in chart and chart["previousSupportedRelease"] is not None:
        prev_rel = chart["previousSupportedRelease"]
        if not isinstance(prev_rel, dict):
            violations.append(
                f"PIN_PREV_CHART_TYPE: previousSupportedRelease must be a mapping, got {type(prev_rel).__name__}"
            )
        else:
            prev_ver = prev_rel.get("version", "")
            prev_sha = prev_rel.get("archiveSha256", "")
            prev_url = prev_rel.get("upstreamArchiveUrl", "")
            prev_eos = prev_rel.get("endOfActiveSupport")
            prev_deps_key = prev_rel.get("depsKey", "")
            prev_img_deps_key = prev_rel.get("imageDepsKey", "")
            prev_img_digest = prev_rel.get("imageDigest", "")
            prev_img_ref = prev_rel.get("imageRef", "")
            if not isinstance(prev_ver, str) or not EXACT_SEMVER_RE.match(prev_ver):
                violations.append(f"PIN_PREV_CHART_VERSION: invalid semver {prev_ver!r}")
            if not isinstance(prev_sha, str) or not SHA256_RE.match(prev_sha):
                violations.append(f"PIN_PREV_CHART_SHA256: invalid archiveSha256 {prev_sha!r}")
            if (
                not isinstance(prev_url, str)
                or not prev_url.startswith("https://")
                or not prev_url.endswith(f"/vcluster-{prev_ver}.tgz")
            ):
                violations.append(f"PIN_PREV_CHART_ARCHIVE_URL: invalid upstreamArchiveUrl {prev_url!r}")
            if prev_eos is not None:
                if not isinstance(prev_eos, str):
                    violations.append(f"PIN_PREV_CHART_EOS: invalid endOfActiveSupport {prev_eos!r}")
                else:
                    try:
                        date.fromisoformat(prev_eos)
                    except ValueError:
                        violations.append(f"PIN_PREV_CHART_EOS: invalid ISO date {prev_eos!r}")
            if not isinstance(prev_deps_key, str) or not prev_deps_key:
                violations.append("PIN_PREV_CHART_DEPS_KEY: missing depsKey in previousSupportedRelease")
            else:
                prev_chart_entry = _check_dep_entry(
                    "chart", prev_deps_key, prev_ver, "vclusterChart.previousSupportedRelease"
                )
                if (
                    prev_chart_entry is not None
                    and prev_rel.get("releaseDate") != prev_chart_entry.release_date.isoformat()
                ):
                    violations.append(
                        f"PIN_PREV_CHART_DATE_MISMATCH: releaseDate `{prev_rel.get('releaseDate')}` differs from deps.txt `{prev_chart_entry.release_date.isoformat()}`"
                    )
            prev_ledger_sha = archive_digests.get((chart_name, prev_ver))
            if prev_ledger_sha is None:
                violations.append(
                    f"PIN_PREV_CHART_SHA256_MISSING: deps.txt missing `# archive-sha256: {chart_name} {prev_ver} sha256:...`"
                )
            elif prev_sha != prev_ledger_sha:
                violations.append(
                    f"PIN_PREV_CHART_SHA256_MISMATCH: archiveSha256 `{prev_sha}` differs from deps.txt `{prev_ledger_sha}`"
                )
            if not isinstance(prev_img_digest, str) or not SHA256_RE.match(prev_img_digest):
                violations.append(f"PIN_PREV_IMAGE_DIGEST: invalid imageDigest {prev_img_digest!r}")
            expected_prev_ref = f"ghcr.io/loft-sh/vcluster-oss:{prev_ver}@{prev_img_digest}"
            if prev_img_ref != expected_prev_ref:
                violations.append(
                    f"PIN_PREV_IMAGE_REF: imageRef `{prev_img_ref}` != `{expected_prev_ref}`"
                )
            if isinstance(prev_img_ref, str):
                matched_prev = _image_matches_forbidden(prev_img_ref, forbidden_patterns)
                if matched_prev is not None:
                    violations.append(
                        f"W32_FORBIDDEN_IMAGE vclusterChart.previousSupportedRelease: image `{prev_img_ref}` matches `{matched_prev}`"
                    )
            if not isinstance(prev_img_deps_key, str) or not prev_img_deps_key:
                violations.append("PIN_PREV_IMAGE_DEPS_KEY: missing imageDepsKey in previousSupportedRelease")
            elif isinstance(prev_img_digest, str) and SHA256_RE.match(prev_img_digest):
                _check_dep_entry(
                    "image",
                    prev_img_deps_key,
                    f"{prev_ver}@{prev_img_digest}",
                    "vclusterChart.previousSupportedRelease.image",
                )

    # 2. Image pin parity (defaultRing.images and kubernetesCompatibilityMatrix.virtualKubernetesImages).
    def _audit_image_spec(spec: dict[str, Any], context: str) -> Any:
        reg = spec.get("registry", "")
        repo = spec.get("repository", "")
        tag = spec.get("tag", "")
        digest = spec.get("digest", "")
        ref = spec.get("ref", "")
        deps_key = spec.get("depsKey", "")
        platforms = spec.get("platforms", [])

        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            violations.append(f"PIN_IMAGE_DIGEST {context}: invalid digest {digest!r}")
        expected_ref = f"{reg}/{repo}:{tag}@{digest}"
        if ref != expected_ref:
            violations.append(f"PIN_IMAGE_REF {context}: ref `{ref}` != `{expected_ref}`")
        matched = _image_matches_forbidden(ref, forbidden_patterns)
        if matched is not None:
            violations.append(f"W32_FORBIDDEN_IMAGE {context}: image `{ref}` matches `{matched}`")
        if not isinstance(platforms, list) or not {"linux/amd64", "linux/arm64"}.issubset(set(platforms)):
            violations.append(f"PIN_IMAGE_PLATFORMS {context}: must include linux/amd64 and linux/arm64")
        if not isinstance(deps_key, str) or not deps_key:
            violations.append(f"PIN_IMAGE_DEPS_KEY {context}: missing depsKey")
            return None
        return _check_dep_entry("image", deps_key, f"{tag}@{digest}", context)

    default_ring = pins.get("defaultRing", {})
    default_images = default_ring.get("images", {})
    for required_key in ("vcluster", "kubernetes", "coredns"):
        if required_key not in default_images or not isinstance(default_images[required_key], dict):
            violations.append(f"PIN_IMAGE_MISSING defaultRing.images.{required_key}")
    for img_key in sorted(default_images.keys()):
        if isinstance(default_images[img_key], dict):
            _audit_image_spec(default_images[img_key], f"defaultRing.images.{img_key}")

    # 3. Verify vclusterValuesDefaults matches defaultRing pins and passes W32 with approved-image binding.
    approved_images = build_approved_images(pins)
    defaults_vals = pins.get("vclusterValuesDefaults", {})
    violations.extend(audit_vcluster_values(defaults_vals, compliance, approved_images=approved_images))
    if isinstance(default_images.get("vcluster"), dict):
        expected_vc_tag = f"{default_images['vcluster']['tag']}@{default_images['vcluster']['digest']}"
        _, val_vc_tag = _resolve_dotted(defaults_vals, "controlPlane.statefulSet.image.tag")
        if val_vc_tag != expected_vc_tag:
            violations.append(
                f"PIN_VALUES_MISMATCH controlPlane.statefulSet.image.tag: `{val_vc_tag}` != `{expected_vc_tag}`"
            )
    if isinstance(default_images.get("kubernetes"), dict):
        expected_k8s_tag = f"{default_images['kubernetes']['tag']}@{default_images['kubernetes']['digest']}"
        _, val_k8s_tag = _resolve_dotted(defaults_vals, "controlPlane.distro.k8s.image.tag")
        if val_k8s_tag != expected_k8s_tag:
            violations.append(
                f"PIN_VALUES_MISMATCH controlPlane.distro.k8s.image.tag: `{val_k8s_tag}` != `{expected_k8s_tag}`"
            )
    rw_enabled_exists, rw_enabled = _resolve_dotted(defaults_vals, "sync.toHost.pods.rewriteHosts.enabled")
    if not rw_enabled_exists or rw_enabled is not False:
        if not isinstance(default_images.get("rewriteHosts"), dict):
            violations.append(
                "PIN_IMAGE_MISSING defaultRing.images.rewriteHosts: required while rewriteHosts.enabled is not false"
            )
        else:
            expected_rw_tag = (
                f"{default_images['rewriteHosts']['tag']}@{default_images['rewriteHosts']['digest']}"
            )
            _, val_rw_tag = _resolve_dotted(
                defaults_vals, "sync.toHost.pods.rewriteHosts.initContainer.image.tag"
            )
            if val_rw_tag != expected_rw_tag:
                violations.append(
                    f"PIN_VALUES_MISMATCH sync.toHost.pods.rewriteHosts.initContainer.image.tag: "
                    f"`{val_rw_tag}` != `{expected_rw_tag}`"
                )

    # 4. U18 Kubernetes compatibility matrix and version/date cross-checks.
    matrix = pins.get("kubernetesCompatibilityMatrix", {})
    if matrix.get("requirementId") != "U18":
        violations.append(f"U18_REQ_ID: expected `U18`, found {matrix.get('requirementId')!r}")
    sources = matrix.get("sources", {})
    if not isinstance(sources, dict) or len(sources) < 2:
        violations.append("U18_SOURCES_MISSING: must record upstream source references")
    else:
        for src_name, src_url in sorted(sources.items()):
            if not isinstance(src_url, str) or not src_url.startswith("https://"):
                violations.append(f"U18_SOURCE_URL {src_name}: must be an https:// URL")
        has_vcluster_src = any(
            isinstance(u, str) and f"loft-sh/vcluster/blob/v{chart_ver}/" in u for u in sources.values()
        )
        has_docs_src = any(
            isinstance(u, str) and "loft-sh/vcluster-docs/" in u for u in sources.values()
        )
        if not has_vcluster_src:
            violations.append(f"U18_SOURCE_VCLUSTER: missing loft-sh/vcluster v{chart_ver} source reference")
        if not has_docs_src:
            violations.append("U18_SOURCE_DOCS: missing loft-sh/vcluster-docs compatibility matrix reference")

    vk_images = matrix.get("virtualKubernetesImages", {})
    if not isinstance(vk_images, dict) or not vk_images:
        violations.append("U18_IMAGES_EMPTY: virtualKubernetesImages must be non-empty")
    else:
        for minor in sorted(vk_images.keys()):
            if not MINOR_VERSION_RE.match(str(minor)):
                violations.append(f"U18_MINOR_FORMAT {minor}: must match MAJOR.MINOR")
            spec = vk_images[minor]
            if isinstance(spec, dict):
                dep_entry = _audit_image_spec(
                    spec, f"kubernetesCompatibilityMatrix.virtualKubernetesImages.{minor}"
                )
                ver = spec.get("version", "")
                tag = spec.get("tag", "")
                if not isinstance(ver, str) or not EXACT_SEMVER_RE.match(ver) or not ver.startswith(f"{minor}."):
                    violations.append(
                        f"PIN_K8S_VERSION_MISMATCH virtualKubernetesImages.{minor}.version: "
                        f"`{ver}` does not match minor `{minor}`"
                    )
                if tag != f"v{ver}":
                    violations.append(
                        f"PIN_K8S_VERSION_MISMATCH virtualKubernetesImages.{minor}.tag: "
                        f"`{tag}` != `v{ver}`"
                    )
                if dep_entry is not None and spec.get("releaseDate") != dep_entry.release_date.isoformat():
                    violations.append(
                        f"PIN_K8S_DATE_MISMATCH virtualKubernetesImages.{minor}.releaseDate: "
                        f"`{spec.get('releaseDate')}` != deps.txt `{dep_entry.release_date.isoformat()}`"
                    )
                for url_field in ("imageSource", "upstreamRelease"):
                    url_val = spec.get(url_field, "")
                    if not isinstance(url_val, str) or not url_val.startswith("https://"):
                        violations.append(f"U18_SOURCE_URL {minor}.{url_field}: must be an https:// URL")

    default_minor = default_ring.get("kubernetesMinor")
    default_version = default_ring.get("kubernetesVersion")
    if matrix.get("vclusterDefaultVirtualMinor") != default_minor:
        violations.append(
            f"U18_DEFAULT_MINOR_MISMATCH: `{matrix.get('vclusterDefaultVirtualMinor')}` != `{default_minor}`"
        )
    if default_minor in vk_images and isinstance(default_images.get("kubernetes"), dict):
        if vk_images[default_minor].get("ref") != default_images["kubernetes"].get("ref"):
            violations.append("U18_DEFAULT_IMAGE_MISMATCH: defaultRing.images.kubernetes differs from matrix default")
        if default_version != vk_images[default_minor].get("version"):
            violations.append(
                f"PIN_K8S_VERSION_MISMATCH defaultRing.kubernetesVersion: "
                f"`{default_version}` != `{vk_images[default_minor].get('version')}`"
            )
        if default_images["kubernetes"].get("tag") != f"v{default_version}":
            violations.append(
                f"PIN_K8S_VERSION_MISMATCH defaultRing.images.kubernetes.tag: "
                f"`{default_images['kubernetes'].get('tag')}` != `v{default_version}`"
            )

    status_defs = matrix.get("statusDefinitions", {})
    host_to_virtual = matrix.get("hostToVirtual", {})
    if not isinstance(host_to_virtual, dict) or not host_to_virtual:
        violations.append("U18_MATRIX_EMPTY: hostToVirtual must be non-empty")
    else:
        vk_minors = set(vk_images.keys())
        for host_minor, row in sorted(host_to_virtual.items()):
            if not MINOR_VERSION_RE.match(str(host_minor)):
                violations.append(f"U18_HOST_MINOR_FORMAT {host_minor}: must match MAJOR.MINOR")
            if not isinstance(row, dict):
                violations.append(f"U18_ROW_INVALID {host_minor}: row must be a mapping")
                continue
            if set(row.keys()) != vk_minors:
                violations.append(
                    f"U18_ROW_COVERAGE {host_minor}: columns {sorted(row.keys())} != {sorted(vk_minors)}"
                )
            for v_minor, status in sorted(row.items()):
                if status not in status_defs:
                    violations.append(
                        f"U18_STATUS_UNKNOWN {host_minor}->{v_minor}: `{status}` not in statusDefinitions"
                    )

    upgrade_policy = matrix.get("upgradePolicy", {})
    if upgrade_policy.get("downgradeAllowed") is not False:
        violations.append("U18_DOWNGRADE_POLICY: upgradePolicy.downgradeAllowed must be false (W40)")

    return sorted(violations)


def _set_nested(doc: dict[str, Any], dotted_path: str, value: Any) -> None:
    cur = doc
    parts = dotted_path.split(".")
    for seg in parts[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur[parts[-1]] = value


class SupplyChainAndW32Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pins = load_ring_defaults()
        cls.today = datetime.now(timezone.utc).date()
        cls.dep_entries, cls.dep_findings = CHECK_RULES.parse_deps_ledger(REPO_ROOT, cls.today)
        cls.archive_digests = parse_chart_archive_digests(DEPS_PATH)
        cls.compliance = cls.pins["ossCompliance"]
        cls.approved_images = build_approved_images(cls.pins)

    def test_deps_ledger_passes_maintenance_gate_and_age_rule(self) -> None:
        self.assertEqual(
            self.dep_findings,
            [],
            f"deps.txt failed maintenance gate / >= 7-day rule: {[f.format() for f in self.dep_findings]}",
        )
        indexed = {(e.kind, e.name): e for e in self.dep_entries}
        required_deps = (
            ("chart", "vcluster"),
            ("chart", "vcluster:0.37"),
            ("image", "ghcr.io/loft-sh/vcluster-oss"),
            ("image", "ghcr.io/loft-sh/vcluster-oss:0.37"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.36"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.35"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.34"),
            ("image", "docker.io/coredns/coredns"),
            ("image", "mirror.gcr.io/library/alpine"),
            ("image", "quay.io/oauth2-proxy/oauth2-proxy"),
        )
        for key in required_deps:
            with self.subTest(dep=key):
                self.assertIn(key, indexed)
                entry = indexed[key]
                self.assertEqual(entry.status, "pass")
                self.assertGreaterEqual(entry.stars, 1000)
                self.assertFalse(CHECK_RULES.license_is_forbidden(entry.license))
                self.assertGreaterEqual(self.today - entry.release_date, timedelta(days=7))
                if key[0] == "image":
                    self.assertRegex(entry.pin, DIGEST_PIN_RE)

    def test_ring_defaults_and_deps_parity(self) -> None:
        violations = audit_ring_pins(self.pins, self.dep_entries, self.today, self.archive_digests)
        self.assertEqual(violations, [], f"ring defaults audit failed: {violations}")

    def test_ring_defaults_is_w7_universal(self) -> None:
        findings = [
            f
            for f in CHECK_RULES.check_w7_universality(REPO_ROOT)
            if f.path.startswith("charts/pins/")
        ]
        self.assertEqual(findings, [], f"W7 violations in charts/pins/: {[f.format() for f in findings]}")

    def test_default_vcluster_values_passes_w32_audit(self) -> None:
        violations = audit_vcluster_values(
            self.pins["vclusterValuesDefaults"], self.compliance, approved_images=self.approved_images
        )
        self.assertEqual(violations, [], f"baseline vclusterValuesDefaults failed W32: {violations}")

        with self.subTest(case="mirrored approved images pass W32"):
            mirrored = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            mirrored["controlPlane"]["statefulSet"]["image"]["registry"] = "registry.example.org"
            mirrored["controlPlane"]["statefulSet"]["image"]["repository"] = "mirror/ghcr.io/loft-sh/vcluster-oss"
            mirrored["controlPlane"]["distro"]["k8s"]["image"]["registry"] = "registry.example.org"
            mirrored["controlPlane"]["distro"]["k8s"]["image"]["repository"] = "mirror/ghcr.io/loft-sh/kubernetes"
            mirrored["sync"]["toHost"]["pods"]["rewriteHosts"]["initContainer"]["image"][
                "registry"
            ] = "registry.example.org"
            mirrored["sync"]["toHost"]["pods"]["rewriteHosts"]["initContainer"]["image"][
                "repository"
            ] = "mirror/library/alpine"
            self.assertEqual(
                audit_vcluster_values(mirrored, self.compliance, approved_images=self.approved_images),
                [],
            )

        with self.subTest(case="rewriteHosts disabled without initContainer image passes"):
            mutated = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            mutated["sync"]["toHost"]["pods"]["rewriteHosts"] = {"enabled": False}
            self.assertEqual(
                audit_vcluster_values(mutated, self.compliance, approved_images=self.approved_images),
                [],
            )

        with self.subTest(case="rewriteHosts omitted without initContainer image fails"):
            mutated = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            del mutated["sync"]["toHost"]["pods"]["rewriteHosts"]
            violations = audit_vcluster_values(mutated, self.compliance, approved_images=self.approved_images)
            self.assertTrue(any("W32_REWRITEHOSTS_IMAGE_MISSING" in v for v in violations))

        with self.subTest(case="ossCompliance forbiddenProKeys covers SPEC.md v3 required keys with sourceRef"):
            rules_by_path = {r["path"]: r for r in self.compliance["forbiddenProKeys"]}
            for required_path in (
                "controlPlane.coredns.embedded",
                "networking.resolveDNS",
                "privateNodes",
                "sleepMode",
                "sleep",
                "sync.toHost.*.patches",
                "sync.toHost.resourceClaims",
            ):
                self.assertIn(required_path, rules_by_path)
            for rule in self.compliance["forbiddenProKeys"]:
                self.assertTrue(rule.get("sourceRef"), f"missing sourceRef on {rule['path']}")

    def test_u18_compatibility_matrix_structure_and_sources(self) -> None:
        matrix = self.pins["kubernetesCompatibilityMatrix"]
        self.assertEqual(matrix["requirementId"], "U18")
        self.assertEqual(matrix["vclusterDefaultVirtualMinor"], "1.36")
        self.assertIn("1.36", matrix["virtualKubernetesImages"])
        self.assertIn("1.35", matrix["virtualKubernetesImages"])
        self.assertIn("1.34", matrix["virtualKubernetesImages"])
        self.assertTrue(matrix["virtualKubernetesImages"]["1.36"]["inK8sVersionMap"])
        self.assertTrue(matrix["virtualKubernetesImages"]["1.35"]["inK8sVersionMap"])
        self.assertFalse(matrix["virtualKubernetesImages"]["1.34"]["inK8sVersionMap"])
        self.assertEqual(matrix["hostToVirtual"]["1.36"]["1.36"], "tested")
        self.assertEqual(matrix["hostToVirtual"]["1.35"]["1.35"], "tested")
        self.assertEqual(matrix["hostToVirtual"]["1.34"]["1.34"], "tested")
        self.assertFalse(matrix["upgradePolicy"]["downgradeAllowed"])

    def test_w32_rejects_every_forbidden_image_pattern_with_exact_code(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        digest = "sha256:" + "a" * 64
        for pattern in self.compliance["forbiddenImagePatterns"]:
            with self.subTest(forbidden_pattern=pattern):
                mutated = copy.deepcopy(base)
                # Inject into rewriteHosts (not guarded by vcluster/k8s specific repo checks) to verify
                # forbiddenImagePatterns itself catches every declared commercial pattern.
                _set_nested(
                    mutated,
                    "sync.toHost.pods.rewriteHosts.initContainer.image",
                    {"registry": "ghcr.io", "repository": f"mirror/{pattern}", "tag": f"1.0.0@{digest}"},
                )
                violations = audit_vcluster_values(
                    mutated, self.compliance, approved_images=self.approved_images
                )
                self.assertTrue(
                    any("W32_FORBIDDEN_IMAGE" in v for v in violations),
                    f"forbidden pattern `{pattern}` did not produce W32_FORBIDDEN_IMAGE: {violations}",
                )
                self.assertTrue(
                    any("W32_UNAPPROVED_IMAGE" in v for v in violations),
                    f"forbidden pattern `{pattern}` did not produce W32_UNAPPROVED_IMAGE: {violations}",
                )

    def test_w32_rejects_planted_commercial_spoofing_missing_repo_and_unpinned_tags(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        fake_digest = "sha256:" + "b" * 64
        cases: list[tuple[str, str, Any, str]] = [
            (
                "vcluster-pro repo",
                "controlPlane.statefulSet.image.repository",
                "loft-sh/vcluster-pro",
                "W32_FORBIDDEN_IMAGE",
            ),
            (
                "mirrored vcluster-pro repo",
                "controlPlane.statefulSet.image.repository",
                "mirror/ghcr.io/loft-sh/vcluster-pro",
                "W32_FORBIDDEN_IMAGE",
            ),
            (
                "vcluster-platform on rewriteHosts",
                "sync.toHost.pods.rewriteHosts.initContainer.image",
                {"registry": "ghcr.io", "repository": "loft-sh/vcluster-platform", "tag": f"1.0.0@{fake_digest}"},
                "W32_FORBIDDEN_IMAGE",
            ),
            (
                "mirror-spoofed pro digest under vcluster-oss name",
                "controlPlane.statefulSet.image.tag",
                f"0.38.0@{fake_digest}",
                "W32_UNAPPROVED_IMAGE",
            ),
            (
                "partial-segment spoofed vcluster-oss suffix",
                "controlPlane.statefulSet.image.repository",
                "evil/xloft-sh/vcluster-oss",
                "W32_VCLUSTER_IMAGE_REPO",
            ),
            (
                "string image with pro repo",
                "controlPlane.coredns.deployment.image",
                f"ghcr.io/loft-sh/vcluster-pro:0.38.0@{fake_digest}",
                "W32_FORBIDDEN_IMAGE",
            ),
            (
                "unpinned vcluster tag",
                "controlPlane.statefulSet.image.tag",
                "0.38.0",
                "W32_UNPINNED_IMAGE",
            ),
            (
                "unpinned kubernetes tag",
                "controlPlane.distro.k8s.image.tag",
                "v1.36.6",
                "W32_UNPINNED_IMAGE",
            ),
            (
                "unpinned rewriteHosts tag",
                "sync.toHost.pods.rewriteHosts.initContainer.image.tag",
                "3.24.4",
                "W32_UNPINNED_IMAGE",
            ),
            (
                "image dict without repository and mutable tag",
                "sync.toHost.pods.rewriteHosts.initContainer.image",
                {"registry": "docker.io", "tag": "3.20"},
                "W32_IMAGE_MISSING_REPO",
            ),
        ]
        for label, dotted_path, bad_value, expected_code in cases:
            with self.subTest(fault=label):
                mutated = copy.deepcopy(base)
                _set_nested(mutated, dotted_path, bad_value)
                violations = audit_vcluster_values(
                    mutated, self.compliance, approved_images=self.approved_images
                )
                self.assertTrue(
                    any(expected_code in v for v in violations),
                    f"planted fault `{label}` did not produce `{expected_code}`: {violations}",
                )

        with self.subTest(fault="image dict without repository also triggers W32_UNPINNED_IMAGE"):
            mutated = copy.deepcopy(base)
            _set_nested(
                mutated,
                "sync.toHost.pods.rewriteHosts.initContainer.image",
                {"registry": "docker.io", "tag": "3.20"},
            )
            violations = audit_vcluster_values(
                mutated, self.compliance, approved_images=self.approved_images
            )
            self.assertTrue(any("W32_UNPINNED_IMAGE" in v for v in violations))

        with self.subTest(fault="missing controlPlane.statefulSet.image"):
            mutated = copy.deepcopy(base)
            del mutated["controlPlane"]["statefulSet"]["image"]
            violations = audit_vcluster_values(
                mutated, self.compliance, approved_images=self.approved_images
            )
            self.assertTrue(
                any("W32_VCLUSTER_IMAGE_MISSING" in v for v in violations),
                f"missing controlPlane.statefulSet.image was not rejected: {violations}",
            )

    def test_w32_rejects_planted_telemetry_and_boundary_regressions(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        cases: list[tuple[str, Any, str]] = [
            ("telemetry.enabled true", lambda d: _set_nested(d, "telemetry.enabled", True), "W32_REQUIRED_VALUE"),
            (
                "telemetry.enabled string false",
                lambda d: _set_nested(d, "telemetry.enabled", "false"),
                "W32_REQUIRED_VALUE",
            ),
            ("telemetry key missing", lambda d: d.pop("telemetry"), "W32_REQUIRED_MISSING"),
            ("telemetry.enabled missing", lambda d: d["telemetry"].pop("enabled"), "W32_REQUIRED_MISSING"),
            (
                "controlPlane.coredns.enabled true",
                lambda d: _set_nested(d, "controlPlane.coredns.enabled", True),
                "W32_REQUIRED_VALUE",
            ),
            (
                "controlPlane.coredns.embedded true",
                lambda d: _set_nested(d, "controlPlane.coredns.embedded", True),
                "W32_PRO_KEY",
            ),
            (
                "sync.toHost.networkPolicies.enabled true",
                lambda d: _set_nested(d, "sync.toHost.networkPolicies.enabled", True),
                "W32_REQUIRED_VALUE",
            ),
            (
                "networking.advanced.fallbackHostCluster true",
                lambda d: _set_nested(d, "networking.advanced.fallbackHostCluster", True),
                "W32_REQUIRED_VALUE",
            ),
        ]
        for label, mutate, expected_code in cases:
            with self.subTest(fault=label):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                violations = audit_vcluster_values(
                    mutated, self.compliance, approved_images=self.approved_images
                )
                self.assertTrue(
                    any(expected_code in v for v in violations),
                    f"planted fault `{label}` did not produce `{expected_code}`: {violations}",
                )

    def test_w32_rejects_planted_licence_gated_pro_keys(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        planted_pro_cases: list[tuple[str, str, Any]] = [
            ("networking.resolveDNS", "networking.resolveDNS", [{"fromHost": "a.example", "toVirtual": "b.example"}]),
            ("privateNodes enabled", "privateNodes", {"enabled": True}),
            ("privateNodes autoNodes", "privateNodes", {"autoNodes": [{"name": "pool-a"}]}),
            ("sleepMode enabled", "sleepMode", {"enabled": True}),
            ("sleepMode empty map", "sleepMode", {}),
            ("sleep auto", "sleep", {"auto": {"afterInactivity": "1h"}}),
            ("sleep empty non-nil map", "sleep", {}),
            ("platform non-nil map", "platform", {}),
            ("snapshots non-nil map", "snapshots", {}),
            ("deletion non-nil map", "deletion", {}),
            ("top-level pro flag", "pro", True),
            ("legacy external block", "external", {"platform": {"enabled": True}}),
            ("controlPlane.coredns.embedded", "controlPlane.coredns.embedded", True),
            ("controlPlane.backingStore.etcd.embedded", "controlPlane.backingStore.etcd.embedded", {"enabled": True}),
            (
                "controlPlane.backingStore.database.external",
                "controlPlane.backingStore.database.external",
                {"enabled": True, "dataSource": "postgres://example"},
            ),
            ("controlPlane.hostPathMapper", "controlPlane.hostPathMapper", {"central": True}),
            ("controlPlane.standalone", "controlPlane.standalone", {"enabled": True}),
            ("controlPlane.advanced.kubeVip", "controlPlane.advanced.kubeVip", {"enabled": True}),
            (
                "controlPlane.advanced.cloudControllerManager.kubeOvn",
                "controlPlane.advanced.cloudControllerManager.kubeOvn",
                {"enabled": True},
            ),
            (
                "policies.centralAdmission",
                "policies.centralAdmission",
                {"validatingWebhooks": [{"name": "example"}]},
            ),
            ("experimental.denyProxyRequests", "experimental.denyProxyRequests", [{"name": "deny-all"}]),
            (
                "experimental.proxy.customResources",
                "experimental.proxy.customResources",
                {"widgets.example.org/v1": {"enabled": True}},
            ),
            (
                "sync.toHost.pods.patches",
                "sync.toHost.pods.patches",
                [{"op": "add", "path": "/metadata/labels/x", "value": "y"}],
            ),
            (
                "sync.toHost.services.patches",
                "sync.toHost.services.patches",
                [{"op": "add", "path": "/metadata/labels/x", "value": "y"}],
            ),
            (
                "sync.fromHost.nodes.patches",
                "sync.fromHost.nodes.patches",
                [{"op": "add", "path": "/metadata/labels/x", "value": "y"}],
            ),
            (
                "sync.toHost.gatewayApi.httpRoutes.patches",
                "sync.toHost.gatewayApi.httpRoutes.patches",
                [{"op": "add", "path": "/metadata/labels/x", "value": "y"}],
            ),
            (
                "sync.toHost.customResources",
                "sync.toHost.customResources",
                {"widgets.example.org/v1": {"enabled": True}},
            ),
            (
                "sync.fromHost.customResources",
                "sync.fromHost.customResources",
                {"widgets.example.org/v1": {"enabled": True}},
            ),
            ("sync.toHost.namespaces", "sync.toHost.namespaces", {"enabled": True}),
            ("sync.toHost.pods.hybridScheduling", "sync.toHost.pods.hybridScheduling", {"enabled": True}),
            ("sync.toHost.resourceClaims", "sync.toHost.resourceClaims", {"enabled": True}),
            ("sync.toHost.resourceClaimTemplates", "sync.toHost.resourceClaimTemplates", {"enabled": True}),
            ("sync.fromHost.deviceClasses", "sync.fromHost.deviceClasses", {"enabled": True}),
        ]
        for label, dotted_path, bad_value in planted_pro_cases:
            with self.subTest(fault=label):
                mutated = copy.deepcopy(base)
                _set_nested(mutated, dotted_path, bad_value)
                violations = audit_vcluster_values(
                    mutated, self.compliance, approved_images=self.approved_images
                )
                self.assertTrue(
                    any("W32_PRO_KEY" in v for v in violations),
                    f"planted pro key `{label}` did not produce W32_PRO_KEY violation: {violations}",
                )

    def test_ring_pins_audit_rejects_deps_drift_version_mismatch_and_young_release(self) -> None:
        with self.subTest(fault="missing deps entry"):
            trimmed = [e for e in self.dep_entries if e.name != "docker.io/coredns/coredns"]
            violations = audit_ring_pins(self.pins, trimmed, self.today, self.archive_digests)
            self.assertTrue(any("PIN_DEPS_MISSING" in v for v in violations))

        with self.subTest(fault="image digest mismatch"):
            mutated_pins = copy.deepcopy(self.pins)
            fake_digest = "sha256:" + "0" * 64
            mutated_pins["defaultRing"]["images"]["coredns"]["digest"] = fake_digest
            mutated_pins["defaultRing"]["images"]["coredns"]["ref"] = (
                f"docker.io/coredns/coredns:1.15.0@{fake_digest}"
            )
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_DEPS_MISMATCH" in v for v in violations))

        with self.subTest(fault="chart archiveSha256 and ociChartLayerDigest both mutated together"):
            mutated_pins = copy.deepcopy(self.pins)
            fake_digest = "sha256:" + "f" * 64
            mutated_pins["vclusterChart"]["archiveSha256"] = fake_digest
            mutated_pins["vclusterChart"]["ociChartLayerDigest"] = fake_digest
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_CHART_SHA256_MISMATCH" in v for v in violations))

        with self.subTest(fault="chart version mismatch"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["vclusterChart"]["version"] = "0.39.0"
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_DEPS_MISMATCH" in v for v in violations))

        with self.subTest(fault="defaultRing.kubernetesVersion drift"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["defaultRing"]["kubernetesVersion"] = "1.37.0"
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_K8S_VERSION_MISMATCH" in v for v in violations))

        with self.subTest(fault="rewriteHosts enabled without pin in defaultRing.images"):
            mutated_pins = copy.deepcopy(self.pins)
            del mutated_pins["defaultRing"]["images"]["rewriteHosts"]
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_IMAGE_MISSING defaultRing.images.rewriteHosts" in v for v in violations))

        with self.subTest(fault="release younger than 7 days"):
            # On 2026-11-23, vcluster 0.38.0 (released 2026-11-17) is only 6 days old.
            violations = audit_ring_pins(self.pins, self.dep_entries, date(2026, 11, 23), self.archive_digests)
            self.assertTrue(any("PIN_DEP_TOO_NEW" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease chart archiveSha256 drift"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["vclusterChart"]["previousSupportedRelease"]["archiveSha256"] = "sha256:" + "e" * 64
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_PREV_CHART_SHA256_MISMATCH" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease imageDigest drift"):
            mutated_pins = copy.deepcopy(self.pins)
            fake_digest = "sha256:" + "d" * 64
            mutated_pins["vclusterChart"]["previousSupportedRelease"]["imageDigest"] = fake_digest
            mutated_pins["vclusterChart"]["previousSupportedRelease"]["imageRef"] = (
                f"ghcr.io/loft-sh/vcluster-oss:0.37.7@{fake_digest}"
            )
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_DEPS_MISMATCH" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease missing imageDepsKey fails closed"):
            mutated_pins = copy.deepcopy(self.pins)
            del mutated_pins["vclusterChart"]["previousSupportedRelease"]["imageDepsKey"]
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_PREV_IMAGE_DEPS_KEY" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease missing depsKey fails closed"):
            mutated_pins = copy.deepcopy(self.pins)
            del mutated_pins["vclusterChart"]["previousSupportedRelease"]["depsKey"]
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_PREV_CHART_DEPS_KEY" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease commercial imageRef fails W32"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["vclusterChart"]["previousSupportedRelease"]["imageRef"] = (
                "ghcr.io/loft-sh/vcluster-pro:0.37.7@"
                + mutated_pins["vclusterChart"]["previousSupportedRelease"]["imageDigest"]
            )
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("W32_FORBIDDEN_IMAGE" in v for v in violations))

        with self.subTest(fault="previousSupportedRelease non-mapping fails closed"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["vclusterChart"]["previousSupportedRelease"] = "0.37.7"
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today, self.archive_digests)
            self.assertTrue(any("PIN_PREV_CHART_TYPE" in v for v in violations))

        with self.subTest(check="previousSupportedRelease 0.37.7 passes W32 values audit"):
            prev_vals = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            prev_rel = self.pins["vclusterChart"]["previousSupportedRelease"]
            prev_vals["controlPlane"]["statefulSet"]["image"]["tag"] = (
                f"{prev_rel['version']}@{prev_rel['imageDigest']}"
            )
            violations = audit_vcluster_values(
                prev_vals, self.compliance, approved_images=self.approved_images
            )
            self.assertEqual(violations, [], f"expected 0 W32 violations for 0.37.7 values, got: {violations}")


if __name__ == "__main__":
    unittest.main()
