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
PINS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
EXACT_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
MINOR_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+$")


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


def _extract_image_refs(values: Any) -> list[tuple[str, str]]:
    """Extracts `(path, image_ref)` from both structured `{registry?, repository, tag}` and string `image` keys."""
    refs: list[tuple[str, str]] = []

    def _walk(node: Any, trail: list[str]) -> None:
        if isinstance(node, dict):
            if "repository" in node and isinstance(node.get("repository"), str):
                registry = node.get("registry", "")
                repository = node.get("repository", "")
                tag = node.get("tag", "")
                prefix = f"{registry}/{repository}" if isinstance(registry, str) and registry else repository
                combined = f"{prefix}:{tag}" if isinstance(tag, str) and tag else prefix
                refs.append((".".join(trail), combined))
            for key in sorted(node.keys()):
                val = node[key]
                next_trail = trail + [str(key)]
                if key == "image" and isinstance(val, str) and val.strip():
                    refs.append((".".join(next_trail), val.strip()))
                elif key == "defaultImageRegistry" and isinstance(val, str) and val.strip():
                    refs.append((".".join(next_trail), val.strip()))
                else:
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


def audit_vcluster_values(values: dict[str, Any], compliance: dict[str, Any]) -> list[str]:
    """Audits rendered or baseline vCluster Helm values for W32 OSS-only and digest-pinning compliance."""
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
        if not isinstance(repo, str) or not repo.endswith("loft-sh/vcluster-oss"):
            violations.append(
                f"W32_VCLUSTER_IMAGE_REPO controlPlane.statefulSet.image.repository: "
                f"expected repository ending with `loft-sh/vcluster-oss`, found {repo!r}"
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
            if not isinstance(k8s_repo, str) or not k8s_repo.endswith("loft-sh/kubernetes"):
                violations.append(
                    f"W32_K8S_IMAGE_REPO controlPlane.distro.k8s.image.repository: "
                    f"expected repository ending with `loft-sh/kubernetes`, found {k8s_repo!r}"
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

    # 5. Scan every image reference in values for commercial/pro repos and mutable tags.
    for img_path, img_ref in _extract_image_refs(values):
        matched = _image_matches_forbidden(img_ref, forbidden_patterns)
        if matched is not None:
            violations.append(
                f"W32_FORBIDDEN_IMAGE {img_path}: image `{img_ref}` matches forbidden commercial pattern `{matched}`"
            )
        if not img_path.endswith("defaultImageRegistry") and not DIGEST_PIN_RE.search(img_ref):
            violations.append(
                f"W32_UNPINNED_IMAGE {img_path}: image `{img_ref}` must be pinned with `@sha256:<64-hex>`"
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
) -> list[str]:
    """Audits charts/pins/vcluster-ring-defaults.yaml for deps.txt parity, W32, and U18 integrity."""
    violations: list[str] = []
    deps_by_kind_name = {(e.kind, e.name): e for e in dep_entries}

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

    # 1. Chart pin parity.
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
    if not isinstance(archive_url, str) or not archive_url.startswith("https://") or chart_ver not in archive_url:
        violations.append(f"PIN_CHART_ARCHIVE_URL: invalid upstreamArchiveUrl {archive_url!r}")
    chart_entry = _check_dep_entry("chart", chart_name, chart_ver, "vclusterChart")
    if chart_entry is not None and chart.get("releaseDate") != chart_entry.release_date.isoformat():
        violations.append(
            f"PIN_CHART_DATE_MISMATCH: releaseDate `{chart.get('releaseDate')}` differs from deps.txt `{chart_entry.release_date.isoformat()}`"
        )

    # 2. Image pin parity (defaultRing.images and kubernetesCompatibilityMatrix.virtualKubernetesImages).
    def _audit_image_spec(spec: dict[str, Any], context: str) -> None:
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
        else:
            _check_dep_entry("image", deps_key, f"{tag}@{digest}", context)

    default_ring = pins.get("defaultRing", {})
    default_images = default_ring.get("images", {})
    for required_key in ("vcluster", "kubernetes", "coredns"):
        if required_key not in default_images or not isinstance(default_images[required_key], dict):
            violations.append(f"PIN_IMAGE_MISSING defaultRing.images.{required_key}")
    for img_key in sorted(default_images.keys()):
        if isinstance(default_images[img_key], dict):
            _audit_image_spec(default_images[img_key], f"defaultRing.images.{img_key}")

    # 3. Verify vclusterValuesDefaults matches defaultRing pins and passes W32.
    defaults_vals = pins.get("vclusterValuesDefaults", {})
    violations.extend(audit_vcluster_values(defaults_vals, compliance))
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
    if (not rw_enabled_exists or rw_enabled is not False) and isinstance(default_images.get("rewriteHosts"), dict):
        expected_rw_tag = f"{default_images['rewriteHosts']['tag']}@{default_images['rewriteHosts']['digest']}"
        _, val_rw_tag = _resolve_dotted(
            defaults_vals, "sync.toHost.pods.rewriteHosts.initContainer.image.tag"
        )
        if val_rw_tag != expected_rw_tag:
            violations.append(
                f"PIN_VALUES_MISMATCH sync.toHost.pods.rewriteHosts.initContainer.image.tag: "
                f"`{val_rw_tag}` != `{expected_rw_tag}`"
            )

    # 4. U18 Kubernetes compatibility matrix validation.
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
                _audit_image_spec(spec, f"kubernetesCompatibilityMatrix.virtualKubernetesImages.{minor}")
                up_rel = spec.get("upstreamRelease", "")
                if not isinstance(up_rel, str) or not up_rel.startswith("https://"):
                    violations.append(f"U18_UPSTREAM_RELEASE {minor}: must be an https:// URL")

    default_minor = default_ring.get("kubernetesMinor")
    if matrix.get("vclusterDefaultVirtualMinor") != default_minor:
        violations.append(
            f"U18_DEFAULT_MINOR_MISMATCH: `{matrix.get('vclusterDefaultVirtualMinor')}` != `{default_minor}`"
        )
    if default_minor in vk_images and isinstance(default_images.get("kubernetes"), dict):
        if vk_images[default_minor].get("ref") != default_images["kubernetes"].get("ref"):
            violations.append("U18_DEFAULT_IMAGE_MISMATCH: defaultRing.images.kubernetes differs from matrix default")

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
            if host_minor in row and row[host_minor] != "tested":
                violations.append(
                    f"U18_DIAGONAL_STATUS {host_minor}->{host_minor}: expected `tested`, found `{row[host_minor]}`"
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
        cls.compliance = cls.pins["ossCompliance"]

    def test_deps_ledger_passes_maintenance_gate_and_age_rule(self) -> None:
        self.assertEqual(
            self.dep_findings,
            [],
            f"deps.txt failed maintenance gate / >= 7-day rule: {[f.format() for f in self.dep_findings]}",
        )
        indexed = {(e.kind, e.name): e for e in self.dep_entries}
        required_deps = (
            ("chart", "vcluster"),
            ("image", "ghcr.io/loft-sh/vcluster-oss"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.36"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.35"),
            ("image", "ghcr.io/loft-sh/kubernetes:1.34"),
            ("image", "docker.io/coredns/coredns"),
            ("image", "mirror.gcr.io/library/alpine"),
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
        violations = audit_ring_pins(self.pins, self.dep_entries, self.today)
        self.assertEqual(violations, [], f"ring defaults audit failed: {violations}")

    def test_ring_defaults_is_w7_universal(self) -> None:
        findings = [
            f
            for f in CHECK_RULES.check_w7_universality(REPO_ROOT)
            if f.path.startswith("charts/pins/")
        ]
        self.assertEqual(findings, [], f"W7 violations in charts/pins/: {[f.format() for f in findings]}")

    def test_default_vcluster_values_passes_w32_audit(self) -> None:
        violations = audit_vcluster_values(self.pins["vclusterValuesDefaults"], self.compliance)
        self.assertEqual(violations, [], f"baseline vclusterValuesDefaults failed W32: {violations}")

        with self.subTest(case="rewriteHosts disabled without initContainer image passes"):
            mutated = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            mutated["sync"]["toHost"]["pods"]["rewriteHosts"] = {"enabled": False}
            self.assertEqual(audit_vcluster_values(mutated, self.compliance), [])

        with self.subTest(case="rewriteHosts omitted without initContainer image fails"):
            mutated = copy.deepcopy(self.pins["vclusterValuesDefaults"])
            del mutated["sync"]["toHost"]["pods"]["rewriteHosts"]
            violations = audit_vcluster_values(mutated, self.compliance)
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
        self.assertEqual(matrix["hostToVirtual"]["1.36"]["1.36"], "tested")
        self.assertEqual(matrix["hostToVirtual"]["1.35"]["1.35"], "tested")
        self.assertEqual(matrix["hostToVirtual"]["1.34"]["1.34"], "tested")
        self.assertFalse(matrix["upgradePolicy"]["downgradeAllowed"])

    def test_w32_rejects_planted_commercial_image_repos_and_unpinned_tags(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        digest = "sha256:" + "a" * 64
        cases: list[tuple[str, str, Any]] = [
            ("vcluster-pro repo", "controlPlane.statefulSet.image.repository", "loft-sh/vcluster-pro"),
            (
                "mirrored vcluster-pro repo",
                "controlPlane.statefulSet.image.repository",
                "mirror/ghcr.io/loft-sh/vcluster-pro",
            ),
            ("vcluster-pro-fips repo", "controlPlane.statefulSet.image.repository", "loft-sh/vcluster-pro-fips"),
            (
                "vcluster-enterprise repo",
                "controlPlane.statefulSet.image.repository",
                "loft-sh/vcluster-enterprise",
            ),
            ("kubernetes-fips repo", "controlPlane.distro.k8s.image.repository", "loft-sh/kubernetes-fips"),
            (
                "string image with pro repo",
                "controlPlane.coredns.deployment.image",
                f"ghcr.io/loft-sh/vcluster-pro:0.37.7@{digest}",
            ),
            ("unpinned vcluster tag", "controlPlane.statefulSet.image.tag", "0.37.7"),
            ("unpinned kubernetes tag", "controlPlane.distro.k8s.image.tag", "v1.36.6"),
            ("unpinned rewriteHosts tag", "sync.toHost.pods.rewriteHosts.initContainer.image.tag", "3.24.4"),
        ]
        for label, dotted_path, bad_value in cases:
            with self.subTest(fault=label):
                mutated = copy.deepcopy(base)
                _set_nested(mutated, dotted_path, bad_value)
                violations = audit_vcluster_values(mutated, self.compliance)
                self.assertTrue(violations, f"planted fault `{label}` was not rejected by W32 audit")

        with self.subTest(fault="missing controlPlane.statefulSet.image"):
            mutated = copy.deepcopy(base)
            del mutated["controlPlane"]["statefulSet"]["image"]
            violations = audit_vcluster_values(mutated, self.compliance)
            self.assertTrue(
                any("W32_VCLUSTER_IMAGE_MISSING" in v for v in violations),
                f"missing controlPlane.statefulSet.image was not rejected: {violations}",
            )

    def test_w32_rejects_planted_telemetry_and_boundary_regressions(self) -> None:
        base = self.pins["vclusterValuesDefaults"]
        cases: list[tuple[str, Any]] = [
            ("telemetry.enabled true", lambda d: _set_nested(d, "telemetry.enabled", True)),
            ("telemetry.enabled string false", lambda d: _set_nested(d, "telemetry.enabled", "false")),
            ("telemetry key missing", lambda d: d.pop("telemetry")),
            ("telemetry.enabled missing", lambda d: d["telemetry"].pop("enabled")),
            ("controlPlane.coredns.enabled true", lambda d: _set_nested(d, "controlPlane.coredns.enabled", True)),
            ("controlPlane.coredns.embedded true", lambda d: _set_nested(d, "controlPlane.coredns.embedded", True)),
            (
                "sync.toHost.networkPolicies.enabled true",
                lambda d: _set_nested(d, "sync.toHost.networkPolicies.enabled", True),
            ),
            (
                "networking.advanced.fallbackHostCluster true",
                lambda d: _set_nested(d, "networking.advanced.fallbackHostCluster", True),
            ),
        ]
        for label, mutate in cases:
            with self.subTest(fault=label):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                violations = audit_vcluster_values(mutated, self.compliance)
                self.assertTrue(violations, f"planted fault `{label}` was not rejected by W32 audit")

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
                violations = audit_vcluster_values(mutated, self.compliance)
                self.assertTrue(
                    any("W32_PRO_KEY" in v for v in violations),
                    f"planted pro key `{label}` did not produce W32_PRO_KEY violation: {violations}",
                )

    def test_ring_pins_audit_rejects_deps_drift_and_young_release(self) -> None:
        with self.subTest(fault="missing deps entry"):
            trimmed = [e for e in self.dep_entries if e.name != "docker.io/coredns/coredns"]
            violations = audit_ring_pins(self.pins, trimmed, self.today)
            self.assertTrue(any("PIN_DEPS_MISSING" in v for v in violations))

        with self.subTest(fault="digest mismatch"):
            mutated_pins = copy.deepcopy(self.pins)
            fake_digest = "sha256:" + "0" * 64
            mutated_pins["defaultRing"]["images"]["coredns"]["digest"] = fake_digest
            mutated_pins["defaultRing"]["images"]["coredns"]["ref"] = (
                f"docker.io/coredns/coredns:1.15.0@{fake_digest}"
            )
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today)
            self.assertTrue(any("PIN_DEPS_MISMATCH" in v for v in violations))

        with self.subTest(fault="chart version mismatch"):
            mutated_pins = copy.deepcopy(self.pins)
            mutated_pins["vclusterChart"]["version"] = "0.38.0"
            violations = audit_ring_pins(mutated_pins, self.dep_entries, self.today)
            self.assertTrue(any("PIN_DEPS_MISMATCH" in v for v in violations))

        with self.subTest(fault="release younger than 7 days"):
            # On 2026-11-16, vcluster 0.37.7 (released 2026-11-10) is only 6 days old.
            violations = audit_ring_pins(self.pins, self.dep_entries, date(2026, 11, 16))
            self.assertTrue(any("PIN_DEP_TOO_NEW" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
