#!/usr/bin/env python3
# Feature: WS0b
"""Deterministic repository rule checks enforced by `make pre-ci`."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tomllib
from typing import Any

import jsonschema
import yaml

REQUIRED_CLIPPY_DENY: tuple[str, ...] = (
    "unwrap_used",
    "expect_used",
    "panic",
    "todo",
    "unimplemented",
    "unreachable",
    "exit",
    "dbg_macro",
    "print_stdout",
    "print_stderr",
    "allow_attributes_without_reason",
)

VALID_DEP_KINDS: frozenset[str] = frozenset(
    {"toolchain", "tool", "action", "crate", "chart", "image"}
)

# Rejects copyleft, source-available (SSPL, BUSL, non-SPDX BSL-1.1, Elastic), and proprietary
# licences while keeping permissive Boost Software License (BSL-1.0) allowed.
FORBIDDEN_LICENSE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:A?GPL|LGPL|SSPL|BSL-1\.1|BUSL|ELASTIC|MPL|CDDL|EPL|PROPRIETARY|COMMERCIAL|SOURCE-AVAILABLE)(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# Legacy platform names prohibited outside fixtures/tests in addition to every fixtures/*/names.txt entry.
W7_LEGACY_FORBIDDEN_NAMES: tuple[str, ...] = (
    "bau-eu-central-1",
    "unternehmen",
    "pilot",
)
W7_EXEMPT_FIXTURE_DIRS: frozenset[str] = frozenset({"invalid"})
CHART_FEATURE_SUFFIXES: frozenset[str] = frozenset({".yaml", ".yml", ".tpl"})
APT_TOOL_DEP_MAP: dict[str, str] = {
    "python3-yaml": "pyyaml",
    "python3-jsonschema": "jsonschema",
    "rustup": "rustup",
}
# Build-host GNU compiler/make utilities (never bundled into product artifacts; not subject to permissive deps.txt gate).
APT_BUILD_HOST_EXEMPT_PKGS: frozenset[str] = frozenset({"build-essential", "make"})

EXACT_CARGO_SEMVER_RE = re.compile(
    r"^=[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
EXACT_CHART_SEMVER_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
HEX_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
MAKEFILE_DENY_VERSION_RE = re.compile(
    r"^(?:export\s+)?DENY_VERSION\s*[:?]?=\s*([^\s#]+)"
)
MAKEFILE_HELM_VERSION_RE = re.compile(
    r"^(?:export\s+)?HELM_VERSION\s*[:?]?=\s*([^\s#]+)"
)
SPEC_FEATURE_TABLE_HEADER_RE = re.compile(r"^\|\s*ID\s*\|\s*Package\s*\|")
SPEC_FEATURE_ROW_RE = re.compile(
    r"^\|\s*`?(WS(?:[0-9]+[a-z]?|-[A-Z]+-[0-9]+[a-z]?))`?\s*\|"
)
RUST_FEATURE_RE = re.compile(r"^//! Feature:\s*(.+?)\s*$")
SCRIPT_FEATURE_RE = re.compile(r"^#\s*Feature:\s*(.+?)\s*$")
HELM_INLINE_FEATURE_RE = re.compile(r"^\{\{-?\s*/\*\s*Feature:\s*(.+?)\s*\*/\s*-?\}\}$")
HELM_BLOCK_OPEN_RE = re.compile(r"^\{\{-?\s*/\*")
HELM_BLOCK_CLOSE_RE = re.compile(r"\*/\s*-?\}\}")
HELM_BLOCK_FEATURE_RE = re.compile(r"^\s*Feature:\s*(.+?)\s*$")
FEATURE_DESC_SPLIT_RE = re.compile(r"(?:\.\s+|\s+[-—]\s+|\s*\()")
STATUS_EXCEPTION_RE = re.compile(r"^exception:[A-Za-z0-9._-]+$")
DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"

SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "target", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
)

# Assembled without embedding literal banned tokens in this file.
_BRAND_TOKENS: tuple[str, ...] = tuple(
    "".join(parts)
    for parts in (
        ("cl", "aude"),
        ("chat", "gpt"),
        ("co", "pilot"),
        ("co", "dex"),
        ("gem", "ini"),
        ("anti", "gravity"),
        ("wind", "surf"),
        ("deep", "mind"),
        ("son", "net"),
        ("op", "us"),
    )
)
_ATTRIBUTION_ACTORS: tuple[str, ...] = _BRAND_TOKENS + tuple(
    "".join(parts)
    for parts in (
        ("anthro", "pic"),
        ("open", "ai"),
        ("cur", "sor"),
        ("a", "i"),
        ("l", "lm"),
    )
)
_VENDOR_DOMAINS: tuple[str, ...] = tuple(
    "".join(parts)
    for parts in (
        ("cl", "aude.ai"),
        ("cl", "aude.com"),
        ("anthro", "pic.com"),
        ("open", "ai.com"),
    )
)

# Matches developer home paths while permitting distroless container `/home/nonroot`.
HOME_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:"
    + "Us"
    + r"ers/|"
    + "ho"
    + r"me/(?!nonroot(?:/|$|[^A-Za-z0-9._-])))[A-Za-z0-9._-]+|"
    + r"[A-Za-z]:\\"
    + "Us"
    + r"ers\\[A-Za-z0-9._-]+"
)
AWS_ACCOUNT_RE = re.compile(
    r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:|"
    r"\b\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com\b"
)
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
ASN1_UTCTIME_RE = re.compile(r"(?<![0-9A-Za-z])\d{12}Z(?![0-9A-Za-z])")
BARE_12_DIGIT_RE = re.compile(r"(?<![0-9a-fA-F.])\d{12}(?![0-9a-fA-F])")
DASHED_12_DIGIT_RE = re.compile(r"(?<![0-9a-fA-F-])\d{4}-\d{4}-\d{4}(?![0-9a-fA-F-])")
GIB_BYTES = 1024**3
SECRET_LITERAL_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?" + "PRIVATE" + r" KEY-----|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b"
)
CO_AUTHOR_AI_RE = re.compile(
    r"co-authored-by:.*\b(?:"
    + "|".join(re.escape(tok) for tok in _ATTRIBUTION_ACTORS + _VENDOR_DOMAINS)
    + r"|bot)\b",
    re.IGNORECASE,
)
ATTRIBUTION_PHRASE_RE = re.compile(
    r"\b(?:generated|written|authored|created|built|assisted|powered)\s+(?:with|by)\s+"
    r"(?:an?\s+)?(?:"
    + "|".join(re.escape(tok) for tok in _ATTRIBUTION_ACTORS)
    + r")\b",
    re.IGNORECASE,
)
BRAND_STANDALONE_RE = re.compile(
    r"\b(?:"
    + "|".join(re.escape(tok) for tok in _BRAND_TOKENS + _VENDOR_DOMAINS)
    + r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str

    def format(self) -> str:
        return f"{self.code} {self.path}: {self.message}"


@dataclass(frozen=True)
class DepEntry:
    kind: str
    name: str
    pin: str
    release_date: date
    stars: int
    maintainers: str
    license: str
    status: str
    source: str
    line_no: int


def load_toml(path: Path) -> dict[str, Any]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("TOML root must be a table")
    return data


def relpath(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def iter_files(base: Path) -> list[Path]:
    if not base.exists():
        return []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        cur = Path(dirpath)
        for name in sorted(filenames):
            path = cur / name
            if path.is_symlink() or not path.is_file():
                continue
            found.append(path)
    return found


def read_text_if_utf8(path: Path) -> str | None:
    raw = path.read_bytes()
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _split_top_level_or(expr: str) -> list[str]:
    """Splits an SPDX licence expression on top-level `OR` operators."""
    branches: list[str] = []
    depth = 0
    start = 0
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and expr[i : i + 4] == " OR ":
            branches.append(expr[start:i].strip())
            i += 4
            start = i
            continue
        i += 1
    branches.append(expr[start:].strip())
    return [b for b in branches if b]


def license_is_forbidden(expr: str) -> bool:
    """Returns True if no top-level SPDX OR branch satisfies the permissive licence policy."""
    branches = _split_top_level_or(expr)
    if not branches:
        return True
    return all(FORBIDDEN_LICENSE_RE.search(branch) is not None for branch in branches)


def declared_feature_ids(root: Path) -> frozenset[str]:
    """Reads declared Feature IDs dynamically from SPEC.md's feature table."""
    spec_path = root / "SPEC.md"
    if not spec_path.exists():
        return frozenset()
    spec_ids: set[str] = set()
    in_feature_table = False
    for line in spec_path.read_text(encoding="utf-8").splitlines():
        if SPEC_FEATURE_TABLE_HEADER_RE.match(line):
            in_feature_table = True
            continue
        if in_feature_table:
            if not line.startswith("|"):
                in_feature_table = False
                continue
            match = SPEC_FEATURE_ROW_RE.match(line)
            if match:
                spec_ids.add(match.group(1))
    return frozenset(spec_ids)


def _split_feature_header_ids(raw: str) -> list[str]:
    ids: list[str] = []
    head = FEATURE_DESC_SPLIT_RE.split(raw, maxsplit=1)[0].rstrip(".")
    for item in head.split(","):
        cleaned = item.strip()
        if cleaned:
            ids.append(cleaned)
    return ids


def _extract_feature_ids(text: str, pattern: re.Pattern[str]) -> list[str]:
    ids: list[str] = []
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            ids.extend(_split_feature_header_ids(match.group(1)))
    return ids


def _extract_chart_feature_ids(text: str) -> list[str]:
    """Extracts Feature IDs from YAML `# Feature:` or Helm `{{/* ... */}}` comments."""
    ids: list[str] = []
    in_helm_comment = False
    for line in text.splitlines():
        if not in_helm_comment:
            yaml_match = SCRIPT_FEATURE_RE.match(line)
            if yaml_match:
                ids.extend(_split_feature_header_ids(yaml_match.group(1)))
                continue
            inline_match = HELM_INLINE_FEATURE_RE.match(line.strip())
            if inline_match:
                ids.extend(_split_feature_header_ids(inline_match.group(1)))
                continue
            stripped = line.strip()
            if HELM_BLOCK_OPEN_RE.match(stripped) and not HELM_BLOCK_CLOSE_RE.search(stripped):
                in_helm_comment = True
                continue
        else:
            close_match = HELM_BLOCK_CLOSE_RE.search(line)
            segment = line[: close_match.start()] if close_match else line
            block_match = HELM_BLOCK_FEATURE_RE.match(segment)
            if block_match:
                ids.extend(_split_feature_header_ids(block_match.group(1)))
            if close_match:
                in_helm_comment = False
    return ids


def _validate_file_feature_ids(
    root: Path,
    path: Path,
    ids: list[str],
    known: frozenset[str],
    missing_hint: str,
    findings: list[Finding],
) -> None:
    rel = relpath(root, path)
    if not ids:
        findings.append(Finding("FEATURE_ID_MISSING", rel, missing_hint))
        return
    for fid in ids:
        if fid not in known:
            findings.append(Finding("FEATURE_ID_UNKNOWN", rel, f"undeclared Feature ID `{fid}`"))


def check_feature_ids(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    known = declared_feature_ids(root)
    if not known:
        findings.append(
            Finding(
                "SPEC_FEATURE_TABLE_MISSING",
                "SPEC.md",
                "missing SPEC.md feature ID table (`| ID | Package | ...`)",
            )
        )
        return findings

    rust_files: list[Path] = []
    top_build_rs = root / "controller" / "build.rs"
    if top_build_rs.is_file() and not top_build_rs.is_symlink():
        rust_files.append(top_build_rs)
    crates_dir = root / "controller" / "crates"
    if crates_dir.exists():
        for crate_dir in sorted(p for p in crates_dir.iterdir() if p.is_dir()):
            build_rs = crate_dir / "build.rs"
            if build_rs.is_file() and not build_rs.is_symlink():
                rust_files.append(build_rs)
            for sub_name in ("src", "tests"):
                for rs_file in iter_files(crate_dir / sub_name):
                    if rs_file.suffix == ".rs":
                        rust_files.append(rs_file)

    for rs_file in sorted(set(rust_files)):
        text = rs_file.read_text(encoding="utf-8")
        ids = _extract_feature_ids(text, RUST_FEATURE_RE)
        _validate_file_feature_ids(
            root,
            rs_file,
            ids,
            known,
            "missing `//! Feature: WS...` declaration",
            findings,
        )

    charts_dir = root / "charts"
    for chart_file in iter_files(charts_dir):
        if chart_file.suffix not in CHART_FEATURE_SUFFIXES:
            continue
        text = read_text_if_utf8(chart_file)
        if text is None:
            continue
        ids = _extract_chart_feature_ids(text)
        _validate_file_feature_ids(
            root,
            chart_file,
            ids,
            known,
            "missing `# Feature: WS...` or `{{/* Feature: WS... */}}` declaration",
            findings,
        )

    for script_root_name in ("tools", "charts", "harness", "schemas"):
        script_root = root / script_root_name
        for script_file in iter_files(script_root):
            if script_file.suffix not in {".py", ".sh"}:
                continue
            text = script_file.read_text(encoding="utf-8")
            ids = _extract_feature_ids(text, SCRIPT_FEATURE_RE)
            _validate_file_feature_ids(
                root,
                script_file,
                ids,
                known,
                "missing `# Feature: WS...` declaration",
                findings,
            )

    return findings


def _is_w7_exempt_test_path(root: Path, path: Path) -> bool:
    rel = path.relative_to(root).parts
    if len(rel) >= 2 and rel[0] == "charts":
        if rel[1] == "tests":
            return True
        if len(rel) >= 3 and rel[2] in {"tests", "ci"}:
            return True
    if len(rel) >= 4 and rel[0] == "controller" and rel[1] == "crates":
        if rel[3] == "tests":
            return True
    return False


def _expected_fixture_names(root: Path, fixture_dir: Path) -> tuple[set[str], list[Finding]]:
    """Collects installation, factory, Stream, and tombstone names declared inside a fixture tree."""
    expected: set[str] = set()
    parse_findings: list[Finding] = []
    for inst_path in sorted(fixture_dir.rglob("installation.yaml")):
        if not inst_path.is_file() or inst_path.is_symlink():
            continue
        try:
            doc = yaml.safe_load(inst_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            parse_findings.append(
                Finding(
                    "W7_FIXTURE_YAML_INVALID",
                    relpath(root, inst_path),
                    f"failed to parse fixture YAML: {exc}",
                )
            )
            continue
        if isinstance(doc, dict) and isinstance(doc.get("installation"), dict):
            inst = doc["installation"]
            for key in ("name", "factory"):
                val = inst.get(key)
                if isinstance(val, str) and val.strip():
                    expected.add(val.strip())
    for streams_dir in sorted(fixture_dir.rglob("streams")):
        if not streams_dir.is_dir() or streams_dir.is_symlink():
            continue
        for stream_file in sorted(streams_dir.glob("*.yaml")):
            if stream_file.is_file() and not stream_file.is_symlink():
                expected.add(stream_file.stem)
    for tomb_path in sorted(fixture_dir.rglob("tombstones.yaml")):
        if not tomb_path.is_file() or tomb_path.is_symlink():
            continue
        try:
            doc = yaml.safe_load(tomb_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            parse_findings.append(
                Finding(
                    "W7_FIXTURE_YAML_INVALID",
                    relpath(root, tomb_path),
                    f"failed to parse fixture YAML: {exc}",
                )
            )
            continue
        if isinstance(doc, dict) and isinstance(doc.get("tombstones"), list):
            for item in doc["tombstones"]:
                if isinstance(item, str) and item.strip():
                    expected.add(item.strip())
    return expected, parse_findings


def load_w7_forbidden_names(root: Path) -> tuple[frozenset[str], list[Finding]]:
    """Loads forbidden installation/Factory/Stream names from every fixtures/*/names.txt."""
    findings: list[Finding] = []
    names: set[str] = set(W7_LEGACY_FORBIDDEN_NAMES)
    fixtures_dir = root / "fixtures"
    if fixtures_dir.is_dir():
        for entry in sorted(fixtures_dir.iterdir()):
            if (
                not entry.is_dir()
                or entry.is_symlink()
                or entry.name in SKIP_DIRS
                or entry.name in W7_EXEMPT_FIXTURE_DIRS
                or entry.name.startswith(".")
            ):
                continue
            names_file = entry / "names.txt"
            if not names_file.is_file() or names_file.is_symlink():
                findings.append(
                    Finding(
                        "W7_NAMES_FILE_MISSING",
                        relpath(root, names_file),
                        f"fixture directory `fixtures/{entry.name}` must provide a `names.txt` list for W7 checks",
                    )
                )
                continue
            file_names: list[str] = []
            for raw_line in names_file.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                file_names.append(line)
            if not file_names:
                findings.append(
                    Finding(
                        "W7_NAMES_FILE_EMPTY",
                        relpath(root, names_file),
                        f"`{relpath(root, names_file)}` must list at least one fixture name",
                    )
                )
                continue
            listed_lower = {n.lower() for n in file_names}
            expected, parse_findings = _expected_fixture_names(root, entry)
            findings.extend(parse_findings)
            missing_declared = sorted(n for n in expected if n.lower() not in listed_lower)
            if missing_declared:
                findings.append(
                    Finding(
                        "W7_NAMES_FILE_INCOMPLETE",
                        relpath(root, names_file),
                        f"`{relpath(root, names_file)}` is missing fixture names: {', '.join(missing_declared)}",
                    )
                )
            names.update(file_names)
    return frozenset(names), findings


def build_w7_forbidden_regex(names: frozenset[str]) -> re.Pattern[str]:
    ordered = sorted(names, key=lambda s: (-len(s), s))
    return re.compile(
        r"(?<![a-z0-9])(?:" + "|".join(re.escape(name) for name in ordered) + r")(?![a-z0-9])",
        re.IGNORECASE,
    )


def check_w7_universality(root: Path) -> list[Finding]:
    names, findings = load_w7_forbidden_names(root)
    if not names:
        return findings
    forbidden_re = build_w7_forbidden_regex(names)
    for sub in (
        root / "charts",
        root / "controller" / "crates",
        root / "harness" / "matrix",
        root / "harness" / "runner",
    ):
        for path in iter_files(sub):
            if _is_w7_exempt_test_path(root, path):
                continue
            text = read_text_if_utf8(path)
            if text is None:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                match = forbidden_re.search(line)
                if match:
                    findings.append(
                        Finding(
                            "W7_FORBIDDEN_NAME",
                            f"{relpath(root, path)}:{line_no}",
                            f"hardcoded installation/Factory/Stream name `{match.group(0)}` violates W7",
                        )
                    )
    return findings


def parse_deps_ledger(
    root: Path, today: date
) -> tuple[list[DepEntry], list[Finding]]:
    findings: list[Finding] = []
    entries: list[DepEntry] = []
    deps_path = root / "deps.txt"
    if not deps_path.exists():
        findings.append(Finding("DEPS_MISSING", "deps.txt", "missing deps.txt ledger"))
        return entries, findings

    seen: set[tuple[str, str]] = set()
    for line_no, raw_line in enumerate(
        deps_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 9:
            findings.append(
                Finding(
                    "DEPS_FORMAT",
                    f"deps.txt:{line_no}",
                    f"expected 9 pipe-separated columns, found {len(parts)}",
                )
            )
            continue
        (
            kind,
            name,
            pin,
            release_str,
            stars_str,
            maintainers,
            license_str,
            status,
            source,
        ) = parts
        loc = f"deps.txt:{line_no}"
        if kind not in VALID_DEP_KINDS:
            findings.append(Finding("DEPS_KIND", loc, f"invalid kind `{kind}`"))
        if not name or not pin or not maintainers:
            findings.append(
                Finding("DEPS_EMPTY_FIELD", loc, "name, pin, and maintainers must be non-empty")
            )
        if (kind, name) in seen:
            findings.append(
                Finding("DEPS_DUPLICATE", loc, f"duplicate entry ({kind}, {name})")
            )
        seen.add((kind, name))

        try:
            rel_date = date.fromisoformat(release_str)
        except ValueError:
            findings.append(
                Finding("DEPS_DATE", loc, f"invalid ISO release_date `{release_str}`")
            )
            rel_date = date(1970, 1, 1)
        else:
            if rel_date > today:
                findings.append(
                    Finding(
                        "DEPS_DATE_FUTURE",
                        loc,
                        f"release_date {release_str} is in the future relative to {today.isoformat()}",
                    )
                )
            elif today - rel_date < timedelta(days=7):
                findings.append(
                    Finding(
                        "DEP_TOO_NEW",
                        loc,
                        f"release_date {release_str} is younger than 7 days relative to {today.isoformat()}",
                    )
                )

        try:
            stars = int(stars_str)
            if stars < 0:
                raise ValueError("negative stars")
        except ValueError:
            findings.append(
                Finding("DEPS_STARS", loc, f"stars `{stars_str}` must be a non-negative integer")
            )
            stars = 0

        if status != "pass" and not STATUS_EXCEPTION_RE.match(status):
            findings.append(
                Finding(
                    "DEPS_STATUS",
                    loc,
                    f"status `{status}` must be `pass` or `exception:<ref>`",
                )
            )
        elif status == "pass" and stars < 1000:
            findings.append(
                Finding(
                    "DEPS_LOW_STARS",
                    loc,
                    f"`{name}` has {stars} stars (< 1000) without an explicit `exception:<ref>` status",
                )
            )

        if license_is_forbidden(license_str):
            findings.append(
                Finding(
                    "DEPS_FORBIDDEN_LICENSE",
                    loc,
                    f"forbidden licence `{license_str}` for `{name}`",
                )
            )

        if not source.startswith("https://"):
            findings.append(
                Finding(
                    "DEPS_SOURCE",
                    loc,
                    f"source `{source}` must be an https:// URL",
                )
            )

        entries.append(
            DepEntry(
                kind=kind,
                name=name,
                pin=pin,
                release_date=rel_date,
                stars=stars,
                maintainers=maintainers,
                license=license_str,
                status=status,
                source=source,
                line_no=line_no,
            )
        )

    return entries, findings


def _lint_is_level(val: Any, expected: str) -> bool:
    if isinstance(val, str):
        return val == expected
    if isinstance(val, dict):
        return val.get("level") == expected
    return False


def _validate_dependency_table(
    table: dict[str, Any],
    manifest_rel: str,
    crate_deps_by_name: dict[str, DepEntry],
    banned_crates: frozenset[str],
    workspace_dep_names: set[str] | None,
    findings: list[Finding],
) -> None:
    for dep_key, spec in sorted(table.items()):
        pkg_name = dep_key
        if isinstance(spec, dict) and isinstance(spec.get("package"), str):
            pkg_name = spec["package"]

        if pkg_name.lower() in banned_crates or dep_key.lower() in banned_crates:
            findings.append(
                Finding(
                    "DEP_MODEL_CLIENT",
                    manifest_rel,
                    f"model/LLM client crate `{pkg_name}` is banned in deny.toml",
                )
            )
            continue

        if isinstance(spec, dict) and spec.get("workspace") is True:
            if workspace_dep_names is not None and dep_key not in workspace_dep_names:
                findings.append(
                    Finding(
                        "DEP_WORKSPACE_MISSING",
                        manifest_rel,
                        f"dependency `{dep_key}` references workspace=true but is not declared in [workspace.dependencies]",
                    )
                )
            continue

        if isinstance(spec, dict) and "path" in spec:
            version_val = spec.get("version")
            if isinstance(version_val, str) and not EXACT_CARGO_SEMVER_RE.match(version_val):
                findings.append(
                    Finding(
                        "DEP_NOT_PINNED",
                        manifest_rel,
                        f"path dependency `{pkg_name}` version `{version_val}` must use exact `=` pinning",
                    )
                )
            continue

        if isinstance(spec, dict) and "git" in spec:
            rev = spec.get("rev")
            if not isinstance(rev, str) or not HEX_SHA40_RE.match(rev):
                findings.append(
                    Finding(
                        "DEP_NOT_PINNED",
                        manifest_rel,
                        f"git dependency `{pkg_name}` must pin a 40-hex `rev`",
                    )
                )
                continue
            entry = crate_deps_by_name.get(pkg_name)
            if entry is None:
                findings.append(
                    Finding(
                        "DEP_UNLISTED",
                        manifest_rel,
                        f"external crate `{pkg_name}` is missing a `crate` entry in deps.txt",
                    )
                )
            elif entry.pin != rev:
                findings.append(
                    Finding(
                        "DEP_PIN_MISMATCH",
                        manifest_rel,
                        f"crate `{pkg_name}` rev `{rev}` differs from deps.txt pin `{entry.pin}`",
                    )
                )
            continue

        version: Any = spec if isinstance(spec, str) else (
            spec.get("version") if isinstance(spec, dict) else None
        )
        if not isinstance(version, str) or not EXACT_CARGO_SEMVER_RE.match(version):
            findings.append(
                Finding(
                    "DEP_NOT_PINNED",
                    manifest_rel,
                    f"dependency `{pkg_name}` version `{version}` must use exact `=MAJOR.MINOR.PATCH` pinning",
                )
            )
            continue

        pinned_ver = version[1:]
        entry = crate_deps_by_name.get(pkg_name)
        if entry is None:
            findings.append(
                Finding(
                    "DEP_UNLISTED",
                    manifest_rel,
                    f"external crate `{pkg_name}` ({version}) is missing a `crate` entry in deps.txt",
                )
            )
        elif entry.pin != pinned_ver:
            findings.append(
                Finding(
                    "DEP_PIN_MISMATCH",
                    manifest_rel,
                    f"crate `{pkg_name}` pinned to `{pinned_ver}` differs from deps.txt pin `{entry.pin}`",
                )
            )


def check_deny_config(root: Path) -> tuple[frozenset[str], list[Finding]]:
    findings: list[Finding] = []
    banned_crates: set[str] = set()
    deny_path = root / "deny.toml"
    if not deny_path.exists():
        findings.append(Finding("DENY_MISSING", "deny.toml", "missing deny.toml"))
        return frozenset(), findings
    try:
        cfg = load_toml(deny_path)
    except Exception as exc:  # noqa: BLE001
        findings.append(Finding("TOML_INVALID", "deny.toml", f"failed to parse TOML: {exc}"))
        return frozenset(), findings

    adv = cfg.get("advisories", {})
    if not isinstance(adv, dict) or adv.get("yanked") != "deny":
        findings.append(
            Finding("DENY_POLICY", "deny.toml", '[advisories] must set yanked = "deny"')
        )
    if not isinstance(adv, dict) or adv.get("unmaintained") != "all":
        findings.append(
            Finding("DENY_POLICY", "deny.toml", '[advisories] must set unmaintained = "all"')
        )

    licenses = cfg.get("licenses", {})
    allow = licenses.get("allow") if isinstance(licenses, dict) else None
    if not isinstance(allow, list) or not allow:
        findings.append(
            Finding("DENY_POLICY", "deny.toml", "[licenses] must declare a non-empty allow list")
        )
    else:
        for lic in allow:
            if not isinstance(lic, str) or license_is_forbidden(lic):
                findings.append(
                    Finding(
                        "DENY_FORBIDDEN_LICENSE",
                        "deny.toml",
                        f"forbidden licence `{lic}` in [licenses].allow",
                    )
                )

    bans = cfg.get("bans", {})
    if not isinstance(bans, dict) or bans.get("wildcards") != "deny":
        findings.append(
            Finding("DENY_POLICY", "deny.toml", '[bans] must set wildcards = "deny"')
        )
    if isinstance(bans, dict) and isinstance(bans.get("deny"), list):
        for item in bans["deny"]:
            if isinstance(item, str):
                banned_crates.add(item.lower())
            elif isinstance(item, dict) and isinstance(item.get("crate"), str):
                banned_crates.add(item["crate"].lower())

    sources = cfg.get("sources", {})
    if not isinstance(sources, dict) or sources.get("unknown-registry") != "deny":
        findings.append(
            Finding("DENY_POLICY", "deny.toml", '[sources] must set unknown-registry = "deny"')
        )
    if not isinstance(sources, dict) or sources.get("unknown-git") != "deny":
        findings.append(
            Finding("DENY_POLICY", "deny.toml", '[sources] must set unknown-git = "deny"')
        )

    return frozenset(banned_crates), findings


def check_rust_workspace(
    root: Path,
    dep_entries: list[DepEntry],
    banned_crates: frozenset[str],
) -> list[Finding]:
    findings: list[Finding] = []
    crate_deps_by_name = {e.name: e for e in dep_entries if e.kind == "crate"}
    toolchain_by_name = {e.name: e for e in dep_entries if e.kind == "toolchain"}

    toolchain_path = root / "rust-toolchain.toml"
    if not toolchain_path.exists():
        findings.append(
            Finding("TOOLCHAIN_MISSING", "rust-toolchain.toml", "missing rust-toolchain.toml")
        )
    else:
        try:
            tc = load_toml(toolchain_path)
            channel = tc.get("toolchain", {}).get("channel")
            if not isinstance(channel, str) or not channel:
                findings.append(
                    Finding("TOOLCHAIN_CHANNEL", "rust-toolchain.toml", "missing [toolchain].channel")
                )
            else:
                rust_entry = toolchain_by_name.get("rust")
                if rust_entry is None:
                    findings.append(
                        Finding("DEP_UNLISTED", "deps.txt", "missing `toolchain | rust` entry in deps.txt")
                    )
                elif rust_entry.pin != channel:
                    findings.append(
                        Finding(
                            "TOOLCHAIN_PIN_MISMATCH",
                            "rust-toolchain.toml",
                            f"channel `{channel}` differs from deps.txt rust pin `{rust_entry.pin}`",
                        )
                    )
        except Exception as exc:  # noqa: BLE001
            findings.append(
                Finding("TOML_INVALID", "rust-toolchain.toml", f"failed to parse TOML: {exc}")
            )

    ws_manifest_path = root / "controller" / "Cargo.toml"
    if not ws_manifest_path.exists():
        findings.append(
            Finding("WORKSPACE_MISSING", "controller/Cargo.toml", "missing controller/Cargo.toml")
        )
        return findings

    try:
        ws_manifest = load_toml(ws_manifest_path)
    except Exception as exc:  # noqa: BLE001
        findings.append(
            Finding("TOML_INVALID", "controller/Cargo.toml", f"failed to parse TOML: {exc}")
        )
        return findings

    ws_table = ws_manifest.get("workspace", {})
    ws_pkg = ws_table.get("package", {}) if isinstance(ws_table, dict) else {}
    if not isinstance(ws_pkg, dict) or ws_pkg.get("edition") != "2024":
        findings.append(
            Finding(
                "RUST_EDITION_POLICY",
                "controller/Cargo.toml",
                '[workspace.package] must set edition = "2024"',
            )
        )
    ws_lints = ws_table.get("lints", {}) if isinstance(ws_table, dict) else {}
    rust_lints = ws_lints.get("rust", {}) if isinstance(ws_lints, dict) else {}
    clippy_lints = ws_lints.get("clippy", {}) if isinstance(ws_lints, dict) else {}

    if not _lint_is_level(rust_lints.get("unsafe_code"), "forbid"):
        findings.append(
            Finding(
                "RUST_LINT_POLICY",
                "controller/Cargo.toml",
                '[workspace.lints.rust] must set unsafe_code = "forbid"',
            )
        )
    for lint in REQUIRED_CLIPPY_DENY:
        if not _lint_is_level(clippy_lints.get(lint), "deny"):
            findings.append(
                Finding(
                    "RUST_LINT_POLICY",
                    "controller/Cargo.toml",
                    f"[workspace.lints.clippy] must deny `{lint}`",
                )
            )

    release_profile = ws_manifest.get("profile", {}).get("release", {})
    if not isinstance(release_profile, dict) or release_profile.get("overflow-checks") is not True:
        findings.append(
            Finding(
                "RUST_RELEASE_POLICY",
                "controller/Cargo.toml",
                "[profile.release] must set overflow-checks = true",
            )
        )

    ws_deps = ws_table.get("dependencies", {}) if isinstance(ws_table, dict) else {}
    ws_dep_names: set[str] = set()
    if isinstance(ws_deps, dict):
        ws_dep_names = set(ws_deps.keys())
        _validate_dependency_table(
            ws_deps, "controller/Cargo.toml", crate_deps_by_name, banned_crates, None, findings
        )

    clippy_cfg = root / "controller" / "clippy.toml"
    if not clippy_cfg.exists():
        findings.append(
            Finding("CLIPPY_CFG_MISSING", "controller/clippy.toml", "missing controller/clippy.toml")
        )

    lockfile = root / "controller" / "Cargo.lock"
    if not lockfile.exists():
        findings.append(
            Finding(
                "CARGO_LOCK_MISSING",
                "controller/Cargo.lock",
                "missing controller/Cargo.lock required for --locked builds",
            )
        )

    makefile_path = root / "Makefile"
    if makefile_path.exists():
        tools_by_name = {e.name: e for e in dep_entries if e.kind == "tool"}
        checked_deny = False
        checked_helm = False
        for line in makefile_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not checked_deny:
                m = MAKEFILE_DENY_VERSION_RE.match(stripped)
                if m:
                    checked_deny = True
                    mk_deny_ver = m.group(1)
                    deny_entry = tools_by_name.get("cargo-deny")
                    if deny_entry is None:
                        findings.append(
                            Finding(
                                "DEP_UNLISTED",
                                "deps.txt",
                                "missing `tool | cargo-deny` entry in deps.txt",
                            )
                        )
                    elif deny_entry.pin != mk_deny_ver:
                        findings.append(
                            Finding(
                                "DEP_PIN_MISMATCH",
                                "Makefile",
                                f"DENY_VERSION `{mk_deny_ver}` differs from deps.txt cargo-deny pin `{deny_entry.pin}`",
                            )
                        )
            if not checked_helm:
                mh = MAKEFILE_HELM_VERSION_RE.match(stripped)
                if mh:
                    checked_helm = True
                    mk_helm_ver = mh.group(1)
                    helm_entry = tools_by_name.get("helm")
                    if helm_entry is None:
                        findings.append(
                            Finding(
                                "DEP_UNLISTED",
                                "deps.txt",
                                "missing `tool | helm` entry in deps.txt",
                            )
                        )
                    elif helm_entry.pin != mk_helm_ver:
                        findings.append(
                            Finding(
                                "DEP_PIN_MISMATCH",
                                "Makefile",
                                f"HELM_VERSION `{mk_helm_ver}` differs from deps.txt helm pin `{helm_entry.pin}`",
                            )
                        )
            if checked_deny and checked_helm:
                break

    crates_dir = root / "controller" / "crates"
    if crates_dir.exists():
        for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            m_rel = relpath(root, crate_manifest)
            try:
                manifest = load_toml(crate_manifest)
            except Exception as exc:  # noqa: BLE001
                findings.append(Finding("TOML_INVALID", m_rel, f"failed to parse TOML: {exc}"))
                continue
            lints = manifest.get("lints", {})
            if not isinstance(lints, dict) or lints.get("workspace") is not True:
                findings.append(
                    Finding(
                        "RUST_LINT_INHERIT",
                        m_rel,
                        "member crate must inherit workspace lints via `[lints] workspace = true`",
                    )
                )
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                table = manifest.get(section)
                if isinstance(table, dict):
                    _validate_dependency_table(
                        table, m_rel, crate_deps_by_name, banned_crates, ws_dep_names, findings
                    )
            targets = manifest.get("target")
            if isinstance(targets, dict):
                for cfg_table in targets.values():
                    if not isinstance(cfg_table, dict):
                        continue
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        table = cfg_table.get(section)
                        if isinstance(table, dict):
                            _validate_dependency_table(
                                table,
                                m_rel,
                                crate_deps_by_name,
                                banned_crates,
                                ws_dep_names,
                                findings,
                            )

    return findings


def check_charts(root: Path, dep_entries: list[DepEntry]) -> list[Finding]:
    findings: list[Finding] = []
    charts_dir = root / "charts"
    if not charts_dir.exists():
        return findings
    chart_deps_by_name = {e.name: e for e in dep_entries if e.kind == "chart"}

    for chart_yaml in sorted(charts_dir.glob("*/Chart.yaml")):
        c_rel = relpath(root, chart_yaml)
        try:
            doc = yaml.safe_load(chart_yaml.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            findings.append(Finding("CHART_YAML_INVALID", c_rel, f"invalid YAML: {exc}"))
            continue
        if not isinstance(doc, dict):
            findings.append(Finding("CHART_YAML_INVALID", c_rel, "Chart.yaml must be a YAML map"))
            continue
        deps = doc.get("dependencies", [])
        if not isinstance(deps, list):
            continue
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            name = dep.get("name")
            version = dep.get("version")
            repo = dep.get("repository", "")
            if isinstance(repo, str) and repo.startswith("file://"):
                continue
            if not isinstance(name, str) or not name:
                continue
            if not isinstance(version, str) or not EXACT_CHART_SEMVER_RE.match(version):
                findings.append(
                    Finding(
                        "DEP_NOT_PINNED",
                        c_rel,
                        f"chart dependency `{name}` version `{version}` must be an exact semver pin",
                    )
                )
                continue
            entry = chart_deps_by_name.get(name)
            if entry is None:
                findings.append(
                    Finding(
                        "DEP_UNLISTED",
                        c_rel,
                        f"external chart `{name}` ({version}) is missing a `chart` entry in deps.txt",
                    )
                )
            elif entry.pin != version:
                findings.append(
                    Finding(
                        "DEP_PIN_MISMATCH",
                        c_rel,
                        f"chart `{name}` pinned to `{version}` differs from deps.txt pin `{entry.pin}`",
                    )
                )
    return findings


def _check_workflow_uses(
    uses: Any,
    w_rel: str,
    actions_by_name: dict[str, DepEntry],
    findings: list[Finding],
) -> None:
    if not isinstance(uses, str):
        return
    if uses.startswith("./"):
        return
    if uses.startswith("docker://"):
        if not DOCKER_DIGEST_RE.search(uses):
            findings.append(
                Finding(
                    "WORKFLOW_ACTION_UNPINNED",
                    w_rel,
                    f"docker action `{uses}` must be pinned by `@sha256:<64-hex>` digest",
                )
            )
        return
    if "@" not in uses:
        findings.append(
            Finding(
                "WORKFLOW_ACTION_UNPINNED",
                w_rel,
                f"action `{uses}` must be pinned to a 40-hex commit SHA",
            )
        )
        return
    action_name, ref = uses.rsplit("@", 1)
    if not HEX_SHA40_RE.match(ref):
        findings.append(
            Finding(
                "WORKFLOW_ACTION_UNPINNED",
                w_rel,
                f"action `{uses}` must use a 40-hex commit SHA, not `{ref}`",
            )
        )
        return
    entry = actions_by_name.get(action_name)
    if entry is None:
        findings.append(
            Finding(
                "DEP_UNLISTED",
                w_rel,
                f"workflow action `{action_name}` is missing an `action` entry in deps.txt",
            )
        )
    elif entry.pin != ref:
        findings.append(
            Finding(
                "DEP_PIN_MISMATCH",
                w_rel,
                f"action `{action_name}` SHA `{ref}` differs from deps.txt pin `{entry.pin}`",
            )
        )


def _check_workflow_run_apt(
    run_script: Any,
    w_rel: str,
    tools_by_name: dict[str, DepEntry],
    findings: list[Finding],
) -> None:
    if not isinstance(run_script, str):
        return
    joined = re.sub(r"\\\r?\n", " ", run_script)
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            tokens = line.split()
        idx = 0
        n = len(tokens)
        while idx < n:
            tok = tokens[idx]
            if tok in {"apt", "apt-get"} and idx + 1 < n:
                j = idx + 1
                apt_value_flags = {
                    "-o",
                    "--option",
                    "-t",
                    "--target-release",
                    "--default-release",
                    "-c",
                    "--config-file",
                    "-a",
                    "--host-architecture",
                    "-C",
                }
                while j < n and tokens[j].startswith("-"):
                    if tokens[j] in apt_value_flags:
                        j += 2
                    else:
                        j += 1
                if j < n and tokens[j] == "install":
                    k = j + 1
                    skip_next = False
                    while k < n:
                        arg = tokens[k]
                        if skip_next:
                            skip_next = False
                            k += 1
                            continue
                        if arg in {";", "&&", "||", "|", "&", ")"} or arg.startswith("#"):
                            break
                        if arg in apt_value_flags:
                            skip_next = True
                            k += 1
                            continue
                        if arg.startswith("-"):
                            k += 1
                            continue
                        if "=" not in arg or arg.startswith("=") or arg.endswith("="):
                            findings.append(
                                Finding(
                                    "WORKFLOW_APT_UNPINNED",
                                    w_rel,
                                    f"apt package `{arg}` must pin an exact version (`pkg=version`)",
                                )
                            )
                        else:
                            pkg, deb_ver = arg.split("=", 1)
                            if pkg in APT_BUILD_HOST_EXEMPT_PKGS:
                                k += 1
                                continue
                            dep_name = APT_TOOL_DEP_MAP.get(pkg)
                            if dep_name is None:
                                findings.append(
                                    Finding(
                                        "DEP_UNLISTED",
                                        w_rel,
                                        f"workflow apt package `{pkg}` is not mapped to a deps.txt entry",
                                    )
                                )
                            else:
                                upstream_ver = deb_ver.split(":", 1)[-1].split("-", 1)[0]
                                entry = tools_by_name.get(dep_name)
                                if entry is None:
                                    findings.append(
                                        Finding(
                                            "DEP_UNLISTED",
                                            w_rel,
                                            f"workflow apt package `{pkg}` is missing `tool | {dep_name}` in deps.txt",
                                        )
                                    )
                                elif entry.pin != upstream_ver:
                                    findings.append(
                                        Finding(
                                            "DEP_PIN_MISMATCH",
                                            w_rel,
                                            f"workflow apt package `{arg}` upstream version `{upstream_ver}` differs from deps.txt `{dep_name}` pin `{entry.pin}`",
                                        )
                                    )
                        k += 1
                    idx = k
                    continue
            idx += 1


def check_workflows(root: Path, dep_entries: list[DepEntry]) -> list[Finding]:
    findings: list[Finding] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.exists():
        return findings

    actions_by_name = {e.name: e for e in dep_entries if e.kind == "action"}
    tools_by_name = {e.name: e for e in dep_entries if e.kind == "tool"}

    for wf_path in sorted(wf_dir.iterdir()):
        if not wf_path.is_file() or wf_path.suffix not in {".yml", ".yaml"}:
            continue
        w_rel = relpath(root, wf_path)
        try:
            doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            findings.append(Finding("WORKFLOW_YAML_INVALID", w_rel, f"invalid YAML: {exc}"))
            continue
        if not isinstance(doc, dict):
            findings.append(Finding("WORKFLOW_YAML_INVALID", w_rel, "workflow must be a YAML map"))
            continue
        jobs = doc.get("jobs", {})
        if not isinstance(jobs, dict):
            continue
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            _check_workflow_uses(job.get("uses"), w_rel, actions_by_name, findings)
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                _check_workflow_uses(step.get("uses"), w_rel, actions_by_name, findings)
                _check_workflow_run_apt(step.get("run"), w_rel, tools_by_name, findings)

    return findings


def check_json_schemas(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    schemas_dir = root / "schemas"
    for path in iter_files(schemas_dir):
        if not path.name.endswith(".schema.json"):
            continue
        s_rel = relpath(root, path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            findings.append(Finding("SCHEMA_INVALID", s_rel, f"invalid JSON: {exc}"))
            continue
        if not isinstance(data, dict):
            findings.append(Finding("SCHEMA_INVALID", s_rel, "schema root must be a JSON object"))
            continue
        if data.get("$schema") != DRAFT_2020_12_URI:
            findings.append(
                Finding(
                    "SCHEMA_INVALID",
                    s_rel,
                    f"`$schema` must be `{DRAFT_2020_12_URI}`",
                )
            )
            continue
        try:
            jsonschema.Draft202012Validator.check_schema(data)
        except jsonschema.SchemaError as exc:
            findings.append(
                Finding("SCHEMA_INVALID", s_rel, f"Draft 2020-12 meta-validation failed: {exc.message}")
            )
    return findings


def _is_compact_timestamp_12(digits: str) -> bool:
    """Returns True for 12-digit compact UTC timestamps YYYYMMDDHHMM (e.g. 202611240530)."""
    yyyy = int(digits[0:4])
    mm = int(digits[4:6])
    dd = int(digits[6:8])
    hh = int(digits[8:10])
    minute = int(digits[10:12])
    return 1900 <= yyyy <= 2099 and 1 <= mm <= 12 and 1 <= dd <= 31 and 0 <= hh <= 23 and 0 <= minute <= 59


def _is_exact_gib_bytes(digits: str) -> bool:
    """Returns True for exact whole-GiB binary byte constants (e.g. 206158430208 = 192 GiB)."""
    val = int(digits)
    return val > 0 and val % GIB_BYTES == 0


def line_has_aws_account(line: str) -> bool:
    """Matches ARN/ECR account numbers, bare 12-digit IDs, and dashed 4-4-4 IDs while avoiding hashes/timestamps/UUIDs."""
    if AWS_ACCOUNT_RE.search(line):
        return True
    scrubbed = UUID_RE.sub("", line)
    scrubbed = ASN1_UTCTIME_RE.sub("", scrubbed)
    if DASHED_12_DIGIT_RE.search(scrubbed):
        return True
    for match in BARE_12_DIGIT_RE.finditer(scrubbed):
        digits = match.group(0)
        if _is_compact_timestamp_12(digits) or _is_exact_gib_bytes(digits):
            continue
        return True
    return False


def check_hygiene(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(root):
        text = read_text_if_utf8(path)
        if text is None:
            continue
        p_rel = relpath(root, path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            loc = f"{p_rel}:{line_no}"
            if HOME_PATH_RE.search(line):
                findings.append(
                    Finding("HYGIENE_HOME_PATH", loc, "home directory path is forbidden in tracked files")
                )
            if line_has_aws_account(line):
                findings.append(
                    Finding("HYGIENE_AWS_ACCOUNT", loc, "12-digit AWS account number is forbidden")
                )
            if SECRET_LITERAL_RE.search(line):
                findings.append(
                    Finding("HYGIENE_SECRET", loc, "private key or secret token literal is forbidden")
                )
            if (
                CO_AUTHOR_AI_RE.search(line)
                or ATTRIBUTION_PHRASE_RE.search(line)
                or BRAND_STANDALONE_RE.search(line)
            ):
                findings.append(
                    Finding(
                        "HYGIENE_ATTRIBUTION",
                        loc,
                        "model, vendor, or coding-tool attribution is forbidden",
                    )
                )
    return findings


def run_all_checks(root: Path, today: date | None = None) -> list[Finding]:
    check_date = today or datetime.now(timezone.utc).date()
    dep_entries, findings = parse_deps_ledger(root, check_date)
    banned_crates, deny_findings = check_deny_config(root)
    findings.extend(deny_findings)
    findings.extend(check_feature_ids(root))
    findings.extend(check_w7_universality(root))
    findings.extend(check_rust_workspace(root, dep_entries, banned_crates))
    findings.extend(check_charts(root, dep_entries))
    findings.extend(check_workflows(root, dep_entries))
    findings.extend(check_json_schemas(root))
    findings.extend(check_hygiene(root))
    return sorted(findings, key=lambda f: (f.path, f.code, f.message))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run repository rule checks.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory (defaults to parent of tools/check-rules).",
    )
    parser.add_argument(
        "--today",
        type=date.fromisoformat,
        default=None,
        help="Optional ISO date (YYYY-MM-DD) for deterministic 7-day release age checks.",
    )
    args = parser.parse_args(argv)
    findings = run_all_checks(args.root.resolve(), today=args.today)
    if findings:
        for finding in findings:
            print(finding.format(), file=sys.stderr)
        print(f"check-rules: FAILED with {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("check-rules: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
