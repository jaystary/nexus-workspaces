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
    {"toolchain", "tool", "host-pkg", "host-service", "action", "crate", "chart", "image"}
)

# Rejects copyleft, source-available (SSPL, BUSL, non-SPDX BSL-1.1, Elastic), and proprietary
# licences while keeping permissive Boost Software License (BSL-1.0) allowed.
FORBIDDEN_LICENSE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:A?GPL|LGPL|SSPL|BSL-1\.1|BUSL|ELASTIC|MPL|CDDL|EPL|PROPRIETARY|COMMERCIAL|SOURCE-AVAILABLE)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# Build-host OS utilities (`host-pkg` + `exception:build-host`) and isolated external host services
# deployed strictly outside product artifacts (`host-service` + `exception:host-service`, e.g. Forgejo
# under throwaway-host base composition) are never linked or bundled into product artifacts, so
# OSI-approved copyleft licences are permitted while still forbidding proprietary, commercial,
# licence-gated, and source-available licences.
FORBIDDEN_HOST_PKG_LICENSE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:SSPL|BSL-1\.1|BUSL|ELASTIC|PROPRIETARY|COMMERCIAL|SOURCE-AVAILABLE)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
HOST_PKG_REQUIRED_STATUS = "exception:build-host"
HOST_SERVICE_REQUIRED_STATUS = "exception:host-service"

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
EXACT_DEB_VERSION_RE = re.compile(r"^(?:[0-9]+:)?[0-9][0-9A-Za-z.+:~-]*$")
SHELL_C_WRAPPERS: frozenset[str] = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh"})
SHELL_WRAPPERS: frozenset[str] = SHELL_C_WRAPPERS | {"source", "."}
DOWNLOADER_CMDS: frozenset[str] = frozenset({"curl", "wget", "fetch"})
PIPE_INTERPRETER_RE = re.compile(
    r"^(?:sh|bash|dash|zsh|ash|ksh|source|\.|perl|ruby|python(?:\d+(?:\.\d+)*)?)$"
)
PIP_CMD_RE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")
PYTHON_CMD_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
APT_CMDS: frozenset[str] = frozenset({"apt", "apt-get", "aptitude"})
APT_VALUE_FLAGS: frozenset[str] = frozenset(
    {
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
)
APT_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"o", "t", "c", "a", "C"})
SHELL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "time"}
)
COMPOUND_SEP_KEYWORDS: frozenset[str] = frozenset({"then", "else", "elif", "do"})
SUDO_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-u",
        "--user",
        "-g",
        "--group",
        "-C",
        "--close-from",
        "-D",
        "--chdir",
        "-h",
        "--host",
        "-p",
        "--prompt",
        "-r",
        "--role",
        "-R",
        "--chroot",
        "-t",
        "--type",
        "-T",
        "--command-timeout",
        "-U",
        "--other-user",
    }
)
SUDO_VALUE_SHORT_CHARS: frozenset[str] = frozenset(
    {"u", "g", "C", "D", "h", "p", "r", "R", "t", "T", "U"}
)
ENV_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-u", "--unset", "-C", "--chdir", "-a", "--argv0"}
)
ENV_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"u", "C", "a"})
NICE_VALUE_FLAGS: frozenset[str] = frozenset({"-n", "--adjustment"})
NICE_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"n"})
IONICE_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-c", "--class", "-n", "--classdata", "-p", "-P", "-u"}
)
IONICE_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"c", "n", "p", "P", "u"})
EXEC_VALUE_FLAGS: frozenset[str] = frozenset({"-a"})
EXEC_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"a"})
TIMEOUT_VALUE_FLAGS: frozenset[str] = frozenset({"-k", "--kill-after", "-s", "--signal"})
TIMEOUT_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"k", "s"})
XARGS_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-I",
        "-L",
        "-n",
        "--max-args",
        "-P",
        "--max-procs",
        "-d",
        "--delimiter",
        "-s",
        "--max-chars",
        "-a",
        "--arg-file",
        "-E",
        "--process-slot-var",
    }
)
XARGS_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"I", "L", "n", "P", "d", "s", "a", "E"})
PIP_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-c",
        "--constraint",
        "-r",
        "--requirement",
        "--proxy",
        "--cache-dir",
        "--log",
        "--log-file",
        "--timeout",
        "--default-timeout",
        "--retries",
        "--python",
        "--cert",
        "--client-cert",
        "--exists-action",
        "--keyring-provider",
        "--trusted-host",
        "--use-feature",
        "--use-deprecated",
    }
)
PIP_GLOBAL_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"c", "r"})
CARGO_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset({"-C", "--config", "--color", "-Z"})
CARGO_GLOBAL_VALUE_SHORT_CHARS: frozenset[str] = frozenset({"C", "Z"})
UV_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--cache-dir",
        "--directory",
        "--config-file",
        "--project",
        "--python",
        "--color",
        "--allow-insecure-host",
    }
)
SNAP_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset({"--color", "--unicode"})
SHELL_OP_CHARS: frozenset[str] = frozenset("|&;()<>")
SHELL_MULTI_CHAR_OPS: tuple[str, ...] = (
    "<<<",
    "<<-",
    "&>>",
    ";;&",
    "||",
    "&&",
    "|&",
    "&>",
    ">|",
    ">>",
    "<<",
    "<>",
    ">&",
    "<&",
    ";;",
    ";&",
)
SHELL_REDIR_OPS: frozenset[str] = frozenset(
    {">", ">>", ">|", "<", "<>", ">&", "<&", "&>", "&>>", "<<", "<<-"}
)
BASH_FD_VAR_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\s]+\])?\}$")
ANSI_C_ESCAPES: dict[str, str] = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
SHELL_VAR_PREFIX_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*[^}]*\})$")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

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
# The whole content of a linked worktree's root `.git` file: one pointer line to the main repository.
GIT_WORKTREE_POINTER_RE = re.compile(r"gitdir: [^\r\n]+\r?\n?")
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
# Exclude contiguous cryptographic/trace hex digests (>=32 hex chars) by run length rather than single neighbouring chars.
HEX_DIGEST_RE = re.compile(r"(?<![0-9A-Za-z])(?:0[xX])?[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
BARE_12_DIGIT_RE = re.compile(r"(?<!\d)\d{12}(?!\d)")
DASHED_12_DIGIT_RE = re.compile(r"(?<!\d)\d{4}-\d{4}-\d{4}(?!\d)")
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


def host_pkg_license_is_forbidden(expr: str) -> bool:
    """Returns True if a build-host OS package carries a proprietary or source-available licence."""
    branches = _split_top_level_or(expr)
    if not branches:
        return True
    return all(FORBIDDEN_HOST_PKG_LICENSE_RE.search(branch) is not None for branch in branches)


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
    if len(rel) >= 2 and rel[0] == "harness" and rel[1] == "tests":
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
    forbidden_re = build_w7_forbidden_regex(names)
    for sub in (
        root / "charts",
        root / "controller" / "crates",
        root / "harness",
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

        if kind == "host-pkg":
            if status != HOST_PKG_REQUIRED_STATUS:
                findings.append(
                    Finding(
                        "DEPS_STATUS",
                        loc,
                        f"host-pkg `{name}` status `{status}` must be `{HOST_PKG_REQUIRED_STATUS}`",
                    )
                )
            if pin and not EXACT_DEB_VERSION_RE.fullmatch(pin):
                findings.append(
                    Finding(
                        "DEP_NOT_PINNED",
                        loc,
                        f"host-pkg `{name}` pin `{pin}` must be an exact Debian package version",
                    )
                )
            if host_pkg_license_is_forbidden(license_str):
                findings.append(
                    Finding(
                        "DEPS_FORBIDDEN_LICENSE",
                        loc,
                        f"forbidden licence `{license_str}` for `{name}`",
                    )
                )
        elif kind == "host-service":
            if status != HOST_SERVICE_REQUIRED_STATUS:
                findings.append(
                    Finding(
                        "DEPS_STATUS",
                        loc,
                        f"host-service `{name}` status `{status}` must be `{HOST_SERVICE_REQUIRED_STATUS}`",
                    )
                )
            if stars < 1000:
                findings.append(
                    Finding(
                        "DEPS_LOW_STARS",
                        loc,
                        f"host-service `{name}` has {stars} stars (< 1000)",
                    )
                )
            if (
                not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", pin)
                or pin.endswith("@sha256:" + ("0" * 64))
            ):
                findings.append(
                    Finding(
                        "DEP_NOT_PINNED",
                        loc,
                        f"host-service `{name}` pin `{pin}` must be `<tag>@sha256:<non-zero-64-hex>`",
                    )
                )
            if host_pkg_license_is_forbidden(license_str):
                findings.append(
                    Finding(
                        "DEPS_FORBIDDEN_LICENSE",
                        loc,
                        f"forbidden licence `{license_str}` for `{name}`",
                    )
                )
        else:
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


def _short_flag_consumes_next(flag: str, value_chars: frozenset[str]) -> bool:
    """Returns True iff `flag` is a short option cluster whose final char takes a separate next-token value."""
    if not flag.startswith("-") or flag.startswith("--") or "=" in flag or len(flag) < 2:
        return False
    chars = flag[1:]
    if any(ch in value_chars for ch in chars[:-1]):
        # An earlier value-taking short flag in the cluster already consumed the rest of this token.
        return False
    return chars[-1] in value_chars


@dataclass(frozen=True)
class ShellToken:
    text: str
    kind: str  # "word" | "op" | "io_number" | "case_lparen" | "case_rparen"
    quoted: bool = False
    cmd_subs: tuple[str, ...] = ()
    in_proc_subs: tuple[str, ...] = ()
    out_proc_subs: tuple[str, ...] = ()
    heredoc_body: str | None = None
    heredoc_expand: bool = False


@dataclass(frozen=True)
class ShellStage:
    tokens: tuple[ShellToken, ...]
    sub_pipelines: tuple[ShellPipeline, ...] = ()


@dataclass(frozen=True)
class ShellPipeline:
    stages: tuple[ShellStage, ...]


def _unescape_heredoc_body(body: str) -> str:
    """Applies POSIX unquoted here-doc unescaping (`\\\\`, `\\$`, `` \\` ``, and `\\\\\\r?\\n` continuations)."""
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "\\" and i + 1 < n:
            nxt = body[i + 1]
            if nxt == "\n":
                i += 2
                continue
            if body[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if nxt in {"$", "`", "\\"}:
                out.append(nxt)
                i += 2
                continue
            out.append("\\")
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_backtick_sub(script: str, start: int, *, in_double: bool) -> tuple[str, int]:
    """Scans a POSIX backtick substitution body starting after opening `` ` ``, unescaping one level of `` \\` ``/`` \\\\ ``/`` \\$ ``."""
    body: list[str] = []
    j = start
    n = len(script)
    while j < n:
        ch = script[j]
        if ch == "\\" and j + 1 < n:
            nxt = script[j + 1]
            if nxt == "\n":
                j += 2
                continue
            if script[j + 1 : j + 3] == "\r\n":
                j += 3
                continue
            if nxt in {"$", "`", "\\"} or (in_double and nxt == '"'):
                body.append(nxt)
            else:
                body.append("\\")
                body.append(nxt)
            j += 2
            continue
        if ch == "`":
            return "".join(body), j + 1
        body.append(ch)
        j += 1
    return "".join(body), j


def _scan_arith_body(
    script: str,
    start: int,
    *,
    require_double_close: bool,
    outer_in_double: bool = True,
) -> tuple[str, int, list[str]] | None:
    """Scans `$(( ... ))` or `(( ... ))` arithmetic content without treating `<<` as a here-doc, collecting inner `cmd_subs`."""
    subs: list[str] = []
    paren_depth = 0
    in_single = False
    in_double = False
    j = start
    n = len(script)
    while j < n:
        ch = script[j]
        if in_single:
            if ch == "'":
                in_single = False
            j += 1
            continue
        if ch == "\\" and j + 1 < n:
            if script[j + 1] == "\n":
                j += 2
                continue
            if script[j + 1 : j + 3] == "\r\n":
                j += 3
                continue
            j += 2
            continue
        if not outer_in_double and not in_double and script[j : j + 2] == "$'":
            j += 2
            while j < n:
                if script[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if script[j] == "'":
                    j += 1
                    break
                j += 1
            continue
        if not outer_in_double and not in_double and ch == "'":
            in_single = True
            j += 1
            continue
        if ch == '"':
            in_double = not in_double
            j += 1
            continue
        if script[j : j + 3] == "$((":
            nested = _scan_arith_body(
                script,
                j + 3,
                require_double_close=False,
                outer_in_double=outer_in_double or in_double,
            )
            assert nested is not None
            _, j, inner_subs = nested
            subs.extend(inner_subs)
            continue
        if script[j : j + 2] == "$(":
            _, body_end, next_j = _lex_shell_impl(script, j + 2, stop_on_rparen=True)
            sub_raw = script[j + 2 : body_end].strip()
            if sub_raw:
                subs.append(sub_raw)
            j = next_j
            continue
        if script[j : j + 2] == "${":
            _, j, p_cmd, p_in, p_out = _scan_param_expansion(
                script, j + 2, outer_in_double=outer_in_double or in_double
            )
            subs.extend(p_cmd)
            subs.extend(p_in)
            subs.extend(p_out)
            continue
        if ch == "`":
            sub_body, j = _scan_backtick_sub(
                script, j + 1, in_double=outer_in_double or in_double
            )
            if sub_body.strip():
                subs.append(sub_body.strip())
            continue
        if not in_double:
            if ch == "(":
                paren_depth += 1
                j += 1
                continue
            if ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                    j += 1
                    continue
                if j + 1 < n and script[j + 1] == ")":
                    return script[start:j], j + 2, subs
                if require_double_close:
                    return None
                j += 1
                continue
        j += 1
    if require_double_close:
        return None
    return script[start:j], j, subs


def _scan_bracket_arith(script: str, start: int) -> tuple[str, int, list[str]]:
    """Scans legacy Bash `$[ ... ]` arithmetic expansion without treating `<<` as a here-doc."""
    subs: list[str] = []
    bracket_depth = 0
    j = start
    n = len(script)
    while j < n:
        ch = script[j]
        if ch == "\\" and j + 1 < n:
            j += 2
            continue
        if script[j : j + 3] == "$((":
            arith = _scan_arith_body(script, j + 3, require_double_close=False)
            assert arith is not None
            _, j, a_subs = arith
            subs.extend(a_subs)
            continue
        if script[j : j + 2] == "$(":
            _, body_end, next_j = _lex_shell_impl(script, j + 2, stop_on_rparen=True)
            sub_raw = script[j + 2 : body_end].strip()
            if sub_raw:
                subs.append(sub_raw)
            j = next_j
            continue
        if script[j : j + 2] == "${":
            _, j, p_cmd, p_in, p_out = _scan_param_expansion(script, j + 2, outer_in_double=True)
            subs.extend(p_cmd)
            subs.extend(p_in)
            subs.extend(p_out)
            continue
        if ch == "`":
            sub_body, j = _scan_backtick_sub(script, j + 1, in_double=True)
            if sub_body.strip():
                subs.append(sub_body.strip())
            continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                return script[start:j], j + 1, subs
            bracket_depth -= 1
        j += 1
    return script[start:j], j, subs


def _scan_param_expansion(
    script: str,
    start: int,
    *,
    outer_in_double: bool,
) -> tuple[str, int, list[str], list[str], list[str]]:
    """Scans a POSIX/Bash `${...}` parameter expansion (starting after `${`) honoring outer double-quote rules."""
    cmd_subs: list[str] = []
    in_proc_subs: list[str] = []
    out_proc_subs: list[str] = []
    inner_single = False
    inner_double = False
    j = start
    n = len(script)
    while j < n:
        ch = script[j]
        if inner_single:
            if ch == "'":
                inner_single = False
            j += 1
            continue
        if ch == "\\" and j + 1 < n:
            if script[j + 1] == "\n":
                j += 2
                continue
            if script[j + 1 : j + 3] == "\r\n":
                j += 3
                continue
            j += 2
            continue
        if not outer_in_double and not inner_double and script[j : j + 2] == "$'":
            j += 2
            while j < n:
                if script[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if script[j] == "'":
                    j += 1
                    break
                j += 1
            continue
        if not outer_in_double and not inner_double and ch == "'":
            inner_single = True
            j += 1
            continue
        if ch == '"':
            inner_double = not inner_double
            j += 1
            continue
        if script[j : j + 3] == "$((":
            arith = _scan_arith_body(
                script,
                j + 3,
                require_double_close=False,
                outer_in_double=outer_in_double or inner_double,
            )
            assert arith is not None
            _, j, a_subs = arith
            cmd_subs.extend(a_subs)
            continue
        if script[j : j + 2] == "$(":
            _, body_end, next_j = _lex_shell_impl(script, j + 2, stop_on_rparen=True)
            sub_raw = script[j + 2 : body_end].strip()
            if sub_raw:
                cmd_subs.append(sub_raw)
            j = next_j
            continue
        if script[j : j + 2] == "${":
            _, j, p_cmd, p_in, p_out = _scan_param_expansion(
                script, j + 2, outer_in_double=outer_in_double or inner_double
            )
            cmd_subs.extend(p_cmd)
            in_proc_subs.extend(p_in)
            out_proc_subs.extend(p_out)
            continue
        if ch == "`":
            sub_body, j = _scan_backtick_sub(
                script, j + 1, in_double=outer_in_double or inner_double
            )
            if sub_body.strip():
                cmd_subs.append(sub_body.strip())
            continue
        if not outer_in_double and not inner_double and script[j : j + 2] in {"<(", ">("}:
            opener = script[j : j + 2]
            _, body_end, next_j = _lex_shell_impl(script, j + 2, stop_on_rparen=True)
            sub_raw = script[j + 2 : body_end].strip()
            if sub_raw:
                if opener == "<(":
                    in_proc_subs.append(sub_raw)
                else:
                    out_proc_subs.append(sub_raw)
            j = next_j
            continue
        if not inner_double and ch == "}":
            return script[start:j], j + 1, cmd_subs, in_proc_subs, out_proc_subs
        j += 1
    return script[start:j], j, cmd_subs, in_proc_subs, out_proc_subs


def _extract_heredoc_cmd_subs(body: str) -> list[str]:
    """Extracts `$(...)`, `$((...))`, `${...}`, and backtick substitutions from an unquoted POSIX here-doc body."""
    subs: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "\\" and i + 1 < n:
            if body[i + 1] == "\n":
                i += 2
                continue
            if body[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            if body[i + 1] in {"$", "`", "\\"}:
                i += 2
                continue
            i += 1
            continue
        if body[i : i + 3] == "$((":
            arith = _scan_arith_body(
                body, i + 3, require_double_close=False, outer_in_double=True
            )
            assert arith is not None
            _, i, a_subs = arith
            subs.extend(a_subs)
            continue
        if body[i : i + 2] == "$(":
            _, body_end, next_i = _lex_shell_impl(body, i + 2, stop_on_rparen=True)
            sub_raw = body[i + 2 : body_end].strip()
            if sub_raw:
                subs.append(sub_raw)
            i = next_i
            continue
        if body[i : i + 2] == "${":
            _, i, p_cmd, p_in, p_out = _scan_param_expansion(body, i + 2, outer_in_double=True)
            subs.extend(p_cmd)
            subs.extend(p_in)
            subs.extend(p_out)
            continue
        if ch == "`":
            sub_body, i = _scan_backtick_sub(body, i + 1, in_double=False)
            if sub_body.strip():
                subs.append(sub_body.strip())
            continue
        i += 1
    return subs


def _lex_shell_impl(
    script: str,
    start: int = 0,
    *,
    stop_on_rparen: bool = False,
) -> tuple[list[ShellToken], int, int]:
    """Unified recursive quote-aware POSIX/Bash lexer supporting `${...}`, `((...))`, `case...esac`, and here-docs."""
    tokens: list[ShellToken] = []
    word_chars: list[str] = []
    word_cmd_subs: list[str] = []
    word_in_proc_subs: list[str] = []
    word_out_proc_subs: list[str] = []
    in_word = False
    word_quoted = False
    in_single = False
    in_double = False
    at_cmd_pos = True
    after_time = False
    after_coproc = False
    for_state = ""  # "" | "expect_var" | "after_var" | "in_list"
    expect_fn_name = False
    just_flushed_cmd_name = False
    in_fn_empty_parens = False
    expect_redir_target = False
    expect_heredoc_delim: tuple[int, bool] | None = None
    pending_heredocs: list[tuple[int, str, bool, bool]] = []
    paren_depth = 0
    # Each entry is [state, paren_depth] where state in {"await_word", "await_in", "pattern_start", "pattern", "body"}.
    case_stack: list[list[Any]] = []

    def _active_case_state() -> str | None:
        if case_stack and case_stack[-1][1] == paren_depth:
            return case_stack[-1][0]
        return None

    def _flush_word(*, before_redir: bool = False) -> None:
        nonlocal in_word, word_quoted, at_cmd_pos, after_time, after_coproc, for_state
        nonlocal expect_fn_name, just_flushed_cmd_name, in_fn_empty_parens
        nonlocal expect_redir_target, expect_heredoc_delim
        if not in_word:
            return
        text = "".join(word_chars)
        is_io_num = (
            before_redir
            and not expect_redir_target
            and not word_quoted
            and ((text.isascii() and text.isdigit()) or bool(BASH_FD_VAR_RE.match(text)))
        )
        kind = "io_number" if is_io_num else "word"
        tokens.append(
            ShellToken(
                text=text,
                kind=kind,
                quoted=word_quoted,
                cmd_subs=tuple(word_cmd_subs),
                in_proc_subs=tuple(word_in_proc_subs),
                out_proc_subs=tuple(word_out_proc_subs),
            )
        )
        was_redir_target = expect_redir_target
        in_fn_empty_parens = False
        if kind == "word":
            expect_redir_target = False
            if expect_heredoc_delim is not None:
                op_idx, strip_tabs = expect_heredoc_delim
                pending_heredocs.append((op_idx, text, strip_tabs, word_quoted))
                expect_heredoc_delim = None
            elif not was_redir_target:
                prev_after_time = after_time
                prev_after_coproc = after_coproc
                prev_for_state = for_state
                prev_expect_fn_name = expect_fn_name
                after_time = False
                after_coproc = False
                for_state = ""
                expect_fn_name = False
                just_flushed_cmd_name = False
                c_state = _active_case_state()
                if c_state == "await_word":
                    case_stack[-1][0] = "await_in"
                    at_cmd_pos = False
                elif c_state == "await_in" and not word_quoted and text == "in":
                    case_stack[-1][0] = "pattern_start"
                    at_cmd_pos = False
                elif c_state == "pattern_start":
                    if not word_quoted and text == "esac":
                        case_stack.pop()
                    else:
                        case_stack[-1][0] = "pattern"
                    at_cmd_pos = False
                elif c_state == "pattern":
                    at_cmd_pos = False
                elif (
                    c_state == "body"
                    and at_cmd_pos
                    and not word_quoted
                    and text == "esac"
                ):
                    case_stack.pop()
                    at_cmd_pos = False
                elif prev_for_state == "expect_var":
                    for_state = "after_var"
                    at_cmd_pos = False
                elif prev_for_state == "after_var":
                    if not word_quoted and text in {"do", "{"}:
                        at_cmd_pos = True
                    elif not word_quoted and text == "in":
                        for_state = "in_list"
                        at_cmd_pos = False
                    else:
                        at_cmd_pos = False
                elif prev_for_state == "in_list":
                    for_state = "in_list"
                    at_cmd_pos = False
                elif prev_expect_fn_name:
                    at_cmd_pos = True
                    just_flushed_cmd_name = True
                elif prev_after_time and not word_quoted and text in {"-p", "--"}:
                    after_time = text == "-p"
                    at_cmd_pos = True
                elif prev_after_coproc and not word_quoted and text not in SHELL_KEYWORDS and text not in {"case", "for", "select", "function"}:
                    # `coproc NAME <compound>` or `coproc simple_cmd`: keep `at_cmd_pos = True` if NAME precedes a compound body.
                    at_cmd_pos = True
                elif at_cmd_pos and not word_quoted and text == "case":
                    case_stack.append(["await_word", paren_depth])
                    at_cmd_pos = False
                elif at_cmd_pos and not word_quoted and text == "function":
                    expect_fn_name = True
                    at_cmd_pos = False
                elif at_cmd_pos and not word_quoted and text in {"for", "select"}:
                    for_state = "expect_var"
                    at_cmd_pos = False
                elif at_cmd_pos and not word_quoted and text == "time":
                    after_time = True
                    at_cmd_pos = True
                elif at_cmd_pos and not word_quoted and text == "coproc":
                    after_coproc = True
                    at_cmd_pos = True
                elif at_cmd_pos and (
                    (not word_quoted and text in SHELL_KEYWORDS) or ENV_ASSIGN_RE.match(text)
                ):
                    at_cmd_pos = True
                elif at_cmd_pos:
                    just_flushed_cmd_name = True
                    at_cmd_pos = False
                else:
                    at_cmd_pos = False
        word_chars.clear()
        word_cmd_subs.clear()
        word_in_proc_subs.clear()
        word_out_proc_subs.clear()
        in_word = False
        word_quoted = False

    i = start
    n = len(script)
    while i < n:
        ch = script[i]

        # Single-quoted span: all characters literal until closing `'`.
        if in_single:
            if ch == "'":
                in_single = False
            else:
                word_chars.append(ch)
            i += 1
            continue

        # Double-quoted span: `\`, `$((...))`, `$(...)`, `${...}`, backticks expand; newlines stay in word.
        if in_double:
            if ch == "\\" and i + 1 < n:
                nxt = script[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                if script[i + 1 : i + 3] == "\r\n":
                    i += 3
                    continue
                if nxt in {"$", "`", '"', "\\"}:
                    word_chars.append(nxt)
                else:
                    word_chars.append("\\")
                    word_chars.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if script[i : i + 3] == "$((":
                arith = _scan_arith_body(
                    script, i + 3, require_double_close=False, outer_in_double=True
                )
                assert arith is not None
                a_body, i, a_subs = arith
                word_chars.append(f"$(({a_body}))")
                word_cmd_subs.extend(a_subs)
                continue
            if script[i : i + 2] == "$(":
                _, body_end, next_i = _lex_shell_impl(script, i + 2, stop_on_rparen=True)
                sub_body = script[i + 2 : body_end]
                word_chars.append(f"$({sub_body})")
                if sub_body.strip():
                    word_cmd_subs.append(sub_body.strip())
                i = next_i
                continue
            if script[i : i + 2] == "${":
                p_raw, i, p_cmd, p_in, p_out = _scan_param_expansion(
                    script, i + 2, outer_in_double=True
                )
                word_chars.append(f"${{{p_raw}}}")
                word_cmd_subs.extend(p_cmd)
                word_in_proc_subs.extend(p_in)
                word_out_proc_subs.extend(p_out)
                continue
            if ch == "`":
                sub_body, i = _scan_backtick_sub(script, i + 1, in_double=True)
                word_chars.append(f"`{sub_body}`")
                if sub_body.strip():
                    word_cmd_subs.append(sub_body.strip())
                continue
            word_chars.append(ch)
            i += 1
            continue

        # Unquoted POSIX `\\\r?\n` line continuation (deleted with no char; preserves `in_word` state).
        if ch == "\\" and i + 1 < n:
            if script[i + 1] == "\n":
                i += 2
                continue
            if script[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            in_word = True
            word_quoted = True
            word_chars.append(script[i + 1])
            i += 2
            continue

        # Unquoted `#` comment starts ONLY at word start (`not in_word`).
        if ch == "#" and not in_word:
            while i < n and script[i] != "\n":
                i += 1
            continue

        # Unquoted horizontal whitespace terminates the current word.
        if ch in " \t" or (ch == "\r" and (i + 1 >= n or script[i + 1] != "\n")):
            _flush_word()
            i += 1
            continue

        # Unquoted newline: emits `"\n"` op and reads any queued here-doc bodies verbatim.
        if ch == "\n" or (ch == "\r" and i + 1 < n and script[i + 1] == "\n"):
            _flush_word()
            expect_redir_target = False
            expect_heredoc_delim = None
            after_time = False
            after_coproc = False
            if for_state == "in_list":
                for_state = ""
            expect_fn_name = False
            just_flushed_cmd_name = False
            in_fn_empty_parens = False
            c_state = _active_case_state()
            at_cmd_pos = c_state is None or c_state == "body"
            tokens.append(ShellToken("\n", "op"))
            i += 2 if ch == "\r" else 1
            if pending_heredocs:
                for op_idx, delim, strip_tabs, delim_quoted in pending_heredocs:
                    body_lines: list[str] = []
                    while i < n:
                        nl_pos = script.find("\n", i)
                        if nl_pos == -1:
                            raw_line = script[i:]
                            i = n
                        else:
                            raw_line = script[i : nl_pos + 1]
                            i = nl_pos + 1
                        cmp_line = raw_line.rstrip("\r\n")
                        if strip_tabs:
                            cmp_line = cmp_line.lstrip("\t")
                        if cmp_line == delim:
                            break
                        body_lines.append(raw_line.lstrip("\t") if strip_tabs else raw_line)
                    orig = tokens[op_idx]
                    tokens[op_idx] = ShellToken(
                        text=orig.text,
                        kind=orig.kind,
                        heredoc_body="".join(body_lines),
                        heredoc_expand=not delim_quoted,
                    )
                pending_heredocs.clear()
            continue

        # ANSI-C `$'...'` and locale `$"..."` quoting.
        if script[i : i + 2] == "$'":
            in_word = True
            word_quoted = True
            i += 2
            while i < n:
                if script[i] == "\\" and i + 1 < n:
                    nxt = script[i + 1]
                    word_chars.append(ANSI_C_ESCAPES.get(nxt, "\\" + nxt))
                    i += 2
                    continue
                if script[i] == "'":
                    i += 1
                    break
                word_chars.append(script[i])
                i += 1
            continue
        if script[i : i + 2] == '$"':
            in_word = True
            word_quoted = True
            in_double = True
            i += 2
            continue

        # Quote openers.
        if ch == "'":
            in_word = True
            word_quoted = True
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_word = True
            word_quoted = True
            in_double = True
            i += 1
            continue

        # Arithmetic `$((...))` / `$[...]`, command substitution `$(...)`, parameter expansion `${...}`, and backticks.
        if script[i : i + 3] == "$((":
            in_word = True
            arith = _scan_arith_body(script, i + 3, require_double_close=False)
            assert arith is not None
            a_body, i, a_subs = arith
            word_chars.append(f"$(({a_body}))")
            word_cmd_subs.extend(a_subs)
            continue
        if script[i : i + 2] == "$[":
            in_word = True
            b_body, i, b_subs = _scan_bracket_arith(script, i + 2)
            word_chars.append(f"$[{b_body}]")
            word_cmd_subs.extend(b_subs)
            continue
        if script[i : i + 2] == "$(":
            in_word = True
            _, body_end, next_i = _lex_shell_impl(script, i + 2, stop_on_rparen=True)
            sub_body = script[i + 2 : body_end]
            word_chars.append(f"$({sub_body})")
            if sub_body.strip():
                word_cmd_subs.append(sub_body.strip())
            i = next_i
            continue
        if script[i : i + 2] == "${":
            in_word = True
            p_raw, i, p_cmd, p_in, p_out = _scan_param_expansion(
                script, i + 2, outer_in_double=False
            )
            word_chars.append(f"${{{p_raw}}}")
            word_cmd_subs.extend(p_cmd)
            word_in_proc_subs.extend(p_in)
            word_out_proc_subs.extend(p_out)
            continue
        if ch == "`":
            in_word = True
            sub_body, i = _scan_backtick_sub(script, i + 1, in_double=False)
            word_chars.append(f"`{sub_body}`")
            if sub_body.strip():
                word_cmd_subs.append(sub_body.strip())
            continue

        # Bash arithmetic command `(( ... ))` at command position or after `for` (backtracks to nested subshell if not closed by `))`).
        if not in_word and (at_cmd_pos or for_state == "expect_var") and script[i : i + 2] == "((":
            arith = _scan_arith_body(script, i + 2, require_double_close=True)
            if arith is not None:
                a_body, i, a_subs = arith
                tokens.append(ShellToken(f"(({a_body}))", "word", cmd_subs=tuple(a_subs)))
                for_state = "after_var" if for_state == "expect_var" else ""
                at_cmd_pos = False
                after_time = False
                after_coproc = False
                expect_fn_name = False
                just_flushed_cmd_name = False
                in_fn_empty_parens = False
                continue

        # Multi-character shell operators (checked before `<(` / `>(` and single-char ops).
        matched_multi = False
        for op in SHELL_MULTI_CHAR_OPS:
            if script.startswith(op, i):
                is_redir = op == "<<<" or op in SHELL_REDIR_OPS
                _flush_word(before_redir=op[0] in {"<", ">"})
                op_idx = len(tokens)
                tokens.append(ShellToken(op, "op"))
                in_fn_empty_parens = False
                if is_redir:
                    expect_redir_target = True
                    if op in {"<<", "<<-"}:
                        expect_heredoc_delim = (op_idx, op == "<<-")
                else:
                    expect_redir_target = False
                    expect_heredoc_delim = None
                    after_time = False
                    after_coproc = False
                    for_state = ""
                    expect_fn_name = False
                    just_flushed_cmd_name = False
                    if op in {";;", ";&", ";;&"} and _active_case_state() == "body":
                        case_stack[-1][0] = "pattern_start"
                        at_cmd_pos = False
                    else:
                        c_state = _active_case_state()
                        at_cmd_pos = c_state is None or c_state == "body"
                i += len(op)
                matched_multi = True
                break
        if matched_multi:
            continue

        # Process substitutions `<(...)` and `>(...)` (word expansions, not control ops).
        if script[i : i + 2] == "<(":
            in_word = True
            _, body_end, next_i = _lex_shell_impl(script, i + 2, stop_on_rparen=True)
            sub_body = script[i + 2 : body_end]
            word_chars.append(f"<({sub_body})")
            if sub_body.strip():
                word_in_proc_subs.append(sub_body.strip())
            i = next_i
            continue
        if script[i : i + 2] == ">(":
            in_word = True
            _, body_end, next_i = _lex_shell_impl(script, i + 2, stop_on_rparen=True)
            sub_body = script[i + 2 : body_end]
            word_chars.append(f">({sub_body})")
            if sub_body.strip():
                word_out_proc_subs.append(sub_body.strip())
            i = next_i
            continue

        # Single-character shell operators.
        if ch in SHELL_OP_CHARS:
            if ch == "(":
                _flush_word()
                expect_redir_target = False
                after_time = False
                after_coproc = False
                for_state = ""
                expect_fn_name = False
                c_state = _active_case_state()
                if c_state == "pattern_start":
                    case_stack[-1][0] = "pattern"
                    tokens.append(ShellToken("(", "case_lparen"))
                    just_flushed_cmd_name = False
                    in_fn_empty_parens = False
                    at_cmd_pos = False
                else:
                    in_fn_empty_parens = just_flushed_cmd_name
                    just_flushed_cmd_name = False
                    paren_depth += 1
                    tokens.append(ShellToken("(", "op"))
                    at_cmd_pos = c_state != "pattern"
                i += 1
                continue
            if ch == ")":
                _flush_word()
                expect_redir_target = False
                after_time = False
                after_coproc = False
                for_state = ""
                expect_fn_name = False
                just_flushed_cmd_name = False
                c_state = _active_case_state()
                if c_state in {"pattern_start", "pattern"}:
                    case_stack[-1][0] = "body"
                    tokens.append(ShellToken(")", "case_rparen"))
                    in_fn_empty_parens = False
                    at_cmd_pos = True
                    i += 1
                    continue
                if paren_depth == 0 and stop_on_rparen:
                    return tokens, i, i + 1
                if paren_depth > 0:
                    paren_depth -= 1
                while case_stack and case_stack[-1][1] > paren_depth:
                    case_stack.pop()
                tokens.append(ShellToken(")", "op"))
                if in_fn_empty_parens:
                    in_fn_empty_parens = False
                    at_cmd_pos = True
                else:
                    at_cmd_pos = False
                i += 1
                continue
            _flush_word(before_redir=ch in {"<", ">"})
            tokens.append(ShellToken(ch, "op"))
            in_fn_empty_parens = False
            if ch in {"<", ">"}:
                expect_redir_target = True
            else:
                expect_redir_target = False
                expect_heredoc_delim = None
                after_time = False
                after_coproc = False
                for_state = ""
                expect_fn_name = False
                just_flushed_cmd_name = False
                c_state = _active_case_state()
                if ch == "|" and c_state in {"pattern_start", "pattern"}:
                    case_stack[-1][0] = "pattern"
                    at_cmd_pos = False
                else:
                    at_cmd_pos = c_state is None or c_state == "body"
            i += 1
            continue

        # Ordinary word character.
        in_word = True
        word_chars.append(ch)
        i += 1

    _flush_word()
    return tokens, i, i


def _lex_shell_script(script: str) -> list[ShellToken]:
    """Quote-aware POSIX/Bash lexer preserving operators, `IO_NUMBER`s, substitutions, and here-doc bodies."""
    tokens, _, _ = _lex_shell_impl(script, 0, stop_on_rparen=False)
    return tokens


def _extract_segment_io(
    seg: list[ShellToken],
) -> tuple[list[ShellToken], list[ShellToken], list[tuple[str, bool]]]:
    """Separates command words from `<<<` here-strings, `<<`/`<<-` here-docs, and other redirections."""
    cleaned: list[ShellToken] = []
    herestrings: list[ShellToken] = []
    heredocs: list[tuple[str, bool]] = []
    i = 0
    n = len(seg)
    while i < n:
        tok = seg[i]
        if tok.kind == "op" and tok.text == "<<<":
            if cleaned and cleaned[-1].kind == "io_number":
                cleaned.pop()
            if i + 1 < n and seg[i + 1].kind == "word":
                herestrings.append(seg[i + 1])
                i += 2
            else:
                i += 1
            continue
        if tok.kind == "op" and tok.text in SHELL_REDIR_OPS:
            if cleaned and cleaned[-1].kind == "io_number":
                cleaned.pop()
            if tok.heredoc_body is not None:
                heredocs.append((tok.heredoc_body, tok.heredoc_expand))
            if i + 1 < n and seg[i + 1].kind == "word":
                i += 2
            else:
                i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned, herestrings, heredocs


def _is_unquoted_kw(tok: ShellToken, *words: str) -> bool:
    return tok.kind == "word" and not tok.quoted and tok.text in words


def _consume_trailing_redirs(tokens: list[ShellToken], pos: int) -> tuple[list[ShellToken], int]:
    """Consumes redirection tokens immediately following a compound command (`(...) > >(sh)`, `{ ...; } <<< x`)."""
    redirs: list[ShellToken] = []
    n = len(tokens)
    while pos < n:
        tok = tokens[pos]
        if tok.kind == "io_number" and pos + 1 < n and tokens[pos + 1].kind == "op" and (
            tokens[pos + 1].text == "<<<" or tokens[pos + 1].text in SHELL_REDIR_OPS
        ):
            redirs.append(tok)
            redirs.append(tokens[pos + 1])
            pos += 2
            if pos < n and tokens[pos].kind == "word":
                redirs.append(tokens[pos])
                pos += 1
            continue
        if tok.kind == "op" and (tok.text == "<<<" or tok.text in SHELL_REDIR_OPS):
            redirs.append(tok)
            pos += 1
            if pos < n and tokens[pos].kind == "word":
                redirs.append(tokens[pos])
                pos += 1
            continue
        break
    return redirs, pos


def _parse_shell_stage(
    tokens: list[ShellToken],
    pos: int,
    stop_keywords: frozenset[str],
    *,
    stop_on_rparen: bool,
    stop_on_case_term: bool,
) -> tuple[ShellStage | None, int]:
    """Parses one pipeline stage (either a compound command with inner pipelines or a simple command)."""
    n = len(tokens)
    # Skip leading pipeline/command prefixes (`!`, `time [-p] [--]`, `coproc [NAME]`).
    while pos < n:
        if _is_unquoted_kw(tokens[pos], "!"):
            pos += 1
            continue
        if _is_unquoted_kw(tokens[pos], "time"):
            pos += 1
            if pos < n and tokens[pos].kind == "word" and tokens[pos].text == "-p":
                pos += 1
            if pos < n and tokens[pos].kind == "word" and tokens[pos].text == "--":
                pos += 1
            continue
        if _is_unquoted_kw(tokens[pos], "coproc"):
            pos += 1
            # `coproc NAME <compound>`: skip NAME when followed by a compound-command starter.
            if (
                pos + 1 < n
                and tokens[pos].kind == "word"
                and not _is_unquoted_kw(
                    tokens[pos], "{", "if", "for", "while", "until", "select", "case"
                )
                and (
                    (tokens[pos + 1].kind == "op" and tokens[pos + 1].text == "(")
                    or _is_unquoted_kw(
                        tokens[pos + 1], "{", "if", "for", "while", "until", "select", "case"
                    )
                )
            ):
                pos += 1
            continue
        break
    if pos >= n:
        return None, pos

    tok = tokens[pos]
    if stop_on_rparen and tok.kind == "op" and tok.text == ")":
        return None, pos
    if stop_on_case_term and tok.kind == "op" and tok.text in {";;", ";&", ";;&"}:
        return None, pos
    if stop_keywords and _is_unquoted_kw(tok, *stop_keywords):
        return None, pos

    # 0. Function definitions: `function <name> [()] <compound>` and `<name> () <compound>`.
    if _is_unquoted_kw(tok, "function") and pos + 1 < n and tokens[pos + 1].kind == "word":
        pos += 2
        if (
            pos + 1 < n
            and tokens[pos].kind == "op"
            and tokens[pos].text == "("
            and tokens[pos + 1].kind == "op"
            and tokens[pos + 1].text == ")"
        ):
            pos += 2
        while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
            pos += 1
        return _parse_shell_stage(
            tokens,
            pos,
            stop_keywords,
            stop_on_rparen=stop_on_rparen,
            stop_on_case_term=stop_on_case_term,
        )
    if (
        tok.kind == "word"
        and pos + 2 < n
        and tokens[pos + 1].kind == "op"
        and tokens[pos + 1].text == "("
        and tokens[pos + 2].kind == "op"
        and tokens[pos + 2].text == ")"
    ):
        pos += 3
        while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
            pos += 1
        return _parse_shell_stage(
            tokens,
            pos,
            stop_keywords,
            stop_on_rparen=stop_on_rparen,
            stop_on_case_term=stop_on_case_term,
        )

    # 1. Subshell `( ... )`.
    if tok.kind == "op" and tok.text == "(":
        sub_pipelines, pos = _parse_shell_list(
            tokens, pos + 1, frozenset(), stop_on_rparen=True, stop_on_case_term=False
        )
        if pos < n and tokens[pos].kind == "op" and tokens[pos].text == ")":
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(sub_pipelines)), pos

    # 2. Brace group `{ ...; }`.
    if _is_unquoted_kw(tok, "{"):
        sub_pipelines, pos = _parse_shell_list(
            tokens, pos + 1, frozenset({"}"}), stop_on_rparen=False, stop_on_case_term=False
        )
        if pos < n and _is_unquoted_kw(tokens[pos], "}"):
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(sub_pipelines)), pos

    # 3. `if ... then ... [elif ... then ...] [else ...] fi`.
    if _is_unquoted_kw(tok, "if"):
        sub_pipelines, pos = _parse_shell_list(
            tokens, pos + 1, frozenset({"fi"}), stop_on_rparen=False, stop_on_case_term=False
        )
        if pos < n and _is_unquoted_kw(tokens[pos], "fi"):
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(sub_pipelines)), pos

    # 4. `while` / `until` ... `do` ... `done`.
    if _is_unquoted_kw(tok, "while", "until"):
        sub_pipelines, pos = _parse_shell_list(
            tokens, pos + 1, frozenset({"done"}), stop_on_rparen=False, stop_on_case_term=False
        )
        if pos < n and _is_unquoted_kw(tokens[pos], "done"):
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(sub_pipelines)), pos

    # 5. `for` / `select` ... `do` ... `done` (or Bash `for ((...)) { ... }`).
    if _is_unquoted_kw(tok, "for", "select"):
        pos += 1
        if pos < n and tokens[pos].kind == "word":
            # Skip loop variable or C-style `((...))` arithmetic header token.
            pos += 1
        while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
            pos += 1
        if pos < n and _is_unquoted_kw(tokens[pos], "in"):
            pos += 1
            while pos < n and not (
                tokens[pos].kind == "op" and tokens[pos].text in {";", "\n"}
            ):
                pos += 1
        while pos < n and tokens[pos].kind == "op" and tokens[pos].text in {";", "\n"}:
            pos += 1
        end_kw = "done"
        if pos < n and _is_unquoted_kw(tokens[pos], "{"):
            pos += 1
            end_kw = "}"
        elif pos < n and _is_unquoted_kw(tokens[pos], "do"):
            pos += 1
        sub_pipelines, pos = _parse_shell_list(
            tokens, pos, frozenset({end_kw}), stop_on_rparen=False, stop_on_case_term=False
        )
        if pos < n and _is_unquoted_kw(tokens[pos], end_kw):
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(sub_pipelines)), pos

    # 6. `case <word> in ... esac`.
    if _is_unquoted_kw(tok, "case"):
        pos += 1
        if pos < n:
            # Unconditionally consume the subject word (even if literally `in` or `esac`).
            pos += 1
        while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
            pos += 1
        if pos < n and _is_unquoted_kw(tokens[pos], "in"):
            pos += 1
        arm_pipelines: list[ShellPipeline] = []
        while pos < n:
            while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
                pos += 1
            if pos >= n or _is_unquoted_kw(tokens[pos], "esac"):
                break
            pat_start = pos
            while (
                pos < n
                and tokens[pos].kind != "case_rparen"
                and not (tokens[pos].kind == "op" and tokens[pos].text in {";;", ";&", ";;&"})
            ):
                pos += 1
            if pos < n and tokens[pos].kind == "case_rparen":
                pos += 1
            elif pos >= n:
                # Fail-safe if malformed/unlexed case lacks `case_rparen`: rewind rather than swallowing to EOF.
                pos = pat_start
                break
            sub_p, pos = _parse_shell_list(
                tokens, pos, frozenset({"esac"}), stop_on_rparen=False, stop_on_case_term=True
            )
            arm_pipelines.extend(sub_p)
            if pos < n and tokens[pos].kind == "op" and tokens[pos].text in {";;", ";&", ";;&"}:
                pos += 1
        if pos < n and _is_unquoted_kw(tokens[pos], "esac"):
            pos += 1
        redirs, pos = _consume_trailing_redirs(tokens, pos)
        return ShellStage(tuple(redirs), tuple(arm_pipelines)), pos

    # 7. Simple command stage (preserves balanced inner `(...)` such as Bash array assignments `a=(1 2)`).
    cmd_tokens: list[ShellToken] = []
    inner_paren_depth = 0
    while pos < n:
        cur = tokens[pos]
        if cur.kind == "op" and cur.text == "(":
            inner_paren_depth += 1
            cmd_tokens.append(cur)
            pos += 1
            continue
        if cur.kind == "op" and cur.text == ")":
            if inner_paren_depth > 0:
                inner_paren_depth -= 1
                cmd_tokens.append(cur)
                pos += 1
                continue
            break
        if inner_paren_depth == 0 and cur.kind == "op" and cur.text in {
            "|",
            "|&",
            ";",
            "&",
            "&&",
            "||",
            "\n",
            ";;",
            ";&",
            ";;&",
        }:
            break
        if not cmd_tokens and stop_keywords and _is_unquoted_kw(cur, *stop_keywords):
            break
        cmd_tokens.append(cur)
        pos += 1
    if not cmd_tokens:
        return None, pos
    return ShellStage(tuple(cmd_tokens)), pos


def _parse_shell_list(
    tokens: list[ShellToken],
    pos: int,
    stop_keywords: frozenset[str],
    *,
    stop_on_rparen: bool,
    stop_on_case_term: bool,
) -> tuple[list[ShellPipeline], int]:
    """Parses a list of pipelines separated by `;`, `&`, `&&`, `||`, `\\n`, and compound-clause keywords."""
    pipelines: list[ShellPipeline] = []
    n = len(tokens)
    while pos < n:
        # Skip list separators and compound-clause separator keywords (`then`/`else`/`elif`/`do`).
        while pos < n and (
            (tokens[pos].kind == "op" and tokens[pos].text in {"\n", ";", "&", "&&", "||"})
            or _is_unquoted_kw(tokens[pos], *COMPOUND_SEP_KEYWORDS)
        ):
            pos += 1
        if pos >= n:
            break
        if stop_on_rparen and tokens[pos].kind == "op" and tokens[pos].text == ")":
            break
        if stop_on_case_term and tokens[pos].kind == "op" and tokens[pos].text in {
            ";;",
            ";&",
            ";;&",
        }:
            break
        if stop_keywords and _is_unquoted_kw(tokens[pos], *stop_keywords):
            break

        stages: list[ShellStage] = []
        start_pos = pos
        while pos < n:
            stage, next_pos = _parse_shell_stage(
                tokens,
                pos,
                stop_keywords,
                stop_on_rparen=stop_on_rparen,
                stop_on_case_term=stop_on_case_term,
            )
            pos = next_pos
            if stage is not None:
                stages.append(stage)
            if pos < n and tokens[pos].kind == "op" and tokens[pos].text in {"|", "|&"}:
                pos += 1
                while pos < n and tokens[pos].kind == "op" and tokens[pos].text == "\n":
                    pos += 1
                continue
            break
        if stages:
            pipelines.append(ShellPipeline(tuple(stages)))
        if pos == start_pos:
            # Guarantee forward progress on malformed tokens (e.g., stray `)` or `;;`).
            pos += 1
    return pipelines, pos


def _parse_shell_pipelines(tokens: list[ShellToken]) -> list[ShellPipeline]:
    """Parses lexed shell tokens into structured `ShellPipeline`s preserving compound-command boundaries."""
    pipelines, _ = _parse_shell_list(
        tokens, 0, frozenset(), stop_on_rparen=False, stop_on_case_term=False
    )
    return pipelines


def _unwrap_command_tokens(
    tokens: list[ShellToken],
    nested_scripts: list[str],
) -> list[ShellToken]:
    """Strips shell keywords, env assignments, variable prefixes, and wrappers (sudo/env/timeout/xargs/nice/ionice/exec/command)."""
    tokens = list(tokens)
    i = 0
    n = len(tokens)
    env_splices = 0
    while i < n:
        tok = tokens[i].text
        if (
            (not tokens[i].quoted and tok in SHELL_KEYWORDS)
            or ENV_ASSIGN_RE.match(tok)
            or SHELL_VAR_PREFIX_RE.match(tok)
        ):
            i += 1
            continue
        base = os.path.basename(tok)
        if base == "sudo":
            i += 1
            saw_shell_flag = False
            while i < n and tokens[i].text.startswith("-"):
                flag = tokens[i].text
                if flag == "--":
                    i += 1
                    break
                if flag in {"-s", "--shell", "-i", "--login"}:
                    saw_shell_flag = True
                    i += 1
                    continue
                if ("=" not in flag and flag in SUDO_VALUE_FLAGS) or _short_flag_consumes_next(
                    flag, SUDO_VALUE_SHORT_CHARS
                ):
                    if flag.startswith("-") and not flag.startswith("--"):
                        prefix_chars = flag[1:-1]
                        if any(ch in {"s", "i"} for ch in prefix_chars):
                            saw_shell_flag = True
                    i += 2
                    continue
                if flag.startswith("-") and not flag.startswith("--"):
                    # Check combined short flags before any value-taking char that consumed its inline arg.
                    for ch in flag[1:]:
                        if ch in SUDO_VALUE_SHORT_CHARS:
                            break
                        if ch in {"s", "i"}:
                            saw_shell_flag = True
                i += 1
            if saw_shell_flag:
                if i >= n:
                    return [ShellToken("sh", "word")]
                rest = tokens[i:]
                combined_subs = tuple(sub for t in rest for sub in t.cmd_subs)
                return [
                    ShellToken("sh", "word"),
                    ShellToken("-c", "word"),
                    ShellToken(" ".join(t.text for t in rest), "word", cmd_subs=combined_subs),
                ]
            continue
        if base == "env":
            i += 1
            while i < n and (tokens[i].text.startswith("-") or ENV_ASSIGN_RE.match(tokens[i].text)):
                flag = tokens[i].text
                if flag == "--":
                    i += 1
                    break
                split_val: str | None = None
                src_tok: ShellToken | None = None
                after_s = i + 1
                if flag in {"-S", "--split-string"} or (
                    _short_flag_consumes_next(flag, ENV_VALUE_SHORT_CHARS | {"S"})
                    and flag[-1] == "S"
                ):
                    if i + 1 < n:
                        src_tok = tokens[i + 1]
                        split_val = src_tok.text
                    after_s = i + 2
                elif flag.startswith("--split-string="):
                    src_tok = tokens[i]
                    split_val = flag.split("=", 1)[1]
                    after_s = i + 1
                elif (
                    flag.startswith("-")
                    and not flag.startswith("--")
                    and "S" in flag[1:]
                    and "=" not in flag[1 : flag.index("S")]
                    and not any(
                        ch in ENV_VALUE_SHORT_CHARS for ch in flag[1 : flag.index("S")]
                    )
                ):
                    src_tok = tokens[i]
                    s_pos = flag.index("S")
                    split_val = flag[s_pos + 1 :]
                    after_s = i + 1

                if split_val is not None:
                    if any(ch in SHELL_OP_CHARS or ch == "`" for ch in split_val):
                        nested_scripts.append(split_val)
                    if env_splices < 8:
                        env_splices += 1
                        try:
                            raw_parts = shlex.split(split_val)
                        except ValueError:
                            raw_parts = split_val.split()
                        src_subs = src_tok.cmd_subs if src_tok is not None else ()
                        spliced: list[ShellToken] = []
                        matched_any_sub = False
                        for part in raw_parts:
                            part_subs = tuple(
                                sub
                                for sub in src_subs
                                if sub in part or f"$({sub})" in part or f"`{sub}`" in part
                            )
                            if part_subs:
                                matched_any_sub = True
                            spliced.append(ShellToken(part, "word", cmd_subs=part_subs))
                        if src_subs and not matched_any_sub and spliced:
                            last = spliced[-1]
                            spliced[-1] = ShellToken(last.text, last.kind, cmd_subs=src_subs)
                        tokens = tokens[:i] + spliced + tokens[after_s:]
                        n = len(tokens)
                    else:
                        i = after_s
                    continue
                if ("=" not in flag and flag in ENV_VALUE_FLAGS) or _short_flag_consumes_next(
                    flag, ENV_VALUE_SHORT_CHARS
                ):
                    i += 2
                else:
                    i += 1
            continue
        if base in {"builtin", "coproc", "command", "exec", "nohup", "time", "nice", "ionice"}:
            val_flags: frozenset[str] = frozenset()
            val_short: frozenset[str] = frozenset()
            if base == "nice":
                val_flags, val_short = NICE_VALUE_FLAGS, NICE_VALUE_SHORT_CHARS
            elif base == "ionice":
                val_flags, val_short = IONICE_VALUE_FLAGS, IONICE_VALUE_SHORT_CHARS
            elif base == "exec":
                val_flags, val_short = EXEC_VALUE_FLAGS, EXEC_VALUE_SHORT_CHARS
            i += 1
            is_command_query = False
            while i < n and tokens[i].text.startswith("-"):
                flag = tokens[i].text
                if flag == "--":
                    i += 1
                    break
                if base == "command" and not flag.startswith("--") and any(
                    ch in {"v", "V"} for ch in flag[1:]
                ):
                    is_command_query = True
                if (val_flags and "=" not in flag and flag in val_flags) or (
                    val_short and _short_flag_consumes_next(flag, val_short)
                ):
                    i += 2
                else:
                    i += 1
            if is_command_query:
                return []
            continue
        if base == "timeout":
            i += 1
            while i < n and tokens[i].text.startswith("-"):
                flag = tokens[i].text
                if flag == "--":
                    i += 1
                    break
                if ("=" not in flag and flag in TIMEOUT_VALUE_FLAGS) or _short_flag_consumes_next(
                    flag, TIMEOUT_VALUE_SHORT_CHARS
                ):
                    i += 2
                else:
                    i += 1
            if i < n:
                # Skip duration positional argument.
                i += 1
            continue
        if base == "xargs":
            i += 1
            while i < n and tokens[i].text.startswith("-"):
                flag = tokens[i].text
                if flag == "--":
                    i += 1
                    break
                if flag in {"-l", "--max-lines"} and i + 1 < n and tokens[i + 1].text.isdigit():
                    i += 2
                    continue
                if ("=" not in flag and flag in XARGS_VALUE_FLAGS) or _short_flag_consumes_next(
                    flag, XARGS_VALUE_SHORT_CHARS
                ):
                    i += 2
                else:
                    i += 1
            continue
        break
    return tokens[i:]


def _extract_shell_wrapper_scripts(
    cmd_tokens: list[ShellToken],
) -> tuple[bool, list[ShellToken], list[str]]:
    """Extracts nested script tokens and text from POSIX `sh`/`bash` `-c` (handling `--rcfile`, `--init-file`, `-o`/`-O`, `-oc`, `+o`, `--`, `-`) and `eval`."""
    if not cmd_tokens:
        return False, [], []
    base = os.path.basename(cmd_tokens[0].text)
    if base == "eval":
        eval_args = cmd_tokens[1:]
        if eval_args and eval_args[0].text == "--":
            eval_args = eval_args[1:]
        body = " ".join(tok.text for tok in eval_args).strip()
        return True, eval_args, ([body] if body else [])
    if base not in SHELL_C_WRAPPERS:
        return False, [], []
    idx = 1
    n = len(cmd_tokens)
    saw_c = False
    while idx < n:
        tok = cmd_tokens[idx].text
        if tok in {"--", "-"}:
            idx += 1
            break
        if len(tok) < 2 or tok[0] not in {"-", "+"}:
            break
        if tok in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
            idx += 2
            continue
        if tok.startswith("--"):
            idx += 1
            continue
        short = tok[1:]
        if tok[0] == "-" and "c" in short:
            saw_c = True
        idx += 1 + short.count("o") + short.count("O")
    if saw_c:
        if idx < n:
            return True, [cmd_tokens[idx]], [cmd_tokens[idx].text]
        return True, [], []
    return False, [], []


def _extract_python_c_token(cmd_tokens: list[ShellToken]) -> ShellToken | None:
    """Returns the inline script token when `python`/`python3` is invoked with `-c`."""
    if not cmd_tokens or not PYTHON_CMD_RE.match(os.path.basename(cmd_tokens[0].text)):
        return None
    idx = 1
    n = len(cmd_tokens)
    while idx < n:
        tok = cmd_tokens[idx].text
        if tok in {"--", "-"} or not tok.startswith("-"):
            return None
        if tok == "--check-hash-based-pycs":
            idx += 2
            continue
        if tok.startswith("--"):
            idx += 1
            continue
        chars = tok[1:]
        for pos, ch in enumerate(chars):
            if ch in {"W", "X"}:
                idx += 2 if pos == len(chars) - 1 else 1
                break
            if ch == "m":
                return None
            if ch == "c":
                if pos == len(chars) - 1:
                    return cmd_tokens[idx + 1] if idx + 1 < n else None
                return cmd_tokens[idx]
        else:
            idx += 1
    return None


def _tokens_cmd_sub_downloader(tokens: list[ShellToken], *, _depth: int = 0) -> str | None:
    """Returns the downloader basename if any token carries a command substitution invoking curl/wget/fetch."""
    for tok in tokens:
        for sub in tok.cmd_subs:
            dl = _script_invokes_downloader(sub, _depth=_depth + 1)
            if dl is not None:
                return dl
    return None


def _segment_invokes_downloader(seg: list[ShellToken], *, _depth: int = 0) -> str | None:
    """Returns the downloader basename if a simple segment invokes curl/wget/fetch directly or via wrappers/here-strings/here-docs/substitutions."""
    if _depth > 8 or not seg:
        return None
    seg_clean, herestrings, heredocs = _extract_segment_io(seg)
    inner_nested: list[str] = []
    cmd = _unwrap_command_tokens(seg_clean, inner_nested)
    if cmd:
        base = os.path.basename(cmd[0].text)
        if base in DOWNLOADER_CMDS:
            return base
        _is_wrapper, _wrapper_tokens, wrapper_scripts = _extract_shell_wrapper_scripts(cmd)
        for ws in wrapper_scripts:
            dl = _script_invokes_downloader(ws, _depth=_depth + 1)
            if dl is not None:
                return dl
        if base in SHELL_WRAPPERS:
            for hs in herestrings:
                dl = _script_invokes_downloader(hs.text, _depth=_depth + 1)
                if dl is not None:
                    return dl
            for body, expand in heredocs:
                effective_body = _unescape_heredoc_body(body) if expand else body
                dl = _script_invokes_downloader(effective_body, _depth=_depth + 1)
                if dl is not None:
                    return dl
    for ns in inner_nested:
        dl = _script_invokes_downloader(ns, _depth=_depth + 1)
        if dl is not None:
            return dl
    for tok in seg:
        for sub in (*tok.cmd_subs, *tok.in_proc_subs, *tok.out_proc_subs):
            dl = _script_invokes_downloader(sub, _depth=_depth + 1)
            if dl is not None:
                return dl
    for body, expand in heredocs:
        if expand:
            for sub in _extract_heredoc_cmd_subs(body):
                dl = _script_invokes_downloader(sub, _depth=_depth + 1)
                if dl is not None:
                    return dl
    return None


def _stage_invokes_downloader(stage: ShellStage, *, _depth: int = 0) -> str | None:
    """Returns the downloader basename if a simple or compound pipeline stage invokes curl/wget/fetch."""
    if _depth > 8:
        return None
    if stage.tokens:
        dl = _segment_invokes_downloader(list(stage.tokens), _depth=_depth + 1)
        if dl is not None:
            return dl
    for sub_p in stage.sub_pipelines:
        for sub_stage in sub_p.stages:
            dl = _stage_invokes_downloader(sub_stage, _depth=_depth + 1)
            if dl is not None:
                return dl
    return None


def _script_invokes_downloader(script: str, *, _depth: int = 0) -> str | None:
    """Recursively checks whether `script` invokes curl/wget/fetch directly or inside wrappers/substitutions."""
    if _depth > 8:
        return None
    tokens = _lex_shell_script(script)
    for pipeline in _parse_shell_pipelines(tokens):
        for stage in pipeline.stages:
            dl = _stage_invokes_downloader(stage, _depth=_depth + 1)
            if dl is not None:
                return dl
    return None


def _stage_invokes_interpreter(stage: ShellStage, *, _depth: int = 0) -> str | None:
    """Returns the interpreter basename if a pipeline stage (simple or compound) invokes an interpreter or `>(interpreter)`."""
    if _depth > 8:
        return None
    if stage.tokens:
        seg_clean, _hs, _hd = _extract_segment_io(list(stage.tokens))
        inner_nested: list[str] = []
        cmd = _unwrap_command_tokens(seg_clean, inner_nested)
        if cmd:
            base = os.path.basename(cmd[0].text)
            if PIPE_INTERPRETER_RE.match(base):
                return base
        for ns in inner_nested:
            interp = _script_invokes_interpreter(ns, _depth=_depth + 1)
            if interp is not None:
                return interp
        for tok in stage.tokens:
            for psub in tok.out_proc_subs:
                interp = _script_invokes_interpreter(psub, _depth=_depth + 1)
                if interp is not None:
                    return interp
    for sub_p in stage.sub_pipelines:
        for sub_stage in sub_p.stages:
            interp = _stage_invokes_interpreter(sub_stage, _depth=_depth + 1)
            if interp is not None:
                return interp
    return None


def _script_invokes_interpreter(script: str, *, _depth: int = 0) -> str | None:
    """Returns the interpreter basename if `script` invokes a shell/script interpreter directly or via wrappers/output process substitutions."""
    if _depth > 8:
        return None
    tokens = _lex_shell_script(script)
    for pipeline in _parse_shell_pipelines(tokens):
        for stage in pipeline.stages:
            interp = _stage_invokes_interpreter(stage, _depth=_depth + 1)
            if interp is not None:
                return interp
    return None


def _out_proc_subs_interpreter(out_proc_subs: list[str]) -> str | None:
    """Returns the interpreter basename if any `>(...)` output process substitution invokes an interpreter."""
    for psub in out_proc_subs:
        interp = _script_invokes_interpreter(psub)
        if interp is not None:
            return interp
    return None


def _script_is_shell_wrapper(script: str, *, _depth: int = 0) -> bool:
    """Returns True when `script` invokes a shell wrapper (`sh`/`bash`/`source`/`.`/`sudo -s`)."""
    if _depth > 8:
        return False
    tokens = _lex_shell_script(script)
    return any(
        _stage_is_shell_wrapper(stage, _depth=_depth + 1)
        for pipeline in _parse_shell_pipelines(tokens)
        for stage in pipeline.stages
    )


def _stage_is_shell_wrapper(stage: ShellStage, *, _depth: int = 0) -> bool:
    """Returns True when a stage invokes a shell wrapper (`sh`/`bash`/`source`/`.`/`sudo -s`) directly or via `>(...)`."""
    if _depth > 8:
        return False
    if stage.tokens:
        seg_clean, _hs, _hd = _extract_segment_io(list(stage.tokens))
        cmd = _unwrap_command_tokens(seg_clean, [])
        if cmd and os.path.basename(cmd[0].text) in SHELL_WRAPPERS:
            return True
        for tok in stage.tokens:
            for psub in tok.out_proc_subs:
                if _script_is_shell_wrapper(psub, _depth=_depth + 1):
                    return True
    return any(
        _stage_is_shell_wrapper(sub_stage, _depth=_depth + 1)
        for sub_p in stage.sub_pipelines
        for sub_stage in sub_p.stages
    )


def _collect_stage_io_scripts(stage: ShellStage) -> list[str]:
    """Collects here-string and here-doc bodies attached to a stage (e.g., `cat <<'EOF' | sh`, `cat <<< '...' | sh`)."""
    scripts: list[str] = []
    if stage.tokens:
        _clean, herestrings, heredocs = _extract_segment_io(list(stage.tokens))
        scripts.extend(tok.text for tok in herestrings)
        scripts.extend(_unescape_heredoc_body(body) if expand else body for body, expand in heredocs)
    for sub_p in stage.sub_pipelines:
        for sub_stage in sub_p.stages:
            scripts.extend(_collect_stage_io_scripts(sub_stage))
    return scripts


def _collect_script_io_scripts(script: str, *, _depth: int = 0) -> list[str]:
    """Collects here-string and here-doc bodies from an input process substitution (`bash <(cat <<< '...')`)."""
    if _depth > 4:
        return []
    scripts: list[str] = []
    tokens = _lex_shell_script(script)
    for pipeline in _parse_shell_pipelines(tokens):
        for stage in pipeline.stages:
            scripts.extend(_collect_stage_io_scripts(stage))
    return scripts


def _first_subcommand(
    args: list[str],
    value_flags: frozenset[str],
    *,
    value_short_chars: frozenset[str] = frozenset(),
    skip_plus: bool = False,
) -> tuple[str | None, int]:
    """Returns the first non-option subcommand and its index after skipping global flags and value-flag arguments."""
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            idx += 1
            break
        if skip_plus and tok.startswith("+"):
            idx += 1
            continue
        if tok.startswith("-"):
            if ("=" not in tok and tok in value_flags) or (
                value_short_chars and _short_flag_consumes_next(tok, value_short_chars)
            ):
                idx += 2
            else:
                idx += 1
            continue
        return tok, idx
    return (args[idx], idx) if idx < n else (None, idx)


def _check_apt_install_tokens(
    cmd_tokens: list[str],
    w_rel: str,
    tools_by_name: dict[str, DepEntry],
    host_pkgs_by_name: dict[str, DepEntry],
    findings: list[Finding],
) -> None:
    """Validates apt/apt-get/aptitude install/reinstall/build-dep packages against exact Debian pins and deps.txt."""
    n = len(cmd_tokens)
    j = 1
    while j < n and cmd_tokens[j].startswith("-"):
        tok = cmd_tokens[j]
        if ("=" not in tok and tok in APT_VALUE_FLAGS) or _short_flag_consumes_next(
            tok, APT_VALUE_SHORT_CHARS
        ):
            j += 2
        else:
            j += 1
    if j >= n:
        return
    subcmd = cmd_tokens[j]
    if subcmd == "build-dep":
        findings.append(
            Finding(
                "WORKFLOW_UNVETTED_INSTALLER",
                w_rel,
                f"unpinned `{os.path.basename(cmd_tokens[0])} build-dep` is forbidden in workflows; pin exact packages in deps.txt",
            )
        )
        return
    if subcmd not in {"install", "reinstall"}:
        return

    k = j + 1
    skip_next = False
    while k < n:
        arg = cmd_tokens[k]
        if skip_next:
            skip_next = False
            k += 1
            continue
        if ("=" not in arg and arg in APT_VALUE_FLAGS) or _short_flag_consumes_next(
            arg, APT_VALUE_SHORT_CHARS
        ):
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
            k += 1
            continue
        pkg, deb_ver = arg.split("=", 1)
        if not EXACT_DEB_VERSION_RE.fullmatch(deb_ver):
            findings.append(
                Finding(
                    "WORKFLOW_APT_UNPINNED",
                    w_rel,
                    f"apt package `{arg}` version `{deb_ver}` must be an exact Debian version without wildcards",
                )
            )
            k += 1
            continue
        dep_name = APT_TOOL_DEP_MAP.get(pkg)
        if dep_name is not None:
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
        elif pkg in host_pkgs_by_name:
            host_entry = host_pkgs_by_name[pkg]
            if host_entry.pin != deb_ver:
                findings.append(
                    Finding(
                        "DEP_PIN_MISMATCH",
                        w_rel,
                        f"workflow apt package `{arg}` version `{deb_ver}` differs from deps.txt `host-pkg | {pkg}` pin `{host_entry.pin}`",
                    )
                )
        else:
            findings.append(
                Finding(
                    "DEP_UNLISTED",
                    w_rel,
                    f"workflow apt package `{pkg}` is not mapped to a deps.txt `tool` or `host-pkg` entry",
                )
            )
        k += 1


def _check_single_workflow_command(
    cmd_tokens: list[str],
    w_rel: str,
    tools_by_name: dict[str, DepEntry],
    host_pkgs_by_name: dict[str, DepEntry],
    findings: list[Finding],
) -> None:
    if not cmd_tokens:
        return
    base = os.path.basename(cmd_tokens[0])

    if base in APT_CMDS:
        _check_apt_install_tokens(cmd_tokens, w_rel, tools_by_name, host_pkgs_by_name, findings)
        return

    if PIP_CMD_RE.match(base) or base == "pipx":
        subcmd, _ = _first_subcommand(
            cmd_tokens[1:],
            PIP_GLOBAL_VALUE_FLAGS,
            value_short_chars=PIP_GLOBAL_VALUE_SHORT_CHARS,
        )
        if subcmd == "install":
            findings.append(
                Finding(
                    "WORKFLOW_UNVETTED_INSTALLER",
                    w_rel,
                    f"unvetted `{base} install` is forbidden in workflows; pin prerequisites in deps.txt",
                )
            )
        return

    if PYTHON_CMD_RE.match(base):
        idx = 1
        n = len(cmd_tokens)
        while idx < n:
            tok = cmd_tokens[idx]
            if tok in {"--", "-"} or not tok.startswith("-"):
                break
            if tok == "--check-hash-based-pycs":
                idx += 2
                continue
            if tok.startswith("--"):
                idx += 1
                continue
            chars = tok[1:]
            handled = False
            for pos, ch in enumerate(chars):
                if ch == "c":
                    handled = True
                    idx = n
                    break
                if ch in {"W", "X"}:
                    handled = True
                    idx += 2 if pos == len(chars) - 1 else 1
                    break
                if ch == "m":
                    handled = True
                    if pos == len(chars) - 1:
                        mod = cmd_tokens[idx + 1] if idx + 1 < n else ""
                        rest_idx = idx + 2
                    else:
                        mod = chars[pos + 1 :]
                        rest_idx = idx + 1
                    if mod in {"pip", "pipx"} or mod.startswith(("pip.", "pipx.")):
                        subcmd, _ = _first_subcommand(
                            cmd_tokens[rest_idx:],
                            PIP_GLOBAL_VALUE_FLAGS,
                            value_short_chars=PIP_GLOBAL_VALUE_SHORT_CHARS,
                        )
                        if subcmd == "install":
                            findings.append(
                                Finding(
                                    "WORKFLOW_UNVETTED_INSTALLER",
                                    w_rel,
                                    f"unvetted `{base} -m {mod} install` is forbidden in workflows; pin prerequisites in deps.txt",
                                )
                            )
                    idx = n
                    break
            if not handled:
                idx += 1
        return

    if base == "uv":
        first_sub, first_idx = _first_subcommand(cmd_tokens[1:], UV_GLOBAL_VALUE_FLAGS)
        if first_sub in {"pip", "tool"}:
            rest = cmd_tokens[1 + first_idx + 1 :]
            second_sub, _ = _first_subcommand(
                rest,
                PIP_GLOBAL_VALUE_FLAGS | UV_GLOBAL_VALUE_FLAGS,
                value_short_chars=PIP_GLOBAL_VALUE_SHORT_CHARS,
            )
            if second_sub == "install":
                findings.append(
                    Finding(
                        "WORKFLOW_UNVETTED_INSTALLER",
                        w_rel,
                        f"unvetted `uv {first_sub} install` is forbidden in workflows; pin prerequisites in deps.txt",
                    )
                )
        return

    if base == "snap":
        subcmd, _ = _first_subcommand(cmd_tokens[1:], SNAP_GLOBAL_VALUE_FLAGS)
        if subcmd == "install":
            findings.append(
                Finding(
                    "WORKFLOW_UNVETTED_INSTALLER",
                    w_rel,
                    "unvetted `snap install` is forbidden in workflows; pin prerequisites in deps.txt",
                )
            )
        return

    if base == "cargo":
        subcmd, _ = _first_subcommand(
            cmd_tokens[1:],
            CARGO_GLOBAL_VALUE_FLAGS,
            value_short_chars=CARGO_GLOBAL_VALUE_SHORT_CHARS,
            skip_plus=True,
        )
        if subcmd in {"install", "binstall"}:
            findings.append(
                Finding(
                    "WORKFLOW_UNVETTED_INSTALLER",
                    w_rel,
                    f"unvetted `cargo {subcmd}` is forbidden in workflows; install SHA-256 verified pinned binaries instead",
                )
            )
        return

    if base == "dpkg":
        for tok in cmd_tokens[1:]:
            if tok == "--":
                break
            if tok in {"-i", "--install", "--unpack"} or (
                tok.startswith("-") and not tok.startswith("--") and "i" in tok[1:]
            ):
                findings.append(
                    Finding(
                        "WORKFLOW_UNVETTED_INSTALLER",
                        w_rel,
                        f"unvetted `dpkg {tok}` is forbidden in workflows; pin prerequisites in deps.txt",
                    )
                )
                break


def _check_shell_pipeline(
    pipeline: ShellPipeline,
    w_rel: str,
    tools_by_name: dict[str, DepEntry],
    host_pkgs_by_name: dict[str, DepEntry],
    nested_scripts: list[str],
    findings: list[Finding],
) -> None:
    has_pipe = len(pipeline.stages) >= 2
    pipe_downloader_seen: str | None = None
    pipe_flagged = False
    upstream_io_scripts: list[str] = []

    # 1. Check pipeline-level downloader -> interpreter (`|`/`|&`), same/compound-stage `> >(sh)`,
    # and upstream here-doc/here-string piped into a downstream shell wrapper (`cat <<'EOF' | sh`).
    for stage in pipeline.stages:
        if has_pipe and not pipe_flagged and pipe_downloader_seen is not None:
            interp = _stage_invokes_interpreter(stage)
            if interp is not None:
                findings.append(
                    Finding(
                        "WORKFLOW_PIPE_TO_SHELL",
                        w_rel,
                        f"piping `{pipe_downloader_seen}` output to `{interp}` is forbidden in workflows",
                    )
                )
                pipe_flagged = True

        if has_pipe and upstream_io_scripts and _stage_is_shell_wrapper(stage):
            nested_scripts.extend(upstream_io_scripts)

        stage_out_psubs = [psub for tok in stage.tokens for psub in tok.out_proc_subs]
        if stage_out_psubs and any(_script_is_shell_wrapper(psub) for psub in stage_out_psubs):
            nested_scripts.extend(_collect_stage_io_scripts(stage))
        stage_dl = _stage_invokes_downloader(stage)
        if stage_dl is not None:
            if stage_out_psubs:
                interp = _out_proc_subs_interpreter(stage_out_psubs)
                if interp is not None:
                    findings.append(
                        Finding(
                            "WORKFLOW_PIPE_TO_SHELL",
                            w_rel,
                            f"redirecting `{stage_dl}` output into process substitution `>({interp} ...)` is forbidden in workflows",
                        )
                    )
            if has_pipe and pipe_downloader_seen is None:
                pipe_downloader_seen = stage_dl

        if has_pipe:
            upstream_io_scripts.extend(_collect_stage_io_scripts(stage))

    # 2. Recurse into compound-stage inner pipelines and inspect each stage's command/redirections.
    for stage in pipeline.stages:
        for sub_p in stage.sub_pipelines:
            _check_shell_pipeline(
                sub_p, w_rel, tools_by_name, host_pkgs_by_name, nested_scripts, findings
            )

        if not stage.tokens:
            continue
        seg_clean, herestrings, heredocs = _extract_segment_io(list(stage.tokens))
        cmd = _unwrap_command_tokens(seg_clean, nested_scripts)

        if not cmd:
            if stage.sub_pipelines and (herestrings or heredocs):
                interp = _stage_invokes_interpreter(stage)
                if interp is not None:
                    hs_dl = _tokens_cmd_sub_downloader(herestrings)
                    if hs_dl is not None:
                        findings.append(
                            Finding(
                                "WORKFLOW_PIPE_TO_SHELL",
                                w_rel,
                                f"feeding `{hs_dl}` output into `{interp}` via here-string (`<<<`) is forbidden in workflows",
                            )
                        )
                    for body, expand in heredocs:
                        if expand:
                            for sub in _extract_heredoc_cmd_subs(body):
                                hd_dl = _script_invokes_downloader(sub)
                                if hd_dl is not None:
                                    findings.append(
                                        Finding(
                                            "WORKFLOW_PIPE_TO_SHELL",
                                            w_rel,
                                            f"feeding `{hd_dl}` output into `{interp}` via here-doc (`<<`) is forbidden in workflows",
                                        )
                                    )
                                    break
                if _stage_is_shell_wrapper(stage):
                    nested_scripts.extend(tok.text for tok in herestrings)
                    nested_scripts.extend(
                        _unescape_heredoc_body(body) if expand else body
                        for body, expand in heredocs
                    )
            continue

        base = os.path.basename(cmd[0].text)

        if base in SHELL_WRAPPERS:
            for tok in stage.tokens:
                for psub in tok.in_proc_subs:
                    nested_scripts.extend(_collect_script_io_scripts(psub))

        if herestrings:
            if PIPE_INTERPRETER_RE.match(base):
                hs_dl = _tokens_cmd_sub_downloader(herestrings)
                if hs_dl is not None:
                    findings.append(
                        Finding(
                            "WORKFLOW_PIPE_TO_SHELL",
                            w_rel,
                            f"feeding `{hs_dl}` output into `{base}` via here-string (`<<<`) is forbidden in workflows",
                        )
                    )
            if base in SHELL_WRAPPERS:
                nested_scripts.extend(tok.text for tok in herestrings)

        if heredocs:
            if PIPE_INTERPRETER_RE.match(base):
                for body, expand in heredocs:
                    if expand:
                        hd_dl: str | None = None
                        for sub in _extract_heredoc_cmd_subs(body):
                            hd_dl = _script_invokes_downloader(sub)
                            if hd_dl is not None:
                                break
                        if hd_dl is not None:
                            findings.append(
                                Finding(
                                    "WORKFLOW_PIPE_TO_SHELL",
                                    w_rel,
                                    f"feeding `{hd_dl}` output into `{base}` via here-doc (`<<`) is forbidden in workflows",
                                )
                            )
                            break
            if base in SHELL_WRAPPERS:
                nested_scripts.extend(
                    _unescape_heredoc_body(body) if expand else body
                    for body, expand in heredocs
                )

        is_exec_wrapper, wrapper_tokens, wrapper_scripts = _extract_shell_wrapper_scripts(cmd)
        if is_exec_wrapper:
            wrapper_dl = _tokens_cmd_sub_downloader(wrapper_tokens)
            if wrapper_dl is not None:
                findings.append(
                    Finding(
                        "WORKFLOW_PIPE_TO_SHELL",
                        w_rel,
                        f"executing `{wrapper_dl}` command substitution via `{base}` is forbidden in workflows",
                    )
                )
            nested_scripts.extend(wrapper_scripts)

        py_c_tok = _extract_python_c_token(cmd)
        if py_c_tok is not None:
            py_dl = _tokens_cmd_sub_downloader([py_c_tok])
            if py_dl is not None:
                findings.append(
                    Finding(
                        "WORKFLOW_PIPE_TO_SHELL",
                        w_rel,
                        f"executing `{py_dl}` command substitution via `{base} -c` is forbidden in workflows",
                    )
                )

        _check_single_workflow_command(
            [tok.text for tok in cmd], w_rel, tools_by_name, host_pkgs_by_name, findings
        )


def _check_workflow_run_installers(
    run_script: Any,
    w_rel: str,
    tools_by_name: dict[str, DepEntry],
    host_pkgs_by_name: dict[str, DepEntry],
    findings: list[Finding],
    *,
    _depth: int = 0,
) -> None:
    if not isinstance(run_script, str) or _depth > 8:
        return
    tokens = _lex_shell_script(run_script)
    nested_scripts: list[str] = []

    # 1. Inspect substitutions on all lexed tokens (including redirection targets, here-strings, and compound headers).
    for tok in tokens:
        nested_scripts.extend(tok.cmd_subs)
        for psub in tok.in_proc_subs:
            dl = _script_invokes_downloader(psub)
            if dl is not None:
                findings.append(
                    Finding(
                        "WORKFLOW_PIPE_TO_SHELL",
                        w_rel,
                        f"downloading and executing via process substitution (`<({dl} ...)`) is forbidden in workflows",
                    )
                )
            nested_scripts.append(psub)
        nested_scripts.extend(tok.out_proc_subs)
        if tok.heredoc_body is not None and tok.heredoc_expand:
            nested_scripts.extend(_extract_heredoc_cmd_subs(tok.heredoc_body))

    # 2. Parse structured pipelines (preserving subshell/brace/compound boundaries) and inspect every pipeline.
    for pipeline in _parse_shell_pipelines(tokens):
        _check_shell_pipeline(
            pipeline, w_rel, tools_by_name, host_pkgs_by_name, nested_scripts, findings
        )

    for nested in nested_scripts:
        _check_workflow_run_installers(
            nested,
            w_rel,
            tools_by_name,
            host_pkgs_by_name,
            findings,
            _depth=_depth + 1,
        )


def check_workflows(root: Path, dep_entries: list[DepEntry]) -> list[Finding]:
    findings: list[Finding] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.exists():
        return findings

    actions_by_name = {e.name: e for e in dep_entries if e.kind == "action"}
    tools_by_name = {e.name: e for e in dep_entries if e.kind == "tool"}
    host_pkgs_by_name = {e.name: e for e in dep_entries if e.kind == "host-pkg"}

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
                _check_workflow_run_installers(
                    step.get("run"), w_rel, tools_by_name, host_pkgs_by_name, findings
                )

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
    """Matches ARN/ECR account numbers, digit-bounded 12-digit IDs, and 4-4-4 IDs while excluding >=32-hex digests and UUIDs."""
    if AWS_ACCOUNT_RE.search(line):
        return True
    scrubbed = UUID_RE.sub(" ", line)
    scrubbed = HEX_DIGEST_RE.sub(" ", scrubbed)
    if DASHED_12_DIGIT_RE.search(scrubbed):
        return True
    for match in BARE_12_DIGIT_RE.finditer(scrubbed):
        digits = match.group(0)
        prev_ch = scrubbed[match.start() - 1] if match.start() > 0 else ""
        next_ch = scrubbed[match.end()] if match.end() < len(scrubbed) else ""
        if (
            not prev_ch.isalnum()
            and prev_ch != "."
            and not next_ch.isalnum()
            and (_is_compact_timestamp_12(digits) or _is_exact_gib_bytes(digits))
        ):
            continue
        return True
    return False


def check_hygiene(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(root):
        text = read_text_if_utf8(path)
        if text is None:
            continue
        if path == root / ".git" and GIT_WORKTREE_POINTER_RE.fullmatch(text):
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
