# Feature: WS0c
"""Read-only host cluster preflight validator and ring-pin version helper."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Callable, Sequence
from urllib.parse import unquote

import yaml
from jsonschema import Draft202012Validator, SchemaError

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_PATH = REPO_ROOT / "harness" / "preflight-checks.schema.json"
DEFAULT_CHECKS_PATH = REPO_ROOT / "harness" / "preflight-checks.yaml"
DEFAULT_DOC_PATH = REPO_ROOT / "docs" / "host-prerequisites.md"
DEFAULT_RING_PINS_PATH = REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml"
DEFAULT_DEPS_PATH = REPO_ROOT / "deps.txt"

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
ALL_PROFILES: tuple[str, ...] = (
    "standing-dev-host",
    "throwaway-probe-host",
    "production-host",
)

REQUIRED_HOST_IDS = frozenset(
    {
        "U7",
        "U8",
        "U13",
        "U15",
        "U16",
        "U18",
        "U21",
        "U22",
        "U23",
        "U24",
        "W13",
        "W17",
        "W30",
        "W41",
        "W42",
    }
)

ALLOWED_VERBS = frozenset({"get", "list", "head", "query"})
ALLOWED_KUBECTL_SUBCOMMANDS = frozenset(
    {"get", "describe", "version", "api-resources", "api-versions"}
)
FORBIDDEN_KUBECTL_RESOURCES = frozenset({"secret", "secrets"})
ALLOWED_KUBECTL_BOOL_FLAGS = frozenset(
    {
        "-A",
        "--all-namespaces",
        "--no-headers",
        "--show-labels",
        "--ignore-not-found",
    }
)
ALLOWED_KUBECTL_VALUE_FLAGS = frozenset(
    {
        "-n",
        "--namespace",
        "--context",
        "--request-timeout",
        "-o",
        "--output",
        "-l",
        "--selector",
        "--field-selector",
    }
)

# Exact (service, action) allowlist matching read-only cloud probes in preflight-checks.yaml.
ALLOWED_AWS_COMMANDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("eks", "describe-cluster"),
        ("ec2", "describe-instances"),
        ("bcm-data-exports", "get-export"),
    }
)
ALLOWED_AWS_GLOBAL_VALUE_FLAGS = frozenset(
    {
        "--region",
        "--profile",
        "--output",
        "--endpoint-url",
        "--ca-bundle",
        "--cli-read-timeout",
        "--cli-connect-timeout",
    }
)
ALLOWED_AWS_GLOBAL_BOOL_FLAGS = frozenset({"--no-paginate", "--no-cli-pager"})

# Strict read-only allowlist for curl flags (no data, upload, config-file, or insecure flags).
ALLOWED_CURL_SHORT_BOOL_CHARS = frozenset({"f", "s", "S", "I", "L"})
ALLOWED_CURL_LONG_BOOL_FLAGS = frozenset(
    {"--fail", "--silent", "--show-error", "--head", "--location"}
)
ALLOWED_CURL_VALUE_FLAGS = frozenset(
    {"--max-time", "--connect-timeout", "--cacert", "--resolve", "--header", "-H"}
)
ALLOWED_CURL_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

SHELL_CONTROL_TOKENS = frozenset({";", "|", "||", "&&", "&", ">", ">>", "<", "<<", "$(", "`"})
PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z][a-zA-Z0-9._-]*)\}\}")
SEMVER_RE = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)")
MINOR_VERSION_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)$")


class ReadOnlyViolationError(ValueError):
    """Raised when a command violates the single read-only command allowlist."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class CheckOutcome:
    id: str
    status: str  # PASS | FAIL
    detail: str


CommandRunner = Callable[[Sequence[str]], CommandResult]


def _as_dict(value: Any) -> dict[str, Any]:
    """Guards nested JSON/YAML .get chains against null or non-mapping values."""
    return value if isinstance(value, dict) else {}


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    match = SEMVER_RE.search(raw)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def load_schema(path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must load as a JSON object")
    return data


def load_checks(path: Path = DEFAULT_CHECKS_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must load as a YAML mapping")
    return data


def load_ring_pins(path: Path = DEFAULT_RING_PINS_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must load as a YAML mapping")
    return data


def _load_deps_pins(path: Path = DEFAULT_DEPS_PATH) -> dict[tuple[str, str], str]:
    pins: dict[tuple[str, str], str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3:
            pins[(parts[0], parts[1])] = parts[2]
    return pins


def load_k8s_version_window(
    pins_path: Path = DEFAULT_RING_PINS_PATH,
) -> tuple[tuple[int, int], ...]:
    """Derives supported host Kubernetes major.minor versions from ring pins hostToVirtual."""
    pins = load_ring_pins(pins_path)
    matrix = _as_dict(pins.get("kubernetesCompatibilityMatrix"))
    host_map = _as_dict(matrix.get("hostToVirtual"))
    versions: set[tuple[int, int]] = set()
    for key in host_map:
        match = MINOR_VERSION_RE.fullmatch(str(key).strip())
        if not match:
            raise ValueError(
                f"invalid host minor version {key!r} in {pins_path} kubernetesCompatibilityMatrix.hostToVirtual"
            )
        versions.add((int(match.group(1)), int(match.group(2))))
    if not versions:
        raise ValueError(
            f"{pins_path} missing kubernetesCompatibilityMatrix.hostToVirtual host versions"
        )
    return tuple(sorted(versions))


def load_pinned_vcluster_version(
    pins_path: Path = DEFAULT_RING_PINS_PATH,
    deps_path: Path = DEFAULT_DEPS_PATH,
) -> tuple[int, int, int]:
    """Reads the pinned vCluster OSS release from ring pins and verifies parity with deps.txt."""
    pins = load_ring_pins(pins_path)
    raw_chart_ver = str(_as_dict(pins.get("vclusterChart")).get("version", "")).strip()
    chart_ver = parse_semver(raw_chart_ver)
    if chart_ver is None:
        raise ValueError(f"invalid vclusterChart.version {raw_chart_ver!r} in {pins_path}")
    deps = _load_deps_pins(deps_path)
    raw_deps_ver = deps.get(("chart", "vcluster"), "")
    deps_ver = parse_semver(raw_deps_ver)
    if deps_ver is None:
        raise ValueError(f"missing or invalid `chart | vcluster` entry in {deps_path}")
    if chart_ver != deps_ver:
        raise ValueError(
            f"vCluster pin mismatch: {pins_path} has {raw_chart_ver!r} but {deps_path} has {raw_deps_ver!r}"
        )
    return chart_ver


def load_pinned_helm_version(deps_path: Path = DEFAULT_DEPS_PATH) -> tuple[int, int, int]:
    """Reads the pinned Helm CLI release from deps.txt."""
    deps = _load_deps_pins(deps_path)
    raw_helm_ver = deps.get(("tool", "helm"), "")
    helm_ver = parse_semver(raw_helm_ver)
    if helm_ver is None:
        raise ValueError(f"missing or invalid `tool | helm` entry in {deps_path}")
    return helm_ver


def collect_object_schemas_without_strict_additional_properties(
    node: Any, path: str = "$"
) -> list[str]:
    violations: list[str] = []
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            violations.append(path)
        for key, value in node.items():
            violations.extend(
                collect_object_schemas_without_strict_additional_properties(value, f"{path}.{key}")
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            violations.extend(
                collect_object_schemas_without_strict_additional_properties(item, f"{path}[{idx}]")
            )
    return violations


def _validate_kubectl_raw_path(raw_path: str) -> list[str]:
    """Allowlists only exact read-only discovery and kubelet configz --raw paths (never secrets or service proxies)."""
    decoded = raw_path
    for _ in range(4):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
    path_only = decoded.split("?", 1)[0].split("#", 1)[0]
    if not path_only.startswith("/"):
        return [f"kubectl --raw path {raw_path!r} must start with '/'"]
    segments = [seg.lower() for seg in path_only.split("/") if seg]
    errors: list[str] = []
    if ".." in segments:
        errors.append(f"kubectl --raw path {raw_path!r} must not contain path traversal")
    for seg in segments:
        if seg in FORBIDDEN_KUBECTL_RESOURCES:
            errors.append(
                f"kubectl --raw path {raw_path!r} accesses forbidden secret resource {seg!r}"
            )
            return errors
    if errors:
        return errors
    # Exact allowlisted raw paths: /version, /apis/<group>/<version>, /api/v1/nodes/<node>/proxy/configz.
    if segments == ["version"]:
        return []
    if len(segments) == 3 and segments[0] == "apis":
        return []
    if (
        len(segments) == 6
        and segments[0] == "api"
        and segments[1] == "v1"
        and segments[2] == "nodes"
        and segments[4] == "proxy"
        and segments[5] == "configz"
    ):
        return []
    return [
        f"kubectl --raw path {raw_path!r} is not in read-only allowlist "
        "(allowed: /version, /apis/<group>/<version>, /api/v1/nodes/<node>/proxy/configz)"
    ]


def _validate_kubectl_resource_arg(arg: str) -> list[str]:
    errors: list[str] = []
    for part in arg.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        res_head = cleaned.split("/", 1)[0]
        base_resource = res_head.split(".", 1)[0].lower()
        if base_resource in FORBIDDEN_KUBECTL_RESOURCES:
            errors.append(
                f"kubectl resource argument {arg!r} references forbidden secret resource {base_resource!r}"
            )
    return errors


def _validate_kubectl_args(args: Sequence[str]) -> list[str]:
    """Strict allowlist for kubectl subcommands, flags, --raw paths, and resource arguments."""
    errors: list[str] = []
    positionals: list[str] = []
    saw_raw = False
    idx = 0
    after_double_dash = False
    n = len(args)

    while idx < n:
        tok = args[idx]
        if after_double_dash:
            positionals.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            positionals.append(tok)
            idx += 1
            continue

        if tok == "--raw":
            saw_raw = True
            if idx + 1 >= n:
                errors.append("kubectl --raw flag is missing a path")
                idx += 1
            else:
                errors.extend(_validate_kubectl_raw_path(args[idx + 1]))
                idx += 2
            continue
        if tok.startswith("--raw="):
            saw_raw = True
            raw_val = tok.split("=", 1)[1]
            if not raw_val:
                errors.append("kubectl --raw flag is missing a path")
            else:
                errors.extend(_validate_kubectl_raw_path(raw_val))
            idx += 1
            continue

        flag_name = tok.split("=", 1)[0]
        if flag_name in ALLOWED_KUBECTL_BOOL_FLAGS:
            if "=" in tok:
                errors.append(f"boolean kubectl flag {flag_name!r} does not take a value")
            idx += 1
            continue

        if flag_name in ALLOWED_KUBECTL_VALUE_FLAGS:
            if "=" in tok:
                idx += 1
            elif idx + 1 >= n:
                errors.append(f"kubectl flag {flag_name!r} missing value")
                idx += 1
            else:
                idx += 2
            continue

        errors.append(f"kubectl flag {tok!r} is not in read-only allowlist")
        idx += 1

    subcmd = positionals[0] if positionals else None
    if subcmd not in ALLOWED_KUBECTL_SUBCOMMANDS:
        errors.append(f"kubectl subcommand {subcmd!r} is not in read-only allowlist")
        return errors

    extra_positionals = positionals[1:]
    if subcmd in {"get", "describe"}:
        if subcmd == "describe" and saw_raw:
            errors.append("kubectl describe does not support --raw")
        if not extra_positionals and not saw_raw:
            errors.append(f"kubectl {subcmd} missing target resource")
        for res_arg in extra_positionals:
            errors.extend(_validate_kubectl_resource_arg(res_arg))
    else:
        if saw_raw:
            errors.append(f"kubectl {subcmd} does not allow --raw")
        if extra_positionals:
            errors.append(
                f"kubectl {subcmd} does not allow positional arguments: {extra_positionals!r}"
            )

    return errors


def _validate_curl_args(args: Sequence[str]) -> list[str]:
    errors: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if not tok.startswith("-") or tok == "-":
            idx += 1
            continue

        flag_name = tok.split("=", 1)[0]
        if flag_name in ALLOWED_CURL_LONG_BOOL_FLAGS:
            if "=" in tok:
                errors.append(f"boolean curl flag {flag_name!r} does not take a value")
            idx += 1
            continue

        if flag_name in ALLOWED_CURL_VALUE_FLAGS:
            if "=" in tok:
                idx += 1
            elif idx + 1 >= len(args):
                errors.append(f"curl flag {flag_name!r} missing value")
                idx += 1
            else:
                idx += 2
            continue

        if tok in {"-X", "--request"}:
            if idx + 1 >= len(args) or args[idx + 1].upper() not in ALLOWED_CURL_METHODS:
                method = args[idx + 1] if idx + 1 < len(args) else "<missing>"
                errors.append(f"forbidden curl HTTP method {method!r}")
            idx += 2
            continue

        if tok.startswith("--request="):
            method = tok.split("=", 1)[1].upper()
            if method not in ALLOWED_CURL_METHODS:
                errors.append(f"forbidden curl HTTP method {method!r}")
            idx += 1
            continue

        if tok.startswith("-X") and len(tok) > 2:
            method = tok[2:].upper()
            if method not in ALLOWED_CURL_METHODS:
                errors.append(f"forbidden curl HTTP method {method!r}")
            idx += 1
            continue

        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            short_chars = tok[1:]
            if all(ch in ALLOWED_CURL_SHORT_BOOL_CHARS for ch in short_chars):
                idx += 1
                continue

        errors.append(f"curl flag {tok!r} is not in read-only allowlist")
        idx += 1

    return errors


def _validate_aws_args(args: Sequence[str]) -> list[str]:
    errors: list[str] = []
    positional: list[str] = []
    idx = 0
    n = len(args)
    while idx < n and len(positional) < 2:
        tok = args[idx]
        if not tok.startswith("-"):
            positional.append(tok)
            idx += 1
            continue
        flag_name = tok.split("=", 1)[0]
        if flag_name in ALLOWED_AWS_GLOBAL_BOOL_FLAGS:
            if "=" in tok:
                errors.append(f"boolean aws flag {flag_name!r} does not take a value")
            idx += 1
            continue
        if flag_name in ALLOWED_AWS_GLOBAL_VALUE_FLAGS:
            if "=" in tok:
                idx += 1
            elif idx + 1 >= n:
                errors.append(f"aws flag {flag_name!r} missing value")
                idx += 1
            else:
                idx += 2
            continue
        errors.append(f"aws global flag {tok!r} is not in read-only allowlist")
        idx += 1

    if len(positional) < 2:
        errors.append("aws command missing service/action")
        return errors

    service, action = positional[0], positional[1]
    if (service, action) not in ALLOWED_AWS_COMMANDS:
        errors.append(
            f"aws command `{service} {action}` is not in read-only allowlist"
        )
    return errors


def validate_readonly_tokens(tokens: Sequence[str]) -> list[str]:
    """Single authoritative read-only allowlist used for both catalog validation and execution."""
    if not tokens:
        return ["empty probe command"]

    errors: list[str] = []
    for tok in tokens:
        if tok in SHELL_CONTROL_TOKENS:
            errors.append(f"forbidden shell control token {tok!r}")

    binary = tokens[0]
    args = tokens[1:]

    if binary == "kubectl":
        errors.extend(_validate_kubectl_args(args))
    elif binary == "aws":
        errors.extend(_validate_aws_args(args))
    elif binary == "curl":
        errors.extend(_validate_curl_args(args))
    else:
        errors.append(
            f"unsupported probe binary {binary!r}; expected kubectl, aws, or curl"
        )

    return errors


def validate_readonly_command(command: str) -> list[str]:
    errors: list[str] = []
    for bad in ("|", ";", "&&", ">", "<", "`", "$("):
        if bad in command:
            errors.append(f"forbidden shell operator or redirection {bad!r} in command: {command}")

    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return [f"unparseable command {command!r}: {exc}"]

    errors.extend(validate_readonly_tokens(tokens))
    return errors


def validate_preflight_dataset(data: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    if schema.get("$schema") != DRAFT_2020_12_URI:
        errors.append(f"schema $schema must be {DRAFT_2020_12_URI!r}")
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        errors.append(f"invalid Draft 2020-12 schema: {exc.message}")
        return errors

    strict_violations = collect_object_schemas_without_strict_additional_properties(schema)
    for loc in strict_violations:
        errors.append(f"schema object missing additionalProperties: false at {loc}")

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "$"
        errors.append(f"schema error at {loc}: {err.message}")

    checks = data.get("checks")
    if not isinstance(checks, list):
        return errors

    declared_targets = set(data.get("targetHosts", []))
    seen_ids: set[str] = set()
    covered_reqs: set[str] = set()

    for idx, check in enumerate(checks):
        if not isinstance(check, dict):
            continue
        cid = check.get("id")
        if isinstance(cid, str):
            if cid in seen_ids:
                errors.append(f"duplicate check id: {cid}")
            seen_ids.add(cid)

        applies_to = check.get("appliesTo", [])
        if isinstance(applies_to, list) and declared_targets:
            unknown_targets = sorted(set(applies_to) - declared_targets)
            if unknown_targets:
                errors.append(
                    f"check[{idx}] ({cid}): appliesTo references undeclared targetHosts {unknown_targets}"
                )

        reqs = check.get("requirements", [])
        has_unverified_fact = False
        if isinstance(reqs, list):
            for req in reqs:
                if isinstance(req, str):
                    covered_reqs.add(req)
                    if req.startswith("U"):
                        has_unverified_fact = True

        if has_unverified_fact and check.get("unverified") is not True:
            errors.append(
                f"check[{idx}] ({cid}): references unverified U* fact(s) without unverified: true"
            )

        probe = check.get("probe")
        if isinstance(probe, dict):
            verb = probe.get("verb")
            if verb not in ALLOWED_VERBS:
                errors.append(f"check[{idx}] ({cid}): mutating or unknown verb {verb!r}")
            if probe.get("readOnly") is not True:
                errors.append(f"check[{idx}] ({cid}): probe.readOnly must be true")
            cmd = probe.get("command")
            if isinstance(cmd, str):
                for cmd_err in validate_readonly_command(cmd):
                    errors.append(f"check[{idx}] ({cid}): {cmd_err}")
                used_params = set(PLACEHOLDER_RE.findall(cmd))
                declared_params = set(probe.get("parameters", []))
                if used_params != declared_params:
                    errors.append(
                        f"check[{idx}] ({cid}): command placeholders {sorted(used_params)} "
                        f"!= probe.parameters {sorted(declared_params)}"
                    )

    missing_reqs = sorted(REQUIRED_HOST_IDS - covered_reqs)
    if missing_reqs:
        errors.append(f"missing required U*/W* host coverage: {missing_reqs}")

    declared_required = set(data.get("requiredCoverage", []))
    missing_declared = sorted(REQUIRED_HOST_IDS - declared_required)
    if missing_declared:
        errors.append(f"requiredCoverage missing required IDs: {missing_declared}")

    return errors


def parse_doc_traceability(doc_text: str) -> tuple[dict[str, set[str]], set[str]]:
    """Parse traceability tables from docs/host-prerequisites.md."""
    req_to_checks: dict[str, set[str]] = {}
    doc_check_ids: set[str] = set()

    in_req_table = False
    in_extra_table = False
    for raw_line in doc_text.splitlines():
        line = raw_line.strip()
        if line.startswith("| Req / Fact |"):
            in_req_table = True
            in_extra_table = False
            continue
        if line.startswith("| Check ID |"):
            in_extra_table = True
            in_req_table = False
            continue
        if not line.startswith("|"):
            in_req_table = False
            in_extra_table = False
            continue
        if set(line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
            continue

        cells = [c.strip() for c in line.strip("|").split("|")]
        if in_req_table and len(cells) >= 4:
            req_match = re.fullmatch(r"`((?:U|W)[1-9][0-9]*)`", cells[0])
            if req_match:
                req_id = req_match.group(1)
                cids = set(re.findall(r"`([a-z][a-z0-9-]{2,62})`", cells[3]))
                req_to_checks[req_id] = cids
                doc_check_ids.update(cids)
        elif in_extra_table and len(cells) >= 3:
            cid_match = re.fullmatch(r"`([a-z][a-z0-9-]{2,62})`", cells[0])
            if cid_match:
                doc_check_ids.add(cid_match.group(1))

    return req_to_checks, doc_check_ids


def validate_doc_parity(doc_text: str, data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    req_to_checks, doc_check_ids = parse_doc_traceability(doc_text)

    yaml_checks = {c["id"]: c for c in data["checks"]}
    yaml_check_ids = set(yaml_checks.keys())

    missing_in_doc = sorted(yaml_check_ids - doc_check_ids)
    extra_in_doc = sorted(doc_check_ids - yaml_check_ids)
    if missing_in_doc:
        errors.append(
            f"check IDs in YAML missing from docs/host-prerequisites.md tables: {missing_in_doc}"
        )
    if extra_in_doc:
        errors.append(
            f"check IDs in docs/host-prerequisites.md missing from YAML: {extra_in_doc}"
        )

    missing_doc_reqs = sorted(REQUIRED_HOST_IDS - set(req_to_checks.keys()))
    if missing_doc_reqs:
        errors.append(
            f"required U*/W* IDs missing from doc traceability table: {missing_doc_reqs}"
        )

    for req_id in sorted(REQUIRED_HOST_IDS):
        yaml_mapped = {cid for cid, c in yaml_checks.items() if req_id in c["requirements"]}
        doc_mapped = req_to_checks.get(req_id, set())
        if yaml_mapped != doc_mapped:
            errors.append(
                f"traceability mismatch for {req_id}: doc={sorted(doc_mapped)} yaml={sorted(yaml_mapped)}"
            )

    return errors


def default_command_runner(argv: Sequence[str]) -> CommandResult:
    violations = validate_readonly_tokens(argv)
    if violations:
        raise ReadOnlyViolationError("; ".join(violations))
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)
    except FileNotFoundError:
        return CommandResult(127, "", f"executable not found: {argv[0]}")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"command timed out: {' '.join(argv)}")


def check_k8s_version_window(
    runner: CommandRunner,
    pins_path: Path = DEFAULT_RING_PINS_PATH,
) -> CheckOutcome:
    """Checks host Kubernetes major.minor against the ring-pins hostToVirtual matrix."""
    try:
        supported = load_k8s_version_window(pins_path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return CheckOutcome("k8s-version-window", "FAIL", f"failed to load ring pins: {exc}")

    res = runner(["kubectl", "get", "--raw", "/version"])
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return CheckOutcome(
            "k8s-version-window", "FAIL", f"kubectl get --raw /version failed: {err}"
        )
    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return CheckOutcome("k8s-version-window", "FAIL", f"invalid /version JSON: {exc}")

    server = _as_dict(parsed)
    if not server:
        return CheckOutcome(
            "k8s-version-window", "FAIL", "/version response must be a non-empty JSON object"
        )

    raw_git = server.get("gitVersion")
    git_version = raw_git if isinstance(raw_git, str) else ""
    raw_major = server.get("major")
    raw_minor = server.get("minor")
    if (
        isinstance(raw_major, bool)
        or isinstance(raw_minor, bool)
        or not isinstance(raw_major, (str, int))
        or not isinstance(raw_minor, (str, int))
    ):
        return CheckOutcome(
            "k8s-version-window",
            "FAIL",
            f"unparseable server version major/minor types: {server!r}",
        )
    major_match = re.match(r"^[0-9]+", str(raw_major))
    minor_match = re.match(r"^[0-9]+", str(raw_minor))
    if not major_match or not minor_match:
        return CheckOutcome(
            "k8s-version-window",
            "FAIL",
            f"unparseable server version major/minor: {server!r}",
        )
    ver = (int(major_match.group(0)), int(minor_match.group(0)))
    window_label = f"{supported[0][0]}.{supported[0][1]}-{supported[-1][0]}.{supported[-1][1]}"
    if ver not in supported:
        return CheckOutcome(
            "k8s-version-window",
            "FAIL",
            f"server {git_version} ({ver[0]}.{ver[1]}) outside ring-pin host compatibility window "
            f"{window_label}",
        )
    return CheckOutcome(
        "k8s-version-window",
        "PASS",
        f"server={git_version} (within ring-pin host compatibility window {window_label})",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only host cluster preflight catalog validator for nexus-workspaces."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate preflight catalog YAML, schema, doc parity, and ring-pin/deps.txt parity without live cluster calls.",
    )
    parser.add_argument(
        "--check-k8s-version",
        action="store_true",
        help="Run read-only `kubectl get --raw /version` and verify host Kubernetes minor against ring pins.",
    )
    parser.add_argument(
        "--profile",
        choices=ALL_PROFILES,
        default=None,
        help="Product host verification profile to inspect (standing-dev-host, throwaway-probe-host, production-host).",
    )
    parser.add_argument(
        "--checks",
        type=Path,
        default=DEFAULT_CHECKS_PATH,
        help="Path to preflight-checks.yaml.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Path to preflight-checks.schema.json.",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        default=DEFAULT_RING_PINS_PATH,
        help="Path to charts/pins/vcluster-ring-defaults.yaml.",
    )
    parser.add_argument(
        "--deps",
        type=Path,
        default=DEFAULT_DEPS_PATH,
        help="Path to deps.txt.",
    )
    parser.add_argument(
        "--doc",
        type=Path,
        default=None,
        help="Optional path to host-prerequisites.md for 1-to-1 traceability parity validation.",
    )
    parser.add_argument(
        "--no-doc-parity",
        action="store_true",
        help="Skip host-prerequisites.md traceability parity check during --dry-run.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    runner: CommandRunner = default_command_runner,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.dry_run and not args.check_k8s_version and args.profile is None:
        parser.error("specify --dry-run, --check-k8s-version, and/or --profile <profile>")

    try:
        schema = load_schema(args.schema)
        data = load_checks(args.checks)
    except Exception as exc:  # noqa: BLE001
        print(f"preflight: failed to load schema or catalog: {exc}", file=sys.stderr)
        return 1

    errors = validate_preflight_dataset(data, schema)

    k8s_window: tuple[tuple[int, int], ...] = ()
    pinned_vcluster: tuple[int, int, int] | None = None
    pinned_helm: tuple[int, int, int] | None = None
    try:
        k8s_window = load_k8s_version_window(args.pins)
        pinned_vcluster = load_pinned_vcluster_version(args.pins, args.deps)
        pinned_helm = load_pinned_helm_version(args.deps)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        errors.append(f"pin consistency error: {exc}")

    check_doc_path: Path | None = None
    if not errors and not args.no_doc_parity:
        if args.doc is not None:
            check_doc_path = args.doc
        elif args.checks.resolve() == DEFAULT_CHECKS_PATH.resolve() and DEFAULT_DOC_PATH.exists():
            check_doc_path = DEFAULT_DOC_PATH

    if check_doc_path is not None:
        try:
            doc_text = check_doc_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"failed to read documentation file {check_doc_path}: {exc}")
        else:
            errors.extend(validate_doc_parity(doc_text, data))

    if errors:
        for err in errors:
            print(f"preflight error: {err}", file=sys.stderr)
        print(f"preflight: FAILED with {len(errors)} validation error(s)", file=sys.stderr)
        return 1

    if args.check_k8s_version:
        outcome = check_k8s_version_window(runner, pins_path=args.pins)
        if args.json:
            print(json.dumps({"mode": "live-version", "check": asdict(outcome)}, indent=2))
        else:
            print(f"[{outcome.status}] {outcome.id}: {outcome.detail}")
        return 0 if outcome.status == "PASS" else 1

    if args.dry_run:
        checks = data["checks"]
        if args.profile is not None:
            applicable = [c["id"] for c in checks if args.profile in c["appliesTo"]]
            skipped = [c["id"] for c in checks if args.profile not in c["appliesTo"]]
        else:
            applicable = [c["id"] for c in checks]
            skipped = []
        if args.json:
            print(
                json.dumps(
                    {
                        "mode": "dry-run",
                        "profile": args.profile,
                        "status": "OK",
                        "totalChecks": len(checks),
                        "applicableCount": len(applicable),
                        "skippedCount": len(skipped),
                        "applicableChecks": applicable,
                        "skippedChecks": skipped,
                        "k8sVersionWindow": [f"{maj}.{minor}" for maj, minor in k8s_window],
                        "pinnedTools": {
                            "vcluster": ".".join(str(p) for p in pinned_vcluster)
                            if pinned_vcluster
                            else None,
                            "helm": ".".join(str(p) for p in pinned_helm) if pinned_helm else None,
                        },
                    },
                    indent=2,
                )
            )
        else:
            profile_note = f" profile={args.profile}" if args.profile else ""
            print(
                f"preflight --dry-run: OK{profile_note} "
                f"({len(applicable)} applicable, {len(skipped)} skipped, {len(checks)} total)"
            )
        return 0

    print(
        f"preflight: live execution for cluster-scoped profile {args.profile!r} requires "
        "installation.yaml and the cloud harness (WS2a/WS10a); use --dry-run for offline catalog validation "
        "or --check-k8s-version for a read-only host version probe.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
