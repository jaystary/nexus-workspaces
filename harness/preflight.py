# Feature: WS0c
"""Read-only preflight validation and namespace-sandbox probe CLI for host prerequisites."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Callable, Sequence

import yaml
from jsonschema import Draft202012Validator, SchemaError

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_PATH = REPO_ROOT / "harness" / "preflight-checks.schema.json"
DEFAULT_CHECKS_PATH = REPO_ROOT / "harness" / "preflight-checks.yaml"
DEFAULT_DOC_PATH = REPO_ROOT / "docs" / "host-prerequisites.md"

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
SANDBOX_PROFILE = "namespace-sandbox"
ALL_PROFILES: tuple[str, ...] = (
    SANDBOX_PROFILE,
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
    {"get", "describe", "version", "api-resources", "api-versions", "auth"}
)
ALLOWED_KUBECTL_AUTH_SUBCOMMANDS = frozenset({"can-i"})
ALLOWED_HELM_SUBCOMMANDS = frozenset({"version"})
ALLOWED_VCLUSTER_ARGS = frozenset({"--version", "version"})

KUBECTL_VALUE_FLAGS = frozenset(
    {
        "-n",
        "--namespace",
        "--context",
        "--kubeconfig",
        "--cluster",
        "--user",
        "--server",
        "-s",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--cache-dir",
        "--tls-server-name",
        "--request-timeout",
        "-o",
        "--output",
        "-l",
        "--selector",
        "--field-selector",
    }
)
FORBIDDEN_KUBECTL_FLAGS = frozenset(
    {
        "--as",
        "--as-group",
        "--as-uid",
        "--username",
        "--password",
        "--token",
    }
)

ALLOWED_AWS_ACTION_PREFIXES = ("describe-", "list-", "get-")
FORBIDDEN_AWS_SECRET_ACTIONS = frozenset(
    {
        "get-secret-value",
        "get-parameter",
        "get-parameters",
        "get-parameters-by-path",
        "get-token",
        "get-login-password",
        "get-session-token",
        "get-federation-token",
        "get-authorization-token",
    }
)
AWS_GLOBAL_VALUE_FLAGS = frozenset(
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
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
QUANTITY_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE]([+-]?[0-9]+))?(Ki|Mi|Gi|Ti|Pi|Ei|m|k|M|G|T|P|E)?$"
)

BINARY_SUFFIX_MULTIPLIERS: dict[str, int] = {
    "Ki": 1024,
    "Mi": 1024**2,
    "Gi": 1024**3,
    "Ti": 1024**4,
    "Pi": 1024**5,
    "Ei": 1024**6,
}
DECIMAL_SUFFIX_MULTIPLIERS: dict[str, Decimal] = {
    "m": Decimal("0.001"),
    "k": Decimal("1e3"),
    "M": Decimal("1e6"),
    "G": Decimal("1e9"),
    "T": Decimal("1e12"),
    "P": Decimal("1e15"),
    "E": Decimal("1e18"),
}

# Starting host Kubernetes minor window (Vorschlag; matches SPEC.md §14.2 k8s-openapi 1.33-1.37).
# shortcut: static 1.33-1.37 bounds until U18 measures the full host/vCluster matrix.
MIN_K8S_VERSION = (1, 33)
MAX_K8S_VERSION = (1, 37)

# Verified baseline CLI pins (SPEC.md §14: vCluster 0.37.7 prior to 2026-11-24, 0.38.0 from 2026-11-24).
# shortcut: static eligible vCluster pin set until WS1a/installation rings advance past 0.38.0.
MIN_HELM_VERSION = (3, 22, 1)
VCLUSTER_PIN_PRE_CUTOFF = (0, 37, 7)
VCLUSTER_PIN_POST_CUTOFF = (0, 38, 0)
VCLUSTER_0_38_ELIGIBLE_DATE = date(2026, 11, 24)

# Documented namespace-sandbox baseline ResourceQuota minimums (Vorschlag; docs/host-prerequisites.md §3.3).
SANDBOX_QUOTA_BASELINE: dict[str, tuple[str, int]] = {
    "requests.cpu": ("cpu", 8000),
    "limits.cpu": ("cpu", 16000),
    "requests.memory": ("bytes", 8 * 1024**3),
    "limits.memory": ("bytes", 12 * 1024**3),
    "pods": ("count", 100),
    "persistentvolumeclaims": ("count", 20),
    "requests.storage": ("bytes", 200 * 1024**3),
}

REQUIRED_SANDBOX_NAMESPACE_PERMS: tuple[tuple[str, str], ...] = (
    ("create", "pods"),
    ("create", "statefulsets.apps"),
    ("create", "services"),
    ("create", "persistentvolumeclaims"),
    ("create", "secrets"),
    ("create", "configmaps"),
    ("create", "roles.rbac.authorization.k8s.io"),
    ("create", "rolebindings.rbac.authorization.k8s.io"),
    ("get", "resourcequotas"),
)

FORBIDDEN_SANDBOX_CLUSTER_PERMS: tuple[tuple[str, str], ...] = (
    ("*", "*"),
    ("create", "namespaces"),
    ("create", "clusterroles.rbac.authorization.k8s.io"),
    ("create", "clusterrolebindings.rbac.authorization.k8s.io"),
    ("get", "nodes"),
    ("get", "secrets"),
    ("create", "pods"),
    ("impersonate", "users"),
    ("escalate", "clusterroles.rbac.authorization.k8s.io"),
    ("bind", "clusterroles.rbac.authorization.k8s.io"),
    ("create", "customresourcedefinitions.apiextensions.k8s.io"),
    ("create", "validatingadmissionpolicies.admissionregistration.k8s.io"),
)


class ReadOnlyViolationError(ValueError):
    """Raised when a runtime command violates the strictly read-only execution guard."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class CheckOutcome:
    id: str
    status: str  # PASS | FAIL | SKIPPED
    detail: str


CommandRunner = Callable[[Sequence[str]], CommandResult]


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


def _inspect_kubectl_args(args: Sequence[str], limit: int = 2) -> tuple[list[str], list[str]]:
    positionals: list[str] = []
    flag_errors: list[str] = []
    skip_next = False
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        flag_name = tok.split("=", 1)[0]
        if flag_name in FORBIDDEN_KUBECTL_FLAGS:
            flag_errors.append(f"forbidden kubectl impersonation or auth flag {flag_name!r}")
            if "=" not in tok:
                skip_next = True
            continue
        if tok in KUBECTL_VALUE_FLAGS:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        if len(positionals) < limit:
            positionals.append(tok)
    return positionals, flag_errors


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
            else:
                if idx + 1 >= len(args):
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


def validate_readonly_command(command: str) -> list[str]:
    errors: list[str] = []
    for bad in ("|", ";", "&&", ">", "<", "`", "$("):
        if bad in command:
            errors.append(f"forbidden shell operator or redirection {bad!r} in command: {command}")

    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return [f"unparseable command {command!r}: {exc}"]

    if not tokens:
        return ["empty probe command"]

    for tok in tokens:
        if tok in SHELL_CONTROL_TOKENS:
            errors.append(f"forbidden shell control token {tok!r}")

    binary = tokens[0]
    args = tokens[1:]

    if binary == "kubectl":
        positionals, flag_errors = _inspect_kubectl_args(args, limit=2)
        errors.extend(flag_errors)
        subcmd = positionals[0] if positionals else None
        if subcmd not in ALLOWED_KUBECTL_SUBCOMMANDS:
            errors.append(f"kubectl subcommand {subcmd!r} is not in read-only allowlist")
        elif subcmd == "auth":
            auth_sub = positionals[1] if len(positionals) > 1 else None
            if auth_sub not in ALLOWED_KUBECTL_AUTH_SUBCOMMANDS:
                errors.append(
                    f"kubectl auth subcommand {auth_sub!r} is not read-only (expected 'can-i')"
                )
    elif binary == "helm":
        if not args or args[0] not in ALLOWED_HELM_SUBCOMMANDS or any(
            not tok.startswith("-") for tok in args[1:]
        ):
            errors.append(f"helm arguments {args!r} are not in read-only allowlist")
    elif binary == "vcluster":
        if len(args) != 1 or args[0] not in ALLOWED_VCLUSTER_ARGS:
            errors.append(f"vcluster arguments {args!r} are not in read-only allowlist")
    elif binary == "aws":
        positional: list[str] = []
        skip_next = False
        for tok in args:
            if skip_next:
                skip_next = False
                continue
            if tok in AWS_GLOBAL_VALUE_FLAGS:
                skip_next = True
                continue
            if tok.startswith("-"):
                continue
            positional.append(tok)
            if len(positional) == 2:
                break
        if len(positional) < 2:
            errors.append(f"aws command missing service/action: {command}")
        else:
            action = positional[1]
            if action in FORBIDDEN_AWS_SECRET_ACTIONS:
                errors.append(f"aws action {action!r} is forbidden (returns credentials or secrets)")
            elif not action.startswith(ALLOWED_AWS_ACTION_PREFIXES):
                errors.append(f"aws action {action!r} is not read-only")
    elif binary == "curl":
        errors.extend(_validate_curl_args(args))
    else:
        errors.append(
            f"unsupported probe binary {binary!r}; expected kubectl, helm, vcluster, aws, or curl"
        )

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
        errors.append(f"required U*/W* IDs missing from doc traceability table: {missing_doc_reqs}")

    for req_id in sorted(REQUIRED_HOST_IDS):
        yaml_mapped = {cid for cid, c in yaml_checks.items() if req_id in c["requirements"]}
        doc_mapped = req_to_checks.get(req_id, set())
        if yaml_mapped != doc_mapped:
            errors.append(
                f"traceability mismatch for {req_id}: doc={sorted(doc_mapped)} yaml={sorted(yaml_mapped)}"
            )

    return errors


def _parse_k8s_quantity_decimal(raw: str) -> Decimal:
    text = raw.strip()
    match = QUANTITY_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid Kubernetes quantity: {raw!r}")
    mantissa, exponent, suffix = match.groups()
    try:
        value = Decimal(mantissa)
        if exponent is not None:
            value *= Decimal(10) ** int(exponent)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"invalid Kubernetes quantity: {raw!r}") from exc
    if suffix is None:
        return value
    if suffix in BINARY_SUFFIX_MULTIPLIERS:
        return value * Decimal(BINARY_SUFFIX_MULTIPLIERS[suffix])
    return value * DECIMAL_SUFFIX_MULTIPLIERS[suffix]


def parse_k8s_cpu_millicores(raw: str) -> int:
    val = _parse_k8s_quantity_decimal(raw)
    if val < 0:
        raise ValueError(f"negative CPU quantity: {raw!r}")
    return int((val * Decimal(1000)).to_integral_value())


def parse_k8s_bytes(raw: str) -> int:
    val = _parse_k8s_quantity_decimal(raw)
    if val < 0:
        raise ValueError(f"negative byte quantity: {raw!r}")
    return int(val.to_integral_value())


def parse_k8s_count(raw: str) -> int:
    val = _parse_k8s_quantity_decimal(raw)
    if val < 0:
        raise ValueError(f"negative count quantity: {raw!r}")
    return int(val.to_integral_value())


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    match = SEMVER_RE.search(raw)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_valid_dns_label(value: str) -> bool:
    return bool(DNS_LABEL_RE.fullmatch(value))


def eligible_vcluster_versions(today: date) -> tuple[tuple[int, int, int], ...]:
    if today >= VCLUSTER_0_38_ELIGIBLE_DATE:
        return (VCLUSTER_PIN_PRE_CUTOFF, VCLUSTER_PIN_POST_CUTOFF)
    return (VCLUSTER_PIN_PRE_CUTOFF,)


def assert_readonly_argv(argv: Sequence[str]) -> None:
    """Defense-in-depth runtime guard ensuring preflight.py never executes a mutating command."""
    if not argv:
        raise ReadOnlyViolationError("empty command argv")
    binary = argv[0]
    args = argv[1:]
    if binary == "kubectl":
        positionals, flag_errors = _inspect_kubectl_args(args, limit=2)
        if flag_errors:
            raise ReadOnlyViolationError("; ".join(flag_errors))
        if not positionals:
            raise ReadOnlyViolationError("kubectl command missing subcommand")
        sub = positionals[0]
        if sub in {"get", "version"}:
            return
        if sub == "config" and len(positionals) > 1 and positionals[1] == "view":
            return
        if sub == "auth" and len(positionals) > 1 and positionals[1] == "can-i":
            return
        raise ReadOnlyViolationError(f"blocked non-read-only kubectl argv: {list(argv)!r}")
    if binary == "helm":
        if args and args[0] in ALLOWED_HELM_SUBCOMMANDS and all(
            tok.startswith("-") for tok in args[1:]
        ):
            return
        raise ReadOnlyViolationError(f"blocked non-read-only helm argv: {list(argv)!r}")
    if binary == "vcluster":
        if len(args) == 1 and args[0] in ALLOWED_VCLUSTER_ARGS:
            return
        raise ReadOnlyViolationError(f"blocked non-read-only vcluster argv: {list(argv)!r}")
    raise ReadOnlyViolationError(f"blocked unsupported runtime binary: {binary!r}")


def default_command_runner(argv: Sequence[str]) -> CommandResult:
    assert_readonly_argv(argv)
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


def _resolve_sandbox_namespace(
    runner: CommandRunner, explicit_namespace: str | None
) -> tuple[str | None, str | None]:
    if explicit_namespace is not None:
        ns = explicit_namespace.strip()
        if not is_valid_dns_label(ns):
            return None, f"invalid Kubernetes namespace DNS label: {explicit_namespace!r}"
        return ns, None

    res = runner(
        [
            "kubectl",
            "config",
            "view",
            "--minify",
            "-o",
            "jsonpath={.contexts[0].context.namespace}",
        ]
    )
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return None, f"failed to read active kubectl context namespace: {err}"
    ns = res.stdout.strip()
    if not ns:
        return (
            None,
            "active kubectl context has no default namespace; pass --namespace <sandbox-ns>",
        )
    if not is_valid_dns_label(ns):
        return None, f"active kubectl context namespace is not a valid DNS label: {ns!r}"
    return ns, None


def _check_k8s_version_window(runner: CommandRunner) -> CheckOutcome:
    res = runner(["kubectl", "get", "--raw", "/version"])
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return CheckOutcome("k8s-version-window", "FAIL", f"kubectl get --raw /version failed: {err}")
    try:
        server = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return CheckOutcome("k8s-version-window", "FAIL", f"invalid /version JSON: {exc}")

    if not isinstance(server, dict):
        return CheckOutcome("k8s-version-window", "FAIL", "/version response must be a JSON object")
    git_version = str(server.get("gitVersion", ""))
    major_match = re.match(r"^[0-9]+", str(server.get("major", "")))
    minor_match = re.match(r"^[0-9]+", str(server.get("minor", "")))
    if not major_match or not minor_match:
        return CheckOutcome(
            "k8s-version-window",
            "FAIL",
            f"unparseable server version major/minor: {server!r}",
        )
    ver = (int(major_match.group(0)), int(minor_match.group(0)))
    if not (MIN_K8S_VERSION <= ver <= MAX_K8S_VERSION):
        return CheckOutcome(
            "k8s-version-window",
            "FAIL",
            f"server {git_version} ({ver[0]}.{ver[1]}) outside supported window "
            f"{MIN_K8S_VERSION[0]}.{MIN_K8S_VERSION[1]}-{MAX_K8S_VERSION[0]}.{MAX_K8S_VERSION[1]}",
        )
    return CheckOutcome(
        "k8s-version-window",
        "PASS",
        f"server={git_version} (within window "
        f"{MIN_K8S_VERSION[0]}.{MIN_K8S_VERSION[1]}-{MAX_K8S_VERSION[0]}.{MAX_K8S_VERSION[1]})",
    )


def _parse_quantity_by_kind(kind: str, raw: str) -> int:
    if kind == "cpu":
        return parse_k8s_cpu_millicores(raw)
    if kind == "bytes":
        return parse_k8s_bytes(raw)
    return parse_k8s_count(raw)


def _check_sandbox_quotas_and_psa(runner: CommandRunner, namespace: str) -> CheckOutcome:
    cid = "sandbox-namespace-quotas-and-psa"
    rq_res = runner(
        ["kubectl", "get", "resourcequota,limitrange", "-n", namespace, "-o", "json"]
    )
    if rq_res.returncode != 0:
        err = rq_res.stderr.strip() or rq_res.stdout.strip() or f"exit code {rq_res.returncode}"
        return CheckOutcome(cid, "FAIL", f"kubectl get resourcequota,limitrange failed: {err}")
    try:
        payload = json.loads(rq_res.stdout)
    except json.JSONDecodeError as exc:
        return CheckOutcome(cid, "FAIL", f"invalid ResourceQuota/LimitRange JSON: {exc}")

    items = payload.get("items")
    if not isinstance(items, list):
        return CheckOutcome(cid, "FAIL", f"malformed list response in namespace {namespace!r}")

    quotas = [
        item for item in items if isinstance(item, dict) and item.get("kind") == "ResourceQuota"
    ]
    limit_ranges = [
        item for item in items if isinstance(item, dict) and item.get("kind") == "LimitRange"
    ]

    unscoped_quotas = [
        q
        for q in quotas
        if not (q.get("spec") or {}).get("scopes")
        and not (q.get("spec") or {}).get("scopeSelector")
    ]

    failures: list[str] = []
    if not unscoped_quotas:
        failures.append(
            f"no unscoped ResourceQuota found in namespace {namespace!r} "
            "(scoped quotas alone do not bound namespace totals)"
        )

    effective_hard: dict[str, tuple[int, str]] = {}
    for quota in unscoped_quotas:
        qname = str(quota.get("metadata", {}).get("name", "<unnamed>"))
        status = quota.get("status") if isinstance(quota.get("status"), dict) else {}
        spec = quota.get("spec") if isinstance(quota.get("spec"), dict) else {}
        hard = status.get("hard") if isinstance(status.get("hard"), dict) else spec.get("hard")
        used = status.get("used") if isinstance(status.get("used"), dict) else {}
        if not isinstance(hard, dict):
            continue

        for key in ("services.nodeports", "services.loadbalancers"):
            if key in hard:
                raw_val = str(hard[key])
                try:
                    parsed = parse_k8s_count(raw_val)
                except ValueError as exc:
                    failures.append(f"quota {qname} {key}: {exc}")
                    continue
                if key not in effective_hard or parsed < effective_hard[key][0]:
                    effective_hard[key] = (parsed, raw_val)

        for key, (qkind, _floor) in SANDBOX_QUOTA_BASELINE.items():
            if key not in hard:
                continue
            raw_hard = str(hard[key])
            raw_used = str(used.get(key, "0"))
            try:
                hard_val = _parse_quantity_by_kind(qkind, raw_hard)
                used_val = _parse_quantity_by_kind(qkind, raw_used)
            except ValueError as exc:
                failures.append(f"quota {qname} {key}: {exc}")
                continue
            if key not in effective_hard or hard_val < effective_hard[key][0]:
                effective_hard[key] = (hard_val, raw_hard)
            if hard_val <= used_val:
                failures.append(
                    f"quota {qname} exhausted for {key} (used={raw_used}, hard={raw_hard})"
                )

    for forbidden_svc_key in ("services.nodeports", "services.loadbalancers"):
        if forbidden_svc_key not in effective_hard:
            failures.append(f"unscoped ResourceQuota missing {forbidden_svc_key}=0 restriction")
        elif effective_hard[forbidden_svc_key][0] != 0:
            failures.append(
                f"ResourceQuota {forbidden_svc_key}={effective_hard[forbidden_svc_key][1]} must be 0"
            )

    for key, (_qkind, baseline_min) in SANDBOX_QUOTA_BASELINE.items():
        if key not in effective_hard:
            failures.append(f"unscoped ResourceQuota missing bounded hard cap for {key}")
        elif effective_hard[key][0] < baseline_min:
            failures.append(
                f"ResourceQuota {key}={effective_hard[key][1]} below sandbox baseline"
            )

    # Verify Container LimitRange defaults exist so pods without explicit requests satisfy quota.
    lr_summary = ""
    has_container_defaults = False
    for lr in limit_ranges:
        limits = (lr.get("spec") or {}).get("limits")
        if not isinstance(limits, list):
            continue
        for entry in limits:
            if not isinstance(entry, dict) or entry.get("type") != "Container":
                continue
            defaults = entry.get("default")
            default_req = entry.get("defaultRequest")
            if (
                isinstance(defaults, dict)
                and isinstance(default_req, dict)
                and "cpu" in defaults
                and "memory" in defaults
                and "cpu" in default_req
                and "memory" in default_req
            ):
                try:
                    if (
                        parse_k8s_cpu_millicores(str(defaults["cpu"])) > 0
                        and parse_k8s_bytes(str(defaults["memory"])) > 0
                        and parse_k8s_cpu_millicores(str(default_req["cpu"])) > 0
                        and parse_k8s_bytes(str(default_req["memory"])) > 0
                    ):
                        has_container_defaults = True
                        lr_summary = (
                            f"limitrange(req={default_req['cpu']}/{default_req['memory']},"
                            f"lim={defaults['cpu']}/{defaults['memory']})"
                        )
                        break
                except ValueError:
                    continue
        if has_container_defaults:
            break
    if not has_container_defaults:
        failures.append(
            f"no Container LimitRange with positive CPU/memory default and defaultRequest in {namespace!r}"
        )

    # Fail-closed Pod Security Admission check via own-namespace readback.
    psa_note = ""
    ns_res = runner(["kubectl", "get", "namespace", namespace, "-o", "json"])
    if ns_res.returncode != 0:
        err = ns_res.stderr.strip() or ns_res.stdout.strip() or f"exit code {ns_res.returncode}"
        failures.append(
            f"cannot verify Pod Security Admission fail-closed (kubectl get namespace {namespace} failed: {err})"
        )
    else:
        try:
            ns_payload = json.loads(ns_res.stdout)
        except json.JSONDecodeError as exc:
            failures.append(f"invalid Namespace JSON: {exc}")
        else:
            labels = ns_payload.get("metadata", {}).get("labels") or {}
            enforce = labels.get("pod-security.kubernetes.io/enforce")
            warn = labels.get("pod-security.kubernetes.io/warn")
            if enforce not in {"baseline", "restricted"}:
                failures.append(
                    f"namespace pod-security.kubernetes.io/enforce={enforce!r} must be 'baseline' or 'restricted'"
                )
            else:
                psa_note = f"psa.enforce={enforce}" + (f" psa.warn={warn}" if warn else "")

    if failures:
        return CheckOutcome(cid, "FAIL", "; ".join(failures))

    summary_keys = (
        "requests.cpu",
        "limits.cpu",
        "requests.memory",
        "limits.memory",
        "pods",
        "persistentvolumeclaims",
        "requests.storage",
        "services.nodeports",
        "services.loadbalancers",
    )
    quota_summary = ", ".join(f"{k}={effective_hard[k][1]}" for k in summary_keys)
    return CheckOutcome(cid, "PASS", f"ns={namespace} {psa_note} {lr_summary} quota({quota_summary})")


def _parse_can_i_answer(res: CommandResult) -> str | None:
    lines = [line.strip().lower() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    answer = lines[-1]
    if answer in {"yes", "no"}:
        return answer
    return None


def _check_sandbox_rbac_boundary(runner: CommandRunner, namespace: str) -> CheckOutcome:
    cid = "sandbox-namespace-rbac-boundary"
    missing_ns_perms: list[str] = []
    leaked_cluster_perms: list[str] = []
    errors: list[str] = []

    list_res = runner(["kubectl", "auth", "can-i", "--list", "-n", namespace])
    if list_res.returncode != 0 or not list_res.stdout.strip():
        err = list_res.stderr.strip() or list_res.stdout.strip() or f"exit code {list_res.returncode}"
        errors.append(f"can-i --list -n {namespace} failed: {err}")

    for verb, resource in REQUIRED_SANDBOX_NAMESPACE_PERMS:
        res = runner(["kubectl", "auth", "can-i", verb, resource, "-n", namespace])
        answer = _parse_can_i_answer(res)
        if answer is None:
            err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
            errors.append(f"can-i {verb} {resource} -n {namespace}: {err}")
        elif answer != "yes":
            missing_ns_perms.append(f"{verb} {resource}")

    for verb, resource in FORBIDDEN_SANDBOX_CLUSTER_PERMS:
        res = runner(["kubectl", "auth", "can-i", verb, resource, "--all-namespaces"])
        answer = _parse_can_i_answer(res)
        if answer is None:
            err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
            errors.append(f"can-i {verb} {resource} --all-namespaces: {err}")
        elif answer != "no":
            leaked_cluster_perms.append(f"{verb} {resource}")

    problems: list[str] = []
    if errors:
        problems.extend(errors)
    if missing_ns_perms:
        problems.append(f"missing namespace permissions in {namespace}: {', '.join(missing_ns_perms)}")
    if leaked_cluster_perms:
        problems.append(
            f"unexpected cluster-scoped permissions granted: {', '.join(leaked_cluster_perms)}"
        )

    if problems:
        return CheckOutcome(cid, "FAIL", "; ".join(problems))

    return CheckOutcome(
        cid,
        "PASS",
        f"ns={namespace} namespace_verbs={len(REQUIRED_SANDBOX_NAMESPACE_PERMS)}/ok "
        f"cluster_verbs={len(FORBIDDEN_SANDBOX_CLUSTER_PERMS)}/denied "
        "(requires rbac.clusterRole.enabled=false and --create-namespace=false)",
    )


def _check_helm_cli_version(runner: CommandRunner) -> CheckOutcome:
    cid = "sandbox-helm-cli-version"
    res = runner(["helm", "version", "--short"])
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return CheckOutcome(cid, "FAIL", f"helm version failed: {err}")
    raw = res.stdout.strip()
    ver = parse_semver(raw)
    if ver is None:
        return CheckOutcome(cid, "FAIL", f"unparseable helm version output: {raw!r}")
    if ver[0] != 3 or ver < MIN_HELM_VERSION:
        min_str = ".".join(str(x) for x in MIN_HELM_VERSION)
        return CheckOutcome(cid, "FAIL", f"helm {raw} is unsupported (expected v3 >= {min_str})")
    return CheckOutcome(cid, "PASS", f"helm={raw}")


def _check_vcluster_cli_version(runner: CommandRunner, today: date) -> CheckOutcome:
    cid = "sandbox-vcluster-cli-version"
    res = runner(["vcluster", "--version"])
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return CheckOutcome(cid, "FAIL", f"vcluster --version failed: {err}")
    raw = res.stdout.strip()
    ver = parse_semver(raw)
    if ver is None:
        return CheckOutcome(cid, "FAIL", f"unparseable vcluster version output: {raw!r}")
    eligible = eligible_vcluster_versions(today)
    if ver not in eligible:
        allowed_str = ", ".join(".".join(str(p) for p in v) for v in eligible)
        return CheckOutcome(
            cid,
            "FAIL",
            f"vcluster {raw} is not an eligible pinned release on {today.isoformat()} "
            f"(allowed: {allowed_str}; 0.38.0 eligible from {VCLUSTER_0_38_ELIGIBLE_DATE.isoformat()})",
        )
    return CheckOutcome(cid, "PASS", f"vcluster={raw} (pinned eligible on {today.isoformat()})")


def run_namespace_sandbox_profile(
    data: dict[str, Any],
    runner: CommandRunner = default_command_runner,
    namespace: str | None = None,
    today: date | None = None,
) -> tuple[str | None, list[CheckOutcome]]:
    check_date = today or datetime.now(timezone.utc).date()
    resolved_ns, ns_err = _resolve_sandbox_namespace(runner, namespace)
    if ns_err is not None or resolved_ns is None:
        return None, [
            CheckOutcome(
                "namespace-sandbox-context",
                "FAIL",
                ns_err or "failed to determine active sandbox namespace",
            )
        ]

    handlers: dict[str, Callable[[], CheckOutcome]] = {
        "k8s-version-window": lambda: _check_k8s_version_window(runner),
        "sandbox-namespace-quotas-and-psa": lambda: _check_sandbox_quotas_and_psa(
            runner, resolved_ns
        ),
        "sandbox-namespace-rbac-boundary": lambda: _check_sandbox_rbac_boundary(
            runner, resolved_ns
        ),
        "sandbox-helm-cli-version": lambda: _check_helm_cli_version(runner),
        "sandbox-vcluster-cli-version": lambda: _check_vcluster_cli_version(runner, check_date),
    }

    outcomes: list[CheckOutcome] = []
    for check in data["checks"]:
        cid = str(check["id"])
        applies_to = check.get("appliesTo", [])
        if SANDBOX_PROFILE not in applies_to:
            targets = ", ".join(applies_to)
            outcomes.append(
                CheckOutcome(
                    cid,
                    "SKIPPED",
                    f"cluster-scoped prerequisite (requires full host profile: {targets})",
                )
            )
            continue
        handler = handlers.get(cid)
        if handler is None:
            outcomes.append(
                CheckOutcome(
                    cid,
                    "FAIL",
                    f"no namespace-sandbox live handler implemented for check {cid!r}",
                )
            )
            continue
        outcomes.append(handler())

    return resolved_ns, outcomes


def _print_outcomes(
    profile: str,
    namespace: str | None,
    outcomes: Sequence[CheckOutcome],
    as_json: bool,
) -> None:
    counts = {
        "pass": sum(1 for o in outcomes if o.status == "PASS"),
        "fail": sum(1 for o in outcomes if o.status == "FAIL"),
        "skipped": sum(1 for o in outcomes if o.status == "SKIPPED"),
    }
    if as_json:
        payload = {
            "mode": "live",
            "profile": profile,
            "namespace": namespace,
            "summary": counts,
            "checks": [asdict(o) for o in outcomes],
        }
        print(json.dumps(payload, indent=2))
        return

    ns_label = f" namespace={namespace}" if namespace else ""
    print(f"preflight: profile={profile}{ns_label}")
    for outcome in outcomes:
        print(f"  [{outcome.status:<7}] {outcome.id}: {outcome.detail}")
    print(
        f"preflight summary: {counts['pass']} passed, {counts['fail']} failed, "
        f"{counts['skipped']} skipped ({len(outcomes)} total)"
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only preflight validator and namespace-sandbox probe for nexus-workspaces."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate preflight catalog YAML against Draft 2020-12 schema and integrity rules without running live probes.",
    )
    parser.add_argument(
        "--profile",
        choices=ALL_PROFILES,
        default=None,
        help="Host verification profile to inspect or execute (live execution supports 'namespace-sandbox').",
    )
    parser.add_argument(
        "--namespace",
        default=None,
        help="Optional namespace override for --profile namespace-sandbox (defaults to current kubectl context namespace).",
    )
    parser.add_argument(
        "--today",
        type=date.fromisoformat,
        default=None,
        help="Optional ISO date (YYYY-MM-DD) for deterministic vCluster 7-day pin eligibility checks.",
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

    if not args.dry_run and args.profile is None:
        parser.error("specify --dry-run and/or --profile <profile>")

    try:
        schema = load_schema(args.schema)
        data = load_checks(args.checks)
    except Exception as exc:  # noqa: BLE001
        print(f"preflight: failed to load schema or catalog: {exc}", file=sys.stderr)
        return 1

    errors = validate_preflight_dataset(data, schema)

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

    if args.profile == SANDBOX_PROFILE:
        resolved_ns, outcomes = run_namespace_sandbox_profile(
            data, runner=runner, namespace=args.namespace, today=args.today
        )
        _print_outcomes(SANDBOX_PROFILE, resolved_ns, outcomes, as_json=args.json)
        return 0 if all(o.status != "FAIL" for o in outcomes) else 1

    print(
        f"preflight: live execution for cluster-scoped profile {args.profile!r} requires "
        "installation.yaml and the cloud harness (WS2a); use --dry-run for offline validation "
        f"or --profile {SANDBOX_PROFILE} for namespace-scoped sandbox checks.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
