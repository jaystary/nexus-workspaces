# Feature: WS0c
"""Read-only host cluster preflight validator and ring-pin version helper."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Callable, Sequence
from urllib.parse import unquote, urlsplit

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
# Strict read-only kubectl allowlist scoped strictly to what preflight-checks.yaml uses:
# only `get` (no `describe`), no `-A`/`--all-namespaces`, and an explicit resource allowlist
# (excluding `all`, `pods`, `secrets`, and unrestricted `configmaps`).
ALLOWED_KUBECTL_SUBCOMMANDS = frozenset({"get"})
FORBIDDEN_KUBECTL_RESOURCES = frozenset({"secret", "secrets"})
ALLOWED_KUBECTL_RESOURCES = frozenset(
    {
        "namespace",
        "namespaces",
        "node",
        "nodes",
        "daemonset",
        "daemonsets",
        "statefulset",
        "statefulsets",
        "deployment",
        "deployments",
        "service",
        "services",
        "endpoints",
        "crd",
        "crds",
        "customresourcedefinition",
        "customresourcedefinitions",
        "ec2nodeclasses.karpenter.k8s.aws",
        "runtimeclass",
        "runtimeclasses",
        "gateways.gateway.networking.k8s.io",
        "storageclass",
        "storageclasses",
        "volumesnapshotclasses.snapshot.storage.k8s.io",
        "csidriver",
        "csidrivers",
        "lease",
        "leases",
    }
)
# `configmap` is needed only by `core-spire-server-and-agent` to verify the SPIRE trust-bundle
# ConfigMap exists in the trust-root namespace; restrict it strictly to `-n <ns>` with `-o name`
# so no ConfigMap `.data`/`.binaryData` can ever be read.
METADATA_ONLY_KUBECTL_RESOURCES = frozenset({"configmap", "configmaps"})
ALLOWED_KUBECTL_BOOL_FLAGS = frozenset(
    {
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
ALLOWED_KUBECTL_OUTPUT_LITERAL_FORMATS = frozenset({"json", "yaml", "name", "wide"})
ALLOWED_KUBECTL_OUTPUT_INLINE_PREFIXES: tuple[str, ...] = ("jsonpath=", "custom-columns=")

# Exact (service, action) allowlist and per-action flag allowlists matching preflight-checks.yaml.
# `--endpoint-url`, `--profile`, and `--cli-input-*` are intentionally excluded so signed requests
# cannot be redirected or fed local files.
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
        "--output",
        "--ca-bundle",
        "--cli-read-timeout",
        "--cli-connect-timeout",
    }
)
ALLOWED_AWS_OUTPUT_FORMATS = frozenset({"json", "text", "table", "yaml"})
ALLOWED_AWS_GLOBAL_BOOL_FLAGS = frozenset({"--no-paginate", "--no-cli-pager"})
ALLOWED_AWS_ACTION_SINGLE_VALUE_FLAGS: dict[tuple[str, str], frozenset[str]] = {
    ("eks", "describe-cluster"): frozenset({"--name", "--query"}),
    ("ec2", "describe-instances"): frozenset({"--query"}),
    ("bcm-data-exports", "get-export"): frozenset({"--export-arn", "--query"}),
}
ALLOWED_AWS_ACTION_MULTI_VALUE_FLAGS: dict[tuple[str, str], frozenset[str]] = {
    ("eks", "describe-cluster"): frozenset(),
    ("ec2", "describe-instances"): frozenset({"--filters"}),
    ("bcm-data-exports", "get-export"): frozenset(),
}

# Strict read-only allowlist for curl flags (no data, upload, config-file, redirect, DNS override,
# or insecure flags; `-H`/`--header` values starting with `@` are refused).
ALLOWED_CURL_SHORT_BOOL_CHARS = frozenset({"f", "s", "S", "I"})
ALLOWED_CURL_LONG_BOOL_FLAGS = frozenset({"--fail", "--silent", "--show-error", "--head"})
ALLOWED_CURL_VALUE_FLAGS = frozenset(
    {"--max-time", "--connect-timeout", "--cacert", "--header", "-H"}
)
CURL_HEADER_FLAGS = frozenset({"-H", "--header"})
ALLOWED_CURL_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Plain `http://` is refused everywhere except this named in-cluster Prometheus/Mimir catalog entry
# (`installation.core.metricsQuery` allows `httpOrHttpsUrl` in installation.schema.json).
CURL_HTTP_ALLOWED_CHECK_IDS = frozenset({"core-host-ceiling-alerts"})
ALLOWED_CURL_URL_BASE_PLACEHOLDERS = frozenset(
    {"identity.issuer", "git.apiUrl", "registry.url", "core.metricsQuery"}
)
FORBIDDEN_CURL_HOSTNAMES = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
# AWS EC2 link-local ULA prefix covers IPv6 IMDS (fd00:ec2::254), EKS Pod Identity (fd00:ec2::23),
# VPC DNS (fd00:ec2::253), and Time Sync (fd00:ec2::123).
AWS_EC2_LOCAL_IPV6 = ipaddress.IPv6Network("fd00:ec2::/32")
IPV4_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
IPV6_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
BRACKETED_IPV6_NETLOC_RE = re.compile(r"^\[([0-9a-fA-F:.]+)\](?::([0-9]{1,5}))?$")
STRICT_NON_IPV6_HOST_RE = re.compile(r"^[a-z0-9.-]+$")
NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
AWS_REGION_RE = re.compile(r"^[a-z0-9-]+$")
CURL_BASE_PLACEHOLDER_RE = re.compile(r"^\{\{([a-zA-Z][a-zA-Z0-9._-]*)\}\}(.*)$")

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


def _validate_kubectl_output_value(val: str) -> list[str]:
    """Allows only safe non-file kubectl output formats (no *-file or templatefile local file reads)."""
    if not val:
        return ["kubectl -o/--output value must not be empty"]
    if val in ALLOWED_KUBECTL_OUTPUT_LITERAL_FORMATS:
        return []
    for prefix in ALLOWED_KUBECTL_OUTPUT_INLINE_PREFIXES:
        if val.startswith(prefix):
            inline_expr = val[len(prefix) :]
            if not inline_expr.strip():
                return [f"kubectl -o/--output {prefix!r} requires a non-empty inline expression"]
            return []
    return [
        f"kubectl -o/--output value {val!r} is not in read-only allowlist "
        "(allowed: json, yaml, name, wide, or inline jsonpath=<expr> / custom-columns=<spec>)"
    ]


def _validate_kubectl_resource_type(res_type: str) -> tuple[bool, list[str]]:
    """Validates a single kubectl resource type token. Returns (is_metadata_only, errors)."""
    lowered = res_type.strip().lower()
    if not lowered:
        return False, ["empty kubectl resource type"]
    base_resource = lowered.split(".", 1)[0]
    if base_resource in FORBIDDEN_KUBECTL_RESOURCES:
        return False, [
            f"kubectl resource argument {res_type!r} references forbidden secret resource {base_resource!r}"
        ]
    if lowered in ALLOWED_KUBECTL_RESOURCES:
        return False, []
    if lowered in METADATA_ONLY_KUBECTL_RESOURCES:
        return True, []
    return False, [
        f"kubectl resource type {res_type!r} is not in catalog read-only allowlist"
    ]


def _validate_kubectl_get_positionals(
    extra_positionals: Sequence[str],
) -> tuple[bool, list[str]]:
    """Validates `kubectl get` target resources strictly against the catalog resource allowlist."""
    errors: list[str] = []
    has_metadata_only = False
    if not extra_positionals:
        return False, errors

    if any("/" in arg for arg in extra_positionals):
        # Type/name form: every positional must be `<allowed-type>/<name>` (no mixed forms).
        for arg in extra_positionals:
            if "," in arg or arg.count("/") != 1:
                errors.append(
                    f"kubectl resource argument {arg!r} must be a single <type>/<name> pair"
                )
                continue
            res_type, res_name = arg.split("/", 1)
            if not res_name.strip():
                errors.append(f"kubectl resource argument {arg!r} is missing an object name")
                continue
            is_meta, res_errs = _validate_kubectl_resource_type(res_type)
            has_metadata_only = has_metadata_only or is_meta
            errors.extend(res_errs)
        return has_metadata_only, errors

    # `<type[,type...]>` followed by zero or more object names (object names must not contain `/` or `,`).
    type_parts = [part.strip() for part in extra_positionals[0].split(",")]
    if not type_parts or any(not part for part in type_parts):
        errors.append(f"invalid kubectl resource list {extra_positionals[0]!r}")
    else:
        for res_type in type_parts:
            is_meta, res_errs = _validate_kubectl_resource_type(res_type)
            has_metadata_only = has_metadata_only or is_meta
            errors.extend(res_errs)

    for name_arg in extra_positionals[1:]:
        if "/" in name_arg or "," in name_arg or not name_arg.strip():
            errors.append(
                f"invalid kubectl object name argument {name_arg!r} after resource type {extra_positionals[0]!r}"
            )
    return has_metadata_only, errors


def _validate_kubectl_args(args: Sequence[str]) -> list[str]:
    """Strict allowlist for kubectl subcommands, flags, -o/--output values, --raw paths, and catalog resources."""
    errors: list[str] = []
    positionals: list[str] = []
    saw_raw = False
    has_namespace = False
    output_values: list[str] = []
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
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 >= n or args[idx + 1].startswith("-"):
                errors.append(f"kubectl flag {flag_name!r} missing value")
                idx += 1
                continue
            else:
                val = args[idx + 1]
                idx += 2

            if not val.strip():
                errors.append(f"kubectl flag {flag_name!r} value must not be empty")
            elif flag_name in {"-o", "--output"}:
                output_values.append(val)
                errors.extend(_validate_kubectl_output_value(val))
            elif flag_name in {"-n", "--namespace"}:
                has_namespace = True
            continue

        errors.append(f"kubectl flag {tok!r} is not in read-only allowlist")
        idx += 1

    subcmd = positionals[0] if positionals else None
    if subcmd not in ALLOWED_KUBECTL_SUBCOMMANDS:
        errors.append(f"kubectl subcommand {subcmd!r} is not in read-only allowlist")
        return errors

    extra_positionals = positionals[1:]
    if saw_raw:
        if extra_positionals:
            errors.append(
                f"kubectl get --raw does not allow positional resource arguments: {extra_positionals!r}"
            )
    else:
        if not extra_positionals:
            errors.append("kubectl get missing target resource")
        else:
            has_metadata_only, res_errors = _validate_kubectl_get_positionals(extra_positionals)
            errors.extend(res_errors)
            if has_metadata_only:
                if not has_namespace:
                    errors.append(
                        "kubectl get configmap requires an explicit -n/--namespace scope"
                    )
                if not output_values or not all(v == "name" for v in output_values):
                    errors.append(
                        "kubectl get configmap is restricted to `-o name` metadata-only output"
                    )

    return errors


def _is_noncanonical_numeric_ipv4(host: str) -> bool:
    """Detects decimal/octal/hex/short-form numeric IPv4 tricks (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)."""
    labels = host.split(".")
    if not (1 <= len(labels) <= 4):
        return False
    return all(NUMERIC_IPV4_LABEL_RE.fullmatch(label) is not None for label in labels)


def _ip_is_forbidden_curl_target(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Rejects loopback, link-local, unspecified, multicast, 0.0.0.0/8, AWS EC2 local IPv6 (fd00:ec2::/32), and mapped/NAT64 forms."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in AWS_EC2_LOCAL_IPV6:
            return True
        if ip.ipv4_mapped is not None:
            return _ip_is_forbidden_curl_target(ip.ipv4_mapped)
        if ip in IPV6_NAT64_WELL_KNOWN:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return _ip_is_forbidden_curl_target(embedded_v4)
        return ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip in IPV4_THIS_NETWORK
    )


def _validate_curl_url(
    url: str,
    *,
    check_id: str | None = None,
    allow_placeholders: bool = False,
) -> list[str]:
    """Enforces HTTPS-by-default (named HTTP opt-in only), no loopback/link-local/IMDS/globbing or disguised IP hosts."""
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return [f"invalid curl URL {url!r}"]

    allow_plain_http = check_id in CURL_HTTP_ALLOWED_CHECK_IDS
    concrete_url = url

    if allow_placeholders:
        base_match = CURL_BASE_PLACEHOLDER_RE.fullmatch(url)
        if base_match:
            param_name, rest = base_match.group(1), base_match.group(2)
            if param_name not in ALLOWED_CURL_URL_BASE_PLACEHOLDERS:
                return [
                    f"curl URL base placeholder {{{{{param_name}}}}} is not in read-only allowlist"
                ]
            if rest and not rest.startswith("/"):
                return [f"curl URL template {url!r} must append a '/' path to base placeholder"]
            placeholder_scheme = (
                "http" if param_name == "core.metricsQuery" and allow_plain_http else "https"
            )
            concrete_url = f"{placeholder_scheme}://placeholder.example.invalid" + PLACEHOLDER_RE.sub(
                "placeholder", rest
            )
        elif "{{" in url:
            if not (
                url.lower().startswith("https://")
                or (allow_plain_http and url.lower().startswith("http://"))
            ):
                return [f"curl URL template {url!r} must use an allowed scheme"]
            concrete_url = re.sub(r":\{\{[a-zA-Z][a-zA-Z0-9._-]*\}\}", ":443", url)
            concrete_url = PLACEHOLDER_RE.sub("placeholder", concrete_url)

    # Reject any remaining `{`/`}` (curl brace globbing or unexpanded placeholders) and backslashes.
    if "{" in concrete_url or "}" in concrete_url:
        return [
            f"curl URL {url!r} must not contain unexpanded placeholders or brace globbing"
        ]
    if "\\" in concrete_url:
        return [f"curl URL {url!r} must not contain backslash characters"]

    try:
        parsed = urlsplit(concrete_url)
    except ValueError as exc:
        return [f"unparseable curl URL {url!r}: {exc}"]

    scheme = parsed.scheme.lower()
    allowed_schemes = {"https", "http"} if allow_plain_http else {"https"}
    if scheme not in allowed_schemes:
        return [
            f"curl URL {url!r} uses disallowed scheme {scheme!r} "
            f"(allowed: {sorted(allowed_schemes)})"
        ]

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return [f"curl URL {url!r} must not embed userinfo credentials"]

    if any(ch in part for part in (parsed.path, parsed.query, parsed.fragment) for ch in "[]"):
        return [f"curl URL {url!r} must not contain bracket range globbing in path/query/fragment"]

    try:
        _ = parsed.port
    except ValueError as exc:
        return [f"curl URL {url!r} has invalid port: {exc}"]

    if "%" in parsed.netloc:
        return [f"curl URL {url!r} must not contain percent-encoded host or IPv6 zone IDs"]

    if "[" in parsed.netloc or "]" in parsed.netloc:
        # Brackets in netloc are valid ONLY for a full literal IPv6 host (never curl `[a-b]` range globs).
        ipv6_match = BRACKETED_IPV6_NETLOC_RE.fullmatch(parsed.netloc)
        if not ipv6_match:
            return [
                f"curl URL {url!r} contains disallowed bracket globbing or malformed IPv6 netloc"
            ]
        raw_host = ipv6_match.group(1)
        try:
            ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.IPv6Address(raw_host)
        except ValueError:
            return [f"curl URL {url!r} contains invalid bracketed IPv6 host {raw_host!r}"]
        if _ip_is_forbidden_curl_target(ip):
            return [
                f"curl URL {url!r} targets forbidden loopback/link-local/IMDS/unspecified IP {raw_host!r}"
            ]
        return []

    raw_host = parsed.hostname
    if not raw_host:
        return [f"curl URL {url!r} is missing a host"]

    host = raw_host.lower().rstrip(".")
    if not host or not STRICT_NON_IPV6_HOST_RE.fullmatch(host):
        return [f"curl URL {url!r} contains invalid hostname characters in {raw_host!r}"]

    if (
        host in FORBIDDEN_CURL_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".localdomain")
        or (
            host.startswith("instance-data.")
            and (host.endswith(".compute.internal") or host.endswith(".ec2.internal"))
        )
    ):
        return [f"curl URL {url!r} targets forbidden loopback/metadata host {raw_host!r}"]

    try:
        ip_v4 = ipaddress.ip_address(host)
    except ValueError:
        if _is_noncanonical_numeric_ipv4(host):
            return [
                f"curl URL {url!r} uses non-canonical numeric IPv4 host {raw_host!r}"
            ]
    else:
        if _ip_is_forbidden_curl_target(ip_v4):
            return [
                f"curl URL {url!r} targets forbidden loopback/link-local/IMDS/unspecified IP {raw_host!r}"
            ]

    return []


def _validate_curl_header_value(val: str) -> list[str]:
    if not val.strip():
        return ["curl -H/--header value must not be empty"]
    if val.lstrip().startswith("@"):
        return [
            f"curl -H/--header value {val!r} must not start with '@' (local file read)"
        ]
    return []


def _validate_curl_args(
    args: Sequence[str],
    *,
    check_id: str | None = None,
    allow_placeholders: bool = False,
) -> list[str]:
    errors: list[str] = []
    urls: list[str] = []
    idx = 0
    after_double_dash = False
    n = len(args)

    while idx < n:
        tok = args[idx]
        if after_double_dash:
            urls.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            urls.append(tok)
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
                if flag_name == "-H":
                    errors.append(
                        f"curl flag {tok!r} must pass header as separate token `-H <header>`"
                    )
                    idx += 1
                    continue
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 >= n:
                errors.append(f"curl flag {flag_name!r} missing value")
                idx += 1
                continue
            else:
                val = args[idx + 1]
                idx += 2

            if flag_name in CURL_HEADER_FLAGS:
                errors.extend(_validate_curl_header_value(val))
            elif not val.strip() or val.startswith("-"):
                errors.append(f"curl flag {flag_name!r} has invalid value {val!r}")
            continue

        if tok in {"-X", "--request"}:
            if idx + 1 >= n or args[idx + 1].upper() not in ALLOWED_CURL_METHODS:
                method = args[idx + 1] if idx + 1 < n else "<missing>"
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

    if len(urls) != 1:
        errors.append(f"curl command must specify exactly one URL (found {len(urls)})")
    else:
        errors.extend(
            _validate_curl_url(
                urls[0],
                check_id=check_id,
                allow_placeholders=allow_placeholders,
            )
        )

    return errors


def _validate_aws_flag_value(
    flag_name: str,
    val: str,
    *,
    allow_placeholders: bool = False,
) -> list[str]:
    if not val.strip():
        return [f"aws flag {flag_name!r} value must not be empty"]
    lowered = val.strip().lower()
    if any(scheme in lowered for scheme in ("file://", "fileb://", "http://", "https://")):
        return [
            f"aws flag {flag_name!r} value {val!r} must not reference file://, fileb://, http://, or https:// URLs"
        ]
    if flag_name == "--output":
        if not (allow_placeholders and "{{" in val):
            if lowered not in ALLOWED_AWS_OUTPUT_FORMATS:
                return [
                    f"aws --output value {val!r} is not in allowlist "
                    f"{sorted(ALLOWED_AWS_OUTPUT_FORMATS)}"
                ]
    if flag_name == "--region":
        if not (allow_placeholders and "{{" in val):
            if not AWS_REGION_RE.fullmatch(val.strip()):
                return [f"aws --region value {val!r} contains disallowed characters"]
    return []


def _validate_aws_args(
    args: Sequence[str],
    *,
    allow_placeholders: bool = False,
) -> list[str]:
    errors: list[str] = []
    positional: list[str] = []
    idx = 0
    n = len(args)

    # Phase 1: parse global flags preceding `<service> <action>`.
    while idx < n and len(positional) < 2:
        tok = args[idx]
        if tok == "--":
            errors.append("aws command must not use `--`")
            return errors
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
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 >= n or args[idx + 1].startswith("-"):
                errors.append(f"aws flag {flag_name!r} missing value")
                idx += 1
                continue
            else:
                val = args[idx + 1]
                idx += 2
            errors.extend(
                _validate_aws_flag_value(flag_name, val, allow_placeholders=allow_placeholders)
            )
            continue
        errors.append(f"aws global flag {tok!r} is not in read-only allowlist")
        idx += 1

    if len(positional) < 2:
        errors.append("aws command missing service/action")
        return errors

    cmd_key = (positional[0], positional[1])
    if cmd_key not in ALLOWED_AWS_COMMANDS:
        errors.append(
            f"aws command `{cmd_key[0]} {cmd_key[1]}` is not in read-only allowlist"
        )
        return errors

    # Phase 2: validate EVERY token after `<service> <action>` against global + per-action allowlists.
    single_value_flags = (
        ALLOWED_AWS_GLOBAL_VALUE_FLAGS | ALLOWED_AWS_ACTION_SINGLE_VALUE_FLAGS[cmd_key]
    )
    multi_value_flags = ALLOWED_AWS_ACTION_MULTI_VALUE_FLAGS[cmd_key]

    while idx < n:
        tok = args[idx]
        if tok == "--":
            errors.append("aws command must not use `--`")
            idx += 1
            continue
        if not tok.startswith("-"):
            errors.append(
                f"unexpected positional argument {tok!r} for aws `{cmd_key[0]} {cmd_key[1]}`"
            )
            idx += 1
            continue

        flag_name = tok.split("=", 1)[0]
        if flag_name in ALLOWED_AWS_GLOBAL_BOOL_FLAGS:
            if "=" in tok:
                errors.append(f"boolean aws flag {flag_name!r} does not take a value")
            idx += 1
            continue

        if flag_name in single_value_flags:
            if "=" in tok:
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 >= n or args[idx + 1].startswith("-"):
                errors.append(f"aws flag {flag_name!r} missing value")
                idx += 1
                continue
            else:
                val = args[idx + 1]
                idx += 2
            errors.extend(
                _validate_aws_flag_value(flag_name, val, allow_placeholders=allow_placeholders)
            )
            continue

        if flag_name in multi_value_flags:
            if "=" in tok:
                val = tok.split("=", 1)[1]
                errors.extend(
                    _validate_aws_flag_value(
                        flag_name, val, allow_placeholders=allow_placeholders
                    )
                )
                idx += 1
                continue
            j = idx + 1
            consumed = 0
            while j < n and not args[j].startswith("-"):
                errors.extend(
                    _validate_aws_flag_value(
                        flag_name, args[j], allow_placeholders=allow_placeholders
                    )
                )
                consumed += 1
                j += 1
            if consumed == 0:
                errors.append(f"aws flag {flag_name!r} missing value")
                idx += 1
            else:
                idx = j
            continue

        errors.append(
            f"aws flag {tok!r} is not in read-only allowlist for `{cmd_key[0]} {cmd_key[1]}`"
        )
        idx += 1

    return errors


def validate_readonly_tokens(
    tokens: Sequence[str],
    *,
    check_id: str | None = None,
    allow_placeholders: bool = False,
) -> list[str]:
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
        errors.extend(_validate_aws_args(args, allow_placeholders=allow_placeholders))
    elif binary == "curl":
        errors.extend(
            _validate_curl_args(
                args, check_id=check_id, allow_placeholders=allow_placeholders
            )
        )
    else:
        errors.append(
            f"unsupported probe binary {binary!r}; expected kubectl, aws, or curl"
        )

    return errors


def validate_readonly_command(
    command: str,
    *,
    check_id: str | None = None,
    allow_placeholders: bool = False,
) -> list[str]:
    errors: list[str] = []
    for bad in ("|", ";", "&&", ">", "<", "`", "$("):
        if bad in command:
            errors.append(f"forbidden shell operator or redirection {bad!r} in command: {command}")

    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return [f"unparseable command {command!r}: {exc}"]

    errors.extend(
        validate_readonly_tokens(
            tokens, check_id=check_id, allow_placeholders=allow_placeholders
        )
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
                for cmd_err in validate_readonly_command(
                    cmd,
                    check_id=cid if isinstance(cid, str) else None,
                    allow_placeholders=True,
                ):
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


def default_command_runner(
    argv: Sequence[str],
    *,
    check_id: str | None = None,
) -> CommandResult:
    violations = validate_readonly_tokens(argv, check_id=check_id)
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


GATEWAY_API_CRDS_CHECK_ID = "gateway-api-crds"
GATEWAY_API_GROUP = "gateway.networking.k8s.io"
REQUIRED_GATEWAY_API_CRDS: tuple[str, ...] = (
    "gateways.gateway.networking.k8s.io",
    "gatewayclasses.gateway.networking.k8s.io",
    "tlsroutes.gateway.networking.k8s.io",
)
REQUIRED_GATEWAY_API_VERSION = "v1"
GATEWAY_API_CRDS_COMMAND: tuple[str, ...] = (
    "kubectl",
    "get",
    "crd",
    *REQUIRED_GATEWAY_API_CRDS,
    "-o",
    "json",
)
GATEWAY_API_REMEDIATION = (
    "Install or upgrade digest-pinned Gateway API >= 1.5 CRDs (Standard or "
    "Experimental channel) so gateways.gateway.networking.k8s.io, "
    "gatewayclasses.gateway.networking.k8s.io, and "
    "tlsroutes.gateway.networking.k8s.io are Established=True and serve "
    "gateway.networking.k8s.io/v1 (vCluster 0.37+ renders TLSRoute v1; "
    "v1alpha2/v1alpha3 alone are insufficient)."
)


def evaluate_gateway_api_crds(payload: Any) -> CheckOutcome:
    """Evaluates a `kubectl get crd ... -o json` List payload for Gateway API v1 readiness."""
    if not isinstance(payload, dict):
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            f"Gateway API CRD response must be a JSON object. Remediation: {GATEWAY_API_REMEDIATION}",
        )

    items = payload.get("items")
    if not isinstance(items, list):
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            f"Gateway API CRD response missing 'items' array. Remediation: {GATEWAY_API_REMEDIATION}",
        )

    crds_by_name: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return CheckOutcome(
                GATEWAY_API_CRDS_CHECK_ID,
                "FAIL",
                f"Gateway API CRD item[{idx}] must be a JSON object. Remediation: {GATEWAY_API_REMEDIATION}",
            )
        metadata = item.get("metadata")
        if not isinstance(metadata, dict):
            return CheckOutcome(
                GATEWAY_API_CRDS_CHECK_ID,
                "FAIL",
                f"Gateway API CRD item[{idx}] missing metadata object. Remediation: {GATEWAY_API_REMEDIATION}",
            )
        name = metadata.get("name")
        if not isinstance(name, str) or not name.strip():
            return CheckOutcome(
                GATEWAY_API_CRDS_CHECK_ID,
                "FAIL",
                f"Gateway API CRD item[{idx}] missing metadata.name string. Remediation: {GATEWAY_API_REMEDIATION}",
            )
        if name in crds_by_name:
            return CheckOutcome(
                GATEWAY_API_CRDS_CHECK_ID,
                "FAIL",
                f"duplicate Gateway API CRD entry for {name!r}. Remediation: {GATEWAY_API_REMEDIATION}",
            )
        crds_by_name[name] = item

    missing = [name for name in REQUIRED_GATEWAY_API_CRDS if name not in crds_by_name]
    if missing:
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            f"missing required Gateway API CRD(s): {', '.join(missing)}. "
            f"Remediation: {GATEWAY_API_REMEDIATION}",
        )

    failures: list[str] = []
    summaries: list[str] = []

    for name in REQUIRED_GATEWAY_API_CRDS:
        crd = crds_by_name[name]
        spec = crd.get("spec")
        status = crd.get("status")

        if crd["metadata"].get("deletionTimestamp") is not None:
            failures.append(f"{name} has metadata.deletionTimestamp set (terminating)")

        if not isinstance(status, dict) or not isinstance(status.get("conditions"), list):
            failures.append(f"{name} is missing status.conditions (not Established=True)")
        else:
            conditions = status["conditions"]
            if any(not isinstance(cond, dict) for cond in conditions):
                failures.append(f"{name} has malformed status.conditions entries")
            else:
                established_statuses = [
                    cond.get("status")
                    for cond in conditions
                    if cond.get("type") == "Established"
                ]
                if established_statuses != ["True"]:
                    failures.append(
                        f"{name} is not Established=True "
                        f"(observed Established={established_statuses!r})"
                    )
                terminating_statuses = [
                    cond.get("status")
                    for cond in conditions
                    if cond.get("type") == "Terminating"
                ]
                if terminating_statuses and terminating_statuses != ["False"]:
                    if terminating_statuses == ["True"]:
                        failures.append(f"{name} is Terminating=True")
                    else:
                        failures.append(
                            f"{name} has non-False Terminating condition "
                            f"(observed Terminating={terminating_statuses!r})"
                        )

        served_versions: list[str] = []
        if not isinstance(spec, dict):
            failures.append(f"{name} is missing spec object")
        else:
            group = spec.get("group")
            if group != GATEWAY_API_GROUP:
                failures.append(
                    f"{name} has spec.group={group!r} (expected {GATEWAY_API_GROUP!r})"
                )
            versions = spec.get("versions")
            if not isinstance(versions, list):
                failures.append(f"{name} is missing spec.versions array")
            else:
                malformed_versions = False
                seen_versions: set[str] = set()
                duplicate_versions: list[str] = []
                for ver in versions:
                    if not isinstance(ver, dict):
                        malformed_versions = True
                        break
                    vname = ver.get("name")
                    vserved = ver.get("served")
                    if (
                        not isinstance(vname, str)
                        or not vname
                        or vname != vname.strip()
                        or not isinstance(vserved, bool)
                    ):
                        malformed_versions = True
                        break
                    if vname in seen_versions:
                        duplicate_versions.append(vname)
                    seen_versions.add(vname)
                    if vserved is True:
                        served_versions.append(vname)
                if malformed_versions:
                    failures.append(f"{name} has malformed spec.versions entries")
                elif duplicate_versions:
                    dups = ", ".join(sorted(set(duplicate_versions)))
                    failures.append(f"{name} has duplicate spec.versions entries ({dups})")
                elif REQUIRED_GATEWAY_API_VERSION not in served_versions:
                    served_desc = ", ".join(served_versions) if served_versions else "none"
                    failures.append(
                        f"{name} does not serve {REQUIRED_GATEWAY_API_VERSION} "
                        f"(served versions: {served_desc})"
                    )

        annotations = _as_dict(_as_dict(crd.get("metadata")).get("annotations"))
        channel = annotations.get("gateway.networking.k8s.io/channel")
        bundle = annotations.get("gateway.networking.k8s.io/bundle-version")
        meta_parts = [f"served={','.join(served_versions)}"]
        if isinstance(channel, str) and channel.strip():
            meta_parts.append(f"channel={channel.strip()}")
        if isinstance(bundle, str) and bundle.strip():
            meta_parts.append(f"bundle={bundle.strip()}")
        summaries.append(f"{name} ({', '.join(meta_parts)})")

    if failures:
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            "; ".join(failures) + f". Remediation: {GATEWAY_API_REMEDIATION}",
        )

    return CheckOutcome(
        GATEWAY_API_CRDS_CHECK_ID,
        "PASS",
        "all required Gateway API CRDs Established=True and serving v1: "
        + "; ".join(summaries),
    )


def check_gateway_api_crds(runner: CommandRunner) -> CheckOutcome:
    """Checks Gateway, GatewayClass, and TLSRoute CRDs are Established=True and serve v1."""
    res = runner(list(GATEWAY_API_CRDS_COMMAND))
    if res.returncode != 0:
        err = res.stderr.strip() or res.stdout.strip() or f"exit code {res.returncode}"
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            f"kubectl get crd failed: {err}. Remediation: {GATEWAY_API_REMEDIATION}",
        )
    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        return CheckOutcome(
            GATEWAY_API_CRDS_CHECK_ID,
            "FAIL",
            f"invalid Gateway API CRD list JSON: {exc}. Remediation: {GATEWAY_API_REMEDIATION}",
        )
    return evaluate_gateway_api_crds(parsed)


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
        "--check-gateway-api-crds",
        action="store_true",
        help=(
            "Run read-only `kubectl get crd ... -o json` and verify Gateway, GatewayClass, "
            "and TLSRoute CRDs are Established=True and serve gateway.networking.k8s.io/v1."
        ),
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

    if (
        not args.dry_run
        and not args.check_k8s_version
        and not args.check_gateway_api_crds
        and args.profile is None
    ):
        parser.error(
            "specify --dry-run, --check-k8s-version, --check-gateway-api-crds, "
            "and/or --profile <profile>"
        )

    if args.dry_run and (args.check_k8s_version or args.check_gateway_api_crds):
        parser.error(
            "--dry-run cannot be combined with --check-k8s-version or --check-gateway-api-crds"
        )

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

    if args.check_k8s_version and args.check_gateway_api_crds:
        outcomes = [
            check_k8s_version_window(runner, pins_path=args.pins),
            check_gateway_api_crds(runner),
        ]
        if args.json:
            print(
                json.dumps(
                    {"mode": "live-checks", "checks": [asdict(o) for o in outcomes]},
                    indent=2,
                )
            )
        else:
            for outcome in outcomes:
                print(f"[{outcome.status}] {outcome.id}: {outcome.detail}")
        return 0 if all(o.status == "PASS" for o in outcomes) else 1

    if args.check_k8s_version:
        outcome = check_k8s_version_window(runner, pins_path=args.pins)
        if args.json:
            print(json.dumps({"mode": "live-version", "check": asdict(outcome)}, indent=2))
        else:
            print(f"[{outcome.status}] {outcome.id}: {outcome.detail}")
        return 0 if outcome.status == "PASS" else 1

    if args.check_gateway_api_crds:
        outcome = check_gateway_api_crds(runner)
        if args.json:
            print(
                json.dumps(
                    {"mode": "live-gateway-api-crds", "check": asdict(outcome)},
                    indent=2,
                )
            )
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
        "installation.yaml and the cloud harness (WS2a/WS10a); use --dry-run for offline catalog validation, "
        "--check-k8s-version for a read-only host version probe, or --check-gateway-api-crds for a read-only "
        "Gateway API v1 CRD probe.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
