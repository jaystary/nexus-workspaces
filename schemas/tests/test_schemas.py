#!/usr/bin/env python3
# Feature: WS1b, WS-ENT-1, WS-ENT-3, WS-ENT-4, WS-UX-3a, WS-UX-4a
"""Schema meta-validation, fixture verification, W7/W18/W21 proofs, and weakening tests."""

from __future__ import annotations

import copy
from datetime import date, datetime
import json
from pathlib import Path
import re
from typing import Any
import unittest

import jsonschema
from jsonschema import Draft202012Validator, ValidationError, validators
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "schemas"
FIXTURES_DIR = REPO_ROOT / "fixtures"

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"

EXPECTED_SCHEMAS: frozenset[str] = frozenset(
    {
        "installation.schema.json",
        "stream.schema.json",
        "tombstones.schema.json",
        "budgets.schema.json",
        "adapter.schema.json",
        "scheduler.schema.json",
        "contracts/identity.schema.json",
        "contracts/git.schema.json",
        "contracts/delivery.schema.json",
        "contracts/registry.schema.json",
    }
)

# Lookarounds and numeric backreferences are forbidden so patterns stay portable across validators.
UNPORTABLE_REGEX_RE = re.compile(r"\(\?[=!<]|\\[1-9]")

# W21: declarations hold no Task budget and no model price (`stream`/`tombstones` hold zero budget
# or price keys; `installation.schema.json` carries at most the `installation.budgets` switch;
# `budgets.schema.json` holds monthly epic caps & opaque allocation keys, never prices/rates/Task budgets).
W21_FORBIDDEN_KEY_RE = re.compile(
    r"(?:budget|price|cost|currency|usd|eur|billing|rate)",
    re.IGNORECASE,
)
W21_BUDGETS_FORBIDDEN_KEY_RE = re.compile(
    r"(?:price|cost|billing|rate|taskbudget|invoice|tariff)",
    re.IGNORECASE,
)
W6_ENTERPRISE_DOMAIN_KEY_RE = re.compile(
    r"(?:psp|kostenstelle|auftrag|sachkonto)",
    re.IGNORECASE,
)


def _ecma262_pattern_to_python(pattern: str) -> re.Pattern[str]:
    """Compiles an ECMA-262 (non-multiline) regex so `^`/`$` do not match before a trailing `\\n`."""
    out: list[str] = []
    in_char_class = False
    escaped = False
    for ch in pattern:
        if escaped:
            out.append("\\" + ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            out.append(ch)
            continue
        if ch == "[":
            in_char_class = True
            out.append(ch)
        elif ch == "^":
            out.append(r"\A")
        elif ch == "$":
            out.append(r"\Z")
        else:
            out.append(ch)
    if escaped:
        out.append("\\")
    return re.compile("".join(out))


def _ecma262_pattern(validator: Any, patrn: str, instance: Any, schema: Any) -> Any:
    if not validator.is_type(instance, "string"):
        return
    if not _ecma262_pattern_to_python(patrn).search(instance):
        yield ValidationError(f"{instance!r} does not match {patrn!r}")


def _ecma262_pattern_properties(
    validator: Any, pattern_properties: dict[str, Any], instance: Any, schema: Any
) -> Any:
    if not validator.is_type(instance, "object"):
        return
    for pattern, subschema in pattern_properties.items():
        compiled = _ecma262_pattern_to_python(pattern)
        for k, v in instance.items():
            if compiled.search(k):
                yield from validator.descend(v, subschema, path=k, schema_path=pattern)


def _ecma262_additional_properties(
    validator: Any, aP: Any, instance: Any, schema: Any
) -> Any:
    if not validator.is_type(instance, "object"):
        return
    properties = schema.get("properties", {})
    pattern_properties = schema.get("patternProperties", {})
    compiled_patterns = [_ecma262_pattern_to_python(p) for p in pattern_properties]
    extras = set()
    for k in instance:
        if k in properties:
            continue
        if any(p.search(k) for p in compiled_patterns):
            continue
        extras.add(k)
    if validator.is_type(aP, "object"):
        for extra in extras:
            yield from validator.descend(instance[extra], aP, path=extra)
    elif not aP and extras:
        ordered = ", ".join(repr(e) for e in sorted(extras))
        yield ValidationError(f"Additional properties are not allowed ({ordered} was unexpected)")


Ecma262Draft202012Validator = validators.extend(
    Draft202012Validator,
    validators={
        "pattern": _ecma262_pattern,
        "patternProperties": _ecma262_pattern_properties,
        "additionalProperties": _ecma262_additional_properties,
    },
)


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} must decode to a JSON object")
    return data


def assert_json_compatible_yaml(node: Any, path: Path) -> None:
    """Ensures YAML decoded without YAML-1.1 date/datetime scalars or non-string map keys (D20)."""
    if isinstance(node, (date, datetime)):
        raise AssertionError(f"{path} contains unquoted YAML 1.1 date/timestamp scalar: {node!r}")
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise AssertionError(f"{path} contains non-string mapping key: {key!r}")
            assert_json_compatible_yaml(value, path)
    elif isinstance(node, list):
        for item in node:
            assert_json_compatible_yaml(item, path)


def load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} must decode to a YAML mapping")
    assert_json_compatible_yaml(data, path)
    return data


def find_object_nodes_without_additional_properties_false(
    node: Any, path: str = "$"
) -> list[str]:
    """Returns JSONPath-like pointers for object schemas missing `additionalProperties: false`."""
    missing: list[str] = []
    if isinstance(node, dict):
        is_object_schema = (
            node.get("type") == "object"
            or "properties" in node
            or "patternProperties" in node
        )
        # Only skip pure if/then/else condition fragments constraining sibling properties of a closed parent.
        is_condition_fragment = (
            node.get("type") is None
            and path.endswith((".if", ".then", ".else"))
            and "properties" in node
            and "additionalProperties" not in node
        )
        if is_object_schema and not is_condition_fragment:
            if node.get("additionalProperties") is not False:
                missing.append(path)

        for key, value in node.items():
            if key in {"properties", "patternProperties", "$defs", "dependentSchemas"} and isinstance(
                value, dict
            ):
                for sub_key, sub_val in value.items():
                    missing.extend(
                        find_object_nodes_without_additional_properties_false(
                            sub_val, f"{path}.{key}.{sub_key}"
                        )
                    )
            elif key in {"allOf", "anyOf", "oneOf", "prefixItems"} and isinstance(value, list):
                for idx, item in enumerate(value):
                    missing.extend(
                        find_object_nodes_without_additional_properties_false(
                            item, f"{path}.{key}[{idx}]"
                        )
                    )
            elif key in {"items", "if", "then", "else", "not", "contains"}:
                missing.extend(
                    find_object_nodes_without_additional_properties_false(
                        value, f"{path}.{key}"
                    )
                )
            elif key == "additionalProperties" and isinstance(value, dict):
                missing.extend(
                    find_object_nodes_without_additional_properties_false(
                        value, f"{path}.additionalProperties"
                    )
                )
    return missing


def collect_property_names(node: Any) -> set[str]:
    """Collects every declared property key in a JSON Schema."""
    names: set[str] = set()
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            names.update(props.keys())
        for val in node.values():
            names.update(collect_property_names(val))
    elif isinstance(node, list):
        for item in node:
            names.update(collect_property_names(item))
    return names


def strip_all_additional_properties_false(node: Any) -> Any:
    """Deep-copies a schema and removes every `additionalProperties: false` constraint."""
    cloned = copy.deepcopy(node)

    def _strip(cur: Any) -> None:
        if isinstance(cur, dict):
            if cur.get("additionalProperties") is False:
                del cur["additionalProperties"]
            for val in cur.values():
                _strip(val)
        elif isinstance(cur, list):
            for val in cur:
                _strip(val)

    _strip(cloned)
    return cloned


def iter_regex_patterns(node: Any, path: str = "$") -> list[tuple[str, str]]:
    """Collects all `pattern` and `patternProperties` regexes in a schema."""
    found: list[tuple[str, str]] = []
    if isinstance(node, dict):
        if isinstance(node.get("pattern"), str):
            found.append((f"{path}.pattern", node["pattern"]))
        if isinstance(node.get("patternProperties"), dict):
            for pat, sub in node["patternProperties"].items():
                found.append((f"{path}.patternProperties[{pat!r}]", pat))
                found.extend(iter_regex_patterns(sub, f"{path}.patternProperties[{pat!r}]"))
        for key, val in node.items():
            if key == "patternProperties":
                continue
            found.extend(iter_regex_patterns(val, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, val in enumerate(node):
            found.extend(iter_regex_patterns(val, f"{path}[{idx}]"))
    return found


def extract_vocabulary(fixture_dir: Path) -> set[str]:
    """Extracts invented installation, Factory, Stream, service, tombstone, and provider names."""
    vocab: set[str] = set()
    inst = load_yaml(fixture_dir / "installation.yaml")["installation"]
    vocab.update(
        {
            inst["name"],
            inst["factory"],
            inst["labelPrefix"],
            inst["entry"]["gateway"],
            inst["entry"]["dataPlaneNamespace"],
            inst["entry"]["domain"],
            inst["core"]["kernel"]["service"],
            inst["core"]["gateway"]["service"],
            inst["core"]["telemetry"]["service"],
            inst["core"]["kernelAudience"],
            inst["core"]["trustDomain"],
            inst["core"]["kernelSpiffeId"],
            inst["core"]["controllerSpiffeId"],
            inst["core"]["spiffeTrustBundleConfigMap"],
            inst["core"]["metricsQuery"],
            inst["identity"]["issuer"],
            inst["identity"]["adminUrl"],
            inst["identity"]["tokenProxyPath"],
            inst["identity"]["groupClaim"],
            inst["git"]["declarationRepo"],
            inst["git"]["apiUrl"],
            inst["git"]["provider"],
            inst["git"]["statusContext"],
            inst["delivery"]["namespace"],
            inst["controller"]["namespace"],
            inst["controller"]["serviceAccount"],
            inst["controller"]["identityClientId"],
            inst["controller"]["webhookSecretName"],
            inst["registry"]["url"],
            inst["host"]["dns"]["namespace"],
            inst["storage"]["controlPlaneClass"],
            inst["storage"]["volumeSnapshotClass"],
            inst["pools"]["own"]["nodeClass"],
            inst["pools"]["own"]["sandboxedNodeClass"],
            inst["runtimes"]["sandboxed"],
            inst["hostedModelClearance"],
        }
    )
    if "service" in inst["identity"]:
        vocab.add(inst["identity"]["service"])
    gw = inst["core"]["gateway"]
    for gw_key in ("gatewayName", "hostedBackend", "selfHostedBackend", "identityBackend"):
        if gw_key in gw:
            vocab.add(gw[gw_key])
    if "tokenLimitService" in gw:
        vocab.add(gw["tokenLimitService"]["name"])
        vocab.add(gw["tokenLimitService"]["domain"])
    for hook_key in ("kernelExtAuth", "kernelExtProc"):
        if hook_key in gw:
            vocab.add(gw[hook_key]["name"])
    for kind_cfg in inst["core"]["usageKinds"].values():
        vocab.add(kind_cfg["name"])
    vocab.update(inst["delivery"]["catalogSources"])
    vocab.update(inst["sizes"].keys())
    vocab.update(inst["runtimes"]["allowed"])
    vocab.update(inst["dataClasses"])
    for ring_pin in inst["rings"].values():
        vocab.add(ring_pin["vclusterChart"])
        vocab.add(ring_pin["boundaryChart"])
        vocab.update(ring_pin["images"].values())

    tombstones = load_yaml(fixture_dir / "tombstones.yaml")["tombstones"]
    vocab.update(tombstones)

    for stream_path in sorted((fixture_dir / "streams").glob("*.yaml")):
        stream = load_yaml(stream_path)["stream"]
        vocab.add(stream["name"])
        if "delivery" in stream:
            vocab.add(stream["delivery"]["repo"])
        for offer in stream["offers"]:
            vocab.add(offer["namespace"])
            vocab.add(offer["service"])
        for reach in stream["reaches"]:
            vocab.add(reach["stream"])
            vocab.add(reach["service"])

    for contract_path in sorted((fixture_dir / "contracts").glob("*.yaml")):
        contract = load_yaml(contract_path)
        vocab.add(contract["provider"])

    return vocab


# Every invalid counter-example fixture is mapped to:
#   relative_path_under_fixtures_invalid -> (schema_rel, expected_keywords_set, expected_instance_path)
INVALID_FIXTURE_EXPECTATIONS: dict[str, tuple[str, set[str], tuple[Any, ...]]] = {
    # installation (58)
    "installation/extra-top-level-property.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        (),
    ),
    "installation/extra-installation-property.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation",),
    ),
    "installation/task-budget-field.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation",),
    ),
    "installation/price-field-in-usage-kinds.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation", "core", "usageKinds", "cpu"),
    ),
    "installation/bad-schema-version.yaml": (
        "installation.schema.json",
        {"const"},
        ("schema",),
    ),
    "installation/factory-name-31-chars.yaml": (
        "installation.schema.json",
        {"maxLength", "pattern"},
        ("installation", "factory"),
    ),
    "installation/identity-both-incluster-and-cidrs.yaml": (
        "installation.schema.json",
        {"oneOf"},
        ("installation", "identity"),
    ),
    "installation/identity-neither-incluster-nor-cidrs.yaml": (
        "installation.schema.json",
        {"oneOf"},
        ("installation", "identity"),
    ),
    "installation/identity-service-without-podselector.yaml": (
        "installation.schema.json",
        {"oneOf"},
        ("installation", "identity"),
    ),
    "installation/identity-missing-group-scheme-placeholder.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "identity", "groupScheme"),
    ),
    "installation/identity-workload-subject-kube-system.yaml": (
        "installation.schema.json",
        {"not"},
        ("installation", "identity", "workloadSubject"),
    ),
    "installation/identity-ca-private-key.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "identity", "certificateAuthority"),
    ),
    "installation/identity-ca-malformed-pem.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "identity", "certificateAuthority"),
    ),
    "installation/identity-login-redirect-wildcard.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "identity", "loginRedirectUris", 0),
    ),
    "installation/identity-login-redirect-http-nonloopback.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "identity", "loginRedirectUris", 0),
    ),
    "installation/identity-login-redirect-duplicate.yaml": (
        "installation.schema.json",
        {"uniqueItems"},
        ("installation", "identity", "loginRedirectUris"),
    ),
    "installation/host-cidrs-mode-empty-cidrs.yaml": (
        "installation.schema.json",
        {"minItems"},
        ("installation", "host", "apiServerCidrs"),
    ),
    "installation/host-cidrs-mode-missing-cidrs.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "host"),
    ),
    "installation/host-cnientity-with-cidrs.yaml": (
        "installation.schema.json",
        {"maxItems"},
        ("installation", "host", "apiServerCidrs"),
    ),
    "installation/host-missing-cni-policy-kind.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "host"),
    ),
    "installation/invalid-cni-policy-kind.yaml": (
        "installation.schema.json",
        {"const"},
        ("installation", "host", "cniPolicyKind"),
    ),
    "installation/host-cidrs-mode-missing-port.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "host"),
    ),
    "installation/host-cnientity-with-port.yaml": (
        "installation.schema.json",
        {"not"},
        ("installation", "host"),
    ),
    "installation/bad-image-digest.yaml": (
        "installation.schema.json",
        {"minLength", "pattern"},
        ("installation", "rings", "0", "images", "vcluster"),
    ),
    "installation/bad-chart-ref-no-digest.yaml": (
        "installation.schema.json",
        {"minLength", "pattern"},
        ("installation", "rings", "0", "vclusterChart"),
    ),
    "installation/bad-chart-ref-no-version.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "rings", "0", "vclusterChart"),
    ),
    "installation/missing-coredns-image.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "rings", "0", "images"),
    ),
    "installation/invalid-ring-key.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation", "rings"),
    ),
    "installation/empty-pod-selector.yaml": (
        "installation.schema.json",
        {"minProperties"},
        ("installation", "core", "kernel", "podSelector"),
    ),
    "installation/core-service-leading-digit.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "core", "kernel", "service"),
    ),
    "installation/invalid-provisioner.yaml": (
        "installation.schema.json",
        {"const"},
        ("installation", "pools", "own", "provisioner"),
    ),
    "installation/pools-own-sandboxed-families-empty.yaml": (
        "installation.schema.json",
        {"minItems"},
        ("installation", "pools", "own", "sandboxedInstanceFamilies"),
    ),
    "installation/pools-own-sandboxed-families-invalid-name.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "pools", "own", "sandboxedInstanceFamilies", 0),
    ),
    "installation/pools-own-sandboxed-families-duplicate.yaml": (
        "installation.schema.json",
        {"uniqueItems"},
        ("installation", "pools", "own", "sandboxedInstanceFamilies"),
    ),
    "installation/pools-own-sandboxed-families-over-16.yaml": (
        "installation.schema.json",
        {"maxItems"},
        ("installation", "pools", "own", "sandboxedInstanceFamilies"),
    ),
    "installation/pools-own-sandboxed-nested-virt-string.yaml": (
        "installation.schema.json",
        {"type"},
        ("installation", "pools", "own", "sandboxedNestedVirtualization"),
    ),
    "installation/pools-controlplane-tolerations-empty.yaml": (
        "installation.schema.json",
        {"minItems"},
        ("installation", "pools", "controlPlane", "tolerations"),
    ),
    "installation/pools-controlplane-tolerations-over-8.yaml": (
        "installation.schema.json",
        {"maxItems"},
        ("installation", "pools", "controlPlane", "tolerations"),
    ),
    "installation/pools-controlplane-tolerations-duplicate.yaml": (
        "installation.schema.json",
        {"uniqueItems"},
        ("installation", "pools", "controlPlane", "tolerations"),
    ),
    "installation/pools-controlplane-tolerations-empty-key.yaml": (
        "installation.schema.json",
        {"minLength", "pattern"},
        ("installation", "pools", "controlPlane", "tolerations", 0, "key"),
    ),
    "installation/pools-controlplane-tolerations-missing-key.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "pools", "controlPlane", "tolerations", 0),
    ),
    "installation/pools-controlplane-tolerations-exists-with-value.yaml": (
        "installation.schema.json",
        {"not"},
        ("installation", "pools", "controlPlane", "tolerations", 0),
    ),
    "installation/pools-controlplane-tolerations-equal-missing-value.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "pools", "controlPlane", "tolerations", 0),
    ),
    "installation/pools-controlplane-tolerations-invalid-effect.yaml": (
        "installation.schema.json",
        {"enum"},
        ("installation", "pools", "controlPlane", "tolerations", 0, "effect"),
    ),
    "installation/pools-controlplane-tolerations-unknown-field.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation", "pools", "controlPlane", "tolerations", 0),
    ),
    "installation/negative-model-tokens.yaml": (
        "installation.schema.json",
        {"minimum"},
        ("installation", "modelTokensPerDay"),
    ),
    "installation/zero-snapshot-interval.yaml": (
        "installation.schema.json",
        {"minimum"},
        ("installation", "snapshots", "everyHours"),
    ),
    "installation/bad-cidr.yaml": (
        "installation.schema.json",
        {"oneOf"},
        ("installation", "host", "apiServerCidrs", 0),
    ),
    "installation/bad-spiffe-id.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "core", "kernelSpiffeId"),
    ),
    "installation/declassification-stream-36-chars.yaml": (
        "installation.schema.json",
        {"maxLength", "pattern"},
        ("installation", "declassifications", 0, "stream"),
    ),
    "installation/entry-domain-over-214-chars.yaml": (
        "installation.schema.json",
        {"maxLength"},
        ("installation", "entry", "domain"),
    ),
    "installation/invalid-usage-kind-cpu-unit.yaml": (
        "installation.schema.json",
        {"const"},
        ("installation", "core", "usageKinds", "cpu", "unit"),
    ),
    "installation/invalid-usage-kind-own-node-unit.yaml": (
        "installation.schema.json",
        {"const"},
        ("installation", "core", "usageKinds", "ownNode", "unit"),
    ),
    "installation/gateway-bad-hosted-backend.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "core", "gateway", "hostedBackend"),
    ),
    "installation/gateway-token-limit-service-bad-port.yaml": (
        "installation.schema.json",
        {"maximum"},
        ("installation", "core", "gateway", "tokenLimitService", "port"),
    ),
    "installation/gateway-extra-property.yaml": (
        "installation.schema.json",
        {"additionalProperties"},
        ("installation", "core", "gateway"),
    ),
    "installation/gateway-missing-token-limit-service.yaml": (
        "installation.schema.json",
        {"required"},
        ("installation", "core", "gateway"),
    ),
    "installation/gateway-identity-token-path-traversal.yaml": (
        "installation.schema.json",
        {"pattern"},
        ("installation", "core", "gateway", "identityTokenPath"),
    ),
    # stream (31)
    "stream/extra-top-level-property.yaml": (
        "stream.schema.json",
        {"additionalProperties"},
        (),
    ),
    "stream/extra-stream-property.yaml": (
        "stream.schema.json",
        {"additionalProperties"},
        ("stream",),
    ),
    "stream/stream-factory-field.yaml": (
        "stream.schema.json",
        {"additionalProperties"},
        ("stream",),
    ),
    "stream/task-budget-field.yaml": (
        "stream.schema.json",
        {"additionalProperties"},
        ("stream",),
    ),
    "stream/price-field.yaml": (
        "stream.schema.json",
        {"additionalProperties"},
        ("stream",),
    ),
    "stream/name-36-chars.yaml": (
        "stream.schema.json",
        {"maxLength", "pattern"},
        ("stream", "name"),
    ),
    "stream/name-leading-digit.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "name"),
    ),
    "stream/name-leading-hyphen.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "name"),
    ),
    "stream/name-trailing-hyphen.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "name"),
    ),
    "stream/name-empty.yaml": (
        "stream.schema.json",
        {"minLength", "pattern"},
        ("stream", "name"),
    ),
    "stream/name-trailing-newline.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "name"),
    ),
    "stream/name-uppercase.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "name"),
    ),
    "stream/offer-service-58-chars.yaml": (
        "stream.schema.json",
        {"maxLength", "pattern"},
        ("stream", "offers", 0, "service"),
    ),
    "stream/offer-service-leading-digit.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "offers", 0, "service"),
    ),
    "stream/offer-port-zero.yaml": (
        "stream.schema.json",
        {"minimum"},
        ("stream", "offers", 0, "port"),
    ),
    "stream/offer-port-out-of-range.yaml": (
        "stream.schema.json",
        {"maximum"},
        ("stream", "offers", 0, "port"),
    ),
    "stream/bad-output-data-class.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "offers", 0, "outputDataClass"),
    ),
    "stream/reach-stream-36-chars.yaml": (
        "stream.schema.json",
        {"maxLength", "pattern"},
        ("stream", "reaches", 0, "stream"),
    ),
    "stream/reach-service-58-chars.yaml": (
        "stream.schema.json",
        {"maxLength", "pattern"},
        ("stream", "reaches", 0, "service"),
    ),
    "stream/invalid-lifecycle.yaml": (
        "stream.schema.json",
        {"enum"},
        ("stream", "lifecycle"),
    ),
    "stream/invalid-access.yaml": (
        "stream.schema.json",
        {"enum"},
        ("stream", "access"),
    ),
    "stream/invalid-pool.yaml": (
        "stream.schema.json",
        {"enum"},
        ("stream", "pool"),
    ),
    "stream/invalid-runtime.yaml": (
        "stream.schema.json",
        {"enum"},
        ("stream", "runtime"),
    ),
    "stream/bad-schema-version.yaml": (
        "stream.schema.json",
        {"const"},
        ("schema",),
    ),
    "stream/negative-model-tokens.yaml": (
        "stream.schema.json",
        {"minimum"},
        ("stream", "modelTokensPerDay"),
    ),
    "stream/delivery-path-traversal.yaml": (
        "stream.schema.json",
        {"pattern"},
        ("stream", "delivery", "path"),
    ),
    "stream/uses-kernel-string.yaml": (
        "stream.schema.json",
        {"type"},
        ("stream", "usesKernel"),
    ),
    "stream/negative-ring.yaml": (
        "stream.schema.json",
        {"minimum"},
        ("stream", "ring"),
    ),
    "stream/missing-offers.yaml": (
        "stream.schema.json",
        {"required"},
        ("stream",),
    ),
    "stream/missing-reaches.yaml": (
        "stream.schema.json",
        {"required"},
        ("stream",),
    ),
    "stream/missing-ring.yaml": (
        "stream.schema.json",
        {"required"},
        ("stream",),
    ),
    # tombstones (6)
    "tombstones/extra-property.yaml": (
        "tombstones.schema.json",
        {"additionalProperties"},
        (),
    ),
    "tombstones/duplicate-tombstones.yaml": (
        "tombstones.schema.json",
        {"uniqueItems"},
        ("tombstones",),
    ),
    "tombstones/name-36-chars.yaml": (
        "tombstones.schema.json",
        {"maxLength", "pattern"},
        ("tombstones", 0),
    ),
    "tombstones/name-leading-digit.yaml": (
        "tombstones.schema.json",
        {"pattern"},
        ("tombstones", 0),
    ),
    "tombstones/invalid-dns-label.yaml": (
        "tombstones.schema.json",
        {"pattern"},
        ("tombstones", 0),
    ),
    "tombstones/bad-schema-version.yaml": (
        "tombstones.schema.json",
        {"const"},
        ("schema",),
    ),
    # contracts (22)
    "contracts/identity-two-audiences.yaml": (
        "contracts/identity.schema.json",
        {"oneOf"},
        ("samplePayloads", "workloadAssertion", "aud"),
    ),
    "contracts/identity-static-secret-allowed.yaml": (
        "contracts/identity.schema.json",
        {"const"},
        ("workloadClientAssertion", "staticClientSecretAllowed"),
    ),
    "contracts/identity-extra-property.yaml": (
        "contracts/identity.schema.json",
        {"additionalProperties"},
        (),
    ),
    "contracts/identity-shared-audience.yaml": (
        "contracts/identity.schema.json",
        {"const"},
        ("humanTokens", "separateAudienceTokens"),
    ),
    "contracts/identity-token-ttl-over-900.yaml": (
        "contracts/identity.schema.json",
        {"maximum"},
        ("humanTokens", "maxLifetimeSeconds"),
    ),
    "contracts/identity-private-jwk-parameter.yaml": (
        "contracts/identity.schema.json",
        {"oneOf"},
        ("samplePayloads", "publicJwks", "keys", 0),
    ),
    "contracts/git-static-token-allowed.yaml": (
        "contracts/git.schema.json",
        {"const"},
        ("auth", "staticTokenAllowed"),
    ),
    "contracts/git-http-remote.yaml": (
        "contracts/git.schema.json",
        {"const"},
        ("remoteScheme",),
    ),
    "contracts/git-extra-property.yaml": (
        "contracts/git.schema.json",
        {"additionalProperties"},
        (),
    ),
    "contracts/git-rotation-over-90-days.yaml": (
        "contracts/git.schema.json",
        {"maximum"},
        ("webhook", "secretRotationDays"),
    ),
    "contracts/git-dual-secret-disabled.yaml": (
        "contracts/git.schema.json",
        {"const"},
        ("webhook", "dualSecretOverlapSupported"),
    ),
    "contracts/git-webhook-missing-review.yaml": (
        "contracts/git.schema.json",
        {"minItems", "contains"},
        ("webhook", "events"),
    ),
    "contracts/git-webhook-not-trigger-only.yaml": (
        "contracts/git.schema.json",
        {"const"},
        ("webhook", "triggerOnlyReadFromGit"),
    ),
    "contracts/git-branch-protection-disabled.yaml": (
        "contracts/git.schema.json",
        {"const"},
        ("commitStatus", "branchProtectionEnforced"),
    ),
    "contracts/git-missing-check-publisher.yaml": (
        "contracts/git.schema.json",
        {"required"},
        ("commitStatus",),
    ),
    "contracts/git-status-missing-author.yaml": (
        "contracts/git.schema.json",
        {"required"},
        ("samplePayloads", "commitStatusRead"),
    ),
    "contracts/git-pr-facts-missing-author.yaml": (
        "contracts/git.schema.json",
        {"required"},
        ("samplePayloads", "pullRequestFacts"),
    ),
    "contracts/delivery-cascading-finalizer.yaml": (
        "contracts/delivery.schema.json",
        {"const"},
        ("deletionSafety", "cascadingFinalizerAbsent"),
    ),
    "contracts/delivery-preserve-resources-false.yaml": (
        "contracts/delivery.schema.json",
        {"const"},
        ("deletionSafety", "preserveResourcesOnApplicationDeletion"),
    ),
    "contracts/delivery-extra-property.yaml": (
        "contracts/delivery.schema.json",
        {"additionalProperties"},
        (),
    ),
    "contracts/registry-tag-only-pull.yaml": (
        "contracts/registry.schema.json",
        {"const"},
        ("pullPolicy", "mutableTagOnlyPullAllowed"),
    ),
    "contracts/registry-stream-reachable.yaml": (
        "contracts/registry.schema.json",
        {"const"},
        ("pullPolicy", "reachableFromStreamWorkloads"),
    ),
    "contracts/registry-extra-property.yaml": (
        "contracts/registry.schema.json",
        {"additionalProperties"},
        (),
    ),
}


class SchemaSuiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas: dict[str, dict[str, Any]] = {}
        cls.validators: dict[str, Any] = {}
        for rel in sorted(EXPECTED_SCHEMAS):
            schema = load_json(SCHEMAS_DIR / rel)
            cls.schemas[rel] = schema
            cls.validators[rel] = Ecma262Draft202012Validator(schema)

    def _validate_def(self, schema_rel: str, def_name: str, payload: Any) -> list[Any]:
        base = self.schemas[schema_rel]
        subschema = {
            "$schema": DRAFT_2020_12_URI,
            "$defs": base["$defs"],
            "$ref": f"#/$defs/{def_name}",
        }
        validator = Ecma262Draft202012Validator(subschema)
        return list(validator.iter_errors(payload))

    def _assert_contracts_align_with_installation(
        self, inst: dict[str, Any], contracts_dir: Path
    ) -> None:
        id_c = load_yaml(contracts_dir / "identity.yaml")
        self.assertEqual(id_c["discovery"]["issuer"], inst["identity"]["issuer"])
        self.assertEqual(id_c["adminJwksApi"]["baseUrl"], inst["identity"]["adminUrl"])
        self.assertEqual(
            id_c["workloadClientAssertion"]["tokenProxyPath"],
            inst["identity"]["tokenProxyPath"],
        )
        self.assertEqual(id_c["humanTokens"]["workspace"]["groupClaim"], inst["identity"]["groupClaim"])
        self.assertEqual(
            id_c["humanTokens"]["workspace"]["groupScheme"], inst["identity"]["groupScheme"]
        )
        self.assertEqual(id_c["humanTokens"]["kernel"]["audience"], inst["core"]["kernelAudience"])
        if id_c["provider"] == "keycloak-oidc":
            # Keycloak 26.8.2 accepts a client assertion only with the realm issuer as sole audience.
            self.assertEqual(
                id_c["samplePayloads"]["workloadAssertion"]["aud"], id_c["discovery"]["issuer"]
            )

        git_c = load_yaml(contracts_dir / "git.yaml")
        self.assertEqual(git_c["apiUrl"], inst["git"]["apiUrl"])
        self.assertEqual(git_c["declarationRepo"], inst["git"]["declarationRepo"])
        self.assertEqual(git_c["provider"], inst["git"]["provider"])
        self.assertEqual(git_c["commitStatus"]["statusContext"], inst["git"]["statusContext"])
        self.assertEqual(git_c["commitStatus"]["checkPublisher"]["issuer"], inst["identity"]["issuer"])
        self.assertEqual(
            git_c["commitStatus"]["checkPublisher"]["subject"],
            inst["controller"]["identityClientId"],
        )
        if "samplePayloads" in git_c:
            status_author = git_c["samplePayloads"]["commitStatusRead"]["author"]
            self.assertEqual(status_author["issuer"], git_c["commitStatus"]["checkPublisher"]["issuer"])
            self.assertEqual(
                status_author["subject"], git_c["commitStatus"]["checkPublisher"]["subject"]
            )
            pr_facts = git_c["samplePayloads"]["pullRequestFacts"]
            for approval in pr_facts["approvals"]:
                self.assertNotEqual(
                    approval["subject"],
                    pr_facts["author"]["subject"],
                    "Sample PR approval must come from someone other than the PR author",
                )

        del_c = load_yaml(contracts_dir / "delivery.yaml")
        self.assertEqual(del_c["clusterRegistration"]["namespace"], inst["delivery"]["namespace"])
        self.assertIn(inst["host"]["cniPolicyKind"], del_c["hostProject"]["allowedNamespaceKinds"])

        reg_c = load_yaml(contracts_dir / "registry.yaml")
        self.assertEqual(reg_c["url"], inst["registry"]["url"])

    def test_all_schemas_present_meta_valid_and_universal_w7_w21(self) -> None:
        discovered = {
            path.relative_to(SCHEMAS_DIR).as_posix()
            for path in SCHEMAS_DIR.rglob("*.schema.json")
        }
        self.assertEqual(discovered, EXPECTED_SCHEMAS)

        # Build W7 forbidden vocabulary dynamically from both fixture sets (including tombstones).
        fixture_names: set[str] = set()
        for set_name in ("nordwerk", "suedlicht"):
            base = FIXTURES_DIR / set_name
            inst = load_yaml(base / "installation.yaml")["installation"]
            fixture_names.update({inst["name"], inst["factory"]})
            fixture_names.update(load_yaml(base / "tombstones.yaml")["tombstones"])
            for sp in (base / "streams").glob("*.yaml"):
                fixture_names.add(load_yaml(sp)["stream"]["name"])
        w7_dynamic_re = re.compile(
            r"(?<![a-z0-9])(?:" + "|".join(re.escape(n) for n in sorted(fixture_names)) + r")(?![a-z0-9])",
            re.IGNORECASE,
        )

        for rel, schema in self.schemas.items():
            with self.subTest(schema=rel):
                self.assertEqual(schema.get("$schema"), DRAFT_2020_12_URI)
                jsonschema.Draft202012Validator.check_schema(schema)
                raw = (SCHEMAS_DIR / rel).read_text(encoding="utf-8")
                self.assertIsNone(
                    w7_dynamic_re.search(raw),
                    f"{rel} must not contain installation/Factory/Stream/tombstone names (W7)",
                )
                for ptr, pat in iter_regex_patterns(schema):
                    self.assertIsNone(
                        UNPORTABLE_REGEX_RE.search(pat),
                        f"{rel} {ptr} uses non-portable regex feature: {pat}",
                    )
                    re.compile(pat)

        # W21: stream & tombstones hold zero budget/price keys; installation holds at most the
        # `installation.budgets` enforcement switch; budgets.yaml holds zero price/rate/Task-budget
        # keys and zero enterprise domain concepts (W6/W7).
        for decl_schema in ("stream.schema.json", "tombstones.schema.json"):
            for prop_name in collect_property_names(self.schemas[decl_schema]):
                self.assertIsNone(
                    W21_FORBIDDEN_KEY_RE.search(prop_name),
                    f"{decl_schema} declares forbidden budget/price property `{prop_name}` (W21)",
                )
        for prop_name in collect_property_names(self.schemas["installation.schema.json"]):
            if prop_name == "budgets":
                continue
            self.assertIsNone(
                W21_FORBIDDEN_KEY_RE.search(prop_name),
                f"installation.schema.json declares forbidden budget/price property `{prop_name}` (W21)",
            )
        for prop_name in collect_property_names(self.schemas["budgets.schema.json"]):
            self.assertIsNone(
                W21_BUDGETS_FORBIDDEN_KEY_RE.search(prop_name),
                f"budgets.schema.json declares forbidden price/rate/Task-budget property `{prop_name}` (W21)",
            )
            self.assertIsNone(
                W6_ENTERPRISE_DOMAIN_KEY_RE.search(prop_name),
                f"budgets.schema.json leaks enterprise domain concept `{prop_name}` (W6/W7)",
            )

    def test_shared_defs_are_identical_across_schemas(self) -> None:
        defs_by_name: dict[str, dict[str, Any]] = {}
        for rel, schema in sorted(self.schemas.items()):
            for def_name, def_body in schema.get("$defs", {}).items():
                defs_by_name.setdefault(def_name, {})[rel] = def_body

        shared_count = 0
        for def_name, occurrences in sorted(defs_by_name.items()):
            if len(occurrences) < 2:
                continue
            shared_count += 1
            items = list(occurrences.items())
            ref_schema, ref_body = items[0]
            for other_schema, other_body in items[1:]:
                with self.subTest(def_name=def_name, a=ref_schema, b=other_schema):
                    self.assertEqual(
                        ref_body,
                        other_body,
                        f"Shared $defs.{def_name} drifted between {ref_schema} and {other_schema}",
                    )
        self.assertGreaterEqual(shared_count, 8)

    def test_all_object_schemas_enforce_additional_properties_false(self) -> None:
        for rel, schema in self.schemas.items():
            with self.subTest(schema=rel):
                missing = find_object_nodes_without_additional_properties_false(schema)
                self.assertEqual(
                    missing,
                    [],
                    f"{rel} has object schema nodes missing additionalProperties: false: {missing}",
                )

    def test_valid_fixture_sets_and_feature_coverage(self) -> None:
        lifecycles_seen: set[str] = set()
        access_seen: set[str] = set()
        pools_seen: set[str] = set()
        runtimes_seen: set[str] = set()
        uses_kernel_seen: set[bool] = set()
        delivery_present_seen: set[bool] = set()
        offer_output_class_seen: set[bool] = set()
        declass_present_seen: set[bool] = set()
        identity_modes_seen: set[str] = set()
        host_egress_modes_seen: set[str] = set()
        rewrite_hosts_seen: set[bool] = set()

        for set_name in ("nordwerk", "suedlicht"):
            base = FIXTURES_DIR / set_name
            inst_doc = load_yaml(base / "installation.yaml")
            errors = list(self.validators["installation.schema.json"].iter_errors(inst_doc))
            self.assertEqual(errors, [], f"{set_name}/installation.yaml failed: {errors}")

            inst = inst_doc["installation"]
            declass_present_seen.add("declassifications" in inst)
            identity_modes_seen.add("in-cluster" if "service" in inst["identity"] else "external")
            host_egress_modes_seen.add(inst["host"]["apiServerEgress"])
            for ring_pin in inst["rings"].values():
                rewrite_hosts_seen.add("rewriteHosts" in ring_pin["images"])

            tomb_doc = load_yaml(base / "tombstones.yaml")
            errors = list(self.validators["tombstones.schema.json"].iter_errors(tomb_doc))
            self.assertEqual(errors, [], f"{set_name}/tombstones.yaml failed: {errors}")

            stream_files = sorted((base / "streams").glob("*.yaml"))
            self.assertGreaterEqual(len(stream_files), 4)
            for stream_path in stream_files:
                stream_doc = load_yaml(stream_path)
                errors = list(self.validators["stream.schema.json"].iter_errors(stream_doc))
                self.assertEqual(errors, [], f"{stream_path} failed: {errors}")
                stream = stream_doc["stream"]
                self.assertEqual(stream["name"], stream_path.stem)
                lifecycles_seen.add(stream["lifecycle"])
                access_seen.add(stream["access"])
                pools_seen.add(stream["pool"])
                runtimes_seen.add(stream["runtime"])
                uses_kernel_seen.add(stream["usesKernel"])
                delivery_present_seen.add("delivery" in stream)
                for offer in stream["offers"]:
                    offer_output_class_seen.add("outputDataClass" in offer)

            for contract_kind in ("identity", "git", "delivery", "registry"):
                c_path = base / "contracts" / f"{contract_kind}.yaml"
                c_doc = load_yaml(c_path)
                schema_rel = f"contracts/{contract_kind}.schema.json"
                errors = list(self.validators[schema_rel].iter_errors(c_doc))
                self.assertEqual(errors, [], f"{c_path} failed: {errors}")

            self._assert_contracts_align_with_installation(inst, base / "contracts")

        self.assertEqual(lifecycles_seen, {"active", "draining", "sleeping", "detached"})
        self.assertEqual(access_seen, {"gitops", "admin"})
        self.assertEqual(pools_seen, {"shared", "own"})
        self.assertEqual(runtimes_seen, {"default", "sandboxed"})
        self.assertEqual(uses_kernel_seen, {True, False})
        self.assertEqual(delivery_present_seen, {True, False})
        self.assertEqual(offer_output_class_seen, {True, False})
        self.assertEqual(declass_present_seen, {True, False})
        self.assertEqual(identity_modes_seen, {"in-cluster", "external"})
        self.assertEqual(host_egress_modes_seen, {"cniEntity", "cidrs"})
        self.assertEqual(rewrite_hosts_seen, {True, False})

    def test_exact_boundary_lengths_and_quantities_accepted(self) -> None:
        base_stream = load_yaml(FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml")
        boundary_stream = copy.deepcopy(base_stream)
        boundary_stream["stream"]["name"] = "a" + "b" * 33 + "9"  # exactly 35 chars, RFC 1035
        boundary_stream["stream"]["offers"][0]["service"] = "s" + "t" * 55 + "0"  # exactly 57 chars
        boundary_stream["stream"]["reaches"][0]["stream"] = "x" + "y" * 33 + "1"  # exactly 35 chars
        boundary_stream["stream"]["reaches"][0]["service"] = "p" + "q" * 55 + "2"  # exactly 57 chars
        self.assertEqual(
            list(self.validators["stream.schema.json"].iter_errors(boundary_stream)),
            [],
        )

        boundary_tombstones = {
            "schema": "workspaces/v1",
            "tombstones": ["a" + "b" * 33 + "9"],
        }
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(boundary_tombstones)),
            [],
        )

        empty_tombstones = {"schema": "workspaces/v1", "tombstones": []}
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(empty_tombstones)),
            [],
        )

        # Trailing newline in tombstones must be rejected even alongside clean name (ECMA-262).
        newline_tombstones = {"schema": "workspaces/v1", "tombstones": ["abc\n", "abc"]}
        newline_errors = list(self.validators["tombstones.schema.json"].iter_errors(newline_tombstones))
        self.assertEqual(
            [(e.validator, tuple(e.absolute_path)) for e in newline_errors],
            [("pattern", ("tombstones", 0))],
        )

        base_inst = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        boundary_inst = copy.deepcopy(base_inst)
        boundary_inst["installation"]["factory"] = "f" + "a" * 28 + "z"  # exactly 30 chars
        boundary_inst["installation"]["sizes"]["small"]["controlPlane"]["cpu"] = "0.50"
        self.assertEqual(
            list(self.validators["installation.schema.json"].iter_errors(boundary_inst)),
            [],
        )

    def test_disjoint_vocabularies_w7(self) -> None:
        nw_vocab = extract_vocabulary(FIXTURES_DIR / "nordwerk")
        sl_vocab = extract_vocabulary(FIXTURES_DIR / "suedlicht")
        self.assertGreater(len(nw_vocab), 30)
        self.assertGreater(len(sl_vocab), 30)
        overlap = nw_vocab & sl_vocab
        self.assertEqual(
            overlap,
            set(),
            f"nordwerk and suedlicht fixture vocabularies must be completely disjoint (W7): {sorted(overlap)}",
        )

    def test_all_invalid_counter_example_fixtures_rejected_for_exact_reason(self) -> None:
        inv_root = FIXTURES_DIR / "invalid"
        discovered = {p.relative_to(inv_root).as_posix() for p in inv_root.rglob("*.yaml")}
        expected = set(INVALID_FIXTURE_EXPECTATIONS.keys())
        self.assertEqual(
            discovered,
            expected,
            f"Mismatch between fixtures/invalid/ files and INVALID_FIXTURE_EXPECTATIONS: "
            f"unmapped={sorted(discovered - expected)}, missing={sorted(expected - discovered)}",
        )

        for rel_str, (schema_rel, exp_keywords, exp_path) in sorted(
            INVALID_FIXTURE_EXPECTATIONS.items()
        ):
            doc = load_yaml(inv_root / rel_str)
            errors = list(self.validators[schema_rel].iter_errors(doc))
            with self.subTest(fixture=rel_str, schema=schema_rel):
                self.assertTrue(
                    errors,
                    f"Invalid fixture {rel_str} was unexpectedly accepted by {schema_rel}",
                )
                actual_paths = {tuple(e.absolute_path) for e in errors}
                actual_keywords = {e.validator for e in errors}
                self.assertEqual(
                    actual_paths,
                    {exp_path},
                    f"{rel_str} failed at unexpected path(s): {[(e.validator, tuple(e.absolute_path), e.message) for e in errors]}",
                )
                self.assertEqual(
                    actual_keywords,
                    exp_keywords,
                    f"{rel_str} failed with unexpected keyword(s): {[(e.validator, tuple(e.absolute_path), e.message) for e in errors]}",
                )

    def test_zentrale_swap_leaves_streams_tombstones_and_schemas_untouched_w18(self) -> None:
        orig_dir = FIXTURES_DIR / "nordwerk"
        swap_dir = orig_dir / "zentrale-swap"

        orig_inst = load_yaml(orig_dir / "installation.yaml")
        swap_inst = load_yaml(swap_dir / "installation.yaml")

        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(orig_inst)), [])
        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(swap_inst)), [])

        for svc in ("identity", "git", "delivery", "registry"):
            self.assertNotEqual(
                orig_inst["installation"][svc],
                swap_inst["installation"][svc],
                f"W18 swap must replace Zentrale service `{svc}`",
            )
            orig_c = load_yaml(orig_dir / "contracts" / f"{svc}.yaml")
            swap_c = load_yaml(swap_dir / "contracts" / f"{svc}.yaml")
            schema_rel = f"contracts/{svc}.schema.json"
            self.assertEqual(list(self.validators[schema_rel].iter_errors(orig_c)), [])
            self.assertEqual(list(self.validators[schema_rel].iter_errors(swap_c)), [])
            self.assertNotEqual(orig_c["provider"], swap_c["provider"])

        self._assert_contracts_align_with_installation(
            orig_inst["installation"], orig_dir / "contracts"
        )
        self._assert_contracts_align_with_installation(
            swap_inst["installation"], swap_dir / "contracts"
        )

        for unchanged_key in (
            "name",
            "factory",
            "modelTokensPerDay",
            "capacity",
            "core",
            "entry",
            "storage",
            "sizes",
            "pools",
            "runtimes",
            "dataClasses",
            "hostedModelClearance",
            "declassifications",
            "snapshots",
            "labelPrefix",
        ):
            self.assertEqual(
                orig_inst["installation"][unchanged_key],
                swap_inst["installation"][unchanged_key],
            )
        for host_key in ("apiServerEgress", "cniPolicyKind", "dns"):
            self.assertEqual(
                orig_inst["installation"]["host"][host_key],
                swap_inst["installation"]["host"][host_key],
            )

        tomb_doc = load_yaml(orig_dir / "tombstones.yaml")
        self.assertEqual(list(self.validators["tombstones.schema.json"].iter_errors(tomb_doc)), [])

        for stream_path in sorted((orig_dir / "streams").glob("*.yaml")):
            stream_doc = load_yaml(stream_path)
            self.assertEqual(
                list(self.validators["stream.schema.json"].iter_errors(stream_doc)),
                [],
            )
            stream = stream_doc["stream"]
            for inst_variant in (orig_inst["installation"], swap_inst["installation"]):
                self.assertIn(stream["size"], inst_variant["sizes"])
                self.assertIn(str(stream["ring"]), inst_variant["rings"])
                self.assertIn(stream["dataClass"], inst_variant["dataClasses"])

    def test_contract_wire_payload_subschemas_enforce_invariants(self) -> None:
        nw_id = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "identity.yaml")["samplePayloads"]
        # D19: kernel human token must reject stream-* audience.
        bad_kernel_tok = copy.deepcopy(nw_id["kernelHumanToken"])
        bad_kernel_tok["aud"] = "stream-lagerplanung"
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "kernelHumanTokenClaims", bad_kernel_tok
            )},
            {("not", ("aud",))},
        )

        # D19: workspace human token must require stream-* audience.
        bad_ws_tok = copy.deepcopy(nw_id["workspaceHumanToken"])
        bad_ws_tok["aud"] = "nordwerk-kernel-api"
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "workspaceHumanTokenClaims", bad_ws_tok
            )},
            {("pattern", ("aud",))},
        )

        # Kernel human claim must not accept human=false.
        bad_human_flag = copy.deepcopy(nw_id["kernelHumanToken"])
        bad_human_flag["human"] = False
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "kernelHumanTokenClaims", bad_human_flag
            )},
            {("oneOf", ("human",))},
        )

        # #209: MCP frontend token wire contract (`mcpHumanTokenClaims`) enforces canonical
        # `/{factory}/{stream}/{role}` Realm Group paths and forbids bare roles or extra `groups`.
        valid_mcp_tok = {
            "iss": "https://id.nordwerk.example.org/realms/nordwerk",
            "aud": ["https://lagerplanung-mcp.apps.nordwerk.example.org/mcp", "stream-lagerplanung-mcp-kernel"],
            "sub": "person-42",
            "azp": "stream-lagerplanung-mcp",
            "exp": 1900000900,
            "nbf": 1900000000,
            "scope": "openid nexus:mcp:read",
            "human": True,
            "nexus_channel": "mcp-public",
            "client_trust_tier": "public-loopback",
            "destination_clearance": "public",
            "applicationRoles": ["/nordwerk/lagerplanung/admin", "/nordwerk/lagerplanung/bearbeiter"],
        }
        self.assertEqual(
            list(self._validate_def("contracts/identity.schema.json", "mcpHumanTokenClaims", valid_mcp_tok)),
            [],
        )
        bad_mcp_bare = copy.deepcopy(valid_mcp_tok)
        bad_mcp_bare["applicationRoles"] = ["admin"]
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "mcpHumanTokenClaims", bad_mcp_bare
            )},
            {("pattern", ("applicationRoles", 0))},
        )
        bad_mcp_extra = copy.deepcopy(valid_mcp_tok)
        bad_mcp_extra["groups"] = ["/nordwerk/lagerplanung/admin"]
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "mcpHumanTokenClaims", bad_mcp_extra
            )},
            {("additionalProperties", ())},
        )

        # #209 (P2-1): Reserved Keycloak segments `forgejo` and `realm-management` are refused at
        # schema time in BOTH `stream.applicationRoles` and `stream.terminal.roles`.
        nw_stream = load_yaml(FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml")
        for reserved_role in ("forgejo", "realm-management"):
            bad_app_role = copy.deepcopy(nw_stream)
            bad_app_role["stream"]["applications"] = [{"namespace": "app", "service": "web", "port": 8080, "path": "/"}]
            bad_app_role["stream"]["applicationRoles"] = ["admin", reserved_role]
            errs = list(self.validators["stream.schema.json"].iter_errors(bad_app_role))
            self.assertTrue(
                any(e.validator == "not" and tuple(e.absolute_path) == ("stream", "applicationRoles", 1) for e in errs),
                f"stream.schema.json must reject reserved applicationRoles entry {reserved_role!r}: {errs}",
            )
            bad_term_role = copy.deepcopy(nw_stream)
            bad_term_role["stream"]["terminal"] = {
                "namespace": "term",
                "service": "term-broker",
                "port": 7681,
                "roles": ["admin", reserved_role],
            }
            terrs = list(self.validators["stream.schema.json"].iter_errors(bad_term_role))
            self.assertTrue(
                any(e.validator == "not" and tuple(e.absolute_path) == ("stream", "terminal", "roles", 1) for e in terrs),
                f"stream.schema.json must reject reserved terminal.roles entry {reserved_role!r}: {terrs}",
            )

        # W5: optional installation.identity.kernelExchangeSubject validates like workloadSubject,
        # is forbidden in standalone mode (installation.core omitted), and core.kernelAudience
        # forbids stream-* prefix (D19).
        nw_inst = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        valid_ke = copy.deepcopy(nw_inst)
        valid_ke["installation"]["identity"]["kernelExchangeSubject"] = "system:serviceaccount:app:bff"
        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(valid_ke)), [])
        for bad_label, bad_sub, expected_v in (
            ("kube-system", "system:serviceaccount:kube-system:coredns", "not"),
            ("bad-format", "not-a-service-account", "pattern"),
        ):
            with self.subTest(kernel_exchange_subject=bad_label):
                bad_ke = copy.deepcopy(nw_inst)
                bad_ke["installation"]["identity"]["kernelExchangeSubject"] = bad_sub
                errs = list(self.validators["installation.schema.json"].iter_errors(bad_ke))
                self.assertEqual(
                    {(e.validator, tuple(e.absolute_path)) for e in errs},
                    {(expected_v, ("installation", "identity", "kernelExchangeSubject"))},
                )
        sa_inst = load_yaml(FIXTURES_DIR / "standalone" / "installation.yaml")
        sa_ke = copy.deepcopy(sa_inst)
        sa_ke["installation"]["identity"]["kernelExchangeSubject"] = "system:serviceaccount:app:bff"
        sa_ke_errs = list(self.validators["installation.schema.json"].iter_errors(sa_ke))
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in sa_ke_errs},
            {("not", ("installation", "identity"))},
        )
        d19_aud = copy.deepcopy(nw_inst)
        d19_aud["installation"]["core"]["kernelAudience"] = "stream-versand"
        d19_errs = list(self.validators["installation.schema.json"].iter_errors(d19_aud))
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in d19_errs},
            {("not", ("installation", "core", "kernelAudience"))},
        )

        # W5: humanTokens.kernel.tokenExchange contract rejects weakened security invariants.
        nw_full = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "identity.yaml")
        self.assertEqual(list(self.validators["contracts/identity.schema.json"].iter_errors(nw_full)), [])
        w5_faults: tuple[tuple[str, Any, str], ...] = (
            ("grantType", "client_credentials", "const"),
            ("subjectTokenType", "urn:ietf:params:oauth:token-type:id_token", "const"),
            ("requestedTokenType", "urn:ietf:params:oauth:token-type:refresh_token", "const"),
            ("clientIdSuffix", "-login", "const"),
            ("separateFromLoginClient", False, "const"),
            ("staticClientSecretAllowed", True, "const"),
            ("serviceAccountGrantAllowed", True, "const"),
            ("refreshTokenAllowed", True, "const"),
            ("allowExpirationAfterSubject", True, "const"),
            ("maxLifetimeSeconds", 301, "maximum"),
            ("maxLifetimeSeconds", 30, "minimum"),
        )
        for field, bad_val, expected_validator in w5_faults:
            with self.subTest(w5_fault=field, value=bad_val):
                mutated = copy.deepcopy(nw_full)
                mutated["humanTokens"]["kernel"]["tokenExchange"][field] = bad_val
                errs = list(self.validators["contracts/identity.schema.json"].iter_errors(mutated))
                self.assertEqual(
                    {(e.validator, tuple(e.absolute_path)) for e in errs},
                    {(expected_validator, ("humanTokens", "kernel", "tokenExchange", field))},
                )

        # Discovery must include private_key_jwt for RFC 7523 assertions.
        bad_disc = copy.deepcopy(nw_id["oidcDiscovery"])
        bad_disc["token_endpoint_auth_methods_supported"] = ["client_secret_basic"]
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/identity.schema.json", "oidcDiscoveryDocument", bad_disc
            )},
            {("contains", ("token_endpoint_auth_methods_supported",))},
        )

        # Git contract wire invariants (N51d / section 7.2).
        nw_git = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "git.yaml")["samplePayloads"]
        renamed_missing_prev = {"path": "streams/new.yaml", "status": "renamed"}
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/git.schema.json", "changedPath", renamed_missing_prev
            )},
            {("required", ())},
        )
        renamed_with_prev = {
            "path": "streams/new.yaml",
            "status": "renamed",
            "previousPath": "streams/old.yaml",
        }
        self.assertEqual(
            self._validate_def("contracts/git.schema.json", "changedPath", renamed_with_prev),
            [],
        )

        bad_sig = {
            "commitSha": "a" * 40,
            "author": {"subject": "urn:nordwerk:person:0001", "login": "tobias-keller"},
            "verified": True,
            "format": "none",
            "reason": "unsigned",
        }
        self.assertEqual(
            {e.validator for e in self._validate_def(
                "contracts/git.schema.json", "commitSignature", bad_sig
            )},
            {"required", "enum"},
        )

        bad_pr_hook = copy.deepcopy(nw_git["webhookEvent"])
        del bad_pr_hook["pullRequestNumber"]
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/git.schema.json", "webhookPayload", bad_pr_hook
            )},
            {("required", ())},
        )
        valid_push_hook = copy.deepcopy(bad_pr_hook)
        valid_push_hook["event"] = "push"
        self.assertEqual(
            self._validate_def("contracts/git.schema.json", "webhookPayload", valid_push_hook),
            [],
        )

        # Delivery contract wire invariants (W19, W37, U17).
        nw_del = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "delivery.yaml")["samplePayloads"]
        bad_reg = copy.deepcopy(nw_del["clusterRegistration"])
        bad_reg["tlsClientConfig"]["insecure"] = True
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/delivery.schema.json", "clusterRegistrationPayload", bad_reg
            )},
            {("const", ("tlsClientConfig", "insecure"))},
        )

        bad_app = copy.deepcopy(nw_del["application"])
        bad_app["finalizers"] = ["resources-finalizer.argocd.argoproj.io"]
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/delivery.schema.json", "nonCascadingApplicationSpec", bad_app
            )},
            {("maxItems", ("finalizers",))},
        )

        bad_proj = copy.deepcopy(nw_del["streamProject"])
        bad_proj["destinations"].append(
            {"server": "https://vc-other.stream-other.svc:443", "namespace": "*"}
        )
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/delivery.schema.json", "streamProjectSpec", bad_proj
            )},
            {("maxItems", ("destinations",))},
        )

        # Registry contract wire invariants (section 7.4, W26).
        nw_reg = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "registry.yaml")["samplePayloads"]
        bad_pull_tag = copy.deepcopy(nw_reg["pullRequest"])
        bad_pull_tag["reference"] = "latest"
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/registry.schema.json", "ociPullRequest", bad_pull_tag
            )},
            {("pattern", ("reference",))},
        )
        bad_pull_caller = copy.deepcopy(nw_reg["pullRequest"])
        bad_pull_caller["caller"] = "stream-workload"
        self.assertEqual(
            {(e.validator, tuple(e.absolute_path)) for e in self._validate_def(
                "contracts/registry.schema.json", "ociPullRequest", bad_pull_caller
            )},
            {("const", ("caller",))},
        )

    def test_planted_schema_weakening_caught(self) -> None:
        """Planted removals of additionalProperties, const, enum, oneOf, allOf, bounds, uniqueItems, and required are caught."""
        # 1. Removing additionalProperties: false leaks extra-property / budget / price / factory fixtures.
        extra_prop_cases: dict[str, list[Path]] = {
            "installation.schema.json": [
                FIXTURES_DIR / "invalid/installation/extra-top-level-property.yaml",
                FIXTURES_DIR / "invalid/installation/extra-installation-property.yaml",
                FIXTURES_DIR / "invalid/installation/task-budget-field.yaml",
                FIXTURES_DIR / "invalid/installation/price-field-in-usage-kinds.yaml",
                FIXTURES_DIR / "invalid/installation/invalid-ring-key.yaml",
                FIXTURES_DIR / "invalid/installation/gateway-extra-property.yaml",
                FIXTURES_DIR / "invalid/installation/pools-controlplane-tolerations-unknown-field.yaml",
            ],
            "stream.schema.json": [
                FIXTURES_DIR / "invalid/stream/extra-top-level-property.yaml",
                FIXTURES_DIR / "invalid/stream/extra-stream-property.yaml",
                FIXTURES_DIR / "invalid/stream/stream-factory-field.yaml",
                FIXTURES_DIR / "invalid/stream/task-budget-field.yaml",
                FIXTURES_DIR / "invalid/stream/price-field.yaml",
            ],
            "tombstones.schema.json": [
                FIXTURES_DIR / "invalid/tombstones/extra-property.yaml",
            ],
            "contracts/identity.schema.json": [
                FIXTURES_DIR / "invalid/contracts/identity-extra-property.yaml",
                FIXTURES_DIR / "invalid/contracts/identity-private-jwk-parameter.yaml",
            ],
            "contracts/git.schema.json": [
                FIXTURES_DIR / "invalid/contracts/git-extra-property.yaml",
            ],
            "contracts/delivery.schema.json": [
                FIXTURES_DIR / "invalid/contracts/delivery-extra-property.yaml",
            ],
            "contracts/registry.schema.json": [
                FIXTURES_DIR / "invalid/contracts/registry-extra-property.yaml",
            ],
        }

        for schema_rel, fixtures in extra_prop_cases.items():
            strict_validator = self.validators[schema_rel]
            weakened_schema = strip_all_additional_properties_false(self.schemas[schema_rel])
            weak_validator = Ecma262Draft202012Validator(weakened_schema)
            # Structural guard must also immediately fail on the weakened schema.
            self.assertTrue(
                find_object_nodes_without_additional_properties_false(weakened_schema)
            )
            for fixture_path in fixtures:
                doc = load_yaml(fixture_path)
                with self.subTest(mutation="strip_additionalProperties", schema=schema_rel, fixture=fixture_path.name):
                    self.assertTrue(list(strict_validator.iter_errors(doc)))
                    self.assertEqual(list(weak_validator.iter_errors(doc)), [])

        # 2. Targeted planted removals of const, enum, oneOf, allOf (if/then), bounds, uniqueItems, required.
        def _mutate_and_verify(
            label: str,
            schema_rel: str,
            fixture_rel: str,
            mutator: Any,
        ) -> None:
            doc = load_yaml(FIXTURES_DIR / "invalid" / fixture_rel)
            self.assertTrue(
                list(self.validators[schema_rel].iter_errors(doc)),
                f"{label}: strict schema must reject {fixture_rel}",
            )
            mutated = copy.deepcopy(self.schemas[schema_rel])
            mutator(mutated)
            weak = Ecma262Draft202012Validator(mutated)
            with self.subTest(mutation=label, schema=schema_rel, fixture=fixture_rel):
                self.assertEqual(
                    list(weak.iter_errors(doc)),
                    [],
                    f"{label}: weakened schema should have leaked {fixture_rel}",
                )

        _mutate_and_verify(
            "drop_schema_const",
            "stream.schema.json",
            "stream/bad-schema-version.yaml",
            lambda s: s["properties"]["schema"].pop("const"),
        )
        _mutate_and_verify(
            "drop_lifecycle_enum",
            "stream.schema.json",
            "stream/invalid-lifecycle.yaml",
            lambda s: s["properties"]["stream"]["properties"]["lifecycle"].pop("enum"),
        )
        _mutate_and_verify(
            "drop_identity_oneOf",
            "installation.schema.json",
            "installation/identity-both-incluster-and-cidrs.yaml",
            lambda s: s["properties"]["installation"]["properties"]["identity"].pop("oneOf"),
        )
        _mutate_and_verify(
            "drop_host_if_then_allOf",
            "installation.schema.json",
            "installation/host-cidrs-mode-empty-cidrs.yaml",
            lambda s: s["properties"]["installation"]["properties"]["host"].pop("allOf"),
        )
        _mutate_and_verify(
            "drop_cniPolicyKind_required",
            "installation.schema.json",
            "installation/host-missing-cni-policy-kind.yaml",
            lambda s: s["properties"]["installation"]["properties"]["host"]["required"].remove(
                "cniPolicyKind"
            ),
        )
        _mutate_and_verify(
            "drop_cniPolicyKind_const",
            "installation.schema.json",
            "installation/invalid-cni-policy-kind.yaml",
            lambda s: s["properties"]["installation"]["properties"]["host"]["properties"]["cniPolicyKind"].pop(
                "const"
            ),
        )
        _mutate_and_verify(
            "drop_usageKinds_cpu_unit_const",
            "installation.schema.json",
            "installation/invalid-usage-kind-cpu-unit.yaml",
            lambda s: s["properties"]["installation"]["properties"]["core"]["properties"]["usageKinds"]["properties"][
                "cpu"
            ]["properties"]["unit"].pop("const"),
        )
        _mutate_and_verify(
            "drop_usageKinds_ownNode_unit_const",
            "installation.schema.json",
            "installation/invalid-usage-kind-own-node-unit.yaml",
            lambda s: s["properties"]["installation"]["properties"]["core"]["properties"]["usageKinds"]["properties"][
                "ownNode"
            ]["properties"]["unit"].pop("const"),
        )

        # Also verify memory.unit and storage.unit reject non-canonical units (`mib-hour`, `gib-hour`).
        base_inst = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        for kind_key, bad_unit in (
            ("cpu", "mcpu-hour"),
            ("memory", "mib-hour"),
            ("storage", "gib-hour"),
            ("ownNode", "node-hour"),
        ):
            with self.subTest(usage_kind=kind_key, bad_unit=bad_unit):
                bad_inst = copy.deepcopy(base_inst)
                bad_inst["installation"]["core"]["usageKinds"][kind_key]["unit"] = bad_unit
                errs = list(self.validators["installation.schema.json"].iter_errors(bad_inst))
                self.assertEqual(
                    [(e.validator, tuple(e.absolute_path)) for e in errs],
                    [("const", ("installation", "core", "usageKinds", kind_key, "unit"))],
                )
        _mutate_and_verify(
            "drop_cidrs_apiServerPort_required",
            "installation.schema.json",
            "installation/host-cidrs-mode-missing-port.yaml",
            lambda s: s["properties"]["installation"]["properties"]["host"]["allOf"][0]["then"]["required"].remove(
                "apiServerPort"
            ),
        )
        def _relax_stream_len(s: dict[str, Any]) -> None:
            s["$defs"]["streamName"].pop("maxLength")
            s["$defs"]["streamName"]["pattern"] = "^[a-z][a-z0-9-]*[a-z0-9]$"
        _mutate_and_verify(
            "relax_stream_name_35_bound",
            "stream.schema.json",
            "stream/name-36-chars.yaml",
            _relax_stream_len,
        )
        _mutate_and_verify(
            "drop_tombstones_uniqueItems",
            "tombstones.schema.json",
            "tombstones/duplicate-tombstones.yaml",
            lambda s: s["properties"]["tombstones"].pop("uniqueItems"),
        )
        _mutate_and_verify(
            "drop_git_checkPublisher_required",
            "contracts/git.schema.json",
            "contracts/git-missing-check-publisher.yaml",
            lambda s: s["properties"]["commitStatus"]["required"].remove("checkPublisher"),
        )
        _mutate_and_verify(
            "drop_delivery_cascading_const",
            "contracts/delivery.schema.json",
            "contracts/delivery-cascading-finalizer.yaml",
            lambda s: s["properties"]["deletionSafety"]["properties"]["cascadingFinalizerAbsent"].pop(
                "const"
            ),
        )
        _mutate_and_verify(
            "drop_registry_tag_pull_const",
            "contracts/registry.schema.json",
            "contracts/registry-tag-only-pull.yaml",
            lambda s: s["properties"]["pullPolicy"]["properties"]["mutableTagOnlyPullAllowed"].pop(
                "const"
            ),
        )
        _mutate_and_verify(
            "drop_sandboxedInstanceFamilies_minItems",
            "installation.schema.json",
            "installation/pools-own-sandboxed-families-empty.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["own"]["properties"][
                "sandboxedInstanceFamilies"
            ].pop("minItems"),
        )
        _mutate_and_verify(
            "drop_sandboxedInstanceFamilies_maxItems",
            "installation.schema.json",
            "installation/pools-own-sandboxed-families-over-16.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["own"]["properties"][
                "sandboxedInstanceFamilies"
            ].pop("maxItems"),
        )
        _mutate_and_verify(
            "drop_sandboxedInstanceFamilies_uniqueItems",
            "installation.schema.json",
            "installation/pools-own-sandboxed-families-duplicate.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["own"]["properties"][
                "sandboxedInstanceFamilies"
            ].pop("uniqueItems"),
        )
        _mutate_and_verify(
            "drop_ec2InstanceFamily_pattern",
            "installation.schema.json",
            "installation/pools-own-sandboxed-families-invalid-name.yaml",
            lambda s: s["$defs"]["ec2InstanceFamily"].pop("pattern"),
        )
        _mutate_and_verify(
            "drop_sandboxedNestedVirtualization_type",
            "installation.schema.json",
            "installation/pools-own-sandboxed-nested-virt-string.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["own"]["properties"][
                "sandboxedNestedVirtualization"
            ].pop("type"),
        )
        _mutate_and_verify(
            "drop_controlPlane_tolerations_minItems",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-empty.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["controlPlane"][
                "properties"
            ]["tolerations"].pop("minItems"),
        )
        _mutate_and_verify(
            "drop_controlPlane_tolerations_maxItems",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-over-8.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["controlPlane"][
                "properties"
            ]["tolerations"].pop("maxItems"),
        )
        _mutate_and_verify(
            "drop_controlPlane_tolerations_uniqueItems",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-duplicate.yaml",
            lambda s: s["properties"]["installation"]["properties"]["pools"]["properties"]["controlPlane"][
                "properties"
            ]["tolerations"].pop("uniqueItems"),
        )
        _mutate_and_verify(
            "drop_k8sToleration_key_required",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-missing-key.yaml",
            lambda s: s["$defs"]["k8sToleration"]["required"].remove("key"),
        )
        def _relax_k8s_label_key(s: dict[str, Any]) -> None:
            s["$defs"]["k8sLabelKey"].pop("minLength")
            s["$defs"]["k8sLabelKey"].pop("pattern")
        _mutate_and_verify(
            "relax_k8sLabelKey_empty_guard",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-empty-key.yaml",
            _relax_k8s_label_key,
        )
        _mutate_and_verify(
            "drop_k8sToleration_equal_requires_value",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-equal-missing-value.yaml",
            lambda s: s["$defs"]["k8sToleration"]["allOf"].pop(0),
        )
        _mutate_and_verify(
            "drop_k8sToleration_exists_forbids_value",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-exists-with-value.yaml",
            lambda s: s["$defs"]["k8sToleration"]["allOf"].pop(1),
        )
        _mutate_and_verify(
            "drop_k8sToleration_effect_enum",
            "installation.schema.json",
            "installation/pools-controlplane-tolerations-invalid-effect.yaml",
            lambda s: s["$defs"]["k8sToleration"]["properties"]["effect"].pop("enum"),
        )

    def test_standalone_installation_without_core_validates_and_rejects_null_or_partial_core(self) -> None:
        standalone_dir = FIXTURES_DIR / "standalone"
        inst_doc = load_yaml(standalone_dir / "installation.yaml")
        self.assertNotIn("core", inst_doc["installation"])
        self.assertEqual(
            list(self.validators["installation.schema.json"].iter_errors(inst_doc)),
            [],
        )

        tomb_doc = load_yaml(standalone_dir / "tombstones.yaml")
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(tomb_doc)),
            [],
        )

        stream_files = sorted((standalone_dir / "streams").glob("*.yaml"))
        self.assertGreaterEqual(len(stream_files), 2)
        for sp in stream_files:
            s_doc = load_yaml(sp)
            self.assertEqual(
                list(self.validators["stream.schema.json"].iter_errors(s_doc)),
                [],
            )
            self.assertIs(s_doc["stream"]["usesKernel"], False)

        # Explicit null or partial `core` object must still be rejected fail-closed.
        null_core = copy.deepcopy(inst_doc)
        null_core["installation"]["core"] = None
        null_errors = list(self.validators["installation.schema.json"].iter_errors(null_core))
        self.assertTrue(null_errors)
        self.assertEqual({(e.validator, tuple(e.absolute_path)) for e in null_errors}, {("type", ("installation", "core"))})

        partial_core = copy.deepcopy(inst_doc)
        partial_core["installation"]["core"] = {}
        partial_errors = list(self.validators["installation.schema.json"].iter_errors(partial_core))
        self.assertTrue(partial_errors)
        self.assertEqual({e.validator for e in partial_errors}, {"required"})

    def test_private_ca_and_login_redirect_uris_fixture_and_boundaries(self) -> None:
        private_ca_dir = FIXTURES_DIR / "private-ca"
        inst_doc = load_yaml(private_ca_dir / "installation.yaml")
        self.assertEqual(
            list(self.validators["installation.schema.json"].iter_errors(inst_doc)),
            [],
        )
        self.assertIn("certificateAuthority", inst_doc["installation"]["identity"])
        self.assertIn("loginRedirectUris", inst_doc["installation"]["identity"])
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(load_yaml(private_ca_dir / "tombstones.yaml"))),
            [],
        )
        for sp in sorted((private_ca_dir / "streams").glob("*.yaml")):
            self.assertEqual(
                list(self.validators["stream.schema.json"].iter_errors(load_yaml(sp))),
                [],
            )

        # Reject private-key PEM, empty PEM, oversized CA (>65536 bytes), trailing junk,
        # non-CERTIFICATE label, bare CR between certs, concatenated END+BEGIN, padded headers.
        pk_header = "-----BEGIN " + "PRIVATE KEY-----"
        pk_footer = "-----END " + "PRIVATE KEY-----"
        valid_ca = inst_doc["installation"]["identity"]["certificateAuthority"].strip()
        for label, bad_ca in (
            ("private-key", f"{pk_header}\nMIIBVQ==\n{pk_footer}\n"),
            ("empty-string", ""),
            ("whitespace-only", "   \n"),
            ("oversized", inst_doc["installation"]["identity"]["certificateAuthority"] * 120),
            ("trailing-junk", inst_doc["installation"]["identity"]["certificateAuthority"] + "\nextra\n"),
            ("public-key-label", "-----BEGIN PUBLIC KEY-----\nMFkwEw==\n-----END PUBLIC KEY-----\n"),
            ("bare-cr-between-certs", f"{valid_ca}\r{valid_ca}\n"),
            ("concatenated-end-begin", f"{valid_ca}{valid_ca}\n"),
            ("space-separated-end-begin", f"{valid_ca} {valid_ca}\n"),
            ("padded-begin-header", f"  {valid_ca}\n"),
            ("padded-end-footer", f"{valid_ca}  \n"),
        ):
            with self.subTest(bad_ca=label):
                mutated = copy.deepcopy(inst_doc)
                mutated["installation"]["identity"]["certificateAuthority"] = bad_ca
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for {label}")

        # Valid loginRedirectUris forms (https, localhost, 127.0.0.1, [::1]) accepted.
        valid_uris = copy.deepcopy(inst_doc)
        valid_uris["installation"]["identity"]["loginRedirectUris"] = [
            "http://localhost:8000",
            "http://127.0.0.1:18000/cb",
            "http://[::1]:8000/callback",
            "https://connect.kiesel.example.org:8443/oauth2/callback",
            "https://connect.kiesel.example.org/",
            "https://connect.kiesel.example.org/oidc/.well-known/cb/",
        ]
        self.assertEqual(
            list(self.validators["installation.schema.json"].iter_errors(valid_uris)),
            [],
        )

        # Reject empty, >16, query, fragment, userinfo, non-loopback http, wildcard, traversal, empty segments.
        for label, bad_uris in (
            ("empty-list", []),
            ("over-16", [f"http://localhost:{8000 + i}" for i in range(17)]),
            ("query-param", ["https://connect.kiesel.example.org/cb?a=1"]),
            ("fragment", ["https://connect.kiesel.example.org/cb#frag"]),
            ("userinfo", ["https://user:pass@connect.kiesel.example.org/cb"]),
            ("non-loopback-http-subdomain", ["http://localhost.evil.example:8000"]),
            ("wildcard-path", ["https://connect.kiesel.example.org/*"]),
            ("path-traversal-mid", ["https://connect.kiesel.example.org/a/../b"]),
            ("path-traversal-dotdot", ["https://connect.kiesel.example.org/.."]),
            ("path-traversal-dot", ["http://localhost:8000/."]),
            ("path-traversal-trailing-dotdot", ["http://127.0.0.1:18000/cb/.."]),
            ("double-slash-root", ["https://connect.kiesel.example.org//"]),
            ("double-slash-mid", ["https://connect.kiesel.example.org/a//b"]),
        ):
            with self.subTest(bad_redirect=label):
                mutated = copy.deepcopy(inst_doc)
                mutated["installation"]["identity"]["loginRedirectUris"] = bad_uris
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for {label}")

    def test_pools_own_sandboxed_families_and_nested_virtualization_boundaries(self) -> None:
        # Both kernel-integrated (nordwerk) and standalone (without core) installations accept
        # optional pools.own.sandboxedInstanceFamilies and sandboxedNestedVirtualization.
        for fixture_name in ("nordwerk", "standalone"):
            base_doc = load_yaml(FIXTURES_DIR / fixture_name / "installation.yaml")
            self.assertNotIn("sandboxedInstanceFamilies", base_doc["installation"]["pools"]["own"])
            self.assertNotIn("sandboxedNestedVirtualization", base_doc["installation"]["pools"]["own"])

            with self.subTest(fixture=fixture_name, case="nested-virt-single-family"):
                valid = copy.deepcopy(base_doc)
                valid["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i"]
                valid["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid)),
                    [],
                )

            with self.subTest(fixture=fixture_name, case="exact-16-families-and-length-bounds"):
                valid_bounds = copy.deepcopy(base_doc)
                valid_bounds["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = [
                    "m5",
                    "m6i",
                    "m6a",
                    "m7i",
                    "m7a",
                    "c5",
                    "c6i",
                    "c6a",
                    "c7i",
                    "c7a",
                    "r5",
                    "r6i",
                    "r6a",
                    "r7i",
                    "i3en",
                    "a123456789012345",  # exactly 16 chars
                ]
                valid_bounds["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = False
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid_bounds)),
                    [],
                )

        nw_doc = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        for label, bad_families in (
            ("empty-list", []),
            ("over-16", [f"m{i}i" for i in range(17)]),
            ("duplicate", ["m7i", "m7i"]),
            ("full-instance-type", ["m7i.xlarge"]),
            ("single-char", ["m"]),
            ("17-chars", ["a1234567890123456"]),
            ("uppercase", ["M7i"]),
            ("leading-digit", ["7i"]),
            ("hyphen", ["m7i-flex"]),
            ("underscore", ["m7i_a"]),
            ("trailing-newline", ["m7i\n"]),
            ("non-string-item", [7]),
            ("non-array-string", "m7i"),
            ("explicit-null", None),
        ):
            with self.subTest(bad_families=label):
                mutated = copy.deepcopy(nw_doc)
                mutated["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = bad_families
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for sandboxedInstanceFamilies={label}")

        for label, bad_nested in (
            ("string-true", "true"),
            ("string-false", "false"),
            ("integer-one", 1),
            ("explicit-null", None),
            ("list", [True]),
        ):
            with self.subTest(bad_nested=label):
                mutated = copy.deepcopy(nw_doc)
                mutated["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = bad_nested
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for sandboxedNestedVirtualization={label}")

    def test_pools_controlplane_tolerations_boundaries(self) -> None:
        # Both kernel-integrated (nordwerk) and standalone (without core) installations accept
        # omitted or valid 1..=8 pools.controlPlane.tolerations.
        for fixture_name in ("nordwerk", "standalone"):
            base_doc = load_yaml(FIXTURES_DIR / fixture_name / "installation.yaml")
            self.assertNotIn("tolerations", base_doc["installation"]["pools"]["controlPlane"])

            with self.subTest(fixture=fixture_name, case="equal-and-exists-all-effects"):
                valid = copy.deepcopy(base_doc)
                valid["installation"]["pools"]["controlPlane"]["tolerations"] = [
                    {
                        "key": "fabrik.example.org/pool",
                        "operator": "Equal",
                        "value": "steuerung",
                        "effect": "NoSchedule",
                    },
                    {
                        "key": "node-role.kubernetes.io/control-plane",
                        "operator": "Exists",
                        "effect": "PreferNoSchedule",
                    },
                    {
                        "key": "dedicated",
                        "operator": "Equal",
                        "value": "cp_node-1.a",
                        "effect": "NoExecute",
                    },
                ]
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid)),
                    [],
                )

            with self.subTest(fixture=fixture_name, case="exact-8-tolerations"):
                valid_8 = copy.deepcopy(base_doc)
                valid_8["installation"]["pools"]["controlPlane"]["tolerations"] = [
                    {
                        "key": f"taint.example.org/slot-{i}",
                        "operator": "Equal" if i % 2 == 0 else "Exists",
                        **({"value": f"v{i}"} if i % 2 == 0 else {}),
                        "effect": ("NoSchedule", "PreferNoSchedule", "NoExecute")[i % 3],
                    }
                    for i in range(8)
                ]
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid_8)),
                    [],
                )

        nw_doc = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        for label, bad_tols in (
            ("empty-list", []),
            (
                "over-8",
                [
                    {"key": f"taint.example.org/k{i}", "operator": "Exists", "effect": "NoSchedule"}
                    for i in range(9)
                ],
            ),
            (
                "duplicate",
                [
                    {"key": "fabrik.example.org/pool", "operator": "Equal", "value": "steuerung", "effect": "NoSchedule"},
                    {"key": "fabrik.example.org/pool", "operator": "Equal", "value": "steuerung", "effect": "NoSchedule"},
                ],
            ),
            ("missing-key", [{"operator": "Exists", "effect": "NoSchedule"}]),
            ("empty-key", [{"key": "", "operator": "Exists", "effect": "NoSchedule"}]),
            ("wildcard-key", [{"key": "*", "operator": "Exists", "effect": "NoSchedule"}]),
            ("uppercase-prefix-key", [{"key": "Bad.Example.Org/pool", "operator": "Exists", "effect": "NoSchedule"}]),
            (
                "overlong-dns-prefix-254-chars",
                [{"key": f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 62}/k", "operator": "Exists", "effect": "NoSchedule"}],
            ),
            ("trailing-newline-key", [{"key": "fabrik.example.org/pool\n", "operator": "Exists", "effect": "NoSchedule"}]),
            ("missing-operator", [{"key": "fabrik.example.org/pool", "effect": "NoSchedule"}]),
            ("invalid-operator", [{"key": "fabrik.example.org/pool", "operator": "In", "effect": "NoSchedule"}]),
            ("missing-effect", [{"key": "fabrik.example.org/pool", "operator": "Exists"}]),
            ("empty-effect", [{"key": "fabrik.example.org/pool", "operator": "Exists", "effect": ""}]),
            ("invalid-effect", [{"key": "fabrik.example.org/pool", "operator": "Exists", "effect": "Evict"}]),
            ("equal-missing-value", [{"key": "fabrik.example.org/pool", "operator": "Equal", "effect": "NoSchedule"}]),
            ("equal-empty-value", [{"key": "fabrik.example.org/pool", "operator": "Equal", "value": "", "effect": "NoSchedule"}]),
            ("equal-bad-value", [{"key": "fabrik.example.org/pool", "operator": "Equal", "value": "-bad", "effect": "NoSchedule"}]),
            ("equal-trailing-nl-value", [{"key": "fabrik.example.org/pool", "operator": "Equal", "value": "steuerung\n", "effect": "NoSchedule"}]),
            ("exists-with-value", [{"key": "fabrik.example.org/pool", "operator": "Exists", "value": "steuerung", "effect": "NoSchedule"}]),
            ("exists-with-empty-value", [{"key": "fabrik.example.org/pool", "operator": "Exists", "value": "", "effect": "NoSchedule"}]),
            ("exists-with-null-value", [{"key": "fabrik.example.org/pool", "operator": "Exists", "value": None, "effect": "NoSchedule"}]),
            (
                "unknown-field-tolerationSeconds",
                [
                    {
                        "key": "fabrik.example.org/pool",
                        "operator": "Equal",
                        "value": "steuerung",
                        "effect": "NoExecute",
                        "tolerationSeconds": 60,
                    }
                ],
            ),
            ("non-array", {"key": "fabrik.example.org/pool", "operator": "Exists", "effect": "NoSchedule"}),
            ("explicit-null", None),
        ):
            with self.subTest(bad_tolerations=label):
                mutated = copy.deepcopy(nw_doc)
                mutated["installation"]["pools"]["controlPlane"]["tolerations"] = bad_tols
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for pools.controlPlane.tolerations={label}")

        # pools.shared must STILL forbid tolerations (control-plane tolerations never apply to shared workload pool).
        # Also prove exact 253-char DNS prefix is accepted while 254-char DNS prefix is rejected ONLY because of k8sLabelKey.not.
        valid_253 = copy.deepcopy(nw_doc)
        valid_253["installation"]["pools"]["controlPlane"]["tolerations"] = [
            {"key": f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 61}/k", "operator": "Exists", "effect": "NoSchedule"}
        ]
        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(valid_253)), [])
        overlong_254 = copy.deepcopy(nw_doc)
        overlong_254["installation"]["pools"]["controlPlane"]["tolerations"] = [
            {"key": f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 62}/k", "operator": "Exists", "effect": "NoSchedule"}
        ]
        weakened_prefix_schema = copy.deepcopy(self.schemas["installation.schema.json"])
        weakened_prefix_schema["$defs"]["k8sToleration"]["properties"]["key"].pop("not")
        self.assertEqual(
            list(Ecma262Draft202012Validator(weakened_prefix_schema).iter_errors(overlong_254)),
            [],
        )
        shared_bad = copy.deepcopy(nw_doc)
        shared_bad["installation"]["pools"]["shared"]["tolerations"] = [
            {"key": "fabrik.example.org/pool", "operator": "Equal", "value": "steuerung", "effect": "NoSchedule"}
        ]
        shared_errs = list(self.validators["installation.schema.json"].iter_errors(shared_bad))
        self.assertEqual(
            [(e.validator, tuple(e.absolute_path)) for e in shared_errs],
            [("additionalProperties", ("installation", "pools", "shared"))],
        )

    def test_w1_core_adapters_and_adapter_schema_positive_and_negative_matrices(self) -> None:
        """W1/NW-1 (WS-ENT-1, #149, SPEC.md §8.5): positive & negative matrices across two disjoint
        vocabularies (`nordwerk` and `suedlicht`) for all four admitted adapter kinds
        (`reference-pg`, `schema-pg`, `schema-pg-rds`, `gateway`), optional `declared[].kind`,
        fail-closed refusal on undeclared kinds and arbitrary egress, and standalone fixtures
        unchanged."""
        inst_validator = self.validators["installation.schema.json"]
        adapter_validator = self.validators["adapter.schema.json"]

        # 1. Standalone fixtures remain valid unchanged (`core` omitted).
        for fixture_name in ("standalone",):
            sa_inst = load_yaml(FIXTURES_DIR / fixture_name / "installation.yaml")
            self.assertNotIn("core", sa_inst["installation"])
            self.assertEqual(list(inst_validator.iter_errors(sa_inst)), [])

        # 2. Positive matrices across two disjoint vocabularies (`nordwerk` and `suedlicht`, W7).
        valid_core_adapters = {
            "nordwerk": {
                "adapterChart": "oci://registry.nordwerk.example.org/charts/adapter:0.2.0@sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "spiffeHelperImage": "registry.nordwerk.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "podSecurityVersion": "v1.36",
                "nodeSelector": {"nw.example.org/pool": "core-adapters"},
                "tolerations": [
                    {
                        "key": "nw.example.org/dedicated",
                        "operator": "Equal",
                        "value": "adapters",
                        "effect": "NoSchedule",
                    }
                ],
                "declared": [
                    {"name": "bestand-pg", "port": 8443},
                    {"name": "records-pg", "port": 8444, "kind": "schema-pg"},
                    {"name": "records-rds", "port": 8445, "kind": "schema-pg-rds"},
                    {"name": "idp-gw", "port": 8446, "kind": "gateway"},
                ],
                "credentialGateway": {
                    "service": "cred-gw/adapter-cred-gw",
                    "port": 9443,
                    "podSelector": {"app.kubernetes.io/name": "adapter-cred-gw"},
                    "gatewayName": "adapter-cred-gw",
                    "spiffeId": "spiffe://trust.nordwerk.example.org/core/cred-gw",
                },
            },
            "suedlicht": {
                "adapterChart": "oci://mirror.suedlicht.example.net/library/charts/adapter:0.2.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "spiffeHelperImage": "mirror.suedlicht.example.net/library/spiffe-helper:0.12.3@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "podSecurityVersion": "v1.35",
                "nodeSelector": {"sl.example.net/tier": "adapter-nodes"},
                "declared": [],
            },
        }
        for vocab, adapters_cfg in valid_core_adapters.items():
            with self.subTest(vocab=vocab, kind="installation.core.adapters"):
                doc = load_yaml(FIXTURES_DIR / vocab / "installation.yaml")
                doc["installation"]["core"]["adapters"] = copy.deepcopy(adapters_cfg)
                self.assertEqual(list(inst_validator.iter_errors(doc)), [])

        # 3. Negative matrix for `installation.core.adapters`.
        nw_base = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        nw_base["installation"]["core"]["adapters"] = copy.deepcopy(valid_core_adapters["nordwerk"])
        bad_core_adapter_mutations: list[tuple[str, Any]] = [
            ("explicit-null", lambda d: d["installation"]["core"].__setitem__("adapters", None)),
            ("empty-object", lambda d: d["installation"]["core"].__setitem__("adapters", {})),
            ("unknown-field", lambda d: d["installation"]["core"]["adapters"].__setitem__("extra", 1)),
            (
                "chart-no-digest",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "adapterChart", "oci://registry.nordwerk.example.org/charts/adapter:0.2.0"
                ),
            ),
            (
                "chart-zero-digest",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "adapterChart",
                    "oci://registry.nordwerk.example.org/charts/adapter:0.2.0@sha256:" + "0" * 64,
                ),
            ),
            (
                "helper-zero-digest",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "spiffeHelperImage",
                    "registry.nordwerk.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:" + "0" * 64,
                ),
            ),
            (
                "bad-pss-version-no-v",
                lambda d: d["installation"]["core"]["adapters"].__setitem__("podSecurityVersion", "1.36"),
            ),
            (
                "bad-pss-version-latest",
                lambda d: d["installation"]["core"]["adapters"].__setitem__("podSecurityVersion", "latest"),
            ),
            (
                "bad-pss-version-v1.28",
                lambda d: d["installation"]["core"]["adapters"].__setitem__("podSecurityVersion", "v1.28"),
            ),
            (
                "empty-node-selector",
                lambda d: d["installation"]["core"]["adapters"].__setitem__("nodeSelector", {}),
            ),
            (
                "declared-missing",
                lambda d: d["installation"]["core"]["adapters"].pop("declared"),
            ),
            (
                "declared-name-46-chars",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "declared", [{"name": "a" * 46, "port": 8443}]
                ),
            ),
            (
                "declared-port-privileged",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "declared", [{"name": "bestand-pg", "port": 443}]
                ),
            ),
            (
                "declared-invalid-kind",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "declared", [{"name": "bestand-pg", "port": 8443, "kind": "custom"}]
                ),
            ),
            (
                "declared-duplicate",
                lambda d: d["installation"]["core"]["adapters"].__setitem__(
                    "declared",
                    [{"name": "bestand-pg", "port": 8443}, {"name": "bestand-pg", "port": 8443}],
                ),
            ),
            (
                "cred-gw-bad-spiffe",
                lambda d: d["installation"]["core"]["adapters"]["credentialGateway"].__setitem__(
                    "spiffeId", "https://not-spiffe.example"
                ),
            ),
            (
                "cred-gw-extra-field",
                lambda d: d["installation"]["core"]["adapters"]["credentialGateway"].__setitem__(
                    "extra", "bad"
                ),
            ),
        ]
        for label, mutate in bad_core_adapter_mutations:
            with self.subTest(bad_core_adapters=label):
                doc = copy.deepcopy(nw_base)
                mutate(doc)
                errs = list(inst_validator.iter_errors(doc))
                self.assertTrue(errs, f"expected installation.schema.json to reject core.adapters case `{label}`")

        # 4. Positive matrix for `adapter.schema.json` across all 4 kinds and 2 disjoint vocabularies.
        valid_adapters: dict[str, dict[str, Any]] = {
            "nordwerk-reference-pg": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "bestand-pg",
                    "kind": "reference-pg",
                    "lifecycle": "active",
                    "image": "registry.nordwerk.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:3333333333333333333333333333333333333333333333333333333333333333",
                    "port": 8443,
                    "replicas": 2,
                    "runAsUser": 65532,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "128Mi"},
                    },
                    "schema": "bestand_state",
                    "databaseImage": "registry.nordwerk.example.org/mirror/library/postgres:17.5-alpine@sha256:4444444444444444444444444444444444444444444444444444444444444444",
                    "databaseTarget": {"service": "adapter-bestand-pg/postgres", "port": 5432},
                    "databaseSecret": {"name": "bestand-pg-creds", "key": "url", "passwordKey": "password"},
                    "databaseTlsSecret": {"name": "bestand-pg-tls"},
                    "databaseCaConfigMap": {"name": "bestand-pg-ca", "key": "ca.crt"},
                },
            },
            "suedlicht-reference-pg": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "a" * 45,
                    "kind": "reference-pg",
                    "lifecycle": "disabled",
                    "image": "mirror.suedlicht.example.net/library/reference-adapter:0.1.0@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "port": 1024,
                    "replicas": 1,
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                        "limits": {"cpu": "500m", "memory": "512Mi", "ephemeralStorage": "256Mi"},
                    },
                    "schema": "ledger_v1",
                    "databaseImage": "mirror.suedlicht.example.net/library/postgres:17.5-alpine@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "databaseTarget": {"service": f"adapter-{'a' * 45}/db", "port": 65535},
                    "databaseSecret": {"name": "ledger-db-sec", "key": "dsn", "passwordKey": "pw"},
                    "databaseTlsSecret": {"name": "ledger-db-tls"},
                    "databaseCaConfigMap": {"name": "ledger-db-ca", "key": "root.pem"},
                },
            },
            "nordwerk-schema-pg": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "records-pg",
                    "kind": "schema-pg",
                    "lifecycle": "active",
                    "image": "registry.nordwerk.example.org/mirror/nexus/schema-pg-adapter:1.0.0@sha256:5555555555555555555555555555555555555555555555555555555555555555",
                    "port": 8444,
                    "replicas": 2,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                    },
                    "extraCallers": [
                        {
                            "namespace": "ops-bridge",
                            "podSelector": {"app.kubernetes.io/name": "ops-bridge"},
                            "spiffeId": "spiffe://trust.nordwerk.example.org/core/ops-bridge",
                        }
                    ],
                    "databaseImage": "registry.nordwerk.example.org/mirror/library/postgres:18.0-alpine@sha256:6666666666666666666666666666666666666666666666666666666666666666",
                    "databaseTarget": {"service": "adapter-records-pg/postgres", "port": 5432},
                    "databaseStorage": {"size": "20Gi", "storageClassName": "gp3-retain"},
                    "databaseSecret": {"name": "records-api-db", "key": "url"},
                    "databaseTlsSecret": {"name": "records-db-tls"},
                    "databaseCaConfigMap": {"name": "records-db-ca", "key": "ca.pem"},
                    "schemaBundleConfigMap": {"name": "records-schema-bundle", "key": "schema-bundle.json"},
                    "catalogBundleConfigMap": {"name": "records-catalog-bundle", "key": "catalog.json"},
                    "sealSecret": {"name": "records-seal-key", "key": "key"},
                    "assertionKeysSecret": {"name": "records-assertion-keys", "key": "keys.json"},
                    "migrationSecret": {"name": "records-owner-db", "key": "url", "passwordKey": "password"},
                    "catalogSecret": {"name": "records-catalog-writer-db", "key": "url"},
                    "hooks": {"enabled": True, "migrationDeadlineSeconds": 240, "catalogSyncDeadlineSeconds": 240, "rolesPrebootstrapped": True},
                },
            },
            "suedlicht-schema-pg-rds": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "records-rds",
                    "kind": "schema-pg-rds",
                    "lifecycle": "active",
                    "image": "mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:7777777777777777777777777777777777777777777777777777777777777777",
                    "port": 8445,
                    "replicas": 2,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                    },
                    "rdsTarget": {
                        "host": "db.rds.suedlicht.example.net",
                        "port": 5432,
                        "cidrs": ["10.77.0.0/16", "172.20.0.0/16", "192.168.10.0/24", "100.64.0.0/16", "fd12:3456::/48"],
                    },
                    "databaseSecret": {"name": "enterprise-api-db", "key": "url"},
                    "databaseCaConfigMap": {"name": "enterprise-rds-ca", "key": "ca.pem"},
                    "schemaBundleConfigMap": {"name": "records-schema-bundle", "key": "schema-bundle.json"},
                    "sealSecret": {"name": "enterprise-seal-key", "key": "key"},
                    "assertionKeysSecret": {"name": "records-assertion-keys", "key": "keys.json"},
                },
            },
            "suedlicht-schema-pg-rds-hooks": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "records-rds-hooks",
                    "kind": "schema-pg-rds",
                    "lifecycle": "active",
                    "image": "mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:7777777777777777777777777777777777777777777777777777777777777777",
                    "port": 8445,
                    "replicas": 2,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                    },
                    "rdsTarget": {
                        "host": "db.rds.suedlicht.example.net",
                        "port": 5432,
                        "cidrs": ["10.77.0.0/16"],
                    },
                    "databaseSecret": {"name": "records-api-db", "key": "url"},
                    "databaseCaConfigMap": {"name": "records-rds-ca", "key": "ca.pem"},
                    "schemaBundleConfigMap": {"name": "records-schema-bundle", "key": "schema-bundle.json"},
                    "catalogBundleConfigMap": {"name": "records-catalog-bundle", "key": "catalog.json"},
                    "sealSecret": {"name": "records-seal-key", "key": "key"},
                    "assertionKeysSecret": {"name": "records-assertion-keys", "key": "keys.json"},
                    "migrationSecret": {"name": "records-migration-db", "key": "url"},
                    "catalogSecret": {"name": "catalog-writer-db", "key": "url"},
                    "hooks": {"enabled": True, "migrationDeadlineSeconds": 240, "catalogSyncDeadlineSeconds": 240, "rolesPrebootstrapped": True},
                },
            },
            "suedlicht-schema-pg-rds-sync-bundles": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "records-rds-bundles",
                    "kind": "schema-pg-rds",
                    "lifecycle": "active",
                    "image": "mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:7777777777777777777777777777777777777777777777777777777777777777",
                    "port": 8445,
                    "replicas": 2,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                    },
                    "rdsTarget": {
                        "host": "db.rds.suedlicht.example.net",
                        "port": 5432,
                        "cidrs": ["10.77.0.0/16"],
                    },
                    "databaseSecret": {"name": "records-api-db", "key": "url"},
                    "databaseCaConfigMap": {"name": "records-rds-ca", "key": "ca.pem"},
                    "schemaBundleConfigMap": {"name": "records-schema-bundle", "key": "schema-bundle.json"},
                    "catalogBundleConfigMap": {"name": "records-catalog-bundles"},
                    "sealSecret": {"name": "records-seal-key", "key": "key"},
                    "assertionKeysSecret": {"name": "records-assertion-keys", "key": "keys.json"},
                    "migrationSecret": {"name": "records-migration-db", "key": "url"},
                    "catalogSecret": {"name": "catalog-writer-db", "key": "url"},
                    "hooks": {"enabled": True, "migrationDeadlineSeconds": 240, "catalogSyncDeadlineSeconds": 240, "rolesPrebootstrapped": True},
                },
            },
            "nordwerk-gateway": {
                "schema": "workspaces/v1",
                "adapter": {
                    "name": "idp-gw",
                    "kind": "gateway",
                    "lifecycle": "active",
                    "image": "registry.nordwerk.example.org/mirror/nexus/idp-adapter:1.0.0@sha256:8888888888888888888888888888888888888888888888888888888888888888",
                    "port": 8446,
                    "replicas": 2,
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "128Mi"},
                        "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                    },
                    "env": {"TARGET_REALM": "nordwerk"},
                },
            },
        }
        for label, ad_doc in valid_adapters.items():
            with self.subTest(case=label, kind="adapter.schema.json"):
                self.assertEqual(list(adapter_validator.iter_errors(ad_doc)), [])

        # 5. Negative matrix for `adapter.schema.json` across all 4 kinds.
        ad_ref = valid_adapters["nordwerk-reference-pg"]
        ad_spg = valid_adapters["nordwerk-schema-pg"]
        ad_rds = valid_adapters["suedlicht-schema-pg-rds"]
        ad_gw = valid_adapters["nordwerk-gateway"]
        bad_adapter_cases: list[tuple[str, dict[str, Any], Any]] = [
            ("kind-unknown", ad_ref, lambda d: d["adapter"].__setitem__("kind", "custom")),
            ("bad-schema", ad_ref, lambda d: d.__setitem__("schema", "workspaces/v2")),
            ("extra-top-level", ad_ref, lambda d: d.__setitem__("extra", {})),
            ("extra-adapter-field", ad_ref, lambda d: d["adapter"].__setitem__("extra", 1)),
            ("name-46-chars", ad_ref, lambda d: d["adapter"].__setitem__("name", "a" * 46)),
            ("name-leading-digit", ad_ref, lambda d: d["adapter"].__setitem__("name", "1bad")),
            ("bad-lifecycle", ad_ref, lambda d: d["adapter"].__setitem__("lifecycle", "sleeping")),
            ("port-below-1024", ad_ref, lambda d: d["adapter"].__setitem__("port", 80)),
            ("port-above-65535", ad_ref, lambda d: d["adapter"].__setitem__("port", 65536)),
            ("replicas-zero", ad_ref, lambda d: d["adapter"].__setitem__("replicas", 0)),
            ("replicas-over-4", ad_ref, lambda d: d["adapter"].__setitem__("replicas", 5)),
            ("runAsUser-root", ad_ref, lambda d: d["adapter"].__setitem__("runAsUser", 0)),
            ("image-zero-digest", ad_ref, lambda d: d["adapter"].__setitem__("image", "registry.nordwerk.example.org/img:1@sha256:" + "0" * 64)),
            ("db-image-zero-digest", ad_ref, lambda d: d["adapter"].__setitem__("databaseImage", "registry.nordwerk.example.org/pg:17@sha256:" + "0" * 64)),
            ("ref-missing-schema", ad_ref, lambda d: d["adapter"].pop("schema")),
            ("bad-pg-schema-hyphen", ad_ref, lambda d: d["adapter"].__setitem__("schema", "bad-schema")),
            ("ref-missing-databaseImage", ad_ref, lambda d: d["adapter"].pop("databaseImage")),
            ("ref-missing-databaseTarget", ad_ref, lambda d: d["adapter"].pop("databaseTarget")),
            ("db-target-service-adapter-collision", ad_ref, lambda d: d["adapter"]["databaseTarget"].__setitem__("service", "adapter-bestand-pg/adapter")),
            ("db-target-port-privileged", ad_ref, lambda d: d["adapter"]["databaseTarget"].__setitem__("port", 543)),
            ("ref-missing-databaseSecret", ad_ref, lambda d: d["adapter"].pop("databaseSecret")),
            ("ref-missing-databaseSecret-passwordKey", ad_ref, lambda d: d["adapter"]["databaseSecret"].pop("passwordKey")),
            ("ref-missing-databaseTlsSecret", ad_ref, lambda d: d["adapter"].pop("databaseTlsSecret")),
            ("ref-missing-databaseCaConfigMap", ad_ref, lambda d: d["adapter"].pop("databaseCaConfigMap")),
            ("ca-cm-adapter-config-collision", ad_ref, lambda d: d["adapter"]["databaseCaConfigMap"].__setitem__("name", "adapter-config")),
            ("ca-cm-spiffe-helper-collision", ad_ref, lambda d: d["adapter"]["databaseCaConfigMap"].__setitem__("name", "adapter-spiffe-helper")),
            ("ca-cm-ref-pg-init-collision", ad_ref, lambda d: d["adapter"]["databaseCaConfigMap"].__setitem__("name", "reference-pg-init")),
            ("ca-cm-schema-pg-init-collision", ad_ref, lambda d: d["adapter"]["databaseCaConfigMap"].__setitem__("name", "schema-pg-init")),
            ("ca-cm-kube-root-ca-collision", ad_ref, lambda d: d["adapter"]["databaseCaConfigMap"].__setitem__("name", "kube-root-ca.crt")),
            ("ref-forbids-rdsTarget", ad_ref, lambda d: d["adapter"].__setitem__("rdsTarget", {"host": "a.b.c", "port": 5432, "cidrs": ["10.0.0.0/16"]})),
            ("spg-missing-databaseStorage", ad_spg, lambda d: d["adapter"].pop("databaseStorage")),
            ("spg-missing-sealSecret", ad_spg, lambda d: d["adapter"].pop("sealSecret")),
            ("spg-missing-assertionKeysSecret", ad_spg, lambda d: d["adapter"].pop("assertionKeysSecret")),
            ("spg-missing-migrationSecret", ad_spg, lambda d: d["adapter"].pop("migrationSecret")),
            ("spg-unpaired-catalogBundle", ad_spg, lambda d: d["adapter"].pop("catalogSecret")),
            ("spg-catalogBundle-key-null", ad_spg, lambda d: d["adapter"]["catalogBundleConfigMap"].__setitem__("key", None)),
            ("spg-catalogBundle-key-traversal", ad_spg, lambda d: d["adapter"]["catalogBundleConfigMap"].__setitem__("key", "../evil.json")),
            ("spg-catalogBundle-key-empty", ad_spg, lambda d: d["adapter"]["catalogBundleConfigMap"].__setitem__("key", "")),
            ("spg-forbids-schema", ad_spg, lambda d: d["adapter"].__setitem__("schema", "legacy")),
            ("spg-forbids-rdsTarget", ad_spg, lambda d: d["adapter"].__setitem__("rdsTarget", {"host": "a.b.c", "port": 5432, "cidrs": ["10.0.0.0/16"]})),
            ("spg-databaseSecret-passwordKey-forbidden", ad_spg, lambda d: d["adapter"]["databaseSecret"].__setitem__("passwordKey", "password")),
            ("spg-migrationSecret-missing-passwordKey", ad_spg, lambda d: d["adapter"]["migrationSecret"].pop("passwordKey")),
            ("spg-databaseSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["databaseSecret"].__setitem__("name", "records-db")),
            ("spg-databaseTlsSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["databaseTlsSecret"].__setitem__("name", "pg-cert")),
            ("spg-sealSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["sealSecret"].__setitem__("name", "records-seal")),
            ("spg-assertionKeysSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["assertionKeysSecret"].__setitem__("name", "records-keys")),
            ("spg-migrationSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["migrationSecret"].__setitem__("name", "db-mig")),
            ("spg-catalogSecret-bad-suffix", ad_spg, lambda d: d["adapter"]["catalogSecret"].__setitem__("name", "records-cat")),
            ("spg-dotdot-key-traversal", ad_spg, lambda d: d["adapter"]["schemaBundleConfigMap"].__setitem__("key", "..data")),
            ("extra-caller-stream-ns", ad_spg, lambda d: d["adapter"]["extraCallers"][0].__setitem__("namespace", "stream-versand")),
            ("extra-caller-default-ns", ad_spg, lambda d: d["adapter"]["extraCallers"][0].__setitem__("namespace", "default")),
            ("rds-wildcard-ipv4-cidr", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["0.0.0.0/0"])),
            ("rds-wildcard-ipv6-cidr", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["::/0"])),
            ("rds-public-split-0.0.0.0/1", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["0.0.0.0/1"])),
            ("rds-public-split-128.0.0.0/1", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["128.0.0.0/1"])),
            ("rds-public-8.8.8.8/32", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["8.8.8.8/32"])),
            ("rds-public-172.32.0.0/16", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["172.32.0.0/16"])),
            ("rds-public-100.128.0.0/10", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["100.128.0.0/10"])),
            ("rds-public-ipv6-2001:db8::/32", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("cidrs", ["2001:db8::/32"])),
            ("rds-non-5432-port", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("port", 5433)),
            ("rds-wildcard-host", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("host", "*.rds.example.net")),
            ("rds-ip-literal-host", ad_rds, lambda d: d["adapter"]["rdsTarget"].__setitem__("host", "10.77.1.5")),
            ("rds-forbids-passwordKey", ad_rds, lambda d: d["adapter"]["databaseSecret"].__setitem__("passwordKey", "password")),
            ("rds-hooks-enabled-missing-migrationSecret", ad_rds, lambda d: d["adapter"].__setitem__("hooks", {"enabled": True})),
            ("rds-hooks-enabled-with-rolesPrebootstrapped-missing-migrationSecret", ad_rds, lambda d: d["adapter"].__setitem__("hooks", {"enabled": True, "rolesPrebootstrapped": True})),
            ("spg-hooks-rolesPrebootstrapped-non-bool", ad_spg, lambda d: d["adapter"]["hooks"].__setitem__("rolesPrebootstrapped", "yes")),
            (
                "rds-migrationSecret-forbids-passwordKey",
                valid_adapters["suedlicht-schema-pg-rds-hooks"],
                lambda d: d["adapter"]["migrationSecret"].__setitem__("passwordKey", "password"),
            ),
            ("rds-forbids-databaseStorage", ad_rds, lambda d: d["adapter"].__setitem__("databaseStorage", {"size": "10Gi"})),
            ("rds-forbids-databaseImage", ad_rds, lambda d: d["adapter"].__setitem__("databaseImage", ad_spg["adapter"]["databaseImage"])),
            ("gw-forbids-databaseSecret", ad_gw, lambda d: d["adapter"].__setitem__("databaseSecret", {"name": "s", "key": "url"})),
            ("gw-forbids-rdsTarget", ad_gw, lambda d: d["adapter"].__setitem__("rdsTarget", {"host": "a.b.c", "port": 5432, "cidrs": ["10.0.0.0/16"]})),
            ("gw-empty-env-forbidden", ad_gw, lambda d: d["adapter"].__setitem__("env", {})),
            ("gw-forbids-adapter-env-override", ad_gw, lambda d: d["adapter"]["env"].__setitem__("ADAPTER_LISTEN", "0.0.0.0:1")),
            ("gw-forbids-secret-env-name", ad_gw, lambda d: d["adapter"]["env"].__setitem__("API_SECRET", "nope")),
            ("gw-forbids-pg-env-name", ad_gw, lambda d: d["adapter"]["env"].__setitem__("PGPASSWORD", "nope")),
        ]
        for label, base_doc, mutate in bad_adapter_cases:
            with self.subTest(bad_adapter=label):
                doc = copy.deepcopy(base_doc)
                mutate(doc)
                errs = list(adapter_validator.iter_errors(doc))
                self.assertTrue(errs, f"expected adapter.schema.json to reject case `{label}`")

    def test_connect_section_boundaries_standalone_and_kernel(self) -> None:
        # Optional `installation.connect` works identically in standalone (`core` omitted) and kernel modes,
        # while existing fixtures omitting `connect` stay untouched and valid.
        for fixture_name in ("standalone", "nordwerk"):
            base_doc = load_yaml(FIXTURES_DIR / fixture_name / "installation.yaml")
            self.assertNotIn("connect", base_doc["installation"])

            with self.subTest(fixture=fixture_name, case="minimal-client-id"):
                valid_min = copy.deepcopy(base_doc)
                valid_min["installation"]["connect"] = {"clientId": "workspace-connect"}
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid_min)),
                    [],
                )

            with self.subTest(fixture=fixture_name, case="full-fields"):
                valid_full = copy.deepcopy(base_doc)
                domain = base_doc["installation"]["entry"]["domain"]
                valid_full["installation"]["connect"] = {
                    "clientId": "workspace-connect-01",
                    "hostname": f"portal.{domain}",
                    "entryPort": 8443,
                    "identityGroupUrlTemplate": "https://idp.example.org/groups/{factory}/{stream}?role={role}#g={group}",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Rules & Standards Catalog",
                            "url": "https://portal.example.org/catalog/",
                            "description": "Browse signed installation policies and version timelines.",
                            "category": "Governance",
                        },
                        {
                            "id": "ledger",
                            "label": "Ledger",
                            "url": "https://ledger.example.org:8443/overview",
                        },
                    ],
                }
                if fixture_name == "nordwerk":
                    valid_full["installation"]["connect"]["rightsFile"] = "enterprise/nordwerk.yaml"
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid_full)),
                    [],
                )

            with self.subTest(fixture=fixture_name, case="empty-components"):
                valid_empty_comp = copy.deepcopy(base_doc)
                valid_empty_comp["installation"]["connect"] = {
                    "clientId": "workspace-connect",
                    "components": [],
                }
                self.assertEqual(
                    list(self.validators["installation.schema.json"].iter_errors(valid_empty_comp)),
                    [],
                )

        sa_doc = load_yaml(FIXTURES_DIR / "standalone" / "installation.yaml")
        for label, bad_connect in (
            ("explicit-null", None),
            ("empty-object", {}),
            ("missing-client-id", {"hostname": "connect.streams.meridian.example.org"}),
            ("empty-client-id", {"clientId": ""}),
            ("client-id-with-space", {"clientId": "bad client"}),
            ("unknown-key", {"clientId": "workspace-connect", "extra": True}),
            ("client-secret-inline", {"clientId": "workspace-connect", "clientSecret": "nope"}),
            ("hostname-single-label", {"clientId": "workspace-connect", "hostname": "connect"}),
            ("hostname-uppercase", {"clientId": "workspace-connect", "hostname": "Connect.example.org"}),
            ("entry-port-zero", {"clientId": "workspace-connect", "entryPort": 0}),
            ("entry-port-65536", {"clientId": "workspace-connect", "entryPort": 65536}),
            ("entry-port-string", {"clientId": "workspace-connect", "entryPort": "443"}),
            ("rights-file-streams", {"clientId": "workspace-connect", "rightsFile": "streams/alpha.yaml"}),
            ("rights-file-traversal", {"clientId": "workspace-connect", "rightsFile": "enterprise/../secret.yaml"}),
            ("rights-file-uppercase", {"clientId": "workspace-connect", "rightsFile": "enterprise/Nordwerk.yaml"}),
            (
                "group-url-http",
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "http://idp.example.org/groups/{stream}",
                },
            ),
            (
                "group-url-javascript",
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "javascript:alert(1)",
                },
            ),
            (
                "group-url-userinfo",
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://user:pass@idp.example.org/groups/{stream}",
                },
            ),
            (
                "group-url-whitespace",
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://idp.example.org/groups/ {stream}",
                },
            ),
            (
                "group-url-single-quote",
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://idp.example.org/groups/'{stream}'",
                },
            ),
            (
                "components-null",
                {"clientId": "workspace-connect", "components": None},
            ),
            (
                "components-object",
                {"clientId": "workspace-connect", "components": {}},
            ),
            (
                "components-over-max-16",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": f"comp-{i}",
                            "label": f"Component {i}",
                            "url": f"https://comp-{i}.example.org/",
                        }
                        for i in range(17)
                    ],
                },
            ),
            (
                "component-empty-item",
                {"clientId": "workspace-connect", "components": [{}]},
            ),
            (
                "component-missing-url",
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog"}],
                },
            ),
            (
                "component-unknown-key",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/",
                            "extra": True,
                        }
                    ],
                },
            ),
            (
                "component-bad-id-uppercase",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "Catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-bad-id-starts-digit",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "1catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-label-leading-space",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": " Catalog",
                            "url": "https://catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-label-newline",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog\nLine2",
                            "url": "https://catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-description-too-long",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/",
                            "description": "a" * 161,
                        }
                    ],
                },
            ),
            (
                "component-category-too-long",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/",
                            "category": "a" * 33,
                        }
                    ],
                },
            ),
            (
                "component-url-http",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "http://catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-url-javascript",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "javascript:alert(1)",
                        }
                    ],
                },
            ),
            (
                "component-url-single-label-localhost",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://localhost/catalog",
                        }
                    ],
                },
            ),
            (
                "component-url-userinfo",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://user:pass@catalog.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-url-query",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/?a=1",
                        }
                    ],
                },
            ),
            (
                "component-url-fragment",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/#frag",
                        }
                    ],
                },
            ),
            (
                "component-url-single-quote",
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://catalog.example.org/'bad'",
                        }
                    ],
                },
            ),
        ):
            with self.subTest(bad_connect=label):
                mutated = copy.deepcopy(sa_doc)
                mutated["installation"]["connect"] = bad_connect
                errs = list(self.validators["installation.schema.json"].iter_errors(mutated))
                self.assertTrue(errs, f"expected rejection for installation.connect={label}")

    def test_board_item_and_installation_board_ws_cost_1(self) -> None:
        # Every valid fixture Stream carries `boardItem` (SPEC.md section 4.3, WS-COST-1).
        for stream_path in sorted(FIXTURES_DIR.glob("*/streams/*.yaml")):
            with self.subTest(stream=str(stream_path)):
                self.assertIsInstance(load_yaml(stream_path)["stream"].get("boardItem"), int)

        stream_doc = load_yaml(FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml")
        stream_validator = self.validators["stream.schema.json"]
        absent = copy.deepcopy(stream_doc)
        del absent["stream"]["boardItem"]
        # Optional in the schema: a base without it is admitted; `check` requires it on head (W43).
        self.assertEqual(list(stream_validator.iter_errors(absent)), [])
        for good in (1, 9007199254740991):
            doc = copy.deepcopy(stream_doc)
            doc["stream"]["boardItem"] = good
            self.assertEqual(list(stream_validator.iter_errors(doc)), [], good)
        for bad in (0, -1, "17", 1.5, None, 9007199254740992):
            with self.subTest(boardItem=bad):
                doc = copy.deepcopy(stream_doc)
                doc["stream"]["boardItem"] = bad
                self.assertTrue(list(stream_validator.iter_errors(doc)), f"accepted boardItem={bad!r}")

        inst_doc = load_yaml(FIXTURES_DIR / "standalone" / "installation.yaml")
        inst_validator = self.validators["installation.schema.json"]
        for good in (
            {},
            {"repo": "planung/tafel"},
            {"repo": "org_a/board.v2", "epicLabel": "typ/epos", "taskLabel": "Typ: Aufgabe"},
            # A leading dot is admitted, as for `git.declarationRepo` (SPEC.md section 4.2).
            {"repo": ".planung/.tafel"},
        ):
            doc = copy.deepcopy(inst_doc)
            doc["installation"]["board"] = good
            self.assertEqual(list(inst_validator.iter_errors(doc)), [], good)
        for label, bad in (
            ("null", None),
            ("unknown-key", {"owner": "planung"}),
            ("repo-one-segment", {"repo": "tafel"}),
            ("repo-three-segments", {"repo": "a/b/c"}),
            ("repo-dot-dot", {"repo": "../tafel"}),
            ("repo-dot", {"repo": "planung/."}),
            ("repo-segment-129-chars", {"repo": "planung/" + "t" * 129}),
            ("repo-url", {"repo": "https://git.example.org/planung/tafel"}),
            ("label-empty", {"epicLabel": ""}),
            ("label-leading-space", {"taskLabel": " kind/task"}),
            ("label-65-chars", {"taskLabel": "k" * 65}),
            ("label-non-string", {"epicLabel": 3}),
        ):
            with self.subTest(board=label):
                doc = copy.deepcopy(inst_doc)
                doc["installation"]["board"] = bad
                self.assertTrue(list(inst_validator.iter_errors(doc)), f"accepted board {label}")

    def test_budgets_schema_and_installation_budgets_ws_cost_6(self) -> None:
        # Optional `installation.budgets` switch works in both standalone and kernel modes.
        inst_validator = self.validators["installation.schema.json"]
        for fixture_name in ("standalone", "nordwerk"):
            base_doc = load_yaml(FIXTURES_DIR / fixture_name / "installation.yaml")
            self.assertNotIn("budgets", base_doc["installation"])
            for good in (
                {"required": False},
                {"required": True},
                {"required": True, "spendConfigMap": {}},
                {"required": True, "spendConfigMap": {"namespace": "kosten", "name": "workspace-epic-spend"}},
            ):
                doc = copy.deepcopy(base_doc)
                doc["installation"]["budgets"] = good
                self.assertEqual(list(inst_validator.iter_errors(doc)), [], (fixture_name, good))

        sa_doc = load_yaml(FIXTURES_DIR / "standalone" / "installation.yaml")
        for label, bad in (
            ("null", None),
            ("empty", {}),
            ("required-string", {"required": "true"}),
            ("unknown-key", {"required": True, "monthlyBudgetCents": 100}),
            ("spend-cm-null", {"required": True, "spendConfigMap": None}),
            ("spend-cm-unknown", {"required": True, "spendConfigMap": {"key": "mtd.json"}}),
            ("spend-cm-bad-ns", {"required": True, "spendConfigMap": {"namespace": "Bad_NS"}}),
            ("spend-cm-bad-name", {"required": True, "spendConfigMap": {"name": "Bad Name"}}),
        ):
            with self.subTest(bad_inst_budgets=label):
                doc = copy.deepcopy(sa_doc)
                doc["installation"]["budgets"] = bad
                self.assertTrue(list(inst_validator.iter_errors(doc)), f"accepted installation.budgets={label}")

        budgets_validator = self.validators["budgets.schema.json"]
        valid_min = {
            "schema": "workspaces/v1",
            "budgets": {
                "singleWriter": "declarations",
                "monthReset": "utc-calendar-month",
                "carryOver": False,
                "currency": "USD",
                "epics": [
                    {
                        "boardItem": 17,
                        "allocationKey": "ALLOC-2026-001",
                        "monthlyBudgetCents": 50000,
                    }
                ],
            },
        }
        self.assertEqual(list(budgets_validator.iter_errors(valid_min)), [])

        valid_full = {
            "schema": "workspaces/v1",
            "budgets": {
                "singleWriter": "enterprise",
                "monthReset": "utc-calendar-month",
                "carryOver": False,
                "currency": "EUR",
                "thresholds": {"warnPercent": 75, "suspendPercent": 100},
                "sourceDigest": "sha256:" + "a" * 64,
                "epics": [
                    {
                        "boardItem": 42,
                        "boardRepo": "org_a/board.v2",
                        "allocationKey": "K-100.200",
                        "monthlyBudgetCents": 120000,
                        "currency": "EUR",
                        "raiseApproval": {
                            "requestedBy": "acct:req-01",
                            "approvedBy": "acct:app-02",
                            "approvedAt": "2026-11-26",
                            "reason": "Expanded workload scope for Q4 release",
                        },
                    }
                ],
                "allocations": [
                    {
                        "allocationKey": "K-100.200",
                        "monthlyBudgetCents": 200000,
                        "currency": "EUR",
                    }
                ],
            },
        }
        self.assertEqual(list(budgets_validator.iter_errors(valid_full)), [])

        invalid_cases: list[tuple[str, Any]] = [
            ("wrong-schema", lambda d: d.__setitem__("schema", "workspaces/v2")),
            ("extra-root", lambda d: d.__setitem__("extra", 1)),
            ("bad-single-writer", lambda d: d["budgets"].__setitem__("singleWriter", "controller")),
            ("bad-month-reset", lambda d: d["budgets"].__setitem__("monthReset", "rolling-30d")),
            ("carry-over-true", lambda d: d["budgets"].__setitem__("carryOver", True)),
            ("bad-currency", lambda d: d["budgets"].__setitem__("currency", "GBP")),
            ("warn-0", lambda d: d["budgets"].__setitem__("thresholds", {"warnPercent": 0})),
            ("warn-100", lambda d: d["budgets"].__setitem__("thresholds", {"warnPercent": 100})),
            ("suspend-1", lambda d: d["budgets"].__setitem__("thresholds", {"suspendPercent": 1})),
            ("suspend-101", lambda d: d["budgets"].__setitem__("thresholds", {"suspendPercent": 101})),
            ("bad-digest", lambda d: d["budgets"].__setitem__("sourceDigest", "sha256:short")),
            ("zero-budget", lambda d: d["budgets"]["epics"][0].__setitem__("monthlyBudgetCents", 0)),
            ("float-budget", lambda d: d["budgets"]["epics"][0].__setitem__("monthlyBudgetCents", 10.5)),
            ("empty-allocation-key", lambda d: d["budgets"]["epics"][0].__setitem__("allocationKey", "")),
            ("padded-allocation-key", lambda d: d["budgets"]["epics"][0].__setitem__("allocationKey", " A-1 ")),
            ("board-item-0", lambda d: d["budgets"]["epics"][0].__setitem__("boardItem", 0)),
            ("unknown-epic-key", lambda d: d["budgets"]["epics"][0].__setitem__("pspElement", "X")),
            ("short-reason", lambda d: d["budgets"]["epics"][0].__setitem__(
                "raiseApproval",
                {"requestedBy": "u1", "approvedBy": "u2", "approvedAt": "2026-11-26", "reason": "ok"},
            )),
            ("bad-date", lambda d: d["budgets"]["epics"][0].__setitem__(
                "raiseApproval",
                {"requestedBy": "u1", "approvedBy": "u2", "approvedAt": "2026/11/26", "reason": "valid reason"},
            )),
            ("space-in-account", lambda d: d["budgets"]["epics"][0].__setitem__(
                "raiseApproval",
                {"requestedBy": "Jane Doe", "approvedBy": "u2", "approvedAt": "2026-11-26", "reason": "valid reason"},
            )),
        ]
        for label, mutate in invalid_cases:
            with self.subTest(bad_budgets=label):
                doc = copy.deepcopy(valid_min)
                mutate(doc)
                self.assertTrue(list(budgets_validator.iter_errors(doc)), f"accepted budgets case {label}")

    def test_phase3_schedulers_internal_gateway_and_push_broker_schemas(self) -> None:
        inst_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "installation.schema.json"))
        stream_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "stream.schema.json"))
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )

        # Positive: installation.core.schedulers[], core.schedulerRuntime, and core.gateway.internal*
        inst_ok = copy.deepcopy(inst_doc)
        reg = inst_ok["installation"]["registry"]["url"].rstrip("/")
        reg_host_path = reg.removeprefix("oci://").removeprefix("https://")
        inst_ok["installation"]["core"]["schedulerRuntime"] = {
            "schedulerChart": f"oci://{reg_host_path}/charts/scheduler:0.1.0@sha256:" + "a" * 64,
            "spiffeHelperImage": f"{reg_host_path}/spiffe-helper:0.10.2@sha256:" + "b" * 64,
            "podSecurityVersion": "v1.35",
            "nodeSelector": {"node-role.nordwerk.example.org/pool": "core"},
        }
        inst_ok["installation"]["core"]["schedulers"] = [
            {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "bindings": ["leistungsanfrage-bestand"],
                "startCapabilities": ["fristen-pruefen"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            }
        ]
        inst_ok["installation"]["core"]["gateway"].update(
            {
                "internalGatewayName": "model-gateway-internal",
                "internalPort": 9443,
                "internalMaxRequestBytes": 8388608,
                "internalAccessLogCollector": "http://otel-collector.obs-sys.svc.cluster.local:4321/v1/logs",
            }
        )
        self.assertEqual(list(inst_validator.iter_errors(inst_ok)), [])

        # Negative: missing schedulerRuntime, >32 dataClasses, buffer > 8 MiB, empty bindings, privileged adapter port < 1024, unknown field.
        for label, mutate in (
            ("missing-scheduler-runtime", lambda d: d["installation"]["core"].pop("schedulerRuntime")),
            ("too-many-data-classes", lambda d: d["installation"].__setitem__("dataClasses", [f"cls-{i}" for i in range(33)])),
            ("buffer-over-8mib", lambda d: d["installation"]["core"]["gateway"].__setitem__("internalMaxRequestBytes", 8388609)),
            ("buffer-zero", lambda d: d["installation"]["core"]["gateway"].__setitem__("internalMaxRequestBytes", 0)),
            ("empty-bindings", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("bindings", [])),
            ("empty-caps", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("startCapabilities", [])),
            ("adapter-port-80", lambda d: d["installation"]["core"]["schedulers"][0]["adapters"][0].__setitem__("port", 80)),
            ("unknown-scheduler-key", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("extra", 1)),
        ):
            with self.subTest(bad_inst=label):
                bad = copy.deepcopy(inst_ok)
                mutate(bad)
                self.assertTrue(list(inst_validator.iter_errors(bad)), f"accepted invalid case {label}")

        # Positive: stream.pushBroker zero-egress sandboxed profile
        pb_ok = copy.deepcopy(stream_doc)
        pb_ok["stream"].update(
            {
                "name": "dokument-leser",
                "runtime": "sandboxed",
                "pool": "own",
                "usesKernel": False,
                "modelTokensPerDay": 0,
                "offers": [],
                "reaches": [],
                "pushBroker": {
                    "zeroEgress": True,
                    "ingressPort": 8443,
                    "allowedCallerNamespace": "adapter-doc-broker",
                    "allowedCallerPodSelector": {"app.kubernetes.io/name": "binding-adapter"},
                    "allowedCallerSpiffeIds": ["spiffe://nordwerk.example.org/adapter/doc-broker"],
                },
            }
        )
        self.assertEqual(list(stream_validator.iter_errors(pb_ok)), [])

        # Negative: zeroEgress=false, stream-* caller namespace, reserved Cilium/K8s selector keys, empty spiffeIds, unknown key
        for label, mutate in (
            ("zero-egress-false", lambda d: d["stream"]["pushBroker"].__setitem__("zeroEgress", False)),
            ("stream-caller-ns", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerNamespace", "stream-foo")),
            ("reserved-k8s-ns-key", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerPodSelector", {"io.kubernetes.pod.namespace": "evil"})),
            ("reserved-cilium-key", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerPodSelector", {"io.cilium.k8s.policy.cluster": "evil"})),
            ("empty-spiffe-ids", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerSpiffeIds", [])),
            ("unknown-pb-key", lambda d: d["stream"]["pushBroker"].__setitem__("extra", True)),
        ):
            with self.subTest(bad_pb=label):
                bad = copy.deepcopy(pb_ok)
                mutate(bad)
                self.assertTrue(list(stream_validator.iter_errors(bad)), f"accepted invalid case {label}")

        # Positive & negative: schemas/scheduler.schema.json (schedulers/<name>/scheduler.yaml)
        sched_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "scheduler.schema.json"))
        sched_ok = {
            "schema": "workspaces/v1",
            "scheduler": {
                "name": "schedule-ticker",
                "image": f"{reg_host_path}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "replicas": 1,
                "runAsUser": 65532,
                "intervalSeconds": 60,
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                },
            },
        }
        self.assertEqual(list(sched_validator.iter_errors(sched_ok)), [])
        # Exact upper boundaries (1000000000m / 1000000 / 1000000.000 CPU; 1024Gi / 1048576Mi / 1073741824Ki) are admitted.
        for ok_label, mutate in (
            ("cpu-max-milli", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000000m")),
            ("cpu-max-whole", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000")),
            ("cpu-max-dec", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000.000")),
            ("mem-1024Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1024Gi")),
            ("mem-1048576Mi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1048576Mi")),
            ("mem-1073741824Ki", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1073741824Ki")),
        ):
            with self.subTest(ok_sched_qty=ok_label):
                ok_doc = copy.deepcopy(sched_ok)
                mutate(ok_doc)
                self.assertEqual(list(sched_validator.iter_errors(ok_doc)), [], f"rejected valid boundary {ok_label}")

        for label, mutate in (
            ("unpinned-image", lambda d: d["scheduler"].__setitem__("image", f"{reg_host_path}/scheduler-runner:1.0.0")),
            ("replicas-3", lambda d: d["scheduler"].__setitem__("replicas", 3)),
            ("uid-0", lambda d: d["scheduler"].__setitem__("runAsUser", 0)),
            ("interval-1", lambda d: d["scheduler"].__setitem__("intervalSeconds", 1)),
            ("unknown-key", lambda d: d["scheduler"].__setitem__("extra", 1)),
            ("view-object-types-forbidden-in-scheduler-yaml", lambda d: d["scheduler"].__setitem__("viewObjectTypes", ["ex:Contract"])),
            ("cpu-1000000001m", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000001m")),
            ("cpu-1000000.001", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000.001")),
            ("mem-1025Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1025Gi")),
            ("mem-2000Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "2000Gi")),
            ("mem-huge-Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "99999999999999999999Gi")),
            ("mem-1048577Mi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1048577Mi")),
            ("mem-1073741825Ki", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "1073741825Ki")),
            ("mem-4Ei", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "4Ei")),
            ("eph-2000Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("ephemeralStorage", "2000Gi")),
        ):
            with self.subTest(bad_sched_file=label):
                bad = copy.deepcopy(sched_ok)
                mutate(bad)
                self.assertTrue(list(sched_validator.iter_errors(bad)), f"accepted invalid scheduler.yaml case {label}")

        # charts/scheduler/values.schema.json parity: replicas <= 2 and exact CPU/byte ceilings.
        sched_chart_validator = Ecma262Draft202012Validator(
            load_json(REPO_ROOT / "charts" / "scheduler" / "values.schema.json")
        )
        chart_ok = {
            "installation": {},
            "scheduler": {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "image": f"{reg_host_path}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "spiffeHelperImage": f"{reg_host_path}/spiffe-helper:0.10.2@sha256:" + "b" * 64,
                "podSecurityVersion": "v1.35",
                "replicas": 2,
                "viewObjectTypes": ["ex:Contract", "ex:Asset"],
                "adapters": [],
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "1000000000m", "memory": "1024Gi", "ephemeralStorage": "1048576Mi"},
                },
            },
        }
        self.assertEqual(list(sched_chart_validator.iter_errors(chart_ok)), [])
        for label, mutate in (
            ("chart-replicas-3", lambda d: d["scheduler"].__setitem__("replicas", 3)),
            ("chart-view-object-types-bad", lambda d: d["scheduler"].__setitem__("viewObjectTypes", ["Contract"])),
            ("chart-view-object-types-dup", lambda d: d["scheduler"].__setitem__("viewObjectTypes", ["ex:A", "ex:A"])),
            ("chart-view-object-types-17", lambda d: d["scheduler"].__setitem__("viewObjectTypes", [f"ex:T{i:02d}" for i in range(17)])),
            ("chart-cpu-1000000001m", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("cpu", "1000000001m")),
            ("chart-mem-2000Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "2000Gi")),
            ("chart-mem-huge-Gi", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("memory", "99999999999999999999Gi")),
            ("chart-eph-1073741825Ki", lambda d: d["scheduler"]["resources"]["limits"].__setitem__("ephemeralStorage", "1073741825Ki")),
        ):
            with self.subTest(bad_sched_chart_schema=label):
                bad = copy.deepcopy(chart_ok)
                mutate(bad)
                self.assertTrue(list(sched_chart_validator.iter_errors(bad)), f"charts/scheduler schema accepted {label}")

        # Scheduler runtime wiring extensions (readBindings, projectCapabilities, viewObjectTypes,
        # schedulesBundleConfigMap, schedulesBundleJson, and durable PostgreSQL database wiring) across all three schemas.
        inst_rw = copy.deepcopy(inst_ok)
        inst_rw["installation"]["core"]["schedulers"][0]["readBindings"] = ["state-read-a", "state-read-b"]
        inst_rw["installation"]["core"]["schedulers"][0]["projectCapabilities"] = ["cap-alpha", "cap-beta"]
        inst_rw["installation"]["core"]["schedulers"][0]["viewObjectTypes"] = ["ex:Contract", "ex:Asset_1"]
        self.assertEqual(list(inst_validator.iter_errors(inst_rw)), [])
        inst_rw_empty = copy.deepcopy(inst_ok)
        inst_rw_empty["installation"]["core"]["schedulers"][0]["readBindings"] = []
        inst_rw_empty["installation"]["core"]["schedulers"][0]["projectCapabilities"] = []
        inst_rw_empty["installation"]["core"]["schedulers"][0]["viewObjectTypes"] = []
        self.assertEqual(list(inst_validator.iter_errors(inst_rw_empty)), [])
        for label, mutate in (
            ("read-bindings-null", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("readBindings", None)),
            ("read-bindings-dup", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("readBindings", ["b1", "b1"])),
            ("read-bindings-upper", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("readBindings", ["Bad"])),
            ("read-bindings-17", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("readBindings", [f"r-{i}" for i in range(17)])),
            ("project-caps-null", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("projectCapabilities", None)),
            ("project-caps-dup", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("projectCapabilities", ["c1", "c1"])),
            ("project-caps-invalid", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("projectCapabilities", ["bad_cap"])),
            ("project-caps-17", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("projectCapabilities", [f"p-{i}" for i in range(17)])),
            ("view-object-types-null", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", None)),
            ("view-object-types-dup", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", ["ex:Contract", "ex:Contract"])),
            ("view-object-types-no-colon", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", ["Contract"])),
            ("view-object-types-space", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", ["ex:Bad Type"])),
            ("view-object-types-17", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", [f"ex:T{i:02d}" for i in range(17)])),
            ("view-object-types-97chars", lambda d: d["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", ["ex:" + ("A" * 94)])),
        ):
            with self.subTest(bad_inst_sched_wiring=label):
                bad = copy.deepcopy(inst_rw)
                mutate(bad)
                self.assertTrue(list(inst_validator.iter_errors(bad)), f"installation schema accepted {label}")

        sched_ext_ok = copy.deepcopy(sched_ok)
        sched_ext_ok["scheduler"]["schedulesBundleConfigMap"] = {
            "name": "ticker-schedules-bundle",
            "key": "schedules.json",
        }
        sched_ext_ok["scheduler"]["database"] = {
            "secret": {"name": "ticker-state-pg-db", "key": "dsn"},
            "caConfigMap": {"name": "ticker-pg-ca", "key": "ca.crt"},
            "target": {
                "host": "scheduler-pg.internal.example.invalid",
                "port": 5432,
                "cidrs": ["10.42.0.0/24", "fd00:1234::/48"],
            },
        }
        self.assertEqual(list(sched_validator.iter_errors(sched_ext_ok)), [])

        sched_incl_ok = copy.deepcopy(sched_ok)
        sched_incl_ok["scheduler"]["database"] = {
            "secret": {"name": "ticker-state-pg-db", "key": "dsn"},
            "target": {
                "service": "ops-db/scheduler-pg",
                "port": 5432,
                "podSelector": {"app.kubernetes.io/name": "scheduler-pg"},
            },
        }
        self.assertEqual(list(sched_validator.iter_errors(sched_incl_ok)), [])

        for label, base_doc, mutate in (
            ("bundle-cm-reserved-config", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("name", "scheduler-config")),
            ("bundle-cm-reserved-helper", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("name", "scheduler-spiffe-helper")),
            ("bundle-cm-reserved-kube-ca", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("name", "kube-root-ca.crt")),
            ("bundle-cm-dot-key", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("key", ".")),
            ("bundle-cm-dotdot-key", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("key", "..data")),
            ("bundle-cm-slash-key", sched_ext_ok, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("key", "a/b")),
            ("db-plaintext-dsn", sched_ext_ok, lambda d: d["scheduler"]["database"].__setitem__("dsn", "postgres://u:p@h/db")),
            ("db-secret-missing-suffix", sched_ext_ok, lambda d: d["scheduler"]["database"]["secret"].__setitem__("name", "ticker-secret")),
            ("db-secret-bare-suffix", sched_ext_ok, lambda d: d["scheduler"]["database"]["secret"].__setitem__("name", "-pg-db")),
            ("db-ca-reserved", sched_ext_ok, lambda d: d["scheduler"]["database"]["caConfigMap"].__setitem__("name", "scheduler-config")),
            ("db-ext-public-cidr", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("cidrs", ["8.8.8.0/24"])),
            ("db-ext-catchall-cidr", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("cidrs", ["0.0.0.0/0"])),
            ("db-ext-ip-host", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("host", "10.42.0.5")),
            ("db-ext-wildcard-host", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("host", "*.internal.example.invalid")),
            ("db-ext-priv-port", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("port", 543)),
            ("db-ext-too-many-cidrs", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("cidrs", [f"10.42.{i}.0/24" for i in range(9)])),
            ("db-target-mixed", sched_ext_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "ops-db/pg")),
            ("db-target-empty", sched_ext_ok, lambda d: d["scheduler"]["database"].__setitem__("target", {})),
            ("db-incl-stream-ns", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "stream-alpha/pg")),
            ("db-incl-adapter-ns", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "adapter-pg/pg")),
            ("db-incl-scheduler-ns", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "scheduler-a/pg")),
            ("db-incl-kube-ns", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "kube-system/pg")),
            ("db-incl-default-ns", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "default/pg")),
            ("db-incl-reserved-k8s-sel", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("podSelector", {"io.kubernetes.pod.namespace": "ops-db"})),
            ("db-incl-reserved-cilium-sel", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("podSelector", {"io.cilium.k8s.policy.cluster": "default"})),
            ("db-incl-empty-sel", sched_incl_ok, lambda d: d["scheduler"]["database"]["target"].__setitem__("podSelector", {})),
        ):
            with self.subTest(bad_sched_db_schema=label):
                bad = copy.deepcopy(base_doc)
                mutate(bad)
                self.assertTrue(list(sched_validator.iter_errors(bad)), f"scheduler.schema.json accepted {label}")

        chart_rw_ok = copy.deepcopy(chart_ok)
        chart_rw_ok["scheduler"]["readBindings"] = ["rb-a"]
        chart_rw_ok["scheduler"]["projectCapabilities"] = ["pc-a"]
        chart_rw_ok["scheduler"]["schedulesBundleConfigMap"] = {"name": "bundle-cm", "key": "schedules.json"}
        chart_rw_ok["scheduler"]["database"] = copy.deepcopy(sched_ext_ok["scheduler"]["database"])
        self.assertEqual(list(sched_chart_validator.iter_errors(chart_rw_ok)), [])
        chart_inline_ok = copy.deepcopy(chart_ok)
        chart_inline_ok["scheduler"]["schedulesBundleJson"] = '{"schedules":[]}'
        self.assertEqual(list(sched_chart_validator.iter_errors(chart_inline_ok)), [])
        chart_both_bad = copy.deepcopy(chart_rw_ok)
        chart_both_bad["scheduler"]["schedulesBundleJson"] = '{"schedules":[]}'
        self.assertTrue(
            list(sched_chart_validator.iter_errors(chart_both_bad)),
            "charts/scheduler schema must reject simultaneous schedulesBundleConfigMap and schedulesBundleJson",
        )

        # schemas/adapter.schema.json & charts/adapter/values.schema.json forbid scheduler-* namespaces and
        # case-insensitive /stream, /adapter, /scheduler SPIFFE paths in extraCallers while admitting /scheduler-ops!
        adapter_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "adapter.schema.json"))
        base_ad_extra = {
            "schema": "workspaces/v1",
            "adapter": {
                "name": "schema-pg-adapter",
                "lifecycle": "disabled",
                "kind": "reference-pg",
                "image": f"{reg_host_path}/adapter:1.0.0@sha256:" + "a" * 64,
                "port": 8443,
                "replicas": 1,
                "resources": {
                    "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                    "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
                },
                "schema": "state_schema",
                "databaseImage": f"{reg_host_path}/postgres:17.11@sha256:" + "b" * 64,
                "databaseTarget": {"service": "adapter-schema-pg-adapter/postgres", "port": 5432},
                "databaseSecret": {"name": "adapter-db", "key": "dsn", "passwordKey": "password"},
                "databaseTlsSecret": {"name": "adapter-db-tls"},
                "databaseCaConfigMap": {"name": "adapter-db-ca", "key": "ca.pem"},
                "extraCallers": [
                    {
                        "namespace": "host-ops",
                        "podSelector": {"app.kubernetes.io/name": "ops-worker"},
                        "spiffeId": "spiffe://trust.nordwerk.example.org/scheduler-ops/worker",
                    }
                ],
            },
        }
        self.assertEqual(
            list(adapter_validator.iter_errors(base_ad_extra)),
            [],
            "valid sibling /scheduler-ops SPIFFE path must be admitted",
        )
        for bad_label, mut in (
            ("scheduler-ns", lambda ec: ec.__setitem__("namespace", "scheduler-schedule-ticker")),
            ("spiffe-scheduler-root", lambda ec: ec.__setitem__("spiffeId", "spiffe://trust.nordwerk.example.org/scheduler")),
            ("spiffe-scheduler-mixed", lambda ec: ec.__setitem__("spiffeId", "spiffe://trust.nordwerk.example.org/ScHeDuLeR/ticker")),
            ("spiffe-stream-mixed", lambda ec: ec.__setitem__("spiffeId", "spiffe://trust.nordwerk.example.org/StReAm/foo")),
            ("spiffe-adapter-mixed", lambda ec: ec.__setitem__("spiffeId", "spiffe://trust.nordwerk.example.org/AdApTeR/foo")),
        ):
            with self.subTest(bad_adapter_extra_caller_schema=bad_label):
                bad_doc = copy.deepcopy(base_ad_extra)
                mut(bad_doc["adapter"]["extraCallers"][0])
                self.assertTrue(
                    list(adapter_validator.iter_errors(bad_doc)),
                    f"schemas/adapter.schema.json must reject {bad_label}",
                )

    def test_ux1a_mcp_and_isolated_confirmation_origin_schemas(self) -> None:
        inst_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "installation.schema.json"))
        stream_validator = Ecma262Draft202012Validator(load_json(SCHEMAS_DIR / "stream.schema.json"))
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )

        # Positive: installation.identity.mcpExchangeSubject with installation.core present.
        inst_ok = copy.deepcopy(inst_doc)
        inst_ok["installation"]["identity"]["mcpExchangeSubject"] = "system:serviceaccount:mcp-gw:mcp-exchange"
        self.assertEqual(list(inst_validator.iter_errors(inst_ok)), [])

        # Negative: installation.identity.mcpExchangeSubject invalid SA / kube-system / without installation.core.
        for label, mutate in (
            ("bad-sa-format", lambda d: d["installation"]["identity"].__setitem__("mcpExchangeSubject", "not-a-sa")),
            ("kube-system-sa", lambda d: d["installation"]["identity"].__setitem__("mcpExchangeSubject", "system:serviceaccount:kube-system:mcp")),
            ("without-core", lambda d: d["installation"].pop("core")),
        ):
            with self.subTest(bad_inst_mcp=label):
                bad = copy.deepcopy(inst_ok)
                mutate(bad)
                self.assertTrue(list(inst_validator.iter_errors(bad)), f"accepted invalid installation mcpExchangeSubject case {label}")

        # Positive: stream.mcp + isolatedConfirmationOrigin + applicationRoles + managedClient + cloudConnectors.
        mcp_ok = copy.deepcopy(stream_doc)
        mcp_ok["stream"].update(
            {
                "applicationRoles": ["admin", "operator"],
                "applications": [
                    {
                        "namespace": "ui-app",
                        "service": "ui-http",
                        "port": 8080,
                        "path": "/",
                    }
                ],
                "isolatedConfirmationOrigin": True,
                "mcp": {
                    "namespace": "mcp-gw",
                    "service": "mcp-server",
                    "port": 8443,
                    "allowedScopes": ["nexus:mcp:read", "nexus:mcp:draft", "nexus:upload"],
                    "managedClient": {
                        "enabled": True,
                        "subjectDn": "CN=managed-desktop.example.org,O=Nordwerk",
                        "redirectUris": ["http://127.0.0.1/callback", "https://desktop.nordwerk.example.org/cb"],
                    },
                    "cloudConnectors": [
                        {
                            "vendor": "partner-ai",
                            "redirectUris": ["https://connector.partner.example.org/oauth/callback"],
                        }
                    ],
                },
            }
        )
        self.assertEqual(list(stream_validator.iter_errors(mcp_ok)), [])

        # Positive: non-loopback https://localhost.example.org/cb is allowed on cloudConnectors.
        localhost_subdomain_ok = copy.deepcopy(mcp_ok)
        localhost_subdomain_ok["stream"]["mcp"]["cloudConnectors"][0]["redirectUris"] = [
            "https://localhost.example.org/oauth/cb"
        ]
        self.assertEqual(list(stream_validator.iter_errors(localhost_subdomain_ok)), [])

        # Positive: minimal stream.mcp (only namespace, service, port, allowedScopes) without applications.
        mcp_min = copy.deepcopy(stream_doc)
        mcp_min["stream"].update(
            {
                "applicationRoles": ["reader"],
                "mcp": {
                    "namespace": "mcp-gw",
                    "service": "mcp-server",
                    "port": 8443,
                    "allowedScopes": ["nexus:mcp:read"],
                },
            }
        )
        self.assertEqual(list(stream_validator.iter_errors(mcp_min)), [])

        # Negative matrix for stream.mcp and stream.isolatedConfirmationOrigin.
        for label, mutate in (
            ("isolated-without-apps", lambda d: (d["stream"].pop("applications"), d["stream"].pop("mcp"))),
            ("isolated-subpath-app", lambda d: d["stream"]["applications"][0].__setitem__("path", "/ui/")),
            ("isolated-two-apps", lambda d: d["stream"]["applications"].append(
                {"namespace": "other-ns", "service": "other-svc", "port": 9090, "path": "/other/"}
            )),
            ("kernel-apps-mcp-without-isolated", lambda d: (
                d["stream"].__setitem__("usesKernel", True),
                d["stream"].__setitem__("isolatedConfirmationOrigin", False),
            )),
            ("app-service-mcp-ingress-reserved", lambda d: d["stream"]["applications"][0].__setitem__("service", "mcp-ingress")),
            ("mcp-service-mcp-ingress-reserved", lambda d: d["stream"]["mcp"].__setitem__("service", "mcp-ingress")),
            ("mcp-without-app-roles", lambda d: d["stream"].pop("applicationRoles")),
            ("mcp-empty-scopes", lambda d: d["stream"]["mcp"].__setitem__("allowedScopes", [])),
            ("mcp-unknown-scope", lambda d: d["stream"]["mcp"].__setitem__("allowedScopes", ["nexus:mcp:write"])),
            ("mcp-duplicate-scope", lambda d: d["stream"]["mcp"].__setitem__("allowedScopes", ["nexus:mcp:read", "nexus:mcp:read"])),
            ("mcp-kube-system-ns", lambda d: d["stream"]["mcp"].__setitem__("namespace", "kube-system")),
            ("mcp-port-0", lambda d: d["stream"]["mcp"].__setitem__("port", 0)),
            ("mcp-port-65536", lambda d: d["stream"]["mcp"].__setitem__("port", 65536)),
            ("mcp-unknown-key", lambda d: d["stream"]["mcp"].__setitem__("extra", True)),
            ("managed-disabled-false", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("enabled", False)),
            ("managed-missing-subjectdn", lambda d: d["stream"]["mcp"]["managedClient"].pop("subjectDn")),
            ("managed-empty-subjectdn", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("subjectDn", "")),
            ("managed-whitespace-subjectdn", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("subjectDn", "   ")),
            ("managed-ctrl-subjectdn", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("subjectDn", "CN=bad\nO=x")),
            ("managed-http-non-loopback", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("redirectUris", ["http://evil.example.org/cb"])),
            ("managed-wildcard-redirect", lambda d: d["stream"]["mcp"]["managedClient"].__setitem__("redirectUris", ["https://desktop.nordwerk.example.org/*"])),
            ("cloud-vendor-too-long", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("vendor", "a" * 21)),
            ("cloud-vendor-uppercase", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("vendor", "Partner")),
            ("cloud-http-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["http://partner.example.org/cb"])),
            ("cloud-http-loopback-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["http://127.0.0.1/callback"])),
            ("cloud-https-localhost-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://localhost/cb"])),
            ("cloud-https-sub-localhost-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://app.localhost:8443/cb"])),
            ("cloud-https-127-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://127.0.0.1/cb"])),
            ("cloud-https-127-8-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://127.0.1.2:8443/cb"])),
            ("cloud-https-127-1-shorthand", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://127.1/cb"])),
            ("cloud-https-127-0-1-shorthand", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://127.0.1/cb"])),
            ("cloud-https-octal-loopback", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://0177.0.0.1/cb"])),
            ("cloud-https-decimal-loopback", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://2130706433/cb"])),
            ("cloud-https-hex-loopback", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://0x7f000001/cb"])),
            ("cloud-https-unspecified-0000", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://0.0.0.0/cb"])),
            ("cloud-https-unspecified-0", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://0/cb"])),
            ("cloud-https-ipv6-loopback-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://[::1]/cb"])),
            ("cloud-wildcard-redirect", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", ["https://partner.example.org/*"])),
            ("cloud-empty-redirects", lambda d: d["stream"]["mcp"]["cloudConnectors"][0].__setitem__("redirectUris", [])),
            ("cloud-empty-connectors", lambda d: d["stream"]["mcp"].__setitem__("cloudConnectors", [])),
            ("cloud-too-many-connectors", lambda d: d["stream"]["mcp"].__setitem__(
                "cloudConnectors",
                [{"vendor": f"v{i}", "redirectUris": [f"https://v{i}.example.org/cb"]} for i in range(9)],
            )),
            ("mcp-with-push-broker", lambda d: d["stream"].__setitem__(
                "pushBroker",
                {
                    "zeroEgress": True,
                    "ingressPort": 8443,
                    "allowedCallerNamespace": "adapter-doc",
                    "allowedCallerPodSelector": {"app": "a"},
                    "allowedCallerSpiffeIds": ["spiffe://nordwerk.example.org/adapter/doc"],
                },
            )),
        ):
            with self.subTest(bad_stream_mcp=label):
                bad = copy.deepcopy(mcp_ok)
                mutate(bad)
                self.assertTrue(list(stream_validator.iter_errors(bad)), f"accepted invalid stream.mcp case {label}")

    def test_ws_ux3a_stream_terminal_schema_contract_and_exclusions(self) -> None:
        stream_validator = self.validators["stream.schema.json"]
        base_doc = load_yaml(FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml")

        # 1. Valid minimal stream.terminal without stream.applications / stream.applicationRoles.
        term_min = copy.deepcopy(base_doc)
        term_min["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }
        self.assertEqual(list(stream_validator.iter_errors(term_min)), [])

        # 2. Valid full stream.terminal alongside applications + explicit edge bounds (warmPoolSize: 0, false flags,
        #    200-char path within 256-char cap, and 32 roles at maxItems boundary).
        term_full = copy.deepcopy(base_doc)
        term_full["stream"].update(
            {
                "applicationRoles": ["planung", "dev", "ops"],
                "applications": [
                    {
                        "namespace": "lager",
                        "service": "lager-ui",
                        "port": 8081,
                        "path": "/",
                    }
                ],
                "terminal": {
                    "namespace": "terminal-wb",
                    "service": "terminal-broker",
                    "port": 7681,
                    "path": "/workbench/",
                    "roles": ["dev", "ops"],
                    "maxSessionsPerUser": 8,
                    "maxTotalSessions": 64,
                    "warmPoolSize": 0,
                    "idleTimeoutMinutes": 1440,
                    "allowNativeAttach": False,
                    "cockpitSplitPane": False,
                },
            }
        )
        self.assertEqual(list(stream_validator.iter_errors(term_full)), [])

        term_edge_caps = copy.deepcopy(term_min)
        term_edge_caps["stream"]["terminal"]["path"] = "/" + ("a" * 198) + "/"
        term_edge_caps["stream"]["terminal"]["roles"] = [f"r{i:02d}" for i in range(32)]
        self.assertEqual(len(term_edge_caps["stream"]["terminal"]["path"]), 200)
        self.assertEqual(list(stream_validator.iter_errors(term_edge_caps)), [])

        # 3. Valid tight equal bounds (1 / 1 / 1 / 5).
        term_tight = copy.deepcopy(term_min)
        term_tight["stream"]["terminal"].update(
            {
                "maxSessionsPerUser": 1,
                "maxTotalSessions": 1,
                "warmPoolSize": 1,
                "idleTimeoutMinutes": 5,
            }
        )
        self.assertEqual(list(stream_validator.iter_errors(term_tight)), [])

        # 4. Fail-closed negative matrix (exclusions, bounds, defaults-aware cross-bounds, reserved names, unknown keys).
        for label, base, mutate in (
            (
                "forbidden-with-isolated-origin",
                term_full,
                lambda d: d["stream"].__setitem__("isolatedConfirmationOrigin", True),
            ),
            (
                "forbidden-with-push-broker",
                term_min,
                lambda d: d["stream"].update(
                    {
                        "runtime": "sandboxed",
                        "usesKernel": False,
                        "modelTokensPerDay": 0,
                        "offers": [],
                        "reaches": [],
                        "pushBroker": {
                            "zeroEgress": True,
                            "ingressPort": 8443,
                            "allowedCallerNamespace": "adapter-doc",
                            "allowedCallerPodSelector": {"app": "a"},
                            "allowedCallerSpiffeIds": ["spiffe://nordwerk.example.org/adapter/doc"],
                        },
                    }
                ),
            ),
            ("missing-namespace", term_min, lambda d: d["stream"]["terminal"].pop("namespace")),
            ("missing-service", term_min, lambda d: d["stream"]["terminal"].pop("service")),
            ("missing-port", term_min, lambda d: d["stream"]["terminal"].pop("port")),
            ("missing-roles", term_min, lambda d: d["stream"]["terminal"].pop("roles")),
            ("kube-system-ns", term_min, lambda d: d["stream"]["terminal"].__setitem__("namespace", "kube-system")),
            ("mcp-ingress-svc", term_min, lambda d: d["stream"]["terminal"].__setitem__("service", "mcp-ingress")),
            ("svc-too-long", term_min, lambda d: d["stream"]["terminal"].__setitem__("service", "a" * 60)),
            ("port-zero", term_min, lambda d: d["stream"]["terminal"].__setitem__("port", 0)),
            ("port-overflow", term_min, lambda d: d["stream"]["terminal"].__setitem__("port", 65536)),
            ("path-oauth2", term_min, lambda d: d["stream"]["terminal"].__setitem__("path", "/oauth2/term/")),
            ("path-no-trailing-slash", term_min, lambda d: d["stream"]["terminal"].__setitem__("path", "/terminal")),
            ("path-dot-segment", term_min, lambda d: d["stream"]["terminal"].__setitem__("path", "/../")),
            ("path-over-256", term_min, lambda d: d["stream"]["terminal"].__setitem__("path", "/" + ("a" * 255) + "/")),
            ("empty-roles", term_min, lambda d: d["stream"]["terminal"].__setitem__("roles", [])),
            ("roles-over-32", term_min, lambda d: d["stream"]["terminal"].__setitem__("roles", [f"r{i:02d}" for i in range(33)])),
            ("duplicate-roles", term_min, lambda d: d["stream"]["terminal"].__setitem__("roles", ["dev", "dev"])),
            ("invalid-role-label", term_min, lambda d: d["stream"]["terminal"].__setitem__("roles", ["Dev_1"])),
            ("per-user-zero", term_min, lambda d: d["stream"]["terminal"].__setitem__("maxSessionsPerUser", 0)),
            ("per-user-nine", term_min, lambda d: d["stream"]["terminal"].__setitem__("maxSessionsPerUser", 9)),
            ("total-zero", term_min, lambda d: d["stream"]["terminal"].__setitem__("maxTotalSessions", 0)),
            ("total-65", term_min, lambda d: d["stream"]["terminal"].__setitem__("maxTotalSessions", 65)),
            ("warm-neg", term_min, lambda d: d["stream"]["terminal"].__setitem__("warmPoolSize", -1)),
            ("warm-9", term_min, lambda d: d["stream"]["terminal"].__setitem__("warmPoolSize", 9)),
            ("idle-4", term_min, lambda d: d["stream"]["terminal"].__setitem__("idleTimeoutMinutes", 4)),
            ("idle-1441", term_min, lambda d: d["stream"]["terminal"].__setitem__("idleTimeoutMinutes", 1441)),
            (
                "total-below-per-user-explicit",
                term_min,
                lambda d: d["stream"]["terminal"].update({"maxSessionsPerUser": 6, "maxTotalSessions": 4}),
            ),
            (
                "total-below-default-per-user",
                term_min,
                lambda d: d["stream"]["terminal"].update({"maxTotalSessions": 2, "warmPoolSize": 1}),
            ),
            (
                "warm-exceeds-total-explicit",
                term_min,
                lambda d: d["stream"]["terminal"].update({"maxSessionsPerUser": 2, "maxTotalSessions": 3, "warmPoolSize": 5}),
            ),
            (
                "default-warm-exceeds-total",
                term_min,
                lambda d: d["stream"]["terminal"].update({"maxSessionsPerUser": 2, "maxTotalSessions": 2}),
            ),
            ("non-bool-native-attach", term_min, lambda d: d["stream"]["terminal"].__setitem__("allowNativeAttach", "yes")),
            ("non-bool-split-pane", term_min, lambda d: d["stream"]["terminal"].__setitem__("cockpitSplitPane", 1)),
            ("unknown-key", term_min, lambda d: d["stream"]["terminal"].__setitem__("extra", True)),
        ):
            with self.subTest(bad_stream_terminal=label):
                bad = copy.deepcopy(base)
                mutate(bad)
                self.assertTrue(
                    list(stream_validator.iter_errors(bad)),
                    f"accepted invalid stream.terminal case {label}",
                )

    def test_ws_ux4a_stream_terminal_desktop_schema_contract(self) -> None:
        stream_validator = self.validators["stream.schema.json"]
        base_doc = load_yaml(FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml")
        base_doc["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }

        # 1. Valid desktop variants: defaults {}, disabled, minimal enabled, full persistent-per-user,
        #    and boundary workVolume sizes across Gi/Mi/G.
        for label, desktop_cfg in (
            ("empty-defaults", {}),
            ("disabled", {"enabled": False}),
            ("enabled-defaults", {"enabled": True}),
            (
                "full-persistent",
                {
                    "enabled": True,
                    "path": "/desk/",
                    "codexMode": "tab",
                    "storageMode": "browser-cache",
                    "routingJudge": "gateway-systemone",
                    "workVolume": {"mode": "persistent-per-user", "size": "20Gi"},
                },
            ),
            ("ephemeral-explicit", {"enabled": True, "workVolume": {"mode": "ephemeral"}}),
            ("size-1Gi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1Gi"}}),
            ("size-1.5Gi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1.5Gi"}}),
            ("size-100Gi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "100Gi"}}),
            ("size-100.0Gi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "100.0Gi"}}),
            ("size-1024Mi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1024Mi"}}),
            ("size-102400Mi", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "102400Mi"}}),
            ("size-2G", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "2G"}}),
            ("size-107G", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "107G"}}),
        ):
            with self.subTest(valid_desktop=label):
                doc = copy.deepcopy(base_doc)
                doc["stream"]["terminal"]["desktop"] = desktop_cfg
                self.assertEqual(list(stream_validator.iter_errors(doc)), [], label)

        # 2. Fail-closed negative matrix for stream.terminal.desktop.
        for label, mutate in (
            ("desktop-null", lambda s: s["terminal"].__setitem__("desktop", None)),
            ("enabled-non-bool", lambda s: s["terminal"].__setitem__("desktop", {"enabled": "true"})),
            ("path-root-slash", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/"})),
            (
                "terminal-path-root-with-desktop",
                lambda s: s["terminal"].update({"path": "/", "desktop": {"enabled": True}}),
            ),
            ("path-oauth2", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/oauth2/desk/"})),
            ("path-no-trailing-slash", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/desktop"})),
            ("path-dot-segment", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/../"})),
            ("path-well-known", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/.well-known/"})),
            (
                "path-over-256",
                lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "path": "/" + ("d" * 255) + "/"}),
            ),
            ("bad-codexMode", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "codexMode": "host"})),
            ("bad-storageMode", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "storageMode": "local"})),
            (
                "bad-routingJudge",
                lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "routingJudge": "custom"}),
            ),
            ("workVolume-empty", lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "workVolume": {}})),
            (
                "workVolume-bad-mode",
                lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "workVolume": {"mode": "shared"}}),
            ),
            (
                "persistent-missing-size",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user"}}
                ),
            ),
            (
                "ephemeral-with-size",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "ephemeral", "size": "10Gi"}}
                ),
            ),
            (
                "size-below-1Gi-Mi",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1023Mi"}}
                ),
            ),
            (
                "size-below-1Gi-512Mi",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "512Mi"}}
                ),
            ),
            (
                "size-below-1Gi-1G",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1G"}}
                ),
            ),
            (
                "size-zero-Gi",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "0Gi"}}
                ),
            ),
            (
                "size-above-100Gi",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "101Gi"}}
                ),
            ),
            (
                "size-above-100Gi-frac",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "100.1Gi"}}
                ),
            ),
            (
                "size-above-100Gi-Mi",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "102401Mi"}}
                ),
            ),
            (
                "size-above-100Gi-G",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "108G"}}
                ),
            ),
            (
                "size-1Ti",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "1Ti"}}
                ),
            ),
            (
                "size-invalid-unit",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "persistent-per-user", "size": "10GB"}}
                ),
            ),
            (
                "workVolume-unknown-key",
                lambda s: s["terminal"].__setitem__(
                    "desktop", {"enabled": True, "workVolume": {"mode": "ephemeral", "extra": True}}
                ),
            ),
            (
                "desktop-unknown-key",
                lambda s: s["terminal"].__setitem__("desktop", {"enabled": True, "extra": True}),
            ),
        ):
            with self.subTest(bad_desktop=label):
                bad = copy.deepcopy(base_doc)
                mutate(bad["stream"])
                self.assertTrue(
                    list(stream_validator.iter_errors(bad)),
                    f"accepted invalid stream.terminal.desktop case {label}",
                )

    def test_core_host_services_positive_and_negative_matrices(self) -> None:
        """Optional installation.core.hostServices[] (SPEC.md §§4.2, 5.2, 5.7): positive & negative
        matrices across two disjoint vocabularies (W7), preserving zero drift when omitted/empty."""
        inst_validator = self.validators["installation.schema.json"]

        # Omitted and empty arrays remain valid across disjoint vocabularies.
        for vocab in ("nordwerk", "suedlicht"):
            base_doc = load_yaml(FIXTURES_DIR / vocab / "installation.yaml")
            self.assertNotIn("hostServices", base_doc["installation"]["core"])
            self.assertEqual(list(inst_validator.iter_errors(base_doc)), [])

            empty_doc = copy.deepcopy(base_doc)
            empty_doc["installation"]["core"]["hostServices"] = []
            self.assertEqual(list(inst_validator.iter_errors(empty_doc)), [])

            full_doc = copy.deepcopy(base_doc)
            full_doc["installation"]["core"]["hostServices"] = [
                {
                    "alias": "catalog-api",
                    "service": "platform-mod/catalog-svc",
                    "port": 8443,
                    "podLabels": {"app.kubernetes.io/name": "catalog-svc"},
                },
                {
                    "alias": "policy-engine",
                    "service": "mod-policy/policy-api",
                    "port": 443,
                    "podLabels": {"app": "policy-api", "tier": "backend"},
                    "streams": ["alpha", "beta"],
                    "workloadNamespace": "apps",
                    "audience": "mod-policy-api",
                },
            ]
            self.assertEqual(list(inst_validator.iter_errors(full_doc)), [])

        # Boundary: 16 entries allowed, 17 refused.
        nw = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        sixteen = [
            {
                "alias": f"svc-{i}",
                "service": f"mod-{i}/api-{i}",
                "port": 8080 + i,
                "podLabels": {"app": f"api-{i}"},
            }
            for i in range(16)
        ]
        doc16 = copy.deepcopy(nw)
        doc16["installation"]["core"]["hostServices"] = sixteen
        self.assertEqual(list(inst_validator.iter_errors(doc16)), [])

        doc17 = copy.deepcopy(nw)
        doc17["installation"]["core"]["hostServices"] = sixteen + [
            {
                "alias": "svc-16",
                "service": "mod-16/api-16",
                "port": 8096,
                "podLabels": {"app": "api-16"},
            }
        ]
        self.assertTrue(list(inst_validator.iter_errors(doc17)))

        # Negative matrix covering every field constraint.
        valid_entry = {
            "alias": "catalog-api",
            "service": "platform-mod/catalog-svc",
            "port": 8443,
            "podLabels": {"app": "catalog-svc"},
            "streams": ["alpha"],
            "workloadNamespace": "apps",
            "audience": "mod-catalog-api",
        }
        bad_cases: list[tuple[str, Any]] = [
            ("explicit-null", lambda c: c.__setitem__("hostServices", None)),
            ("not-array", lambda c: c.__setitem__("hostServices", {})),
            ("unknown-key", lambda c: c.__setitem__("hostServices", [{**valid_entry, "extra": 1}])),
            ("missing-alias", lambda c: c.__setitem__("hostServices", [{k: v for k, v in valid_entry.items() if k != "alias"}])),
            ("missing-service", lambda c: c.__setitem__("hostServices", [{k: v for k, v in valid_entry.items() if k != "service"}])),
            ("missing-port", lambda c: c.__setitem__("hostServices", [{k: v for k, v in valid_entry.items() if k != "port"}])),
            ("missing-podLabels", lambda c: c.__setitem__("hostServices", [{k: v for k, v in valid_entry.items() if k != "podLabels"}])),
            ("alias-reserved-gateway", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "gateway"}])),
            ("alias-reserved-telemetry", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "telemetry"}])),
            ("alias-reserved-kernel", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "kernel"}])),
            ("alias-leading-digit", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "1svc"}])),
            ("alias-uppercase", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "Catalog"}])),
            ("alias-33-chars", lambda c: c.__setitem__("hostServices", [{**valid_entry, "alias": "a" * 33}])),
            ("service-no-slash", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "catalog-svc"}])),
            ("service-leading-digit-name", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "platform-mod/1catalog"}])),
            ("service-default", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "default/kubernetes"}])),
            ("service-kube-system", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "kube-system/kube-dns"}])),
            ("service-kube-public", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "kube-public/svc"}])),
            ("service-kube-node-lease", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "kube-node-lease/svc"}])),
            ("service-stream-prefix", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "stream-alpha/app-ui"}])),
            ("service-adapter-prefix", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "adapter-erp/proxy"}])),
            ("service-scheduler-prefix", lambda c: c.__setitem__("hostServices", [{**valid_entry, "service": "scheduler-main/worker"}])),
            ("port-zero", lambda c: c.__setitem__("hostServices", [{**valid_entry, "port": 0}])),
            ("port-65536", lambda c: c.__setitem__("hostServices", [{**valid_entry, "port": 65536}])),
            ("port-string", lambda c: c.__setitem__("hostServices", [{**valid_entry, "port": "8443"}])),
            ("podLabels-empty", lambda c: c.__setitem__("hostServices", [{**valid_entry, "podLabels": {}}])),
            ("streams-empty", lambda c: c.__setitem__("hostServices", [{**valid_entry, "streams": []}])),
            ("streams-duplicate", lambda c: c.__setitem__("hostServices", [{**valid_entry, "streams": ["alpha", "alpha"]}])),
            ("streams-invalid-name", lambda c: c.__setitem__("hostServices", [{**valid_entry, "streams": ["1bad"]}])),
            ("workloadNamespace-uppercase", lambda c: c.__setitem__("hostServices", [{**valid_entry, "workloadNamespace": "Apps"}])),
            ("workloadNamespace-empty", lambda c: c.__setitem__("hostServices", [{**valid_entry, "workloadNamespace": ""}])),
            ("audience-empty", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": ""}])),
            ("audience-space", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "mod api"}])),
            ("audience-257-chars", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "a" * 257}])),
            ("audience-stream-prefix", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "stream-alpha"}])),
            ("audience-forgejo", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "forgejo"}])),
            ("audience-kc-account", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "account"}])),
            ("audience-kc-account-console", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "account-console"}])),
            ("audience-kc-admin-cli", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "admin-cli"}])),
            ("audience-kc-broker", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "broker"}])),
            ("audience-kc-realm-management", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "realm-management"}])),
            ("audience-kc-security-admin-console", lambda c: c.__setitem__("hostServices", [{**valid_entry, "audience": "security-admin-console"}])),
        ]
        for label, mutate in bad_cases:
            with self.subTest(bad_host_service=label):
                bad = copy.deepcopy(nw)
                mutate(bad["installation"]["core"])
                self.assertTrue(
                    list(inst_validator.iter_errors(bad)),
                    f"accepted invalid installation.core.hostServices case {label}",
                )


if __name__ == "__main__":
    unittest.main()
