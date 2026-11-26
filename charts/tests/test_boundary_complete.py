#!/usr/bin/env python3
# Feature: WS3b
"""Offline M checks, schema validations, real vCluster chart renders, and planted-fault tests for complete boundary and vCluster values (W4, W6, W7, W8, W9-W11, W17-W20, W22, W28-W32, W37, W40, U13, U15, U17, U22, U23, A-05, A-09)."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any
import unittest
import urllib.request

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
INSTALLATION_CHART = REPO_ROOT / "charts" / "installation"
FIXTURES_DIR = REPO_ROOT / "fixtures"
SCHEMAS_DIR = REPO_ROOT / "charts" / "tests" / "schemas"
VCLUSTER_VALUES_SCHEMA_PATH = SCHEMAS_DIR / "vcluster-v0.38.0-values.schema.json"

TEST_BOUNDARY_PATH = REPO_ROOT / "charts" / "tests" / "test_boundary.py"
TEST_INSTALL_PATH = REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py"
TEST_SUPPLY_CHAIN_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"
HOST_CLUSTER_SERVER = "https://kubernetes.default.svc"
OIDC_MOUNT_PATH = "/etc/kubernetes/auth"
OIDC_CONFIG_FILE = "authentication-config.yaml"
OIDC_AUTH_ARG = f"--authentication-config={OIDC_MOUNT_PATH}/{OIDC_CONFIG_FILE}"
SCI_NOTATION_RE = re.compile(r"\b\d+(?:\.\d+)?[eE][+-]?\d+\b")

EXPECTED_CLAIM_VALIDATION_RULES: list[dict[str, str]] = [
    {
        "expression": "has(claims.exp) && has(claims.iat) && int(claims.exp) >= int(claims.iat) && int(claims.exp) - int(claims.iat) <= 900",
        "message": "OIDC token must carry exp and iat within the 15-minute maximum lifetime",
    },
    {
        "expression": "has(claims.sub) && type(claims.sub) == string && claims.sub.trim().size() > 0",
        "message": "OIDC token must carry a non-empty sub claim",
    },
    {
        "expression": "!has(claims.human) || claims.human == true",
        "message": "Non-human tokens are not permitted on a Stream virtual API server",
    },
]

EXPECTED_USER_VALIDATION_RULES: list[dict[str, str]] = [
    {
        "expression": "!user.username.startsWith('system:')",
        "message": "OIDC username must not use the reserved system: prefix",
    },
    {
        "expression": "!user.groups.exists(g, g.startsWith('system:'))",
        "message": "OIDC groups must not use the reserved system: prefix",
    },
]


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


BOUNDARY = _load_module("nexus_ws3b_boundary", TEST_BOUNDARY_PATH)
INSTALL = _load_module("nexus_ws3b_install", TEST_INSTALL_PATH)
SUPPLY_CHAIN = _load_module("nexus_ws3b_supply_chain", TEST_SUPPLY_CHAIN_PATH)
CHECK_RULES = _load_module("nexus_ws3b_check_rules", CHECK_RULES_PATH)

# Strict Draft 2020-12 schemas mirroring upstream Kubernetes, SPIRE, Karpenter, and WS3b gateway contracts.
AUTHENTICATION_CONFIG_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "jwt"],
    "properties": {
        "apiVersion": {"enum": ["apiserver.config.k8s.io/v1", "apiserver.config.k8s.io/v1beta1"]},
        "kind": {"const": "AuthenticationConfiguration"},
        "jwt": {
            "type": "array",
            "minItems": 1,
            "maxItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["issuer", "claimValidationRules", "claimMappings", "userValidationRules"],
                "properties": {
                    "issuer": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["url", "audiences"],
                        "properties": {
                            "url": {"type": "string", "pattern": "^https://"},
                            "audiences": {
                                "type": "array",
                                "minItems": 1,
                                "maxItems": 1,
                                "items": {"type": "string", "minLength": 1},
                            },
                            "certificateAuthority": {"type": "string", "minLength": 1},
                            "audienceMatchPolicy": {"type": "string"},
                        },
                    },
                    "claimValidationRules": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["expression", "message"],
                            "properties": {
                                "expression": {"type": "string", "minLength": 1},
                                "message": {"type": "string", "minLength": 1},
                            },
                        },
                    },
                    "claimMappings": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["username", "groups"],
                        "properties": {
                            "username": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["claim", "prefix"],
                                "properties": {
                                    "claim": {"type": "string", "minLength": 1},
                                    "prefix": {"type": "string"},
                                },
                            },
                            "groups": {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["claim", "prefix"],
                                "properties": {
                                    "claim": {"type": "string", "minLength": 1},
                                    "prefix": {"type": "string"},
                                },
                            },
                        },
                    },
                    "userValidationRules": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["expression", "message"],
                            "properties": {
                                "expression": {"type": "string", "minLength": 1},
                                "message": {"type": "string", "minLength": 1},
                            },
                        },
                    },
                },
            },
        },
    },
}

CLUSTER_SPIFFE_ID_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "spire.spiffe.io/v1alpha1"},
        "kind": {"const": "ClusterSPIFFEID"},
        "metadata": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "labels"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 63},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["spiffeIDTemplate", "namespaceSelector", "podSelector"],
            "properties": {
                "spiffeIDTemplate": {"type": "string", "pattern": "^spiffe://"},
                "namespaceSelector": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["matchLabels"],
                    "properties": {
                        "matchLabels": {
                            "type": "object",
                            "minProperties": 1,
                            "additionalProperties": {"type": "string"},
                        }
                    },
                },
                "podSelector": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["matchLabels"],
                    "properties": {
                        "matchLabels": {
                            "type": "object",
                            "minProperties": 1,
                            "additionalProperties": {"type": "string"},
                        }
                    },
                },
            },
        },
    },
}

GATEWAY_CRDS_DIR = REPO_ROOT / "deploy" / "throwaway-gateway" / "crds"


def _openapi_v3_to_jsonschema(node: Any) -> Any:
    """Converts Kubernetes CRD openAPIV3Schema into Draft 2020-12 JSON Schema."""
    if isinstance(node, list):
        return [_openapi_v3_to_jsonschema(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k in {
            "x-kubernetes-validations",
            "x-kubernetes-list-type",
            "x-kubernetes-list-map-keys",
            "x-kubernetes-map-type",
            "x-kubernetes-preserve-unknown-fields",
            "x-kubernetes-embedded-resource",
            "x-kubernetes-int-or-string",
            "nullable",
        }:
            continue
        out[k] = _openapi_v3_to_jsonschema(v)
    if node.get("x-kubernetes-int-or-string"):
        out.pop("type", None)
        out["type"] = ["integer", "string"]
    if node.get("nullable") and "type" in out:
        t = out["type"]
        out["type"] = (t + ["null"]) if isinstance(t, list) else [t, "null"]
    return out


def load_crd_validator(crd_filename: str, version_name: str) -> jsonschema.Draft202012Validator:
    crd_doc = yaml.safe_load((GATEWAY_CRDS_DIR / crd_filename).read_text(encoding="utf-8"))
    for ver in crd_doc["spec"]["versions"]:
        if ver["name"] == version_name:
            schema = _openapi_v3_to_jsonschema(ver["schema"]["openAPIV3Schema"])
            schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
            # Disallow unknown keys on rendered spec objects so misspelled CRD fields fail closed.
            def _close_objects(n: Any) -> None:
                if isinstance(n, dict):
                    if n.get("type") == "object" and "properties" in n and "additionalProperties" not in n:
                        n["additionalProperties"] = False
                    for val in n.values():
                        _close_objects(val)
                elif isinstance(n, list):
                    for val in n:
                        _close_objects(val)

            _close_objects(schema.get("properties", {}).get("spec", {}))
            jsonschema.Draft202012Validator.check_schema(schema)
            return jsonschema.Draft202012Validator(schema)
    raise AssertionError(f"version {version_name!r} not found in CRD {crd_filename}")


HTTPROUTE_CRD_VALIDATOR = load_crd_validator("gateway-api-httproutes.yaml", "v1")
AGENTGATEWAY_POLICY_CRD_VALIDATOR = load_crd_validator("agentgateway-agentgatewaypolicies.yaml", "v1alpha1")

KARPENTER_NODEPOOL_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "karpenter.sh/v1"},
        "kind": {"const": "NodePool"},
        "metadata": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "labels"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 63},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["limits", "template", "disruption"],
            "properties": {
                "limits": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["cpu", "memory"],
                    "properties": {
                        "cpu": {"type": "string", "minLength": 1},
                        "memory": {"type": "string", "minLength": 1},
                    },
                },
                "template": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["metadata", "spec"],
                    "properties": {
                        "metadata": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["labels"],
                            "properties": {
                                "labels": {
                                    "type": "object",
                                    "minProperties": 3,
                                    "additionalProperties": {"type": "string"},
                                }
                            },
                        },
                        "spec": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["nodeClassRef", "taints", "requirements", "expireAfter"],
                            "properties": {
                                "nodeClassRef": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["group", "kind", "name"],
                                    "properties": {
                                        "group": {"const": "karpenter.k8s.aws"},
                                        "kind": {"const": "EC2NodeClass"},
                                        "name": {"type": "string", "minLength": 1},
                                    },
                                },
                                "taints": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "required": ["key", "value", "effect"],
                                        "properties": {
                                            "key": {"type": "string", "minLength": 1},
                                            "value": {"type": "string", "minLength": 1},
                                            "effect": {"const": "NoSchedule"},
                                        },
                                    },
                                },
                                "requirements": {
                                    "type": "array",
                                    "minItems": 3,
                                    "items": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "required": ["key", "operator", "values"],
                                        "properties": {
                                            "key": {"type": "string", "minLength": 1},
                                            "operator": {
                                                "type": "string",
                                                "enum": ["In", "NotIn", "Exists", "DoesNotExist"],
                                            },
                                            "values": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        },
                                    },
                                },
                                "expireAfter": {"type": "string", "minLength": 1},
                            },
                        },
                    },
                },
                "disruption": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["consolidationPolicy", "consolidateAfter"],
                    "properties": {
                        "consolidationPolicy": {"const": "WhenEmpty"},
                        "consolidateAfter": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
    },
}

FLOWSCHEMA_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "flowcontrol.apiserver.k8s.io/v1"},
        "kind": {"const": "FlowSchema"},
        "metadata": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "labels"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 63},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["matchingPrecedence", "priorityLevelConfiguration", "distinguisherMethod", "rules"],
            "properties": {
                "matchingPrecedence": {"type": "integer", "minimum": 1, "maximum": 10000},
                "priorityLevelConfiguration": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "minLength": 1}},
                },
                "distinguisherMethod": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type"],
                    "properties": {"type": {"enum": ["ByUser", "ByNamespace"]}},
                },
                "rules": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["subjects", "resourceRules", "nonResourceRules"],
                        "properties": {
                            "subjects": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["kind", "serviceAccount"],
                                    "properties": {
                                        "kind": {"const": "ServiceAccount"},
                                        "serviceAccount": {
                                            "type": "object",
                                            "additionalProperties": False,
                                            "required": ["name", "namespace"],
                                            "properties": {
                                                "name": {"type": "string", "minLength": 1},
                                                "namespace": {"type": "string", "minLength": 1},
                                            },
                                        },
                                    },
                                },
                            },
                            "resourceRules": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["verbs", "apiGroups", "resources", "namespaces", "clusterScope"],
                                    "properties": {
                                        "verbs": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "apiGroups": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "resources": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "namespaces": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "clusterScope": {"type": "boolean"},
                                    },
                                },
                            },
                            "nonResourceRules": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["verbs", "nonResourceURLs"],
                                    "properties": {
                                        "verbs": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "nonResourceURLs": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
    },
}

AUTH_CONFIG_VALIDATOR = jsonschema.Draft202012Validator(AUTHENTICATION_CONFIG_SCHEMA)
SPIFFE_VALIDATOR = jsonschema.Draft202012Validator(CLUSTER_SPIFFE_ID_SCHEMA)
NODEPOOL_VALIDATOR = jsonschema.Draft202012Validator(KARPENTER_NODEPOOL_SCHEMA)
FLOWSCHEMA_VALIDATOR = jsonschema.Draft202012Validator(FLOWSCHEMA_SCHEMA)


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_verified_vcluster_archive(pins: dict[str, Any], tmp_dir: Path) -> Path | None:
    """Resolves the SHA-256-verified pinned vCluster archive without developer home-dir assumptions.

    Resolution order:
    1. Explicit `VCLUSTER_CHART_ARCHIVE` env var (fails closed if missing or digest mismatches).
    2. When `CI` or `NEXUS_FETCH_VCLUSTER_CHART=1` is set, fetches `upstreamArchiveUrl` into `tmp_dir`
       and verifies `archiveSha256` (fails closed rather than silently skipping in CI).
    3. Otherwise returns None for air-gapped local runs without network access.
    """
    chart_meta = pins["vclusterChart"]
    expected_sha = str(chart_meta["archiveSha256"])
    env_override = os.environ.get("VCLUSTER_CHART_ARCHIVE")
    if env_override:
        path = Path(env_override)
        if not path.is_file():
            raise AssertionError(f"VCLUSTER_CHART_ARCHIVE does not exist: {path}")
        actual = _sha256_file(path)
        if actual != expected_sha:
            raise AssertionError(f"VCLUSTER_CHART_ARCHIVE digest mismatch: expected {expected_sha}, got {actual}")
        return path

    in_ci = os.environ.get("CI", "").lower() in ("1", "true", "yes")
    force_fetch = os.environ.get("NEXUS_FETCH_VCLUSTER_CHART", "").lower() in ("1", "true", "yes")
    if not (in_ci or force_fetch):
        return None

    url = str(chart_meta["upstreamArchiveUrl"])
    dest = tmp_dir / f"vcluster-{chart_meta['version']}.tgz"
    with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - pinned https URL verified by SHA-256
        dest.write_bytes(resp.read())
    actual = _sha256_file(dest)
    if actual != expected_sha:
        dest.unlink(missing_ok=True)
        raise AssertionError(f"downloaded vCluster archive digest mismatch: expected {expected_sha}, got {actual}")
    return dest


def _api_group_from_version(api_version: str) -> str:
    return api_version.split("/", 1)[0] if "/" in api_version else ""


def _parse_cpu_milli(qty: str) -> int:
    s = str(qty).strip()
    if s.endswith("m"):
        return int(s[:-1])
    return round(float(s) * 1000)


def _expected_nodepool_limits(
    size_wl: dict[str, Any], is_sandboxed: bool, *, nested_virtualization: bool = False
) -> dict[str, str]:
    if is_sandboxed:
        cpu_floor_milli = 4000 if nested_virtualization else 96000
        mem_floor_gib = 16 if nested_virtualization else 192
    else:
        cpu_floor_milli = 4000
        mem_floor_gib = 8
    cpu_milli = max(_parse_cpu_milli(str(size_wl["cpu"])) * 2, cpu_floor_milli)
    cpu_str = str(cpu_milli // 1000) if cpu_milli % 1000 == 0 else f"{cpu_milli}m"

    mem_bytes = max(
        BOUNDARY._parse_byte_quantity(str(size_wl["memory"])) * 2,
        mem_floor_gib * 1024**3,
    )
    if mem_bytes % 1024**4 == 0:
        mem_str = f"{mem_bytes // 1024**4}Ti"
    elif mem_bytes % 1024**3 == 0:
        mem_str = f"{mem_bytes // 1024**3}Gi"
    elif mem_bytes % 1024**2 == 0:
        mem_str = f"{mem_bytes // 1024**2}Mi"
    elif mem_bytes % 1024 == 0:
        mem_str = f"{mem_bytes // 1024}Ki"
    else:
        mem_str = str(mem_bytes)
    return {"cpu": cpu_str, "memory": mem_str}


def _expected_auth_api_version(k8s_version: str) -> str:
    parts = [int(p) for p in k8s_version.split("-", 1)[0].split(".")[:2]]
    return "apiserver.config.k8s.io/v1" if tuple(parts) >= (1, 34) else "apiserver.config.k8s.io/v1beta1"


def _label_selector_matches(selector: dict[str, Any], labels: dict[str, str]) -> bool:
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr.get("key")
        op = expr.get("operator")
        vals = expr.get("values") or []
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _expected_source_repos(inst: dict[str, Any], stream: dict[str, Any]) -> list[str]:
    repos: list[str] = []
    delivery = stream.get("delivery")
    if isinstance(delivery, dict) and delivery.get("repo"):
        repos.append(str(delivery["repo"]))
    for src in inst["delivery"]["catalogSources"]:
        if src not in repos:
            repos.append(str(src))
    return repos


def audit_complete_boundary_objects(
    docs: list[dict[str, Any]],
    inst: dict[str, Any],
    stream: dict[str, Any],
    *,
    appproject_validator: jsonschema.Draft202012Validator,
    app_validator: jsonschema.Draft202012Validator,
) -> list[str]:
    """Audits every WS3b boundary object (OIDC auth, SPIFFE, delivery, gateway, NodePool, FlowSchema) and A-09 detach cleanup."""
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    lifecycle = stream["lifecycle"]
    detached = lifecycle == "detached"
    awake = lifecycle in ("active", "draining")
    delivery_ns = inst["delivery"]["namespace"]
    expected_server = f"https://{release}.{ns}.svc:443"
    core = inst.get("core")
    has_core = isinstance(core, dict)
    expected_spiffe = f"spiffe://{core['trustDomain']}/stream/{name}" if has_core else None
    ring = inst["rings"][str(stream["ring"])]

    by_kind_name: dict[tuple[str, str], dict[str, Any]] = {}
    for doc in docs:
        kind = str(doc.get("kind", ""))
        meta = doc.get("metadata", {}) or {}
        obj_name = str(meta.get("name", ""))
        if kind == "CustomResourceDefinition":
            violations.append(f"W8_CRD_DEFINED: {obj_name}")
        key = (kind, obj_name)
        if key in by_kind_name:
            violations.append(f"W6_DUPLICATE_OBJECT: duplicate {kind}/{obj_name}")
        by_kind_name[key] = doc

    # 1. OIDC structured AuthenticationConfiguration ConfigMap (A-05, D19, W15, ring-aware v1beta1/v1).
    oidc_cm = by_kind_name.get(("ConfigMap", f"{release}-oidc-auth"))
    if oidc_cm is None:
        violations.append(f"OIDC_CM_MISSING: ConfigMap/{release}-oidc-auth missing")
    else:
        if oidc_cm.get("metadata", {}).get("namespace") != ns:
            violations.append(f"OIDC_CM_NS: expected {ns!r}, found {oidc_cm.get('metadata', {}).get('namespace')!r}")
        raw_auth = (oidc_cm.get("data") or {}).get(OIDC_CONFIG_FILE)
        if not isinstance(raw_auth, str) or not raw_auth.strip():
            violations.append(f"OIDC_CONFIG_MISSING: missing data.{OIDC_CONFIG_FILE}")
        else:
            auth_cfg = yaml.safe_load(raw_auth)
            for err in AUTH_CONFIG_VALIDATOR.iter_errors(auth_cfg):
                violations.append(f"OIDC_SCHEMA_ERROR: {err.message}")
            if isinstance(auth_cfg, dict):
                expected_av = _expected_auth_api_version(str(ring["kubernetesVersion"]))
                if auth_cfg.get("apiVersion") != expected_av:
                    violations.append(
                        f"OIDC_API_VERSION_SKEW: ring k8s={ring['kubernetesVersion']!r} requires "
                        f"{expected_av!r}, found {auth_cfg.get('apiVersion')!r}"
                    )
            if isinstance(auth_cfg, dict) and auth_cfg.get("jwt"):
                jwt_cfg = auth_cfg["jwt"][0]
                issuer = jwt_cfg.get("issuer", {})
                if issuer.get("url") != inst["identity"]["issuer"]:
                    violations.append(
                        f"OIDC_ISSUER_MISMATCH: expected {inst['identity']['issuer']!r}, found {issuer.get('url')!r}"
                    )
                audiences = issuer.get("audiences", [])
                if audiences != [ns]:
                    violations.append(f"D19_OIDC_AUDIENCE: expected {[ns]!r}, found {audiences!r}")
                if has_core and core["kernelAudience"] in audiences:
                    violations.append("D19_KERNEL_AUDIENCE_REUSED: OIDC config must never accept core.kernelAudience")
                expected_ca = inst["identity"].get("certificateAuthority")
                if expected_ca is None:
                    if "certificateAuthority" in issuer:
                        violations.append(
                            "OIDC_CA_UNEXPECTED: issuer.certificateAuthority must be omitted when installation.identity.certificateAuthority is unset"
                        )
                else:
                    actual_ca = issuer.get("certificateAuthority")
                    if not isinstance(actual_ca, str) or actual_ca.strip() != expected_ca.strip():
                        violations.append(
                            f"OIDC_CA_MISMATCH: issuer.certificateAuthority did not match installation.identity.certificateAuthority"
                        )
                cm_map = jwt_cfg.get("claimMappings", {})
                if cm_map.get("username") != {"claim": "sub", "prefix": "oidc:"}:
                    violations.append(f"OIDC_USERNAME_MAPPING: unexpected {cm_map.get('username')!r}")
                if cm_map.get("groups") != {"claim": inst["identity"]["groupClaim"], "prefix": ""}:
                    violations.append(f"OIDC_GROUPS_MAPPING: unexpected {cm_map.get('groups')!r}")
                if jwt_cfg.get("claimValidationRules") != EXPECTED_CLAIM_VALIDATION_RULES:
                    violations.append(
                        f"OIDC_CLAIM_RULES_MISMATCH: expected exact {EXPECTED_CLAIM_VALIDATION_RULES!r}, "
                        f"found {jwt_cfg.get('claimValidationRules')!r}"
                    )
                if jwt_cfg.get("userValidationRules") != EXPECTED_USER_VALIDATION_RULES:
                    violations.append(
                        f"OIDC_USER_RULES_MISMATCH: expected exact {EXPECTED_USER_VALIDATION_RULES!r}, "
                        f"found {jwt_cfg.get('userValidationRules')!r}"
                    )

    # 2. SPIFFE ClusterSPIFFEID (W17, U23, A-09, #137 exact 2-segment spiffe://<td>/stream/<name>).
    spiffe_objs = [d for d in docs if d.get("kind") == "ClusterSPIFFEID"]
    if detached or not has_core:
        if spiffe_objs:
            code = "A09_DETACHED_LEAK_SPIFFE" if detached else "STANDALONE_LEAK_SPIFFE"
            violations.append(f"{code}: ClusterSPIFFEID must be omitted when detached or standalone")
    else:
        if len(spiffe_objs) != 1:
            violations.append(f"W17_SPIFFE_COUNT: expected 1 ClusterSPIFFEID, found {len(spiffe_objs)}")
        else:
            sp = spiffe_objs[0]
            for err in SPIFFE_VALIDATOR.iter_errors(sp):
                violations.append(f"W17_SPIFFE_SCHEMA: {err.message}")
            if sp.get("metadata", {}).get("name") != f"workspace-stream-{name}":
                violations.append(f"W17_SPIFFE_NAME: unexpected {sp.get('metadata', {}).get('name')!r}")
            if sp.get("metadata", {}).get("namespace") is not None:
                violations.append("W17_SPIFFE_NAMESPACED: ClusterSPIFFEID must be cluster-scoped")
            spec = sp.get("spec", {})
            spiffe_tpl = spec.get("spiffeIDTemplate")
            if spiffe_tpl != expected_spiffe:
                violations.append(
                    f"W17_SPIFFE_TEMPLATE: expected {expected_spiffe!r}, found {spiffe_tpl!r}"
                )
            elif "*" in spiffe_tpl or "{{" in spiffe_tpl or spiffe_tpl[len("spiffe://") :].split("/") != [
                core["trustDomain"],
                "stream",
                name,
            ]:
                violations.append(
                    f"W17_SPIFFE_SEGMENT_RULE: expected exact 2-segment spiffe://<td>/stream/<name> with zero wildcards, found {spiffe_tpl!r}"
                )
            if spec.get("namespaceSelector") != {"matchLabels": {"kubernetes.io/metadata.name": ns}}:
                violations.append(f"W17_SPIFFE_NS_SELECTOR: {spec.get('namespaceSelector')!r}")
            pod_sel = spec.get("podSelector", {})
            if pod_sel != {"matchLabels": {"vcluster.loft.sh/managed-by": release}}:
                violations.append(f"W17_SPIFFE_POD_SELECTOR: expected exact managed-by={release}, found {pod_sel!r}")
            synced_labels = {"vcluster.loft.sh/managed-by": release, "vcluster.loft.sh/namespace": "app"}
            cp_labels = {"app": "vcluster", "release": release, f"{prefix}/task": "betrieb"}
            coredns_labels = {
                "app.kubernetes.io/name": "coredns",
                "app.kubernetes.io/instance": release,
                f"{prefix}/task": "betrieb",
            }
            snap_labels = {"app.kubernetes.io/name": "control-plane-snapshot", "app.kubernetes.io/instance": release}
            if not _label_selector_matches(pod_sel, synced_labels):
                violations.append("W17_SPIFFE_NO_SYNCED_MATCH")
            for role_name, non_synced in (
                ("control-plane", cp_labels),
                ("coredns", coredns_labels),
                ("snapshot", snap_labels),
            ):
                if _label_selector_matches(pod_sel, non_synced):
                    violations.append(f"W17_SPIFFE_MATCHES_{role_name.upper()}: non-synced pod must never receive Stream SVID")

    # 3. Delivery AppProject + non-cascading root Application (W19, W37, U17, A-09).
    app_projects = [d for d in docs if d.get("kind") == "AppProject"]
    root_apps = [d for d in docs if d.get("kind") == "Application"]
    if detached:
        if app_projects:
            violations.append("A09_DETACHED_LEAK_APPPROJECT: AppProject must be omitted when detached")
        if root_apps:
            violations.append("A09_DETACHED_LEAK_APPLICATION: root Application must be omitted when detached")
    else:
        if len(app_projects) != 1:
            violations.append(f"W19_APPPROJECT_COUNT: expected 1 AppProject, found {len(app_projects)}")
        else:
            ap = app_projects[0]
            for err in appproject_validator.iter_errors(ap):
                violations.append(f"W19_APPPROJECT_CRD_ERROR: {err.message}")
            if ap.get("metadata", {}).get("name") != ns:
                violations.append(f"W19_APPPROJECT_NAME: expected {ns!r}, found {ap.get('metadata', {}).get('name')!r}")
            if ap.get("metadata", {}).get("namespace") != delivery_ns:
                violations.append(
                    f"W19_APPPROJECT_NS: expected {delivery_ns!r}, found {ap.get('metadata', {}).get('namespace')!r}"
                )
            ap_spec = ap.get("spec", {})
            if ap_spec.get("sourceNamespaces") != [delivery_ns]:
                violations.append(
                    f"W19_APPPROJECT_SOURCE_NS: expected {[delivery_ns]!r}, found {ap_spec.get('sourceNamespaces')!r}"
                )
            repos = ap_spec.get("sourceRepos", [])
            for repo in repos:
                if "*" in str(repo):
                    violations.append(f"W19_APPPROJECT_WILDCARD_REPO: {repo!r}")
            expected_repos = _expected_source_repos(inst, stream)
            if repos != expected_repos:
                violations.append(f"W19_APPPROJECT_REPOS: expected {expected_repos!r}, found {repos!r}")
            dests = ap_spec.get("destinations", [])
            expected_dests = [{"server": expected_server, "namespace": "*"}]
            if dests != expected_dests:
                violations.append(f"W19_APPPROJECT_DESTS: expected {expected_dests!r}, found {dests!r}")
            for dst in dests:
                if dst.get("server") in (HOST_CLUSTER_SERVER, "*"):
                    violations.append(f"W19_APPPROJECT_HOST_DEST_FORBIDDEN: {dst!r}")
            if ap_spec.get("roles"):
                violations.append(f"W19_APPPROJECT_ROLES_FORBIDDEN: {ap_spec.get('roles')!r}")

        has_delivery = bool(stream.get("delivery"))
        if awake and has_delivery:
            if len(root_apps) != 1:
                violations.append(f"W19_ROOT_APP_COUNT: expected 1 Application, found {len(root_apps)}")
            else:
                ra = root_apps[0]
                for err in app_validator.iter_errors(ra):
                    violations.append(f"W19_ROOT_APP_CRD_ERROR: {err.message}")
                ra_meta = ra.get("metadata", {})
                if ra_meta.get("name") != f"stream-{name}-root":
                    violations.append(f"W19_ROOT_APP_NAME: {ra_meta.get('name')!r}")
                if ra_meta.get("namespace") != delivery_ns:
                    violations.append(f"W19_ROOT_APP_NS: {ra_meta.get('namespace')!r}")
                finalizers = ra_meta.get("finalizers")
                if finalizers:
                    if CASCADING_FINALIZER in finalizers:
                        violations.append(f"W37_ROOT_APP_CASCADING_FINALIZER: {finalizers!r}")
                    else:
                        violations.append(f"W37_ROOT_APP_UNEXPECTED_FINALIZER: {finalizers!r}")
                ra_spec = ra.get("spec", {})
                if ra_spec.get("project") != ns:
                    violations.append(f"W19_ROOT_APP_PROJECT: expected {ns!r}, found {ra_spec.get('project')!r}")
                deliv = stream["delivery"]
                expected_source = {
                    "repoURL": deliv["repo"],
                    "path": deliv["path"],
                    "targetRevision": deliv["revision"],
                }
                if ra_spec.get("source") != expected_source:
                    violations.append(
                        f"W19_ROOT_APP_SOURCE: expected {expected_source!r}, found {ra_spec.get('source')!r}"
                    )
                if ra_spec.get("destination") != {"server": expected_server, "namespace": "default"}:
                    violations.append(f"W19_ROOT_APP_DEST: {ra_spec.get('destination')!r}")
                if ra_spec.get("destination", {}).get("server") == HOST_CLUSTER_SERVER:
                    violations.append("W19_ROOT_APP_HOST_DEST_FORBIDDEN")
                auto = ra_spec.get("syncPolicy", {}).get("automated", {})
                if auto.get("prune") is not False or auto.get("selfHeal") is not True or auto.get("allowEmpty") is True:
                    violations.append(f"W37_ROOT_APP_SYNCPOLICY: expected prune=false selfHeal=true, found {auto!r}")
        else:
            if root_apps:
                violations.append(
                    f"W19_ROOT_APP_UNEXPECTED: lifecycle={lifecycle}, has_delivery={has_delivery}, found {len(root_apps)}"
                )

    # 4. Agentgateway v1.7.0 per-Stream HTTPRoute + AgentgatewayPolicy objects (W3, W9, W10, W11, D5, U21, A-09).
    # Placeholder ConfigMap/workspace-gateway-<name> must never exist anymore.
    legacy_gw_cm = by_kind_name.get(("ConfigMap", f"workspace-gateway-{name}"))
    if legacy_gw_cm is not None:
        violations.append("WS2C_LEGACY_GATEWAY_CONFIGMAP: shortcut ConfigMap placeholder must be replaced by real CRDs")

    http_routes = [d for d in docs if d.get("kind") == "HTTPRoute"]
    agw_policies = [d for d in docs if d.get("kind") == "AgentgatewayPolicy"]
    if detached or not has_core:
        if http_routes or agw_policies:
            code = "A09_DETACHED_LEAK_GATEWAY" if detached else "STANDALONE_LEAK_GATEWAY"
            violations.append(
                f"{code}: gateway HTTPRoute/AgentgatewayPolicy must be omitted when detached or standalone"
            )
    else:
        gw_cfg = core["gateway"]
        gw_ns, _ = gw_cfg["service"].split("/", 1)
        gw_name = gw_cfg["gatewayName"]
        hosted_backend = gw_cfg["hostedBackend"]
        self_hosted_backend = gw_cfg["selfHostedBackend"]
        rls_cfg = gw_cfg["tokenLimitService"]
        classes = inst["dataClasses"]
        expected_hosted_allowed = classes.index(stream["dataClass"]) <= classes.index(inst["hostedModelClearance"])
        route_name = f"workspace-stream-{name}-models"
        base_pol_name = f"workspace-stream-{name}"
        deny_pol_name = f"workspace-{name}-hosted-deny"

        # 4a. HTTPRoute validation against pinned gateway-api v1.7.0 CRD schema.
        if len(http_routes) != 1:
            violations.append(f"U21_HTTPROUTE_COUNT: expected 1 HTTPRoute, found {len(http_routes)}")
        else:
            hr = http_routes[0]
            for err in HTTPROUTE_CRD_VALIDATOR.iter_errors(hr):
                violations.append(f"U21_HTTPROUTE_CRD_SCHEMA: {err.message}")
            hr_meta = hr.get("metadata", {})
            if hr_meta.get("name") != route_name:
                violations.append(f"U21_HTTPROUTE_NAME: expected {route_name!r}, found {hr_meta.get('name')!r}")
            if hr_meta.get("namespace") != gw_ns:
                violations.append(f"U21_HTTPROUTE_NS: expected {gw_ns!r}, found {hr_meta.get('namespace')!r}")
            if hr_meta.get("namespace") == ns:
                violations.append("U21_HTTPROUTE_IN_STREAM_NS: gateway route must reside outside stream-<name>")
            parent_refs = (hr.get("spec") or {}).get("parentRefs") or []
            expected_parents = [
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "name": gw_name,
                    "sectionName": "stream-mtls",
                }
            ]
            if any(p.get("sectionName") != "stream-mtls" for p in parent_refs):
                violations.append(
                    f"U21_NON_SPIFFE_FALLBACK_LISTENER: strict 2A allows only stream-mtls listener, found {parent_refs!r}"
                )
            if parent_refs != expected_parents:
                violations.append(f"U21_HTTPROUTE_PARENTS: expected {expected_parents!r}, found {parent_refs!r}")

            rules = (hr.get("spec") or {}).get("rules") or []
            hosted_rule: dict[str, Any] = {
                "name": "hosted-models",
                "matches": [
                    {
                        "path": {"type": "PathPrefix", "value": "/v1/hosted/"},
                        "headers": [{"type": "Exact", "name": "x-agw-verified-stream", "value": name}],
                    }
                ],
            }
            if expected_hosted_allowed:
                hosted_rule["filters"] = [
                    {
                        "type": "URLRewrite",
                        "urlRewrite": {"path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/v1/"}},
                    }
                ]
                hosted_rule["backendRefs"] = [
                    {"group": "agentgateway.dev", "kind": "AgentgatewayBackend", "name": hosted_backend}
                ]
            expected_rules = [
                hosted_rule,
                {
                    "name": "self-hosted-models",
                    "matches": [
                        {
                            "path": {"type": "PathPrefix", "value": "/v1/self-hosted/"},
                            "headers": [{"type": "Exact", "name": "x-agw-verified-stream", "value": name}],
                        }
                    ],
                    "filters": [
                        {
                            "type": "URLRewrite",
                            "urlRewrite": {"path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/v1/"}},
                        }
                    ],
                    "backendRefs": [
                        {"group": "agentgateway.dev", "kind": "AgentgatewayBackend", "name": self_hosted_backend}
                    ],
                },
            ]
            if rules != expected_rules:
                violations.append(f"U21_HTTPROUTE_RULES: expected {expected_rules!r}, found {rules!r}")
            if not expected_hosted_allowed and hosted_backend in json.dumps(hr):
                violations.append(
                    f"W10_FAIL_OPEN_HOSTED_BACKEND_PRESENT: restricted stream HTTPRoute must never reference {hosted_backend!r}"
                )

        # 4b. AgentgatewayPolicy validation against pinned agentgateway v1.7.0 CRD schema.
        for pol in agw_policies:
            for err in AGENTGATEWAY_POLICY_CRD_VALIDATOR.iter_errors(pol):
                violations.append(f"U21_AGW_POLICY_CRD_SCHEMA ({pol.get('metadata', {}).get('name')}): {err.message}")
            if (pol.get("metadata") or {}).get("namespace") != gw_ns:
                violations.append(
                    f"U21_AGW_POLICY_NS ({pol.get('metadata', {}).get('name')}): expected {gw_ns!r}, "
                    f"found {(pol.get('metadata') or {}).get('namespace')!r}"
                )

        expected_expr = (
            f"has(source.spiffeId) && source.spiffeId == '{expected_spiffe}' && "
            f"(!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == '{ns}')"
        )
        deny_pol = by_kind_name.get(("AgentgatewayPolicy", deny_pol_name))
        if expected_hosted_allowed:
            if deny_pol is not None:
                violations.append(
                    f"W10_UNEXPECTED_HOSTED_DENY: dataClass={stream['dataClass']!r} <= clearance={inst['hostedModelClearance']!r}"
                )
        else:
            if deny_pol is None:
                violations.append(
                    f"W10_HOSTED_MODEL_CLEARANCE_MISMATCH: missing AgentgatewayPolicy/{deny_pol_name} for dataClass={stream['dataClass']!r}"
                )
            else:
                expected_deny_target = [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "name": route_name,
                        "sectionName": "hosted-models",
                    }
                ]
                if (deny_pol.get("spec") or {}).get("targetRefs") != expected_deny_target:
                    violations.append(
                        f"W10_HOSTED_DENY_TARGET: expected {expected_deny_target!r}, found {(deny_pol.get('spec') or {}).get('targetRefs')!r}"
                    )
                deny_traffic = (deny_pol.get("spec") or {}).get("traffic") or {}
                deny_authz = deny_traffic.get("authorization") or {}
                if deny_authz.get("action") != "Require" or (deny_authz.get("policy") or {}).get("matchExpressions") != [expected_expr]:
                    violations.append(f"W10_HOSTED_DENY_AUTHZ: expected Require [{expected_expr!r}], found {deny_authz!r}")
                dr = deny_traffic.get("directResponse") or {}
                if dr.get("status") != 403:
                    violations.append(f"W10_HOSTED_DENY_STATUS: expected 403, found {dr.get('status')!r}")
                expected_dr_headers = [
                    {"name": "content-type", "value": "'application/json'"},
                    {"name": "x-agw-verified-stream", "value": f"'{name}'"},
                ]
                if dr.get("headers") != expected_dr_headers:
                    violations.append(f"W10_HOSTED_DENY_HEADERS: expected {expected_dr_headers!r}, found {dr.get('headers')!r}")
                try:
                    dr_body = json.loads(str(dr.get("body", "")))
                except json.JSONDecodeError:
                    violations.append(f"W10_HOSTED_DENY_BODY_JSON: invalid JSON {dr.get('body')!r}")
                else:
                    if (
                        dr_body.get("error") != "hosted_model_clearance_exceeded"
                        or dr_body.get("attributedStream") != name
                        or dr_body.get("dataClass") != stream["dataClass"]
                        or dr_body.get("hostedModelClearance") != inst["hostedModelClearance"]
                    ):
                        violations.append(f"W10_HOSTED_DENY_BODY_MISMATCH: {dr_body!r}")

        base_pol = by_kind_name.get(("AgentgatewayPolicy", base_pol_name))
        if base_pol is None:
            violations.append(f"U21_BASE_POLICY_MISSING: AgentgatewayPolicy/{base_pol_name} missing")
        else:
            base_target_entry: dict[str, Any] = {
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": route_name,
            }
            if not expected_hosted_allowed:
                base_target_entry["sectionName"] = "self-hosted-models"
            expected_base_target = [base_target_entry]
            if (base_pol.get("spec") or {}).get("targetRefs") != expected_base_target:
                violations.append(
                    f"U21_BASE_POLICY_TARGET: expected {expected_base_target!r}, found {(base_pol.get('spec') or {}).get('targetRefs')!r}"
                )
            traffic = (base_pol.get("spec") or {}).get("traffic") or {}
            # Strict SPIFFE-only 2A authorization (no pod-IP fallback!).
            authz = traffic.get("authorization") or {}
            match_exprs = (authz.get("policy") or {}).get("matchExpressions") or []
            if any("!has(source.spiffeId)" in str(e) for e in match_exprs):
                violations.append(
                    f"U21_SPIFFE_FALLBACK_FORBIDDEN: strict 2A forbids !has(source.spiffeId) fallback: {match_exprs!r}"
                )
            if authz.get("action") != "Require" or match_exprs != [expected_expr]:
                violations.append(f"U21_SPIFFE_AUTHZ_MISMATCH: expected Require [{expected_expr!r}], found {authz!r}")

            # Response transformation stamps verified stream header.
            expected_resp_set = [{"name": "x-agw-verified-stream", "value": f"'{name}'"}]
            if ((traffic.get("transformation") or {}).get("response") or {}).get("set") != expected_resp_set:
                violations.append(f"U21_RESPONSE_STREAM_HEADER: {traffic.get('transformation')!r}")

            # Zero-cap fail-closed directResponse (429) replaces rateLimit/extAuth/extProc cleanly (H3).
            zero_cap = stream["modelTokensPerDay"] == 0 or inst["modelTokensPerDay"] == 0
            zero_dr = traffic.get("directResponse")
            if zero_cap:
                if not isinstance(zero_dr, dict) or zero_dr.get("status") != 429:
                    violations.append(f"W11_ZERO_CAP_DIRECT_RESPONSE: expected 429 directResponse, found {zero_dr!r}")
                for forbidden_key in ("rateLimit", "extAuth", "extProc"):
                    if traffic.get(forbidden_key) is not None:
                        violations.append(
                            f"W11_ZERO_CAP_UNEXPECTED_{forbidden_key.upper()}: zero-cap directResponse must replace {forbidden_key}"
                        )
            else:
                if zero_dr is not None:
                    violations.append(f"W11_UNEXPECTED_DIRECT_RESPONSE: non-zero token caps must not short-circuit: {zero_dr!r}")

                # W11 dual remote rate limit descriptors (stream + installation/Factory), FailClosed, exact integer limitOverride.
                rl_global = (traffic.get("rateLimit") or {}).get("global") or {}
                if rl_global.get("failureMode") != "FailClosed":
                    violations.append(f"W11_RL_FAILURE_MODE: expected FailClosed, found {rl_global.get('failureMode')!r}")
                if rl_global.get("domain") != rls_cfg["domain"]:
                    violations.append(f"W11_RL_DOMAIN: expected {rls_cfg['domain']!r}, found {rl_global.get('domain')!r}")
                expected_rls_ref = {
                    "group": "",
                    "kind": "Service",
                    "name": rls_cfg["name"],
                    "port": rls_cfg["port"],
                }
                if rl_global.get("backendRef") != expected_rls_ref:
                    violations.append(f"W11_RL_BACKEND_REF: expected {expected_rls_ref!r}, found {rl_global.get('backendRef')!r}")
                expected_descs = [
                    {
                        "unit": "Tokens",
                        "entries": [{"name": "stream", "expression": f"'{name}'"}],
                        "limitOverride": json.dumps(
                            {"unit": "day", "requestsPerUnit": stream["modelTokensPerDay"]}, separators=(",", ":")
                        ),
                    },
                    {
                        "unit": "Tokens",
                        "entries": [{"name": "installation", "expression": "'all'"}],
                        "limitOverride": json.dumps(
                            {"unit": "day", "requestsPerUnit": inst["modelTokensPerDay"]}, separators=(",", ":")
                        ),
                    },
                ]
                actual_descs = rl_global.get("descriptors") or []
                for d_item in actual_descs:
                    lo = str(d_item.get("limitOverride", ""))
                    if SCI_NOTATION_RE.search(lo):
                        violations.append(f"W11_GATEWAY_SCI_NOTATION: {lo!r}")
                if actual_descs != expected_descs:
                    violations.append(f"W11_RL_DESCRIPTORS: expected {expected_descs!r}, found {actual_descs!r}")

                # D5 / W20 kernel hooks: attached ONLY when usesKernel == true AND declared in installation.core.gateway.
                expected_ext_auth = None
                if stream["usesKernel"] and gw_cfg.get("kernelExtAuth"):
                    ea = gw_cfg["kernelExtAuth"]
                    expected_ext_auth = {
                        "backendRef": {"group": "", "kind": "Service", "name": ea["name"], "port": ea["port"]},
                        "failureMode": "FailClosed",
                        "grpc": {},
                    }
                if traffic.get("extAuth") != expected_ext_auth:
                    violations.append(
                        f"D5_EXT_AUTH_MISMATCH: usesKernel={stream['usesKernel']} expected {expected_ext_auth!r}, found {traffic.get('extAuth')!r}"
                    )
                expected_ext_proc = None
                if stream["usesKernel"] and gw_cfg.get("kernelExtProc"):
                    ep = gw_cfg["kernelExtProc"]
                    expected_ext_proc = {
                        "backendRef": {"group": "", "kind": "Service", "name": ep["name"], "port": ep["port"]},
                        "failureMode": "FailClosed",
                    }
                if traffic.get("extProc") != expected_ext_proc:
                    violations.append(
                        f"D5_EXT_PROC_MISMATCH: usesKernel={stream['usesKernel']} expected {expected_ext_proc!r}, found {traffic.get('extProc')!r}"
                    )

    # 5. Karpenter NodePool (U13, U15, W22, W30, A-09).
    nodepools = [d for d in docs if d.get("kind") == "NodePool"]
    expect_nodepool = stream["pool"] == "own" and not detached
    if not expect_nodepool:
        if nodepools:
            code = "A09_DETACHED_LEAK_NODEPOOL" if detached else "W22_SHARED_POOL_UNEXPECTED_NODEPOOL"
            violations.append(f"{code}: NodePool must be omitted for pool={stream['pool']} lifecycle={lifecycle}")
    else:
        if len(nodepools) != 1:
            violations.append(f"W22_NODEPOOL_COUNT: expected 1 NodePool, found {len(nodepools)}")
        else:
            np_obj = nodepools[0]
            for err in NODEPOOL_VALIDATOR.iter_errors(np_obj):
                violations.append(f"W22_NODEPOOL_SCHEMA: {err.message}")
            if np_obj.get("metadata", {}).get("name") != f"workspace-own-{name}":
                violations.append(f"W22_NODEPOOL_NAME: {np_obj.get('metadata', {}).get('name')!r}")
            if np_obj.get("metadata", {}).get("namespace") is not None:
                violations.append("W22_NODEPOOL_NAMESPACED: NodePool must be cluster-scoped")
            np_spec = np_obj.get("spec", {})
            is_sandboxed = stream["runtime"] == "sandboxed"
            own_pool = inst["pools"]["own"]
            nested_virt = own_pool.get("sandboxedNestedVirtualization", False) is True
            size_wl = inst["sizes"][stream["size"]]["workloads"]
            expected_limits = _expected_nodepool_limits(
                size_wl, is_sandboxed, nested_virtualization=nested_virt
            )
            if np_spec.get("limits") != expected_limits:
                violations.append(
                    f"W22_NODEPOOL_LIMITS: expected {expected_limits!r}, found {np_spec.get('limits')!r}"
                )
            t_labels = np_spec.get("template", {}).get("metadata", {}).get("labels", {})
            expected_node_labels = {
                f"{prefix}/pool": name,
                f"{prefix}/stream": name,
                f"{prefix}/installation": inst["name"],
            }
            if is_sandboxed:
                expected_node_labels[f"{prefix}/runtime"] = "sandboxed"
            if t_labels != expected_node_labels:
                violations.append(f"U13_U15_NODEPOOL_LABELS: expected {expected_node_labels!r}, found {t_labels!r}")
            t_spec = np_spec.get("template", {}).get("spec", {})
            expected_nc = (
                own_pool["sandboxedNodeClass"] if is_sandboxed else own_pool["nodeClass"]
            )
            if t_spec.get("nodeClassRef") != {
                "group": "karpenter.k8s.aws",
                "kind": "EC2NodeClass",
                "name": expected_nc,
            }:
                violations.append(
                    f"U15_NODEPOOL_NODECLASS: runtime={stream['runtime']!r} expected {expected_nc!r}, "
                    f"found {t_spec.get('nodeClassRef')!r}"
                )
            expected_taints = [{"key": f"{prefix}/pool", "value": name, "effect": "NoSchedule"}]
            if t_spec.get("taints") != expected_taints:
                violations.append(f"W22_NODEPOOL_TAINTS: expected {expected_taints!r}, found {t_spec.get('taints')!r}")
            reqs = t_spec.get("requirements", [])
            expected_reqs = [
                {"key": "kubernetes.io/os", "operator": "In", "values": ["linux"]},
                {"key": "kubernetes.io/arch", "operator": "In", "values": ["amd64"]},
                {"key": "karpenter.sh/capacity-type", "operator": "In", "values": ["on-demand"]},
            ]
            sandboxed_families = own_pool.get("sandboxedInstanceFamilies")
            if is_sandboxed and sandboxed_families:
                expected_reqs.append(
                    {
                        "key": "karpenter.k8s.aws/instance-family",
                        "operator": "In",
                        "values": list(sandboxed_families),
                    }
                )
            if reqs != expected_reqs:
                violations.append(f"W22_NODEPOOL_REQUIREMENTS: expected {expected_reqs!r}, found {reqs!r}")
            if np_spec.get("disruption", {}).get("consolidationPolicy") != "WhenEmpty":
                violations.append(f"U10_NODEPOOL_CONSOLIDATION: {np_spec.get('disruption')!r}")

    # 6. Syncer APF FlowSchema (W28, A-09).
    flowschemas = [d for d in docs if d.get("kind") == "FlowSchema"]
    if detached:
        if flowschemas:
            violations.append("A09_DETACHED_LEAK_FLOWSCHEMA: FlowSchema must be omitted when detached")
    else:
        if len(flowschemas) != 1:
            violations.append(f"W28_FLOWSCHEMA_COUNT: expected 1 FlowSchema, found {len(flowschemas)}")
        else:
            fs = flowschemas[0]
            for err in FLOWSCHEMA_VALIDATOR.iter_errors(fs):
                violations.append(f"W28_FLOWSCHEMA_SCHEMA: {err.message}")
            if fs.get("metadata", {}).get("name") != f"workspace-syncer-{name}":
                violations.append(f"W28_FLOWSCHEMA_NAME: {fs.get('metadata', {}).get('name')!r}")
            if fs.get("metadata", {}).get("namespace") is not None:
                violations.append("W28_FLOWSCHEMA_NAMESPACED: FlowSchema must be cluster-scoped")
            fs_spec = fs.get("spec", {})
            if fs_spec.get("priorityLevelConfiguration") != {"name": "workspace-syncers"}:
                violations.append(f"W28_PRIORITY_LEVEL: {fs_spec.get('priorityLevelConfiguration')!r}")
            if fs_spec.get("distinguisherMethod") != {"type": "ByUser"}:
                violations.append(f"W28_DISTINGUISHER: {fs_spec.get('distinguisherMethod')!r}")
            rules = fs_spec.get("rules", [])
            expected_subjects = [{"kind": "ServiceAccount", "serviceAccount": {"name": release, "namespace": ns}}]
            if not rules or rules[0].get("subjects") != expected_subjects:
                violations.append(f"W28_FLOWSCHEMA_SUBJECT: expected {expected_subjects!r}, found {rules!r}")

    # 7. Per-Stream controller least-privilege Role and RoleBinding (SPEC.md §5.6 item 1, W37, WS-INST-2).
    # Must NEVER render cluster-scoped RBAC from charts/boundary.
    for cluster_rbac_kind in ("ClusterRole", "ClusterRoleBinding"):
        for leaked in (d for d in docs if d.get("kind") == cluster_rbac_kind):
            violations.append(
                f"S56_CLUSTER_RBAC_FORBIDDEN: charts/boundary must not render {cluster_rbac_kind}/"
                f"{(leaked.get('metadata') or {}).get('name')!r}"
            )

    ctrl_role = by_kind_name.get(("Role", "workspace-controller"))
    ctrl_rb = by_kind_name.get(("RoleBinding", "workspace-controller"))
    expected_access_secret = f"{release}-access"
    ctrl_ns = inst["controller"]["namespace"]
    ctrl_sa = inst["controller"]["serviceAccount"]

    if ctrl_role is None:
        violations.append("S56_CONTROLLER_ROLE_MISSING: Role/workspace-controller missing")
    else:
        if ctrl_role.get("apiVersion") != "rbac.authorization.k8s.io/v1":
            violations.append(f"S56_CONTROLLER_ROLE_APIVERSION: {ctrl_role.get('apiVersion')!r}")
        if (ctrl_role.get("metadata") or {}).get("namespace") != ns:
            violations.append(
                f"S56_CONTROLLER_ROLE_NS: expected {ns!r}, found {(ctrl_role.get('metadata') or {}).get('namespace')!r}"
            )
        role_rules = ctrl_role.get("rules") or []
        for rule in role_rules:
            if not isinstance(rule, dict):
                violations.append(f"S56_CONTROLLER_ROLE_RULE_TYPE: {rule!r}")
                continue
            for field in ("apiGroups", "resources", "verbs"):
                vals = rule.get(field) or []
                if "*" in vals:
                    violations.append(f"S56_CONTROLLER_ROLE_WILDCARD: wildcard in {field}: {rule!r}")
            if "secrets" in (rule.get("resources") or []):
                rnames = rule.get("resourceNames") or []
                if rnames != [expected_access_secret]:
                    violations.append(
                        f"S56_CONTROLLER_ROLE_SECRETS_RESOURCENAMES: expected {[expected_access_secret]!r}, found {rnames!r}"
                    )
                if any(v in (rule.get("verbs") or []) for v in ("list", "create", "update", "patch", "delete", "*")):
                    violations.append(f"S56_CONTROLLER_ROLE_SECRETS_OVERPRIV: {rule!r}")
            if "persistentvolumeclaims" in (rule.get("resources") or []):
                if any(v in (rule.get("verbs") or []) for v in ("create", "update", "patch", "delete", "*")):
                    violations.append(f"W37_CONTROLLER_ROLE_PVC_WRITE_FORBIDDEN: {rule!r}")
            if "resourcequotas" in (rule.get("resources") or []):
                verbs = rule.get("verbs") or []
                rnames = rule.get("resourceNames") or []
                if any(v in verbs for v in ("update", "patch", "delete")) and rnames != ["workspace-budget-suspend"]:
                    violations.append(
                        f"S56_CONTROLLER_ROLE_QUOTA_RESOURCENAMES: expected ['workspace-budget-suspend'], found {rnames!r}"
                    )
        expected_rules = [
            {
                "apiGroups": [""],
                "resources": ["secrets"],
                "resourceNames": [expected_access_secret],
                "verbs": ["get", "watch"],
            },
            {
                "apiGroups": [""],
                "resources": ["pods"],
                "verbs": ["get", "list", "watch", "delete"],
            },
            {
                "apiGroups": [""],
                "resources": ["persistentvolumeclaims"],
                "verbs": ["get", "list", "watch"],
            },
            {
                "apiGroups": [""],
                "resources": ["resourcequotas"],
                "verbs": ["create"],
            },
            {
                "apiGroups": [""],
                "resources": ["resourcequotas"],
                "resourceNames": ["workspace-budget-suspend"],
                "verbs": ["get", "update", "patch", "delete"],
            },
        ]
        if role_rules != expected_rules:
            violations.append(
                f"S56_CONTROLLER_ROLE_RULES_MISMATCH: expected {expected_rules!r}, found {role_rules!r}"
            )

    if ctrl_rb is None:
        violations.append("S56_CONTROLLER_RB_MISSING: RoleBinding/workspace-controller missing")
    else:
        if ctrl_rb.get("apiVersion") != "rbac.authorization.k8s.io/v1":
            violations.append(f"S56_CONTROLLER_RB_APIVERSION: {ctrl_rb.get('apiVersion')!r}")
        if (ctrl_rb.get("metadata") or {}).get("namespace") != ns:
            violations.append(
                f"S56_CONTROLLER_RB_NS: expected {ns!r}, found {(ctrl_rb.get('metadata') or {}).get('namespace')!r}"
            )
        expected_role_ref = {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "workspace-controller",
        }
        if ctrl_rb.get("roleRef") != expected_role_ref:
            violations.append(
                f"S56_CONTROLLER_RB_ROLEREF: expected {expected_role_ref!r}, found {ctrl_rb.get('roleRef')!r}"
            )
        expected_rb_subjects = [
            {
                "kind": "ServiceAccount",
                "name": ctrl_sa,
                "namespace": ctrl_ns,
            }
        ]
        if ctrl_rb.get("subjects") != expected_rb_subjects:
            violations.append(
                f"S56_CONTROLLER_RB_SUBJECTS: expected {expected_rb_subjects!r}, found {ctrl_rb.get('subjects')!r}"
            )

    return sorted(violations)


def audit_complete_vcluster_values(
    vals: dict[str, Any],
    inst: dict[str, Any],
    stream: dict[str, Any],
    *,
    vcluster_values_validator: jsonschema.Draft202012Validator,
    compliance: dict[str, Any],
    approved_images: dict[str, list[tuple[str, str]]] | None = None,
    allowed_short_mirror_repos: dict[str, str] | None = None,
) -> list[str]:
    """Audits WS3b vcluster-values additions (OIDC mount/arg, TLSRoute, proxy SAN, syncer SA name, detached RBAC) + official schema."""
    violations: list[str] = []
    for err in vcluster_values_validator.iter_errors(vals):
        violations.append(f"VCLUSTER_SCHEMA_ERROR: {err.message}")
    violations.extend(
        BOUNDARY.audit_rendered_vcluster_values(
            vals,
            inst,
            stream,
            compliance,
            approved_images=approved_images,
            allowed_short_mirror_repos=allowed_short_mirror_repos,
        )
    )

    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    detached = stream["lifecycle"] == "detached"
    entry_host = f"{name}.{inst['entry']['domain']}"
    internal_host = f"{release}.{ns}.svc"
    sa_issuer = f"https://sa.{name}.{inst['entry']['domain']}"
    expected_audiences_arg = (
        f"--api-audiences={sa_issuer},"
        "https://kubernetes.default.svc.cluster.local,"
        "https://kubernetes.default.svc,"
        "https://kubernetes.default"
    )
    gw_ns, gw_name = inst["entry"]["gateway"].split("/", 1)
    cp = vals.get("controlPlane", {})

    # 1. Explicit syncer ServiceAccount name matching FlowSchema (W28).
    sa = cp.get("advanced", {}).get("serviceAccount", {})
    if sa != {"enabled": True, "name": release}:
        violations.append(f"W28_SYNCER_SA_NAME: expected enabled=True name={release!r}, found {sa!r}")

    # 2. OIDC --authentication-config + --api-audiences args + read-only ConfigMap volume mount (A-05, U5, U6).
    extra_args = cp.get("distro", {}).get("k8s", {}).get("apiServer", {}).get("extraArgs", [])
    if OIDC_AUTH_ARG not in extra_args:
        violations.append(f"A05_OIDC_ARG_MISSING: expected {OIDC_AUTH_ARG!r} in {extra_args!r}")
    if expected_audiences_arg not in extra_args:
        violations.append(f"U5_API_AUDIENCES_MISSING: expected {expected_audiences_arg!r} in {extra_args!r}")
    pers = cp.get("statefulSet", {}).get("persistence", {})
    add_vols = pers.get("addVolumes", [])
    expected_vol = {"name": "oidc-auth", "configMap": {"name": f"{release}-oidc-auth", "defaultMode": 292}}
    if expected_vol not in add_vols:
        violations.append(f"A05_OIDC_VOLUME_MISSING: expected {expected_vol!r} in {add_vols!r}")
    add_mounts = pers.get("addVolumeMounts", [])
    expected_mount = {"name": "oidc-auth", "mountPath": OIDC_MOUNT_PATH, "readOnly": True}
    if expected_mount not in add_mounts:
        violations.append(f"A05_OIDC_MOUNT_MISSING: expected {expected_mount!r} in {add_mounts!r}")

    # 3. Entry TLSRoute + TLS passthrough extraSANs (U22, A-09, WS1d parity).
    tls_route = cp.get("tlsRoute", {})
    proxy = cp.get("proxy", {})
    if detached:
        if tls_route != {"enabled": False}:
            violations.append(f"A09_DETACHED_LEAK_TLSROUTE: expected disabled TLSRoute, found {tls_route!r}")
        if proxy != {"extraSANs": []}:
            violations.append(f"U22_DETACHED_EXTRASANS: expected empty extraSANs matching WS1d, found {proxy!r}")
    else:
        expected_tls = {
            "enabled": True,
            "host": entry_host,
            "parentRefs": [{"name": gw_name, "namespace": gw_ns}],
        }
        if tls_route != expected_tls:
            violations.append(f"U22_TLSROUTE_MISMATCH: expected {expected_tls!r}, found {tls_route!r}")
        if proxy != {"extraSANs": [entry_host, internal_host]}:
            violations.append(f"U22_PROXY_SAN_MISMATCH: expected {[entry_host, internal_host]!r}, found {proxy!r}")

    # 4. Detached RBAC cleanup (A-09, W29).
    expected_cr = False if detached else "auto"
    if vals.get("rbac", {}).get("clusterRole", {}).get("enabled") != expected_cr:
        violations.append(
            f"A09_RBAC_CLUSTERROLE: expected {expected_cr!r}, found {vals.get('rbac', {}).get('clusterRole')!r}"
        )

    return sorted(violations)


class BoundaryCompleteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]
        cls.approved_images = SUPPLY_CHAIN.build_approved_images(cls.pins)
        cls.appproject_validator = INSTALL.load_argocd_validator("argocd-appproject-v1alpha1.openapi.json")
        cls.app_validator = INSTALL.load_argocd_validator("argocd-application-v1alpha1.openapi.json")
        vc_schema = json.loads(VCLUSTER_VALUES_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(vc_schema)
        cls.vcluster_values_validator = jsonschema.Draft202012Validator(vc_schema)
        cls._archive_tmpdir = tempfile.TemporaryDirectory(prefix="ws3b-vcluster-archive-")
        cls.vcluster_archive = _resolve_verified_vcluster_archive(cls.pins, Path(cls._archive_tmpdir.name))

        for schema in (
            AUTHENTICATION_CONFIG_SCHEMA,
            CLUSTER_SPIFFE_ID_SCHEMA,
            KARPENTER_NODEPOOL_SCHEMA,
            FLOWSCHEMA_SCHEMA,
        ):
            jsonschema.Draft202012Validator.check_schema(schema)

        cls.fixture_sets: list[tuple[str, Path, Path, dict[str, str] | None]] = [
            ("nordwerk", FIXTURES_DIR / "nordwerk" / "installation.yaml", FIXTURES_DIR / "nordwerk" / "streams", None),
            (
                "nordwerk-zentrale-swap",
                FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml",
                FIXTURES_DIR / "nordwerk" / "streams",
                None,
            ),
            (
                "suedlicht",
                FIXTURES_DIR / "suedlicht" / "installation.yaml",
                FIXTURES_DIR / "suedlicht" / "streams",
                {"vcluster": "library/vcluster-oss", "kubernetes": "library/kubernetes"},
            ),
        ]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._archive_tmpdir.cleanup()

    def _render_from_dicts(
        self,
        inst_doc: dict[str, Any],
        stream_doc: dict[str, Any],
    ) -> tuple[str, list[dict[str, Any]], str, dict[str, Any]]:
        rel = f"vc-{stream_doc['stream']['name']}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inst_p = tmp_dir / "installation.yaml"
            stream_p = tmp_dir / "stream.yaml"
            inst_p.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
            stream_p.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")
            b_raw, b_docs = BOUNDARY.render_boundary([inst_p, stream_p], release_name=rel)
            v_raw, v_vals = BOUNDARY.render_vcluster_values([inst_p, stream_p], release_name=rel)
            return b_raw, b_docs, v_raw, v_vals

    def _assert_admitted_by_host_appproject(
        self,
        docs: list[dict[str, Any]],
        host_proj: dict[str, Any],
    ) -> None:
        allowed_cluster_gk = {(e["group"], e["kind"]) for e in host_proj["spec"]["clusterResourceWhitelist"]}
        allowed_ns_gk = {(e["group"], e["kind"]) for e in host_proj["spec"]["namespaceResourceWhitelist"]}
        allowed_dest_ns = {d["namespace"] for d in host_proj["spec"]["destinations"]}
        for doc in docs:
            gk = (_api_group_from_version(str(doc["apiVersion"])), str(doc["kind"]))
            doc_ns = doc["metadata"].get("namespace")
            if doc_ns is None:
                self.assertIn(gk, allowed_cluster_gk, f"{gk} not in host AppProject clusterResourceWhitelist")
            else:
                self.assertIn(gk, allowed_ns_gk, f"{gk} not in host AppProject namespaceResourceWhitelist")
                self.assertTrue(
                    doc_ns in allowed_dest_ns or (doc_ns.startswith("stream-") and "stream-*" in allowed_dest_ns),
                    f"namespace {doc_ns!r} not admitted by host AppProject destinations {allowed_dest_ns!r}",
                )

    def test_all_15_fixture_pairs_pass_complete_boundary_vcluster_and_host_appproject_audits(self) -> None:
        pair_count = 0
        seen_hosted_allowed: set[bool] = set()
        seen_nodepool_classes: set[str] = set()
        seen_root_app_states: set[bool] = set()
        seen_auth_api_versions: set[str] = set()

        for label, inst_path, streams_dir, short_repos in self.fixture_sets:
            inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
            install_docs = INSTALL.render_chart(inst_path, release_name=f"{label}-inst")
            host_proj = INSTALL.extract_manifest_by_kind(install_docs, "AppProject", name="workspace-host")
            gw_proj = (
                INSTALL.extract_manifest_by_kind(install_docs, "AppProject", name="workspace-gateway")
                if "core" in inst
                else None
            )

            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream = yaml.safe_load(stream_path.read_text(encoding="utf-8"))["stream"]
                rel = f"vc-{stream['name']}"
                pair_count += 1
                with self.subTest(fixture=label, stream=stream["name"], lifecycle=stream["lifecycle"]):
                    b_raw, b_docs = BOUNDARY.render_boundary([inst_path, stream_path], release_name=rel)
                    _, v_vals = BOUNDARY.render_vcluster_values([inst_path, stream_path], release_name=rel)

                    self.assertNotIn(CASCADING_FINALIZER, b_raw)
                    self.assertEqual(BOUNDARY.audit_boundary_manifests(b_docs, inst, stream, self.compliance), [])
                    self.assertEqual(
                        audit_complete_boundary_objects(
                            b_docs,
                            inst,
                            stream,
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        ),
                        [],
                    )
                    self.assertEqual(
                        audit_complete_vcluster_values(
                            v_vals,
                            inst,
                            stream,
                            vcluster_values_validator=self.vcluster_values_validator,
                            compliance=self.compliance,
                            allowed_short_mirror_repos=short_repos,
                        ),
                        [],
                    )
                    if gw_proj is not None:
                        _, b_stream_docs = BOUNDARY.render_boundary(
                            [inst_path, stream_path],
                            release_name=rel,
                            extra_args=["--set", "renderScope=stream"],
                        )
                        _, b_gw_docs = BOUNDARY.render_boundary(
                            [inst_path, stream_path],
                            release_name=rel,
                            extra_args=["--set", "renderScope=gateway"],
                        )
                        id_of = lambda d: (d["kind"], d["metadata"]["name"], d["metadata"].get("namespace"))
                        all_ids = {id_of(d) for d in b_docs}
                        stream_ids = {id_of(d) for d in b_stream_docs}
                        gw_ids = {id_of(d) for d in b_gw_docs}
                        self.assertEqual(stream_ids & gw_ids, set())
                        self.assertEqual(stream_ids | gw_ids, all_ids)
                        self._assert_admitted_by_host_appproject(b_stream_docs, host_proj)
                        self._assert_admitted_by_host_appproject(b_gw_docs, gw_proj)
                    else:
                        self._assert_admitted_by_host_appproject(b_docs, host_proj)

                    oidc_cm = next(d for d in b_docs if d["metadata"]["name"] == f"{rel}-oidc-auth")
                    seen_auth_api_versions.add(yaml.safe_load(oidc_cm["data"][OIDC_CONFIG_FILE])["apiVersion"])

                    if stream["lifecycle"] != "detached":
                        has_hosted_deny = any(
                            d["kind"] == "AgentgatewayPolicy"
                            and d["metadata"]["name"] == f"workspace-{stream['name']}-hosted-deny"
                            for d in b_docs
                        )
                        seen_hosted_allowed.add(not has_hosted_deny)
                    np_obj = next((d for d in b_docs if d["kind"] == "NodePool"), None)
                    if np_obj is not None:
                        seen_nodepool_classes.add(np_obj["spec"]["template"]["spec"]["nodeClassRef"]["name"])
                    seen_root_app_states.add(any(d["kind"] == "Application" for d in b_docs))

        self.assertEqual(pair_count, 15)
        self.assertEqual(seen_auth_api_versions, {"apiserver.config.k8s.io/v1"})
        self.assertEqual(seen_hosted_allowed, {True, False})
        self.assertEqual(seen_root_app_states, {True, False})
        self.assertEqual(
            seen_nodepool_classes,
            {"nw-ec2-default", "nw-ec2-kata", "sl-std-nodes", "sl-microvm-nodes"},
        )

    def test_w18_zentrale_swap_changes_oidc_and_delivery_without_changing_core_objects(self) -> None:
        base_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        swap_inst_p = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"
        for stream_file in ("lagerplanung.yaml", "versand.yaml", "werkstatt.yaml", "pruefstand.yaml"):
            stream_p = FIXTURES_DIR / "nordwerk" / "streams" / stream_file
            stream = yaml.safe_load(stream_p.read_text(encoding="utf-8"))["stream"]
            rel = f"vc-{stream['name']}"
            with self.subTest(stream=stream["name"]):
                _, b_base = BOUNDARY.render_boundary([base_inst_p, stream_p], rel)
                _, b_swap = BOUNDARY.render_boundary([swap_inst_p, stream_p], rel)
                _, v_base = BOUNDARY.render_vcluster_values([base_inst_p, stream_p], rel)
                _, v_swap = BOUNDARY.render_vcluster_values([swap_inst_p, stream_p], rel)

                oidc_base = yaml.safe_load(
                    next(d for d in b_base if d["metadata"]["name"] == f"{rel}-oidc-auth")["data"][OIDC_CONFIG_FILE]
                )
                oidc_swap = yaml.safe_load(
                    next(d for d in b_swap if d["metadata"]["name"] == f"{rel}-oidc-auth")["data"][OIDC_CONFIG_FILE]
                )
                self.assertEqual(oidc_base["jwt"][0]["issuer"]["url"], "https://id.nordwerk.example.org/realms/nordwerk")
                self.assertEqual(oidc_swap["jwt"][0]["issuer"]["url"], "https://sso.alt-id.nordwerk.example.org/oidc")
                self.assertEqual(oidc_base["jwt"][0]["claimMappings"]["groups"]["claim"], "groups")
                self.assertEqual(oidc_swap["jwt"][0]["claimMappings"]["groups"]["claim"], "roles_paths")

                if stream["lifecycle"] != "detached":
                    ap_base = next(d for d in b_base if d["kind"] == "AppProject")
                    ap_swap = next(d for d in b_swap if d["kind"] == "AppProject")
                    self.assertEqual(ap_base["metadata"]["namespace"], "argocd-sys")
                    self.assertEqual(ap_swap["metadata"]["namespace"], "gitops-alt")
                    self.assertNotEqual(ap_base["spec"]["sourceRepos"], ap_swap["spec"]["sourceRepos"])
                    self.assertEqual(ap_base["spec"]["destinations"], ap_swap["spec"]["destinations"])

                    for kind in ("ClusterSPIFFEID", "FlowSchema", "NodePool", "HTTPRoute", "AgentgatewayPolicy"):
                        base_k = [d for d in b_base if d["kind"] == kind]
                        swap_k = [d for d in b_swap if d["kind"] == kind]
                        self.assertEqual(base_k, swap_k, f"{kind} must not change on Zentrale swap")

                self.assertEqual(v_base["controlPlane"]["tlsRoute"], v_swap["controlPlane"]["tlsRoute"])
                self.assertEqual(
                    v_base["controlPlane"]["statefulSet"]["persistence"]["addVolumes"],
                    v_swap["controlPlane"]["statefulSet"]["persistence"]["addVolumes"],
                )

    def test_w31_zero_cross_installation_references(self) -> None:
        nw_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        sl_inst_p = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        nw_only_tokens = (
            "nordwerk",
            "trust.nordwerk.example.org",
            "argocd-sys",
            "nw-ec2-default",
            "nw-ec2-kata",
            "edge-entry",
            "stream-api-gw",
            "streams.nordwerk.example.org",
            "id.nordwerk.example.org",
        )
        sl_only_tokens = (
            "suedlicht",
            "spiffe.suedlicht.example.net",
            "deploy-ctrl",
            "sl-std-nodes",
            "sl-microvm-nodes",
            "ingress-mesh",
            "tenant-gw",
            "clusters.suedlicht.example.net",
            "auth.suedlicht.example.net",
        )
        for sp in sorted((FIXTURES_DIR / "nordwerk" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = (
                BOUNDARY.render_boundary([nw_inst_p, sp], rel)[0]
                + "\n"
                + BOUNDARY.render_vcluster_values([nw_inst_p, sp], rel)[0]
            )
            for tok in sl_only_tokens:
                self.assertNotIn(tok, combined)
        for sp in sorted((FIXTURES_DIR / "suedlicht" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = (
                BOUNDARY.render_boundary([sl_inst_p, sp], rel)[0]
                + "\n"
                + BOUNDARY.render_vcluster_values([sl_inst_p, sp], rel)[0]
            )
            for tok in nw_only_tokens:
                self.assertNotIn(tok, combined)

    def test_w7_disjoint_vocabulary_own_pool_sandboxed_high_dataclass_isomorphism(self) -> None:
        w7_findings = [
            f
            for f in CHECK_RULES.check_w7_universality(REPO_ROOT)
            if f.path.startswith(("charts/boundary/", "charts/vcluster-values/"))
        ]
        self.assertEqual(w7_findings, [], f"W7 violations: {[f.format() for f in w7_findings]}")

        inst_alpha = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_alpha = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        # Use unique, non-protocol-colliding input tokens on alpha (avoiding plain `groups`/`normal` substring hacks).
        inst_alpha["installation"]["identity"]["groupClaim"] = "alpha_entitlements"
        inst_alpha["installation"]["dataClasses"] = ["tier-open", "tier-base", "tier-high", "tier-top"]
        inst_alpha["installation"]["hostedModelClearance"] = "tier-base"
        inst_alpha["installation"]["declassifications"] = [
            {"stream": "versand", "service": "status-feed", "outputDataClass": "tier-base"}
        ]
        stream_alpha["stream"]["dataClass"] = "tier-high"
        stream_alpha["stream"]["offers"][0]["outputDataClass"] = "tier-base"
        stream_alpha["stream"]["delivery"] = {
            "repo": "https://git.nordwerk.example.org/nordwerk/versand.git",
            "path": "deploy",
            "revision": "main",
        }

        replacements = sorted(
            [
                ("ws.nordwerk.example.org", "tenancy.meridian.example.invalid"),
                ("streams.nordwerk.example.org", "api.meridian.example.invalid"),
                ("registry.nordwerk.example.org", "oci.meridian.example.invalid"),
                ("id.nordwerk.example.org", "sso.meridian.example.invalid"),
                ("trust.nordwerk.example.org", "spiffe.meridian.example.invalid"),
                ("git.nordwerk.example.org", "scm.meridian.example.invalid"),
                ("nw.example.org", "node.meridian.example.invalid"),
                ("nordwerk-eu", "meridian-west"),
                ("nordwerk", "meridian"),
                ("versand", "cargo-hub"),
                ("fracht", "freight-ns"),
                ("status-feed", "signal-bus"),
                ("nw-ec2-kata", "mr-metal-kata"),
                ("nw-ec2-default", "mr-std-node"),
                ("argocd-sys", "gitops-ns"),
                ("edge-entry", "ingress-ns"),
                ("stream-api-gw", "ingress-gw"),
                ("edge-gw", "egress-ns"),
                ("model-gateway", "egress-gw"),
                ("nw-hosted-models", "mr-ext-llm"),
                ("nw-self-hosted-models", "mr-local-llm"),
                ("nw-identity-token", "mr-oidc-token"),
                ("nw-token-rls", "mr-quota-rls"),
                ("nw-tokens", "mr-tokens"),
                ("nw-kernel-authz", "mr-engine-authz"),
                ("nw-kernel-grant-proc", "mr-engine-proc"),
                ("tier-high", "cls-restricted"),
                ("tier-base", "cls-standard"),
                ("alpha_entitlements", "beta_roles_claim"),
                ("kata", "microvm"),
            ],
            key=lambda pair: -len(pair[0]),
        )
        inst_beta = BOUNDARY._substitute_tokens(copy.deepcopy(inst_alpha), replacements)
        stream_beta = BOUNDARY._substitute_tokens(copy.deepcopy(stream_alpha), replacements)

        _, b_alpha, _, v_alpha = self._render_from_dicts(inst_alpha, stream_alpha)
        _, b_beta, _, v_beta = self._render_from_dicts(inst_beta, stream_beta)

        def _norm(obj: Any) -> Any:
            text = yaml.safe_dump(obj, sort_keys=True)
            for old, new in replacements:
                text = text.replace(old, new)
            return yaml.safe_load(text)

        self.assertEqual(_norm(b_alpha), b_beta)
        self.assertEqual(_norm(v_alpha), v_beta)

    def test_w40_ring_pin_switch_updates_control_plane_and_oidc_api_version_deterministically(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "suedlicht" / "installation.yaml").read_text(encoding="utf-8"))
        stream_r0 = yaml.safe_load((FIXTURES_DIR / "suedlicht" / "streams" / "harbor-ops.yaml").read_text(encoding="utf-8"))
        stream_r0["stream"]["ring"] = 0  # k8s 1.36.6 -> apiserver.config.k8s.io/v1
        stream_r1 = copy.deepcopy(stream_r0)
        stream_r1["stream"]["ring"] = 1  # k8s 1.34.13 -> apiserver.config.k8s.io/v1

        _, b0, _, v0 = self._render_from_dicts(inst_doc, stream_r0)
        _, b1, _, v1 = self._render_from_dicts(inst_doc, stream_r1)
        self.assertIn("1.36.6@", v0["controlPlane"]["distro"]["k8s"]["image"]["tag"])
        self.assertIn("1.34.13@", v1["controlPlane"]["distro"]["k8s"]["image"]["tag"])
        self.assertNotEqual(v0["controlPlane"]["distro"]["k8s"]["image"], v1["controlPlane"]["distro"]["k8s"]["image"])

        auth0 = yaml.safe_load(
            next(d for d in b0 if d["metadata"]["name"] == "vc-harbor-ops-oidc-auth")["data"][OIDC_CONFIG_FILE]
        )
        auth1 = yaml.safe_load(
            next(d for d in b1 if d["metadata"]["name"] == "vc-harbor-ops-oidc-auth")["data"][OIDC_CONFIG_FILE]
        )
        self.assertEqual(auth0["apiVersion"], "apiserver.config.k8s.io/v1")
        self.assertEqual(auth1["apiVersion"], "apiserver.config.k8s.io/v1")

        # Also prove the k8s < 1.34 -> apiserver.config.k8s.io/v1beta1 branch on a synthetic legacy ring.
        legacy_inst = copy.deepcopy(inst_doc)
        legacy_inst["installation"]["rings"]["1"]["kubernetesVersion"] = "1.33.5"
        legacy_inst["installation"]["rings"]["1"]["images"]["kubernetes"] = (
            "mirror.suedlicht.example.net/library/kubernetes:1.33.5@sha256:" + "f" * 64
        )
        _, b_legacy, _, v_legacy = self._render_from_dicts(legacy_inst, stream_r1)
        self.assertIn("1.33.5@", v_legacy["controlPlane"]["distro"]["k8s"]["image"]["tag"])
        auth_legacy = yaml.safe_load(
            next(d for d in b_legacy if d["metadata"]["name"] == "vc-harbor-ops-oidc-auth")["data"][OIDC_CONFIG_FILE]
        )
        self.assertEqual(auth_legacy["apiVersion"], "apiserver.config.k8s.io/v1beta1")

    def test_detached_own_pool_stream_with_delivery_omits_every_cluster_and_cross_ns_object(self) -> None:
        """Proves A-09 on a worst-case Stream (pool: own, runtime: sandboxed, delivery set, lifecycle: detached)."""
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        stream_doc["stream"]["lifecycle"] = "detached"
        stream_doc["stream"]["delivery"] = {
            "repo": "https://git.nordwerk.example.org/nordwerk/versand.git",
            "path": "deploy",
            "revision": "main",
        }
        _, b_docs, _, v_vals = self._render_from_dicts(inst_doc, stream_doc)
        self.assertEqual(
            BOUNDARY.audit_boundary_manifests(b_docs, inst_doc["installation"], stream_doc["stream"], self.compliance),
            [],
        )
        self.assertEqual(
            audit_complete_boundary_objects(
                b_docs,
                inst_doc["installation"],
                stream_doc["stream"],
                appproject_validator=self.appproject_validator,
                app_validator=self.app_validator,
            ),
            [],
        )
        self.assertEqual(
            audit_complete_vcluster_values(
                v_vals,
                inst_doc["installation"],
                stream_doc["stream"],
                vcluster_values_validator=self.vcluster_values_validator,
                compliance=self.compliance,
            ),
            [],
        )

        rendered_kinds = {d["kind"] for d in b_docs}
        for pruned_kind in (
            "ClusterSPIFFEID",
            "NodePool",
            "FlowSchema",
            "AppProject",
            "Application",
            "HTTPRoute",
            "AgentgatewayPolicy",
        ):
            self.assertNotIn(pruned_kind, rendered_kinds)
        self.assertFalse(any(d["metadata"]["name"] == "workspace-gateway-versand" for d in b_docs))
        ns_obj = next(d for d in b_docs if d["kind"] == "Namespace")
        self.assertEqual(ns_obj["metadata"]["annotations"]["argocd.argoproj.io/sync-options"], "Prune=false,Delete=false")
        self.assertEqual(v_vals["controlPlane"]["statefulSet"]["persistence"]["volumeClaim"]["retentionPolicy"], "Retain")
        self.assertEqual(v_vals["controlPlane"]["statefulSet"]["highAvailability"]["replicas"], 0)
        self.assertEqual(v_vals["controlPlane"]["tlsRoute"], {"enabled": False})
        self.assertIs(v_vals["rbac"]["clusterRole"]["enabled"], False)

    def test_real_vcluster_0_38_0_chart_render_verifies_w4_w28_w29_u22_a05_and_a09(self) -> None:
        if self.vcluster_archive is None:
            self.skipTest("pinned vcluster-0.38.0.tgz archive not provided (set VCLUSTER_CHART_ARCHIVE or CI=1)")

        for label, inst_path, streams_dir, _ in self.fixture_sets:
            inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
            install_docs = INSTALL.render_chart(inst_path, release_name=f"{label}-inst")
            host_proj = INSTALL.extract_manifest_by_kind(install_docs, "AppProject", name="workspace-host")
            gw_proj = (
                INSTALL.extract_manifest_by_kind(install_docs, "AppProject", name="workspace-gateway")
                if "core" in inst
                else None
            )

            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream = yaml.safe_load(stream_path.read_text(encoding="utf-8"))["stream"]
                name = stream["name"]
                ns = f"stream-{name}"
                rel = f"vc-{name}"
                detached = stream["lifecycle"] == "detached"
                awake = stream["lifecycle"] in ("active", "draining")

                with self.subTest(fixture=label, stream=name, lifecycle=stream["lifecycle"]):
                    _, b_docs = BOUNDARY.render_boundary([inst_path, stream_path], rel)
                    _, b_stream_docs = (
                        BOUNDARY.render_boundary(
                            [inst_path, stream_path], rel, extra_args=["--set", "renderScope=stream"]
                        )
                        if gw_proj is not None
                        else ("", b_docs)
                    )
                    _, b_gw_docs = (
                        BOUNDARY.render_boundary(
                            [inst_path, stream_path], rel, extra_args=["--set", "renderScope=gateway"]
                        )
                        if gw_proj is not None
                        else ("", [])
                    )
                    v_raw, _ = BOUNDARY.render_vcluster_values([inst_path, stream_path], rel)
                    with tempfile.TemporaryDirectory() as tmp:
                        vp = Path(tmp) / "values.yaml"
                        vp.write_text(v_raw, encoding="utf-8")
                        proc = subprocess.run(
                            ["helm", "template", rel, str(self.vcluster_archive), "-n", ns, "-f", str(vp)],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(proc.returncode, 0, f"real vcluster helm template failed:\n{proc.stderr}")
                        vc_docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]

                    # W8: zero CRDs in combined render.
                    self.assertFalse(any(d["kind"] == "CustomResourceDefinition" for d in vc_docs))

                    # W6: zero duplicate (kind, name, namespace) across boundary + real vCluster combined render.
                    combined = b_docs + vc_docs
                    combined_ids: set[tuple[str, str, str | None]] = set()
                    for doc in combined:
                        obj_id = (doc["kind"], doc["metadata"]["name"], doc["metadata"].get("namespace"))
                        self.assertNotIn(obj_id, combined_ids, f"W6 duplicate writer for {obj_id}")
                        combined_ids.add(obj_id)

                    # L8/W19: EVERY stream-scoped boundary + real vCluster object is admitted by workspace-host,
                    # and EVERY gateway-scoped boundary object is admitted by workspace-gateway!
                    self._assert_admitted_by_host_appproject(b_stream_docs + vc_docs, host_proj)
                    if gw_proj is not None:
                        self._assert_admitted_by_host_appproject(b_gw_docs, gw_proj)

                    # W28: real vCluster ServiceAccount + StatefulSet serviceAccountName match FlowSchema exactly.
                    sts = next(d for d in vc_docs if d["kind"] == "StatefulSet")
                    sa_names = {d["metadata"]["name"] for d in vc_docs if d["kind"] == "ServiceAccount"}
                    self.assertIn(rel, sa_names)
                    self.assertEqual(sts["spec"]["replicas"], 1 if awake else 0)
                    self.assertEqual(sts["spec"]["template"]["spec"]["serviceAccountName"], rel)
                    if not detached:
                        fs = next(d for d in b_docs if d["kind"] == "FlowSchema")
                        self.assertEqual(
                            fs["spec"]["rules"][0]["subjects"][0]["serviceAccount"],
                            {"name": rel, "namespace": ns},
                        )

                    # A-05: real StatefulSet mounts vc-<name>-oidc-auth readOnly at /etc/kubernetes/auth and passes args.
                    vols = {v["name"]: v for v in sts["spec"]["template"]["spec"]["volumes"]}
                    self.assertEqual(vols["oidc-auth"]["configMap"], {"name": f"{rel}-oidc-auth", "defaultMode": 292})
                    mounts = {m["name"]: m for m in sts["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]}
                    self.assertEqual(
                        mounts["oidc-auth"], {"name": "oidc-auth", "mountPath": OIDC_MOUNT_PATH, "readOnly": True}
                    )
                    cfg_sec = next(
                        d for d in vc_docs if d["kind"] == "Secret" and d["metadata"]["name"] == f"vc-config-{rel}"
                    )
                    vc_cfg = yaml.safe_load(base64.b64decode(cfg_sec["data"]["config.yaml"]).decode("utf-8"))
                    api_args = vc_cfg["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"]
                    sa_issuer = f"https://sa.{name}.{inst['entry']['domain']}"
                    self.assertIn(f"--service-account-issuer={sa_issuer}", api_args)
                    self.assertIn(
                        f"--api-audiences={sa_issuer},https://kubernetes.default.svc.cluster.local,"
                        "https://kubernetes.default.svc,https://kubernetes.default",
                        api_args,
                    )
                    self.assertIn(OIDC_AUTH_ARG, api_args)

                    # W29 & A-09: minimal syncer ClusterRole when not detached; absent when detached.
                    crs = [d for d in vc_docs if d["kind"] == "ClusterRole"]
                    crbs = [d for d in vc_docs if d["kind"] == "ClusterRoleBinding"]
                    tls_routes = [d for d in vc_docs if d["kind"] == "TLSRoute"]
                    if detached:
                        self.assertEqual(crs, [])
                        self.assertEqual(crbs, [])
                        self.assertEqual(tls_routes, [])
                    else:
                        self.assertEqual(len(crs), 1)
                        self.assertEqual(len(crbs), 1)
                        rules = crs[0]["rules"]
                        expected_rules = [
                            {
                                "apiGroups": ["node.k8s.io"],
                                "resources": ["runtimeclasses"],
                                "verbs": ["get", "watch", "list"],
                            },
                            {"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "watch", "list"]},
                        ]
                        self.assertEqual(rules, expected_rules, f"W29 unexpected ClusterRole rules: {rules!r}")
                        self.assertEqual(
                            crbs[0]["subjects"],
                            [{"kind": "ServiceAccount", "name": rel, "namespace": ns}],
                        )
                        self.assertEqual(len(tls_routes), 1)
                        gw_ns, gw_name = inst["entry"]["gateway"].split("/", 1)
                        self.assertEqual(tls_routes[0]["spec"]["hostnames"], [f"{name}.{inst['entry']['domain']}"])
                        self.assertEqual(
                            tls_routes[0]["spec"]["parentRefs"],
                            [{"name": gw_name, "namespace": gw_ns}],
                        )
                        self.assertEqual(
                            tls_routes[0]["spec"]["rules"],
                            [{"backendRefs": [{"name": rel, "port": 443}]}],
                        )

    def test_fail_closed_helm_template_inputs_for_ws3b_templates(self) -> None:
        base_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        base_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))

        cases: list[tuple[str, Path, dict[str, Any], dict[str, Any], str]] = []

        # 1. D19 violation: kernelAudience == stream-<name>.
        i_d19 = copy.deepcopy(base_inst)
        i_d19["installation"]["core"]["kernelAudience"] = "stream-versand"
        cases.append(("d19_kernel_audience_collision", BOUNDARY_CHART, i_d19, base_stream, "D19 violation"))

        # 2. Non-HTTPS identity.issuer.
        i_http = copy.deepcopy(base_inst)
        i_http["installation"]["identity"]["issuer"] = "http://id.nordwerk.example.org/realms/nordwerk"
        cases.append(("non_https_issuer", BOUNDARY_CHART, i_http, base_stream, "must use https://"))

        # 3. Missing ring kubernetesVersion.
        i_no_k8s = copy.deepcopy(base_inst)
        i_no_k8s["installation"]["rings"]["0"]["kubernetesVersion"] = ""
        cases.append(("missing_k8s_version", BOUNDARY_CHART, i_no_k8s, base_stream, "kubernetesVersion is required"))

        # 4. Wildcard in stream.delivery.repo (W19).
        s_wild_repo = copy.deepcopy(base_stream)
        s_wild_repo["stream"]["delivery"] = {
            "repo": "https://git.nordwerk.example.org/*",
            "path": ".",
            "revision": "main",
        }
        cases.append(("wildcard_stream_delivery_repo", BOUNDARY_CHART, base_inst, s_wild_repo, "must not contain wildcards"))

        # 5. Wildcard in installation.delivery.catalogSources (W19).
        i_wild_cat = copy.deepcopy(base_inst)
        i_wild_cat["installation"]["delivery"]["catalogSources"] = ["*"]
        cases.append(("wildcard_catalog_source", BOUNDARY_CHART, i_wild_cat, base_stream, "must not contain wildcards"))

        # 6. Unknown stream.dataClass.
        s_bad_dc = copy.deepcopy(base_stream)
        s_bad_dc["stream"]["dataClass"] = "unclassified"
        cases.append(("unknown_dataclass", BOUNDARY_CHART, base_inst, s_bad_dc, "not found in installation.dataClasses"))

        # 7. Unknown hostedModelClearance.
        i_bad_cl = copy.deepcopy(base_inst)
        i_bad_cl["installation"]["hostedModelClearance"] = "unknown-tier"
        cases.append(("unknown_clearance", BOUNDARY_CHART, i_bad_cl, base_stream, "not found in installation.dataClasses"))

        # 8. Negative / fractional / string modelTokensPerDay and string usesKernel.
        s_neg_tok = copy.deepcopy(base_stream)
        s_neg_tok["stream"]["modelTokensPerDay"] = -1
        cases.append(("negative_stream_tokens", BOUNDARY_CHART, base_inst, s_neg_tok, "must be >= 0"))

        s_frac_tok = copy.deepcopy(base_stream)
        s_frac_tok["stream"]["modelTokensPerDay"] = 12.5
        cases.append(("fractional_stream_tokens", BOUNDARY_CHART, base_inst, s_frac_tok, "must be a whole integer"))

        s_str_tok = copy.deepcopy(base_stream)
        s_str_tok["stream"]["modelTokensPerDay"] = "1000"
        cases.append(("string_stream_tokens", BOUNDARY_CHART, base_inst, s_str_tok, "must be an integer"))

        s_str_kern = copy.deepcopy(base_stream)
        s_str_kern["stream"]["usesKernel"] = "true"
        cases.append(("string_uses_kernel", BOUNDARY_CHART, base_inst, s_str_kern, "must be a boolean"))

        # 9. Invalid trustDomain containing slash or missing.
        i_bad_td = copy.deepcopy(base_inst)
        i_bad_td["installation"]["core"]["trustDomain"] = "trust.nordwerk.example.org/extra"
        cases.append(("slash_in_trust_domain", BOUNDARY_CHART, i_bad_td, base_stream, "invalid installation.core.trustDomain"))

        i_no_td = copy.deepcopy(base_inst)
        i_no_td["installation"]["core"]["trustDomain"] = ""
        cases.append(("empty_trust_domain", BOUNDARY_CHART, i_no_td, base_stream, "trustDomain is required"))

        # 10. Unsupported pools.own.provisioner, unknown pool, unknown runtime.
        i_bad_prov = copy.deepcopy(base_inst)
        i_bad_prov["installation"]["pools"]["own"]["provisioner"] = "cluster-autoscaler"
        cases.append(("unsupported_provisioner", BOUNDARY_CHART, i_bad_prov, base_stream, "supports karpenter only"))

        s_bad_pool = copy.deepcopy(base_stream)
        s_bad_pool["stream"]["pool"] = "dedicated"
        cases.append(("unknown_pool", BOUNDARY_CHART, base_inst, s_bad_pool, "invalid stream.pool"))

        s_bad_rt = copy.deepcopy(base_stream)
        s_bad_rt["stream"]["runtime"] = "firecracker"
        cases.append(("unknown_runtime", BOUNDARY_CHART, base_inst, s_bad_rt, "invalid stream.runtime"))

        # 11. Malformed installation.entry.gateway in vcluster-values.
        i_bad_gw = copy.deepcopy(base_inst)
        i_bad_gw["installation"]["entry"]["gateway"] = "missing-slash"
        cases.append(("malformed_entry_gateway", VCLUSTER_VALUES_CHART, i_bad_gw, base_stream, "must be namespace/name"))

        # 12. WS-INST-2 fail-closed controller.namespace and controller.serviceAccount validation.
        i_no_ctrl = copy.deepcopy(base_inst)
        del i_no_ctrl["installation"]["controller"]
        cases.append(("controller_missing", BOUNDARY_CHART, i_no_ctrl, base_stream, "installation.controller is required"))

        i_nonmap_ctrl = copy.deepcopy(base_inst)
        i_nonmap_ctrl["installation"]["controller"] = "not-a-map"
        cases.append(("controller_non_map", BOUNDARY_CHART, i_nonmap_ctrl, base_stream, "must be a map"))

        i_int_ctrl_ns = copy.deepcopy(base_inst)
        i_int_ctrl_ns["installation"]["controller"]["namespace"] = 123
        cases.append(
            (
                "controller_ns_non_string",
                BOUNDARY_CHART,
                i_int_ctrl_ns,
                base_stream,
                "must be a string matching an RFC 1123 DNS label",
            )
        )

        i_bad_ctrl_ns = copy.deepcopy(base_inst)
        i_bad_ctrl_ns["installation"]["controller"]["namespace"] = "stream-collide"
        cases.append(
            ("controller_ns_stream_prefix", BOUNDARY_CHART, i_bad_ctrl_ns, base_stream, "reserved stream-* prefix")
        )

        i_bad_ctrl_ns_fmt = copy.deepcopy(base_inst)
        i_bad_ctrl_ns_fmt["installation"]["controller"]["namespace"] = "Bad_NS"
        cases.append(
            (
                "controller_ns_invalid_dns",
                BOUNDARY_CHART,
                i_bad_ctrl_ns_fmt,
                base_stream,
                "valid RFC 1123 DNS label",
            )
        )

        i_bad_ctrl_sa = copy.deepcopy(base_inst)
        i_bad_ctrl_sa["installation"]["controller"]["serviceAccount"] = ""
        cases.append(
            (
                "controller_sa_empty",
                BOUNDARY_CHART,
                i_bad_ctrl_sa,
                base_stream,
                "installation.controller.serviceAccount is required",
            )
        )

        i_bad_ctrl_sa_fmt = copy.deepcopy(base_inst)
        i_bad_ctrl_sa_fmt["installation"]["controller"]["serviceAccount"] = "INVALID_SA!"
        cases.append(
            (
                "controller_sa_invalid_dns",
                BOUNDARY_CHART,
                i_bad_ctrl_sa_fmt,
                base_stream,
                "valid RFC 1123 DNS subdomain",
            )
        )

        # 13. WS2c fail-closed gateway CRD coordinate and uint32 limitOverride ceiling validation.
        i_no_gw_name = copy.deepcopy(base_inst)
        del i_no_gw_name["installation"]["core"]["gateway"]["gatewayName"]
        cases.append(
            ("gateway_name_missing", BOUNDARY_CHART, i_no_gw_name, base_stream, "gatewayName is required")
        )

        i_gw_stream_ns = copy.deepcopy(base_inst)
        i_gw_stream_ns["installation"]["core"]["gateway"]["service"] = "stream-collide/model-gateway"
        cases.append(
            ("gateway_ns_stream_prefix", BOUNDARY_CHART, i_gw_stream_ns, base_stream, "must not target a reserved")
        )

        s_over_u32_tok = copy.deepcopy(base_stream)
        s_over_u32_tok["stream"]["modelTokensPerDay"] = 4294967296
        cases.append(
            (
                "stream_tokens_over_u32",
                BOUNDARY_CHART,
                base_inst,
                s_over_u32_tok,
                "exceeds agentgateway uint32 limitOverride ceiling",
            )
        )

        i_bad_rls_port = copy.deepcopy(base_inst)
        i_bad_rls_port["installation"]["core"]["gateway"]["tokenLimitService"]["port"] = 70000
        cases.append(
            ("rls_port_out_of_range", BOUNDARY_CHART, i_bad_rls_port, base_stream, "integer in 1..65535")
        )

        for case_name, chart_dir, i_doc, s_doc, expected_err in cases:
            with self.subTest(case=case_name):
                with tempfile.TemporaryDirectory() as tmp:
                    ip = Path(tmp) / "inst.yaml"
                    sp = Path(tmp) / "stream.yaml"
                    ip.write_text(yaml.safe_dump(i_doc, sort_keys=False), encoding="utf-8")
                    sp.write_text(yaml.safe_dump(s_doc, sort_keys=False), encoding="utf-8")
                    proc = subprocess.run(
                        ["helm", "template", "vc-bad", str(chart_dir), "-f", str(ip), "-f", str(sp)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"expected helm failure for {case_name}")
                    self.assertIn(expected_err, proc.stderr)

    def test_planted_faults_are_rejected_by_ws3b_audits(self) -> None:
        nw_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        nw_inst = yaml.safe_load(nw_inst_p.read_text(encoding="utf-8"))["installation"]

        lp_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        lp_stream = yaml.safe_load(lp_p.read_text(encoding="utf-8"))["stream"]
        vs_p = FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"
        vs_stream = yaml.safe_load(vs_p.read_text(encoding="utf-8"))["stream"]
        wk_p = FIXTURES_DIR / "nordwerk" / "streams" / "werkstatt.yaml"
        wk_stream = yaml.safe_load(wk_p.read_text(encoding="utf-8"))["stream"]
        pr_p = FIXTURES_DIR / "nordwerk" / "streams" / "pruefstand.yaml"
        pr_stream = yaml.safe_load(pr_p.read_text(encoding="utf-8"))["stream"]

        _, lp_b = BOUNDARY.render_boundary([nw_inst_p, lp_p], "vc-lagerplanung")
        _, lp_v = BOUNDARY.render_vcluster_values([nw_inst_p, lp_p], "vc-lagerplanung")
        _, vs_b = BOUNDARY.render_boundary([nw_inst_p, vs_p], "vc-versand")
        _, wk_b = BOUNDARY.render_boundary([nw_inst_p, wk_p], "vc-werkstatt")
        _, pr_b = BOUNDARY.render_boundary([nw_inst_p, pr_p], "vc-pruefstand")
        _, pr_v = BOUNDARY.render_vcluster_values([nw_inst_p, pr_p], "vc-pruefstand")

        def _audit_b(docs: list[dict[str, Any]], stream: dict[str, Any]) -> list[str]:
            return audit_complete_boundary_objects(
                docs,
                nw_inst,
                stream,
                appproject_validator=self.appproject_validator,
                app_validator=self.app_validator,
            )

        def _audit_v(vals: dict[str, Any], stream: dict[str, Any]) -> list[str]:
            return audit_complete_vcluster_values(
                vals,
                nw_inst,
                stream,
                vcluster_values_validator=self.vcluster_values_validator,
                compliance=self.compliance,
            )

        # Baselines are clean.
        self.assertEqual(_audit_b(lp_b, lp_stream), [])
        self.assertEqual(_audit_v(lp_v, lp_stream), [])
        self.assertEqual(_audit_b(vs_b, vs_stream), [])
        self.assertEqual(_audit_b(wk_b, wk_stream), [])
        self.assertEqual(_audit_b(pr_b, pr_stream), [])
        self.assertEqual(_audit_v(pr_v, pr_stream), [])

        # 1. Detached leaks (A-09).
        with self.subTest(fault="leak ClusterSPIFFEID on detached"):
            mutated = copy.deepcopy(pr_b)
            mutated.append(copy.deepcopy(next(d for d in lp_b if d["kind"] == "ClusterSPIFFEID")))
            self.assertTrue(any("A09_DETACHED_LEAK_SPIFFE" in m for m in _audit_b(mutated, pr_stream)))

        with self.subTest(fault="leak NodePool on detached"):
            mutated = copy.deepcopy(pr_b)
            mutated.append(copy.deepcopy(next(d for d in vs_b if d["kind"] == "NodePool")))
            self.assertTrue(any("A09_DETACHED_LEAK_NODEPOOL" in m for m in _audit_b(mutated, pr_stream)))

        with self.subTest(fault="leak FlowSchema on detached"):
            mutated = copy.deepcopy(pr_b)
            mutated.append(copy.deepcopy(next(d for d in lp_b if d["kind"] == "FlowSchema")))
            self.assertTrue(any("A09_DETACHED_LEAK_FLOWSCHEMA" in m for m in _audit_b(mutated, pr_stream)))

        with self.subTest(fault="leak AppProject on detached"):
            mutated = copy.deepcopy(pr_b)
            mutated.append(copy.deepcopy(next(d for d in lp_b if d["kind"] == "AppProject")))
            self.assertTrue(any("A09_DETACHED_LEAK_APPPROJECT" in m for m in _audit_b(mutated, pr_stream)))

        with self.subTest(fault="leak gateway HTTPRoute/AgentgatewayPolicy on detached"):
            mutated = copy.deepcopy(pr_b)
            gw_hr = copy.deepcopy(next(d for d in lp_b if d["kind"] == "HTTPRoute"))
            gw_hr["metadata"]["name"] = "workspace-stream-pruefstand-models"
            mutated.append(gw_hr)
            self.assertTrue(any("A09_DETACHED_LEAK_GATEWAY" in m for m in _audit_b(mutated, pr_stream)))

        with self.subTest(fault="leak root Application on sleeping"):
            mutated = copy.deepcopy(wk_b)
            mutated.append(copy.deepcopy(next(d for d in lp_b if d["kind"] == "Application")))
            self.assertTrue(any("W19_ROOT_APP_UNEXPECTED" in m for m in _audit_b(mutated, wk_stream)))

        # 2. Root Application cascading finalizer & automated.prune: true (W37/U17).
        with self.subTest(fault="cascading finalizer and prune=true on root Application"):
            mutated = copy.deepcopy(lp_b)
            ra = next(d for d in mutated if d["kind"] == "Application")
            ra["metadata"]["finalizers"] = [CASCADING_FINALIZER]
            ra["spec"]["syncPolicy"]["automated"]["prune"] = True
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("W37_ROOT_APP_CASCADING_FINALIZER" in m for m in v), v)
            self.assertTrue(any("W37_ROOT_APP_SYNCPOLICY" in m for m in v), v)

        # 3. SPIFFE podSelector widened to control plane (W17).
        with self.subTest(fault="widen ClusterSPIFFEID podSelector to control plane"):
            mutated = copy.deepcopy(lp_b)
            sp = next(d for d in mutated if d["kind"] == "ClusterSPIFFEID")
            sp["spec"]["podSelector"] = {"matchLabels": {"app": "vcluster"}}
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("W17_SPIFFE_POD_SELECTOR" in m for m in v), v)
            self.assertTrue(any("W17_SPIFFE_MATCHES_CONTROL-PLANE" in m for m in v), v)

        # 4. Gateway policy tampering (W9, W10, W11, D5, U21 strict 2A).
        with self.subTest(fault="drop hosted-deny policy on vertraulich Stream"):
            mutated = [
                d
                for d in copy.deepcopy(vs_b)
                if not (d["kind"] == "AgentgatewayPolicy" and d["metadata"]["name"] == "workspace-versand-hosted-deny")
            ]
            self.assertTrue(any("W10_HOSTED_MODEL_CLEARANCE_MISMATCH" in m for m in _audit_b(mutated, vs_stream)))

        with self.subTest(fault="add non-SPIFFE stream-fallback listener or !has(source.spiffeId) fallback (2A)"):
            mutated = copy.deepcopy(vs_b)
            hr = next(d for d in mutated if d["kind"] == "HTTPRoute")
            hr["spec"]["parentRefs"].append(
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "name": "model-gateway",
                    "sectionName": "stream-fallback",
                }
            )
            base_p = next(
                d for d in mutated if d["kind"] == "AgentgatewayPolicy" and d["metadata"]["name"] == "workspace-stream-versand"
            )
            base_p["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"] = [
                "!has(source.spiffeId) && source.unverifiedWorkload.namespace == 'stream-versand'"
            ]
            v = _audit_b(mutated, vs_stream)
            self.assertTrue(any("U21_NON_SPIFFE_FALLBACK_LISTENER" in m for m in v), v)
            self.assertTrue(any("U21_SPIFFE_FALLBACK_FORBIDDEN" in m for m in v), v)

        with self.subTest(fault="tamper rateLimit failureMode, limitOverride, and extAuth on usesKernel=false"):
            mutated = copy.deepcopy(vs_b)
            base_p = next(
                d for d in mutated if d["kind"] == "AgentgatewayPolicy" and d["metadata"]["name"] == "workspace-stream-versand"
            )
            base_p["spec"]["traffic"]["rateLimit"]["global"]["failureMode"] = "FailOpen"
            base_p["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][0]["limitOverride"] = (
                '{"unit":"day","requestsPerUnit":9999999}'
            )
            del base_p["spec"]["traffic"]["extAuth"]
            v = _audit_b(mutated, vs_stream)
            self.assertTrue(any("W11_RL_FAILURE_MODE" in m for m in v), v)
            self.assertTrue(any("W11_RL_DESCRIPTORS" in m for m in v), v)
            self.assertTrue(any("D5_EXT_AUTH_MISMATCH" in m for m in v), v)

            mutated_wk = copy.deepcopy(wk_b)
            wk_p = next(
                d
                for d in mutated_wk
                if d["kind"] == "AgentgatewayPolicy" and d["metadata"]["name"] == "workspace-stream-werkstatt"
            )
            wk_p["spec"]["traffic"]["extAuth"] = {
                "backendRef": {"group": "", "kind": "Service", "name": "nw-kernel-authz", "port": 9001},
                "failureMode": "FailClosed",
                "grpc": {},
            }
            v_wk = _audit_b(mutated_wk, wk_stream)
            self.assertTrue(any("D5_EXT_AUTH_MISMATCH" in m for m in v_wk), v_wk)

        # 5. NodePool nodeClass, runtime label, arch requirement, consolidationPolicy (U15, W22).
        with self.subTest(fault="default nodeClass and missing runtime/arch on sandboxed NodePool"):
            mutated = copy.deepcopy(vs_b)
            np_obj = next(d for d in mutated if d["kind"] == "NodePool")
            np_obj["spec"]["template"]["spec"]["nodeClassRef"]["name"] = nw_inst["pools"]["own"]["nodeClass"]
            del np_obj["spec"]["template"]["metadata"]["labels"][f"{nw_inst['labelPrefix']}/runtime"]
            np_obj["spec"]["template"]["spec"]["requirements"] = [
                r for r in np_obj["spec"]["template"]["spec"]["requirements"] if r["key"] != "kubernetes.io/arch"
            ]
            np_obj["spec"]["disruption"]["consolidationPolicy"] = "WhenEmptyOrUnderutilized"
            v = _audit_b(mutated, vs_stream)
            self.assertTrue(any("U15_NODEPOOL_NODECLASS" in m for m in v), v)
            self.assertTrue(any("U13_U15_NODEPOOL_LABELS" in m for m in v), v)
            self.assertTrue(any("W22_NODEPOOL_REQUIREMENTS" in m for m in v), v)
            self.assertTrue(any("U10_NODEPOOL_CONSOLIDATION" in m for m in v), v)

        with self.subTest(fault="runtime label set to RuntimeClass name instead of 'sandboxed'"):
            mutated = copy.deepcopy(vs_b)
            np_obj = next(d for d in mutated if d["kind"] == "NodePool")
            np_obj["spec"]["template"]["metadata"]["labels"][f"{nw_inst['labelPrefix']}/runtime"] = nw_inst[
                "runtimes"
            ]["sandboxed"]
            v = _audit_b(mutated, vs_stream)
            self.assertTrue(any("U13_U15_NODEPOOL_LABELS" in m for m in v), v)

        # 6. Per-Stream AppProject host destination and wildcard repo (W19).
        with self.subTest(fault="host destination and wildcard repo in AppProject"):
            mutated = copy.deepcopy(lp_b)
            ap = next(d for d in mutated if d["kind"] == "AppProject")
            ap["spec"]["sourceRepos"].append("*")
            ap["spec"]["destinations"].append({"server": HOST_CLUSTER_SERVER, "namespace": "*"})
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("W19_APPPROJECT_WILDCARD_REPO" in m for m in v), v)
            self.assertTrue(any("W19_APPPROJECT_HOST_DEST_FORBIDDEN" in m for m in v), v)

        # 7. OIDC apiVersion skew (B1), kernel audience reuse (D19), weakened CEL lifetime/iat/human rules (M1/M6).
        with self.subTest(fault="wrong OIDC apiVersion v1beta1 on k8s 1.35 ring"):
            mutated = copy.deepcopy(lp_b)
            cm = next(d for d in mutated if d["metadata"]["name"] == "vc-lagerplanung-oidc-auth")
            cfg = yaml.safe_load(cm["data"][OIDC_CONFIG_FILE])
            cfg["apiVersion"] = "apiserver.config.k8s.io/v1beta1"
            cm["data"][OIDC_CONFIG_FILE] = yaml.safe_dump(cfg, sort_keys=False)
            self.assertTrue(any("OIDC_API_VERSION_SKEW" in m for m in _audit_b(mutated, lp_stream)))

        with self.subTest(fault="wrong OIDC apiVersion v1 on synthetic k8s 1.33 ring"):
            legacy_nw = copy.deepcopy(nw_inst)
            legacy_nw["rings"][str(lp_stream["ring"])]["kubernetesVersion"] = "1.33.4"
            mutated = copy.deepcopy(lp_b)
            cm = next(d for d in mutated if d["metadata"]["name"] == "vc-lagerplanung-oidc-auth")
            cfg = yaml.safe_load(cm["data"][OIDC_CONFIG_FILE])
            cfg["apiVersion"] = "apiserver.config.k8s.io/v1"
            cm["data"][OIDC_CONFIG_FILE] = yaml.safe_dump(cfg, sort_keys=False)
            self.assertTrue(
                any(
                    "OIDC_API_VERSION_SKEW" in m
                    for m in audit_complete_boundary_objects(
                        mutated,
                        legacy_nw,
                        lp_stream,
                        appproject_validator=self.appproject_validator,
                        app_validator=self.app_validator,
                    )
                )
            )

        with self.subTest(fault="reuse kernel audience in OIDC config"):
            mutated = copy.deepcopy(lp_b)
            cm = next(d for d in mutated if d["metadata"]["name"] == "vc-lagerplanung-oidc-auth")
            cfg = yaml.safe_load(cm["data"][OIDC_CONFIG_FILE])
            cfg["jwt"][0]["issuer"]["audiences"] = [nw_inst["core"]["kernelAudience"]]
            cm["data"][OIDC_CONFIG_FILE] = yaml.safe_dump(cfg, sort_keys=False)
            self.assertTrue(any("D19_KERNEL_AUDIENCE_REUSED" in m for m in _audit_b(mutated, lp_stream)))

        with self.subTest(fault="weaken OIDC lifetime 900->9000, allow iat>exp, drop iat, regress to in-operator, allow blank sub, or bypass human rule"):
            for expr_idx, weakened in (
                (0, "has(claims.exp) && has(claims.iat) && int(claims.exp) >= int(claims.iat) && int(claims.exp) - int(claims.iat) <= 9000"),
                (0, "has(claims.exp) && has(claims.iat) && int(claims.exp) - int(claims.iat) <= 900"),
                (0, "has(claims.exp) && (!has(claims.iat) || int(claims.exp) - int(claims.iat) <= 900)"),
                (0, "'exp' in claims && 'iat' in claims && claims.exp - claims.iat <= 900"),
                (1, "has(claims.sub) && size(string(claims.sub)) > 0"),
                (2, "!has(claims.human) || true"),
            ):
                mutated = copy.deepcopy(lp_b)
                cm = next(d for d in mutated if d["metadata"]["name"] == "vc-lagerplanung-oidc-auth")
                cfg = yaml.safe_load(cm["data"][OIDC_CONFIG_FILE])
                cfg["jwt"][0]["claimValidationRules"][expr_idx]["expression"] = weakened
                cm["data"][OIDC_CONFIG_FILE] = yaml.safe_dump(cfg, sort_keys=False)
                self.assertTrue(any("OIDC_CLAIM_RULES_MISMATCH" in m for m in _audit_b(mutated, lp_stream)))

        # 8. vCluster values detached leaks & OIDC mount omission (A-05, A-09).
        with self.subTest(fault="leave TLSRoute and ClusterRole enabled on detached"):
            mutated = copy.deepcopy(pr_v)
            mutated["controlPlane"]["tlsRoute"] = {
                "enabled": True,
                "host": "pruefstand.streams.nordwerk.example.org",
                "parentRefs": [{"name": "stream-api-gw", "namespace": "edge-entry"}],
            }
            mutated["rbac"]["clusterRole"]["enabled"] = "auto"
            v = _audit_v(mutated, pr_stream)
            self.assertTrue(any("A09_DETACHED_LEAK_TLSROUTE" in m for m in v), v)
            self.assertTrue(any("A09_RBAC_CLUSTERROLE" in m for m in v), v)

        with self.subTest(fault="drop OIDC mount and arg from vcluster-values"):
            mutated = copy.deepcopy(lp_v)
            mutated["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"] = [
                a for a in mutated["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"] if a != OIDC_AUTH_ARG
            ]
            mutated["controlPlane"]["statefulSet"]["persistence"]["addVolumeMounts"] = []
            v = _audit_v(mutated, lp_stream)
            self.assertTrue(any("A05_OIDC_ARG_MISSING" in m for m in v), v)
            self.assertTrue(any("A05_OIDC_MOUNT_MISSING" in m for m in v), v)

        # 9. FlowSchema wrong priority level, distinguisher, or cross-Stream subject (W28).
        with self.subTest(fault="wrong FlowSchema priority level, distinguisher, and cross-Stream subject"):
            mutated = copy.deepcopy(lp_b)
            fs = next(d for d in mutated if d["kind"] == "FlowSchema")
            fs["spec"]["priorityLevelConfiguration"]["name"] = "workload-high"
            fs["spec"]["distinguisherMethod"]["type"] = "ByNamespace"
            fs["spec"]["rules"][0]["subjects"][0]["serviceAccount"] = {
                "name": "vc-versand",
                "namespace": "stream-versand",
            }
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("W28_PRIORITY_LEVEL" in m for m in v), v)
            self.assertTrue(any("W28_DISTINGUISHER" in m for m in v), v)
            self.assertTrue(any("W28_FLOWSCHEMA_SUBJECT" in m for m in v), v)

        # 10. Standalone boundary completeness + #137 exact 2-segment SPIFFE template rejection on wildcards/extra segments.
        with self.subTest(case="standalone installation renders OIDC/delivery/FlowSchema without SPIFFE/gateway"):
            sa_inst_doc = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
            for sf in sorted((FIXTURES_DIR / "standalone" / "streams").glob("*.yaml")):
                sa_stream_doc = yaml.safe_load(sf.read_text(encoding="utf-8"))
                _, b_docs, _, v_vals = self._render_from_dicts(sa_inst_doc, sa_stream_doc)
                self.assertEqual(
                    audit_complete_boundary_objects(
                        b_docs,
                        sa_inst_doc["installation"],
                        sa_stream_doc["stream"],
                        appproject_validator=self.appproject_validator,
                        app_validator=self.app_validator,
                    ),
                    [],
                )
                self.assertEqual(
                    audit_complete_vcluster_values(
                        v_vals,
                        sa_inst_doc["installation"],
                        sa_stream_doc["stream"],
                        vcluster_values_validator=self.vcluster_values_validator,
                        compliance=self.compliance,
                    ),
                    [],
                )

        with self.subTest(fault="SPIFFE template adds extra path segment or wildcard (#137)"):
            for bad_tpl in (
                f"spiffe://{nw_inst['core']['trustDomain']}/stream/lagerplanung/sa/app",
                f"spiffe://{nw_inst['core']['trustDomain']}/stream/*",
            ):
                mutated = copy.deepcopy(lp_b)
                sp = next(d for d in mutated if d["kind"] == "ClusterSPIFFEID")
                sp["spec"]["spiffeIDTemplate"] = bad_tpl
                v = _audit_b(mutated, lp_stream)
                self.assertTrue(any("W17_SPIFFE_TEMPLATE" in m for m in v), v)

        # 11. WS-INST-2 per-Stream controller RBAC planted faults (SPEC.md §5.6 item 1, W37).
        with self.subTest(fault="wildcard secret read without resourceNames"):
            mutated = copy.deepcopy(lp_b)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "workspace-controller")
            role["rules"][0].pop("resourceNames")
            role["rules"][0]["verbs"].append("list")
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("S56_CONTROLLER_ROLE_SECRETS_RESOURCENAMES" in m for m in v), v)
            self.assertTrue(any("S56_CONTROLLER_ROLE_SECRETS_OVERPRIV" in m for m in v), v)

        with self.subTest(fault="PVC delete verb or wildcard rule or ClusterRole leak"):
            mutated = copy.deepcopy(lp_b)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "workspace-controller")
            role["rules"][2]["verbs"].append("delete")
            role["rules"].append({"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]})
            mutated.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "cluster-admin-leak"}})
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("W37_CONTROLLER_ROLE_PVC_WRITE_FORBIDDEN" in m for m in v), v)
            self.assertTrue(any("S56_CONTROLLER_ROLE_WILDCARD" in m for m in v), v)
            self.assertTrue(any("S56_CLUSTER_RBAC_FORBIDDEN" in m for m in v), v)

        with self.subTest(fault="RoleBinding binds wrong controller ServiceAccount or namespace"):
            mutated = copy.deepcopy(lp_b)
            rb = next(d for d in mutated if d["kind"] == "RoleBinding" and d["metadata"]["name"] == "workspace-controller")
            rb["subjects"][0]["namespace"] = "wrong-ns"
            rb["subjects"][0]["name"] = "cluster-admin"
            v = _audit_b(mutated, lp_stream)
            self.assertTrue(any("S56_CONTROLLER_RB_SUBJECTS" in m for m in v), v)

    def test_ws_inst_2_per_stream_controller_rbac_standalone_and_kernel_integrated(self) -> None:
        """Explicitly proves per-Stream Role/RoleBinding across standalone and kernel-integrated fixtures."""
        all_sets = [
            ("standalone", FIXTURES_DIR / "standalone" / "installation.yaml", FIXTURES_DIR / "standalone" / "streams"),
            ("nordwerk", FIXTURES_DIR / "nordwerk" / "installation.yaml", FIXTURES_DIR / "nordwerk" / "streams"),
            ("suedlicht", FIXTURES_DIR / "suedlicht" / "installation.yaml", FIXTURES_DIR / "suedlicht" / "streams"),
        ]
        for label, inst_path, streams_dir in all_sets:
            inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream = yaml.safe_load(stream_path.read_text(encoding="utf-8"))["stream"]
                name = stream["name"]
                ns = f"stream-{name}"
                with self.subTest(fixture=label, stream=name, usesKernel=stream["usesKernel"]):
                    _, docs = BOUNDARY.render_boundary([inst_path, stream_path], f"vc-{name}")
                    roles = [d for d in docs if d["kind"] == "Role" and d["metadata"]["name"] == "workspace-controller"]
                    rbs = [
                        d
                        for d in docs
                        if d["kind"] == "RoleBinding" and d["metadata"]["name"] == "workspace-controller"
                    ]
                    self.assertEqual(len(roles), 1)
                    self.assertEqual(len(rbs), 1)
                    role = roles[0]
                    rb = rbs[0]
                    self.assertEqual(role["metadata"]["namespace"], ns)
                    self.assertEqual(rb["metadata"]["namespace"], ns)
                    self.assertEqual(
                        rb["subjects"],
                        [
                            {
                                "kind": "ServiceAccount",
                                "name": inst["controller"]["serviceAccount"],
                                "namespace": inst["controller"]["namespace"],
                            }
                        ],
                    )
                    self.assertEqual(
                        rb["roleRef"],
                        {
                            "apiGroup": "rbac.authorization.k8s.io",
                            "kind": "Role",
                            "name": "workspace-controller",
                        },
                    )
                    secret_rules = [r for r in role["rules"] if "secrets" in r.get("resources", [])]
                    self.assertEqual(
                        secret_rules,
                        [
                            {
                                "apiGroups": [""],
                                "resources": ["secrets"],
                                "resourceNames": [f"vc-{name}-access"],
                                "verbs": ["get", "watch"],
                            }
                        ],
                    )
                    self.assertEqual(
                        [d for d in docs if d["kind"] in ("ClusterRole", "ClusterRoleBinding")],
                        [],
                    )

    def test_cel_injection_stream_name_rejected_at_render_time(self) -> None:
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        base_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        for bad_name in ("a' || true || 'b", "1leadingdigit", "a" * 36, "bad/slash"):
            mutated = copy.deepcopy(base_stream)
            mutated["stream"]["name"] = bad_name
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
                yaml.safe_dump(mutated, tf, sort_keys=False)
                bad_path = Path(tf.name)
            try:
                with self.subTest(bad_name=bad_name):
                    proc = subprocess.run(
                        [
                            "helm",
                            "template",
                            "vc-bad",
                            str(REPO_ROOT / "charts" / "boundary"),
                            "-f",
                            str(inst_path),
                            "-f",
                            str(bad_path),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"crafted stream.name {bad_name!r} must fail Helm render")
            finally:
                bad_path.unlink(missing_ok=True)


    def test_private_ca_renders_certificate_authority_and_rejects_private_key_or_malformed_pem(self) -> None:
        ca_dir = FIXTURES_DIR / "private-ca"
        ca_inst = yaml.safe_load((ca_dir / "installation.yaml").read_text(encoding="utf-8"))
        quarz_stream = yaml.safe_load((ca_dir / "streams" / "quarz.yaml").read_text(encoding="utf-8"))

        _, rendered = BOUNDARY.render_boundary([
            ca_dir / "installation.yaml",
            ca_dir / "streams" / "quarz.yaml",
        ])
        violations = audit_complete_boundary_objects(
            rendered,
            ca_inst["installation"],
            quarz_stream["stream"],
            appproject_validator=self.appproject_validator,
            app_validator=self.app_validator,
        )
        self.assertEqual(violations, [], f"private-ca boundary audit failed: {violations}")
        oidc_cm = next(d for d in rendered if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "vc-quarz-oidc-auth")
        auth_cfg = yaml.safe_load(oidc_cm["data"][OIDC_CONFIG_FILE])
        self.assertEqual(
            auth_cfg["jwt"][0]["issuer"]["certificateAuthority"].strip(),
            ca_inst["installation"]["identity"]["certificateAuthority"].strip(),
        )

        # When omitted (nordwerk), certificateAuthority MUST NOT be emitted.
        _, nw_rendered = BOUNDARY.render_boundary([
            FIXTURES_DIR / "nordwerk" / "installation.yaml",
            FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml",
        ])
        nw_cm = next(d for d in nw_rendered if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "vc-lagerplanung-oidc-auth")
        nw_auth = yaml.safe_load(nw_cm["data"][OIDC_CONFIG_FILE])
        self.assertNotIn("certificateAuthority", nw_auth["jwt"][0]["issuer"])

        # Private key, malformed PEM, empty/null, non-CERTIFICATE block, bare CR, concatenated certs,
        # padded headers, and oversized CA all fail closed.
        pk_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pk_ftr = "-----END " + "PRIVATE KEY-----"
        valid_ca = ca_inst["installation"]["identity"]["certificateAuthority"].strip()
        for label, bad_ca in (
            ("private-key", f"{pk_hdr}\nMIIBVQ==\n{pk_ftr}\n"),
            ("lowercase-private-key", "-----begin " + "private key-----\nMIIBVQ==\n-----end " + "private key-----\n"),
            ("malformed-pem", "not-a-pem"),
            ("empty-string", ""),
            ("explicit-null", None),
            ("public-key-block", "-----BEGIN PUBLIC KEY-----\nMFkwEw==\n-----END PUBLIC KEY-----\n"),
            ("bare-cr-between-certs", f"{valid_ca}\r{valid_ca}\n"),
            ("concatenated-end-begin", f"{valid_ca}{valid_ca}\n"),
            ("padded-begin-header", f"  {valid_ca}\n"),
            ("oversized", ca_inst["installation"]["identity"]["certificateAuthority"] * 120),
        ):
            with self.subTest(bad_ca=label):
                mutated = copy.deepcopy(ca_inst)
                mutated["installation"]["identity"]["certificateAuthority"] = bad_ca
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
                    yaml.safe_dump(mutated, fh, sort_keys=False)
                    tmp_inst = Path(fh.name)
                try:
                    with self.assertRaises(AssertionError, msg=f"expected boundary render failure for {label}"):
                        BOUNDARY.render_boundary([tmp_inst, ca_dir / "streams" / "quarz.yaml"])
                finally:
                    tmp_inst.unlink(missing_ok=True)

    def test_sandboxed_nodepool_label_families_and_nested_virtualization_floor(self) -> None:
        """Verifies <prefix>/runtime: sandboxed label, optional sandboxedInstanceFamilies, and nested-virt floor."""

        def _render_pair(inst_doc: dict[str, Any], stream_doc: dict[str, Any]) -> list[dict[str, Any]]:
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f_i:
                yaml.safe_dump(inst_doc, f_i, sort_keys=False)
                p_i = Path(f_i.name)
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f_s:
                yaml.safe_dump(stream_doc, f_s, sort_keys=False)
                p_s = Path(f_s.name)
            try:
                _, docs = BOUNDARY.render_boundary([p_i, p_s])
                return docs
            finally:
                p_i.unlink(missing_ok=True)
                p_s.unlink(missing_ok=True)

        # Cover both kernel-integrated (nordwerk) and standalone (no core, usesKernel: false).
        for vocab, sandboxed_stream_file, default_own_stream_file, bigger_size, bigger_expected in (
            ("nordwerk", "versand.yaml", "werkstatt.yaml", "large", {"cpu": "64", "memory": "128Gi"}),
            ("standalone", "atelier.yaml", "studio.yaml", "medium", {"cpu": "16", "memory": "32Gi"}),
        ):
            base_inst = yaml.safe_load((FIXTURES_DIR / vocab / "installation.yaml").read_text(encoding="utf-8"))
            sb_stream = yaml.safe_load(
                (FIXTURES_DIR / vocab / "streams" / sandboxed_stream_file).read_text(encoding="utf-8")
            )
            sb_stream["stream"]["pool"] = "own"
            sb_stream["stream"]["runtime"] = "sandboxed"
            sb_stream["stream"]["lifecycle"] = "active"
            sb_stream["stream"]["size"] = "small"

            def_stream = yaml.safe_load(
                (FIXTURES_DIR / vocab / "streams" / default_own_stream_file).read_text(encoding="utf-8")
            )
            def_stream["stream"]["pool"] = "own"
            def_stream["stream"]["runtime"] = "default"
            def_stream["stream"]["lifecycle"] = "active"
            def_stream["stream"]["size"] = "small"

            prefix = base_inst["installation"]["labelPrefix"]

            # 1. Default omitted optional fields -> bare-metal 96/192Gi floor, 3 requirements, runtime: "sandboxed".
            with self.subTest(vocab=vocab, case="omitted-bare-metal-default"):
                docs = _render_pair(base_inst, sb_stream)
                violations = audit_complete_boundary_objects(
                    docs,
                    base_inst["installation"],
                    sb_stream["stream"],
                    appproject_validator=self.appproject_validator,
                    app_validator=self.app_validator,
                )
                self.assertEqual(violations, [], violations)
                np_obj = next(d for d in docs if d["kind"] == "NodePool")
                ns_obj = next(d for d in docs if d["kind"] == "Namespace")
                self.assertEqual(np_obj["spec"]["limits"], {"cpu": "96", "memory": "192Gi"})
                self.assertEqual(
                    np_obj["spec"]["template"]["metadata"]["labels"][f"{prefix}/runtime"],
                    "sandboxed",
                )
                self.assertEqual(
                    np_obj["spec"]["template"]["metadata"]["labels"][f"{prefix}/runtime"],
                    ns_obj["metadata"]["labels"][f"{prefix}/runtime"],
                )
                self.assertEqual(len(np_obj["spec"]["template"]["spec"]["requirements"]), 3)

            # 2. Nested-virt + sandboxedInstanceFamilies: ["m7i"] -> 4/16Gi floor on small (fits m7i.xlarge),
            #    bigger sizes scale 2x above floor, karpenter.k8s.aws/instance-family on sandboxed own NodePool ONLY.
            with self.subTest(vocab=vocab, case="nested-virt-with-families"):
                nv_inst = copy.deepcopy(base_inst)
                nv_inst["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i"]
                nv_inst["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True

                docs_small = _render_pair(nv_inst, sb_stream)
                violations = audit_complete_boundary_objects(
                    docs_small,
                    nv_inst["installation"],
                    sb_stream["stream"],
                    appproject_validator=self.appproject_validator,
                    app_validator=self.app_validator,
                )
                self.assertEqual(violations, [], violations)
                np_small = next(d for d in docs_small if d["kind"] == "NodePool")
                self.assertEqual(np_small["spec"]["limits"], {"cpu": "4", "memory": "16Gi"})
                self.assertEqual(
                    np_small["spec"]["template"]["metadata"]["labels"][f"{prefix}/runtime"],
                    "sandboxed",
                )
                self.assertIn(
                    {"key": "karpenter.k8s.aws/instance-family", "operator": "In", "values": ["m7i"]},
                    np_small["spec"]["template"]["spec"]["requirements"],
                )

                # Planted faults on nested-virt + families NodePool must be caught by auditor.
                bad_limits = copy.deepcopy(docs_small)
                next(d for d in bad_limits if d["kind"] == "NodePool")["spec"]["limits"] = {
                    "cpu": "96",
                    "memory": "192Gi",
                }
                self.assertTrue(
                    any(
                        "W22_NODEPOOL_LIMITS" in m
                        for m in audit_complete_boundary_objects(
                            bad_limits,
                            nv_inst["installation"],
                            sb_stream["stream"],
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        )
                    )
                )
                bad_runtime_lbl = copy.deepcopy(docs_small)
                next(d for d in bad_runtime_lbl if d["kind"] == "NodePool")["spec"]["template"]["metadata"][
                    "labels"
                ][f"{prefix}/runtime"] = nv_inst["installation"]["runtimes"]["sandboxed"]
                self.assertTrue(
                    any(
                        "U13_U15_NODEPOOL_LABELS" in m
                        for m in audit_complete_boundary_objects(
                            bad_runtime_lbl,
                            nv_inst["installation"],
                            sb_stream["stream"],
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        )
                    )
                )
                dropped_fam = copy.deepcopy(docs_small)
                np_drop = next(d for d in dropped_fam if d["kind"] == "NodePool")
                np_drop["spec"]["template"]["spec"]["requirements"] = [
                    r
                    for r in np_drop["spec"]["template"]["spec"]["requirements"]
                    if r["key"] != "karpenter.k8s.aws/instance-family"
                ]
                self.assertTrue(
                    any(
                        "W22_NODEPOOL_REQUIREMENTS" in m
                        for m in audit_complete_boundary_objects(
                            dropped_fam,
                            nv_inst["installation"],
                            sb_stream["stream"],
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        )
                    )
                )

                # Bigger size (2x workloads > nested-virt 4/16Gi floor and < bare-metal 96/192Gi floor).
                sb_bigger = copy.deepcopy(sb_stream)
                sb_bigger["stream"]["size"] = bigger_size
                docs_bigger = _render_pair(nv_inst, sb_bigger)
                np_bigger = next(d for d in docs_bigger if d["kind"] == "NodePool")
                self.assertEqual(np_bigger["spec"]["limits"], bigger_expected)

                # Default-runtime own Stream on the same installation MUST NOT get instance-family or runtime label,
                # and keeps the default 4/8Gi floor.
                docs_def = _render_pair(nv_inst, def_stream)
                violations_def = audit_complete_boundary_objects(
                    docs_def,
                    nv_inst["installation"],
                    def_stream["stream"],
                    appproject_validator=self.appproject_validator,
                    app_validator=self.app_validator,
                )
                self.assertEqual(violations_def, [], violations_def)
                np_def = next(d for d in docs_def if d["kind"] == "NodePool")
                self.assertEqual(np_def["spec"]["limits"], {"cpu": "4", "memory": "8Gi"})
                self.assertNotIn(f"{prefix}/runtime", np_def["spec"]["template"]["metadata"]["labels"])
                self.assertFalse(
                    any(
                        r["key"] == "karpenter.k8s.aws/instance-family"
                        for r in np_def["spec"]["template"]["spec"]["requirements"]
                    )
                )

                # Planted fault: leaking instance-family onto a default-runtime NodePool must be caught.
                leaked_def = copy.deepcopy(docs_def)
                next(d for d in leaked_def if d["kind"] == "NodePool")["spec"]["template"]["spec"][
                    "requirements"
                ].append({"key": "karpenter.k8s.aws/instance-family", "operator": "In", "values": ["m7i"]})
                self.assertTrue(
                    any(
                        "W22_NODEPOOL_REQUIREMENTS" in m
                        for m in audit_complete_boundary_objects(
                            leaked_def,
                            nv_inst["installation"],
                            def_stream["stream"],
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        )
                    )
                )

                # Shared pool and detached own pool still omit NodePool.
                sb_shared = copy.deepcopy(sb_stream)
                sb_shared["stream"]["pool"] = "shared"
                self.assertEqual([d for d in _render_pair(nv_inst, sb_shared) if d["kind"] == "NodePool"], [])

                sb_detached = copy.deepcopy(sb_stream)
                sb_detached["stream"]["lifecycle"] = "detached"
                self.assertEqual([d for d in _render_pair(nv_inst, sb_detached) if d["kind"] == "NodePool"], [])

            # 3. Multiple families (including exact 16-family max boundary) with sandboxedNestedVirtualization: false
            #    -> bare-metal 96/192Gi floor + families.
            with self.subTest(vocab=vocab, case="bare-metal-explicit-false-with-multiple-families"):
                bm_inst = copy.deepcopy(base_inst)
                bm_inst["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i", "c7i"]
                bm_inst["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = False
                docs_bm = _render_pair(bm_inst, sb_stream)
                violations_bm = audit_complete_boundary_objects(
                    docs_bm,
                    bm_inst["installation"],
                    sb_stream["stream"],
                    appproject_validator=self.appproject_validator,
                    app_validator=self.app_validator,
                )
                self.assertEqual(violations_bm, [], violations_bm)
                np_bm = next(d for d in docs_bm if d["kind"] == "NodePool")
                self.assertEqual(np_bm["spec"]["limits"], {"cpu": "96", "memory": "192Gi"})
                self.assertIn(
                    {"key": "karpenter.k8s.aws/instance-family", "operator": "In", "values": ["m7i", "c7i"]},
                    np_bm["spec"]["template"]["spec"]["requirements"],
                )
                # Planted fault: giving nested-virt 4/16Gi floor when sandboxedNestedVirtualization is false.
                bad_bm_limits = copy.deepcopy(docs_bm)
                next(d for d in bad_bm_limits if d["kind"] == "NodePool")["spec"]["limits"] = {
                    "cpu": "4",
                    "memory": "16Gi",
                }
                self.assertTrue(
                    any(
                        "W22_NODEPOOL_LIMITS" in m
                        for m in audit_complete_boundary_objects(
                            bad_bm_limits,
                            bm_inst["installation"],
                            sb_stream["stream"],
                            appproject_validator=self.appproject_validator,
                            app_validator=self.app_validator,
                        )
                    )
                )

            # 4. sandboxedNestedVirtualization: true without sandboxedInstanceFamilies -> 4/16Gi floor, 3 requirements.
            with self.subTest(vocab=vocab, case="nested-virt-without-families"):
                nv_only_inst = copy.deepcopy(base_inst)
                nv_only_inst["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
                docs_nv_only = _render_pair(nv_only_inst, sb_stream)
                violations_nv_only = audit_complete_boundary_objects(
                    docs_nv_only,
                    nv_only_inst["installation"],
                    sb_stream["stream"],
                    appproject_validator=self.appproject_validator,
                    app_validator=self.app_validator,
                )
                self.assertEqual(violations_nv_only, [], violations_nv_only)
                np_nv_only = next(d for d in docs_nv_only if d["kind"] == "NodePool")
                self.assertEqual(np_nv_only["spec"]["limits"], {"cpu": "4", "memory": "16Gi"})
                self.assertEqual(len(np_nv_only["spec"]["template"]["spec"]["requirements"]), 3)

        # 4b. Exact 16-family boundary and fractional/millicore/Mi/over-bare-metal workload scaling through Helm.
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        nw_own_sb = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        nw_own_sb["stream"]["pool"] = "own"
        nw_own_sb["stream"]["runtime"] = "sandboxed"
        nw_own_sb["stream"]["lifecycle"] = "active"

        sixteen_families = [
            "m5", "m6i", "m6a", "m7i", "m7a", "c5", "c6i", "c6a",
            "c7i", "c7a", "r5", "r6i", "r6a", "r7i", "i3en", "a123456789012345",
        ]
        inst_16 = copy.deepcopy(nw_inst)
        inst_16["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = sixteen_families
        inst_16["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
        docs_16 = _render_pair(inst_16, nw_own_sb)
        np_16 = next(d for d in docs_16 if d["kind"] == "NodePool")
        self.assertIn(
            {"key": "karpenter.k8s.aws/instance-family", "operator": "In", "values": sixteen_families},
            np_16["spec"]["template"]["spec"]["requirements"],
        )

        for label, wl_cpu, wl_mem, nested, exp_cpu, exp_mem in (
            ("millicore-clamped-nv", "500m", "512Mi", True, "4", "16Gi"),
            ("millicore-above-nv-floor", "2500m", "9Gi", True, "5", "18Gi"),
            ("millicore-clamped-bm", "2500m", "9Gi", False, "96", "192Gi"),
            ("above-bm-floor", "64", "128Gi", False, "128", "256Gi"),
        ):
            with self.subTest(scaling=label):
                inst_sc = copy.deepcopy(nw_inst)
                inst_sc["installation"]["sizes"]["small"]["workloads"]["cpu"] = wl_cpu
                inst_sc["installation"]["sizes"]["small"]["workloads"]["memory"] = wl_mem
                inst_sc["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = nested
                st_sc = copy.deepcopy(nw_own_sb)
                st_sc["stream"]["size"] = "small"
                docs_sc = _render_pair(inst_sc, st_sc)
                np_sc = next(d for d in docs_sc if d["kind"] == "NodePool")
                self.assertEqual(np_sc["spec"]["limits"], {"cpu": exp_cpu, "memory": exp_mem})

        # 5. Fail-closed validation in charts/boundary for malformed pools.own fields (including on pool=shared!).
        nw_shared = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        nw_detached = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "pruefstand.yaml").read_text(encoding="utf-8")
        )
        bad_own_cases: list[tuple[str, dict[str, Any]]] = [
            ("empty-families", {"sandboxedInstanceFamilies": []}),
            ("over-16-families", {"sandboxedInstanceFamilies": [f"m{i}i" for i in range(17)]}),
            ("duplicate-families", {"sandboxedInstanceFamilies": ["m7i", "m7i"]}),
            ("full-instance-type", {"sandboxedInstanceFamilies": ["m7i.xlarge"]}),
            ("uppercase-family", {"sandboxedInstanceFamilies": ["M7i"]}),
            ("single-char-family", {"sandboxedInstanceFamilies": ["m"]}),
            ("leading-digit-family", {"sandboxedInstanceFamilies": ["7i"]}),
            ("hyphen-family", {"sandboxedInstanceFamilies": ["m7i-flex"]}),
            ("17-char-family", {"sandboxedInstanceFamilies": ["a1234567890123456"]}),
            ("newline-family", {"sandboxedInstanceFamilies": ["m7i\n"]}),
            ("non-string-family", {"sandboxedInstanceFamilies": [123]}),
            ("null-element-family", {"sandboxedInstanceFamilies": [None]}),
            ("empty-element-family", {"sandboxedInstanceFamilies": [""]}),
            ("bool-element-family", {"sandboxedInstanceFamilies": [True]}),
            ("string-families", {"sandboxedInstanceFamilies": "m7i"}),
            ("null-families", {"sandboxedInstanceFamilies": None}),
            ("string-nested-virt", {"sandboxedNestedVirtualization": "true"}),
            ("int-nested-virt", {"sandboxedNestedVirtualization": 1}),
            ("null-nested-virt", {"sandboxedNestedVirtualization": None}),
            ("unknown-own-key", {"sandboxedInstanceFamily": ["m7i"]}),
        ]
        for label, extra in bad_own_cases:
            for stream_label, stream_doc in (
                ("own-sandboxed", nw_own_sb),
                ("shared-default", nw_shared),
                ("detached-own", nw_detached),
            ):
                with self.subTest(bad_own=label, stream=stream_label):
                    mutated = copy.deepcopy(nw_inst)
                    mutated["installation"]["pools"]["own"].update(extra)
                    with self.assertRaises(
                        AssertionError,
                        msg=f"expected boundary render failure for {label} on {stream_label}",
                    ):
                        _render_pair(mutated, stream_doc)

        # 6. Structural fail-closed cases: missing/null/non-map pools, pools.own, or runtimes.
        def _mutate_inst(mutator: Any) -> dict[str, Any]:
            m = copy.deepcopy(nw_inst)
            mutator(m["installation"])
            return m

        structural_cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
            ("pools-null-own", _mutate_inst(lambda i: i.__setitem__("pools", None)), nw_own_sb),
            ("pools-non-map-own", _mutate_inst(lambda i: i.__setitem__("pools", "bad")), nw_own_sb),
            ("pools-own-null-own", _mutate_inst(lambda i: i["pools"].__setitem__("own", None)), nw_own_sb),
            ("pools-own-non-map-shared", _mutate_inst(lambda i: i["pools"].__setitem__("own", "bad")), nw_shared),
            ("pools-own-empty-shared", _mutate_inst(lambda i: i["pools"].__setitem__("own", {})), nw_shared),
            ("pools-own-empty-own", _mutate_inst(lambda i: i["pools"].__setitem__("own", {})), nw_own_sb),
            ("runtimes-missing-sandboxed", _mutate_inst(lambda i: i.pop("runtimes")), nw_own_sb),
            ("runtimes-null-sandboxed", _mutate_inst(lambda i: i.__setitem__("runtimes", None)), nw_own_sb),
            ("runtimes-non-map-sandboxed", _mutate_inst(lambda i: i.__setitem__("runtimes", "kata")), nw_own_sb),
            (
                "runtimes-sandboxed-bad-dns",
                _mutate_inst(lambda i: i["runtimes"].__setitem__("sandboxed", "BAD_RT!")),
                nw_own_sb,
            ),
        ]
        for label, bad_inst_doc, stream_doc in structural_cases:
            with self.subTest(structural_bad=label):
                with self.assertRaises(AssertionError, msg=f"expected boundary render failure for {label}"):
                    _render_pair(bad_inst_doc, stream_doc)

    def test_pools_controlplane_tolerations_every_cp_pod_vcluster_chart_and_fail_closed(self) -> None:
        snapshots_mod = _load_module("nexus_ws3b_snapshots_cp_tol", REPO_ROOT / "charts" / "tests" / "test_snapshots.py")

        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        sa_inst = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
        cp_tols = [
            {
                "key": "fabrik.example.org/pool",
                "operator": "Equal",
                "value": "steuerung",
                "effect": "NoSchedule",
            },
            {
                "key": "node-role.kubernetes.io/control-plane",
                "operator": "Exists",
                "effect": "NoSchedule",
            },
        ]

        # 1. Existing fixtures without pools.controlPlane.tolerations emit NO tolerations on ANY CP pod or vCluster values.
        sa_atelier_admin = yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml").read_text(encoding="utf-8"))
        sa_atelier_admin["stream"]["access"] = "admin"
        sa_atelier_admin["stream"].pop("delivery", None)
        baseline_cases = (
            ("nordwerk-shared-gitops", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))),
            ("nordwerk-own-admin", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))),
            ("standalone-shared-gitops", sa_inst, yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml").read_text(encoding="utf-8"))),
            ("standalone-shared-admin", sa_inst, sa_atelier_admin),
            ("standalone-own-gitops", sa_inst, yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "studio.yaml").read_text(encoding="utf-8"))),
        )
        for label, inst_doc, stream_doc in baseline_cases:
            with self.subTest(omitted=label):
                _, b_docs, _, v_vals = self._render_from_dicts(inst_doc, stream_doc)
                self.assertEqual(BOUNDARY.audit_boundary_manifests(b_docs, inst_doc["installation"], stream_doc["stream"], self.compliance), [])
                self.assertEqual(
                    audit_complete_vcluster_values(
                        v_vals,
                        inst_doc["installation"],
                        stream_doc["stream"],
                        vcluster_values_validator=self.vcluster_values_validator,
                        compliance=self.compliance,
                    ),
                    [],
                )
                self.assertEqual(
                    snapshots_mod.audit_snapshot_manifests(b_docs, inst_doc["installation"], stream_doc["stream"], self.compliance),
                    [],
                )
                coredns = next(d for d in b_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")
                self.assertNotIn("tolerations", coredns["spec"]["template"]["spec"])
                self.assertNotIn("tolerations", v_vals["controlPlane"]["statefulSet"]["scheduling"])
                if stream_doc["stream"]["access"] == "admin" and stream_doc["stream"]["lifecycle"] != "detached":
                    cron = next(d for d in b_docs if d["kind"] == "CronJob")
                    presync = next(d for d in b_docs if d["kind"] == "Job")
                    self.assertNotIn("tolerations", cron["spec"]["jobTemplate"]["spec"]["template"]["spec"])
                    self.assertNotIn("tolerations", presync["spec"]["template"]["spec"])

        # 2. Configured pools.controlPlane.tolerations lands on EVERY control-plane pod template
        #    (vCluster StatefulSet values, CoreDNS Deployment, Snapshot CronJob, PreSync Job)
        #    across Kernel-Integrated & Standalone, shared & own, active/admin & gitops & detached,
        #    and NEVER leaks onto workload pods or NodePools.
        configured_cases = (
            ("nordwerk-shared-gitops", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))),
            ("nordwerk-own-admin-sandboxed", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))),
            ("nordwerk-own-sleeping-gitops", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "werkstatt.yaml").read_text(encoding="utf-8"))),
            ("nordwerk-detached", nw_inst, yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "pruefstand.yaml").read_text(encoding="utf-8"))),
            ("standalone-shared-gitops", sa_inst, yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml").read_text(encoding="utf-8"))),
            ("standalone-shared-admin", sa_inst, sa_atelier_admin),
            ("standalone-own-gitops", sa_inst, yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "studio.yaml").read_text(encoding="utf-8"))),
        )
        for label, base_inst_doc, stream_doc in configured_cases:
            inst_doc = copy.deepcopy(base_inst_doc)
            inst_doc["installation"]["pools"]["controlPlane"]["tolerations"] = copy.deepcopy(cp_tols)
            inst = inst_doc["installation"]
            stream = stream_doc["stream"]
            with self.subTest(configured=label):
                _, b_docs, _, v_vals = self._render_from_dicts(inst_doc, stream_doc)
                self.assertEqual(BOUNDARY.audit_boundary_manifests(b_docs, inst, stream, self.compliance), [])
                self.assertEqual(
                    audit_complete_boundary_objects(
                        b_docs,
                        inst,
                        stream,
                        appproject_validator=self.appproject_validator,
                        app_validator=self.app_validator,
                    ),
                    [],
                )
                self.assertEqual(
                    audit_complete_vcluster_values(
                        v_vals,
                        inst,
                        stream,
                        vcluster_values_validator=self.vcluster_values_validator,
                        compliance=self.compliance,
                    ),
                    [],
                )
                self.assertEqual(snapshots_mod.audit_snapshot_manifests(b_docs, inst, stream, self.compliance), [])

                coredns = next(d for d in b_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")
                self.assertEqual(coredns["spec"]["template"]["spec"]["tolerations"], cp_tols)
                self.assertEqual(v_vals["controlPlane"]["statefulSet"]["scheduling"]["tolerations"], cp_tols)

                if stream["access"] == "admin" and stream["lifecycle"] != "detached":
                    cron = next(d for d in b_docs if d["kind"] == "CronJob")
                    presync = next(d for d in b_docs if d["kind"] == "Job")
                    self.assertEqual(cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["tolerations"], cp_tols)
                    self.assertEqual(presync["spec"]["template"]["spec"]["tolerations"], cp_tols)

                # Workload isolation: enforceTolerations and Karpenter NodePool MUST NEVER carry CP tolerations.
                expected_wl_tols = (
                    [f"{inst['labelPrefix']}/pool={stream['name']}:NoSchedule"] if stream["pool"] == "own" else []
                )
                self.assertEqual(v_vals["sync"]["toHost"]["pods"]["enforceTolerations"], expected_wl_tols)
                np_obj = next((d for d in b_docs if d["kind"] == "NodePool"), None)
                if np_obj is not None:
                    self.assertEqual(
                        np_obj["spec"]["template"]["spec"]["taints"],
                        [{"key": f"{inst['labelPrefix']}/pool", "value": stream["name"], "effect": "NoSchedule"}],
                    )

        # 3. Planted faults: dropping tolerations when configured or injecting them when omitted must fail auditors.
        nw_tol_inst = copy.deepcopy(nw_inst)
        nw_tol_inst["installation"]["pools"]["controlPlane"]["tolerations"] = copy.deepcopy(cp_tols)
        nw_admin_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        _, b_tol, _, v_tol = self._render_from_dicts(nw_tol_inst, nw_admin_stream)
        _, b_plain, _, v_plain = self._render_from_dicts(nw_inst, nw_admin_stream)

        dropped_cd = copy.deepcopy(b_tol)
        next(d for d in dropped_cd if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")["spec"]["template"]["spec"].pop("tolerations")
        self.assertTrue(
            any("U10_COREDNS_TOLERATIONS" in m for m in BOUNDARY.audit_boundary_manifests(dropped_cd, nw_tol_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )
        dropped_cron = copy.deepcopy(b_tol)
        next(d for d in dropped_cron if d["kind"] == "CronJob")["spec"]["jobTemplate"]["spec"]["template"]["spec"].pop("tolerations")
        self.assertTrue(
            any("U10_SNAP_TOLERATIONS" in m for m in snapshots_mod.audit_snapshot_manifests(dropped_cron, nw_tol_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )
        dropped_presync = copy.deepcopy(b_tol)
        next(d for d in dropped_presync if d["kind"] == "Job")["spec"]["template"]["spec"].pop("tolerations")
        self.assertTrue(
            any("U10_SNAP_TOLERATIONS" in m for m in snapshots_mod.audit_snapshot_manifests(dropped_presync, nw_tol_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )
        dropped_vc = copy.deepcopy(v_tol)
        dropped_vc["controlPlane"]["statefulSet"]["scheduling"].pop("tolerations")
        self.assertTrue(
            any("U10_CP_TOLERATIONS" in m for m in BOUNDARY.audit_rendered_vcluster_values(dropped_vc, nw_tol_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )
        injected_cd = copy.deepcopy(b_plain)
        next(d for d in injected_cd if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")["spec"]["template"]["spec"]["tolerations"] = cp_tols
        self.assertTrue(
            any("U10_COREDNS_UNEXPECTED_TOLERATIONS" in m for m in BOUNDARY.audit_boundary_manifests(injected_cd, nw_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )
        injected_vc = copy.deepcopy(v_plain)
        injected_vc["controlPlane"]["statefulSet"]["scheduling"]["tolerations"] = cp_tols
        self.assertTrue(
            any("U10_CP_UNEXPECTED_TOLERATIONS" in m for m in BOUNDARY.audit_rendered_vcluster_values(injected_vc, nw_inst["installation"], nw_admin_stream["stream"], self.compliance))
        )

        # 4. Real pinned vCluster chart render proof when VCLUSTER_CHART_ARCHIVE is present.
        if self.vcluster_archive is not None:
            for label, vals_obj, expected in (
                ("configured", v_tol, cp_tols),
                ("omitted", v_plain, None),
            ):
                with self.subTest(real_vcluster_chart=label):
                    with tempfile.TemporaryDirectory() as tmp:
                        vp = Path(tmp) / "values.yaml"
                        vp.write_text(yaml.safe_dump(vals_obj, sort_keys=False), encoding="utf-8")
                        proc = subprocess.run(
                            [
                                "helm",
                                "template",
                                "vc-versand",
                                str(self.vcluster_archive),
                                "-n",
                                "stream-versand",
                                "-f",
                                str(vp),
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        vc_docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
                        sts = next(d for d in vc_docs if d["kind"] == "StatefulSet")
                        sts_spec = sts["spec"]["template"]["spec"]
                        if expected is not None:
                            self.assertEqual(sts_spec.get("tolerations"), expected)
                        else:
                            self.assertNotIn("tolerations", sts_spec)

        # 5. Fail-closed validation in BOTH charts/boundary and charts/vcluster-values across lifecycles.
        nw_gitops = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        nw_detached = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "pruefstand.yaml").read_text(encoding="utf-8"))
        bad_cp_cases: list[tuple[str, dict[str, Any]]] = [
            ("empty-tolerations", {"tolerations": []}),
            (
                "over-8-tolerations",
                {
                    "tolerations": [
                        {"key": f"k{i}", "operator": "Equal", "value": f"v{i}", "effect": "NoSchedule"}
                        for i in range(9)
                    ]
                },
            ),
            (
                "duplicate-tolerations",
                {
                    "tolerations": [
                        {"key": "pool", "operator": "Equal", "value": "cp", "effect": "NoSchedule"},
                        {"effect": "NoSchedule", "value": "cp", "operator": "Equal", "key": "pool"},
                    ]
                },
            ),
            ("missing-key", {"tolerations": [{"operator": "Exists", "effect": "NoSchedule"}]}),
            ("empty-key", {"tolerations": [{"key": "", "operator": "Exists", "effect": "NoSchedule"}]}),
            ("exists-with-value", {"tolerations": [{"key": "pool", "operator": "Exists", "value": "cp", "effect": "NoSchedule"}]}),
            ("equal-missing-value", {"tolerations": [{"key": "pool", "operator": "Equal", "effect": "NoSchedule"}]}),
            ("invalid-effect", {"tolerations": [{"key": "pool", "operator": "Exists", "effect": "Evict"}]}),
            ("unknown-tol-field", {"tolerations": [{"key": "pool", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30}]}),
            ("null-tolerations", {"tolerations": None}),
            ("string-tolerations", {"tolerations": "pool=cp:NoSchedule"}),
            ("unknown-cp-key", {"taints": []}),
        ]
        for label, extra in bad_cp_cases:
            for stream_label, stream_doc in (
                ("active-admin", nw_admin_stream),
                ("active-gitops", nw_gitops),
                ("detached", nw_detached),
            ):
                with self.subTest(bad_cp=label, stream=stream_label):
                    mutated = copy.deepcopy(nw_inst)
                    mutated["installation"]["pools"]["controlPlane"].update(extra)
                    with tempfile.TemporaryDirectory() as tmp:
                        tmp_dir = Path(tmp)
                        inst_p = tmp_dir / "installation.yaml"
                        stream_p = tmp_dir / "stream.yaml"
                        inst_p.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                        stream_p.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")
                        with self.assertRaises(AssertionError, msg=f"charts/boundary must fail closed for {label} ({stream_label})"):
                            BOUNDARY.render_boundary([inst_p, stream_p], release_name=f"vc-{stream_doc['stream']['name']}")
                        with self.assertRaises(AssertionError, msg=f"charts/vcluster-values must fail closed for {label} ({stream_label})"):
                            BOUNDARY.render_vcluster_values([inst_p, stream_p], release_name=f"vc-{stream_doc['stream']['name']}")


if __name__ == "__main__":
    unittest.main()
