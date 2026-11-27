#!/usr/bin/env python3
# Feature: WS1d
"""Offline render, Argo CD & vCluster CRD/values schema, Go-template, W1/W7/W18/W19/W32/W37, and planted-fault tests for charts/installation."""

from __future__ import annotations

import copy
from datetime import date, datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "installation"
SCHEMAS_DIR = REPO_ROOT / "charts" / "tests" / "schemas"
PROVENANCE_PATH = SCHEMAS_DIR / "argocd-v3.6.1-provenance.json"
VCLUSTER_VALUES_SCHEMA_PATH = SCHEMAS_DIR / "vcluster-v0.38.0-values.schema.json"
INSTALLATION_SCHEMA_PATH = REPO_ROOT / "schemas" / "installation.schema.json"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
SUPPLY_CHAIN_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"

CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"
IN_CLUSTER_SERVER = "https://kubernetes.default.svc"

# Exact function allow-list provided by Argo CD v3.6.1 (applicationset/utils/utils.go:31-48,
# Masterminds/sprig v3 GenericFuncMap minus env/expandenv/getHostByName) plus Go text/template
# built-ins and keywords. Helm-only helpers (include, required, lookup) are excluded.
ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS: frozenset[str] = frozenset(
    {
        # Go text/template keywords and built-ins
        "if",
        "else",
        "end",
        "range",
        "with",
        "define",
        "template",
        "block",
        "and",
        "or",
        "not",
        "eq",
        "ne",
        "lt",
        "le",
        "gt",
        "ge",
        "index",
        "len",
        "print",
        "printf",
        "println",
        "true",
        "false",
        "nil",
        # Argo CD custom helpers (applicationset/utils/utils.go)
        "toYaml",
        "fromYaml",
        "fromYamlArray",
        "normalize",
        "slugify",
        "tpl",
        # Masterminds/sprig v3 functions verified in sprig/functions.go
        "default",
        "dig",
        "dict",
        "fail",
        "hasKey",
        "indent",
        "int",
        "list",
        "nindent",
        "quote",
        "regexMatch",
        "regexReplaceAll",
        "splitList",
        "splitn",
        "ternary",
        "toJson",
        "toString",
        "trim",
        "trimPrefix",
        "trimSuffix",
    }
)

EXPECTED_CLUSTER_WHITELIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("", "Namespace"),
        ("karpenter.sh", "NodePool"),
        ("flowcontrol.apiserver.k8s.io", "FlowSchema"),
        ("rbac.authorization.k8s.io", "ClusterRole"),
        ("rbac.authorization.k8s.io", "ClusterRoleBinding"),
        ("spire.spiffe.io", "ClusterSPIFFEID"),
    }
)

BASE_NAMESPACE_WHITELIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("", "ConfigMap"),
        ("", "LimitRange"),
        ("", "PersistentVolumeClaim"),
        ("", "ResourceQuota"),
        ("", "Secret"),
        ("", "Service"),
        ("", "ServiceAccount"),
        ("apps", "Deployment"),
        ("apps", "StatefulSet"),
        ("batch", "CronJob"),
        ("batch", "Job"),
        ("networking.k8s.io", "NetworkPolicy"),
        ("rbac.authorization.k8s.io", "Role"),
        ("rbac.authorization.k8s.io", "RoleBinding"),
        ("snapshot.storage.k8s.io", "VolumeSnapshot"),
        ("gateway.networking.k8s.io", "TLSRoute"),
        ("argoproj.io", "AppProject"),
        ("argoproj.io", "Application"),
    }
)

CNI_KIND_TO_GROUP: dict[str, str] = {
    "CiliumNetworkPolicy": "cilium.io",
}

OBJECT_META_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["name"],
    "properties": {
        "name": {"type": "string", "minLength": 1, "maxLength": 253},
        "namespace": {"type": "string", "minLength": 1, "maxLength": 63},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
        "annotations": {"type": "object", "additionalProperties": {"type": "string"}},
        "finalizers": {"type": "array", "items": {"type": "string"}},
    },
}

GO_TEMPLATE_ACTION_RE = re.compile(r"\{\{-?\s*(.*?)\s*-?\}\}", re.DOTALL)
GO_TEMPLATE_STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')
GO_TEMPLATE_IDENT_RE = re.compile(r"(?<![.$A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\b")
GO_TEMPLATE_DOT_PATH_RE = re.compile(r"(?<![A-Za-z0-9_$])\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)")
GO_TEMPLATE_VAR_PATH_RE = re.compile(r"(\$[A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)")
OCI_CHART_REF_RE = re.compile(r"^(oci://.+):[^:/]+@(sha256:[0-9a-f]{64})$")
TAGGED_IMAGE_REF_RE = re.compile(r"^([^/]+)/(.+):([^:/]+@sha256:[0-9a-f]{64})$")


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_module("nexus_ws1d_check_rules", CHECK_RULES_PATH)
SUPPLY_CHAIN = _load_module("nexus_ws1d_supply_chain", SUPPLY_CHAIN_TEST_PATH)


def convert_openapi_v3_to_draft_2020_12(
    node: Any,
    *,
    is_root: bool = False,
) -> Any:
    """Converts a Kubernetes CRD openAPIV3Schema into a strict Draft 2020-12 JSON Schema."""
    if isinstance(node, list):
        return [convert_openapi_v3_to_draft_2020_12(item) for item in node]
    if not isinstance(node, dict):
        return node

    out: dict[str, Any] = {}
    nullable = bool(node.get("nullable", False))
    preserve_unknown = bool(node.get("x-kubernetes-preserve-unknown-fields", False))
    int_or_string = bool(node.get("x-kubernetes-int-or-string", False))

    for key, val in node.items():
        if key in {
            "nullable",
            "x-kubernetes-preserve-unknown-fields",
            "x-kubernetes-int-or-string",
            "x-kubernetes-list-map-keys",
            "x-kubernetes-list-type",
            "x-kubernetes-map-type",
            "x-kubernetes-embedded-resource",
            "x-kubernetes-validations",
            "default",
        }:
            continue
        if key == "properties" and isinstance(val, dict):
            converted_props: dict[str, Any] = {}
            for prop_name, prop_schema in val.items():
                if is_root and prop_name == "metadata":
                    converted_props[prop_name] = copy.deepcopy(OBJECT_META_SCHEMA)
                else:
                    converted_props[prop_name] = convert_openapi_v3_to_draft_2020_12(prop_schema)
            out[key] = converted_props
        else:
            out[key] = convert_openapi_v3_to_draft_2020_12(val)

    if int_or_string:
        out.pop("type", None)
        variants: list[dict[str, Any]] = [{"type": "integer"}, {"type": "string"}]
        if nullable:
            variants.append({"type": "null"})
        out["anyOf"] = variants
    elif nullable and "type" in out:
        t = out["type"]
        if isinstance(t, str):
            out["type"] = [t, "null"]
        elif isinstance(t, list) and "null" not in t:
            out["type"] = [*t, "null"]

    if (
        out.get("type") == "object"
        and "properties" in out
        and not preserve_unknown
        and "additionalProperties" not in out
    ):
        out["additionalProperties"] = False

    if is_root:
        out["$schema"] = "https://json-schema.org/draft/2020-12/schema"

    return out


def load_argocd_validator(schema_filename: str) -> jsonschema.Draft202012Validator:
    raw_schema = json.loads((SCHEMAS_DIR / schema_filename).read_text(encoding="utf-8"))
    draft_schema = convert_openapi_v3_to_draft_2020_12(raw_schema, is_root=True)
    jsonschema.Draft202012Validator.check_schema(draft_schema)
    return jsonschema.Draft202012Validator(draft_schema)


def render_chart(
    values_file: Path | None = None,
    *,
    release_name: str = "installation-test",
    extra_args: list[str] | None = None,
) -> list[dict[str, Any]]:
    cmd = [
        "helm",
        "template",
        release_name,
        str(CHART_DIR),
        "--set",
        "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "--set",
        "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
    ]
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d is not None]


def extract_manifest_by_kind(
    docs: list[dict[str, Any]], kind: str, *, name: str | None = None
) -> dict[str, Any]:
    if name is not None:
        matches = [
            d for d in docs if d.get("kind") == kind and (d.get("metadata") or {}).get("name") == name
        ]
        if len(matches) != 1:
            raise AssertionError(f"expected exactly 1 {kind}/{name}, found {len(matches)}")
        return matches[0]
    matches = [d for d in docs if d.get("kind") == kind]
    if len(matches) != 1:
        default_names = {"AppProject": "workspace-host", "ApplicationSet": "workspace-streams"}
        if kind in default_names:
            named = [
                d
                for d in matches
                if (d.get("metadata") or {}).get("name") == default_names[kind]
            ]
            if len(named) == 1:
                return named[0]
        raise AssertionError(f"expected exactly 1 {kind}, found {len(matches)}")
    return matches[0]


def registry_oci_base(registry_url: str) -> str:
    raw = registry_url.rstrip("/")
    if raw.startswith("oci://"):
        return raw
    if raw.startswith("https://"):
        return "oci://" + raw[len("https://") :]
    raise ValueError(f"unsupported registry.url: {registry_url}")


def expected_host_source_repos(installation: dict[str, Any]) -> list[str]:
    decl_repo = installation["git"]["declarationRepo"]
    reg_base = registry_oci_base(installation["registry"]["url"])
    chart_repos: set[str] = set()
    for ring in installation["rings"].values():
        for field in ("vclusterChart", "boundaryChart"):
            m = OCI_CHART_REF_RE.match(ring[field])
            if m is None:
                raise AssertionError(f"invalid ociChartRef: {ring[field]}")
            repo_url = m.group(1)
            if not repo_url.startswith(f"{reg_base}/"):
                raise AssertionError(f"{repo_url} does not start with {reg_base}/")
            chart_repos.add(repo_url)
    repos = [decl_repo]
    for repo in sorted(chart_repos):
        if repo not in repos:
            repos.append(repo)
    return repos


def expected_gateway_source_repos(installation: dict[str, Any]) -> list[str]:
    reg_base = registry_oci_base(installation["registry"]["url"])
    chart_repos: set[str] = set()
    for ring in installation["rings"].values():
        m = OCI_CHART_REF_RE.match(ring["boundaryChart"])
        if m is None:
            raise AssertionError(f"invalid ociChartRef: {ring['boundaryChart']}")
        repo_url = m.group(1)
        if not repo_url.startswith(f"{reg_base}/"):
            raise AssertionError(f"{repo_url} does not start with {reg_base}/")
        chart_repos.add(repo_url)
    return sorted(chart_repos)


def audit_gateway_appproject(
    doc: dict[str, Any],
    installation: dict[str, Any],
    *,
    expected_name: str = "workspace-gateway",
) -> list[str]:
    """Audits AppProject/workspace-gateway: admits ONLY HTTPRoute + AgentgatewayPolicy into gateway ns."""
    violations: list[str] = []
    if doc.get("apiVersion") != "argoproj.io/v1alpha1" or doc.get("kind") != "AppProject":
        violations.append("GW_PROJECT_GVK: must be argoproj.io/v1alpha1 AppProject")
    meta = doc.get("metadata", {})
    expected_ns = installation["delivery"]["namespace"]
    if meta.get("name") != expected_name:
        violations.append(f"GW_PROJECT_NAME: expected {expected_name!r}, found {meta.get('name')!r}")
    if meta.get("namespace") != expected_ns:
        violations.append(f"GW_PROJECT_NAMESPACE: expected {expected_ns!r}, found {meta.get('namespace')!r}")
    spec = doc.get("spec", {})
    if spec.get("sourceNamespaces") != [expected_ns]:
        violations.append(f"GW_PROJECT_SOURCE_NS: expected {[expected_ns]!r}, found {spec.get('sourceNamespaces')!r}")
    expected_repos = expected_gateway_source_repos(installation)
    if spec.get("sourceRepos") != expected_repos:
        violations.append(f"GW_PROJECT_SOURCE_REPOS: expected {expected_repos!r}, found {spec.get('sourceRepos')!r}")
    gw_ns = installation["core"]["gateway"]["service"].split("/", 1)[0]
    expected_dests = [{"server": IN_CLUSTER_SERVER, "namespace": gw_ns}]
    if spec.get("destinations") != expected_dests:
        violations.append(f"GW_PROJECT_DESTINATIONS: expected {expected_dests!r}, found {spec.get('destinations')!r}")
    if spec.get("clusterResourceWhitelist") != []:
        violations.append(
            f"GW_PROJECT_CLUSTER_WL: must be empty [], found {spec.get('clusterResourceWhitelist')!r}"
        )
    ns_wl = spec.get("namespaceResourceWhitelist", [])
    seen_ns = {
        (e.get("group"), e.get("kind")) for e in ns_wl if isinstance(e, dict)
    }
    expected_wl = {
        ("gateway.networking.k8s.io", "HTTPRoute"),
        ("agentgateway.dev", "AgentgatewayPolicy"),
    }
    if seen_ns != expected_wl or len(ns_wl) != 2:
        violations.append(
            f"GW_PROJECT_NS_WL: expected strictly HTTPRoute + AgentgatewayPolicy, found {ns_wl!r}"
        )
    return sorted(violations)


def split_tagged_image(ref: str) -> tuple[str, str, str]:
    m = TAGGED_IMAGE_REF_RE.match(ref)
    if m is None:
        raise AssertionError(f"expected tagged digest-pinned image ref, got {ref!r}")
    return m.group(1), m.group(2), m.group(3)


def audit_applicationset(
    doc: dict[str, Any],
    installation: dict[str, Any],
    *,
    expected_project: str = "workspace-host",
) -> list[str]:
    """Audits rendered ApplicationSet manifest for W1, W6, W19, W37, U11, U17 invariants."""
    violations: list[str] = []

    if doc.get("apiVersion") != "argoproj.io/v1alpha1" or doc.get("kind") != "ApplicationSet":
        violations.append("APPSET_GVK: must be argoproj.io/v1alpha1 ApplicationSet")

    expected_ns = installation["delivery"]["namespace"]
    meta = doc.get("metadata", {})
    if meta.get("namespace") != expected_ns:
        violations.append(f"APPSET_NAMESPACE: expected {expected_ns!r}, found {meta.get('namespace')!r}")

    spec = doc.get("spec", {})
    if spec.get("goTemplate") is not True:
        violations.append("U11_GO_TEMPLATE: spec.goTemplate must be true")
    opts = spec.get("goTemplateOptions", [])
    if not isinstance(opts, list) or "missingkey=error" not in opts:
        violations.append("U11_MISSINGKEY_ERROR: spec.goTemplateOptions must include 'missingkey=error'")

    sync_policy = spec.get("syncPolicy")
    if not isinstance(sync_policy, dict) or sync_policy.get("preserveResourcesOnDeletion") is not True:
        violations.append(
            "W37_PRESERVE_RESOURCES_DISABLED: spec.syncPolicy.preserveResourcesOnDeletion must be true"
        )

    generators = spec.get("generators", [])
    if not isinstance(generators, list) or len(generators) != 1 or "matrix" not in generators[0]:
        violations.append("U11_MATRIX_REQUIRED: spec.generators must contain exactly one matrix generator")
    else:
        children = generators[0]["matrix"].get("generators", [])
        if not isinstance(children, list) or len(children) != 2:
            violations.append("U11_MATRIX_CHILDREN: matrix must have exactly 2 child generators")
        else:
            prefixes: list[str] = []
            paths_seen: set[str] = set()
            expected_repo = installation["git"]["declarationRepo"]
            for idx, child in enumerate(children):
                git_cfg = child.get("git") if isinstance(child, dict) else None
                if not isinstance(git_cfg, dict):
                    violations.append(f"U11_GIT_CHILD_{idx}: child {idx} must be a git generator")
                    continue
                if git_cfg.get("repoURL") != expected_repo:
                    violations.append(
                        f"W31_GIT_REPO_{idx}: expected {expected_repo!r}, found {git_cfg.get('repoURL')!r}"
                    )
                prefix = git_cfg.get("pathParamPrefix")
                if not isinstance(prefix, str) or not prefix.strip():
                    violations.append(f"U11_PATH_PARAM_PREFIX: child {idx} missing non-empty pathParamPrefix")
                else:
                    if prefix in {"installation", "stream", "schema"}:
                        violations.append(
                            f"U11_PATH_PARAM_PREFIX: child {idx} pathParamPrefix {prefix!r} clobbers declaration key"
                        )
                    prefixes.append(prefix)
                files = git_cfg.get("files", [])
                if not isinstance(files, list) or len(files) != 1 or not isinstance(files[0], dict):
                    violations.append(f"U11_GIT_FILES_{idx}: child {idx} must declare exactly one files entry")
                else:
                    paths_seen.add(str(files[0].get("path", "")))
            if len(prefixes) == 2 and prefixes[0] == prefixes[1]:
                violations.append(
                    f"U11_PATH_PARAM_PREFIX: matrix git children must use distinct pathParamPrefix values ({prefixes!r})"
                )
            if paths_seen != {"installation.yaml", "streams/*.yaml"}:
                violations.append(
                    f"U11_MATRIX_FILE_PATHS: expected {{'installation.yaml', 'streams/*.yaml'}}, found {sorted(paths_seen)!r}"
                )

    tmpl = spec.get("template", {})
    tmpl_meta = tmpl.get("metadata", {})
    finalizers = tmpl_meta.get("finalizers")
    if finalizers:
        if CASCADING_FINALIZER in finalizers:
            violations.append(
                f"W37_CASCADING_FINALIZER: template.metadata.finalizers must not contain {CASCADING_FINALIZER}"
            )
        else:
            violations.append(
                f"W37_UNEXPECTED_FINALIZER: template.metadata.finalizers must be omitted/empty, found {finalizers!r}"
            )

    tmpl_spec = tmpl.get("spec", {})
    if tmpl_spec.get("project") != expected_project:
        violations.append(
            f"W19_PROJECT_REF: template.spec.project expected {expected_project!r}, found {tmpl_spec.get('project')!r}"
        )
    dest = tmpl_spec.get("destination", {})
    if dest.get("server") != IN_CLUSTER_SERVER:
        violations.append(
            f"W1_DEST_SERVER: expected {IN_CLUSTER_SERVER!r}, found {dest.get('server')!r}"
        )
    if not isinstance(dest.get("namespace"), str) or not dest["namespace"].startswith("stream-"):
        violations.append(
            f"W1_DEST_NAMESPACE: expected stream-<name> template, found {dest.get('namespace')!r}"
        )

    tmpl_sync = tmpl_spec.get("syncPolicy", {})
    automated = tmpl_sync.get("automated", {})
    if automated.get("prune") is not True or automated.get("selfHeal") is not True:
        violations.append(
            "APPSET_SYNC_AUTOMATED: template.spec.syncPolicy.automated must set prune: true and selfHeal: true"
        )
    if automated.get("allowEmpty") is True:
        violations.append(
            "W37_ALLOW_EMPTY_FORBIDDEN: template.spec.syncPolicy.automated.allowEmpty must not be true"
        )
    sync_opts = tmpl_sync.get("syncOptions", [])
    if isinstance(sync_opts, list) and any(
        isinstance(opt, str) and opt.lower() == "createnamespace=true" for opt in sync_opts
    ):
        violations.append(
            "W6_CREATE_NAMESPACE_FORBIDDEN: template syncOptions must not set CreateNamespace=true (boundary owns Namespace)"
        )

    patch = spec.get("templatePatch")
    if not isinstance(patch, str) or not patch.strip():
        violations.append("U11_TEMPLATE_PATCH_MISSING: spec.templatePatch must be non-empty")
    else:
        if CASCADING_FINALIZER in patch or re.search(r"\bfinalizers\s*:", patch):
            violations.append(
                "W37_CASCADING_FINALIZER: spec.templatePatch must not declare finalizers or cascading finalizer"
            )

    return sorted(violations)


def audit_host_appproject(
    doc: dict[str, Any],
    installation: dict[str, Any],
    *,
    expected_name: str = "workspace-host",
) -> list[str]:
    """Audits rendered host-level AppProject manifest for W19, W31, and delivery contract invariants."""
    violations: list[str] = []

    if doc.get("apiVersion") != "argoproj.io/v1alpha1" or doc.get("kind") != "AppProject":
        violations.append("PROJECT_GVK: must be argoproj.io/v1alpha1 AppProject")

    meta = doc.get("metadata", {})
    expected_ns = installation["delivery"]["namespace"]
    if meta.get("name") != expected_name:
        violations.append(f"PROJECT_NAME: expected {expected_name!r}, found {meta.get('name')!r}")
    if meta.get("namespace") != expected_ns:
        violations.append(f"PROJECT_NAMESPACE: expected {expected_ns!r}, found {meta.get('namespace')!r}")

    spec = doc.get("spec", {})

    source_ns = spec.get("sourceNamespaces", [])
    if source_ns != [expected_ns]:
        violations.append(
            f"W19_SOURCE_NAMESPACES: expected {[expected_ns]!r}, found {source_ns!r}"
        )

    source_repos = spec.get("sourceRepos", [])
    if not isinstance(source_repos, list) or not source_repos:
        violations.append("W19_SOURCE_REPOS_EMPTY: spec.sourceRepos must be non-empty")
    else:
        for repo in source_repos:
            if not isinstance(repo, str) or "*" in repo:
                violations.append(f"W19_SOURCE_WILDCARD: wildcard forbidden in sourceRepos entry {repo!r}")
        expected_repos = expected_host_source_repos(installation)
        if source_repos != expected_repos:
            violations.append(
                f"W19_SOURCE_REPOS_MISMATCH: expected {expected_repos!r}, found {source_repos!r}"
            )

    destinations = spec.get("destinations", [])
    expected_dests = [
        {"server": IN_CLUSTER_SERVER, "namespace": "stream-*"},
        {"server": IN_CLUSTER_SERVER, "namespace": expected_ns},
    ]
    # M2 gateway AppProject isolation: workspace-host NEVER admits core.gateway.service's namespace
    # (HTTPRoute + AgentgatewayPolicy in gateway ns are isolated in AppProject/workspace-gateway).
    if not isinstance(destinations, list) or not destinations:
        violations.append("W19_DESTINATIONS_EMPTY: spec.destinations must be non-empty")
    else:
        for dst in destinations:
            if not isinstance(dst, dict):
                violations.append(f"W19_DESTINATION_INVALID: {dst!r}")
                continue
            if dst.get("server") == "*" or (isinstance(dst.get("server"), str) and "*" in dst["server"]):
                violations.append(f"W19_DESTINATION_WILDCARD: wildcard server forbidden ({dst!r})")
            if dst.get("namespace") == "*":
                violations.append(f"W19_DESTINATION_WILDCARD: bare '*' namespace forbidden ({dst!r})")
        if destinations != expected_dests:
            violations.append(
                f"W19_DESTINATIONS_MISMATCH: expected {expected_dests!r}, found {destinations!r}"
            )

    cluster_wl = spec.get("clusterResourceWhitelist", [])
    if not isinstance(cluster_wl, list) or not cluster_wl:
        violations.append("W19_CLUSTER_WHITELIST_EMPTY: clusterResourceWhitelist must be non-empty")
    else:
        seen_cluster: set[tuple[str, str]] = set()
        for entry in cluster_wl:
            if not isinstance(entry, dict):
                violations.append(f"W19_CLUSTER_ENTRY_INVALID: {entry!r}")
                continue
            group = entry.get("group")
            kind = entry.get("kind")
            if group == "*" or kind == "*" or (isinstance(group, str) and "*" in group) or (isinstance(kind, str) and "*" in kind):
                violations.append(f"W19_CLUSTER_WILDCARD: wildcard forbidden in clusterResourceWhitelist ({entry!r})")
            if isinstance(group, str) and isinstance(kind, str):
                seen_cluster.add((group, kind))
        if seen_cluster != EXPECTED_CLUSTER_WHITELIST:
            violations.append(
                f"W19_CLUSTER_KINDS_MISMATCH: expected {sorted(EXPECTED_CLUSTER_WHITELIST)!r}, found {sorted(seen_cluster)!r}"
            )

    ns_wl = spec.get("namespaceResourceWhitelist", [])
    cni_kind = installation["host"]["cniPolicyKind"]
    cni_group = CNI_KIND_TO_GROUP.get(cni_kind)
    if cni_group is None:
        violations.append(f"W19_UNKNOWN_CNI_KIND: {cni_kind!r}")
    # HTTPRoute and ReferenceGrant in workspace-host are admitted strictly for Stream browser/MCP
    # endpoints (`entry.appDomain`, SPEC.md section 5.9); core-gateway HTTPRoute + AgentgatewayPolicy
    # live solely in workspace-gateway.
    app_route_wl: set[tuple[str, str]] = (
        {
            ("gateway.networking.k8s.io", "HTTPRoute"),
            ("gateway.networking.k8s.io", "ReferenceGrant"),
        }
        if (installation.get("entry") or {}).get("appDomain")
        else set()
    )
    expected_ns_wl = BASE_NAMESPACE_WHITELIST | ({(cni_group, cni_kind)} if cni_group else set()) | app_route_wl
    if not isinstance(ns_wl, list) or not ns_wl:
        violations.append("W19_NAMESPACE_WHITELIST_EMPTY: namespaceResourceWhitelist must be non-empty")
    else:
        seen_ns: set[tuple[str, str]] = set()
        for entry in ns_wl:
            if not isinstance(entry, dict):
                violations.append(f"W19_NAMESPACE_ENTRY_INVALID: {entry!r}")
                continue
            group = entry.get("group")
            kind = entry.get("kind")
            if group == "*" or kind == "*" or (isinstance(group, str) and "*" in group) or (isinstance(kind, str) and "*" in kind):
                violations.append(
                    f"W19_NAMESPACE_WILDCARD: wildcard forbidden in namespaceResourceWhitelist ({entry!r})"
                )
            if isinstance(group, str) and isinstance(kind, str):
                seen_ns.add((group, kind))
        if seen_ns != expected_ns_wl:
            violations.append(
                f"W19_NAMESPACE_KINDS_MISMATCH: expected {sorted(expected_ns_wl)!r}, found {sorted(seen_ns)!r}"
            )

    return sorted(violations)


def extract_template_identifiers(template_text: str) -> set[str]:
    """Extracts Go-template function/keyword identifiers outside string literals, comments, and field paths."""
    idents: set[str] = set()
    for match in GO_TEMPLATE_ACTION_RE.finditer(template_text):
        body = match.group(1).strip()
        if body.startswith("/*") and body.endswith("*/"):
            continue
        without_strings = GO_TEMPLATE_STRING_RE.sub(" ", body)
        for ident_match in GO_TEMPLATE_IDENT_RE.finditer(without_strings):
            idents.add(ident_match.group(1))
    return idents


def _resolve_strict_key_path(root_obj: Any, dotted_path: str) -> tuple[bool, Any]:
    cur = root_obj
    for seg in dotted_path.split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def audit_template_missing_keys(template_text: str, params: dict[str, Any]) -> list[str]:
    """Enforces Go text/template `missingkey=error` semantics for every field lookup in template/templatePatch."""
    missing: list[str] = []
    inst = params.get("installation", {})
    stream = params.get("stream", {})
    ring_key = str(int(stream["ring"])) if isinstance(stream, dict) and "ring" in stream else ""
    var_contexts: dict[str, Any] = {
        "$ring": inst.get("rings", {}).get(ring_key) if isinstance(inst, dict) else None,
        "$size": inst.get("sizes", {}).get(stream.get("size")) if isinstance(inst, dict) and isinstance(stream, dict) else None,
    }
    range_stack: list[str] = []

    for match in GO_TEMPLATE_ACTION_RE.finditer(template_text):
        body = match.group(1).strip()
        if body.startswith("/*") and body.endswith("*/"):
            continue
        without_strings = GO_TEMPLATE_STRING_RE.sub(" ", body)

        if without_strings.startswith("range "):
            enclosing_range = next((r for r in reversed(range_stack) if r), "")
            range_expr = without_strings[len("range ") :].strip()
            if ":=" in range_expr:
                range_expr = range_expr.split(":=", 1)[1].strip()
            if range_expr.startswith("."):
                target = range_expr.lstrip(".")
                range_stack.append(target)
                ok, _ = _resolve_strict_key_path(params, target)
                if not ok:
                    missing.append(f"MISSING_KEY .{target}")
            else:
                for dot_match in GO_TEMPLATE_DOT_PATH_RE.finditer(range_expr):
                    path = dot_match.group(1)
                    if enclosing_range == "<local-range>":
                        missing.append(f"MISSING_KEY <local-range>.{path}")
                    elif enclosing_range:
                        ok_arr, items = _resolve_strict_key_path(params, enclosing_range)
                        if not ok_arr or not isinstance(items, list):
                            missing.append(f"MISSING_KEY .{enclosing_range}")
                        else:
                            for idx, item in enumerate(items):
                                ok_item, _ = _resolve_strict_key_path(item, path)
                                if not ok_item:
                                    missing.append(f"MISSING_KEY .{enclosing_range}[{idx}].{path}")
                    else:
                        ok, _ = _resolve_strict_key_path(params, path)
                        if not ok:
                            missing.append(f"MISSING_KEY .{path}")
                for var_match in GO_TEMPLATE_VAR_PATH_RE.finditer(range_expr):
                    var_name, path = var_match.group(1), var_match.group(2)
                    if var_name in var_contexts:
                        ok, _ = _resolve_strict_key_path(var_contexts[var_name], path)
                        if not ok:
                            missing.append(f"MISSING_KEY {var_name}.{path}")
                range_stack.append("<local-range>")
            continue
        if without_strings.startswith(("if ", "with ")):
            range_stack.append("")
        elif without_strings == "end":
            if range_stack:
                range_stack.pop()
            continue

        active_range = next((r for r in reversed(range_stack) if r), "")

        for dot_match in GO_TEMPLATE_DOT_PATH_RE.finditer(without_strings):
            path = dot_match.group(1)
            if active_range == "<local-range>":
                missing.append(f"MISSING_KEY <local-range>.{path}")
            elif active_range:
                ok_arr, items = _resolve_strict_key_path(params, active_range)
                if not ok_arr or not isinstance(items, list):
                    missing.append(f"MISSING_KEY .{active_range}")
                else:
                    for idx, item in enumerate(items):
                        ok_item, _ = _resolve_strict_key_path(item, path)
                        if not ok_item:
                            missing.append(f"MISSING_KEY .{active_range}[{idx}].{path}")
            else:
                ok, _ = _resolve_strict_key_path(params, path)
                if not ok:
                    missing.append(f"MISSING_KEY .{path}")

        for var_match in GO_TEMPLATE_VAR_PATH_RE.finditer(without_strings):
            var_name, path = var_match.group(1), var_match.group(2)
            if var_name in var_contexts:
                ok, _ = _resolve_strict_key_path(var_contexts[var_name], path)
                if not ok:
                    missing.append(f"MISSING_KEY {var_name}.{path}")

    return sorted(set(missing))


def simulate_argocd_matrix_params(
    appset: dict[str, Any],
    installation_doc: dict[str, Any],
    stream_doc: dict[str, Any],
    stream_filename: str,
) -> dict[str, Any]:
    """Replicates Argo CD v3.6.1 parseFileParams + Matrix mergo.Merge semantics (including pathParamPrefix clobbering)."""
    children = appset["spec"]["generators"][0]["matrix"]["generators"]

    def _file_params(doc: dict[str, Any], filepath: str, prefix: str) -> dict[str, Any]:
        params = copy.deepcopy(doc)
        parent = str(Path(filepath).parent)
        path_info = {
            "path": parent,
            "basename": Path(parent).name,
            "filename": Path(filepath).name,
            "basenameNormalized": Path(parent).name,
            "filenameNormalized": Path(filepath).name,
            "segments": parent.split("/"),
        }
        if prefix:
            # Mirrors Argo CD repo_path_utils.go:211 — overwrites params[prefix] if it collides!
            params[prefix] = {"path": path_info}
        else:
            params["path"] = path_info
        return params

    gen_docs: list[dict[str, Any]] = []
    for child in children:
        git_cfg = child["git"]
        path_pat = git_cfg["files"][0]["path"]
        prefix = git_cfg.get("pathParamPrefix", "")
        if path_pat == "installation.yaml":
            gen_docs.append(_file_params(installation_doc, "installation.yaml", prefix))
        elif path_pat == "streams/*.yaml":
            gen_docs.append(_file_params(stream_doc, f"streams/{stream_filename}", prefix))
        else:
            raise AssertionError(f"unexpected git files path pattern: {path_pat!r}")

    merged: dict[str, Any] = {}
    for part in reversed(gen_docs):
        merged.update(copy.deepcopy(part))
    return merged


def evaluate_go_template_via_helm(template_text: str, context: dict[str, Any]) -> str:
    """Evaluates an Argo CD Go template using Helm's real Go text/template + Sprig engine."""
    missing = audit_template_missing_keys(template_text, context)
    if missing:
        raise KeyError(f"missingkey=error violation(s): {missing}")

    with tempfile.TemporaryDirectory(prefix="ws1d-gotmpl-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        (tmp_path / "templates").mkdir()
        (tmp_path / "Chart.yaml").write_text(
            "apiVersion: v2\nname: gotmpl-eval\nversion: 0.1.0\n",
            encoding="utf-8",
        )
        # Wrap with `{{- with .Values }}` so `.` equals the exact Argo CD Matrix param map.
        wrapped = "{{- with .Values -}}\n" + template_text + "\n{{- end -}}\n"
        (tmp_path / "templates" / "eval.yaml").write_text(wrapped, encoding="utf-8")
        # Keep chart defaults empty and pass context solely via `-f` so explicit `null` values
        # reach the template intact (matching Argo CD Git files generator semantics) instead of
        # being stripped by Helm self-coalescing.
        (tmp_path / "values.yaml").write_text("{}\n", encoding="utf-8")
        vals_path = tmp_path / "override-values.yaml"
        vals_path.write_text(yaml.safe_dump(context, sort_keys=False), encoding="utf-8")

        proc = subprocess.run(
            ["helm", "template", "eval", str(tmp_path), "-f", str(vals_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Go template evaluation failed:\n{proc.stderr}\n{proc.stdout}")
        lines = proc.stdout.splitlines()
        cleaned: list[str] = []
        skip_header = True
        for line in lines:
            if skip_header and (line.strip() == "---" or line.startswith("# Source:")):
                continue
            skip_header = False
            cleaned.append(line)
        return "\n".join(cleaned)


def _deep_merge_strategic(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in patch.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_strategic(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def render_generated_application(
    appset: dict[str, Any],
    installation_doc: dict[str, Any],
    stream_doc: dict[str, Any],
    stream_filename: str,
) -> dict[str, Any]:
    """Evaluates ApplicationSet spec.template and spec.templatePatch into a concrete Application manifest."""
    params = simulate_argocd_matrix_params(appset, installation_doc, stream_doc, stream_filename)

    base_tmpl_yaml = yaml.safe_dump(
        {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": appset["spec"]["template"]["metadata"],
            "spec": appset["spec"]["template"]["spec"],
        },
        sort_keys=False,
    )
    rendered_base = yaml.safe_load(evaluate_go_template_via_helm(base_tmpl_yaml, params))
    if not isinstance(rendered_base, dict):
        raise AssertionError("rendered base Application must be a YAML mapping")

    patch_text = evaluate_go_template_via_helm(appset["spec"]["templatePatch"], params)
    rendered_patch = yaml.safe_load(patch_text)
    if not isinstance(rendered_patch, dict):
        raise AssertionError(f"rendered templatePatch must be a YAML mapping, got: {patch_text!r}")

    if isinstance(rendered_patch.get("spec"), dict) and "project" in rendered_patch["spec"]:
        raise AssertionError("templatePatch must not attempt to modify spec.project")

    app = _deep_merge_strategic(rendered_base, rendered_patch)
    app["metadata"]["namespace"] = appset["metadata"]["namespace"]
    return app


def _canonicalize_for_w7(text: str, installation: dict[str, Any]) -> str:
    """Replaces installation-specific input values with neutral placeholders to verify W7 isomorphism."""
    replacements: list[tuple[str, str]] = [
        (installation["git"]["declarationRepo"], "<DECL_REPO>"),
        (installation["delivery"]["namespace"], "<DELIVERY_NS>"),
        (installation["controller"]["namespace"], "<CTRL_NS>"),
        (installation["controller"]["serviceAccount"], "<CTRL_SA>"),
        (installation["labelPrefix"], "<LABEL_PREFIX>"),
        (re.sub(r"[^a-zA-Z0-9_]", "_", installation["labelPrefix"]), "<PROM_LABEL_PREFIX>"),
        (installation["name"], "<INSTALL_NAME>"),
        (installation["host"]["cniPolicyKind"], "<CNI_KIND>"),
        (CNI_KIND_TO_GROUP[installation["host"]["cniPolicyKind"]], "<CNI_GROUP>"),
        (json.dumps(installation["runtimes"]["sandboxed"]), '"<RT_SANDBOXED>"'),
    ]
    core_cfg = installation.get("core")
    if isinstance(core_cfg, dict):
        replacements.append((core_cfg["telemetry"]["service"].split("/", 1)[0], "<TELEMETRY_NS>"))
        replacements.append((core_cfg["gateway"]["service"].split("/", 1)[0], "<GATEWAY_NS>"))
    for idx, rt in enumerate(installation["runtimes"]["allowed"]):
        if rt != installation["runtimes"]["sandboxed"]:
            replacements.append((json.dumps(rt), f'"<RT_ALLOWED_{idx}>"'))
    for idx, (k, v) in enumerate(sorted(installation["pools"]["controlPlane"]["nodeSelector"].items())):
        replacements.append((json.dumps(k), f'"<CP_NS_KEY_{idx}>"'))
        replacements.append((json.dumps(v), f'"<CP_NS_VAL_{idx}>"'))
    for idx, (k, v) in enumerate(sorted(installation["pools"]["shared"]["nodeSelector"].items())):
        replacements.append((json.dumps(k), f'"<SH_NS_KEY_{idx}>"'))
        replacements.append((json.dumps(v), f'"<SH_NS_VAL_{idx}>"'))
    for idx, (k, v) in enumerate(sorted(installation["delivery"]["podSelector"].items())):
        prom_k = "label_" + re.sub(r"[^a-zA-Z0-9_]", "_", k)
        replacements.append((f'{prom_k}="{v}"', f'label_<DEL_SEL_KEY_{idx}>="<DEL_SEL_VAL_{idx}>"'))
    reg_base = registry_oci_base(installation["registry"]["url"])
    replacements.append((reg_base, "<REGISTRY_OCI>"))
    result = text
    for old, new in sorted(replacements, key=lambda kv: len(kv[0]), reverse=True):
        result = result.replace(old, new)
    return result


class InstallationArgoCDChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for charts/tests/test_installation_argocd.py")
        cls.appset_validator = load_argocd_validator("argocd-applicationset-v1alpha1.openapi.json")
        cls.appproject_validator = load_argocd_validator("argocd-appproject-v1alpha1.openapi.json")
        cls.app_validator = load_argocd_validator("argocd-application-v1alpha1.openapi.json")
        vcluster_values_schema = json.loads(VCLUSTER_VALUES_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(vcluster_values_schema)
        cls.vcluster_values_validator = jsonschema.Draft202012Validator(vcluster_values_schema)

        cls.installation_validator = jsonschema.Draft202012Validator(
            json.loads(INSTALLATION_SCHEMA_PATH.read_text(encoding="utf-8"))
        )
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]
        cls.approved_images = SUPPLY_CHAIN.build_approved_images(cls.pins)

        cls.nordwerk_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cls.suedlicht_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        cls.swap_path = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"

        cls.nordwerk_doc = yaml.safe_load(cls.nordwerk_path.read_text(encoding="utf-8"))
        cls.suedlicht_doc = yaml.safe_load(cls.suedlicht_path.read_text(encoding="utf-8"))
        cls.swap_doc = yaml.safe_load(cls.swap_path.read_text(encoding="utf-8"))

        cls.nordwerk_manifests = render_chart(cls.nordwerk_path, release_name="nw-install")
        cls.suedlicht_manifests = render_chart(cls.suedlicht_path, release_name="sl-install")
        cls.swap_manifests = render_chart(cls.swap_path, release_name="nw-swap")

    def test_pinned_argocd_and_vcluster_schemas_provenance_and_strictness(self) -> None:
        prov = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
        src = prov["source"]
        self.assertEqual(src["repository"], "https://github.com/argoproj/argo-cd")
        self.assertEqual(src["tag"], "v3.6.1")
        self.assertRegex(src["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(src["license"], "Apache-2.0")
        self.assertGreaterEqual(src["stars"], 1000)

        today = datetime.now(timezone.utc).date()
        self.assertGreaterEqual(today - date.fromisoformat(src["releaseDate"]), timedelta(days=7))

        for filename, meta in prov["schemas"].items():
            path = SCHEMAS_DIR / filename
            self.assertTrue(path.is_file(), f"missing schema fixture {path}")
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(digest, meta["extractedSchemaSha256"], f"digest mismatch for {filename}")

        vc_meta = prov["vclusterValuesSchema"]
        self.assertEqual(vc_meta["tag"], "v0.38.0")
        self.assertGreaterEqual(today - date.fromisoformat(vc_meta["releaseDate"]), timedelta(days=7))
        vc_digest = "sha256:" + hashlib.sha256(VCLUSTER_VALUES_SCHEMA_PATH.read_bytes()).hexdigest()
        self.assertEqual(vc_digest, vc_meta["extractedSchemaSha256"])

        # Strictness: unknown Argo CD field must fail CRD validation.
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["syncPolicy"]["preserveResourceOnDeletion"] = True
        self.assertTrue(list(self.appset_validator.iter_errors(appset)))

        # Strictness: unknown vCluster key must fail vCluster v0.38.0 values.schema.json validation.
        bad_vc = {"telemetry": {"enabled": False}, "nonExistentTopLevelKey": True}
        self.assertTrue(list(self.vcluster_values_validator.iter_errors(bad_vc)))

    def test_default_values_schema_valid_and_helm_lint_clean(self) -> None:
        default_vals = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        installation_default_doc = {
            "schema": default_vals["schema"],
            "installation": default_vals["installation"],
        }
        errors = list(self.installation_validator.iter_errors(installation_default_doc))
        self.assertEqual(
            errors,
            [],
            f"charts/installation/values.yaml installation block must satisfy installation.schema.json: {[e.message for e in errors]}",
        )

        lint = subprocess.run(
            ["helm", "lint", str(CHART_DIR), "-f", str(CHART_DIR / "ci" / "default-values.yaml")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(lint.returncode, 0, f"helm lint failed:\n{lint.stderr}\n{lint.stdout}")

        docs = render_chart(None, release_name="pre-ci-check")
        self.assertEqual(len(docs), 37)
        appset = extract_manifest_by_kind(docs, "ApplicationSet")
        appproj = extract_manifest_by_kind(docs, "AppProject")
        self.assertEqual(list(self.appset_validator.iter_errors(appset)), [])
        self.assertEqual(list(self.appproject_validator.iter_errors(appproj)), [])
        self.assertEqual(audit_applicationset(appset, default_vals["installation"]), [])
        self.assertEqual(audit_host_appproject(appproj, default_vals["installation"]), [])

        # Confirm real pinned digests in default values pass FULL approved_images W32 audit end-to-end.
        synthetic_stream = {
            "schema": "workspaces/v1",
            "stream": {
                "name": "sample-stream",
                "lifecycle": "active",
                "size": "small",
                "pool": "shared",
                "runtime": "default",
                "access": "gitops",
                "usesKernel": False,
                "dataClass": "normal",
                "modelTokensPerDay": 1000000,
                "offers": [],
                "reaches": [],
                "ring": 0,
            },
        }
        app = render_generated_application(appset, installation_default_doc, synthetic_stream, "sample-stream.yaml")
        vc_vals = app["spec"]["sources"][0]["helm"]["valuesObject"]
        self.assertEqual(list(self.vcluster_values_validator.iter_errors(vc_vals)), [])
        self.assertEqual(
            SUPPLY_CHAIN.audit_vcluster_values(vc_vals, self.compliance, approved_images=self.approved_images),
            [],
        )

        w7_findings = [
            f for f in CHECK_RULES.check_w7_universality(REPO_ROOT) if f.path.startswith("charts/installation/")
        ]
        self.assertEqual(w7_findings, [], f"W7 violations: {[f.format() for f in w7_findings]}")

    def test_disjoint_fixtures_pass_crd_validation_and_audits(self) -> None:
        cases = (
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_manifests),
            ("suedlicht", self.suedlicht_doc["installation"], self.suedlicht_manifests),
            ("zentrale-swap", self.swap_doc["installation"], self.swap_manifests),
        )
        for label, inst, docs in cases:
            with self.subTest(fixture=label):
                self.assertEqual(
                    len(docs),
                    44,
                    f"{label}: expected 2 ApplicationSets (streams + stream-gateway), 2 AppProjects (host + gateway), 2 PriorityClasses, 1 PLC, 9 VAPs, 9 VAPBindings, 1 PrometheusRule, 15 kernel-integrated controller manifests, and 3 installation gateway manifests",
                )
                self.assertEqual(
                    {d["kind"] for d in docs},
                    {
                        "ApplicationSet",
                        "AppProject",
                        "PriorityClass",
                        "PriorityLevelConfiguration",
                        "ValidatingAdmissionPolicy",
                        "ValidatingAdmissionPolicyBinding",
                        "PrometheusRule",
                        "ConfigMap",
                        "ServiceAccount",
                        "Role",
                        "RoleBinding",
                        "ClusterRole",
                        "ClusterRoleBinding",
                        "Deployment",
                        "PodDisruptionBudget",
                        "Service",
                        "NetworkPolicy",
                        "CiliumNetworkPolicy",
                        "ClusterSPIFFEID",
                        "AgentgatewayPolicy",
                        "HTTPRoute",
                    },
                )

                appset = extract_manifest_by_kind(docs, "ApplicationSet")
                appproj = extract_manifest_by_kind(docs, "AppProject")

                as_errors = list(self.appset_validator.iter_errors(appset))
                self.assertEqual(as_errors, [], f"{label} ApplicationSet CRD errors: {[e.message for e in as_errors]}")

                ap_errors = list(self.appproject_validator.iter_errors(appproj))
                self.assertEqual(ap_errors, [], f"{label} AppProject CRD errors: {[e.message for e in ap_errors]}")

                self.assertEqual(audit_applicationset(appset, inst), [])
                self.assertEqual(audit_host_appproject(appproj, inst), [])

    def test_rendered_manifests_satisfy_delivery_contract_fixtures(self) -> None:
        for env_name, manifests in (("nordwerk", self.nordwerk_manifests), ("suedlicht", self.suedlicht_manifests)):
            contract = yaml.safe_load((FIXTURES_DIR / env_name / "contracts" / "delivery.yaml").read_text(encoding="utf-8"))
            appset = extract_manifest_by_kind(manifests, "ApplicationSet")
            appproj = extract_manifest_by_kind(manifests, "AppProject")

            with self.subTest(env=env_name):
                # hostProject allowedClusterKinds exact match
                rendered_cluster_kinds = {e["kind"] for e in appproj["spec"]["clusterResourceWhitelist"]}
                self.assertEqual(rendered_cluster_kinds, set(contract["hostProject"]["allowedClusterKinds"]))

                # hostProject allowedNamespaceKinds admitted in namespaceResourceWhitelist
                rendered_ns_kinds = {e["kind"] for e in appproj["spec"]["namespaceResourceWhitelist"]}
                self.assertTrue(set(contract["hostProject"]["allowedNamespaceKinds"]).issubset(rendered_ns_kinds))

                # hostProject allowedNamespacePatterns exact match (stream-*, delivery.namespace, core.gateway namespace)
                rendered_dest_patterns = [d["namespace"] for d in appproj["spec"]["destinations"]]
                self.assertEqual(rendered_dest_patterns, contract["hostProject"]["allowedNamespacePatterns"])

                # generator files & distinct prefixes match delivery contract
                gen = contract["generator"]
                children = appset["spec"]["generators"][0]["matrix"]["generators"]
                paths = {c["git"]["files"][0]["path"] for c in children}
                self.assertEqual(paths, {gen["installationFile"], gen["streamsGlob"]})
                self.assertTrue(gen["distinctPathParamPrefixes"])
                self.assertNotEqual(children[0]["git"]["pathParamPrefix"], children[1]["git"]["pathParamPrefix"])

                # deletionSafety flags
                ds = contract["deletionSafety"]
                self.assertIs(appset["spec"]["syncPolicy"]["preserveResourcesOnDeletion"], ds["preserveResourcesOnApplicationDeletion"])
                self.assertTrue(ds["cascadingFinalizerAbsent"])
                self.assertFalse(appset["spec"]["template"]["metadata"].get("finalizers"))

    def test_w7_disjoint_vocabulary_no_leaks_and_structural_isomorphism(self) -> None:
        nw_text = yaml.safe_dump_all(self.nordwerk_manifests, sort_keys=True, width=10_000)
        sl_text = yaml.safe_dump_all(self.suedlicht_manifests, sort_keys=True, width=10_000)

        for forbidden_in_nw in (
            "suedlicht",
            "deploy-ctrl",
            "CalicoNetworkPolicy",
            "crd.projectcalico.org",
            "mirror.suedlicht.example.net",
            "code.suedlicht.example.net",
            "example.invalid",
        ):
            self.assertNotIn(forbidden_in_nw, nw_text)

        for forbidden_in_sl in (
            "nordwerk",
            "argocd-sys",
            "CalicoNetworkPolicy",
            "crd.projectcalico.org",
            "registry.nordwerk.example.org",
            "git.nordwerk.example.org",
            "example.invalid",
        ):
            self.assertNotIn(forbidden_in_sl, sl_text)

        core_policy_kinds = {
            "ApplicationSet",
            "AppProject",
            "PriorityClass",
            "PriorityLevelConfiguration",
            "ValidatingAdmissionPolicy",
            "ValidatingAdmissionPolicyBinding",
            "PrometheusRule",
        }
        nw_core_text = yaml.safe_dump_all(
            [d for d in self.nordwerk_manifests if d.get("kind") in core_policy_kinds],
            sort_keys=True,
            width=10_000,
        )
        sl_core_text = yaml.safe_dump_all(
            [d for d in self.suedlicht_manifests if d.get("kind") in core_policy_kinds],
            sort_keys=True,
            width=10_000,
        )
        self.assertEqual(
            _canonicalize_for_w7(nw_core_text, self.nordwerk_doc["installation"]),
            _canonicalize_for_w7(sl_core_text, self.suedlicht_doc["installation"]),
        )

    def test_w18_zentrale_swap_updates_delivery_and_registry_without_schema_change(self) -> None:
        nw_as = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        sw_as = extract_manifest_by_kind(self.swap_manifests, "ApplicationSet")
        nw_ap = extract_manifest_by_kind(self.nordwerk_manifests, "AppProject")
        sw_ap = extract_manifest_by_kind(self.swap_manifests, "AppProject")

        self.assertEqual(nw_as["metadata"]["namespace"], "argocd-sys")
        self.assertEqual(sw_as["metadata"]["namespace"], "gitops-alt")
        self.assertEqual(nw_ap["metadata"]["namespace"], "argocd-sys")
        self.assertEqual(sw_ap["metadata"]["namespace"], "gitops-alt")
        self.assertNotEqual(nw_ap["spec"]["sourceRepos"], sw_ap["spec"]["sourceRepos"])
        self.assertEqual(nw_as["spec"]["templatePatch"], sw_as["spec"]["templatePatch"])
        self.assertEqual(nw_ap["spec"]["clusterResourceWhitelist"], sw_ap["spec"]["clusterResourceWhitelist"])

    def test_non_zero_ring_only_fixture_does_not_leak_default_values(self) -> None:
        custom = copy.deepcopy(self.suedlicht_doc)
        ring_zero = custom["installation"]["rings"].pop("0")
        custom["installation"]["rings"] = {"9": ring_zero}
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
            yaml.safe_dump(custom, handle, sort_keys=False)
            tmp_path = Path(handle.name)
        try:
            docs = render_chart(tmp_path, release_name="ring9-only")
        finally:
            tmp_path.unlink(missing_ok=True)
        rendered = yaml.safe_dump_all(docs, sort_keys=True)
        self.assertNotIn("example.invalid", rendered)
        appproj = extract_manifest_by_kind(docs, "AppProject")
        self.assertEqual(audit_host_appproject(appproj, custom["installation"]), [])

    def test_cross_registry_ring_chart_fails_closed(self) -> None:
        bad = copy.deepcopy(self.nordwerk_doc)
        bad["installation"]["rings"]["0"]["vclusterChart"] = (
            "oci://rogue.example.com/charts/vcluster:0.37.7@sha256:" + "9" * 64
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
            yaml.safe_dump(bad, handle, sort_keys=False)
            tmp_path = Path(handle.name)
        try:
            with self.assertRaises(RuntimeError) as ctx:
                render_chart(tmp_path, release_name="rogue-ring")
            self.assertIn("must lie under installation.registry.url", str(ctx.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_template_and_patch_use_only_argocd_supported_functions(self) -> None:
        appset = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        combined_templates = (
            yaml.safe_dump(appset["spec"]["template"], sort_keys=False)
            + "\n"
            + appset["spec"]["templatePatch"]
        )
        used = extract_template_identifiers(combined_templates)
        disallowed = sorted(used - ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS)
        self.assertEqual(
            disallowed,
            [],
            f"template/templatePatch uses identifiers outside Argo CD v3.6.1 allow-list: {disallowed}",
        )

    def test_go_template_expansion_produces_valid_applications_for_all_fixture_streams(self) -> None:
        fixture_sets = (
            ("nordwerk", self.nordwerk_doc, self.nordwerk_manifests, FIXTURES_DIR / "nordwerk" / "streams"),
            ("suedlicht", self.suedlicht_doc, self.suedlicht_manifests, FIXTURES_DIR / "suedlicht" / "streams"),
        )
        evaluated_count = 0
        for env_name, inst_doc, manifests, streams_dir in fixture_sets:
            inst = inst_doc["installation"]
            appset = extract_manifest_by_kind(manifests, "ApplicationSet")
            appproj = extract_manifest_by_kind(manifests, "AppProject")
            allowed_repos = set(appproj["spec"]["sourceRepos"])
            gw_ns, gw_name = inst["entry"]["gateway"].split("/", 1)

            stream_files = sorted(streams_dir.glob("*.yaml"))
            self.assertGreaterEqual(len(stream_files), 5)

            for stream_path in stream_files:
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                stream = stream_doc["stream"]
                stream_name = stream["name"]
                lifecycle = stream["lifecycle"]
                awake = lifecycle in {"active", "draining"}
                detached = lifecycle == "detached"
                ring = inst["rings"][str(stream["ring"])]
                size = inst["sizes"][stream["size"]]
                expected_host = f"{stream_name}.{inst['entry']['domain']}"

                with self.subTest(env=env_name, stream=stream_name, lifecycle=lifecycle):
                    app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                    evaluated_count += 1

                    # 1. Validate generated Application against official Argo CD v3.6.1 Application CRD.
                    app_errors = list(self.app_validator.iter_errors(app))
                    self.assertEqual(app_errors, [], f"Application CRD errors: {[e.message for e in app_errors]}")

                    # 2. Metadata & W37 deletion safety.
                    self.assertEqual(app["metadata"]["name"], f"stream-{stream_name}")
                    self.assertEqual(app["metadata"]["namespace"], inst["delivery"]["namespace"])
                    self.assertFalse(app["metadata"].get("finalizers"))
                    self.assertEqual(app["metadata"]["labels"][f"{inst['labelPrefix']}/stream"], stream_name)
                    self.assertEqual(app["metadata"]["labels"][f"{inst['labelPrefix']}/installation"], inst["name"])
                    self.assertEqual(app["metadata"]["labels"]["app.kubernetes.io/part-of"], "workspace-layer")

                    # 3. Project & destination scoping (W1, W19).
                    self.assertEqual(app["spec"]["project"], appproj["metadata"]["name"])
                    self.assertEqual(
                        app["spec"]["destination"],
                        {"server": IN_CLUSTER_SERVER, "namespace": f"stream-{stream_name}"},
                    )
                    self.assertEqual(
                        app["spec"]["syncPolicy"]["automated"],
                        {"prune": True, "selfHeal": True},
                    )

                    # 4. Two digest-pinned OCI sources permitted by host AppProject.
                    sources = app["spec"]["sources"]
                    self.assertEqual(len(sources), 2)
                    vc_src, boundary_src = sources

                    vc_match = OCI_CHART_REF_RE.match(ring["vclusterChart"])
                    bd_match = OCI_CHART_REF_RE.match(ring["boundaryChart"])
                    assert vc_match is not None and bd_match is not None

                    self.assertEqual(vc_src["repoURL"], vc_match.group(1))
                    self.assertEqual(vc_src["path"], ".")
                    self.assertEqual(vc_src["targetRevision"], vc_match.group(2))
                    self.assertIn(vc_src["repoURL"], allowed_repos)
                    self.assertEqual(vc_src["helm"]["releaseName"], f"vc-{stream_name}")

                    self.assertEqual(boundary_src["repoURL"], bd_match.group(1))
                    self.assertEqual(boundary_src["path"], ".")
                    self.assertEqual(boundary_src["targetRevision"], bd_match.group(2))
                    self.assertIn(boundary_src["repoURL"], allowed_repos)
                    self.assertEqual(boundary_src["helm"]["releaseName"], f"boundary-{stream_name}")

                    # 5. Source 2 boundary values match exact declarations.
                    bd_vals = boundary_src["helm"]["valuesObject"]
                    self.assertEqual(bd_vals["installation"], inst)
                    self.assertEqual(bd_vals["stream"], stream)

                    # 6. Validate Source 1 vCluster valuesObject against official vCluster v0.38.0 values.schema.json!
                    vc_vals = vc_src["helm"]["valuesObject"]
                    vc_schema_errors = list(self.vcluster_values_validator.iter_errors(vc_vals))
                    self.assertEqual(
                        vc_schema_errors,
                        [],
                        f"vCluster v0.38.0 values.schema.json errors: {[e.message for e in vc_schema_errors]}",
                    )

                    # 7. Assert every leaf of Source 1 vCluster values (SPEC.md §§4.4, 4.6, 5.2, 5.4, W20, W24, W32).
                    self.assertIs(vc_vals["telemetry"]["enabled"], False)
                    cp = vc_vals["controlPlane"]
                    self.assertEqual(
                        cp["advanced"],
                        {
                            "defaultImageRegistry": "",
                            "serviceAccount": {"enabled": True, "name": f"vc-{stream_name}"},
                        },
                    )
                    self.assertEqual(cp["backingStore"], {"database": {"embedded": {"enabled": True}}})
                    self.assertEqual(cp["coredns"], {"enabled": False, "embedded": False})

                    k8s_reg, k8s_repo, k8s_tag = split_tagged_image(ring["images"]["kubernetes"])
                    sa_issuer = f"https://sa.{stream_name}.{inst['entry']['domain']}"
                    expected_audiences = (
                        f"--api-audiences={sa_issuer},"
                        "https://kubernetes.default.svc.cluster.local,"
                        "https://kubernetes.default.svc,"
                        "https://kubernetes.default"
                    )
                    expected_container_sc = {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    }
                    self.assertEqual(
                        cp["distro"]["k8s"],
                        {
                            "enabled": True,
                            "version": "",
                            "image": {"registry": k8s_reg, "repository": k8s_repo, "tag": k8s_tag},
                            "apiServer": {
                                "enabled": True,
                                "extraArgs": [
                                    f"--service-account-issuer={sa_issuer}",
                                    expected_audiences,
                                    "--authentication-config=/etc/kubernetes/auth/authentication-config.yaml",
                                ],
                            },
                            "securityContext": expected_container_sc,
                            "resources": {
                                "requests": {"cpu": "40m", "memory": "64Mi", "ephemeral-storage": "256Mi"},
                                "limits": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "512Mi"},
                            },
                        },
                    )

                    vc_reg, vc_repo, vc_tag = split_tagged_image(ring["images"]["vcluster"])
                    ss = cp["statefulSet"]
                    self.assertEqual(ss["image"], {"registry": vc_reg, "repository": vc_repo, "tag": vc_tag})
                    replicas = ss["highAvailability"]["replicas"]
                    self.assertIs(type(replicas), int)
                    self.assertEqual(replicas, 1 if awake else 0)
                    self.assertEqual(
                        ss["pods"]["labels"],
                        {
                            f"{inst['labelPrefix']}/stream": stream_name,
                            f"{inst['labelPrefix']}/task": "betrieb",
                        },
                    )
                    self.assertEqual(
                        ss["scheduling"],
                        {
                            "priorityClassName": "workspace-control-plane",
                            "nodeSelector": inst["pools"]["controlPlane"]["nodeSelector"],
                        },
                    )
                    self.assertEqual(
                        ss["security"],
                        {
                            "podSecurityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": 12345,
                                "runAsGroup": 12345,
                                "fsGroup": 12345,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containerSecurityContext": expected_container_sc,
                        },
                    )
                    self.assertEqual(
                        ss["resources"],
                        {
                            "requests": {"cpu": "200m", "memory": "256Mi", "ephemeral-storage": "512Mi"},
                            "limits": {"cpu": "300m", "memory": "768Mi", "ephemeral-storage": "1Gi"},
                        },
                    )
                    self.assertEqual(
                        ss["persistence"],
                        {
                            "volumeClaim": {
                                "enabled": True,
                                "retentionPolicy": "Retain",
                                "size": size["controlPlane"]["storage"],
                                "storageClass": inst["storage"]["controlPlaneClass"],
                                "accessModes": ["ReadWriteOnce"],
                            },
                            "addVolumes": [
                                {
                                    "name": "oidc-auth",
                                    "configMap": {
                                        "name": f"vc-{stream_name}-oidc-auth",
                                        "defaultMode": 292,
                                    },
                                }
                            ],
                            "addVolumeMounts": [
                                {
                                    "name": "oidc-auth",
                                    "mountPath": "/etc/kubernetes/auth",
                                    "readOnly": True,
                                }
                            ],
                        },
                    )

                    if detached:
                        self.assertEqual(cp["tlsRoute"], {"enabled": False})
                        self.assertEqual(cp["proxy"], {"extraSANs": []})
                    else:
                        self.assertEqual(
                            cp["tlsRoute"],
                            {
                                "enabled": True,
                                "host": expected_host,
                                "parentRefs": [{"name": gw_name, "namespace": gw_ns}],
                            },
                        )
                        self.assertEqual(
                            cp["proxy"],
                            {"extraSANs": [expected_host, f"vc-{stream_name}.stream-{stream_name}.svc"]},
                        )

                    expected_server = f"https://vc-{stream_name}.stream-{stream_name}.svc:443"
                    self.assertEqual(
                        vc_vals["exportKubeConfig"]["additionalSecrets"],
                        [
                            {
                                "name": f"vc-{stream_name}-access",
                                "namespace": f"stream-{stream_name}",
                                "context": f"vc-{stream_name}",
                                "server": expected_server,
                            },
                            {
                                "name": f"vc-{stream_name}-coredns",
                                "namespace": f"stream-{stream_name}",
                                "context": f"vc-{stream_name}-coredns",
                                "server": expected_server,
                                "serviceAccount": {
                                    "name": "coredns",
                                    "namespace": "kube-system",
                                    "clusterRole": "view",
                                },
                            },
                        ],
                    )

                    to_host = vc_vals["sync"]["toHost"]
                    self.assertEqual(to_host["services"], {"enabled": True})
                    self.assertEqual(to_host["endpoints"], {"enabled": True})
                    self.assertEqual(to_host["endpointSlices"], {"enabled": True})
                    self.assertEqual(to_host["persistentVolumeClaims"], {"enabled": True})
                    self.assertEqual(to_host["configMaps"], {"enabled": True, "all": False})
                    self.assertEqual(to_host["secrets"], {"enabled": True, "all": False})
                    self.assertEqual(to_host["networkPolicies"], {"enabled": False})
                    self.assertEqual(to_host["ingresses"], {"enabled": False})
                    self.assertEqual(to_host["priorityClasses"], {"enabled": False})
                    self.assertEqual(to_host["storageClasses"], {"enabled": False})
                    self.assertEqual(to_host["persistentVolumes"], {"enabled": False})

                    to_pods = to_host["pods"]
                    self.assertIs(to_pods["enabled"], True)
                    self.assertEqual(to_pods["priorityClassName"], "workspace-workload")
                    expected_rc = inst["runtimes"]["sandboxed"] if stream["runtime"] == "sandboxed" else ""
                    self.assertEqual(to_pods["runtimeClassName"], expected_rc)
                    if stream["pool"] == "own":
                        self.assertEqual(
                            to_pods["enforceTolerations"],
                            [f"{inst['labelPrefix']}/pool={stream_name}:NoSchedule"],
                        )
                        expected_node_labels = {f"{inst['labelPrefix']}/pool": stream_name}
                    else:
                        self.assertEqual(to_pods["enforceTolerations"], [])
                        expected_node_labels = inst["pools"]["shared"]["nodeSelector"]
                    self.assertEqual(
                        vc_vals["sync"]["fromHost"],
                        {
                            "nodes": {"enabled": False, "selector": {"all": False, "labels": expected_node_labels}},
                            "runtimeClasses": {"enabled": True},
                            "storageClasses": {"enabled": False},
                            "csiDrivers": {"enabled": False},
                            "csiNodes": {"enabled": False},
                            "csiStorageCapacities": {"enabled": False},
                        },
                    )

                    rw_ref = ring["images"].get("rewriteHosts")
                    if rw_ref:
                        rw_reg, rw_repo, rw_tag = split_tagged_image(rw_ref)
                        self.assertEqual(
                            to_pods["rewriteHosts"],
                            {
                                "enabled": True,
                                "initContainer": {
                                    "image": {"registry": rw_reg, "repository": rw_repo, "tag": rw_tag},
                                    "resources": {
                                        "requests": {"cpu": "30m", "memory": "64Mi", "ephemeral-storage": "64Mi"},
                                        "limits": {"cpu": "30m", "memory": "64Mi", "ephemeral-storage": "64Mi"},
                                    },
                                },
                            },
                        )
                    else:
                        self.assertEqual(to_pods["rewriteHosts"], {"enabled": False})

                    self.assertEqual(vc_vals["networking"]["advanced"], {"fallbackHostCluster": False})
                    from_host_list = vc_vals["networking"]["replicateServices"]["fromHost"]
                    expected_from_host = [
                        {"from": inst["core"]["gateway"]["service"], "to": "workspace/gateway"},
                        {"from": inst["core"]["telemetry"]["service"], "to": "workspace/telemetry"},
                    ]
                    if stream["usesKernel"]:
                        expected_from_host.append(
                            {"from": inst["core"]["kernel"]["service"], "to": "workspace/kernel"}
                        )
                    expected_from_host.append(
                        {
                            "from": f"stream-{stream_name}/kube-dns-x-kube-system-x-vc-{stream_name}",
                            "to": "kube-system/kube-dns",
                        }
                    )
                    for reach in stream["reaches"]:
                        expected_from_host.append(
                            {
                                "from": f"stream-{reach['stream']}/offer-{reach['service']}",
                                "to": f"workspace/{reach['stream']}-{reach['service']}",
                            }
                        )
                    self.assertEqual(from_host_list, expected_from_host)
                    self.assertEqual(
                        vc_vals["networking"]["replicateServices"]["toHost"],
                        [
                            {"from": f"{o['namespace']}/{o['service']}", "to": f"offer-{o['service']}"}
                            for o in stream["offers"]
                        ],
                    )

                    self.assertEqual(
                        vc_vals["policies"],
                        {
                            "podSecurityStandard": "",
                            "resourceQuota": {"enabled": False},
                            "limitRange": {"enabled": False},
                            "networkPolicy": {"enabled": False},
                        },
                    )
                    self.assertEqual(
                        vc_vals["rbac"],
                        {
                            "role": {"enabled": True},
                            "clusterRole": {"enabled": False if detached else "auto"},
                            "enableVolumeSnapshotRules": {"enabled": False},
                        },
                    )

                    # 8. W32 OSS audit on rendered vCluster values.
                    w32_violations = SUPPLY_CHAIN.audit_vcluster_values(
                        vc_vals, self.compliance, approved_images=None
                    )
                    if env_name == "nordwerk":
                        self.assertEqual(w32_violations, [], f"W32 violations: {w32_violations}")
                    else:
                        # Suedlicht fixture intentionally uses non-loft-sh synthetic mirror paths (library/*);
                        # confirm zero Pro keys, zero forbidden patterns, zero unpinned digests, zero required-value errors.
                        non_repo_violations = [
                            v
                            for v in w32_violations
                            if not v.startswith(("W32_VCLUSTER_IMAGE_REPO ", "W32_K8S_IMAGE_REPO "))
                        ]
                        self.assertEqual(non_repo_violations, [], f"W32 violations: {non_repo_violations}")

        self.assertEqual(evaluated_count, 10)

    def test_large_ring_number_lookup_avoids_float_scientific_notation(self) -> None:
        appset = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        inst_doc = copy.deepcopy(self.nordwerk_doc)
        inst_doc["installation"]["rings"]["1000000"] = copy.deepcopy(inst_doc["installation"]["rings"]["1"])
        stream_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
        # Simulate Go JSON unmarshaling turning large integers into float64.
        stream_doc["stream"]["ring"] = 1000000.0
        app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
        self.assertEqual(list(self.app_validator.iter_errors(app)), [])

    def test_template_patch_fails_closed_on_tagless_image_mismatched_filename_and_missing_key(self) -> None:
        appset = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        stream_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))

        with self.subTest(fault="tagless pinnedImageRef fails closed"):
            bad_inst = copy.deepcopy(self.nordwerk_doc)
            bad_inst["installation"]["rings"]["1"]["images"]["vcluster"] = (
                "registry.nordwerk.example.org/mirror/loft-sh/vcluster-oss@sha256:" + "3" * 64
            )
            with self.assertRaises(RuntimeError) as ctx:
                render_generated_application(appset, bad_inst, stream_doc, stream_path.name)
            self.assertIn("must include :tag@sha256:<64-hex>", str(ctx.exception))

        with self.subTest(fault="mismatched stream filename fails closed (W2)"):
            with self.assertRaises(RuntimeError) as ctx:
                render_generated_application(appset, self.nordwerk_doc, stream_doc, "wrong-file.yaml")
            self.assertIn("does not match stream.name", str(ctx.exception))

        with self.subTest(fault="missing key caught by strict missingkey=error checker"):
            bad_inst = copy.deepcopy(self.nordwerk_doc)
            del bad_inst["installation"]["entry"]["domain"]
            with self.assertRaises(KeyError) as ctx:
                render_generated_application(appset, bad_inst, stream_doc, stream_path.name)
            self.assertIn("installation.entry.domain", str(ctx.exception))

    def test_planted_fault_cascading_finalizer_in_template_fails(self) -> None:
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["template"]["metadata"]["finalizers"] = [CASCADING_FINALIZER]
        violations = audit_applicationset(appset, self.nordwerk_doc["installation"])
        self.assertTrue(any(v.startswith("W37_CASCADING_FINALIZER:") for v in violations))

    def test_planted_fault_cascading_finalizer_in_template_patch_fails(self) -> None:
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["templatePatch"] = (
            f"metadata:\n  finalizers:\n    - {CASCADING_FINALIZER}\n" + appset["spec"]["templatePatch"]
        )
        violations = audit_applicationset(appset, self.nordwerk_doc["installation"])
        self.assertTrue(any(v.startswith("W37_CASCADING_FINALIZER:") for v in violations))

    def test_planted_fault_preserve_resources_false_and_sync_policy_regressions_fail(self) -> None:
        base = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")

        with self.subTest(fault="preserveResourcesOnDeletion=false"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["syncPolicy"]["preserveResourcesOnDeletion"] = False
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W37_PRESERVE_RESOURCES_DISABLED:") for v in violations))

        with self.subTest(fault="CreateNamespace=true"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["template"]["spec"]["syncPolicy"]["syncOptions"] = ["CreateNamespace=true"]
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W6_CREATE_NAMESPACE_FORBIDDEN:") for v in violations))

        with self.subTest(fault="prune=false"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["template"]["spec"]["syncPolicy"]["automated"]["prune"] = False
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("APPSET_SYNC_AUTOMATED:") for v in violations))

        with self.subTest(fault="allowEmpty=true"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["template"]["spec"]["syncPolicy"]["automated"]["allowEmpty"] = True
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W37_ALLOW_EMPTY_FORBIDDEN:") for v in violations))

        with self.subTest(fault="missing missingkey=error"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["goTemplateOptions"] = []
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("U11_MISSINGKEY_ERROR:") for v in violations))

    def test_planted_fault_missing_or_duplicate_or_clobbering_path_param_prefix_fails(self) -> None:
        base = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")

        with self.subTest(fault="missing pathParamPrefix"):
            mutated = copy.deepcopy(base)
            del mutated["spec"]["generators"][0]["matrix"]["generators"][0]["git"]["pathParamPrefix"]
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("U11_PATH_PARAM_PREFIX:") for v in violations))

        with self.subTest(fault="duplicate pathParamPrefix"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["generators"][0]["matrix"]["generators"][1]["git"]["pathParamPrefix"] = (
                mutated["spec"]["generators"][0]["matrix"]["generators"][0]["git"]["pathParamPrefix"]
            )
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("U11_PATH_PARAM_PREFIX:") for v in violations))

        with self.subTest(fault="clobbering pathParamPrefix=installation"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["generators"][0]["matrix"]["generators"][0]["git"]["pathParamPrefix"] = "installation"
            violations = audit_applicationset(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("U11_PATH_PARAM_PREFIX:") for v in violations))
            stream_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
            stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
            with self.assertRaises((KeyError, RuntimeError, AssertionError)):
                render_generated_application(mutated, self.nordwerk_doc, stream_doc, stream_path.name)

    def test_planted_fault_wildcard_cluster_resources_in_host_appproject_fails(self) -> None:
        appproj = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "AppProject"))
        appproj["spec"]["clusterResourceWhitelist"].append({"group": "*", "kind": "*"})
        violations = audit_host_appproject(appproj, self.nordwerk_doc["installation"])
        self.assertTrue(any(v.startswith("W19_CLUSTER_WILDCARD:") for v in violations))

    def test_planted_fault_wildcard_namespace_or_source_or_destination_fails(self) -> None:
        base = extract_manifest_by_kind(self.nordwerk_manifests, "AppProject")

        with self.subTest(fault="wildcard namespace resource"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["namespaceResourceWhitelist"].append({"group": "*", "kind": "*"})
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_NAMESPACE_WILDCARD:") for v in violations))

        with self.subTest(fault="wildcard sourceRepo"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["sourceRepos"].append("*")
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_SOURCE_WILDCARD:") for v in violations))

        with self.subTest(fault="wildcard destination server"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["destinations"].append({"server": "*", "namespace": "stream-*"})
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_DESTINATION_WILDCARD:") for v in violations))

        with self.subTest(fault="wildcard destination namespace"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["destinations"].append({"server": IN_CLUSTER_SERVER, "namespace": "*"})
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_DESTINATION_WILDCARD:") for v in violations))

        with self.subTest(fault="unauthorized cluster kind"):
            mutated = copy.deepcopy(base)
            mutated["spec"]["clusterResourceWhitelist"].append(
                {"group": "apiextensions.k8s.io", "kind": "CustomResourceDefinition"}
            )
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_CLUSTER_KINDS_MISMATCH:") for v in violations))

    def test_standalone_installation_renders_argocd_applicationset_and_fails_closed_when_uses_kernel_true(self) -> None:
        sa_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        sa_inst_doc = yaml.safe_load(sa_inst_path.read_text(encoding="utf-8"))
        manifests = render_chart(sa_inst_path, release_name="sa-install")
        appset = extract_manifest_by_kind(manifests, "ApplicationSet")
        self.assertEqual(audit_applicationset(appset, sa_inst_doc["installation"]), [])

        for stream_path in sorted((FIXTURES_DIR / "standalone" / "streams").glob("*.yaml")):
            stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
            with self.subTest(stream=stream_path.name):
                app = render_generated_application(appset, sa_inst_doc, stream_doc, stream_path.name)
                vc_vals = app["spec"]["sources"][0]["helm"]["valuesObject"]
                errs = list(self.vcluster_values_validator.iter_errors(vc_vals))
                self.assertEqual(errs, [], [e.message for e in errs])
                stream_name = stream_doc["stream"]["name"]
                from_host = vc_vals["networking"]["replicateServices"]["fromHost"]
                self.assertEqual(
                    from_host,
                    [
                        {
                            "from": f"stream-{stream_name}/kube-dns-x-kube-system-x-vc-{stream_name}",
                            "to": "kube-system/kube-dns",
                        }
                    ],
                )
                self.assertEqual(
                    vc_vals["controlPlane"]["proxy"],
                    {
                        "extraSANs": [
                            f"{stream_name}.{sa_inst_doc['installation']['entry']['domain']}",
                            f"vc-{stream_name}.stream-{stream_name}.svc",
                        ]
                    },
                )

        bad_stream_path = FIXTURES_DIR / "standalone-invalid" / "streams" / "kernel-req.yaml"
        bad_stream_doc = yaml.safe_load(bad_stream_path.read_text(encoding="utf-8"))
        with self.assertRaises(RuntimeError) as ctx:
            render_generated_application(appset, sa_inst_doc, bad_stream_doc, bad_stream_path.name)
        self.assertIn("usesKernel: true", str(ctx.exception))

        # B3: explicit null, empty {}, non-map, partial core, or empty required field must fail closed in templatePatch.
        ok_stream_path = FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"
        ok_stream_doc = yaml.safe_load(ok_stream_path.read_text(encoding="utf-8"))
        partial_core = {
            "kernel": copy.deepcopy(self.nordwerk_doc["installation"]["core"]["kernel"]),
            "gateway": copy.deepcopy(self.nordwerk_doc["installation"]["core"]["gateway"]),
        }
        empty_td_core = copy.deepcopy(self.nordwerk_doc["installation"]["core"])
        empty_td_core["trustDomain"] = ""
        for label, bad_core in (
            ("null", None),
            ("empty_map", {}),
            ("non_map", "invalid"),
            ("partial_core", partial_core),
            ("empty_trust_domain", empty_td_core),
        ):
            with self.subTest(bad_core=label):
                mutated_inst = copy.deepcopy(sa_inst_doc)
                mutated_inst["installation"]["core"] = bad_core
                with self.assertRaises(RuntimeError) as bad_ctx:
                    render_generated_application(appset, mutated_inst, ok_stream_doc, ok_stream_path.name)
                self.assertIn("installation.core must be omitted or a complete object", str(bad_ctx.exception))

    def test_applicationset_oidc_authentication_config_parity_with_vcluster_values_chart(self) -> None:
        vcluster_values_chart = REPO_ROOT / "charts" / "vcluster-values"
        cases = (
            ("nordwerk", self.nordwerk_path, self.nordwerk_doc, self.nordwerk_manifests, FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"),
            ("standalone", FIXTURES_DIR / "standalone" / "installation.yaml", yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8")), render_chart(FIXTURES_DIR / "standalone" / "installation.yaml", release_name="sa-oidc"), FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"),
        )
        for label, inst_path, inst_doc, manifests, stream_path in cases:
            with self.subTest(fixture=label):
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                appset = extract_manifest_by_kind(manifests, "ApplicationSet")
                app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                as_vc = app["spec"]["sources"][0]["helm"]["valuesObject"]

                proc = subprocess.run(
                    [
                        "helm",
                        "template",
                        f"vc-{stream_doc['stream']['name']}",
                        str(vcluster_values_chart),
                        "-f",
                        str(inst_path),
                        "-f",
                        str(stream_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ref_vc = yaml.safe_load(proc.stdout)

                self.assertEqual(
                    as_vc["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"],
                    ref_vc["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"],
                )
                self.assertEqual(
                    as_vc["controlPlane"]["statefulSet"]["persistence"]["addVolumes"],
                    ref_vc["controlPlane"]["statefulSet"]["persistence"]["addVolumes"],
                )
                self.assertEqual(
                    as_vc["controlPlane"]["statefulSet"]["persistence"]["addVolumeMounts"],
                    ref_vc["controlPlane"]["statefulSet"]["persistence"]["addVolumeMounts"],
                )

    def test_applicationset_passes_controller_sa_to_boundary_for_per_stream_rbac(self) -> None:
        boundary_chart = REPO_ROOT / "charts" / "boundary"
        cases = (
            (
                "nordwerk",
                self.nordwerk_doc,
                self.nordwerk_manifests,
                FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml",
            ),
            (
                "standalone",
                yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8")),
                render_chart(FIXTURES_DIR / "standalone" / "installation.yaml", release_name="sa-rbac"),
                FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml",
            ),
        )
        for label, inst_doc, manifests, stream_path in cases:
            with self.subTest(fixture=label):
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                stream_name = stream_doc["stream"]["name"]
                appset = extract_manifest_by_kind(manifests, "ApplicationSet")
                app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                bd_vals = app["spec"]["sources"][1]["helm"]["valuesObject"]
                self.assertEqual(
                    bd_vals["installation"]["controller"]["namespace"],
                    inst_doc["installation"]["controller"]["namespace"],
                )
                self.assertEqual(
                    bd_vals["installation"]["controller"]["serviceAccount"],
                    inst_doc["installation"]["controller"]["serviceAccount"],
                )
                with tempfile.TemporaryDirectory() as tmp:
                    vals_path = Path(tmp) / "values.yaml"
                    vals_path.write_text(yaml.safe_dump(bd_vals, sort_keys=False), encoding="utf-8")
                    proc = subprocess.run(
                        ["helm", "template", f"boundary-{stream_name}", str(boundary_chart), "-f", str(vals_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
                rb = next(
                    d
                    for d in docs
                    if d["kind"] == "RoleBinding" and d["metadata"]["name"] == "workspace-controller"
                )
                self.assertEqual(rb["metadata"]["namespace"], f"stream-{stream_name}")
                self.assertEqual(
                    rb["subjects"],
                    [
                        {
                            "kind": "ServiceAccount",
                            "name": inst_doc["installation"]["controller"]["serviceAccount"],
                            "namespace": inst_doc["installation"]["controller"]["namespace"],
                        }
                    ],
                )

    def test_host_appproject_gateway_destination_kernel_standalone_and_dedup(self) -> None:
        # Kernel-integrated fixtures isolate core.gateway.service namespace strictly inside
        # AppProject/workspace-gateway (HTTPRoute + AgentgatewayPolicy only) + ApplicationSet/workspace-stream-gateway,
        # while AppProject/workspace-host NEVER admits the gateway namespace or AgentgatewayPolicy!
        for label, manifests, inst_doc, expected_gw_ns in (
            ("nordwerk", self.nordwerk_manifests, self.nordwerk_doc, "edge-gw"),
            ("suedlicht", self.suedlicht_manifests, self.suedlicht_doc, "egress-hub"),
            ("zentrale-swap", self.swap_manifests, self.swap_doc, "edge-gw"),
        ):
            with self.subTest(fixture=label):
                appproj = extract_manifest_by_kind(manifests, "AppProject", name="workspace-host")
                self.assertEqual(appproj["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "-1")
                self.assertEqual(list(self.appproject_validator.iter_errors(appproj)), [])
                self.assertEqual(audit_host_appproject(appproj, inst_doc["installation"]), [])
                self.assertEqual(
                    appproj["spec"]["destinations"],
                    [
                        {"server": IN_CLUSTER_SERVER, "namespace": "stream-*"},
                        {"server": IN_CLUSTER_SERVER, "namespace": inst_doc["installation"]["delivery"]["namespace"]},
                    ],
                )
                gw_proj = extract_manifest_by_kind(manifests, "AppProject", name="workspace-gateway")
                self.assertEqual(gw_proj["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "-1")
                self.assertEqual(list(self.appproject_validator.iter_errors(gw_proj)), [])
                self.assertEqual(audit_gateway_appproject(gw_proj, inst_doc["installation"]), [])
                self.assertEqual(
                    gw_proj["spec"]["destinations"],
                    [{"server": IN_CLUSTER_SERVER, "namespace": expected_gw_ns}],
                )
                gw_appset = extract_manifest_by_kind(
                    manifests, "ApplicationSet", name="workspace-stream-gateway"
                )
                self.assertEqual(list(self.appset_validator.iter_errors(gw_appset)), [])
                self.assertEqual(
                    gw_appset["spec"]["template"]["metadata"]["name"],
                    "gateway-stream-{{ .stream.name }}",
                )
                self.assertEqual(gw_appset["spec"]["template"]["spec"]["project"], "workspace-gateway")
                self.assertEqual(
                    gw_appset["spec"]["template"]["spec"]["destination"]["namespace"],
                    expected_gw_ns,
                )
                self.assertTrue(gw_appset["spec"]["template"]["spec"]["syncPolicy"]["automated"]["allowEmpty"])
                self.assertIn("renderScope: gateway", gw_appset["spec"]["templatePatch"])
                idents = extract_template_identifiers(gw_appset["spec"]["templatePatch"])
                self.assertEqual(idents - ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS, set())

        # Standalone mode (installation.core omitted) stays completely free of workspace-gateway / workspace-stream-gateway.
        sa_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        sa_inst_doc = yaml.safe_load(sa_inst_path.read_text(encoding="utf-8"))
        sa_manifests = render_chart(sa_inst_path, release_name="sa-dest-check")
        self.assertEqual(len([d for d in sa_manifests if d.get("kind") == "AppProject"]), 1)
        self.assertEqual(len([d for d in sa_manifests if d.get("kind") == "ApplicationSet"]), 1)
        sa_appproj = extract_manifest_by_kind(sa_manifests, "AppProject", name="workspace-host")
        self.assertEqual(list(self.appproject_validator.iter_errors(sa_appproj)), [])
        self.assertEqual(audit_host_appproject(sa_appproj, sa_inst_doc["installation"]), [])
        self.assertEqual(
            sa_appproj["spec"]["destinations"],
            [
                {"server": IN_CLUSTER_SERVER, "namespace": "stream-*"},
                {"server": IN_CLUSTER_SERVER, "namespace": sa_inst_doc["installation"]["delivery"]["namespace"]},
            ],
        )

        # Gateway namespace colliding with delivery.namespace must fail closed (prevents workspace-host
        # Secret/Role/Deployment permissions from ever reaching the gateway namespace).
        same_ns_doc = copy.deepcopy(self.nordwerk_doc)
        del_ns = same_ns_doc["installation"]["delivery"]["namespace"]
        same_ns_doc["installation"]["core"]["gateway"]["service"] = f"{del_ns}/model-gateway"
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
            yaml.safe_dump(same_ns_doc, handle, sort_keys=False)
            tmp_path = Path(handle.name)
        try:
            with self.assertRaises(RuntimeError) as ctx:
                render_chart(tmp_path, release_name="gw-collides-delivery")
            self.assertIn("distinct from installation.delivery.namespace", str(ctx.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_host_appproject_admits_httproute_for_applications_in_standalone_mode(self) -> None:
        # SPEC.md section 5.9: a Stream's applications route is an HTTPRoute, so `entry.appDomain`
        # admits the kind without `installation.core`; the kernel's AgentgatewayPolicy stays out.
        doc = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("core", doc["installation"])
        route = {"group": "gateway.networking.k8s.io", "kind": "HTTPRoute"}
        ref_grant = {"group": "gateway.networking.k8s.io", "kind": "ReferenceGrant"}
        policy = {"group": "agentgateway.dev", "kind": "AgentgatewayPolicy"}
        for app_domain, admitted in ((None, False), (f"apps.{doc['installation']['entry']['domain']}", True)):
            with self.subTest(appDomain=app_domain):
                inst = copy.deepcopy(doc)
                if app_domain:
                    inst["installation"]["entry"]["appDomain"] = app_domain
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
                    yaml.safe_dump(inst, handle, sort_keys=False)
                    tmp_path = Path(handle.name)
                try:
                    appproj = extract_manifest_by_kind(render_chart(tmp_path, release_name="sa-apps"), "AppProject")
                finally:
                    tmp_path.unlink(missing_ok=True)
                wl = appproj["spec"]["namespaceResourceWhitelist"]
                self.assertEqual(audit_host_appproject(appproj, inst["installation"]), [])
                self.assertEqual(route in wl, admitted)
                self.assertEqual(ref_grant in wl, admitted)
                self.assertNotIn(policy, wl)

    def test_host_appproject_gateway_destination_negative_and_planted_faults(self) -> None:
        # 1. Injecting core.gateway namespace into workspace-host AppProject fails W19 isolation audit.
        with self.subTest(fault="gateway destination leaked into workspace-host AppProject"):
            mutated = copy.deepcopy(
                extract_manifest_by_kind(self.nordwerk_manifests, "AppProject", name="workspace-host")
            )
            mutated["spec"]["destinations"].append({"server": IN_CLUSTER_SERVER, "namespace": "edge-gw"})
            violations = audit_host_appproject(mutated, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("W19_DESTINATIONS_MISMATCH:") for v in violations))

        # 1b. Injecting Secret or Deployment into workspace-gateway AppProject fails gateway audit.
        with self.subTest(fault="Secret or Deployment injected into workspace-gateway AppProject"):
            gw_mut = copy.deepcopy(
                extract_manifest_by_kind(self.nordwerk_manifests, "AppProject", name="workspace-gateway")
            )
            gw_mut["spec"]["namespaceResourceWhitelist"].append({"group": "", "kind": "Secret"})
            gw_violations = audit_gateway_appproject(gw_mut, self.nordwerk_doc["installation"])
            self.assertTrue(any(v.startswith("GW_PROJECT_NS_WL:") for v in gw_violations))

        # 2. Injecting spurious core/gateway namespace into standalone AppProject fails W19 audit.
        with self.subTest(fault="spurious gateway destination in standalone AppProject"):
            sa_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
            sa_inst_doc = yaml.safe_load(sa_inst_path.read_text(encoding="utf-8"))
            sa_manifests = render_chart(sa_inst_path, release_name="sa-neg-check")
            mutated = copy.deepcopy(extract_manifest_by_kind(sa_manifests, "AppProject"))
            mutated["spec"]["destinations"].append({"server": IN_CLUSTER_SERVER, "namespace": "rogue-gw"})
            violations = audit_host_appproject(mutated, sa_inst_doc["installation"])
            self.assertTrue(any(v.startswith("W19_DESTINATIONS_MISMATCH:") for v in violations))

        # 3. Invalid core.gateway.service coordinate or reserved/privileged namespace fails closed in helm template.
        bad_services = (
            ("reserved_stream_prefix", "stream-rogue/model-gateway", "reserved stream-* prefix"),
            ("reserved_kube_system", "kube-system/model-gateway", "reserved Kubernetes system namespace"),
            ("reserved_default", "default/model-gateway", "reserved Kubernetes system namespace"),
            ("collides_controller_ns", "ws-ctrl/model-gateway", "distinct from installation.controller.namespace"),
            ("missing_slash", "edge-gw-only", "valid namespace/service coordinate"),
            ("wildcard_namespace", "*/model-gateway", "valid namespace/service coordinate"),
        )
        for label, bad_svc, expected_err in bad_services:
            with self.subTest(fault=label):
                bad_doc = copy.deepcopy(self.nordwerk_doc)
                bad_doc["installation"]["core"]["gateway"]["service"] = bad_svc
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
                    yaml.safe_dump(bad_doc, handle, sort_keys=False)
                    tmp_path = Path(handle.name)
                try:
                    with self.assertRaises(RuntimeError) as ctx:
                        render_chart(tmp_path, release_name=f"bad-gw-{label.replace('_', '-')}")
                    self.assertIn(expected_err, str(ctx.exception))
                finally:
                    tmp_path.unlink(missing_ok=True)

    def test_applicationset_preserves_pools_own_sandboxed_fields_to_boundary_source(self) -> None:
        appset = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        nv_inst_doc = copy.deepcopy(self.nordwerk_doc)
        nv_inst_doc["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i", "c7i"]
        nv_inst_doc["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
        versand_path = FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"
        versand_doc = yaml.safe_load(versand_path.read_text(encoding="utf-8"))

        app = render_generated_application(appset, nv_inst_doc, versand_doc, versand_path.name)
        self.assertEqual(list(self.app_validator.iter_errors(app)), [])
        boundary_vals = app["spec"]["sources"][1]["helm"]["valuesObject"]
        self.assertEqual(
            boundary_vals["installation"]["pools"]["own"]["sandboxedInstanceFamilies"],
            ["m7i", "c7i"],
        )
        self.assertIs(
            boundary_vals["installation"]["pools"]["own"]["sandboxedNestedVirtualization"],
            True,
        )

    def test_pools_controlplane_tolerations_rendering_isolation_and_fail_closed(self) -> None:
        vc_schema_path = REPO_ROOT / "charts" / "tests" / "schemas" / "vcluster-v0.38.0-values.schema.json"
        vc_validator = jsonschema.Draft202012Validator(json.loads(vc_schema_path.read_text(encoding="utf-8")))
        vcluster_values_chart = REPO_ROOT / "charts" / "vcluster-values"

        standalone_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        standalone_inst_doc = yaml.safe_load(standalone_inst_path.read_text(encoding="utf-8"))
        standalone_manifests = render_chart(standalone_inst_path, release_name="sa-cp-tols")

        # 1. Existing fixtures without pools.controlPlane.tolerations emit NO tolerations key.
        omitted_cases = (
            ("nordwerk", self.nordwerk_doc, self.nordwerk_manifests, FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"),
            ("suedlicht", self.suedlicht_doc, self.suedlicht_manifests, FIXTURES_DIR / "suedlicht" / "streams" / "harbor-ops.yaml"),
            ("standalone", standalone_inst_doc, standalone_manifests, FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"),
        )
        for label, inst_doc, manifests, stream_path in omitted_cases:
            with self.subTest(omitted=label):
                appset = extract_manifest_by_kind(manifests, "ApplicationSet")
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                self.assertEqual(list(self.app_validator.iter_errors(app)), [])
                vc_vals = app["spec"]["sources"][0]["helm"]["valuesObject"]
                self.assertEqual(list(vc_validator.iter_errors(vc_vals)), [])
                self.assertNotIn("tolerations", vc_vals["controlPlane"]["statefulSet"]["scheduling"])
                bd_vals = app["spec"]["sources"][1]["helm"]["valuesObject"]
                self.assertNotIn("tolerations", bd_vals["installation"]["pools"]["controlPlane"])

        # 2. Configured pools.controlPlane.tolerations (Equal + Exists across all three effects)
        #    renders identically across ApplicationSet templatePatch and charts/vcluster-values,
        #    passes official vCluster v0.38.0 schema, and NEVER leaks onto workload pods.
        configured_tols = [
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
                "key": "dedicated-cp",
                "operator": "Equal",
                "value": "true",
                "effect": "NoExecute",
            },
        ]
        configured_cases = (
            ("nordwerk-shared", self.nordwerk_doc, FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"),
            ("nordwerk-own", self.nordwerk_doc, FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"),
            ("standalone-shared", standalone_inst_doc, FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"),
            ("standalone-own", standalone_inst_doc, FIXTURES_DIR / "standalone" / "streams" / "studio.yaml"),
        )
        for label, base_inst_doc, stream_path in configured_cases:
            with self.subTest(configured=label):
                inst_doc = copy.deepcopy(base_inst_doc)
                inst_doc["installation"]["pools"]["controlPlane"]["tolerations"] = copy.deepcopy(configured_tols)
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                stream = stream_doc["stream"]
                prefix = inst_doc["installation"]["labelPrefix"]

                with tempfile.TemporaryDirectory() as tmp:
                    tmp_dir = Path(tmp)
                    inst_p = tmp_dir / "installation.yaml"
                    stream_p = tmp_dir / "stream.yaml"
                    inst_p.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
                    stream_p.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")

                    manifests = render_chart(inst_p, release_name=f"cp-tol-{label}")
                    appset = extract_manifest_by_kind(manifests, "ApplicationSet")
                    app = render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                    self.assertEqual(list(self.app_validator.iter_errors(app)), [])

                    vc_vals = app["spec"]["sources"][0]["helm"]["valuesObject"]
                    self.assertEqual(list(vc_validator.iter_errors(vc_vals)), [])
                    self.assertEqual(
                        vc_vals["controlPlane"]["statefulSet"]["scheduling"]["tolerations"],
                        configured_tols,
                    )

                    # Critical security invariant: workload pods MUST NEVER inherit controlPlane tolerations.
                    expected_workload_tols = (
                        [f"{prefix}/pool={stream['name']}:NoSchedule"] if stream["pool"] == "own" else []
                    )
                    self.assertEqual(vc_vals["sync"]["toHost"]["pods"]["enforceTolerations"], expected_workload_tols)
                    for wl_tol in vc_vals["sync"]["toHost"]["pods"]["enforceTolerations"]:
                        self.assertNotIn("steuerung", wl_tol)
                        self.assertNotIn("control-plane", wl_tol)
                        self.assertNotIn("dedicated-cp", wl_tol)
                    expected_wl_sel = (
                        {f"{prefix}/pool": stream["name"]}
                        if stream["pool"] == "own"
                        else inst_doc["installation"]["pools"]["shared"]["nodeSelector"]
                    )
                    self.assertEqual(vc_vals["sync"]["fromHost"]["nodes"]["selector"]["labels"], expected_wl_sel)

                    # Boundary source receives pools.controlPlane.tolerations intact.
                    bd_vals = app["spec"]["sources"][1]["helm"]["valuesObject"]
                    self.assertEqual(
                        bd_vals["installation"]["pools"]["controlPlane"]["tolerations"],
                        configured_tols,
                    )

                    # Exact parity with standalone charts/vcluster-values rendering.
                    proc = subprocess.run(
                        [
                            "helm",
                            "template",
                            f"vc-{stream['name']}",
                            str(vcluster_values_chart),
                            "-f",
                            str(inst_p),
                            "-f",
                            str(stream_p),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    direct_vc_vals = yaml.safe_load(proc.stdout)
                    self.assertEqual(
                        vc_vals["controlPlane"]["statefulSet"]["scheduling"],
                        direct_vc_vals["controlPlane"]["statefulSet"]["scheduling"],
                    )

        # 3. Fail-closed validation in BOTH helm template (charts/installation) AND ApplicationSet templatePatch.
        appset_nw = extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet")
        lager_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        lager_doc = yaml.safe_load(lager_path.read_text(encoding="utf-8"))
        long_prefix_key = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 63}/k"  # 255-char DNS prefix > 253
        bad_cp_cases: list[tuple[str, dict[str, Any]]] = [
            ("empty-list", {"tolerations": []}),
            (
                "over-8-entries",
                {
                    "tolerations": [
                        {"key": f"k{i}", "operator": "Equal", "value": f"v{i}", "effect": "NoSchedule"}
                        for i in range(9)
                    ]
                },
            ),
            (
                "duplicate-entry",
                {
                    "tolerations": [
                        {"key": "pool", "operator": "Equal", "value": "cp", "effect": "NoSchedule"},
                        {"effect": "NoSchedule", "value": "cp", "operator": "Equal", "key": "pool"},
                    ]
                },
            ),
            ("missing-key", {"tolerations": [{"operator": "Exists", "effect": "NoSchedule"}]}),
            ("empty-key", {"tolerations": [{"key": "", "operator": "Exists", "effect": "NoSchedule"}]}),
            ("invalid-key", {"tolerations": [{"key": "BAD_PREFIX/key", "operator": "Exists", "effect": "NoSchedule"}]}),
            ("overlong-key-prefix", {"tolerations": [{"key": long_prefix_key, "operator": "Exists", "effect": "NoSchedule"}]}),
            ("newline-key", {"tolerations": [{"key": "pool\n", "operator": "Exists", "effect": "NoSchedule"}]}),
            ("missing-operator", {"tolerations": [{"key": "pool", "effect": "NoSchedule"}]}),
            ("invalid-operator", {"tolerations": [{"key": "pool", "operator": "In", "effect": "NoSchedule"}]}),
            ("missing-effect", {"tolerations": [{"key": "pool", "operator": "Exists"}]}),
            ("invalid-effect", {"tolerations": [{"key": "pool", "operator": "Exists", "effect": "Evict"}]}),
            ("equal-missing-value", {"tolerations": [{"key": "pool", "operator": "Equal", "effect": "NoSchedule"}]}),
            ("equal-empty-value", {"tolerations": [{"key": "pool", "operator": "Equal", "value": "", "effect": "NoSchedule"}]}),
            ("equal-bad-value", {"tolerations": [{"key": "pool", "operator": "Equal", "value": "-bad", "effect": "NoSchedule"}]}),
            ("exists-with-value", {"tolerations": [{"key": "pool", "operator": "Exists", "value": "cp", "effect": "NoSchedule"}]}),
            (
                "unknown-tol-field",
                {"tolerations": [{"key": "pool", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30}]},
            ),
            ("null-tolerations", {"tolerations": None}),
            ("string-tolerations", {"tolerations": "pool=cp:NoSchedule"}),
            ("non-map-item", {"tolerations": ["pool=cp:NoSchedule"]}),
            ("unknown-cp-key", {"taints": []}),
        ]
        for label, extra in bad_cp_cases:
            with self.subTest(bad_cp=label):
                bad_doc = copy.deepcopy(self.nordwerk_doc)
                bad_doc["installation"]["pools"]["controlPlane"].update(extra)
                # 3a. Helm chart render fails closed.
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as handle:
                    yaml.safe_dump(bad_doc, handle, sort_keys=False)
                    tmp_path = Path(handle.name)
                try:
                    with self.assertRaises(RuntimeError, msg=f"charts/installation must reject {label}"):
                        render_chart(tmp_path, release_name=f"bad-cp-{label}")
                finally:
                    tmp_path.unlink(missing_ok=True)
                # 3b. ApplicationSet templatePatch fails closed on Git-loaded installation.yaml.
                with self.assertRaises(RuntimeError, msg=f"templatePatch must reject {label}"):
                    render_generated_application(appset_nw, bad_doc, lager_doc, lager_path.name)


if __name__ == "__main__":
    unittest.main()
