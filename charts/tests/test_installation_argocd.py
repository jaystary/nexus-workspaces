#!/usr/bin/env python3
# Feature: WS1d
"""Offline render, Argo CD CRD schema, Go-template, W1/W7/W18/W19/W32/W37, and planted-fault tests for charts/installation."""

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
INSTALLATION_SCHEMA_PATH = REPO_ROOT / "schemas" / "installation.schema.json"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
SUPPLY_CHAIN_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"

CASCADING_FINALIZER = "resources-finalizer.argocd.argoproj.io"
IN_CLUSTER_SERVER = "https://kubernetes.default.svc"

# Exact function allow-list provided by Argo CD v3.6.1 (applicationset/utils/utils.go:31-48)
# plus Go text/template built-ins and keywords. Helm-only helpers (include, required, lookup)
# are intentionally excluded so tests fail if any Helm-only function leaks into templatePatch.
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
        # Masterminds/sprig v3 functions used in our ApplicationSet templates
        "default",
        "dig",
        "dict",
        "hasKey",
        "indent",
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
    "CalicoNetworkPolicy": "crd.projectcalico.org",
    "AntreaNetworkPolicy": "crd.antrea.io",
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
OCI_CHART_REF_RE = re.compile(r"^(oci://.+):[^:/]+@(sha256:[0-9a-f]{64})$")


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
    cmd = ["helm", "template", release_name, str(CHART_DIR)]
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
    return docs


def extract_manifest_by_kind(docs: list[dict[str, Any]], kind: str) -> dict[str, Any]:
    matches = [d for d in docs if d.get("kind") == kind]
    if len(matches) != 1:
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
    expected_ns_wl = BASE_NAMESPACE_WHITELIST | ({(cni_group, cni_kind)} if cni_group else set())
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
        vals_path = tmp_path / "values.yaml"
        vals_path.write_text(yaml.safe_dump(context, sort_keys=False), encoding="utf-8")

        proc = subprocess.run(
            ["helm", "template", "eval", str(tmp_path), "-f", str(vals_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Go template evaluation failed:\n{proc.stderr}\n{proc.stdout}")
        # Strip Helm's `---` / `# Source:` header lines before returning rendered text.
        lines = proc.stdout.splitlines()
        cleaned: list[str] = []
        skip_header = True
        for line in lines:
            if skip_header and (line.strip() == "---" or line.startswith("# Source:")):
                continue
            skip_header = False
            cleaned.append(line)
        rendered = "\n".join(cleaned)
        if "<no value>" in rendered:
            raise AssertionError(f"missing key produced '<no value>' during Go template evaluation:\n{rendered}")
        return rendered


def render_generated_application(
    appset: dict[str, Any],
    installation_doc: dict[str, Any],
    stream_doc: dict[str, Any],
    stream_filename: str,
) -> dict[str, Any]:
    """Evaluates ApplicationSet spec.template and spec.templatePatch into a concrete Application manifest."""
    params = simulate_argocd_matrix_params(appset, installation_doc, stream_doc, stream_filename)

    # Render template YAML (preserving Argo CD's template.metadata + template.spec evaluation).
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

    # Apply Argo CD StrategicMergePatch semantics (spec.sources replaced, project preserved).
    app = copy.deepcopy(rendered_base)
    if "metadata" in rendered_patch and isinstance(rendered_patch["metadata"], dict):
        app.setdefault("metadata", {}).update(rendered_patch["metadata"])
    if "spec" in rendered_patch and isinstance(rendered_patch["spec"], dict):
        saved_project = app["spec"]["project"]
        app["spec"].update(rendered_patch["spec"])
        app["spec"]["project"] = saved_project
    app["metadata"]["namespace"] = appset["metadata"]["namespace"]
    return app


def _canonicalize_for_w7(text: str, installation: dict[str, Any]) -> str:
    """Replaces installation-specific input values with neutral placeholders to verify W7 isomorphism."""
    replacements: list[tuple[str, str]] = [
        (installation["git"]["declarationRepo"], "<DECL_REPO>"),
        (installation["delivery"]["namespace"], "<DELIVERY_NS>"),
        (installation["labelPrefix"], "<LABEL_PREFIX>"),
        (installation["name"], "<INSTALL_NAME>"),
        (installation["host"]["cniPolicyKind"], "<CNI_KIND>"),
        (CNI_KIND_TO_GROUP[installation["host"]["cniPolicyKind"]], "<CNI_GROUP>"),
    ]
    reg_base = registry_oci_base(installation["registry"]["url"])
    replacements.append((reg_base, "<REGISTRY_OCI>"))
    # Sort longest-first so more specific strings replace before shorter substrings.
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
        cls.installation_validator = jsonschema.Draft202012Validator(
            json.loads(INSTALLATION_SCHEMA_PATH.read_text(encoding="utf-8"))
        )
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]

        cls.nordwerk_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cls.suedlicht_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        cls.swap_path = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"

        cls.nordwerk_doc = yaml.safe_load(cls.nordwerk_path.read_text(encoding="utf-8"))
        cls.suedlicht_doc = yaml.safe_load(cls.suedlicht_path.read_text(encoding="utf-8"))
        cls.swap_doc = yaml.safe_load(cls.swap_path.read_text(encoding="utf-8"))

        cls.nordwerk_manifests = render_chart(cls.nordwerk_path, release_name="nw-install")
        cls.suedlicht_manifests = render_chart(cls.suedlicht_path, release_name="sl-install")
        cls.swap_manifests = render_chart(cls.swap_path, release_name="nw-swap")

    def test_pinned_argocd_crd_schemas_provenance_and_strictness(self) -> None:
        prov = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
        src = prov["source"]
        self.assertEqual(src["repository"], "https://github.com/argoproj/argo-cd")
        self.assertEqual(src["tag"], "v3.6.1")
        self.assertRegex(src["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(src["license"], "Apache-2.0")
        self.assertGreaterEqual(src["stars"], 1000)

        rel_date = date.fromisoformat(src["releaseDate"])
        today = datetime.now(timezone.utc).date()
        self.assertGreaterEqual(today - rel_date, timedelta(days=7))

        for filename, meta in prov["schemas"].items():
            path = SCHEMAS_DIR / filename
            self.assertTrue(path.is_file(), f"missing schema fixture {path}")
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(digest, meta["extractedSchemaSha256"], f"digest mismatch for {filename}")

        # Verify strictness: a typo in ApplicationSet.spec.syncPolicy must fail CRD schema validation.
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["syncPolicy"]["preserveResourceOnDeletion"] = True
        errors = list(self.appset_validator.iter_errors(appset))
        self.assertTrue(errors, "strict Argo CD ApplicationSet CRD validator must reject unknown fields")

    def test_default_values_schema_valid_and_helm_lint_clean(self) -> None:
        default_vals = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        errors = list(self.installation_validator.iter_errors(default_vals))
        self.assertEqual(
            errors,
            [],
            f"charts/installation/values.yaml must satisfy installation.schema.json: {[e.message for e in errors]}",
        )

        lint = subprocess.run(["helm", "lint", str(CHART_DIR)], capture_output=True, text=True, check=False)
        self.assertEqual(lint.returncode, 0, f"helm lint failed:\n{lint.stderr}\n{lint.stdout}")

        docs = render_chart(None, release_name="pre-ci-check")
        self.assertEqual(len(docs), 2)
        appset = extract_manifest_by_kind(docs, "ApplicationSet")
        appproj = extract_manifest_by_kind(docs, "AppProject")
        self.assertEqual(list(self.appset_validator.iter_errors(appset)), [])
        self.assertEqual(list(self.appproject_validator.iter_errors(appproj)), [])
        self.assertEqual(audit_applicationset(appset, default_vals["installation"]), [])
        self.assertEqual(audit_host_appproject(appproj, default_vals["installation"]), [])

        # Confirm W7 check finds zero forbidden names under charts/installation/.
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
                self.assertEqual(len(docs), 2, f"{label}: expected exactly ApplicationSet + AppProject")
                kinds = {d["kind"] for d in docs}
                self.assertEqual(kinds, {"ApplicationSet", "AppProject"})

                appset = extract_manifest_by_kind(docs, "ApplicationSet")
                appproj = extract_manifest_by_kind(docs, "AppProject")

                as_errors = list(self.appset_validator.iter_errors(appset))
                self.assertEqual(as_errors, [], f"{label} ApplicationSet CRD errors: {[e.message for e in as_errors]}")

                ap_errors = list(self.appproject_validator.iter_errors(appproj))
                self.assertEqual(ap_errors, [], f"{label} AppProject CRD errors: {[e.message for e in ap_errors]}")

                self.assertEqual(audit_applicationset(appset, inst), [])
                self.assertEqual(audit_host_appproject(appproj, inst), [])

    def test_w7_disjoint_vocabulary_no_leaks_and_structural_isomorphism(self) -> None:
        nw_text = yaml.safe_dump_all(self.nordwerk_manifests, sort_keys=True)
        sl_text = yaml.safe_dump_all(self.suedlicht_manifests, sort_keys=True)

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
            "CiliumNetworkPolicy",
            "cilium.io",
            "registry.nordwerk.example.org",
            "git.nordwerk.example.org",
            "example.invalid",
        ):
            self.assertNotIn(forbidden_in_sl, sl_text)

        # W7: two renders with disjoint invented names differ only where their inputs differ.
        self.assertEqual(
            _canonicalize_for_w7(nw_text, self.nordwerk_doc["installation"]),
            _canonicalize_for_w7(sl_text, self.suedlicht_doc["installation"]),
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
                    self.assertEqual(
                        app["metadata"]["labels"][f"{inst['labelPrefix']}/stream"],
                        stream_name,
                    )
                    self.assertEqual(
                        app["metadata"]["labels"][f"{inst['labelPrefix']}/installation"],
                        inst["name"],
                    )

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

                    # 6. Source 1 vCluster typed values match SPEC.md §4.4, §4.6, §5.2, §5.4, W20, W24, W32.
                    vc_vals = vc_src["helm"]["valuesObject"]
                    self.assertIs(vc_vals["telemetry"]["enabled"], False)
                    self.assertIs(vc_vals["controlPlane"]["coredns"]["enabled"], False)
                    self.assertIs(vc_vals["controlPlane"]["coredns"]["embedded"], False)
                    self.assertIs(vc_vals["sync"]["toHost"]["networkPolicies"]["enabled"], False)
                    self.assertIs(vc_vals["networking"]["advanced"]["fallbackHostCluster"], False)

                    replicas = vc_vals["controlPlane"]["statefulSet"]["highAvailability"]["replicas"]
                    self.assertIs(type(replicas), int)
                    self.assertEqual(replicas, 1 if awake else 0)

                    self.assertIs(vc_vals["controlPlane"]["tlsRoute"]["enabled"], not detached)
                    self.assertIs(vc_vals["rbac"]["clusterRole"]["enabled"], not detached)
                    self.assertIs(vc_vals["rbac"]["enableVolumeSnapshotRules"]["enabled"], False)

                    expected_issuer = f"--service-account-issuer=https://sa.{stream_name}.{inst['entry']['domain']}"
                    self.assertIn(expected_issuer, vc_vals["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"])

                    expected_server = f"https://vc-{stream_name}.stream-{stream_name}.svc:443"
                    self.assertEqual(
                        vc_vals["exportKubeConfig"]["additionalSecrets"],
                        [
                            {"name": f"vc-{stream_name}-access", "server": expected_server},
                            {
                                "name": f"vc-{stream_name}-coredns",
                                "server": expected_server,
                                "serviceAccount": {
                                    "name": "coredns",
                                    "namespace": "kube-system",
                                    "clusterRole": "view",
                                },
                            },
                        ],
                    )

                    # Control-plane resources, persistence, scheduling, and Task label.
                    ss = vc_vals["controlPlane"]["statefulSet"]
                    self.assertEqual(ss["scheduling"]["priorityClassName"], "workspace-control-plane")
                    self.assertEqual(ss["scheduling"]["nodeSelector"], inst["pools"]["controlPlane"]["nodeSelector"])
                    self.assertEqual(ss["pods"]["labels"], {f"{inst['labelPrefix']}/task": "betrieb"})
                    self.assertEqual(ss["persistence"]["volumeClaim"]["storageClass"], inst["storage"]["controlPlaneClass"])
                    self.assertEqual(ss["persistence"]["volumeClaim"]["size"], size["controlPlane"]["storage"])

                    # Workload pool, runtime, priority, and rewriteHosts.
                    to_pods = vc_vals["sync"]["toHost"]["pods"]
                    self.assertEqual(to_pods["priorityClassName"], "workspace-workload")
                    expected_rc = inst["runtimes"]["sandboxed"] if stream["runtime"] == "sandboxed" else ""
                    self.assertEqual(to_pods["runtimeClassName"], expected_rc)
                    if stream["pool"] == "own":
                        self.assertEqual(
                            to_pods["enforceTolerations"],
                            [f"{inst['labelPrefix']}/pool={stream_name}:NoSchedule"],
                        )
                        self.assertEqual(
                            vc_vals["sync"]["fromHost"]["nodes"]["selector"]["labels"],
                            {f"{inst['labelPrefix']}/pool": stream_name},
                        )
                    else:
                        self.assertEqual(to_pods["enforceTolerations"], [])
                        self.assertEqual(
                            vc_vals["sync"]["fromHost"]["nodes"]["selector"]["labels"],
                            inst["pools"]["shared"]["nodeSelector"],
                        )
                    has_rw = bool(ring["images"].get("rewriteHosts"))
                    self.assertIs(to_pods["rewriteHosts"]["enabled"], has_rw)

                    # Replicated services (W20: kernel replicated iff usesKernel).
                    from_host = vc_vals["networking"]["replicateServices"]["fromHost"]
                    from_host_targets = {entry["to"] for entry in from_host}
                    self.assertIn("kube-system/kube-dns", from_host_targets)
                    self.assertIn("workspace/gateway", from_host_targets)
                    self.assertIn("workspace/telemetry", from_host_targets)
                    if stream["usesKernel"]:
                        self.assertIn("workspace/kernel", from_host_targets)
                    else:
                        self.assertNotIn("workspace/kernel", from_host_targets)
                    for reach in stream["reaches"]:
                        self.assertIn(
                            {
                                "from": f"stream-{reach['stream']}/offer-{reach['service']}",
                                "to": f"workspace/{reach['stream']}-{reach['service']}",
                            },
                            from_host,
                        )
                    to_host = vc_vals["networking"]["replicateServices"]["toHost"]
                    self.assertEqual(
                        to_host,
                        [
                            {"from": f"{o['namespace']}/{o['service']}", "to": f"offer-{o['service']}"}
                            for o in stream["offers"]
                        ],
                    )

                    # W32 OSS audit on rendered vCluster values.
                    w32_violations = SUPPLY_CHAIN.audit_vcluster_values(
                        vc_vals, self.compliance, approved_images=None
                    )
                    if env_name == "nordwerk":
                        # Nordwerk uses mirror/loft-sh/* canonical repo suffixes, so full audit passes cleanly.
                        self.assertEqual(w32_violations, [], f"W32 violations: {w32_violations}")
                    else:
                        # Suedlicht uses custom non-loft-sh repo paths (library/vcluster-oss); ensure zero
                        # Pro keys, zero forbidden image patterns, zero unpinned digests, zero required-value errors.
                        non_repo_violations = [
                            v
                            for v in w32_violations
                            if not v.startswith(("W32_VCLUSTER_IMAGE_REPO ", "W32_K8S_IMAGE_REPO "))
                        ]
                        self.assertEqual(non_repo_violations, [], f"W32 violations: {non_repo_violations}")

        self.assertEqual(evaluated_count, 10)

    def test_planted_fault_cascading_finalizer_in_template_fails(self) -> None:
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["template"]["metadata"]["finalizers"] = [CASCADING_FINALIZER]
        violations = audit_applicationset(appset, self.nordwerk_doc["installation"])
        self.assertTrue(
            any(v.startswith("W37_CASCADING_FINALIZER:") for v in violations),
            f"expected W37_CASCADING_FINALIZER, got {violations}",
        )

    def test_planted_fault_cascading_finalizer_in_template_patch_fails(self) -> None:
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["templatePatch"] = (
            f"metadata:\n  finalizers:\n    - {CASCADING_FINALIZER}\n" + appset["spec"]["templatePatch"]
        )
        violations = audit_applicationset(appset, self.nordwerk_doc["installation"])
        self.assertTrue(
            any(v.startswith("W37_CASCADING_FINALIZER:") for v in violations),
            f"expected W37_CASCADING_FINALIZER, got {violations}",
        )

    def test_planted_fault_preserve_resources_false_fails(self) -> None:
        appset = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "ApplicationSet"))
        appset["spec"]["syncPolicy"]["preserveResourcesOnDeletion"] = False
        violations = audit_applicationset(appset, self.nordwerk_doc["installation"])
        self.assertTrue(
            any(v.startswith("W37_PRESERVE_RESOURCES_DISABLED:") for v in violations),
            f"expected W37_PRESERVE_RESOURCES_DISABLED, got {violations}",
        )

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
            # Also confirm Matrix evaluation itself fails when pathParamPrefix clobbers `.installation`.
            stream_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
            stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
            with self.assertRaises((RuntimeError, AssertionError)):
                render_generated_application(mutated, self.nordwerk_doc, stream_doc, stream_path.name)

    def test_planted_fault_wildcard_cluster_resources_in_host_appproject_fails(self) -> None:
        appproj = copy.deepcopy(extract_manifest_by_kind(self.nordwerk_manifests, "AppProject"))
        appproj["spec"]["clusterResourceWhitelist"].append({"group": "*", "kind": "*"})
        violations = audit_host_appproject(appproj, self.nordwerk_doc["installation"])
        self.assertTrue(
            any(v.startswith("W19_CLUSTER_WILDCARD:") for v in violations),
            f"expected W19_CLUSTER_WILDCARD, got {violations}",
        )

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


if __name__ == "__main__":
    unittest.main()
