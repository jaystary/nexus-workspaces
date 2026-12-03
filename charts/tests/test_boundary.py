#!/usr/bin/env python3
# Feature: WS1c, WS-UX-3a, WS-UX-4a
"""Offline Helm render tests for charts/boundary and charts/vcluster-values (W1, W3, W7, W18, W20, W21, W23, W24, W32, W37)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from urllib.parse import urlparse

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
FIXTURES_DIR = REPO_ROOT / "fixtures"
SCHEMAS_DIR = REPO_ROOT / "schemas"
SUPPLY_CHAIN_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

W21_FORBIDDEN_TOKENS: frozenset[str] = frozenset(
    {"budget", "price", "cost", "currency", "usd", "eur", "billing", "rate"}
)
CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^A-Za-z0-9]+")
SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
COREDNS_FORWARD_RE = re.compile(r"(?m)^\s*(?:forward|proxy)\b|/etc/resolv\.conf")

# Policies explicitly permitted to omit port filters (intra-Stream workload and webhook callbacks).
PORT_OPEN_INTRA_STREAM_POLICIES: frozenset[str] = frozenset(
    {
        "allow-workload-intra-stream",
        "allow-control-plane-to-workloads",
        "allow-workload-from-control-plane",
    }
)


def _is_w21_forbidden_key(key: str) -> bool:
    if key.lower() == "modeltokensperday":
        return True
    tokens = {tok.lower() for tok in CAMEL_SPLIT_RE.split(key) if tok}
    return bool(tokens & W21_FORBIDDEN_TOKENS)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


SUPPLY_CHAIN = _load_module("nexus_test_supply_chain", SUPPLY_CHAIN_TEST_PATH)
CHECK_RULES = _load_module("nexus_check_rules_ws1c", CHECK_RULES_PATH)


def _helm_template(
    chart_dir: Path,
    release_name: str,
    value_files: list[Path] | None = None,
    extra_args: list[str] | None = None,
) -> str:
    cmd = ["helm", "template", release_name, str(chart_dir)]
    for vf in value_files or []:
        cmd.extend(["-f", str(vf)])
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(
            f"helm template failed (rc={proc.returncode}) for {' '.join(cmd)}:\n{proc.stderr}"
        )
    return proc.stdout


def render_boundary(
    value_files: list[Path],
    release_name: str = "pre-ci-check",
    extra_args: list[str] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    raw = _helm_template(BOUNDARY_CHART, release_name, value_files, extra_args=extra_args)
    docs = [d for d in yaml.safe_load_all(raw) if d is not None]
    return raw, docs


def render_vcluster_values(
    value_files: list[Path],
    release_name: str = "pre-ci-check",
) -> tuple[str, dict[str, Any]]:
    raw = _helm_template(VCLUSTER_VALUES_CHART, release_name, value_files)
    parsed = yaml.safe_load(raw)
    if not isinstance(parsed, dict):
        raise AssertionError(f"rendered vcluster-values must be a YAML mapping, got {type(parsed)}")
    return raw, parsed


def _parse_byte_quantity(qty: str) -> int:
    multipliers = {
        "Ki": 1024,
        "Mi": 1024**2,
        "Gi": 1024**3,
        "Ti": 1024**4,
        "Pi": 1024**5,
        "Ei": 1024**6,
        "k": 1000,
        "M": 1000**2,
        "G": 1000**3,
        "T": 1000**4,
        "P": 1000**5,
        "E": 1000**6,
        "": 1,
    }
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([A-Za-z]*)", qty.strip())
    if not match or match.group(2) not in multipliers:
        raise ValueError(f"invalid byte quantity {qty!r}")
    return round(float(match.group(1)) * multipliers[match.group(2)])


def _collect_forbidden_keys(node: Any, predicate: Any, trail: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            path = f"{trail}.{key_str}" if trail else key_str
            if predicate(key_str):
                hits.append(path)
            hits.extend(_collect_forbidden_keys(v, predicate, path))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            hits.extend(_collect_forbidden_keys(item, predicate, f"{trail}[{idx}]"))
    return hits


def _split_service(ref: str) -> tuple[str, str]:
    ns, svc = ref.split("/", 1)
    return ns, svc


def _cp_pod_selector(release: str) -> dict[str, Any]:
    return {
        "matchLabels": {"app": "vcluster", "release": release},
        "matchExpressions": [{"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}],
    }


def _coredns_pod_selector(release: str) -> dict[str, Any]:
    return {
        "matchLabels": {"app.kubernetes.io/name": "coredns", "app.kubernetes.io/instance": release},
        "matchExpressions": [{"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}],
    }


def _snapshot_pod_selector(release: str) -> dict[str, Any]:
    return {
        "matchLabels": {
            "app.kubernetes.io/name": "control-plane-snapshot",
            "app.kubernetes.io/instance": release,
        },
        "matchExpressions": [{"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}],
    }


def _workload_pod_selector(release: str) -> dict[str, Any]:
    return {"matchLabels": {"vcluster.loft.sh/managed-by": release}}


def _expected_network_policy_specs(
    inst: dict[str, Any],
    stream: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Builds exact expected NetworkPolicy and CiliumNetworkPolicy specs from declarations."""
    name = stream["name"]
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    is_admin = stream["access"] == "admin"
    core = inst.get("core")
    identity_host = urlparse(inst["identity"]["issuer"]).hostname
    assert identity_host is not None

    wl_sel = _workload_pod_selector(release)
    cp_sel = _cp_pod_selector(release)
    cd_sel = _coredns_pod_selector(release)
    snap_sel = _snapshot_pod_selector(release)

    std_specs: dict[str, dict[str, Any]] = {
        "default-deny-all": {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
        },
        "allow-workload-intra-stream": {
            "podSelector": wl_sel,
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{"podSelector": wl_sel}]}],
            "egress": [{"to": [{"podSelector": wl_sel}]}],
        },
        "allow-workload-to-control-plane": {
            "podSelector": wl_sel,
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [{"podSelector": cp_sel}],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                }
            ],
        },
        "allow-control-plane-to-workloads": {
            "podSelector": cp_sel,
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"podSelector": wl_sel}]}],
        },
        "allow-workload-from-control-plane": {
            "podSelector": wl_sel,
            "policyTypes": ["Ingress"],
            "ingress": [{"from": [{"podSelector": cp_sel}]}],
        },
        "allow-workload-to-coredns": {
            "podSelector": wl_sel,
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [{"podSelector": cd_sel}],
                    "ports": [{"protocol": "UDP", "port": 1053}, {"protocol": "TCP", "port": 1053}],
                }
            ],
        },
        "allow-coredns-ingress": {
            "podSelector": cd_sel,
            "policyTypes": ["Ingress"],
            "ingress": [
                {
                    "from": [{"podSelector": wl_sel}],
                    "ports": [{"protocol": "UDP", "port": 1053}, {"protocol": "TCP", "port": 1053}],
                }
            ],
        },
        "allow-coredns-egress": {
            "podSelector": cd_sel,
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [{"podSelector": cp_sel}],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                },
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": inst["host"]["dns"]["namespace"]}
                            },
                            "podSelector": {"matchLabels": inst["host"]["dns"]["podSelector"]},
                        }
                    ],
                    "ports": [
                        {"protocol": "UDP", "port": inst["host"]["dns"]["port"]},
                        {"protocol": "TCP", "port": inst["host"]["dns"]["port"]},
                    ],
                },
            ],
        },
    }

    if isinstance(core, dict):
        gw_ns, _ = _split_service(core["gateway"]["service"])
        tel_ns, _ = _split_service(core["telemetry"]["service"])
        kernel_ns, _ = _split_service(core["kernel"]["service"])
        core_egress: list[dict[str, Any]] = [
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": gw_ns}},
                        "podSelector": {"matchLabels": core["gateway"]["podSelector"]},
                    }
                ],
                "ports": [{"protocol": "TCP", "port": core["gateway"]["port"]}],
            },
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": tel_ns}},
                        "podSelector": {"matchLabels": core["telemetry"]["podSelector"]},
                    }
                ],
                "ports": [{"protocol": "TCP", "port": core["telemetry"]["port"]}],
            },
        ]
        if stream["usesKernel"]:
            core_egress.append(
                {
                    "to": [
                        {
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": kernel_ns}},
                            "podSelector": {"matchLabels": core["kernel"]["podSelector"]},
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": core["kernel"]["port"]}],
                }
            )
        std_specs["allow-workload-to-core"] = {
            "podSelector": wl_sel,
            "policyTypes": ["Egress"],
            "egress": core_egress,
        }

    for offer in stream.get("offers", []):
        std_specs[f"allow-offer-{offer['service']}"] = {
            "podSelector": {
                "matchLabels": {
                    "vcluster.loft.sh/managed-by": release,
                    "vcluster.loft.sh/namespace": offer["namespace"],
                }
            },
            "policyTypes": ["Ingress"],
            "ingress": [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchExpressions": [{"key": f"{prefix}/stream", "operator": "Exists"}]
                            },
                            "podSelector": {
                                "matchExpressions": [
                                    {"key": "vcluster.loft.sh/managed-by", "operator": "Exists"}
                                ]
                            },
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": offer["port"]}],
                }
            ],
        }

    reaches = stream.get("reaches", [])
    if reaches:
        std_specs["allow-workload-reaches"] = {
            "podSelector": wl_sel,
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": f"stream-{r['stream']}"}
                            },
                            "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": f"vc-{r['stream']}"}},
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": r["port"]}],
                }
                for r in reaches
            ],
        }

    if "service" in inst["identity"]:
        id_ns, _ = _split_service(inst["identity"]["service"])
        id_to: list[dict[str, Any]] = [
            {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": id_ns}},
                "podSelector": {"matchLabels": inst["identity"]["podSelector"]},
            }
        ]
    else:
        id_to = [{"ipBlock": {"cidr": c}} for c in inst["identity"]["egressCidrs"]]
    std_specs["allow-control-plane-to-identity"] = {
        "podSelector": cp_sel,
        "policyTypes": ["Egress"],
        "egress": [{"to": id_to, "ports": [{"protocol": "TCP", "port": inst["identity"]["port"]}]}],
    }

    # Snapshot jobs reach their control plane only through the host API server (pods/exec), never directly.
    cp_ingress_from: list[dict[str, Any]] = [
        {"podSelector": wl_sel},
        {"podSelector": cd_sel},
    ]
    cp_ingress_from.extend(
        [
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": inst["delivery"]["namespace"]}
                },
                "podSelector": {"matchLabels": inst["delivery"]["podSelector"]},
            },
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": inst["controller"]["namespace"]}
                },
                "podSelector": {"matchLabels": inst["controller"]["podSelector"]},
            },
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": inst["entry"]["dataPlaneNamespace"]}
                },
                "podSelector": {"matchLabels": inst["entry"]["podSelector"]},
            },
        ]
    )
    std_specs["allow-control-plane-ingress"] = {
        "podSelector": cp_sel,
        "policyTypes": ["Ingress"],
        "ingress": [{"from": cp_ingress_from, "ports": [{"protocol": "TCP", "port": 8443}]}],
    }

    # CiliumNetworkPolicy (required in both cniEntity and cidrs modes for hostname-scoped DNS).
    cilium_dns_match = {"k8s:io.kubernetes.pod.namespace": inst["host"]["dns"]["namespace"]}
    for k, v in sorted(inst["host"]["dns"]["podSelector"].items()):
        cilium_dns_match[f"k8s:{k}"] = v
    clean_identity_host = identity_host.rstrip(".").lower()
    expected_cp_dns_names = list(
        dict.fromkeys(
            candidate
            for candidate in (
                clean_identity_host,
                f"{clean_identity_host}.stream-{name}.svc.cluster.local",
                f"{clean_identity_host}.svc.cluster.local",
                f"{clean_identity_host}.cluster.local",
            )
            if len(candidate) <= 253
        )
    )
    cilium_egress: list[dict[str, Any]] = [
        {
            "toEndpoints": [{"matchLabels": cilium_dns_match}],
            "toPorts": [
                {
                    "ports": [
                        {"port": str(inst["host"]["dns"]["port"]), "protocol": "UDP"},
                        {"port": str(inst["host"]["dns"]["port"]), "protocol": "TCP"},
                    ],
                    "rules": {"dns": [{"matchName": h} for h in expected_cp_dns_names]},
                }
            ],
        }
    ]
    cilium_specs: dict[str, dict[str, Any]] = {}
    if inst["host"]["apiServerEgress"] == "cniEntity":
        cilium_egress.append({"toEntities": ["kube-apiserver"]})
        if is_admin:
            cilium_specs["allow-snapshot-to-host-apiserver"] = {
                "endpointSelector": snap_sel,
                "egress": [{"toEntities": ["kube-apiserver"]}],
            }
    else:
        api_to = [{"ipBlock": {"cidr": c}} for c in inst["host"]["apiServerCidrs"]]
        api_ports = [{"protocol": "TCP", "port": inst["host"]["apiServerPort"]}]
        std_specs["allow-control-plane-to-host-apiserver"] = {
            "podSelector": cp_sel,
            "policyTypes": ["Egress"],
            "egress": [{"to": api_to, "ports": api_ports}],
        }
        if is_admin:
            std_specs["allow-snapshot-to-host-apiserver"] = {
                "podSelector": snap_sel,
                "policyTypes": ["Egress"],
                "egress": [{"to": api_to, "ports": api_ports}],
            }
    cilium_specs["allow-control-plane-cni-egress"] = {
        "endpointSelector": cp_sel,
        "egress": cilium_egress,
    }

    return std_specs, cilium_specs


def _audit_generic_networkpolicy_invariants(
    nps: dict[str, dict[str, Any]],
    inst: dict[str, Any],
) -> list[str]:
    """Generic absence invariants: no wide peers, no 0.0.0.0/0 or ::/0, explicit ports, no host DNS outside CoreDNS."""
    violations: list[str] = []
    host_dns_ns = inst["host"]["dns"]["namespace"]
    host_dns_port = inst["host"]["dns"]["port"]

    for np_name, np_obj in sorted(nps.items()):
        spec = np_obj.get("spec", {}) or {}
        if np_name == "default-deny-all":
            continue
        for direction, peer_key in (("ingress", "from"), ("egress", "to")):
            rules = spec.get(direction, [])
            if not isinstance(rules, list):
                continue
            for idx, rule in enumerate(rules):
                peers = rule.get(peer_key, [])
                if not peers:
                    violations.append(f"NP_WIDE_EMPTY_PEERS {np_name}.{direction}[{idx}]")
                for p_idx, peer in enumerate(peers):
                    if not isinstance(peer, dict) or not peer:
                        violations.append(f"NP_WIDE_EMPTY_PEER {np_name}.{direction}[{idx}].{peer_key}[{p_idx}]")
                        continue
                    if "namespaceSelector" in peer and not peer["namespaceSelector"]:
                        violations.append(f"NP_WIDE_NS_SELECTOR {np_name}.{direction}[{idx}].{peer_key}[{p_idx}]")
                    if "podSelector" in peer and not peer["podSelector"]:
                        violations.append(f"NP_WIDE_POD_SELECTOR {np_name}.{direction}[{idx}].{peer_key}[{p_idx}]")
                    ipb = peer.get("ipBlock")
                    if isinstance(ipb, dict):
                        cidr = str(ipb.get("cidr", ""))
                        if cidr in ("0.0.0.0/0", "::/0"):
                            violations.append(f"NP_WIDE_CIDR {np_name}.{direction}[{idx}]: {cidr}")
                    if direction == "egress" and np_name != "allow-coredns-egress":
                        t_ns = peer.get("namespaceSelector", {}).get("matchLabels", {}).get(
                            "kubernetes.io/metadata.name"
                        )
                        if t_ns == host_dns_ns:
                            violations.append(
                                f"U8_STD_NP_HOST_DNS {np_name}: standard NetworkPolicy must not target host.dns namespace"
                            )
                ports = rule.get("ports")
                if np_name not in PORT_OPEN_INTRA_STREAM_POLICIES:
                    if not isinstance(ports, list) or not ports:
                        violations.append(f"NP_MISSING_EXPLICIT_PORTS {np_name}.{direction}[{idx}]")
                    else:
                        for p in ports:
                            if not isinstance(p, dict) or not isinstance(p.get("port"), int):
                                violations.append(f"NP_PORTLESS_RULE {np_name}.{direction}[{idx}]: {p!r}")
                            elif (
                                direction == "egress"
                                and np_name != "allow-coredns-egress"
                                and p.get("protocol") == "UDP"
                                and p.get("port") == host_dns_port
                            ):
                                violations.append(
                                    f"U8_STD_NP_HOST_DNS_UDP {np_name}: unexpected UDP egress on host.dns.port"
                                )
    return violations


def audit_boundary_manifests(
    docs: list[dict[str, Any]],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
) -> list[str]:
    """Audits rendered charts/boundary manifests against W1, W3, W4, W8, W20, W21, W23, W32, W37, and SPEC.md §§4.4-5.3."""
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    lifecycle = stream["lifecycle"]
    expected_replicas = 1 if lifecycle in ("active", "draining") else 0
    size = inst["sizes"][stream["size"]]
    ring = inst["rings"][str(stream["ring"])]
    forbidden_patterns = [str(p) for p in compliance.get("forbiddenImagePatterns", [])]

    seen_ids: set[tuple[str, str, str | None]] = set()
    by_kind_name: dict[tuple[str, str], dict[str, Any]] = {}

    for doc in docs:
        kind = str(doc.get("kind", ""))
        meta = doc.get("metadata", {}) or {}
        obj_name = str(meta.get("name", ""))
        obj_ns = meta.get("namespace")

        if kind == "CustomResourceDefinition":
            violations.append(f"W8_CRD_DEFINED: boundary chart must not define CRD {obj_name}")
        if "factory" in kind.lower():
            violations.append(f"W3_FACTORY_OBJECT: boundary chart must not render {kind}/{obj_name}")

        for sec in ("labels", "annotations"):
            mapping = meta.get(sec) or {}
            for k in mapping:
                if "factory" in str(k).lower():
                    violations.append(f"W3_FACTORY_METADATA {kind}/{obj_name}: forbidden key {k!r}")

        for hit in _collect_forbidden_keys(doc, _is_w21_forbidden_key):
            # AgentgatewayPolicy v1alpha1 upstream CRD uses `spec.traffic.rateLimit` for token-cap enforcement
            # (not currency/billing rate or Task budget; W21 still forbids `rate` everywhere else).
            if kind == "AgentgatewayPolicy" and hit == "spec.traffic.rateLimit":
                continue
            violations.append(f"W21_FORBIDDEN_KEY {kind}/{obj_name}: {hit}")

        key = (kind, obj_name, obj_ns)
        if key in seen_ids:
            violations.append(f"W1_DUPLICATE_OBJECT: {kind}/{obj_name} in {obj_ns}")
        seen_ids.add(key)
        by_kind_name[(kind, obj_name)] = doc

        sync_opts = (meta.get("annotations") or {}).get("argocd.argoproj.io/sync-options", "")
        api_version = str(doc.get("apiVersion", ""))
        api_group = api_version.split("/", 1)[0] if "/" in api_version else ""
        gk = (api_group, kind)
        cluster_scoped_gks = {
            ("", "Namespace"),
            ("spire.spiffe.io", "ClusterSPIFFEID"),
            ("karpenter.sh", "NodePool"),
            ("flowcontrol.apiserver.k8s.io", "FlowSchema"),
        }
        delivery_scoped_gks = {
            ("argoproj.io", "AppProject"),
            ("argoproj.io", "Application"),
        }
        gateway_scoped_gks = {
            ("gateway.networking.k8s.io", "HTTPRoute"),
            ("agentgateway.dev", "AgentgatewayPolicy"),
        }
        if gk == ("", "Namespace"):
            if obj_name != ns:
                violations.append(f"W1_NAMESPACE_NAME: expected {ns!r}, found {obj_name!r}")
            if obj_ns is not None:
                violations.append(f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected None, found {obj_ns!r}")
            if "Prune=false" not in sync_opts or "Delete=false" not in sync_opts:
                violations.append(f"W37_NAMESPACE_PRUNE_PROTECT: missing Prune=false,Delete=false on {obj_name}")
        else:
            if gk in cluster_scoped_gks:
                if obj_ns is not None:
                    violations.append(f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected None, found {obj_ns!r}")
            elif gk in delivery_scoped_gks:
                expected_del_ns = inst["delivery"]["namespace"]
                if obj_ns != expected_del_ns:
                    violations.append(
                        f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected {expected_del_ns!r}, found {obj_ns!r}"
                    )
            elif gk in gateway_scoped_gks:
                core_obj = inst.get("core")
                if not isinstance(core_obj, dict):
                    violations.append(
                        f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: gateway object rendered without installation.core"
                    )
                else:
                    expected_gw_ns, _ = _split_service(core_obj["gateway"]["service"])
                    if obj_ns != expected_gw_ns:
                        violations.append(
                            f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected {expected_gw_ns!r}, found {obj_ns!r}"
                        )
            elif obj_ns != ns:
                violations.append(f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected {ns!r}, found {obj_ns!r}")
            if "Prune=false" in str(sync_opts) or "Delete=false" in str(sync_opts):
                violations.append(
                    f"W37_EXTRA_PRUNE_PROTECT {kind}/{obj_name}: only Namespace may carry Prune/Delete=false"
                )

    # 0. Exact object-set verification (W4, M2: proves absence of unexpected objects).
    expected_std_nps, expected_cilium_nps = _expected_network_policy_specs(inst, stream)
    svc_name = f"kube-dns-x-kube-system-x-{release}"
    expected_objects: set[tuple[str, str]] = {
        ("Namespace", ns),
        ("ResourceQuota", "control-plane-quota"),
        ("ResourceQuota", "workload-quota"),
        ("ResourceQuota", "storage-objects-quota"),
        ("LimitRange", "workload-defaults"),
        ("ConfigMap", "coredns"),
        ("ConfigMap", f"{release}-oidc-auth"),
        ("Deployment", "coredns"),
        ("Service", svc_name),
        ("Role", "workspace-controller"),
        ("RoleBinding", "workspace-controller"),
    }
    has_core = isinstance(inst.get("core"), dict)
    if lifecycle != "detached":
        if has_core:
            expected_objects.add(("ClusterSPIFFEID", f"workspace-stream-{name}"))
            expected_objects.add(("HTTPRoute", f"workspace-stream-{name}-models"))
            expected_objects.add(("AgentgatewayPolicy", f"workspace-stream-{name}"))
            classes = inst["dataClasses"]
            if classes.index(stream["dataClass"]) > classes.index(inst["hostedModelClearance"]):
                expected_objects.add(("AgentgatewayPolicy", f"workspace-{name}-hosted-deny"))
        expected_objects.add(("AppProject", ns))
        expected_objects.add(("FlowSchema", f"workspace-syncer-{name}"))
        if stream["pool"] == "own":
            expected_objects.add(("NodePool", f"workspace-own-{name}"))
    if lifecycle in ("active", "draining") and stream.get("delivery"):
        expected_objects.add(("Application", f"stream-{name}-root"))
    expected_objects.update(("NetworkPolicy", n) for n in expected_std_nps)
    expected_objects.update(("CiliumNetworkPolicy", n) for n in expected_cilium_nps)
    if stream["access"] == "admin" and lifecycle != "detached":
        expected_objects.update(
            {
                ("ServiceAccount", f"{release}-snapshot"),
                ("Role", f"{release}-snapshot"),
                ("RoleBinding", f"{release}-snapshot"),
                ("CronJob", f"{release}-snapshot"),
                ("ServiceAccount", f"{release}-presync-snapshot"),
                ("Role", f"{release}-presync-snapshot"),
                ("RoleBinding", f"{release}-presync-snapshot"),
                ("Job", f"{release}-presync-snapshot"),
            }
        )

    actual_objects = set(by_kind_name.keys())
    for extra in sorted(actual_objects - expected_objects):
        violations.append(f"W4_UNEXPECTED_OBJECT: {extra[0]}/{extra[1]}")
    for missing in sorted(expected_objects - actual_objects):
        violations.append(f"W4_MISSING_OBJECT: {missing[0]}/{missing[1]}")

    # 1. Namespace checks.
    ns_obj = by_kind_name.get(("Namespace", ns))
    if ns_obj is not None:
        ns_labels = ns_obj.get("metadata", {}).get("labels", {})
        expected_ns_labels = {
            f"{prefix}/stream": name,
            f"{prefix}/installation": inst["name"],
            f"{prefix}/lifecycle": lifecycle,
            f"{prefix}/pool": stream["pool"],
            f"{prefix}/runtime": stream["runtime"],
            f"{prefix}/access": stream["access"],
            f"{prefix}/uses-kernel": str(stream["usesKernel"]).lower(),
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/warn": "restricted",
        }
        for lk, lv in expected_ns_labels.items():
            if ns_labels.get(lk) != lv:
                violations.append(f"W1_NAMESPACE_LABEL {lk}: expected {lv!r}, found {ns_labels.get(lk)!r}")

    # 2. W23: Three ResourceQuotas + LimitRange (ephemeral-storage isolated via LimitRange Pod max).
    cp_rq = by_kind_name.get(("ResourceQuota", "control-plane-quota"))
    wl_rq = by_kind_name.get(("ResourceQuota", "workload-quota"))
    st_rq = by_kind_name.get(("ResourceQuota", "storage-objects-quota"))
    if cp_rq is not None:
        exprs = cp_rq.get("spec", {}).get("scopeSelector", {}).get("matchExpressions", [])
        if exprs != [{"scopeName": "PriorityClass", "operator": "In", "values": ["workspace-control-plane"]}]:
            violations.append(f"W23_CP_QUOTA_SCOPE: unexpected scopeSelector {exprs!r}")
        hard = cp_rq.get("spec", {}).get("hard", {})
        expected_cp_hard = {
            "requests.cpu": str(size["controlPlane"]["cpu"]),
            "limits.cpu": str(size["controlPlane"]["cpu"]),
            "requests.memory": str(size["controlPlane"]["memory"]),
            "limits.memory": str(size["controlPlane"]["memory"]),
            "pods": "4",
        }
        if hard != expected_cp_hard:
            violations.append(f"W23_CP_QUOTA_HARD: expected {expected_cp_hard!r}, found {hard!r}")

    if wl_rq is not None:
        exprs = wl_rq.get("spec", {}).get("scopeSelector", {}).get("matchExpressions", [])
        if exprs != [{"scopeName": "PriorityClass", "operator": "NotIn", "values": ["workspace-control-plane"]}]:
            violations.append(f"W23_WL_QUOTA_SCOPE: unexpected scopeSelector {exprs!r}")
        hard = wl_rq.get("spec", {}).get("hard", {})
        expected_wl_hard = {
            "requests.cpu": str(size["workloads"]["cpu"]),
            "limits.cpu": str(size["workloads"]["cpu"]),
            "requests.memory": str(size["workloads"]["memory"]),
            "limits.memory": str(size["workloads"]["memory"]),
            "pods": str(size["workloads"]["pods"]),
        }
        if hard != expected_wl_hard:
            violations.append(f"W23_WL_QUOTA_HARD: expected {expected_wl_hard!r}, found {hard!r}")

    if st_rq is not None:
        if "scopeSelector" in st_rq.get("spec", {}) or "scopes" in st_rq.get("spec", {}):
            violations.append("W23_STORAGE_QUOTA_SCOPED: storage-objects-quota must be unscoped")
        hard = st_rq.get("spec", {}).get("hard", {})
        if any("ephemeral-storage" in str(k) for k in hard):
            violations.append(
                "W23_SHARED_EPHEMERAL_QUOTA: unscoped quota must not include ephemeral-storage (would starve control-plane restarts)"
            )
        exp_storage_bytes = _parse_byte_quantity(size["controlPlane"]["storage"]) + _parse_byte_quantity(
            size["workloads"]["storage"]
        )
        if _parse_byte_quantity(str(hard.get("requests.storage", "0"))) != exp_storage_bytes:
            violations.append(f"W23_STORAGE_QUOTA_SUM: requests.storage {hard.get('requests.storage')!r}")
        if str(hard.get("persistentvolumeclaims")) != str(int(size["workloads"]["claims"]) + 1):
            violations.append(
                f"W23_PVC_QUOTA: expected {int(size['workloads']['claims']) + 1}, found {hard.get('persistentvolumeclaims')!r}"
            )
        for obj_key in ("services", "secrets", "configmaps"):
            if str(hard.get(obj_key)) != str(size["workloads"]["objects"]):
                violations.append(f"W23_OBJECTS_QUOTA {obj_key}: found {hard.get(obj_key)!r}")
        if str(hard.get("services.loadbalancers")) != "0":
            violations.append(f"W23_LB_BAN: services.loadbalancers={hard.get('services.loadbalancers')!r}")
        if str(hard.get("services.nodeports")) != "0":
            violations.append(f"W23_NODEPORT_BAN: services.nodeports={hard.get('services.nodeports')!r}")

    lr = by_kind_name.get(("LimitRange", "workload-defaults"))
    if lr is not None:
        limits_by_type = {item.get("type"): item for item in lr.get("spec", {}).get("limits", []) if isinstance(item, dict)}
        c_lim = limits_by_type.get("Container")
        if not c_lim:
            violations.append("W23_LIMITRANGE_CONTAINER_MISSING")
        else:
            for field in ("defaultRequest", "default"):
                block = c_lim.get(field, {})
                for res_key in ("cpu", "memory", "ephemeral-storage"):
                    if res_key not in block:
                        violations.append(f"W23_LIMITRANGE_KEY: missing Container.{field}.{res_key}")
        p_lim = limits_by_type.get("Pod")
        if not p_lim or "ephemeral-storage" not in (p_lim.get("max") or {}):
            violations.append("W23_LIMITRANGE_POD_EPHEMERAL_MAX: missing Pod.max.ephemeral-storage")

    # 3. Host-side CoreDNS checks (U9, U10, U19, W32).
    cm = by_kind_name.get(("ConfigMap", "coredns"))
    dep = by_kind_name.get(("Deployment", "coredns"))
    svc = by_kind_name.get(("Service", svc_name))
    if len(svc_name) > 63:
        violations.append(f"U9_DNS_SVC_LEN: {svc_name} exceeds 63 chars")
    if cm is not None:
        corefile = (cm.get("data") or {}).get("Corefile", "")
        if ".:1053" not in corefile:
            violations.append("U9_COREDNS_PORT: Corefile must listen on .:1053")
        if "kubernetes cluster.local" not in corefile:
            violations.append("U9_COREDNS_ZONE: Corefile must serve cluster.local")
        if "/var/run/coredns/kubeconfig/config" not in corefile:
            violations.append("U9_COREDNS_KUBECONFIG: Corefile must reference mounted kubeconfig")
        if COREDNS_FORWARD_RE.search(corefile):
            violations.append("U9_COREDNS_FORWARDER: Corefile must not define forward/proxy or /etc/resolv.conf")

    if dep is not None:
        dspec = dep.get("spec", {})
        if dspec.get("replicas") != expected_replicas:
            violations.append(
                f"U2_COREDNS_REPLICAS: expected {expected_replicas} for lifecycle={lifecycle}, found {dspec.get('replicas')!r}"
            )
        if dspec.get("strategy", {}).get("type") != "Recreate":
            violations.append("U9_COREDNS_STRATEGY: strategy.type must be Recreate")
        tmpl = dspec.get("template", {})
        pod_labels = tmpl.get("metadata", {}).get("labels", {})
        if "vcluster.loft.sh/managed-by" in pod_labels or "vcluster.loft.sh/namespace" in pod_labels:
            violations.append("U3_COREDNS_MARKER_LABEL: CoreDNS pod must not carry vcluster syncer labels")
        if pod_labels.get(f"{prefix}/task") != "betrieb":
            violations.append("W12_COREDNS_TASK_LABEL: CoreDNS pod must carry local task label betrieb")
        pspec = tmpl.get("spec", {})
        if pspec.get("automountServiceAccountToken") is not False:
            violations.append("U8_COREDNS_HOST_SA_TOKEN: CoreDNS must set automountServiceAccountToken: false")
        if pspec.get("priorityClassName") != "workspace-control-plane":
            violations.append("W23_COREDNS_PRIORITY: CoreDNS must use workspace-control-plane PriorityClass")
        if pspec.get("nodeSelector") != inst["pools"]["controlPlane"]["nodeSelector"]:
            violations.append("U10_COREDNS_NODE_SELECTOR: CoreDNS must run on pools.controlPlane.nodeSelector")
        expected_cp_tols = inst["pools"]["controlPlane"].get("tolerations")
        if expected_cp_tols:
            if pspec.get("tolerations") != expected_cp_tols:
                violations.append(
                    f"U10_COREDNS_TOLERATIONS: expected {expected_cp_tols!r}, found {pspec.get('tolerations')!r}"
                )
        elif "tolerations" in pspec:
            violations.append(
                f"U10_COREDNS_UNEXPECTED_TOLERATIONS: expected omitted tolerations, found {pspec.get('tolerations')!r}"
            )
        containers = pspec.get("containers", [])
        if len(containers) != 1:
            violations.append(f"U9_COREDNS_CONTAINERS: expected 1 container, found {len(containers)}")
        else:
            c = containers[0]
            img = str(c.get("image", ""))
            if img != ring["images"]["coredns"]:
                violations.append(f"W32_COREDNS_IMAGE: expected {ring['images']['coredns']!r}, found {img!r}")
            if not SHA256_IMAGE_RE.search(img):
                violations.append(f"W32_COREDNS_UNPINNED: image {img!r} must pin @sha256")
            if SUPPLY_CHAIN._image_matches_forbidden(img, forbidden_patterns):
                violations.append(f"W32_COREDNS_FORBIDDEN_IMAGE: {img!r}")
            sc = c.get("securityContext", {})
            if sc.get("runAsNonRoot") is not True or sc.get("runAsUser") != 65532:
                violations.append(f"U7_COREDNS_NONROOT: unexpected runAsNonRoot/runAsUser {sc!r}")
            if sc.get("readOnlyRootFilesystem") is not True or sc.get("allowPrivilegeEscalation") is not False:
                violations.append(f"U7_COREDNS_RO_FS: unexpected securityContext {sc!r}")
            if sc.get("capabilities", {}).get("drop") != ["ALL"]:
                violations.append(f"U7_COREDNS_CAPS: must drop ALL, found {sc.get('capabilities')!r}")
            added_caps = sc.get("capabilities", {}).get("add") or []
            if added_caps != ["NET_BIND_SERVICE"]:
                violations.append(
                    f"U7_COREDNS_CAPS_ADD: host-side CoreDNS must add only ['NET_BIND_SERVICE'] "
                    f"(required for coredns:1.15.0 file caps under restricted PSS), found {added_caps!r}"
                )
            if sc.get("seccompProfile", {}).get("type") != "RuntimeDefault":
                violations.append("U7_COREDNS_SECCOMP: must set RuntimeDefault")
            mounts = {m.get("name"): m for m in c.get("volumeMounts", [])}
            kc_mount = mounts.get("kubeconfig")
            if not kc_mount or kc_mount.get("readOnly") is not True:
                violations.append("U6_COREDNS_KUBECONFIG_MOUNT: kubeconfig mount must be readOnly")
        vols = {v.get("name"): v for v in pspec.get("volumes", [])}
        kc_vol = vols.get("kubeconfig", {}).get("secret", {})
        if kc_vol.get("secretName") != f"{release}-coredns":
            violations.append(f"U6_COREDNS_SECRET_NAME: expected {release}-coredns, found {kc_vol.get('secretName')!r}")

    if svc is not None:
        if svc.get("spec", {}).get("type") != "ClusterIP":
            violations.append("U9_COREDNS_SVC_TYPE: Service must be ClusterIP")
        expected_svc_sel = {
            "app.kubernetes.io/name": "coredns",
            "app.kubernetes.io/instance": release,
            f"{prefix}/component": "coredns",
        }
        if svc.get("spec", {}).get("selector") != expected_svc_sel:
            violations.append(
                f"U9_COREDNS_SVC_SELECTOR: expected {expected_svc_sel!r}, found {svc.get('spec', {}).get('selector')!r}"
            )
        ports = {(p.get("protocol"), p.get("port"), p.get("targetPort")) for p in svc.get("spec", {}).get("ports", [])}
        if ports != {("UDP", 53, 1053), ("TCP", 53, 1053)}:
            violations.append(f"U9_COREDNS_SVC_PORTS: expected UDP/TCP 53->1053, found {ports!r}")

    # 4. W20: No kernel deployment in workspace render; zero kernel namespace leakage when usesKernel=false.
    core = inst.get("core")
    if isinstance(core, dict):
        kernel_ns, kernel_svc = _split_service(core["kernel"]["service"])
        for doc in docs:
            if doc.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob"):
                text_blob = yaml.safe_dump(doc)
                if kernel_svc in text_blob or core["kernel"]["service"] in text_blob:
                    violations.append(
                        f"W20_KERNEL_WORKLOAD: workspace rendered kernel workload in {doc['kind']}/{doc['metadata']['name']}"
                    )

    # 5. Exact NetworkPolicy and CiliumNetworkPolicy spec verification + generic absence invariants (M2, H3, W20, U8).
    nps = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "NetworkPolicy"}
    ciliums = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "CiliumNetworkPolicy"}

    violations.extend(_audit_generic_networkpolicy_invariants(nps, inst))

    for np_name, exp_spec in sorted(expected_std_nps.items()):
        actual_obj = nps.get(np_name)
        if actual_obj is None:
            continue
        actual_spec = actual_obj.get("spec")
        if actual_spec != exp_spec:
            code = "W20_LEAKED_KERNEL_EGRESS" if (np_name == "allow-workload-to-core" and not stream["usesKernel"]) else "NP_SPEC_MISMATCH"
            violations.append(f"{code} {np_name}: rendered spec differs from expected")

    for c_name, exp_spec in sorted(expected_cilium_nps.items()):
        actual_obj = ciliums.get(c_name)
        if actual_obj is None:
            continue
        if actual_obj.get("apiVersion") != "cilium.io/v2":
            violations.append(f"U8_CILIUM_API_VERSION {c_name}: expected cilium.io/v2, found {actual_obj.get('apiVersion')!r}")
        if actual_obj.get("spec") != exp_spec:
            violations.append(f"U8_CILIUM_SPEC_MISMATCH {c_name}: rendered spec differs from expected")

    if not stream["usesKernel"] and isinstance(core, dict):
        kernel_ns_check, _ = _split_service(core["kernel"]["service"])
        for np_name, np_obj in nps.items():
            for r in np_obj.get("spec", {}).get("egress", []):
                for t in r.get("to", []):
                    t_ns = t.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                    if t_ns == kernel_ns_check:
                        violations.append(f"W20_KERNEL_NS_IN_NP {np_name}: kernel namespace leaked when usesKernel=false")

    return sorted(violations)


def audit_rendered_vcluster_values(
    vals: dict[str, Any],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
    approved_images: dict[str, list[tuple[str, str]]] | None = None,
    allowed_short_mirror_repos: dict[str, str] | None = None,
) -> list[str]:
    """Audits rendered charts/vcluster-values against W1, W3, W6, W8, W20, W21, W24, W32, U2, U6, U10."""
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    lifecycle = stream["lifecycle"]
    expected_replicas = 1 if lifecycle in ("active", "draining") else 0
    size = inst["sizes"][stream["size"]]
    ring = inst["rings"][str(stream["ring"])]

    # 1. Delegate to WS1a W32 audit.
    w32_violations = SUPPLY_CHAIN.audit_vcluster_values(vals, compliance, approved_images=approved_images)
    if allowed_short_mirror_repos:
        # Narrowly permit only exact known synthetic mirror repos (e.g. suedlicht's `library/vcluster-oss`),
        # while still enforcing every forbidden commercial pattern, digest pin, and pro-key rule.
        filtered: list[str] = []
        for v in w32_violations:
            if (
                v.startswith("W32_VCLUSTER_IMAGE_REPO ")
                and vals.get("controlPlane", {}).get("statefulSet", {}).get("image", {}).get("repository")
                == allowed_short_mirror_repos.get("vcluster")
            ):
                continue
            if (
                v.startswith("W32_K8S_IMAGE_REPO ")
                and vals.get("controlPlane", {}).get("distro", {}).get("k8s", {}).get("image", {}).get("repository")
                == allowed_short_mirror_repos.get("kubernetes")
            ):
                continue
            filtered.append(v)
        w32_violations = filtered
    violations.extend(w32_violations)

    # 2. W21: no budgets or prices.
    for hit in _collect_forbidden_keys(vals, _is_w21_forbidden_key):
        violations.append(f"W21_FORBIDDEN_KEY: {hit}")

    # 3. W3: no factory keys.
    for hit in _collect_forbidden_keys(vals, lambda k: "factory" in k.lower()):
        violations.append(f"W3_FACTORY_KEY: {hit}")

    # 4. W24 & W6: policies disabled, networkPolicies not synced.
    if vals.get("sync", {}).get("toHost", {}).get("networkPolicies", {}).get("enabled") is not False:
        violations.append("W24_NETPOL_SYNC_ENABLED")
    policies = vals.get("policies", {})
    if (
        policies.get("podSecurityStandard") != ""
        or policies.get("resourceQuota", {}).get("enabled") is not False
        or policies.get("limitRange", {}).get("enabled") is not False
        or policies.get("networkPolicy", {}).get("enabled") is not False
    ):
        violations.append(f"W6_POLICIES_NOT_DISABLED: {policies!r}")

    # 5. Control plane: replicas, SQLite on Retain PVC, placement, labels, unique SA issuer.
    cp = vals.get("controlPlane", {})
    if cp.get("backingStore", {}).get("database", {}).get("embedded", {}).get("enabled") is not True:
        violations.append("VC_SQLITE_NOT_ENABLED")
    sts = cp.get("statefulSet", {})
    if sts.get("highAvailability", {}).get("replicas") != expected_replicas:
        violations.append(
            f"U2_CP_REPLICAS: expected {expected_replicas} for lifecycle={lifecycle}, found {sts.get('highAvailability', {}).get('replicas')!r}"
        )
    pvc = sts.get("persistence", {}).get("volumeClaim", {})
    if (
        pvc.get("enabled") is not True
        or pvc.get("retentionPolicy") != "Retain"
        or pvc.get("storageClass") != inst["storage"]["controlPlaneClass"]
        or str(pvc.get("size")) != str(size["controlPlane"]["storage"])
    ):
        violations.append(f"W37_CP_PVC: unexpected persistence {pvc!r}")
    sched = sts.get("scheduling", {})
    if sched.get("priorityClassName") != "workspace-control-plane":
        violations.append("W23_CP_PRIORITY_CLASS")
    if sched.get("nodeSelector") != inst["pools"]["controlPlane"]["nodeSelector"]:
        violations.append("U10_CP_NODE_SELECTOR")
    expected_cp_tols = inst["pools"]["controlPlane"].get("tolerations")
    if expected_cp_tols:
        if sched.get("tolerations") != expected_cp_tols:
            violations.append(
                f"U10_CP_TOLERATIONS: expected {expected_cp_tols!r}, found {sched.get('tolerations')!r}"
            )
    elif "tolerations" in sched:
        violations.append(
            f"U10_CP_UNEXPECTED_TOLERATIONS: expected omitted tolerations, found {sched.get('tolerations')!r}"
        )
    pod_labels = sts.get("pods", {}).get("labels", {})
    if pod_labels.get(f"{prefix}/stream") != name or pod_labels.get(f"{prefix}/task") != "betrieb":
        violations.append(f"W12_CP_POD_LABELS: {pod_labels!r}")
    if "vcluster.loft.sh/managed-by" in pod_labels:
        violations.append("U3_CP_MARKER_LABEL")
    cp_csc = sts.get("security", {}).get("containerSecurityContext", {})
    if (
        cp_csc.get("allowPrivilegeEscalation") is not False
        or cp_csc.get("runAsNonRoot") is not True
        or cp_csc.get("capabilities", {}).get("drop") != ["ALL"]
        or (cp_csc.get("capabilities", {}).get("add") or [])
    ):
        violations.append(f"U7_CP_CONTAINER_SECURITY: control-plane container must drop ALL and add no capabilities, found {cp_csc!r}")

    sa_issuer = f"https://sa.{name}.{inst['entry']['domain']}"
    expected_issuer_arg = f"--service-account-issuer={sa_issuer}"
    expected_audiences_arg = (
        f"--api-audiences={sa_issuer},"
        "https://kubernetes.default.svc.cluster.local,"
        "https://kubernetes.default.svc,"
        "https://kubernetes.default"
    )
    extra_args = cp.get("distro", {}).get("k8s", {}).get("apiServer", {}).get("extraArgs", [])
    if expected_issuer_arg not in extra_args:
        violations.append(f"U5_SA_ISSUER_MISSING: expected {expected_issuer_arg!r} in {extra_args!r}")
    if expected_audiences_arg not in extra_args:
        violations.append(f"U5_API_AUDIENCES_MISSING: expected {expected_audiences_arg!r} in {extra_args!r}")

    # 6. Exported kubeconfigs (U6, W8).
    ekc = vals.get("exportKubeConfig", {})
    if "secret" in ekc:
        violations.append("U6_EXPORT_SECRET_CONFLICT: exportKubeConfig.secret must not be set with additionalSecrets")
    add_secrets = {s.get("name"): s for s in ekc.get("additionalSecrets", []) if isinstance(s, dict)}
    expected_server = f"https://{release}.{ns}.svc:443"
    acc = add_secrets.get(f"{release}-access")
    cd = add_secrets.get(f"{release}-coredns")
    if not acc or acc.get("server") != expected_server or acc.get("namespace") != ns:
        violations.append(f"U6_ACCESS_SECRET: {acc!r}")
    if (
        not cd
        or cd.get("server") != expected_server
        or cd.get("namespace") != ns
        or cd.get("serviceAccount") != {"name": "coredns", "namespace": "kube-system", "clusterRole": "view"}
    ):
        violations.append(f"U6_COREDNS_SECRET: {cd!r}")

    # 7. Sync + placement/runtime/priority (U10).
    to_host = vals.get("sync", {}).get("toHost", {})
    from_host = vals.get("sync", {}).get("fromHost", {})
    pods = to_host.get("pods", {})
    if pods.get("enabled") is not True or pods.get("priorityClassName") != "workspace-workload":
        violations.append(f"U10_WORKLOAD_PRIORITY: {pods!r}")
    expected_rc = inst["runtimes"]["sandboxed"] if stream["runtime"] == "sandboxed" else ""
    if pods.get("runtimeClassName") != expected_rc:
        violations.append(f"U10_RUNTIME_CLASS: expected {expected_rc!r}, found {pods.get('runtimeClassName')!r}")
    expected_tols = [f"{prefix}/pool={name}:NoSchedule"] if stream["pool"] == "own" else []
    if pods.get("enforceTolerations") != expected_tols:
        violations.append(f"U10_TOLERATIONS: expected {expected_tols!r}, found {pods.get('enforceTolerations')!r}")
    expected_node_sel = (
        {f"{prefix}/pool": name} if stream["pool"] == "own" else inst["pools"]["shared"]["nodeSelector"]
    )
    if from_host.get("nodes", {}).get("enabled") is not False:
        violations.append("VC_NODE_SYNC_ENABLED")
    if from_host.get("nodes", {}).get("selector", {}).get("labels") != expected_node_sel:
        violations.append(
            f"U10_WORKLOAD_NODE_SELECTOR: expected {expected_node_sel!r}, found {from_host.get('nodes', {}).get('selector', {}).get('labels')!r}"
        )
    if from_host.get("runtimeClasses", {}).get("enabled") is not True:
        violations.append("U10_RUNTIMECLASSES_DISABLED")
    for res_key in ("services", "persistentVolumeClaims"):
        if to_host.get(res_key, {}).get("enabled") is not True:
            violations.append(f"VC_SYNC_DISABLED_{res_key}")
    for mount_key in ("configMaps", "secrets"):
        if to_host.get(mount_key, {}).get("enabled") is not True or to_host.get(mount_key, {}).get("all") is not False:
            violations.append(f"VC_MOUNT_ONLY_{mount_key}")
    has_rw_pin = "rewriteHosts" in ring["images"]
    rw_enabled = pods.get("rewriteHosts", {}).get("enabled")
    if has_rw_pin and rw_enabled is not True:
        violations.append("VC_REWRITEHOSTS_EXPECTED_ENABLED")
    if not has_rw_pin and rw_enabled is not False:
        violations.append("VC_REWRITEHOSTS_EXPECTED_DISABLED")

    # 8. Service replication (W20, U9).
    rep = vals.get("networking", {}).get("replicateServices", {})
    fh = rep.get("fromHost", [])
    th = rep.get("toHost", [])
    core = inst.get("core")
    expected_fh: list[dict[str, str]] = []
    if isinstance(core, dict):
        expected_fh.extend(
            [
                {"from": core["gateway"]["service"], "to": "workspace/gateway"},
                {"from": core["telemetry"]["service"], "to": "workspace/telemetry"},
            ]
        )
        if stream["usesKernel"]:
            expected_fh.append({"from": core["kernel"]["service"], "to": "workspace/kernel"})
    expected_fh.append({"from": f"{ns}/kube-dns-x-kube-system-x-{release}", "to": "kube-system/kube-dns"})
    for reach in stream.get("reaches", []):
        expected_fh.append(
            {
                "from": f"stream-{reach['stream']}/offer-{reach['service']}",
                "to": f"workspace/{reach['stream']}-{reach['service']}",
            }
        )
    if fh != expected_fh:
        violations.append(f"W20_U9_REPLICATE_FROM_HOST: expected {expected_fh!r}, found {fh!r}")
    if not stream["usesKernel"] and any(
        item.get("to") == "workspace/kernel"
        or (isinstance(core, dict) and item.get("from") == core["kernel"]["service"])
        for item in fh
    ):
        violations.append("W20_KERNEL_REPLICATED_WHEN_FALSE")
    expected_th = [
        {"from": f"{offer['namespace']}/{offer['service']}", "to": f"offer-{offer['service']}"}
        for offer in stream.get("offers", [])
    ]
    if th != expected_th:
        violations.append(f"U9_REPLICATE_TO_HOST: expected {expected_th!r}, found {th!r}")

    # 9. RBAC clusterRole omitted on detached, volume snapshot rules disabled (W29, W36).
    rbac = vals.get("rbac", {})
    if rbac.get("enableVolumeSnapshotRules", {}).get("enabled") is not False:
        violations.append("W29_VOLUME_SNAPSHOT_RULES_ENABLED")
    expected_cr_enabled: Any = False if lifecycle == "detached" else "auto"
    if rbac.get("clusterRole", {}).get("enabled") != expected_cr_enabled:
        violations.append(
            f"W36_CLUSTERROLE_LIFECYCLE: expected {expected_cr_enabled!r}, found {rbac.get('clusterRole', {}).get('enabled')!r}"
        )

    return sorted(violations)


def _overlay_approved_pins(inst: dict[str, Any], pins: dict[str, Any], mirror_host: str) -> dict[str, Any]:
    """Overlays the WS1a approved image pins under an installation's mirror host."""
    cloned = copy.deepcopy(inst)
    imgs = pins["defaultRing"]["images"]
    for ring in cloned["rings"].values():
        ring["images"] = {
            "vcluster": f"{mirror_host}/mirror/{imgs['vcluster']['repository']}:{imgs['vcluster']['tag']}@{imgs['vcluster']['digest']}",
            "kubernetes": f"{mirror_host}/mirror/{imgs['kubernetes']['repository']}:{imgs['kubernetes']['tag']}@{imgs['kubernetes']['digest']}",
            "coredns": f"{mirror_host}/mirror/{imgs['coredns']['repository']}:{imgs['coredns']['tag']}@{imgs['coredns']['digest']}",
            "rewriteHosts": f"{mirror_host}/mirror/{imgs['rewriteHosts']['repository']}:{imgs['rewriteHosts']['tag']}@{imgs['rewriteHosts']['digest']}",
        }
    return cloned


def _substitute_tokens(obj: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(obj, str):
        out = obj
        for old, new in replacements:
            out = out.replace(old, new)
        return out
    if isinstance(obj, list):
        return [_substitute_tokens(item, replacements) for item in obj]
    if isinstance(obj, dict):
        return {
            _substitute_tokens(k, replacements): _substitute_tokens(v, replacements)
            for k, v in obj.items()
        }
    return obj


class BoundaryAndVClusterValuesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]
        cls.approved_images = SUPPLY_CHAIN.build_approved_images(cls.pins)
        cls.inst_schema = json.loads((SCHEMAS_DIR / "installation.schema.json").read_text(encoding="utf-8"))
        cls.stream_schema = json.loads((SCHEMAS_DIR / "stream.schema.json").read_text(encoding="utf-8"))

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
            b_raw, b_docs = render_boundary([inst_p, stream_p], release_name=rel)
            v_raw, v_vals = render_vcluster_values([inst_p, stream_p], release_name=rel)
            return b_raw, b_docs, v_raw, v_vals

    def test_ci_values_validate_against_schemas_and_render_cleanly(self) -> None:
        inst_validator = jsonschema.Draft202012Validator(self.inst_schema)
        stream_validator = jsonschema.Draft202012Validator(self.stream_schema)

        for chart_dir in (BOUNDARY_CHART, VCLUSTER_VALUES_CHART):
            ci_path = chart_dir / "ci" / "default-values.yaml"
            with self.subTest(chart=chart_dir.name):
                combined = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
                inst_doc = {"schema": combined["schema"], "installation": combined["installation"]}
                stream_doc = {"schema": combined["schema"], "stream": combined["stream"]}
                self.assertEqual(list(inst_validator.iter_errors(inst_doc)), [])
                self.assertEqual(list(stream_validator.iter_errors(stream_doc)), [])

        b_ci = BOUNDARY_CHART / "ci" / "default-values.yaml"
        v_ci = VCLUSTER_VALUES_CHART / "ci" / "default-values.yaml"
        ci_data = yaml.safe_load(b_ci.read_text(encoding="utf-8"))
        _, b_docs = render_boundary([b_ci], release_name="pre-ci-check")
        self.assertEqual(
            audit_boundary_manifests(b_docs, ci_data["installation"], ci_data["stream"], self.compliance),
            [],
        )
        _, v_vals = render_vcluster_values([v_ci], release_name="pre-ci-check")
        self.assertEqual(
            audit_rendered_vcluster_values(
                v_vals,
                ci_data["installation"],
                ci_data["stream"],
                self.compliance,
                approved_images=self.approved_images,
            ),
            [],
        )

    def test_all_fixtures_across_lifecycles_modes_and_uses_kernel(self) -> None:
        suedlicht_short_repos = {
            "vcluster": "library/vcluster-oss",
            "kubernetes": "library/kubernetes",
        }
        fixture_sets: list[tuple[str, Path, Path, dict[str, str] | None]] = [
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
                suedlicht_short_repos,
            ),
        ]
        seen_lifecycles: set[str] = set()
        seen_uses_kernel: set[bool] = set()
        seen_pools: set[str] = set()
        seen_runtimes: set[str] = set()
        seen_access: set[str] = set()
        seen_apiserver_modes: set[str] = set()

        for label, inst_path, streams_dir, short_repos in fixture_sets:
            inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
            seen_apiserver_modes.add(inst["host"]["apiServerEgress"])
            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream = yaml.safe_load(stream_path.read_text(encoding="utf-8"))["stream"]
                rel = f"vc-{stream['name']}"
                seen_lifecycles.add(stream["lifecycle"])
                seen_uses_kernel.add(stream["usesKernel"])
                seen_pools.add(stream["pool"])
                seen_runtimes.add(stream["runtime"])
                seen_access.add(stream["access"])
                with self.subTest(fixture=label, stream=stream["name"]):
                    b_raw, b_docs = render_boundary([inst_path, stream_path], release_name=rel)
                    self.assertNotIn("workspace.example.org", b_raw, "placeholder leaked into boundary")
                    b_violations = audit_boundary_manifests(b_docs, inst, stream, self.compliance)
                    self.assertEqual(b_violations, [], f"boundary violations: {b_violations}")

                    v_raw, v_vals = render_vcluster_values([inst_path, stream_path], release_name=rel)
                    self.assertNotIn("workspace.example.org", v_raw, "placeholder leaked into vcluster-values")
                    v_violations = audit_rendered_vcluster_values(
                        v_vals,
                        inst,
                        stream,
                        self.compliance,
                        allowed_short_mirror_repos=short_repos,
                    )
                    self.assertEqual(v_violations, [], f"vcluster-values violations: {v_violations}")

        self.assertEqual(seen_lifecycles, {"active", "draining", "sleeping", "detached"})
        self.assertEqual(seen_uses_kernel, {True, False})
        self.assertEqual(seen_pools, {"shared", "own"})
        self.assertEqual(seen_runtimes, {"default", "sandboxed"})
        self.assertEqual(seen_access, {"gitops", "admin"})
        self.assertEqual(seen_apiserver_modes, {"cniEntity", "cidrs"})

    def test_real_ws1a_pins_pass_strict_w32_approved_image_audit_for_both_fixtures(self) -> None:
        for fixture_name, mirror_host, stream_file in (
            ("nordwerk", "registry.nordwerk.example.org", "lagerplanung.yaml"),
            ("suedlicht", "mirror.suedlicht.example.net", "harbor-ops.yaml"),
        ):
            with self.subTest(fixture=fixture_name):
                inst_doc = yaml.safe_load(
                    (FIXTURES_DIR / fixture_name / "installation.yaml").read_text(encoding="utf-8")
                )
                stream_doc = yaml.safe_load(
                    (FIXTURES_DIR / fixture_name / "streams" / stream_file).read_text(encoding="utf-8")
                )
                inst_doc["installation"] = _overlay_approved_pins(
                    inst_doc["installation"], self.pins, mirror_host
                )
                _, b_docs, _, v_vals = self._render_from_dicts(inst_doc, stream_doc)
                self.assertEqual(
                    audit_boundary_manifests(
                        b_docs, inst_doc["installation"], stream_doc["stream"], self.compliance
                    ),
                    [],
                )
                self.assertEqual(
                    audit_rendered_vcluster_values(
                        v_vals,
                        inst_doc["installation"],
                        stream_doc["stream"],
                        self.compliance,
                        approved_images=self.approved_images,
                    ),
                    [],
                )

    def test_w3_factory_name_never_renders_any_object_or_changes_output(self) -> None:
        for fixture_name, stream_file in (
            ("nordwerk", "lagerplanung.yaml"),
            ("suedlicht", "beacon-lab.yaml"),
        ):
            with self.subTest(fixture=fixture_name):
                inst_a = yaml.safe_load(
                    (FIXTURES_DIR / fixture_name / "installation.yaml").read_text(encoding="utf-8")
                )
                inst_b = copy.deepcopy(inst_a)
                inst_b["installation"]["factory"] = "distinct-factory-sentinel"
                stream_doc = yaml.safe_load(
                    (FIXTURES_DIR / fixture_name / "streams" / stream_file).read_text(encoding="utf-8")
                )
                b_raw_a, _, v_raw_a, _ = self._render_from_dicts(inst_a, stream_doc)
                b_raw_b, _, v_raw_b, _ = self._render_from_dicts(inst_b, stream_doc)
                self.assertEqual(b_raw_a, b_raw_b, "charts/boundary must not depend on installation.factory (W3)")
                self.assertEqual(v_raw_a, v_raw_b, "charts/vcluster-values must not depend on installation.factory (W3)")
                self.assertNotIn("distinct-factory-sentinel", b_raw_b)
                self.assertNotIn("distinct-factory-sentinel", v_raw_b)

    def test_w7_disjoint_vocabulary_zero_cross_leakage_and_input_only_diffs(self) -> None:
        # 1. Static check_rules W7 universality across both charts.
        w7_findings = [
            f
            for f in CHECK_RULES.check_w7_universality(REPO_ROOT)
            if f.path.startswith(("charts/boundary/", "charts/vcluster-values/"))
        ]
        self.assertEqual(w7_findings, [], f"W7 violations in charts: {[f.format() for f in w7_findings]}")

        # 2. Zero cross-fixture literal leakage across ALL nordwerk vs suedlicht renders.
        nordwerk_literals = [
            "nordwerk",
            "lagerplanung",
            "abrechnung",
            "versand",
            "werkstatt",
            "pruefstand",
            "id-sys",
            "idp-http",
            "idp-core",
            "argocd-sys",
            "ws-ctrl",
            "kern-sys",
            "kernel-api",
            "kernel-node",
            "edge-gw",
            "model-gateway",
            "edge-gateway",
            "obs-sys",
            "otel-collector",
            "edge-entry",
            "stream-api-gw",
            "gp3-retain",
            "nw.example.org",
            "ws.nordwerk.example.org",
            "lager-api",
            "fracht",
            "status-feed",
            "kata",
            "shared-workloads",
        ]
        suedlicht_literals = [
            "suedlicht",
            "anchor-old",
            "beacon-lab",
            "compass-dr",
            "harbor-ops",
            "lantern-dev",
            "deploy-ctrl",
            "delivery-agent",
            "reconcile-ns",
            "layer-reconciler",
            "core-engine",
            "engine-svc",
            "engine-core",
            "egress-hub",
            "proxy-router",
            "tele-sys",
            "trace-ingest",
            "ingress-mesh",
            "tenant-gw",
            "dns-system",
            "node-dns",
            "ssd-preserve",
            "sl.example.net",
            "mesh.suedlicht.example.net",
            "berth-api",
            "dock",
            "gvisor",
            "cp-nodes",
            "general-nodes",
            "198.51.100.0/24",
            "192.0.2.10/32",
        ]

        nw_inst = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        sl_inst = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        for sp in sorted((FIXTURES_DIR / "nordwerk" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = render_boundary([nw_inst, sp], rel)[0] + "\n" + render_vcluster_values([nw_inst, sp], rel)[0]
            for tok in suedlicht_literals:
                self.assertNotIn(tok, combined, f"suedlicht literal {tok!r} leaked into nordwerk/{sp.stem}")

        for sp in sorted((FIXTURES_DIR / "suedlicht" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = render_boundary([sl_inst, sp], rel)[0] + "\n" + render_vcluster_values([sl_inst, sp], rel)[0]
            for tok in nordwerk_literals:
                self.assertNotIn(tok, combined, f"nordwerk literal {tok!r} leaked into suedlicht/{sp.stem}")

        # 3. Structural proof: two completely disjoint vocabularies with identical topology differ ONLY
        # where inputs differ (every string and port token is distinct, including distinct input ports so
        # no port-number collision exists with K8s/vCluster constants).
        inst_alpha = yaml.safe_load(nw_inst.read_text(encoding="utf-8"))
        stream_alpha = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        # Set distinct port values on alpha so every input port maps 1-to-1 to beta without colliding with 8443/1053/53.
        inst_alpha["installation"]["host"]["dns"]["port"] = 5301
        inst_alpha["installation"]["core"]["gateway"]["port"] = 18001
        inst_alpha["installation"]["core"]["gateway"]["tokenLimitService"]["port"] = 18007
        inst_alpha["installation"]["core"]["gateway"]["kernelExtAuth"]["port"] = 18008
        inst_alpha["installation"]["core"]["gateway"]["kernelExtProc"]["port"] = 18009
        inst_alpha["installation"]["core"]["telemetry"]["port"] = 18002
        inst_alpha["installation"]["core"]["kernel"]["port"] = 18003
        inst_alpha["installation"]["identity"]["port"] = 18004
        stream_alpha["stream"]["offers"][0]["port"] = 18005
        stream_alpha["stream"]["reaches"][0]["port"] = 18006

        string_replacements = sorted(
            [
                ("ws.nordwerk.example.org", "tenancy.meridian.example.invalid"),
                ("streams.nordwerk.example.org", "api.meridian.example.invalid"),
                ("registry.nordwerk.example.org", "oci.meridian.example.invalid"),
                ("id.nordwerk.example.org", "sso.meridian.example.invalid"),
                ("nw.example.org", "node.meridian.example.invalid"),
                ("nordwerk-eu", "meridian-west"),
                ("nordwerk", "meridian"),
                ("lagerplanung", "foundry-core"),
                ("lager-api", "forge-rpc"),
                ("lager", "forge-ns"),
                ("versand", "dispatch-hub"),
                ("status-feed", "event-bus"),
                ("id-sys", "auth-ns"),
                ("idp-http", "sso-svc"),
                ("idp-core", "sso-pod"),
                ("argocd-sys", "gitops-ns"),
                ("argocd-application-controller", "gitops-sync-pod"),
                ("ws-ctrl", "operator-ns"),
                ("ws-controller-sa", "operator-sa"),
                ("workspace-controller", "tenant-operator"),
                ("kern-sys", "engine-ns"),
                ("kernel-api", "engine-rpc"),
                ("kernel-node", "engine-pod"),
                ("edge-gw", "egress-ns"),
                ("model-gateway", "egress-svc"),
                ("edge-gateway", "egress-pod"),
                ("nw-hosted-models", "mr-ext-llm"),
                ("nw-self-hosted-models", "mr-local-llm"),
                ("nw-identity-token", "mr-oidc-token"),
                ("nw-token-rls", "mr-quota-rls"),
                ("nw-tokens", "mr-tokens"),
                ("nw-kernel-authz", "mr-engine-authz"),
                ("nw-kernel-grant-proc", "mr-engine-proc"),
                ("obs-sys", "metrics-ns"),
                ("otel-collector", "span-sink"),
                ("edge-entry", "ingress-ns"),
                ("stream-api-gw", "ingress-gw"),
                ("gp3-retain", "nvme-keep"),
                ("shared-workloads", "common-tier"),
                ("kube-system", "host-dns-ns"),
                ("k8s-app", "dns-role"),
                ("kube-dns", "host-resolver"),
            ],
            key=lambda pair: -len(pair[0]),
        )
        port_replacements = {
            5301: 6301,
            18001: 28001,
            18002: 28002,
            18003: 28003,
            18004: 28004,
            18005: 28005,
            18006: 28006,
            18007: 28007,
            18008: 28008,
            18009: 28009,
        }

        inst_beta = _substitute_tokens(copy.deepcopy(inst_alpha), string_replacements)
        stream_beta = _substitute_tokens(copy.deepcopy(stream_alpha), string_replacements)
        inst_beta["installation"]["pools"]["controlPlane"]["nodeSelector"] = {
            "node.meridian.example.invalid/pool": "cp-tier"
        }
        inst_beta["installation"]["host"]["dns"]["port"] = 6301
        inst_beta["installation"]["core"]["gateway"]["port"] = 28001
        inst_beta["installation"]["core"]["gateway"]["tokenLimitService"]["port"] = 28007
        inst_beta["installation"]["core"]["gateway"]["kernelExtAuth"]["port"] = 28008
        inst_beta["installation"]["core"]["gateway"]["kernelExtProc"]["port"] = 28009
        inst_beta["installation"]["core"]["telemetry"]["port"] = 28002
        inst_beta["installation"]["core"]["kernel"]["port"] = 28003
        inst_beta["installation"]["identity"]["port"] = 28004
        stream_beta["stream"]["offers"][0]["port"] = 28005
        stream_beta["stream"]["reaches"][0]["port"] = 28006

        _, b_docs_alpha, _, v_vals_alpha = self._render_from_dicts(inst_alpha, stream_alpha)
        _, b_docs_beta, _, v_vals_beta = self._render_from_dicts(inst_beta, stream_beta)

        # Protect Kubernetes/vCluster protocol constants (`kube-dns-x-kube-system-x-`, `kube-system/kube-dns`,
        # CoreDNS SA `namespace: kube-system`), then substitute ONLY input-derived tokens.
        # Fixed chart constants on Role/RoleBinding (`metadata.name`, `roleRef.name`, and component label)
        # are restored structurally so `RoleBinding.subjects[0].name` is never masked.
        protected = [
            ("kube-dns-x-kube-system-x-", "__CONST_KUBE_DNS_PREFIX__"),
            ("kube-system/kube-dns", "__CONST_KUBE_DNS_VIRTUAL__"),
            ("  namespace: kube-system", "__CONST_KUBE_SYS_NS__"),
        ]

        def _normalize_alpha_to_beta(obj: Any) -> Any:
            s = yaml.safe_dump(obj, sort_keys=True)
            for k, tok in protected:
                s = s.replace(k, tok)
            for old, new in string_replacements:
                s = s.replace(old, new)
            s = s.replace(
                "node.meridian.example.invalid/pool: control-plane",
                "node.meridian.example.invalid/pool: cp-tier",
            )
            for old_p, new_p in port_replacements.items():
                s = s.replace(f"'{old_p}'", f"'{new_p}'")
                s = re.sub(rf"\b{old_p}\b", str(new_p), s)
            for k, tok in protected:
                s = s.replace(tok, k)
            loaded = yaml.safe_load(s)
            if isinstance(loaded, list):
                for doc in loaded:
                    if isinstance(doc, dict) and doc.get("kind") in ("Role", "RoleBinding"):
                        meta = doc.get("metadata") or {}
                        if meta.get("name") == "tenant-operator":
                            meta["name"] = "workspace-controller"
                        labels = meta.get("labels") or {}
                        if labels.get("app.kubernetes.io/component") == "tenant-operator":
                            labels["app.kubernetes.io/component"] = "workspace-controller"
                        role_ref = doc.get("roleRef")
                        if isinstance(role_ref, dict) and role_ref.get("name") == "tenant-operator":
                            role_ref["name"] = "workspace-controller"
            return loaded

        self.assertEqual(
            _normalize_alpha_to_beta(b_docs_alpha),
            b_docs_beta,
            "charts/boundary differed outside input-derived fields (W7)",
        )
        self.assertEqual(
            _normalize_alpha_to_beta(v_vals_alpha),
            v_vals_beta,
            "charts/vcluster-values differed outside input-derived fields (W7)",
        )

    def test_w18_zentrale_swap_changes_only_zentrale_targets(self) -> None:
        base_inst = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        swap_inst = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"
        stream_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        _, b_base = render_boundary([base_inst, stream_p], "vc-lagerplanung")
        _, b_swap = render_boundary([swap_inst, stream_p], "vc-lagerplanung")

        base_id = next(d for d in b_base if d["metadata"]["name"] == "allow-control-plane-to-identity")
        swap_id = next(d for d in b_swap if d["metadata"]["name"] == "allow-control-plane-to-identity")
        self.assertIn("namespaceSelector", base_id["spec"]["egress"][0]["to"][0])
        self.assertIn("ipBlock", swap_id["spec"]["egress"][0]["to"][0])

        base_cni = next(d for d in b_base if d["kind"] == "CiliumNetworkPolicy")
        swap_cni = next(d for d in b_swap if d["kind"] == "CiliumNetworkPolicy")
        self.assertIn("id.nordwerk.example.org", yaml.safe_dump(base_cni))
        self.assertIn("sso.alt-id.nordwerk.example.org", yaml.safe_dump(swap_cni))

        # Core quotas and namespace remain identical across Zentrale swap.
        base_ns = next(d for d in b_base if d["kind"] == "Namespace")
        swap_ns = next(d for d in b_swap if d["kind"] == "Namespace")
        self.assertEqual(base_ns, swap_ns)

    def test_storage_quantity_summation_edge_cases(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        inst_doc["installation"]["sizes"]["small"]["controlPlane"]["storage"] = "500Mi"
        inst_doc["installation"]["sizes"]["small"]["workloads"]["storage"] = "2Gi"
        _, b_docs, _, _ = self._render_from_dicts(inst_doc, stream_doc)
        st_rq = next(d for d in b_docs if d["metadata"]["name"] == "storage-objects-quota")
        self.assertEqual(st_rq["spec"]["hard"]["requests.storage"], "2548Mi")

        inst_doc["installation"]["sizes"]["small"]["controlPlane"]["storage"] = "1.5Gi"
        inst_doc["installation"]["sizes"]["small"]["workloads"]["storage"] = "2.5Gi"
        _, b_docs2, _, _ = self._render_from_dicts(inst_doc, stream_doc)
        st_rq2 = next(d for d in b_docs2 if d["metadata"]["name"] == "storage-objects-quota")
        self.assertEqual(st_rq2["spec"]["hard"]["requests.storage"], "4Gi")

    def test_invalid_inputs_fail_closed_in_helm_template(self) -> None:
        base_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        base_stream = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )

        # H1: Empty values (bare `helm template` with NO -f flags) must fail closed on BOTH charts.
        for chart_dir in (BOUNDARY_CHART, VCLUSTER_VALUES_CHART):
            with self.subTest(case=f"empty_values_{chart_dir.name}"):
                p = subprocess.run(
                    ["helm", "template", "vc-empty", str(chart_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("installation values are required", p.stderr)

        # Partial input (installation without stream) must fail closed with exact error.
        for chart_dir in (BOUNDARY_CHART, VCLUSTER_VALUES_CHART):
            with self.subTest(case=f"missing_stream_{chart_dir.name}"):
                p = subprocess.run(
                    [
                        "helm",
                        "template",
                        "vc-bad",
                        str(chart_dir),
                        "-f",
                        str(FIXTURES_DIR / "nordwerk" / "installation.yaml"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("stream values are required", p.stderr)

        cases: list[tuple[str, Path, tuple[dict[str, Any], dict[str, Any]], str]] = []

        s_bad_size = copy.deepcopy(base_stream)
        s_bad_size["stream"]["size"] = "nonexistent"
        cases.append(("unknown_size", BOUNDARY_CHART, (base_inst, s_bad_size), "not found in installation.sizes"))

        s_bad_ring = copy.deepcopy(base_stream)
        s_bad_ring["stream"]["ring"] = 99
        cases.append(("unknown_ring", VCLUSTER_VALUES_CHART, (base_inst, s_bad_ring), "not found in installation.rings"))

        s_bad_lc = copy.deepcopy(base_stream)
        s_bad_lc["stream"]["lifecycle"] = "paused"
        cases.append(("invalid_lifecycle", BOUNDARY_CHART, (base_inst, s_bad_lc), "invalid stream.lifecycle"))

        i_both_id = copy.deepcopy(base_inst)
        i_both_id["installation"]["identity"]["egressCidrs"] = ["198.51.100.1/32"]
        cases.append(
            (
                "identity_both",
                BOUNDARY_CHART,
                (i_both_id, base_stream),
                "either service+podSelector or egressCidrs, not both",
            )
        )

        i_empty_cidrs = copy.deepcopy(base_inst)
        i_empty_cidrs["installation"]["host"]["apiServerEgress"] = "cidrs"
        i_empty_cidrs["installation"]["host"]["apiServerCidrs"] = []
        i_empty_cidrs["installation"]["host"]["apiServerPort"] = 6443
        cases.append(
            (
                "cidrs_empty",
                BOUNDARY_CHART,
                (i_empty_cidrs, base_stream),
                "apiServerCidrs must be non-empty",
            )
        )

        i_missing_port = copy.deepcopy(base_inst)
        i_missing_port["installation"]["host"]["apiServerEgress"] = "cidrs"
        i_missing_port["installation"]["host"]["apiServerCidrs"] = ["192.0.2.10/32"]
        cases.append(
            (
                "cidrs_missing_port",
                BOUNDARY_CHART,
                (i_missing_port, base_stream),
                "apiServerPort is required when host.apiServerEgress is cidrs",
            )
        )

        i_extra_port = copy.deepcopy(base_inst)
        i_extra_port["installation"]["host"]["apiServerPort"] = 6443
        cases.append(
            (
                "cnientity_with_port",
                BOUNDARY_CHART,
                (i_extra_port, base_stream),
                "apiServerPort must be omitted when host.apiServerEgress is cniEntity",
            )
        )

        i_bad_cni = copy.deepcopy(base_inst)
        i_bad_cni["installation"]["host"]["cniPolicyKind"] = "CalicoNetworkPolicy"
        cases.append(
            (
                "unsupported_cni_kind",
                BOUNDARY_CHART,
                (i_bad_cni, base_stream),
                "v1 supports CiliumNetworkPolicy only",
            )
        )

        i_unpinned_vc = copy.deepcopy(base_inst)
        i_unpinned_vc["installation"]["rings"]["1"]["images"][
            "vcluster"
        ] = "registry.nordwerk.example.org/mirror/loft-sh/vcluster-oss:0.37.7"
        cases.append(
            (
                "unpinned_vcluster_image",
                VCLUSTER_VALUES_CHART,
                (i_unpinned_vc, base_stream),
                "immutable @sha256",
            )
        )

        i_unpinned_cd = copy.deepcopy(base_inst)
        i_unpinned_cd["installation"]["rings"]["1"]["images"][
            "coredns"
        ] = "registry.nordwerk.example.org/mirror/coredns/coredns:1.12.1"
        cases.append(
            (
                "unpinned_coredns_image",
                BOUNDARY_CHART,
                (i_unpinned_cd, base_stream),
                "coredns image ref",
            )
        )

        i_missing_inst_name = copy.deepcopy(base_inst)
        i_missing_inst_name["installation"]["name"] = ""
        cases.append(
            (
                "missing_installation_name",
                BOUNDARY_CHART,
                (i_missing_inst_name, base_stream),
                "installation.name is required",
            )
        )

        i_invalid_inst_name = copy.deepcopy(base_inst)
        i_invalid_inst_name["installation"]["name"] = "Invalid_Inst!"
        cases.append(
            (
                "invalid_installation_name",
                BOUNDARY_CHART,
                (i_invalid_inst_name, base_stream),
                "installation.name must be a valid RFC 1123 DNS label",
            )
        )

        for case_name, chart_dir, (i_doc, s_doc), expected_err in cases:
            with self.subTest(case=case_name):
                with tempfile.TemporaryDirectory() as tmp:
                    ip = Path(tmp) / "inst.yaml"
                    sp = Path(tmp) / "stream.yaml"
                    ip.write_text(yaml.safe_dump(i_doc, sort_keys=False), encoding="utf-8")
                    sp.write_text(yaml.safe_dump(s_doc, sort_keys=False), encoding="utf-8")
                    p = subprocess.run(
                        ["helm", "template", "vc-bad", str(chart_dir), "-f", str(ip), "-f", str(sp)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(p.returncode, 0, f"expected helm template failure for {case_name}")
                    self.assertIn(expected_err, p.stderr, f"unexpected stderr for {case_name}: {p.stderr}")

    def test_planted_faults_are_rejected(self) -> None:
        nw_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        nw_inst = yaml.safe_load(nw_inst_p.read_text(encoding="utf-8"))["installation"]
        sl_inst_p = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        sl_inst = yaml.safe_load(sl_inst_p.read_text(encoding="utf-8"))["installation"]

        lp_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        lp_stream = yaml.safe_load(lp_p.read_text(encoding="utf-8"))["stream"]
        ws_p = FIXTURES_DIR / "nordwerk" / "streams" / "werkstatt.yaml"
        ws_stream = yaml.safe_load(ws_p.read_text(encoding="utf-8"))["stream"]
        bl_p = FIXTURES_DIR / "suedlicht" / "streams" / "beacon-lab.yaml"
        bl_stream = yaml.safe_load(bl_p.read_text(encoding="utf-8"))["stream"]

        _, lp_b_docs = render_boundary([nw_inst_p, lp_p], "vc-lagerplanung")
        _, lp_v_vals = render_vcluster_values([nw_inst_p, lp_p], "vc-lagerplanung")
        _, ws_b_docs = render_boundary([nw_inst_p, ws_p], "vc-werkstatt")
        _, ws_v_vals = render_vcluster_values([nw_inst_p, ws_p], "vc-werkstatt")
        _, bl_b_docs = render_boundary([sl_inst_p, bl_p], "vc-beacon-lab")

        self.assertEqual(audit_boundary_manifests(lp_b_docs, nw_inst, lp_stream, self.compliance), [])
        self.assertEqual(audit_rendered_vcluster_values(lp_v_vals, nw_inst, lp_stream, self.compliance), [])
        self.assertEqual(audit_boundary_manifests(ws_b_docs, nw_inst, ws_stream, self.compliance), [])
        self.assertEqual(audit_rendered_vcluster_values(ws_v_vals, nw_inst, ws_stream, self.compliance), [])
        self.assertEqual(audit_boundary_manifests(bl_b_docs, sl_inst, bl_stream, self.compliance), [])

        with self.subTest(fault="enable sync.toHost.networkPolicies (W24)"):
            mutated = copy.deepcopy(lp_v_vals)
            mutated["sync"]["toHost"]["networkPolicies"]["enabled"] = True
            v = audit_rendered_vcluster_values(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W24_" in m or "W32_REQUIRED_VALUE" in m for m in v), v)

        with self.subTest(fault="omit Prune=false on Namespace (W37)"):
            mutated = copy.deepcopy(lp_b_docs)
            ns_obj = next(d for d in mutated if d["kind"] == "Namespace")
            ns_obj["metadata"]["annotations"]["argocd.argoproj.io/sync-options"] = "Delete=false"
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W37_NAMESPACE_PRUNE_PROTECT" in m for m in v), v)

        with self.subTest(fault="render a Factory object (W3)"):
            mutated = copy.deepcopy(lp_b_docs)
            mutated.append(
                {
                    "apiVersion": "v1",
                    "kind": "Factory",
                    "metadata": {"name": "nordwerk", "namespace": "stream-lagerplanung"},
                }
            )
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W3_FACTORY_OBJECT" in m for m in v), v)

        with self.subTest(fault="expose kernel in NetworkPolicy when usesKernel=false (W20)"):
            mutated = copy.deepcopy(ws_b_docs)
            wl_core = next(d for d in mutated if d["metadata"]["name"] == "allow-workload-to-core")
            wl_core["spec"]["egress"].append(
                {
                    "to": [
                        {
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kern-sys"}},
                            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "kernel-node"}},
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                }
            )
            v = audit_boundary_manifests(mutated, nw_inst, ws_stream, self.compliance)
            self.assertTrue(any("W20_LEAKED_KERNEL_EGRESS" in m for m in v), v)

        with self.subTest(fault="expose workspace/kernel in replicateServices when usesKernel=false (W20)"):
            mutated = copy.deepcopy(ws_v_vals)
            mutated["networking"]["replicateServices"]["fromHost"].append(
                {"from": "kern-sys/kernel-api", "to": "workspace/kernel"}
            )
            v = audit_rendered_vcluster_values(mutated, nw_inst, ws_stream, self.compliance)
            self.assertTrue(any("W20_" in m for m in v), v)

        with self.subTest(fault="enable controlPlane.coredns.embedded (W32 pro feature)"):
            mutated = copy.deepcopy(lp_v_vals)
            mutated["controlPlane"]["coredns"]["embedded"] = True
            v = audit_rendered_vcluster_values(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W32_PRO_KEY controlPlane.coredns.embedded" in m for m in v), v)

        with self.subTest(fault="enable controlPlane.coredns.enabled (W32/U9)"):
            mutated = copy.deepcopy(lp_v_vals)
            mutated["controlPlane"]["coredns"]["enabled"] = True
            v = audit_rendered_vcluster_values(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W32_REQUIRED_VALUE controlPlane.coredns.enabled" in m for m in v), v)

        with self.subTest(fault="open host.dns in standard NetworkPolicy for control plane (U8)"):
            mutated = copy.deepcopy(lp_b_docs)
            cp_id = next(d for d in mutated if d["metadata"]["name"] == "allow-control-plane-to-identity")
            cp_id["spec"]["egress"].append(
                {
                    "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                    "ports": [{"protocol": "UDP", "port": 53}],
                }
            )
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U8_STD_NP_HOST_DNS" in m for m in v), v)

        with self.subTest(fault="inject wide egress peer to: [{}] or 0.0.0.0/0 (M2)"):
            mutated = copy.deepcopy(lp_b_docs)
            wl_core = next(d for d in mutated if d["metadata"]["name"] == "allow-workload-to-core")
            wl_core["spec"]["egress"].append({"to": [{}], "ports": [{"protocol": "TCP", "port": 443}]})
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("NP_WIDE_EMPTY_PEER" in m for m in v), v)

            mutated2 = copy.deepcopy(lp_b_docs)
            cp_id = next(d for d in mutated2 if d["metadata"]["name"] == "allow-control-plane-to-identity")
            cp_id["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"protocol": "TCP", "port": 443}]})
            v2 = audit_boundary_manifests(mutated2, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("NP_WIDE_CIDR" in m for m in v2), v2)

        with self.subTest(fault="inject wildcard namespaceSelector: {} into control-plane ingress (M2)"):
            mutated = copy.deepcopy(lp_b_docs)
            cp_in = next(d for d in mutated if d["metadata"]["name"] == "allow-control-plane-ingress")
            cp_in["spec"]["ingress"][0]["from"].append({"namespaceSelector": {}})
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("NP_WIDE_NS_SELECTOR" in m for m in v), v)

        with self.subTest(fault="port-less TCP rule on cidrs apiServer NetworkPolicy (H3)"):
            mutated = copy.deepcopy(bl_b_docs)
            cp_api = next(d for d in mutated if d["metadata"]["name"] == "allow-control-plane-to-host-apiserver")
            cp_api["spec"]["egress"][0]["ports"] = [{"protocol": "TCP"}]
            v = audit_boundary_manifests(mutated, sl_inst, bl_stream, self.compliance)
            self.assertTrue(any("NP_PORTLESS_RULE" in m for m in v), v)

        with self.subTest(fault="put shared ephemeral-storage on unscoped ResourceQuota (H2/W23)"):
            mutated = copy.deepcopy(lp_b_docs)
            st_rq = next(d for d in mutated if d["metadata"]["name"] == "storage-objects-quota")
            st_rq["spec"]["hard"]["requests.ephemeral-storage"] = "12Gi"
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W23_SHARED_EPHEMERAL_QUOTA" in m for m in v), v)

        with self.subTest(fault="drop Pod max ephemeral-storage from LimitRange (H2/W23)"):
            mutated = copy.deepcopy(lp_b_docs)
            lr = next(d for d in mutated if d["kind"] == "LimitRange")
            lr["spec"]["limits"] = [item for item in lr["spec"]["limits"] if item["type"] != "Pod"]
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W23_LIMITRANGE_POD_EPHEMERAL_MAX" in m for m in v), v)

        with self.subTest(fault="add forwarder to CoreDNS Corefile (U9)"):
            mutated = copy.deepcopy(lp_b_docs)
            cm = next(d for d in mutated if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "coredns")
            cm["data"]["Corefile"] += "\nforward . /etc/resolv.conf\n"
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U9_COREDNS_FORWARDER" in m for m in v), v)

        with self.subTest(fault="allow LoadBalancer in unscoped quota (W23)"):
            mutated = copy.deepcopy(lp_b_docs)
            st_rq = next(d for d in mutated if d["metadata"]["name"] == "storage-objects-quota")
            st_rq["spec"]["hard"]["services.loadbalancers"] = "1"
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W23_LB_BAN" in m for m in v), v)

        with self.subTest(fault="plant budget/price key in manifest (W21)"):
            mutated = copy.deepcopy(lp_b_docs)
            ns_obj = next(d for d in mutated if d["kind"] == "Namespace")
            ns_obj["metadata"]["annotations"]["taskBudgetUsd"] = "100"
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("W21_FORBIDDEN_KEY" in m for m in v), v)

        with self.subTest(fault="remove DoesNotExist marker guard from control-plane NP"):
            mutated = copy.deepcopy(lp_b_docs)
            cp_id = next(d for d in mutated if d["metadata"]["name"] == "allow-control-plane-to-identity")
            del cp_id["spec"]["podSelector"]["matchExpressions"]
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("NP_SPEC_MISMATCH allow-control-plane-to-identity" in m for m in v), v)

        with self.subTest(fault="keep replicas=1 on sleeping Stream (U2)"):
            mutated_b = copy.deepcopy(ws_b_docs)
            dep = next(d for d in mutated_b if d["kind"] == "Deployment")
            dep["spec"]["replicas"] = 1
            v_b = audit_boundary_manifests(mutated_b, nw_inst, ws_stream, self.compliance)
            self.assertTrue(any("U2_COREDNS_REPLICAS" in m for m in v_b), v_b)

            mutated_v = copy.deepcopy(ws_v_vals)
            mutated_v["controlPlane"]["statefulSet"]["highAvailability"]["replicas"] = 1
            v_v = audit_rendered_vcluster_values(mutated_v, nw_inst, ws_stream, self.compliance)
            self.assertTrue(any("U2_CP_REPLICAS" in m for m in v_v), v_v)

        with self.subTest(fault="add extra capability NET_ADMIN on host-side CoreDNS (U7)"):
            mutated_b = copy.deepcopy(lp_b_docs)
            dep = next(d for d in mutated_b if d["kind"] == "Deployment")
            dep["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = [
                "NET_BIND_SERVICE",
                "NET_ADMIN",
            ]
            v_b = audit_boundary_manifests(mutated_b, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U7_COREDNS_CAPS_ADD" in m for m in v_b), v_b)

        with self.subTest(fault="drop reserved component label from CoreDNS Service selector (U9)"):
            mutated_b = copy.deepcopy(lp_b_docs)
            svc = next(d for d in mutated_b if d["kind"] == "Service")
            svc["spec"]["selector"].pop(f"{nw_inst['labelPrefix']}/component", None)
            v_b = audit_boundary_manifests(mutated_b, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U9_COREDNS_SVC_SELECTOR" in m for m in v_b), v_b)

        with self.subTest(fault="grant NET_BIND_SERVICE to non-CoreDNS control-plane container (U7)"):
            mutated_v = copy.deepcopy(lp_v_vals)
            mutated_v["controlPlane"]["statefulSet"]["security"]["containerSecurityContext"]["capabilities"] = {
                "drop": ["ALL"],
                "add": ["NET_BIND_SERVICE"],
            }
            v_v = audit_rendered_vcluster_values(mutated_v, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U7_" in m or "W32_" in m for m in v_v), v_v)

        with self.subTest(fault="inject wildcard matchPattern or extra matchName into allow-control-plane-cni-egress (U8)"):
            mutated_wc = copy.deepcopy(lp_b_docs)
            cnp_wc = next(
                d
                for d in mutated_wc
                if d.get("kind") == "CiliumNetworkPolicy"
                and d.get("metadata", {}).get("name") == "allow-control-plane-cni-egress"
            )
            cnp_wc["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"].append({"matchPattern": "*"})
            v_wc = audit_boundary_manifests(mutated_wc, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("CILIUM_SPEC_MISMATCH allow-control-plane-cni-egress" in m for m in v_wc), v_wc)

            mutated_ex = copy.deepcopy(lp_b_docs)
            cnp_ex = next(
                d
                for d in mutated_ex
                if d.get("kind") == "CiliumNetworkPolicy"
                and d.get("metadata", {}).get("name") == "allow-control-plane-cni-egress"
            )
            cnp_ex["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"].append({"matchName": "exfil.attacker.example"})
            v_ex = audit_boundary_manifests(mutated_ex, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("CILIUM_SPEC_MISMATCH allow-control-plane-cni-egress" in m for m in v_ex), v_ex)

            mutated_ep = copy.deepcopy(lp_b_docs)
            cnp_ep = next(
                d
                for d in mutated_ep
                if d.get("kind") == "CiliumNetworkPolicy"
                and d.get("metadata", {}).get("name") == "allow-control-plane-cni-egress"
            )
            cnp_ep["spec"]["endpointSelector"] = {}
            v_ep = audit_boundary_manifests(mutated_ep, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("CILIUM_SPEC_MISMATCH allow-control-plane-cni-egress" in m for m in v_ep), v_ep)

    def test_standalone_fixture_without_core_renders_cleanly_and_fails_closed_when_uses_kernel_true(self) -> None:
        sa_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        sa_inst = yaml.safe_load(sa_inst_path.read_text(encoding="utf-8"))
        self.assertNotIn("core", sa_inst["installation"])
        for stream_file in sorted((FIXTURES_DIR / "standalone" / "streams").glob("*.yaml")):
            sa_stream = yaml.safe_load(stream_file.read_text(encoding="utf-8"))
            with self.subTest(stream=stream_file.name):
                _, b_docs = render_boundary([sa_inst_path, stream_file])
                _, v_vals = render_vcluster_values([sa_inst_path, stream_file])
                self.assertEqual(audit_boundary_manifests(b_docs, sa_inst["installation"], sa_stream["stream"], self.compliance), [])
                self.assertEqual(audit_rendered_vcluster_values(v_vals, sa_inst["installation"], sa_stream["stream"], self.compliance), [])
                self.assertFalse(any(d.get("kind") == "ClusterSPIFFEID" for d in b_docs))
                self.assertFalse(any(d.get("metadata", {}).get("name") == "allow-workload-to-core" for d in b_docs))
                self.assertFalse(any(d.get("kind") in ("HTTPRoute", "AgentgatewayPolicy") for d in b_docs))
                self.assertFalse(
                    any(
                        d.get("kind") == "ConfigMap"
                        and d.get("metadata", {}).get("name") == f"workspace-gateway-{sa_stream['stream']['name']}"
                        for d in b_docs
                    )
                )

        bad_inst_path = FIXTURES_DIR / "standalone-invalid" / "installation.yaml"
        bad_stream_path = FIXTURES_DIR / "standalone-invalid" / "streams" / "kernel-req.yaml"
        for label, fn in (
            ("boundary", render_boundary),
            ("vcluster-values", render_vcluster_values),
        ):
            with self.subTest(fail_closed_chart=label):
                with self.assertRaises(AssertionError) as ctx:
                    fn([bad_inst_path, bad_stream_path])
                self.assertIn("usesKernel: true", str(ctx.exception))

        # B3: empty {}, non-map, or partial core must fail closed in BOTH boundary and vcluster-values.
        ok_stream_path = FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        partial_core = {
            "kernel": copy.deepcopy(nw_inst["installation"]["core"]["kernel"]),
            "gateway": copy.deepcopy(nw_inst["installation"]["core"]["gateway"]),
        }
        for bad_label, bad_core in (
            ("null", None),
            ("empty_map", {}),
            ("non_map", "invalid"),
            ("partial_core", partial_core),
        ):
            mutated = copy.deepcopy(sa_inst)
            mutated["installation"]["core"] = bad_core
            with tempfile.TemporaryDirectory(prefix="ws-int-1-bad-core-") as tmpdir:
                bad_inst_file = Path(tmpdir) / "installation.yaml"
                bad_inst_file.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                for chart_label, fn in (
                    ("boundary", render_boundary),
                    ("vcluster-values", render_vcluster_values),
                ):
                    with self.subTest(bad_core=bad_label, chart=chart_label):
                        with self.assertRaises(AssertionError):
                            fn([bad_inst_file, ok_stream_path])

    def test_cilium_v1_20_5_control_plane_dns_ndots5_exact_matchname_and_u8_denial(self) -> None:
        ctrl_tests = _load_module(
            "nexus_test_installation_controller_cilium",
            REPO_ROOT / "charts" / "tests" / "test_installation_controller.py",
        )
        base_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        base_stream = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        stream_ns = f"stream-{base_stream['stream']['name']}"

        in_cluster_inst = copy.deepcopy(base_inst)
        in_cluster_inst["installation"]["identity"]["issuer"] = (
            "https://keycloak.zentrale.svc.cluster.local:8443/realms/factory"
        )

        # Near-253-char hostnames test Cilium MaxFQDNLength=255 / RFC 1035 <=253 guard on search expansions:
        #   - stream-lagerplanung.svc.cluster.local adds 38 chars (".stream-lagerplanung.svc.cluster.local")
        #   - svc.cluster.local adds 18 chars (".svc.cluster.local")
        #   - cluster.local adds 14 chars (".cluster.local")
        long_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.example.org"  # 194 chars -> all 4 fit (232 <= 253)
        mid_long_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 40}.example.org"  # 235 chars -> 3 fit (253 <= 253)
        very_long_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 41}.example.org"  # 236 chars -> 2 fit (250 <= 253)
        max_long_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 47}.example.org"  # 242 chars -> 1 fits (bare only)
        long_inst = copy.deepcopy(base_inst)
        long_inst["installation"]["identity"]["issuer"] = f"https://{long_host}/realms/factory"
        mid_long_inst = copy.deepcopy(base_inst)
        mid_long_inst["installation"]["identity"]["issuer"] = f"https://{mid_long_host}/realms/factory"
        very_long_inst = copy.deepcopy(base_inst)
        very_long_inst["installation"]["identity"]["issuer"] = f"https://{very_long_host}/realms/factory"
        max_long_inst = copy.deepcopy(base_inst)
        max_long_inst["installation"]["identity"]["issuer"] = f"https://{max_long_host}/realms/factory"

        cases = (
            ("external-issuer", base_inst, "id.nordwerk.example.org", 4),
            ("in-cluster-svc-issuer", in_cluster_inst, "keycloak.zentrale.svc.cluster.local", 4),
            ("long-issuer-all-4-fit", long_inst, long_host, 4),
            ("mid-long-issuer-3-fit", mid_long_inst, mid_long_host, 3),
            ("very-long-issuer-2-fit", very_long_inst, very_long_host, 2),
            ("max-long-issuer-1-fits", max_long_inst, max_long_host, 1),
        )
        for label, inst_doc, expected_host, expected_count in cases:
            with self.subTest(case=label):
                _, docs, _, _ = self._render_from_dicts(inst_doc, base_stream)
                cnp = next(
                    d
                    for d in docs
                    if d.get("kind") == "CiliumNetworkPolicy"
                    and d.get("metadata", {}).get("name") == "allow-control-plane-cni-egress"
                )
                dns_rules = [
                    r
                    for eg in cnp["spec"]["egress"]
                    for tp in eg.get("toPorts", [])
                    for r in tp.get("rules", {}).get("dns", [])
                ]
                self.assertEqual(len(dns_rules), expected_count, f"{label}: unexpected dns rules {dns_rules!r}")
                for r in dns_rules:
                    self.assertNotIn("matchPattern", r, f"{label}: control-plane CNP must never use matchPattern")
                    ctrl_tests.cilium_validate_dns_rule(r)
                    self.assertLessEqual(len(r["matchName"]), 253)

                compiled = ctrl_tests.cilium_compile_dns_rules(dns_rules)
                self.assertIsNotNone(compiled.search(f"{expected_host}."))
                for suffix in (f"{stream_ns}.svc.cluster.local", "svc.cluster.local", "cluster.local"):
                    expanded = f"{expected_host}.{suffix}"
                    if len(expanded) <= 253:
                        self.assertIsNotNone(compiled.search(f"{expanded}."))
                    else:
                        self.assertIsNone(compiled.search(f"{expanded}."))

                for forbidden in (
                    "example.org.",
                    "attacker.com.",
                    "svc.attacker.com.",
                    "cluster.local.attacker.com.",
                    f"sub.{expected_host}.",
                    "kubernetes.default.svc.cluster.local.",
                    "vc-other.stream-other.svc.cluster.local.",
                    f"example.org.{stream_ns}.svc.cluster.local.",
                    f"{expected_host}.\n",
                ):
                    self.assertIsNone(
                        compiled.search(forbidden),
                        f"{label}: allow-control-plane-cni-egress MUST refuse {forbidden!r}",
                    )

        # Hostname exceeding 253 chars MUST fail closed in boundary.identityHost (Cilium MaxFQDNLength / RFC 1035).
        overlong_inst = copy.deepcopy(base_inst)
        overlong_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 60}.example.org"  # 255 chars > 253
        overlong_inst["installation"]["identity"]["issuer"] = f"https://{overlong_host}/realms/factory"
        with self.assertRaises(AssertionError) as ctx:
            self._render_from_dicts(overlong_inst, base_stream)
        self.assertIn("1..=253 characters", str(ctx.exception))



# Feature: WS-UX-2 (`#122`, SPEC.md section 5.9): applications opened in a browser.
OAUTH2_PROXY_IMAGE = (
    "registry.nordwerk.example.org/mirror/oauth2-proxy/oauth2-proxy:v7.15.6"
    "@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048"
)
APP_DOMAIN = "apps.nordwerk.example.org"
APP_UI = {"namespace": "lager", "service": "lager-ui", "port": 8081, "path": "/"}
APP_BFF = {"namespace": "lager", "service": "lager-bff", "port": 8082, "path": "/api/"}
NORDWERK_PREFIX = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))[
    "installation"
]["labelPrefix"]
APP_PROXY_LABELS = {
    "app.kubernetes.io/name": "apps-login",
    "app.kubernetes.io/instance": "vc-lagerplanung",
    f"{NORDWERK_PREFIX}/component": "apps-login",
}


def _app_objects(apps: list[dict[str, Any]]) -> set[tuple[str, str]]:
    """The objects section 5.9 adds for `apps` (no CA ConfigMap: nordwerk declares no private CA)."""
    objs = {
        ("ConfigMap", "apps-login-templates"),
        ("Deployment", "apps-login"),
        ("Service", "apps-login"),
        ("HTTPRoute", "apps-login"),
        ("NetworkPolicy", "allow-apps-login-ingress"),
        ("NetworkPolicy", "allow-apps-login-egress"),
        ("CiliumNetworkPolicy", "allow-apps-login-cni-egress"),
    }
    objs.update(("NetworkPolicy", f"allow-app-{a['service']}") for a in apps)
    return objs if apps else set()


def _app_reach_violations(
    docs: list[dict[str, Any]], inst: dict[str, Any], declared: dict[str, set[int]]
) -> list[str]:
    """Every NetworkPolicy path from the entry data plane or the login proxy to a Stream workload pod
    must end at a declared `(namespace, port)`; the entry reaches only the proxy on 4180."""
    violations: list[str] = []
    entry_ns = inst["entry"]["dataPlaneNamespace"]
    identity_port = inst["identity"]["port"]

    def is_proxy_peer(peer: dict[str, Any]) -> bool:
        return peer.get("podSelector", {}).get("matchLabels") == APP_PROXY_LABELS

    def is_entry_peer(peer: dict[str, Any]) -> bool:
        return peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == entry_ns

    for doc in docs:
        if doc.get("kind") != "NetworkPolicy":
            continue
        name = doc["metadata"]["name"]
        spec = doc.get("spec", {})
        selected = spec.get("podSelector", {}).get("matchLabels", {})
        workload_ns = selected.get("vcluster.loft.sh/namespace")
        selects_workloads = "vcluster.loft.sh/managed-by" in selected
        for rule in spec.get("ingress", []) or []:
            peers = rule.get("from", [])
            ports = {p.get("port") for p in rule.get("ports", []) or []}
            if any(is_entry_peer(p) for p in peers):
                if selected != APP_PROXY_LABELS and name != "allow-control-plane-ingress":
                    violations.append(f"ENTRY_REACHES_BEYOND_PROXY {name}")
                if selected == APP_PROXY_LABELS and ports != {4180}:
                    violations.append(f"ENTRY_PROXY_PORTS {name}: {sorted(ports)}")
            if selects_workloads and any(is_proxy_peer(p) for p in peers):
                allowed = declared.get(str(workload_ns), set())
                if not ports or not ports <= allowed:
                    violations.append(f"PROXY_INGRESS_UNDECLARED_PORT {name}: {sorted(p for p in ports if p)}")
        if selected == APP_PROXY_LABELS:
            for rule in spec.get("egress", []) or []:
                ports = {p.get("port") for p in rule.get("ports", []) or []}
                for peer in rule.get("to", []):
                    sel = peer.get("podSelector", {}).get("matchLabels", {})
                    if "vcluster.loft.sh/namespace" in sel:
                        allowed = declared.get(sel["vcluster.loft.sh/namespace"], set())
                        if not ports or not ports <= allowed:
                            violations.append(f"PROXY_EGRESS_UNDECLARED_PORT {name}: {sorted(p for p in ports if p)}")
                    elif ports != {identity_port}:
                        violations.append(f"PROXY_EGRESS_NOT_IDENTITY {name}: {sorted(p for p in ports if p)}")
    return violations


class ApplicationsRenderTests(unittest.TestCase):
    """SPEC.md section 5.9 acceptance: one route rule and one network rule per declared application."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.inst_validator = jsonschema.Draft202012Validator(
            json.loads((SCHEMAS_DIR / "installation.schema.json").read_text(encoding="utf-8"))
        )
        cls.stream_validator = jsonschema.Draft202012Validator(
            json.loads((SCHEMAS_DIR / "stream.schema.json").read_text(encoding="utf-8"))
        )

    def _docs(self, apps: list[dict[str, Any]], lifecycle: str = "active") -> tuple[dict[str, Any], dict[str, Any]]:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        inst_doc["installation"]["entry"]["appDomain"] = APP_DOMAIN
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        stream_doc["stream"]["lifecycle"] = lifecycle
        if apps:
            stream_doc["stream"]["applications"] = copy.deepcopy(apps)
            stream_doc["stream"]["applicationRoles"] = ["planung"]
        return inst_doc, stream_doc

    def _render(
        self, inst_doc: dict[str, Any], stream_doc: dict[str, Any], proxy_image: str | None = OAUTH2_PROXY_IMAGE
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """`proxy_image` stands in for the installation chart's `loginProxyImage` (set with `entry.appDomain`)."""
        with tempfile.TemporaryDirectory() as tmp:
            inst_p = Path(tmp) / "installation.yaml"
            stream_p = Path(tmp) / "stream.yaml"
            proxy_p = Path(tmp) / "proxy.yaml"
            inst_p.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
            stream_p.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")
            proxy_p.write_text(yaml.safe_dump({"loginProxyImage": proxy_image} if proxy_image else {}), encoding="utf-8")
            _, docs = render_boundary([inst_p, stream_p, proxy_p], release_name="vc-lagerplanung")
            _, vals = render_vcluster_values([inst_p, stream_p], release_name="vc-lagerplanung")
        return docs, vals

    def _render_apps(self, apps: list[dict[str, Any]], lifecycle: str = "active") -> tuple[list[dict[str, Any]], dict[str, Any]]:
        inst_doc, stream_doc = self._docs(apps, lifecycle)
        self.assertEqual([e.message for e in self.inst_validator.iter_errors(inst_doc)], [])
        self.assertEqual([e.message for e in self.stream_validator.iter_errors(stream_doc)], [])
        return self._render(inst_doc, stream_doc)

    @staticmethod
    def _by_key(docs: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
        return {(d["kind"], d["metadata"]["name"]): d for d in docs}

    def test_applications_one_route_rule_and_one_network_rule_per_application(self) -> None:
        base_docs, base_vals = self._render_apps([])
        base = self._by_key(base_docs)
        inst = self._docs([])[0]["installation"]
        # appDomain and the proxy image alone render nothing (default deny holds).
        self.assertEqual(
            audit_boundary_manifests(base_docs, inst, self._docs([])[1]["stream"], SUPPLY_CHAIN.load_ring_defaults()["ossCompliance"]),
            [],
        )
        self.assertNotIn(f"{NORDWERK_PREFIX}/applications", base[("Namespace", "stream-lagerplanung")]["metadata"]["labels"])
        self.assertNotIn(f"{NORDWERK_PREFIX}/applications-json", base[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"])
        self.assertNotIn(f"{NORDWERK_PREFIX}/application-roles-json", base[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"])

        for apps in ([APP_UI], [APP_UI, APP_BFF]):
            with self.subTest(apps=[a["service"] for a in apps]):
                docs, vals = self._render_apps(apps)
                got = self._by_key(docs)
                self.assertEqual(set(got) - set(base), _app_objects(apps))
                self.assertEqual(set(base) - set(got), set())
                # Everything else is unchanged but the namespace label and the control-plane pod cap.
                for key, doc in base.items():
                    if key in (("Namespace", "stream-lagerplanung"), ("ResourceQuota", "control-plane-quota")):
                        continue
                    self.assertEqual(got[key], doc, f"{key} changed")
                self.assertEqual(
                    got[("Namespace", "stream-lagerplanung")]["metadata"]["labels"][f"{NORDWERK_PREFIX}/applications"],
                    "true",
                )
                self.assertEqual(
                    json.loads(
                        got[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/applications-json"]
                    ),
                    [{"path": a["path"], "service": a["service"]} for a in apps],
                )
                self.assertEqual(
                    json.loads(
                        got[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/application-roles-json"]
                    ),
                    ["planung"],
                )
                # Quota 1 grows by exactly the proxy: one pod, 25m and 64Mi (SPEC.md section 5.1).
                base_hard = base[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]
                hard = got[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]
                self.assertEqual(hard["pods"], "5")
                for kind in ("requests", "limits"):
                    self.assertEqual(_cpu_milli(hard[f"{kind}.cpu"]), _cpu_milli(base_hard[f"{kind}.cpu"]) + 25)
                    self.assertEqual(
                        _parse_byte_quantity(hard[f"{kind}.memory"]),
                        _parse_byte_quantity(base_hard[f"{kind}.memory"]) + 64 * 1024 * 1024,
                    )

                route = got[("HTTPRoute", "apps-login")]["spec"]
                self.assertEqual(route["hostnames"], [f"lagerplanung.{APP_DOMAIN}"])
                gw_ns, gw_name = inst["entry"]["gateway"].split("/")
                self.assertEqual(
                    route["parentRefs"],
                    [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": gw_ns, "name": gw_name}],
                )
                self.assertEqual(
                    [r["matches"][0]["path"]["value"] for r in route["rules"]],
                    ["/oauth2/"] + [a["path"] for a in apps],
                )
                for rule in route["rules"]:
                    self.assertEqual(rule["backendRefs"], [{"name": "apps-login", "port": 4180}])

                for app in apps:
                    self.assertEqual(
                        got[("NetworkPolicy", f"allow-app-{app['service']}")]["spec"],
                        {
                            "podSelector": {
                                "matchLabels": {
                                    "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                                    "vcluster.loft.sh/namespace": app["namespace"],
                                }
                            },
                            "policyTypes": ["Ingress"],
                            "ingress": [
                                {
                                    "from": [
                                        {
                                            "podSelector": {
                                                "matchLabels": APP_PROXY_LABELS,
                                                "matchExpressions": [
                                                    {"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}
                                                ],
                                            }
                                        }
                                    ],
                                    "ports": [{"protocol": "TCP", "port": app["port"]}],
                                }
                            ],
                        },
                    )

                dep = got[("Deployment", "apps-login")]["spec"]
                self.assertEqual(dep["replicas"], 1)
                pod = dep["template"]["spec"]
                labels = dep["template"]["metadata"]["labels"]
                self.assertEqual(labels[f"{NORDWERK_PREFIX}/task"], "betrieb")
                self.assertFalse(any(k.startswith("vcluster.loft.sh/") for k in labels))
                self.assertEqual(pod["priorityClassName"], "workspace-control-plane")
                self.assertEqual(pod["nodeSelector"], inst["pools"]["controlPlane"]["nodeSelector"])
                self.assertIs(pod["automountServiceAccountToken"], False)
                ring = inst["rings"]["1"]
                self.assertEqual([c["image"] for c in pod["initContainers"]], [ring["images"]["vcluster"]])
                self.assertEqual([c["image"] for c in pod["containers"]], [OAUTH2_PROXY_IMAGE])
                args = pod["containers"][0]["args"]
                self.assertIn("--client-id=stream-lagerplanung-apps", args)
                self.assertIn(f"--redirect-url=https://lagerplanung.{APP_DOMAIN}/oauth2/callback", args)
                expected_issuer_host = inst["identity"]["issuer"].split("://", 1)[1].split("/", 1)[0]
                self.assertIn(f"--whitelist-domain={expected_issuer_host}", args)
                self.assertFalse(any(a.startswith("--backend-logout-url=") for a in args))
                self.assertIn("--allowed-group=/nordwerk/lagerplanung/planung", args)
                self.assertIn("--pass-access-token=true", args)
                # The proxy's identity headers overwrite any client copy (SPEC.md section 5.9).
                self.assertIn("--pass-user-headers=true", args)
                self.assertIn("--skip-auth-strip-headers=true", args)
                # Auth UX hardening (#202): dark custom error.html template, 15m CSRF, non-forcing prompt.
                self.assertIn("--approval-prompt=auto", args)
                self.assertIn("--custom-templates-dir=/etc/oauth2-proxy/templates", args)
                self.assertIn("--cookie-csrf-expire=15m", args)
                self.assertNotIn("--cookie-csrf-expire=5m", args)
                self.assertIn("--cookie-expire=15m", args)
                # D-05 (#217): 2m OIDC session refresh bounds browser revocation lag without minimal-cookie conflict.
                self.assertIn("--cookie-refresh=2m", args)
                self.assertEqual([a for a in args if a.startswith("--cookie-refresh=")], ["--cookie-refresh=2m"])
                self.assertFalse(any(a.startswith("--session-cookie-minimal=true") for a in args))
                tpl_cm = got[("ConfigMap", "apps-login-templates")]
                error_html = tpl_cm["data"]["error.html"]
                self.assertEqual(
                    dep["template"]["metadata"]["annotations"]["checksum/oauth2-proxy-templates"],
                    hashlib.sha256(error_html.encode("utf-8")).hexdigest(),
                )
                self.assertIn(
                    {"name": "oauth2-templates", "mountPath": "/etc/oauth2-proxy/templates", "readOnly": True},
                    pod["containers"][0]["volumeMounts"],
                )
                tpl_vol = next(v for v in pod["volumes"] if v["name"] == "oauth2-templates")
                self.assertEqual(
                    tpl_vol["configMap"],
                    {"name": "apps-login-templates", "defaultMode": 0o444},
                )
                # Strict CSP / zero-JS / zero-external-URL / dark Nexus error.html invariants + chart parity.
                self.assertEqual(
                    (BOUNDARY_CHART / "files" / "oauth2-proxy-error.html").read_text(encoding="utf-8"),
                    (REPO_ROOT / "charts" / "installation" / "files" / "oauth2-proxy-error.html").read_text(encoding="utf-8"),
                )
                self.assertNotRegex(
                    error_html,
                    r"(?i)<script|javascript:|\bon[a-z]+\s*=|https?://|//|url\s*\(|@import|<link\b|<form\b|user-scalable\s*=\s*no|\{\{\s*\.(?:Redirect|Version|Footer)\b",
                )
                self.assertIn(
                    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src \'none\'; base-uri \'none\'; form-action \'none\'">',
                    error_html,
                )
                self.assertIn("#0b101b", error_html)
                self.assertIn('href="/">Continue / Sign in again</a>', error_html)
                self.assertIn('href="{{.ProxyPrefix}}/sign_in">Start fresh sign-in</a>', error_html)
                self.assertIn("Service temporarily unavailable", error_html)
                self.assertIn("{{.StatusCode}}", error_html)
                self.assertTrue(error_html.startswith('{{define "error.html"}}'))
                self.assertEqual(
                    len(re.findall(r"\{\{\s*(?:define|if)\b", error_html)),
                    len(re.findall(r"\{\{\s*end\s*\}\}", error_html)),
                    "Go template define/if blocks must balance end markers",
                )
                # oauth2-proxy decodes the cookie key as unpadded URL-safe base64 only.
                self.assertIn("tr -d '\\n=' | tr '+/' '-_'", pod["initContainers"][0]["command"][-1])
                self.assertEqual(
                    [a for a in args if a.startswith("--upstream=")],
                    [
                        f"--upstream=http://app-{a['service']}.stream-lagerplanung.svc.cluster.local.:{a['port']}{a['path']}"
                        for a in apps
                    ],
                )
                # No stored secret anywhere in the proxy.
                blob = yaml.safe_dump(got[("Deployment", "apps-login")])
                self.assertNotIn("secretKeyRef", blob)
                self.assertNotIn("secretName", blob)

                to_host = vals["networking"]["replicateServices"]["toHost"]
                self.assertEqual(
                    to_host[len(to_host) - len(apps):],
                    [{"from": f"{a['namespace']}/{a['service']}", "to": f"app-{a['service']}"} for a in apps],
                )
                self.assertEqual(_app_reach_violations(docs, inst, {"lager": {a["port"] for a in apps}}), [])

    def test_applications_removal_removes_route_rule_and_network_rule(self) -> None:
        two, _ = self._render_apps([APP_UI, APP_BFF])
        one, _ = self._render_apps([APP_UI])
        none, none_vals = self._render_apps([])
        inst_doc, stream_doc = self._docs([])
        inst_doc["installation"]["entry"].pop("appDomain")
        base_docs, base_vals = self._render(inst_doc, stream_doc, proxy_image=None)
        two_k, one_k = self._by_key(two), self._by_key(one)
        self.assertEqual(set(two_k) - set(one_k), {("NetworkPolicy", "allow-app-lager-bff")})
        self.assertNotIn(
            "/api/",
            [r["matches"][0]["path"]["value"] for r in one_k[("HTTPRoute", "apps-login")]["spec"]["rules"]],
        )
        one_blob = yaml.safe_dump_all(one)
        self.assertNotIn("lager-bff", one_blob)
        self.assertNotIn("8082", one_blob)
        # Removing the last application removes every object of section 5.9: the render equals one
        # of an installation that never declared applications.
        self.assertEqual(none, base_docs)
        self.assertEqual(none_vals, base_vals)

        # Detached Stream omits portal annotations (`WS-UX-3`, #141), and non-443 connect.entryPort
        # aligns `--redirect-url` on `apps-login`.
        det_inst, det_stream = self._docs([APP_UI])
        det_stream["stream"]["lifecycle"] = "detached"
        det_docs, _ = self._render(det_inst, det_stream)
        det_ns_anns = self._by_key(det_docs)[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"]
        self.assertNotIn(f"{NORDWERK_PREFIX}/applications-json", det_ns_anns)
        self.assertNotIn(f"{NORDWERK_PREFIX}/application-roles-json", det_ns_anns)

        port_inst, port_stream = self._docs([APP_UI])
        port_inst["installation"]["connect"] = {"clientId": "workspace-connect", "entryPort": 8443}
        port_inst["installation"]["identity"]["issuer"] = "https://id.nordwerk.example.org:8443/realms/nordwerk"
        port_docs, _ = self._render(port_inst, port_stream)
        port_args = self._by_key(port_docs)[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn(f"--redirect-url=https://lagerplanung.{APP_DOMAIN}:8443/oauth2/callback", port_args)
        self.assertIn("--whitelist-domain=id.nordwerk.example.org:8443", port_args)
        self.assertFalse(any(a.startswith("--backend-logout-url=") for a in port_args))

    def test_apps_login_cookie_refresh_shortens_session_revocation_lag(self) -> None:
        # D-05 (#217): apps-login oauth2-proxy must enforce --cookie-refresh=2m (< --cookie-expire=15m)
        # across application-only, terminal-only, and combined applications+terminal renders, without
        # conflicting --session-cookie-minimal=true or duplicate refresh flags.
        apps_docs, _ = self._render_apps([APP_UI])

        term_inst, term_stream = self._docs([])
        term_stream["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }
        term_docs, _ = self._render(term_inst, term_stream)

        both_inst, both_stream = self._docs([APP_UI])
        both_stream["stream"]["applicationRoles"] = ["planung", "dev"]
        both_stream["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }
        both_docs, _ = self._render(both_inst, both_stream)

        for label, docs in (("apps-only", apps_docs), ("terminal-only", term_docs), ("apps-and-terminal", both_docs)):
            with self.subTest(mode=label):
                dep = self._by_key(docs)[("Deployment", "apps-login")]["spec"]
                args = dep["template"]["spec"]["containers"][0]["args"]
                self.assertEqual([a for a in args if a.startswith("--cookie-expire=")], ["--cookie-expire=15m"])
                self.assertEqual([a for a in args if a.startswith("--cookie-refresh=")], ["--cookie-refresh=2m"])
                self.assertIn("--pass-access-token=true", args)
                self.assertFalse(any(a == "--session-cookie-minimal=true" for a in args))

    def test_applications_undeclared_port_stays_closed(self) -> None:
        docs, _ = self._render_apps([APP_UI])
        inst = self._docs([])[0]["installation"]
        declared = {"lager": {8081}}
        self.assertEqual(_app_reach_violations(docs, inst, declared), [])
        # Planted faults: each widening of the declared path is refused by the same check.
        plants = {
            "extra port on the application rule": lambda d: d["spec"]["ingress"][0]["ports"].append(
                {"protocol": "TCP", "port": 9090}
            )
            if d["metadata"]["name"] == "allow-app-lager-ui"
            else None,
            "extra egress port from the proxy": lambda d: d["spec"]["egress"][-1]["ports"].append(
                {"protocol": "TCP", "port": 9090}
            )
            if d["metadata"]["name"] == "allow-apps-login-egress"
            else None,
            "entry admitted to the proxy on another port": lambda d: d["spec"]["ingress"][0]["ports"].append(
                {"protocol": "TCP", "port": 8081}
            )
            if d["metadata"]["name"] == "allow-apps-login-ingress"
            else None,
        }
        for label, plant in plants.items():
            with self.subTest(plant=label):
                mutated = copy.deepcopy(docs)
                for d in mutated:
                    if d.get("kind") == "NetworkPolicy":
                        plant(d)
                self.assertNotEqual(_app_reach_violations(mutated, inst, declared), [], label)
        with self.subTest(plant="entry admitted to a workload pod"):
            mutated = copy.deepcopy(docs)
            rule = next(d for d in mutated if d["metadata"]["name"] == "allow-app-lager-ui")["spec"]["ingress"][0]
            rule["from"].append(
                {
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": inst["entry"]["dataPlaneNamespace"]}},
                    "podSelector": {"matchLabels": inst["entry"]["podSelector"]},
                }
            )
            self.assertNotEqual(_app_reach_violations(mutated, inst, declared), [])

    def test_applications_follow_lifecycle_and_fail_closed(self) -> None:
        sleeping, _ = self._render_apps([APP_UI], lifecycle="sleeping")
        self.assertEqual(self._by_key(sleeping)[("Deployment", "apps-login")]["spec"]["replicas"], 0)
        detached, _ = self._render_apps([APP_UI], lifecycle="detached")
        self.assertEqual(set(self._by_key(detached)) & _app_objects([APP_UI]), set())

        def must_fail(mutate: Any, needle: str, proxy_image: str | None = OAUTH2_PROXY_IMAGE) -> None:
            inst_doc, stream_doc = self._docs([APP_UI])
            mutate(inst_doc["installation"], stream_doc["stream"])
            with self.assertRaises(AssertionError) as ctx:
                self._render(inst_doc, stream_doc, proxy_image)
            self.assertIn(needle, str(ctx.exception))

        must_fail(lambda i, s: i["entry"].pop("appDomain"), "appDomain")
        must_fail(lambda i, s: None, "loginProxyImage", proxy_image=None)
        # `required` lets `[]` through; an empty list would admit every person of the realm.
        must_fail(lambda i, s: s.update(applicationRoles=[]), "applicationRoles must be non-empty")
        must_fail(lambda i, s: s["applications"][0].update(path="/../"), "URL-safe segments")
        must_fail(lambda i, s: s["applications"][0].update(path="/a//"), "URL-safe segments")
        must_fail(lambda i, s: s["applications"].append(dict(APP_BFF, path="/")), "repeats")
        must_fail(lambda i, s: s["applications"][0].update(path="/oauth2/x/"), "/oauth2/")
        must_fail(lambda i, s: s["applications"].append(dict(APP_UI, port=8090, path="/b/")), "repeats")
        must_fail(lambda i, s: s.pop("applicationRoles"), "applicationRoles")

        # The schemas refuse the same declarations before any render.
        for label, mutate in (
            ("path under /oauth2/", lambda s: s["applications"][0].update(path="/oauth2/x/")),
            ("path without trailing slash", lambda s: s["applications"][0].update(path="/api")),
            ("applications without roles", lambda s: s.pop("applicationRoles")),
            ("roles without applications", lambda s: s.pop("applications")),
            ("empty applications", lambda s: s.update(applications=[])),
            ("empty roles", lambda s: s.update(applicationRoles=[])),
            ("duplicate role", lambda s: s.update(applicationRoles=["planung", "planung"])),
            ("path segment `..`", lambda s: s["applications"][0].update(path="/../")),
            ("path segment starting with `.`", lambda s: s["applications"][0].update(path="/.well-known/")),
            ("empty path segment", lambda s: s["applications"][0].update(path="/a//")),
            ("percent-encoded path", lambda s: s["applications"][0].update(path="/a%2e/")),
        ):
            with self.subTest(schema=label):
                _, stream_doc = self._docs([APP_UI])
                mutate(stream_doc["stream"])
                self.assertNotEqual(list(self.stream_validator.iter_errors(stream_doc)), [], label)

    def test_applications_service_names_never_meet_the_proxys_objects(self) -> None:
        # The proxy's own objects are `apps-login*`; services named after them keep every name unique.
        apps = [
            dict(APP_UI, service=svc, port=8081 + i, path=f"/{svc}/")
            for i, svc in enumerate(("login", "login-ingress", "login-egress", "login-cni-egress", "login-ca"))
        ]
        docs, vals = self._render_apps(apps)
        keys = [(d["kind"], d["metadata"]["name"]) for d in docs]
        self.assertEqual(len(keys), len(set(keys)), sorted(k for k in keys if keys.count(k) > 1))
        self.assertEqual(set(self._by_key(docs)) - set(self._by_key(self._render_apps([])[0])), _app_objects(apps))
        apps_route = self._by_key(docs)[("HTTPRoute", "apps-login")]
        rules = apps_route["spec"]["rules"]
        self.assertEqual(
            [r["backendRefs"] for r in rules[:-1]],
            [[{"name": "apps-login", "port": 4180}]] * (len(apps) + 1),
        )
        # Sub-path-only apps (no `/` app) get an Exact `/` 302 RequestRedirect to the first app's path (SPEC.md §5.9).
        self.assertEqual(
            rules[-1],
            {
                "matches": [{"path": {"type": "Exact", "value": "/"}}],
                "filters": [
                    {
                        "type": "RequestRedirect",
                        "requestRedirect": {
                            "path": {"type": "ReplaceFullPath", "replaceFullPath": "/login/"},
                            "statusCode": 302,
                        },
                    }
                ],
            },
        )
        hr_crd = yaml.safe_load(
            (REPO_ROOT / "deploy" / "throwaway-gateway" / "crds" / "gateway-api-httproutes.yaml").read_text(encoding="utf-8")
        )
        hr_validator = jsonschema.Draft202012Validator(hr_crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"])
        self.assertEqual(list(hr_validator.iter_errors(apps_route)), [])
        rendered_services = {n for k, n in keys if k == "Service"}
        self.assertEqual(rendered_services & {t["to"] for t in vals["networking"]["replicateServices"]["toHost"]}, set())

    def test_stream_terminal_apps_login_websocket_isolation_and_fail_closed(self) -> None:
        # 1. Bit-identical regression: Streams without `stream.terminal` emit zero WebSocket flags,
        #    zero terminal NetworkPolicies, zero `<prefix>/terminal*` metadata, and zero session CP exclusion.
        apps_only_docs, _ = self._render_apps([APP_UI])
        apps_only_k = self._by_key(apps_only_docs)
        apps_only_args = apps_only_k[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertFalse(any(a.startswith("--proxy-websockets") for a in apps_only_args))
        self.assertFalse(any(a.startswith("--flush-interval") for a in apps_only_args))
        self.assertFalse(any(a.startswith("--upstream-timeout") for a in apps_only_args))
        self.assertFalse(any(a.startswith("--skip-auth-route") for a in apps_only_args))
        for r in apps_only_k[("HTTPRoute", "apps-login")]["spec"]["rules"]:
            self.assertNotIn("filters", r)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-session-ingress"), apps_only_k)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-broker-to-sessions"), apps_only_k)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-broker-to-control-plane"), apps_only_k)
        self.assertNotIn(("NetworkPolicy", "allow-control-plane-ingress-from-terminal-broker"), apps_only_k)
        self.assertNotIn(f"{NORDWERK_PREFIX}/terminal", apps_only_k[("Namespace", "stream-lagerplanung")]["metadata"]["labels"])
        self.assertNotIn(f"{NORDWERK_PREFIX}/terminal-json", apps_only_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"])
        self.assertNotIn("matchExpressions", apps_only_k[("NetworkPolicy", "allow-workload-to-control-plane")]["spec"]["podSelector"])

        # 2. Terminal-only Stream (no `applications` / `applicationRoles`): full apps-login WebSocket wiring,
        #    host-CNI pod isolation, virtual K8s API exclusion for session pods, quota bump, annotations, and toHost.
        term_cfg: dict[str, Any] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev", "ops"],
        }
        base_docs, _ = self._render_apps([])
        base_hard = self._by_key(base_docs)[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]

        inst_doc, stream_doc = self._docs([])
        stream_doc["stream"]["terminal"] = copy.deepcopy(term_cfg)
        term_docs, term_vals = self._render(inst_doc, stream_doc)
        got = self._by_key(term_docs)

        ns_meta = got[("Namespace", "stream-lagerplanung")]["metadata"]
        self.assertEqual(ns_meta["labels"][f"{NORDWERK_PREFIX}/terminal"], "true")
        self.assertNotIn(f"{NORDWERK_PREFIX}/applications", ns_meta["labels"])
        self.assertEqual(
            json.loads(ns_meta["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]),
            {
                "allowNativeAttach": True,
                "cockpitSplitPane": True,
                "idleTimeoutMinutes": 60,
                "maxSessionsPerUser": 4,
                "maxTotalSessions": 16,
                "path": "/terminal/",
                "roles": ["dev", "ops"],
                "service": "terminal-broker",
                "warmPoolSize": 3,
            },
        )

        # Control-plane quota bumps to 5 pods, +25m CPU, +64Mi memory.
        term_hard = got[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]
        self.assertEqual(term_hard["pods"], "5")
        for kind in ("requests", "limits"):
            self.assertEqual(_cpu_milli(term_hard[f"{kind}.cpu"]), _cpu_milli(base_hard[f"{kind}.cpu"]) + 25)
            self.assertEqual(
                _parse_byte_quantity(term_hard[f"{kind}.memory"]),
                _parse_byte_quantity(base_hard[f"{kind}.memory"]) + 64 * 1024 * 1024,
            )

        # Deployment/apps-login enables explicit WebSocket flags + native attach skip-auth-route + terminal upstream + allowed groups.
        dep = got[("Deployment", "apps-login")]["spec"]
        self.assertEqual(dep["replicas"], 1)
        args = dep["template"]["spec"]["containers"][0]["args"]
        self.assertIn("--proxy-websockets=true", args)
        self.assertIn("--flush-interval=100ms", args)
        self.assertIn("--upstream-timeout=60s", args)
        self.assertIn("--skip-auth-strip-headers=true", args)
        self.assertIn("--cookie-expire=15m", args)
        self.assertIn("--cookie-refresh=2m", args)
        self.assertEqual([a for a in args if a.startswith("--cookie-refresh=")], ["--cookie-refresh=2m"])
        self.assertIn("--skip-auth-route=GET=^/terminal/ws/attach/[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", args)
        self.assertIn("--allowed-group=/nordwerk/lagerplanung/dev", args)
        self.assertIn("--allowed-group=/nordwerk/lagerplanung/ops", args)
        self.assertIn(
            "--upstream=http://app-terminal-broker.stream-lagerplanung.svc.cluster.local.:7681/terminal/",
            args,
        )

        # HTTPRoute and CiliumNetworkPolicy DNS matchName include /terminal/ and app-terminal-broker,
        # and every HTTPRoute rule strips X-Forwarded-Uri / X-Original-URL when allowNativeAttach is true (R2-H1).
        expected_strip_filters = [
            {
                "type": "RequestHeaderModifier",
                "requestHeaderModifier": {"remove": ["X-Forwarded-Uri", "X-Original-URL"]},
            }
        ]
        term_rules = got[("HTTPRoute", "apps-login")]["spec"]["rules"]
        route_paths = [r["matches"][0]["path"]["value"] for r in term_rules]
        self.assertEqual(route_paths, ["/oauth2/", "/terminal/", "/"])
        for r in term_rules[:-1]:
            self.assertEqual(r.get("filters"), expected_strip_filters)
        self.assertEqual(
            term_rules[-1],
            {
                "matches": [{"path": {"type": "Exact", "value": "/"}}],
                "filters": [
                    {
                        "type": "RequestRedirect",
                        "requestRedirect": {
                            "path": {"type": "ReplaceFullPath", "replaceFullPath": "/terminal/"},
                            "statusCode": 302,
                        },
                    }
                ],
            },
        )
        # Terminal-only Stream mounted directly at `terminal.path: "/"` MUST NOT emit a self-redirect loop on `/`.
        root_term_inst, root_term_stream = self._docs([])
        root_term_stream["stream"]["terminal"] = dict(term_cfg, path="/")
        root_term_docs, _ = self._render(root_term_inst, root_term_stream)
        root_term_rules = self._by_key(root_term_docs)[("HTTPRoute", "apps-login")]["spec"]["rules"]
        self.assertEqual([r["matches"][0]["path"]["value"] for r in root_term_rules], ["/oauth2/", "/"])
        for r in root_term_rules:
            self.assertEqual(r.get("filters"), expected_strip_filters)
            self.assertEqual(r["backendRefs"], [{"name": "apps-login", "port": 4180}])
        cni_dns = [
            entry["matchName"]
            for entry in got[("CiliumNetworkPolicy", "allow-apps-login-cni-egress")]["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"]
        ]
        self.assertIn("app-terminal-broker.stream-lagerplanung.svc.cluster.local", cni_dns)

        # allow-apps-login-egress and allow-app-terminal-broker target component: terminal-broker strictly.
        proxy_egress = got[("NetworkPolicy", "allow-apps-login-egress")]["spec"]["egress"]
        self.assertIn(
            {
                "to": [
                    {
                        "podSelector": {
                            "matchLabels": {
                                "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                                "vcluster.loft.sh/namespace": "terminal-wb",
                                "component": "terminal-broker",
                            }
                        }
                    }
                ],
                "ports": [{"protocol": "TCP", "port": 7681}],
            },
            proxy_egress,
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-app-terminal-broker")]["spec"],
            {
                "podSelector": {
                    "matchLabels": {
                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                        "vcluster.loft.sh/namespace": "terminal-wb",
                        "component": "terminal-broker",
                    }
                },
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "podSelector": {
                                    "matchLabels": APP_PROXY_LABELS,
                                    "matchExpressions": [
                                        {"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}
                                    ],
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 7681}],
                    }
                ],
            },
        )

        # Session pod isolation: zero cross-session lateral ingress; broker-only PTY TCP 7682.
        self.assertEqual(
            got[("NetworkPolicy", "allow-terminal-session-ingress")]["spec"],
            {
                "podSelector": {
                    "matchLabels": {
                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                        "vcluster.loft.sh/namespace": "terminal-wb",
                        "component": "terminal-session",
                    }
                },
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                                        "vcluster.loft.sh/namespace": "terminal-wb",
                                        "component": "terminal-broker",
                                    }
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 7682}],
                    }
                ],
            },
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-terminal-broker-to-sessions")]["spec"],
            {
                "podSelector": {
                    "matchLabels": {
                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                        "vcluster.loft.sh/namespace": "terminal-wb",
                        "component": "terminal-broker",
                    }
                },
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                                        "vcluster.loft.sh/namespace": "terminal-wb",
                                        "component": "terminal-session",
                                    }
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 7682}],
                    }
                ],
            },
        )

        # terminal-wb excluded fail-closed from intra-stream, control-plane-to-workload, AND virtual K8s API (8443),
        # paired with explicit positive broker-only TCP 8443 ingress/egress policies.
        intra = got[("NetworkPolicy", "allow-workload-intra-stream")]["spec"]
        expected_ns_excl = [{"key": "vcluster.loft.sh/namespace", "operator": "NotIn", "values": ["terminal-wb"]}]
        self.assertEqual(intra["podSelector"]["matchExpressions"], expected_ns_excl)
        self.assertEqual(intra["ingress"][0]["from"][0]["podSelector"]["matchExpressions"], expected_ns_excl)
        self.assertEqual(intra["egress"][0]["to"][0]["podSelector"]["matchExpressions"], expected_ns_excl)
        self.assertEqual(
            got[("NetworkPolicy", "allow-workload-from-control-plane")]["spec"]["podSelector"]["matchExpressions"],
            expected_ns_excl,
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-workload-to-control-plane")]["spec"]["podSelector"]["matchExpressions"],
            expected_ns_excl,
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-control-plane-ingress")]["spec"]["ingress"][0]["from"][0]["podSelector"]["matchExpressions"],
            expected_ns_excl,
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-terminal-broker-to-control-plane")]["spec"],
            {
                "podSelector": {
                    "matchLabels": {
                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                        "vcluster.loft.sh/namespace": "terminal-wb",
                        "component": "terminal-broker",
                    }
                },
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "app": "vcluster",
                                        "release": "vc-lagerplanung",
                                    },
                                    "matchExpressions": [
                                        {"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}
                                    ],
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 8443}],
                    }
                ],
            },
        )
        self.assertEqual(
            got[("NetworkPolicy", "allow-control-plane-ingress-from-terminal-broker")]["spec"],
            {
                "podSelector": {
                    "matchLabels": {
                        "app": "vcluster",
                        "release": "vc-lagerplanung",
                    },
                    "matchExpressions": [
                        {"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}
                    ],
                },
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                                        "vcluster.loft.sh/namespace": "terminal-wb",
                                        "component": "terminal-broker",
                                    }
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 8443}],
                    }
                ],
            },
        )

        # vcluster-values toHost replication includes terminal-wb/terminal-broker -> app-terminal-broker.
        self.assertIn(
            {"from": "terminal-wb/terminal-broker", "to": "app-terminal-broker"},
            term_vals["networking"]["replicateServices"]["toHost"],
        )

        # 3. Combined applications (/) + terminal (/workbench/) keeps terminal.roles ⊆ applicationRoles (never widens
        #    apps-login --allowed-group), omits --skip-auth-route when allowNativeAttach is False, and preserves falsy overrides.
        combo_inst, combo_stream = self._docs([APP_UI])
        combo_stream["stream"]["applicationRoles"] = ["planung", "dev"]
        combo_stream["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "path": "/workbench/",
            "roles": ["dev"],
            "warmPoolSize": 0,
            "allowNativeAttach": False,
            "cockpitSplitPane": False,
        }
        combo_docs, combo_vals = self._render(combo_inst, combo_stream)
        combo_k = self._by_key(combo_docs)
        combo_args = combo_k[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(
            [a for a in combo_args if a.startswith("--allowed-group=")],
            [
                "--allowed-group=/nordwerk/lagerplanung/planung",
                "--allowed-group=/nordwerk/lagerplanung/dev",
            ],
        )
        self.assertFalse(any(a.startswith("--skip-auth-route") for a in combo_args))
        combo_rules = combo_k[("HTTPRoute", "apps-login")]["spec"]["rules"]
        self.assertEqual([r["matches"][0]["path"]["value"] for r in combo_rules], ["/oauth2/", "/", "/workbench/"])
        for r in combo_rules:
            self.assertNotIn("filters", r)
        # Combined applications (/) + terminal WITH allowNativeAttach: True strips X-Forwarded-Uri/X-Original-URL on ALL rules (including /).
        combo_native_stream = copy.deepcopy(combo_stream)
        combo_native_stream["stream"]["terminal"]["allowNativeAttach"] = True
        combo_native_docs, _ = self._render(combo_inst, combo_native_stream)
        combo_native_rules = self._by_key(combo_native_docs)[("HTTPRoute", "apps-login")]["spec"]["rules"]
        self.assertEqual([r["matches"][0]["path"]["value"] for r in combo_native_rules], ["/oauth2/", "/", "/workbench/"])
        for r in combo_native_rules:
            self.assertEqual(r.get("filters"), expected_strip_filters)
        self.assertEqual(combo_k[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]["pods"], "5")
        combo_term_json = json.loads(
            combo_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]
        )
        self.assertEqual(combo_term_json["warmPoolSize"], 0)
        self.assertIs(combo_term_json["allowNativeAttach"], False)
        self.assertIs(combo_term_json["cockpitSplitPane"], False)
        self.assertIn({"from": "lager/lager-ui", "to": "app-lager-ui"}, combo_vals["networking"]["replicateServices"]["toHost"])
        self.assertIn({"from": "terminal-wb/terminal-broker", "to": "app-terminal-broker"}, combo_vals["networking"]["replicateServices"]["toHost"])

        # 3b. 200-char terminal.path (within 256 cap) containing a dot segment escapes regex metacharacters cleanly,
        #     and MCP + terminal (without applications) keeps --allowed-group strictly to terminal.roles.
        long_inst, long_stream = self._docs([])
        long_path = "/term.v1/" + ("a" * 190) + "/"
        self.assertEqual(len(long_path), 200)
        long_stream["stream"]["applicationRoles"] = ["mcp-only"]
        long_stream["stream"]["mcp"] = {"namespace": "mcp-gw", "service": "mcp-srv", "port": 8443}
        long_stream["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "path": long_path,
            "roles": ["dev"],
        }
        long_docs, _ = self._render(long_inst, long_stream)
        long_args = self._by_key(long_docs)[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(
            [a for a in long_args if a.startswith("--allowed-group=")],
            ["--allowed-group=/nordwerk/lagerplanung/dev"],
        )
        self.assertIn(
            f"--skip-auth-route=GET=^/term\\.v1/{'a' * 190}/ws/attach/[a-z0-9][a-z0-9-]{{1,61}}[a-z0-9]$",
            long_args,
        )

        # 4. Lifecycle: sleeping keeps metadata and scales apps-login to 0; detached removes everything cleanly.
        sleep_inst, sleep_stream = self._docs([])
        sleep_stream["stream"]["lifecycle"] = "sleeping"
        sleep_stream["stream"]["terminal"] = copy.deepcopy(term_cfg)
        sleep_docs, _ = self._render(sleep_inst, sleep_stream)
        sleep_k = self._by_key(sleep_docs)
        self.assertEqual(sleep_k[("Deployment", "apps-login")]["spec"]["replicas"], 0)
        self.assertEqual(sleep_k[("Namespace", "stream-lagerplanung")]["metadata"]["labels"][f"{NORDWERK_PREFIX}/terminal"], "true")

        det_inst, det_stream = self._docs([])
        det_stream["stream"]["lifecycle"] = "detached"
        det_stream["stream"]["terminal"] = copy.deepcopy(term_cfg)
        det_docs, det_vals = self._render(det_inst, det_stream)
        det_k = self._by_key(det_docs)
        self.assertNotIn(("Deployment", "apps-login"), det_k)
        self.assertNotIn(("NetworkPolicy", "allow-app-terminal-broker"), det_k)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-session-ingress"), det_k)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-broker-to-sessions"), det_k)
        self.assertNotIn(("NetworkPolicy", "allow-terminal-broker-to-control-plane"), det_k)
        self.assertNotIn(("NetworkPolicy", "allow-control-plane-ingress-from-terminal-broker"), det_k)
        self.assertNotIn("matchExpressions", det_k[("NetworkPolicy", "allow-workload-intra-stream")]["spec"]["podSelector"])
        self.assertNotIn("matchExpressions", det_k[("NetworkPolicy", "allow-workload-from-control-plane")]["spec"]["podSelector"])
        self.assertNotIn("matchExpressions", det_k[("NetworkPolicy", "allow-workload-to-control-plane")]["spec"]["podSelector"])
        self.assertNotIn(
            "matchExpressions",
            det_k[("NetworkPolicy", "allow-control-plane-ingress")]["spec"]["ingress"][0]["from"][0]["podSelector"],
        )
        self.assertNotIn(f"{NORDWERK_PREFIX}/terminal", det_k[("Namespace", "stream-lagerplanung")]["metadata"]["labels"])
        self.assertNotIn(f"{NORDWERK_PREFIX}/terminal-json", det_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"])
        self.assertEqual(det_k[("ResourceQuota", "control-plane-quota")]["spec"]["hard"]["pods"], "4")
        self.assertNotIn(
            {"from": "terminal-wb/terminal-broker", "to": "app-terminal-broker"},
            det_vals["networking"]["replicateServices"]["toHost"],
        )

        # 5. Fail-closed negative matrix (including H1 role widening, 257-char path, and gateway.yaml standalone).
        def must_fail_term(mutate: Any, needle: str, apps: list[dict[str, Any]] | None = None) -> None:
            i_doc, s_doc = self._docs(apps or [])
            if apps:
                s_doc["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
            s_doc["stream"]["terminal"] = copy.deepcopy(term_cfg)
            mutate(i_doc["installation"], s_doc["stream"])
            with self.assertRaises(AssertionError) as ctx:
                self._render(i_doc, s_doc)
            self.assertIn(needle, str(ctx.exception))

        must_fail_term(lambda i, s: i["entry"].pop("appDomain"), "appDomain")
        must_fail_term(lambda i, s: s.__setitem__("isolatedConfirmationOrigin", True), "isolatedConfirmationOrigin", apps=[APP_UI])
        must_fail_term(
            lambda i, s: s.__setitem__("applicationRoles", ["planung"]),
            "applicationRoles",
            apps=[APP_UI],
        )
        must_fail_term(
            lambda i, s: s.update(
                runtime="sandboxed",
                usesKernel=False,
                modelTokensPerDay=0,
                offers=[],
                reaches=[],
                pushBroker={
                    "zeroEgress": True,
                    "ingressPort": 8443,
                    "allowedCallerNamespace": "adapter-doc",
                    "allowedCallerPodSelector": {"app": "a"},
                    "allowedCallerSpiffeIds": ["spiffe://nordwerk.example.org/adapter/doc"],
                },
            ),
            "pushBroker",
        )
        must_fail_term(lambda i, s: s["terminal"].__setitem__("namespace", "kube-system"), "kube-system")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("service", "mcp-ingress"), "mcp-ingress")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("path", "/oauth2/t/"), "/oauth2/")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("path", "/" + ("a" * 255) + "/"), "1..=256")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("service", APP_UI["service"]), "collides with stream.applications", apps=[APP_UI])
        must_fail_term(lambda i, s: s["terminal"].__setitem__("namespace", APP_UI["namespace"]), "distinct from stream.applications", apps=[APP_UI])
        must_fail_term(lambda i, s: s["terminal"].__setitem__("path", "/"), "collides or overlaps", apps=[APP_UI])
        must_fail_term(lambda i, s: s["terminal"].__setitem__("path", "/api/term/"), "collides or overlaps", apps=[APP_BFF])
        must_fail_term(lambda i, s: s["terminal"].__setitem__("namespace", s["offers"][0]["namespace"]), "offers")
        must_fail_term(lambda i, s: s["terminal"].update({"maxSessionsPerUser": 6, "maxTotalSessions": 4}), "maxTotalSessions")
        must_fail_term(lambda i, s: s["terminal"].update({"maxSessionsPerUser": 2, "maxTotalSessions": 2, "warmPoolSize": 3}), "warmPoolSize")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("roles", ["dev", "dev"]), "duplicate role")
        must_fail_term(lambda i, s: s["terminal"].__setitem__("extra", 1), "unexpected property")

        # gateway.yaml rendered in isolation also calls boundary.validateTerminal fail-closed.
        gw_inst, gw_stream = self._docs([])
        gw_stream["stream"]["terminal"] = {
            "namespace": "kube-system",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            inst_p = Path(tmp) / "installation.yaml"
            stream_p = Path(tmp) / "stream.yaml"
            proxy_p = Path(tmp) / "proxy.yaml"
            inst_p.write_text(yaml.safe_dump(gw_inst, sort_keys=False), encoding="utf-8")
            stream_p.write_text(yaml.safe_dump(gw_stream, sort_keys=False), encoding="utf-8")
            proxy_p.write_text(yaml.safe_dump({"loginProxyImage": OAUTH2_PROXY_IMAGE}), encoding="utf-8")
            with self.assertRaises(AssertionError) as gw_ctx:
                render_boundary(
                    [inst_p, stream_p, proxy_p],
                    release_name="vc-lagerplanung",
                    extra_args=["--show-only", "templates/gateway.yaml", "--set", "renderScope=gateway"],
                )
        self.assertIn("kube-system", str(gw_ctx.exception))

    def test_stream_terminal_desktop_contract_routing_bit_identical_and_fail_closed(self) -> None:
        term_base: dict[str, Any] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev", "ops"],
        }

        # 1. Bit-identical regression: terminal WITHOUT desktop vs terminal WITH desktop.enabled: False
        #    must produce byte-for-byte identical boundary and vcluster-values renders.
        inst_no_desk, stream_no_desk = self._docs([APP_UI])
        stream_no_desk["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
        stream_no_desk["stream"]["terminal"] = copy.deepcopy(term_base)
        no_desk_docs, no_desk_vals = self._render(inst_no_desk, stream_no_desk)

        inst_off, stream_off = self._docs([APP_UI])
        stream_off["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
        stream_off["stream"]["terminal"] = dict(term_base, desktop={"enabled": False})
        off_docs, off_vals = self._render(inst_off, stream_off)

        self.assertEqual(off_docs, no_desk_docs)
        self.assertEqual(off_vals, no_desk_vals)

        inst_off_full, stream_off_full = self._docs([APP_UI])
        stream_off_full["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
        stream_off_full["stream"]["terminal"] = dict(
            term_base,
            desktop={
                "enabled": False,
                "path": "/desk/",
                "codexMode": "tab",
                "storageMode": "browser-cache",
                "routingJudge": "table-only",
                "workVolume": {"mode": "persistent-per-user", "size": "20Gi"},
            },
        )
        off_full_docs, off_full_vals = self._render(inst_off_full, stream_off_full)
        self.assertEqual(off_full_docs, no_desk_docs)
        self.assertEqual(off_full_vals, no_desk_vals)

        no_desk_ns = self._by_key(no_desk_docs)[("Namespace", "stream-lagerplanung")]
        self.assertNotIn("desktop", json.loads(no_desk_ns["metadata"]["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]))

        # 2. Enabled desktop with defaults: terminal-json summary, HTTPRoute PathPrefix + RequestHeaderModifier,
        #    Deployment/apps-login --upstream, and preserved host-CNI isolation.
        inst_on, stream_on = self._docs([APP_UI])
        stream_on["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
        stream_on["stream"]["terminal"] = dict(term_base, desktop={"enabled": True})
        on_docs, on_vals = self._render(inst_on, stream_on)
        self.assertEqual(on_vals, no_desk_vals)
        on_k = self._by_key(on_docs)

        term_json = json.loads(
            on_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]
        )
        self.assertEqual(
            term_json["desktop"],
            {
                "codexMode": "pod",
                "enabled": True,
                "path": "/desktop/",
                "routingJudge": "table-only",
                "storageMode": "ephemeral",
                "workVolume": {"mode": "ephemeral"},
            },
        )
        on_args = on_k[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn(
            "--upstream=http://app-terminal-broker.stream-lagerplanung.svc.cluster.local.:7681/terminal/",
            on_args,
        )
        self.assertIn(
            "--upstream=http://app-terminal-broker.stream-lagerplanung.svc.cluster.local.:7681/desktop/",
            on_args,
        )
        expected_strip_filters = [
            {
                "type": "RequestHeaderModifier",
                "requestHeaderModifier": {"remove": ["X-Forwarded-Uri", "X-Original-URL"]},
            }
        ]
        on_rules = on_k[("HTTPRoute", "apps-login")]["spec"]["rules"]
        self.assertEqual(
            [r["matches"][0]["path"]["value"] for r in on_rules],
            ["/oauth2/", "/", "/terminal/", "/desktop/"],
        )
        for r in on_rules:
            self.assertEqual(r.get("filters"), expected_strip_filters)
        for np_name in (
            "allow-app-terminal-broker",
            "allow-terminal-session-ingress",
            "allow-terminal-broker-to-sessions",
            "allow-terminal-broker-to-control-plane",
            "allow-control-plane-ingress-from-terminal-broker",
        ):
            self.assertIn(("NetworkPolicy", np_name), on_k)
        # R2-H2: Desktop-enabled Streams allow broker -> gateway-bridge control port TCP 18081 alongside 7682.
        sess_in_ports = {p["port"] for p in on_k[("NetworkPolicy", "allow-terminal-session-ingress")]["spec"]["ingress"][0]["ports"]}
        broker_out_ports = {p["port"] for p in on_k[("NetworkPolicy", "allow-terminal-broker-to-sessions")]["spec"]["egress"][0]["ports"]}
        self.assertEqual(sess_in_ports, {7682, 18081})
        self.assertEqual(broker_out_ports, {7682, 18081})

        # 3. Full explicit desktop options (custom path, tab, browser-cache on normal <= normal, gateway-systemone
        #    with core, persistent-per-user 20Gi, allowNativeAttach: False omitting filters).
        inst_full, stream_full = self._docs([])
        stream_full["stream"]["dataClass"] = "normal"
        stream_full["stream"]["terminal"] = dict(
            term_base,
            allowNativeAttach=False,
            desktop={
                "enabled": True,
                "path": "/desk/",
                "codexMode": "tab",
                "storageMode": "browser-cache",
                "routingJudge": "gateway-systemone",
                "workVolume": {"mode": "persistent-per-user", "size": "20Gi"},
            },
        )
        full_docs, _ = self._render(inst_full, stream_full)
        full_k = self._by_key(full_docs)
        full_term_json = json.loads(
            full_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]
        )
        self.assertEqual(
            full_term_json["desktop"],
            {
                "codexMode": "tab",
                "enabled": True,
                "path": "/desk/",
                "routingJudge": "gateway-systemone",
                "storageMode": "browser-cache",
                "workVolume": {"mode": "persistent-per-user", "size": "20Gi"},
            },
        )
        full_rules = full_k[("HTTPRoute", "apps-login")]["spec"]["rules"]
        self.assertEqual([r["matches"][0]["path"]["value"] for r in full_rules], ["/oauth2/", "/terminal/", "/desk/", "/"])
        for r in full_rules[:-1]:
            self.assertNotIn("filters", r)
        # Terminal-only Stream with desktop enabled redirects Exact `/` to desktop.path (`/desk/`).
        self.assertEqual(
            full_rules[-1],
            {
                "matches": [{"path": {"type": "Exact", "value": "/"}}],
                "filters": [
                    {
                        "type": "RequestRedirect",
                        "requestRedirect": {
                            "path": {"type": "ReplaceFullPath", "replaceFullPath": "/desk/"},
                            "statusCode": 302,
                        },
                    }
                ],
            },
        )
        full_args = full_k[("Deployment", "apps-login")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn(
            "--upstream=http://app-terminal-broker.stream-lagerplanung.svc.cluster.local.:7681/desk/",
            full_args,
        )

        # 4. Lifecycle: sleeping preserves desktop metadata & scales apps-login to 0; detached strips everything.
        sleep_inst, sleep_stream = self._docs([])
        sleep_stream["stream"]["lifecycle"] = "sleeping"
        sleep_stream["stream"]["terminal"] = dict(term_base, desktop={"enabled": True})
        sleep_docs, _ = self._render(sleep_inst, sleep_stream)
        sleep_k = self._by_key(sleep_docs)
        self.assertEqual(sleep_k[("Deployment", "apps-login")]["spec"]["replicas"], 0)
        self.assertIn(
            "desktop",
            json.loads(
                sleep_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"][f"{NORDWERK_PREFIX}/terminal-json"]
            ),
        )

        det_inst, det_stream = self._docs([])
        det_stream["stream"]["lifecycle"] = "detached"
        det_stream["stream"]["terminal"] = dict(term_base, desktop={"enabled": True})
        det_docs, _ = self._render(det_inst, det_stream)
        det_k = self._by_key(det_docs)
        self.assertNotIn(("Deployment", "apps-login"), det_k)
        self.assertNotIn(("HTTPRoute", "apps-login"), det_k)
        self.assertNotIn(f"{NORDWERK_PREFIX}/terminal-json", det_k[("Namespace", "stream-lagerplanung")]["metadata"]["annotations"])

        # 5. Standalone mode: browser-cache allowed at/below hostedModelClearance; refused above; gateway-systemone refused.
        sa_inst, sa_stream = self._docs([])
        sa_inst["installation"].pop("core", None)
        sa_stream["stream"]["usesKernel"] = False
        sa_stream["stream"]["dataClass"] = "normal"
        sa_stream["stream"]["terminal"] = dict(
            term_base,
            desktop={"enabled": True, "storageMode": "browser-cache", "routingJudge": "table-only"},
        )
        sa_docs, _ = self._render(sa_inst, sa_stream)
        self.assertIn(("HTTPRoute", "apps-login"), self._by_key(sa_docs))

        # 6. Fail-closed negative matrix (path collisions, clearance, core-less routingJudge, workVolume, unknown keys).
        def must_fail_desktop(
            mutate: Any,
            needle: str,
            apps: list[dict[str, Any]] | None = None,
            standalone: bool = False,
        ) -> None:
            i_doc, s_doc = self._docs(apps or [])
            if apps:
                s_doc["stream"]["applicationRoles"] = ["planung", "dev", "ops"]
            if standalone:
                i_doc["installation"].pop("core", None)
                s_doc["stream"]["usesKernel"] = False
            s_doc["stream"]["terminal"] = dict(term_base, desktop={"enabled": True})
            mutate(i_doc["installation"], s_doc["stream"])
            with self.assertRaises(AssertionError) as ctx:
                self._render(i_doc, s_doc)
            self.assertIn(needle, str(ctx.exception))

        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/"), "non-root")
        must_fail_desktop(lambda i, s: s["terminal"].__setitem__("path", "/"), "collides or overlaps")
        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/terminal/"), "collides or overlaps")
        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/terminal/desk/"), "collides or overlaps")
        must_fail_desktop(
            lambda i, s: s["terminal"].update({"path": "/desktop/term/", "desktop": {"enabled": True, "path": "/desktop/"}}),
            "collides or overlaps",
        )
        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/oauth2/desk/"), "/oauth2/")
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/api/"),
            "collides or overlaps",
            apps=[APP_BFF],
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("path", "/api/desk/"),
            "collides or overlaps",
            apps=[APP_BFF],
        )
        must_fail_desktop(
            lambda i, s: (
                s.__setitem__("dataClass", "vertraulich"),
                s["terminal"]["desktop"].__setitem__("storageMode", "browser-cache"),
            ),
            "hostedModelClearance",
        )
        must_fail_desktop(
            lambda i, s: (
                s.__setitem__("dataClass", "vertraulich"),
                s["terminal"]["desktop"].__setitem__("storageMode", "browser-cache"),
            ),
            "hostedModelClearance",
            standalone=True,
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("routingJudge", "gateway-systemone"),
            "installation.core",
            standalone=True,
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("workVolume", {"mode": "persistent-per-user"}),
            "size is required",
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("workVolume", {"mode": "ephemeral", "size": "10Gi"}),
            "must be omitted",
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("workVolume", {"mode": "persistent-per-user", "size": "512Mi"}),
            "1Gi and 100Gi",
        )
        must_fail_desktop(
            lambda i, s: s["terminal"]["desktop"].__setitem__("workVolume", {"mode": "persistent-per-user", "size": "101Gi"}),
            "1Gi and 100Gi",
        )
        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("extra", True), "unexpected property")
        must_fail_desktop(lambda i, s: s["terminal"]["desktop"].__setitem__("codexMode", "host"), "pod or tab")


class NW1AdapterBoundaryTests(unittest.TestCase):
    """NW-1 (#149) acceptance boundary proofs runnable directly via `pytest charts/tests/test_boundary.py`:
    verifies `kind: schema-pg`, `kind: schema-pg-rds`, `kind: gateway`, and fail-closed refusals on
    arbitrary adapter egress or undeclared `kind`."""

    @classmethod
    def setUpClass(cls) -> None:
        adapter_test_path = Path(__file__).resolve().parent / "test_adapter_chart.py"
        spec = importlib.util.spec_from_file_location("nexus_nw1_adapter_tests", adapter_test_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls.adapter_mod = mod

    def test_nw1_schema_pg_schema_pg_rds_and_gateway_boundary_and_fail_closed(self) -> None:
        mod = self.adapter_mod
        # Positive boundary renders for schema-pg (PVC <= 50Gi), schema-pg-rds (RDS TCP 5432), and gateway (zero Secrets).
        spg_rc, spg_docs, spg_err = mod._helm_template(mod.ADAPTER_CHART_DIR, mod._schema_pg_values("nordwerk"))
        self.assertEqual(spg_rc, 0, msg=spg_err)
        self.assertTrue(any(d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "schema-pg-db" for d in spg_docs))
        self.assertTrue(any(d.get("kind") == "Job" and d["metadata"]["name"] == "schema-migrate" for d in spg_docs))

        rds_rc, rds_docs, rds_err = mod._helm_template(mod.ADAPTER_CHART_DIR, mod._schema_pg_rds_values("suedlicht"))
        self.assertEqual(rds_rc, 0, msg=rds_err)
        rds_egress = next(d for d in rds_docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-adapter-egress")
        self.assertEqual(
            rds_egress["spec"]["egress"],
            [{"to": [{"ipBlock": {"cidr": "10.77.0.0/16"}}], "ports": [{"protocol": "TCP", "port": 5432}]}],
        )

        gw_rc, gw_docs, gw_err = mod._helm_template(mod.ADAPTER_CHART_DIR, mod._gateway_values("nordwerk", level=1))
        self.assertEqual(gw_rc, 0, msg=gw_err)
        gw_rq = next(d for d in gw_docs if d.get("kind") == "ResourceQuota")
        self.assertEqual(gw_rq["spec"]["hard"]["secrets"], "0")

        # Fail-closed refusals on arbitrary/public adapter egress (`0.0.0.0/0`, `/1` split, public IP, non-5432 port) and undeclared `kind`.
        for bad_cidrs, cidr_label in (
            (["0.0.0.0/0"], "0.0.0.0/0"),
            (["0.0.0.0/1", "128.0.0.0/1"], "0.0.0.0/1 + 128.0.0.0/1 split"),
            (["8.8.8.8/32"], "public 8.8.8.8/32"),
            (["2001:db8::/32"], "public IPv6 2001:db8::/32"),
            (["10.42.5.1/16"], "non-canonical IPv4 host bits 10.42.5.1/16"),
            (["fd12::1/64"], "non-canonical IPv6 host bits fd12::1/64"),
        ):
            bad_wildcard = copy.deepcopy(mod._schema_pg_rds_values("suedlicht"))
            bad_wildcard["adapter"]["rdsTarget"]["cidrs"] = bad_cidrs
            rc_w, _, _ = mod._helm_template(mod.ADAPTER_CHART_DIR, bad_wildcard)
            self.assertNotEqual(rc_w, 0, f"non-private {cidr_label} adapter egress must fail closed")

        bad_port = copy.deepcopy(mod._schema_pg_rds_values("suedlicht"))
        bad_port["adapter"]["rdsTarget"]["port"] = 443
        rc_p, _, _ = mod._helm_template(mod.ADAPTER_CHART_DIR, bad_port)
        self.assertNotEqual(rc_p, 0, "non-5432 RDS egress port must fail closed")

        bad_kind = copy.deepcopy(mod._schema_pg_values("nordwerk"))
        bad_kind["adapter"]["kind"] = "undeclared-kind"
        rc_k, _, _ = mod._helm_template(mod.ADAPTER_CHART_DIR, bad_kind)
        self.assertNotEqual(rc_k, 0, "undeclared adapter kind must fail closed")

        bad_pvc = copy.deepcopy(mod._schema_pg_values("nordwerk"))
        bad_pvc["adapter"]["databaseStorage"]["size"] = "51Gi"
        rc_s, _, _ = mod._helm_template(mod.ADAPTER_CHART_DIR, bad_pvc)
        self.assertNotEqual(rc_s, 0, "schema-pg PVC > 50Gi must fail closed")


class Phase3SchedulerGatewayAndPushBrokerTests(unittest.TestCase):
    """Helm boundary proofs for #150 (charts/scheduler + C3) and #151 (model-gateway-internal:9443 C2 + dokument-leser C9)."""

    @staticmethod
    def _helm_render(chart_dir: Path, release: str, value_docs: list[dict[str, Any]], extra: list[str] | None = None) -> list[dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            cmd = ["helm", "template", release, str(chart_dir), *(extra or [])]
            for idx, doc in enumerate(value_docs):
                p = Path(tmp) / f"v-{idx}.yaml"
                p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                cmd += ["-f", str(p)]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"helm template {chart_dir.name} failed:\n{proc.stderr}")
        return [d for d in yaml.safe_load_all(proc.stdout) if d]

    def test_scheduler_chart_schedule_ticker_isolation_spiffe_psa_and_layer2_overlay(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        inst = inst_doc["installation"]
        reg_host = inst["registry"]["url"].removeprefix("https://").removeprefix("oci://").rstrip("/")
        td = inst["core"]["trustDomain"]
        prefix = inst["labelPrefix"]
        shared_k = next(iter(inst["pools"]["shared"]["nodeSelector"]))
        cp_k = next(iter(inst["pools"]["controlPlane"]["nodeSelector"]))
        core_sel = {shared_k: "core-system", cp_k: "core-system"}

        sched_values = {
            "schema": "workspaces/v1",
            "installation": inst,
            "scheduler": {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "image": f"{reg_host}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "spiffeHelperImage": f"{reg_host}/spiffe-helper:0.12.3@sha256:" + "b" * 64,
                "podSecurityVersion": "v1.35",
                "replicas": 1,
                "runAsUser": 65532,
                "intervalSeconds": 60,
                "nodeSelector": core_sel,
                "bindings": ["leistungsanfrage-bestand"],
                "startCapabilities": ["fristen-pruefen"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                },
            },
        }
        scheduler_chart = REPO_ROOT / "charts" / "scheduler"
        docs = self._helm_render(scheduler_chart, "scheduler-schedule-ticker", [sched_values])
        by_key = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # 1. Dedicated non-stream namespace with pinned PSA restricted and zero stream label.
        ns = by_key[("Namespace", "scheduler-schedule-ticker")]
        ns_labels = ns["metadata"]["labels"]
        self.assertEqual(ns_labels["pod-security.kubernetes.io/enforce"], "restricted")
        self.assertEqual(ns_labels["pod-security.kubernetes.io/enforce-version"], "v1.35")
        self.assertEqual(ns_labels[f"{prefix}/scheduler"], "schedule-ticker")
        self.assertEqual(ns_labels[f"{prefix}/role"], "scheduler")
        self.assertNotIn(f"{prefix}/stream", ns_labels)

        # 2. SPIFFE SVID spiffe://<trustDomain>/scheduler/schedule-ticker scoped strictly to k8s:sa:scheduler.
        csid = by_key[("ClusterSPIFFEID", "workspace-scheduler-schedule-ticker")]
        self.assertEqual(csid["spec"]["spiffeIDTemplate"], f"spiffe://{td}/scheduler/schedule-ticker")
        self.assertEqual(csid["spec"]["workloadSelectorTemplates"], ["k8s:sa:scheduler"])
        self.assertEqual(
            csid["spec"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "scheduler-schedule-ticker",
        )

        # 3. Deployment PSA restricted + non-nested SVID mounts + disjoint nodeSelector.
        dep = by_key[("Deployment", "scheduler")]
        self.assertEqual(dep["spec"]["replicas"], 1)
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], "scheduler")
        self.assertIs(pod_spec["automountServiceAccountToken"], False)
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        for c in pod_spec["initContainers"] + pod_spec["containers"]:
            self.assertIs(c["securityContext"]["allowPrivilegeEscalation"], False)
            self.assertIs(c["securityContext"]["readOnlyRootFilesystem"], True)
            self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])

        # 4. CiliumNetworkPolicy + NetworkPolicy locked strictly to schema-pg-adapter:8443, core.kernel:port, and exact DNS.
        gw_ns = inst["core"]["gateway"]["service"].split("/")[0]
        kernel_ns, kernel_svc = inst["core"]["kernel"]["service"].split("/")
        kernel_port = int(inst["core"]["kernel"]["port"])

        self.assertIn(("NetworkPolicy", "default-deny-all"), by_key)
        np_egress = by_key[("NetworkPolicy", "allow-scheduler-egress")]
        self.assertEqual(np_egress["spec"]["policyTypes"], ["Egress"])
        np_targets = {
            (
                r["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                tuple(p["port"] for p in r["ports"]),
            )
            for r in np_egress["spec"]["egress"]
        }
        self.assertEqual(np_targets, {(kernel_ns, (kernel_port,)), ("adapter-schema-pg-adapter", (8443,))})

        cnp = by_key[("CiliumNetworkPolicy", "allow-scheduler-egress")]
        cnp_egress = cnp["spec"]["egress"]
        self.assertEqual(len(cnp_egress), 3)
        cnp_namespaces = {
            e["toEndpoints"][0]["matchLabels"]["k8s:io.kubernetes.pod.namespace"]
            for e in cnp_egress
        }
        self.assertEqual(cnp_namespaces, {kernel_ns, "adapter-schema-pg-adapter", inst["host"]["dns"]["namespace"]})
        # Zero model-gateway egress anywhere in NetworkPolicy or CiliumNetworkPolicy!
        for pol in (np_egress, cnp):
            rendered_pol = yaml.safe_dump(pol)
            self.assertNotIn("model-gateway", rendered_pol)
            self.assertNotIn(inst["core"]["gateway"]["gatewayName"], rendered_pol)
            if gw_ns not in {kernel_ns, "adapter-schema-pg-adapter", inst["host"]["dns"]["namespace"]}:
                self.assertNotIn(gw_ns, rendered_pol)
        dns_rule = next(
            e for e in cnp_egress
            if e["toEndpoints"][0]["matchLabels"]["k8s:io.kubernetes.pod.namespace"] == inst["host"]["dns"]["namespace"]
        )
        dns_names = {entry["matchName"] for entry in dns_rule["toPorts"][0]["rules"]["dns"]}
        self.assertIn(f"adapter.adapter-schema-pg-adapter.svc.cluster.local", dns_names)
        self.assertIn(f"{kernel_svc}.{kernel_ns}.svc.cluster.local", dns_names)
        self.assertFalse(any("*" in n for n in dns_names))

        # 5. Layer-2 installationCalls + installationAuthority.start[] rendered in ConfigMap/scheduler-config
        #    and strictly validated against nexus_v2 kernel/deploy/values.schema.json (no `kind` property!).
        nv2_authority_schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "start": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["subject", "capability"],
                        "properties": {
                            "subject": {"type": "string", "minLength": 1},
                            "capability": {"type": "string", "minLength": 1},
                            "role": {"type": "string", "minLength": 1},
                        },
                    },
                }
            },
        }
        nv2_auth_validator = jsonschema.Draft202012Validator(nv2_authority_schema)

        cm = by_key[("ConfigMap", "scheduler-config")]
        calls = json.loads(cm["data"]["installation-calls.json"])
        auth = json.loads(cm["data"]["installation-authority.json"])
        self.assertEqual(
            calls,
            [
                {
                    "subject": f"spiffe://{td}/scheduler/schedule-ticker",
                    "call": "inbound",
                    "capability": "",
                    "object_type": "leistungsanfrage-bestand",
                }
            ],
        )
        self.assertEqual(
            auth,
            {
                "start": [
                    {
                        "subject": f"spiffe://{td}/scheduler/schedule-ticker",
                        "capability": "fristen-pruefen",
                    }
                ]
            },
        )
        self.assertEqual(list(nv2_auth_validator.iter_errors(auth)), [])
        # Planted invalid `kind: start` property MUST be rejected by nexus_v2 schema.
        planted_auth = copy.deepcopy(auth)
        planted_auth["start"][0]["kind"] = "start"
        self.assertTrue(list(nv2_auth_validator.iter_errors(planted_auth)))

        # 5b. KEP-753 native-sidecar quota math: svid-first (10m/32Mi) finishes before svid (10m/32Mi) + scheduler (25m/64Mi).
        #     Effective pod request = max(10m, 25m+10m) = 35m, 2 surge pods = 70m; memory = max(32Mi, 64Mi+32Mi) = 96Mi, 2 surge pods = 192Mi.
        rq = by_key[("ResourceQuota", "scheduler-quota")]
        self.assertEqual(rq["spec"]["hard"]["requests.cpu"], "70m")
        self.assertEqual(rq["spec"]["hard"]["requests.memory"], "192Mi")
        self.assertEqual(by_key[("Deployment", "scheduler")]["spec"]["template"]["spec"]["priorityClassName"], "workspace-scheduler")

        # 5c. EKS cross-repo parity: {"eks.amazonaws.com/nodegroup": "system-ondemand"}
        #     (zero <labelPrefix>/pool label) IS admitted and renders required nodeAffinity
        #     DoesNotExist on <labelPrefix>/pool + NotIn on uncontradicted pool keys; meanwhile
        #     subset/superset selectors and priorityClassName overrides MUST fail closed!
        eks_sel_vals = copy.deepcopy(sched_values)
        eks_sel_vals["scheduler"]["nodeSelector"] = {"eks.amazonaws.com/nodegroup": "system-ondemand"}
        eks_docs = self._helm_render(scheduler_chart, "scheduler-eks-sel", [eks_sel_vals])
        eks_dep = {(d["kind"], d["metadata"]["name"]): d for d in eks_docs}[("Deployment", "scheduler")]
        eks_exprs = eks_dep["spec"]["template"]["spec"]["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"][0]["matchExpressions"]
        self.assertIn({"key": f"{prefix}/pool", "operator": "DoesNotExist"}, eks_exprs)

        bad_sel = copy.deepcopy(sched_values)
        bad_sel["scheduler"]["nodeSelector"] = {**inst["pools"]["shared"]["nodeSelector"], "extra": "v"}
        with self.assertRaises(AssertionError):
            self._helm_render(scheduler_chart, "scheduler-bad-sel", [bad_sel])
        bad_pc = copy.deepcopy(sched_values)
        bad_pc["scheduler"]["priorityClassName"] = "system-cluster-critical"
        with self.assertRaises(AssertionError):
            self._helm_render(scheduler_chart, "scheduler-bad-pc", [bad_pc], ["--skip-schema-validation"])

        # 6. Disabled lifecycle scales to 0, drops ClusterSPIFFEID and allow-list egress while keeping default-deny-all.
        disabled_vals = copy.deepcopy(sched_values)
        disabled_vals["scheduler"]["lifecycle"] = "disabled"
        disabled_docs = self._helm_render(scheduler_chart, "scheduler-schedule-ticker", [disabled_vals])
        d_keys = {(d["kind"], d["metadata"]["name"]): d for d in disabled_docs}
        self.assertEqual(d_keys[("Deployment", "scheduler")]["spec"]["replicas"], 0)
        self.assertIn(("NetworkPolicy", "default-deny-all"), d_keys)
        self.assertNotIn(("ClusterSPIFFEID", "workspace-scheduler-schedule-ticker"), d_keys)
        self.assertNotIn(("CiliumNetworkPolicy", "allow-scheduler-egress"), d_keys)
        self.assertNotIn(("NetworkPolicy", "allow-scheduler-egress"), d_keys)

        # 7. Installation chart renders hostSourceRepos, ApplicationSet/workspace-schedulers,
        #    ConfigMap/workspace-scheduler-kernel-overlay (active only, disabled revoked!), AND
        #    charts/adapter renders allow-scheduler-ingress + ADAPTER_ALLOWED_SCHEDULER_SPIFFE_IDS.
        reg_hp = inst["registry"]["url"].rstrip("/").removeprefix("oci://").removeprefix("https://")
        shared_k = next(iter(inst["pools"]["shared"]["nodeSelector"]))
        cp_k = next(iter(inst["pools"]["controlPlane"]["nodeSelector"]))
        core_sel = {shared_k: "core-system", cp_k: "core-system"}
        inst_sched = copy.deepcopy(inst_doc)
        inst_sched["installation"]["core"]["adapters"] = {
            "adapterChart": f"oci://{reg_hp}/charts/adapter:0.1.0@sha256:" + "1" * 64,
            "spiffeHelperImage": f"{reg_hp}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "declared": [{"name": "schema-pg-adapter", "port": 8443}],
            "nodeSelector": core_sel,
        }
        inst_sched["installation"]["core"]["schedulerRuntime"] = {
            "schedulerChart": f"oci://{reg_hp}/charts/scheduler:0.1.0@sha256:" + "3" * 64,
            "spiffeHelperImage": f"{reg_hp}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "nodeSelector": core_sel,
        }
        inst_sched["installation"]["core"]["schedulers"] = [
            {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "bindings": ["leistungsanfrage-bestand"],
                "startCapabilities": ["fristen-pruefen"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            },
            {
                "name": "dormant-ticker",
                "lifecycle": "disabled",
                "bindings": ["dormant-binding"],
                "startCapabilities": ["fristen-pruefen"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            },
        ]
        inst_s_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "nw-sched-inst",
            [inst_sched],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        inst_s_keys = {(d["kind"], d["metadata"]["name"]): d for d in inst_s_docs}
        host_proj = inst_s_keys[("AppProject", "workspace-host")]
        self.assertIn(f"oci://{reg_hp}/charts/scheduler", host_proj["spec"]["sourceRepos"])
        sched_appset = inst_s_keys[("ApplicationSet", "workspace-schedulers")]
        # preserveResourcesOnDeletion is false so removed schedulers prune Deployment/SPIFFE/NetPol
        # while Namespace/scheduler-<name> remains protected by Delete=false + VAP.
        self.assertIs(sched_appset["spec"]["syncPolicy"]["preserveResourcesOnDeletion"], False)
        # Execute workspace-schedulers templatePatch end-to-end via Helm Go-template engine
        # and feed the rendered valuesObject straight into charts/scheduler!
        import importlib.util as _ilu
        _argocd_spec = _ilu.spec_from_file_location("nexus_p3_argocd", REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py")
        assert _argocd_spec is not None and _argocd_spec.loader is not None
        _argocd_mod = _ilu.module_from_spec(_argocd_spec)
        _argocd_spec.loader.exec_module(_argocd_mod)
        sched_patch = sched_appset["spec"]["templatePatch"]
        for _m in _argocd_mod.GO_TEMPLATE_ACTION_RE.finditer(sched_patch):
            _stripped = _argocd_mod.GO_TEMPLATE_STRING_RE.sub('""', _m.group(1))
            for _im in _argocd_mod.GO_TEMPLATE_IDENT_RE.finditer(_stripped):
                self.assertIn(_im.group(1), _argocd_mod.ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS)
        sched_patch_ctx = {
            "installation": inst_sched["installation"],
            "scheduler": {
                "name": "schedule-ticker",
                "image": f"{reg_host}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "replicas": 1,
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                },
            },
            "schedulerFile": {
                "path": {
                    "filename": "scheduler.yaml",
                    "basename": "schedule-ticker",
                    "path": "schedulers/schedule-ticker",
                }
            },
        }
        rendered_sched_patch = yaml.safe_load(_argocd_mod.evaluate_go_template_via_helm(sched_patch, sched_patch_ctx))
        # Helm releaseName is bare .scheduler.name (<= 45 <= 53 chars) inside scheduler-<name>.
        self.assertEqual(rendered_sched_patch["spec"]["sources"][0]["helm"]["releaseName"], "schedule-ticker")
        e2e_sched_docs = self._helm_render(
            scheduler_chart,
            "schedule-ticker",
            [rendered_sched_patch["spec"]["sources"][0]["helm"]["valuesObject"]],
        )
        self.assertTrue(any(d.get("kind") == "ClusterSPIFFEID" and d["metadata"]["name"] == "workspace-scheduler-schedule-ticker" for d in e2e_sched_docs))
        # stripping workspace.example.invalid/ placeholder keys from pools.shared.nodeSelector
        # ensures a superset of the real shared selector still fails closed!
        bad_placeholder = copy.deepcopy(inst_sched)
        bad_placeholder["installation"]["core"]["schedulerRuntime"]["nodeSelector"] = {
            **inst["pools"]["shared"]["nodeSelector"],
            "eks.amazonaws.com/nodegroup": "system-ondemand",
        }
        with self.assertRaises(AssertionError):
            self._helm_render(
                REPO_ROOT / "charts" / "installation",
                "nw-sched-bad-ph",
                [bad_placeholder],
                [
                    "--set", "controller.image.digest=sha256:" + "1" * 64,
                    "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
                ],
            )
        # EKS cross-repo parity: charts/installation admits system-ondemand nodeSelector!
        eks_inst_sched = copy.deepcopy(inst_sched)
        eks_inst_sched["installation"]["core"]["schedulerRuntime"]["nodeSelector"] = {
            "eks.amazonaws.com/nodegroup": "system-ondemand",
        }
        eks_inst_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "nw-sched-eks",
            [eks_inst_sched],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        eks_pod_vap = {(d["kind"], d["metadata"]["name"]): d for d in eks_inst_docs}[("ValidatingAdmissionPolicy", "workspace-admission-scheduler-pods")]
        self.assertIn("DoesNotExist", eks_pod_vap["spec"]["validations"][1]["expression"])
        # Undeclared scheduler MUST fail closed in workspace-schedulers templatePatch.
        bad_sched_ctx = copy.deepcopy(sched_patch_ctx)
        bad_sched_ctx["scheduler"]["name"] = "rogue-ticker"
        bad_sched_ctx["schedulerFile"]["path"]["basename"] = "rogue-ticker"
        bad_sched_ctx["schedulerFile"]["path"]["path"] = "schedulers/rogue-ticker"
        with self.assertRaises(RuntimeError):
            _argocd_mod.evaluate_go_template_via_helm(sched_patch, bad_sched_ctx)

        overlay_cm = inst_s_keys[("ConfigMap", "workspace-scheduler-kernel-overlay")]
        # Single canonical JSON key only (no duplicated calls/authority keys inflating ConfigMap size).
        self.assertEqual(set(overlay_cm["data"].keys()), {"kernel-values-overlay.json"})
        overlay_json = json.loads(overlay_cm["data"]["kernel-values-overlay.json"])
        self.assertEqual(len(overlay_json["installationCalls"]), 1)
        self.assertEqual(overlay_json["installationCalls"][0]["subject"], f"spiffe://{td}/scheduler/schedule-ticker")
        self.assertEqual(list(nv2_auth_validator.iter_errors(overlay_json["installationAuthority"])), [])
        self.assertEqual(len(overlay_json["installationAuthority"]["start"]), 1)

        # Worst-case schema-valid overlay (32 schedulers x 16 max-length bindings x 16 max-length capabilities)
        # MUST stay strictly under the 512 KiB ConfigMap safety ceiling (< 1 MiB K8s limit).
        max_inst = copy.deepcopy(inst_sched)
        max_inst["installation"]["core"]["schedulers"] = [
            {
                "name": f"s{i:02d}-" + ("a" * 41),
                "lifecycle": "active",
                "bindings": [f"b{j:02d}-" + ("b" * 59) for j in range(16)],
                "startCapabilities": [f"c{j:02d}-" + ("c" * 59) for j in range(16)],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            }
            for i in range(32)
        ]
        max_inst_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "inst-sched-max",
            [max_inst],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        max_cm = {(d["kind"], d["metadata"]["name"]): d for d in max_inst_docs}[
            ("ConfigMap", "workspace-scheduler-kernel-overlay")
        ]
        self.assertLessEqual(len(max_cm["data"]["kernel-values-overlay.json"].encode("utf-8")), 524288)
        # Direct oversized input (>512 KiB payload) MUST fail closed at Helm render time.
        huge_inst = copy.deepcopy(max_inst)
        huge_inst["installation"]["core"]["schedulers"] = [
            {
                "name": f"h{i:02d}-" + ("a" * 41),
                "lifecycle": "active",
                "bindings": [f"b{j:02d}-" + ("b" * 59) for j in range(64)],
                "startCapabilities": [f"c{j:02d}-" + ("c" * 59) for j in range(64)],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            }
            for i in range(64)
        ]
        with self.assertRaises(AssertionError):
            self._helm_render(
                REPO_ROOT / "charts" / "installation",
                "inst-sched-huge",
                [huge_inst],
                [
                    "--set", "controller.image.digest=sha256:" + "1" * 64,
                    "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
                ],
            )

        # Retaining schedulerRuntime while schedulers is empty (2-step retire intermediate state)
        # MUST keep AppProject scheduler-* destination/sourceRepo/PDB, PriorityClass, ApplicationSet,
        # and all 3 scheduler VAPs active while omitting ConfigMap/workspace-scheduler-kernel-overlay.
        retire_inst = copy.deepcopy(inst_sched)
        retire_inst["installation"]["core"]["schedulers"] = []
        retire_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "inst-sched-retire",
            [retire_inst],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        retire_keys = {(d["kind"], d["metadata"]["name"]): d for d in retire_docs}
        self.assertIn(("PriorityClass", "workspace-scheduler"), retire_keys)
        self.assertIn(("ApplicationSet", "workspace-schedulers"), retire_keys)
        self.assertIn(("ValidatingAdmissionPolicy", "workspace-admission-scheduler-namespaces"), retire_keys)
        self.assertIn(("ValidatingAdmissionPolicy", "workspace-admission-scheduler-pods"), retire_keys)
        self.assertIn(("ValidatingAdmissionPolicy", "workspace-admission-scheduler-services"), retire_keys)
        self.assertNotIn(("ConfigMap", "workspace-scheduler-kernel-overlay"), retire_keys)
        retire_proj = retire_keys[("AppProject", "workspace-host")]
        self.assertTrue(
            any(d.get("namespace") == "scheduler-*" for d in retire_proj["spec"]["destinations"]),
            "AppProject/workspace-host must retain scheduler-* destination while schedulerRuntime is present",
        )

        # Quantity syntax parity, exact upper bounds, & replicas <= 2 across Schema, Rust, and Helm.
        qty_vals = copy.deepcopy(sched_values)
        qty_vals["scheduler"]["resources"]["requests"]["cpu"] = "0.5"
        qty_vals["scheduler"]["resources"]["limits"]["cpu"] = "1"
        qty_vals["scheduler"]["resources"]["requests"]["memory"] = "1Ki"
        qty_vals["scheduler"]["resources"]["limits"]["memory"] = "64Mi"
        self._helm_render(scheduler_chart, "qty-parity-ok", [qty_vals])
        max_qty_vals = copy.deepcopy(qty_vals)
        max_qty_vals["scheduler"]["resources"]["limits"]["cpu"] = "1000000000m"
        max_qty_vals["scheduler"]["resources"]["limits"]["memory"] = "1024Gi"
        max_qty_vals["scheduler"]["resources"]["limits"]["ephemeralStorage"] = "1048576Mi"
        self._helm_render(scheduler_chart, "qty-max-ok", [max_qty_vals])
        for bad_qty_label, mut in (
            ("cpu-4-decimals", lambda r: r["requests"].__setitem__("cpu", "1.0001")),
            ("cpu-over-ceiling", lambda r: r["limits"].__setitem__("cpu", "1000000001m")),
            ("cpu-int64-overflow", lambda r: r["limits"].__setitem__("cpu", "9999999999999999m")),
            ("mem-4Ei-int64-overflow", lambda r: r["limits"].__setitem__("memory", "4Ei")),
            ("mem-1025Gi", lambda r: r["limits"].__setitem__("memory", "1025Gi")),
            ("mem-over-1TiB", lambda r: r["limits"].__setitem__("memory", "2000Gi")),
            ("mem-1048577Mi", lambda r: r["limits"].__setitem__("memory", "1048577Mi")),
            ("mem-1073741825Ki", lambda r: r["limits"].__setitem__("memory", "1073741825Ki")),
            ("mem-sub-byte-decimal-k", lambda r: (r["requests"].__setitem__("memory", "1.0005k"), r["limits"].__setitem__("memory", "1.0001k"))),
            ("requests-exceed-limits", lambda r: (r["requests"].__setitem__("cpu", "500m"), r["limits"].__setitem__("cpu", "200m"))),
        ):
            with self.subTest(bad_sched_qty=bad_qty_label):
                bad_qty_vals = copy.deepcopy(qty_vals)
                mut(bad_qty_vals["scheduler"]["resources"])
                with self.assertRaises(AssertionError):
                    self._helm_render(scheduler_chart, f"qty-bad-{bad_qty_label}", [bad_qty_vals])
                with self.assertRaises(AssertionError):
                    self._helm_render(scheduler_chart, f"qty-bad-noschema-{bad_qty_label}", [bad_qty_vals], ["--skip-schema-validation"])
        bad_rep_vals = copy.deepcopy(qty_vals)
        bad_rep_vals["scheduler"]["replicas"] = 3
        with self.assertRaises(AssertionError):
            self._helm_render(scheduler_chart, "rep-3-schema", [bad_rep_vals])
        with self.assertRaises(AssertionError):
            self._helm_render(scheduler_chart, "rep-3-noschema", [bad_rep_vals], ["--skip-schema-validation"])

        # Receiver-side charts/adapter parity: admits active schedule-ticker, excludes disabled dormant-ticker.
        adapter_vals = yaml.safe_load((REPO_ROOT / "charts" / "adapter" / "ci" / "default-values.yaml").read_text(encoding="utf-8"))
        adapter_vals["installation"]["core"]["schedulers"] = [
            {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "bindings": ["b1"],
                "startCapabilities": ["c1"],
                "adapters": [{"name": adapter_vals["adapter"]["name"], "port": adapter_vals["adapter"]["port"]}],
            },
            {
                "name": "dormant-ticker",
                "lifecycle": "disabled",
                "bindings": ["b1"],
                "startCapabilities": ["c1"],
                "adapters": [{"name": adapter_vals["adapter"]["name"], "port": adapter_vals["adapter"]["port"]}],
            },
        ]
        ad_docs = self._helm_render(REPO_ROOT / "charts" / "adapter", "ad-sched-parity", [adapter_vals])
        ad_keys = {(d["kind"], d["metadata"]["name"]): d for d in ad_docs}
        ad_np = ad_keys[("NetworkPolicy", "allow-scheduler-ingress")]
        self.assertEqual(
            ad_np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "scheduler-schedule-ticker",
        )
        self.assertEqual(len(ad_np["spec"]["ingress"][0]["from"]), 1)
        ad_env = {e["name"]: e.get("value") for e in ad_keys[("Deployment", "binding-adapter")]["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(
            json.loads(ad_env["ADAPTER_ALLOWED_SCHEDULER_SPIFFE_IDS"]),
            [f"spiffe://{adapter_vals['installation']['core']['trustDomain']}/scheduler/schedule-ticker"],
        )

        # End-to-end ApplicationSet/workspace-adapters -> charts/adapter valuesObject pipeline with schedulers enabled:
        # verifies _pinned.installation.{coreSchedulers,coreSchedulersCount} admits rendered schedulers for BOTH
        # reference-pg and schema-pg while failing closed on unpinned scheduler smuggling.
        adapters_appset = inst_s_keys[("ApplicationSet", "workspace-adapters")]
        adapters_patch = adapters_appset["spec"]["templatePatch"]
        adapter_test_path = Path(__file__).resolve().parent / "test_adapter_chart.py"
        ad_spec = importlib.util.spec_from_file_location("nexus_p3_adapter_mod", adapter_test_path)
        assert ad_spec is not None and ad_spec.loader is not None
        ad_mod = importlib.util.module_from_spec(ad_spec)
        ad_spec.loader.exec_module(ad_mod)

        for kind_label, base_fn in (
            ("reference-pg", lambda: ad_mod._adapter_values("nordwerk")),
            ("schema-pg", lambda: ad_mod._schema_pg_values("nordwerk")),
            ("schema-pg-rds", lambda: ad_mod._schema_pg_rds_values("suedlicht")),
            ("gateway", lambda: ad_mod._gateway_values("nordwerk", level=1)),
        ):
            with self.subTest(appset_adapter_with_schedulers=kind_label):
                sample_v = base_fn()
                ad_name = sample_v["adapter"]["name"]
                ad_port = sample_v["adapter"]["port"]
                ctx_inst = copy.deepcopy(sample_v["installation"])
                ctx_inst["core"]["adapters"]["declared"] = [{"name": ad_name, "port": ad_port, "kind": sample_v["adapter"]["kind"]}]
                ctx_inst["core"]["schedulers"] = [
                    {
                        "name": "schedule-ticker",
                        "lifecycle": "active",
                        "bindings": ["b1"],
                        "startCapabilities": ["c1"],
                        "adapters": [{"name": ad_name, "port": ad_port}],
                    },
                    {
                        "name": "dormant-ticker",
                        "lifecycle": "disabled",
                        "bindings": ["b1"],
                        "startCapabilities": ["c1"],
                        "adapters": [{"name": ad_name, "port": ad_port}],
                    },
                ]
                patch_ctx = {
                    "installation": ctx_inst,
                    "adapter": copy.deepcopy(sample_v["adapter"]),
                    "adapterFile": {
                        "path": {
                            "filename": "adapter.yaml",
                            "basename": ad_name,
                            "path": f"adapters/{ad_name}",
                        }
                    },
                }
                rendered_patch = yaml.safe_load(_argocd_mod.evaluate_go_template_via_helm(adapters_patch, patch_ctx))
                val_obj = next(s["helm"]["valuesObject"] for s in rendered_patch["spec"]["sources"] if "helm" in s)
                self.assertEqual(val_obj["_pinnedCoreSchedulers"], ["schedule-ticker", "dormant-ticker"])
                self.assertNotIn("coreSchedulers", val_obj["_pinned"]["installation"])
                self.assertNotIn("coreSchedulersCount", val_obj["_pinned"]["installation"])
                # Combine rendered valuesObject with binding/keys files (mirroring Argo CD multi-source valueFiles).
                binding_overlay = {
                    k: sample_v[k]
                    for k in ("level", "name", "system", "backends", "types", "views", "failure", "contract", "keys")
                    if k in sample_v
                }
                e2e_docs = self._helm_render(REPO_ROOT / "charts" / "adapter", f"e2e-ad-{kind_label}", [binding_overlay, val_obj])
                e2e_keys = {(d["kind"], d["metadata"]["name"]): d for d in e2e_docs}
                self.assertIn(("NetworkPolicy", "allow-scheduler-ingress"), e2e_keys)
                e2e_env = {e["name"]: e.get("value") for e in e2e_keys[("Deployment", "binding-adapter")]["spec"]["template"]["spec"]["containers"][0]["env"]}
                self.assertEqual(
                    json.loads(e2e_env["ADAPTER_ALLOWED_SCHEDULER_SPIFFE_IDS"]),
                    [f"spiffe://{ctx_inst['core']['trustDomain']}/scheduler/schedule-ticker"],
                )
                # ValueFile smuggling: empty _pinnedCoreSchedulers, mismatched length/name, or >32 schedulers
                # MUST all fail closed even under --skip-schema-validation.
                smug_empty = copy.deepcopy(val_obj)
                smug_empty["_pinnedCoreSchedulers"] = []
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"e2e-smug-empty-{kind_label}", [binding_overlay, smug_empty], ["--skip-schema-validation"])
                smug_count = copy.deepcopy(val_obj)
                smug_count["_pinnedCoreSchedulers"] = ["schedule-ticker"]
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"e2e-smug-cnt-{kind_label}", [binding_overlay, smug_count], ["--skip-schema-validation"])
                smug_name = copy.deepcopy(val_obj)
                smug_name["_pinnedCoreSchedulers"] = ["schedule-ticker", "evil-ticker"]
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"e2e-smug-name-{kind_label}", [binding_overlay, smug_name], ["--skip-schema-validation"])

        # Rolling-upgrade mixed-pair compatibility & lower-precedence valueFile smuggling resistance:
        # 1. New ApplicationSet/workspace-adapters without schedulers (or with schedulers: []) keeps
        #    _pinned.installation byte-identical and emits unconditional top-level `_pinnedCoreSchedulers: []`.
        # 2. Lower-precedence binding.json injecting BOTH `installation.core.schedulers` AND `_pinnedCoreSchedulers`
        #    beneath `valuesObject` MUST fail closed because Helm list-replacement overwrites `_pinnedCoreSchedulers` to `[]`!
        # 3. Legacy `valuesObject` omitting `_pinnedCoreSchedulers` renders cleanly on new charts/adapter.
        # 4. 33 schedulers with matching 33-entry `_pinnedCoreSchedulers` MUST fail closed even with --skip-schema-validation.
        for sched_mode, sched_val in (("absent", None), ("empty", [])):
            with self.subTest(rolling_upgrade_schedulers=sched_mode):
                base_spg = ad_mod._schema_pg_values("nordwerk")
                ad_name = base_spg["adapter"]["name"]
                ad_port = base_spg["adapter"]["port"]
                ru_inst = copy.deepcopy(base_spg["installation"])
                ru_inst["core"]["adapters"]["declared"] = [{"name": ad_name, "port": ad_port, "kind": "schema-pg"}]
                ru_inst["core"].pop("schedulers", None)
                if sched_val is not None:
                    ru_inst["core"]["schedulers"] = sched_val
                ru_patch = yaml.safe_load(
                    _argocd_mod.evaluate_go_template_via_helm(
                        adapters_patch,
                        {
                            "installation": ru_inst,
                            "adapter": copy.deepcopy(base_spg["adapter"]),
                            "adapterFile": {"path": {"filename": "adapter.yaml", "basename": ad_name, "path": f"adapters/{ad_name}"}},
                        },
                    )
                )
                ru_vo = next(s["helm"]["valuesObject"] for s in ru_patch["spec"]["sources"] if "helm" in s)
                self.assertEqual(ru_vo["_pinnedCoreSchedulers"], [])
                self.assertNotIn("coreSchedulers", ru_vo["_pinned"]["installation"])
                self.assertNotIn("coreSchedulersCount", ru_vo["_pinned"]["installation"])
                self.assertNotIn("schedulers", ru_vo["installation"]["core"])
                ru_binding = {
                    k: base_spg[k]
                    for k in ("level", "name", "system", "backends", "types", "views", "failure", "contract", "keys")
                    if k in base_spg
                }
                # Steady-state new/new renders cleanly.
                ru_docs = self._helm_render(REPO_ROOT / "charts" / "adapter", f"ru-compat-{sched_mode}", [ru_binding, ru_vo])
                self.assertTrue(any(d.get("kind") == "Deployment" for d in ru_docs))
                # Legacy mixed-pair (old valuesObject lacking _pinnedCoreSchedulers) renders cleanly on new charts/adapter.
                legacy_vo = copy.deepcopy(ru_vo)
                legacy_vo.pop("_pinnedCoreSchedulers")
                legacy_docs = self._helm_render(REPO_ROOT / "charts" / "adapter", f"ru-legacy-{sched_mode}", [ru_binding, legacy_vo])
                self.assertTrue(any(d.get("kind") == "Deployment" for d in legacy_docs))
                # Lower-precedence binding.json smuggling BOTH `installation.core.schedulers` AND `_pinnedCoreSchedulers`
                # beneath `ru_vo` MUST fail closed (Helm list-replacement overwrites `_pinnedCoreSchedulers` to `[]`).
                smug_binding = copy.deepcopy(ru_binding)
                smug_binding["_pinnedCoreSchedulers"] = ["evil-ticker"]
                smug_binding["installation"] = {
                    "core": {
                        "schedulers": [
                            {"name": "evil-ticker", "lifecycle": "active", "bindings": ["b1"], "startCapabilities": ["c1"], "adapters": [{"name": ad_name, "port": ad_port}]}
                        ]
                    }
                }
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"ru-smug-both-{sched_mode}", [smug_binding, ru_vo])
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"ru-smug-both-ns-{sched_mode}", [smug_binding, ru_vo], ["--skip-schema-validation"])

        # >32 schedulers cap MUST fail closed in charts/adapter even with matching pin list and --skip-schema-validation.
        over32_spg = ad_mod._schema_pg_values("nordwerk")
        over32_ad = over32_spg["adapter"]["name"]
        over32_port = over32_spg["adapter"]["port"]
        over32_names = [f"sched-{i:02d}" for i in range(33)]
        over32_spg["installation"]["core"]["schedulers"] = [
            {"name": n, "lifecycle": "active", "bindings": ["b1"], "startCapabilities": ["c1"], "adapters": [{"name": over32_ad, "port": over32_port}]}
            for n in over32_names
        ]
        over32_spg["_pinnedCoreSchedulers"] = over32_names
        with self.assertRaises(AssertionError):
            self._helm_render(REPO_ROOT / "charts" / "adapter", "ad-over32-noschema", [over32_spg], ["--skip-schema-validation"])
        over32_pinned = copy.deepcopy(ru_vo)
        over32_pinned["installation"]["core"]["schedulers"] = over32_spg["installation"]["core"]["schedulers"]
        over32_pinned["_pinnedCoreSchedulers"] = over32_names
        with self.assertRaises(AssertionError):
            self._helm_render(REPO_ROOT / "charts" / "adapter", "ad-over32-pinned-noschema", [ru_binding, over32_pinned], ["--skip-schema-validation"])

        # adapter.extraCallers MUST reject scheduler-* namespaces, reserved /stream|/adapter|/scheduler SPIFFE paths
        # (case-insensitive), and invalid SPIFFE syntax (SPIFFE://, //, trailing /, /./), while admitting valid
        # siblings like /scheduler-ops/worker and dotted non-dot-segment names like /ops/a..b!
        ad_td = adapter_vals["installation"]["core"]["trustDomain"]
        for ok_ec_label, ok_sid in (
            ("sibling-scheduler-ops", f"spiffe://{ad_td}/scheduler-ops/worker"),
            ("segment-with-internal-dots", f"spiffe://{ad_td}/ops/a..b"),
        ):
            with self.subTest(ok_adapter_extra_caller=ok_ec_label):
                ok_ec_vals = copy.deepcopy(adapter_vals)
                ok_ec_vals["adapter"]["extraCallers"] = [
                    {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": ok_sid}
                ]
                self._helm_render(REPO_ROOT / "charts" / "adapter", f"ad-ok-ec-{ok_ec_label}", [ok_ec_vals])
        for bad_ec_label, bad_caller in (
            ("scheduler-ns", {"namespace": "scheduler-schedule-ticker", "podSelector": {"app.kubernetes.io/name": "scheduler"}}),
            ("scheduler-spiffe-lower", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/scheduler/schedule-ticker"}),
            ("scheduler-spiffe-mixed", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/ScHeDuLeR/schedule-ticker"}),
            ("scheduler-spiffe-root", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/scheduler"}),
            ("spiffe-dot-segment", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/ops/./worker"}),
            ("spiffe-uppercase-scheme", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"SPIFFE://{ad_td}/ops/worker"}),
            ("spiffe-empty-segment", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/ops//worker"}),
            ("spiffe-trailing-slash", {"namespace": "host-ops", "podSelector": {"app": "runner"}, "spiffeId": f"spiffe://{ad_td}/ops/worker/"}),
        ):
            with self.subTest(bad_adapter_extra_caller=bad_ec_label):
                bad_ec_vals = copy.deepcopy(adapter_vals)
                bad_ec_vals["adapter"]["extraCallers"] = [bad_caller]
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"ad-bad-ec-schema-{bad_ec_label}", [bad_ec_vals])
                with self.assertRaises(AssertionError):
                    self._helm_render(REPO_ROOT / "charts" / "adapter", f"ad-bad-ec-{bad_ec_label}", [bad_ec_vals], ["--skip-schema-validation"])

    def test_internal_gateway_9443_routes_clearance_buffer_ratelimit_and_otlp_metering(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        inst_doc["installation"]["core"]["gateway"].update(
            {
                "internalGatewayName": "model-gateway-internal",
                "internalPort": 9443,
                "internalMaxRequestBytes": 8388608,
                "internalAccessLogCollector": "http://otel-collector.obs-sys.svc.cluster.local:4321/v1/logs",
            }
        )
        kernel_spiffe = inst_doc["installation"]["core"]["kernelSpiffeId"]

        # Load pinned AgentgatewayPolicy CRD OpenAPI schema for strict validation.
        agw_crd = yaml.safe_load(
            (REPO_ROOT / "deploy" / "throwaway-gateway" / "crds" / "agentgateway-agentgatewaypolicies.yaml").read_text(
                encoding="utf-8"
            )
        )
        agw_validator = jsonschema.Draft202012Validator(
            agw_crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
        )

        # 1. Installation chart renders 4 distinct CRD-valid AgentgatewayPolicies:
        #    PreRouting (no x-agw-verified-* in remove!), Guards (Override + buffer <= 8 MiB),
        #    Backend-Sanitize (strips all 8 x-nexus-*/x-agw-verified-* upstream), Access-Log (OTLP).
        inst_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "nw-internal-gw",
            [inst_doc],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        inst_by_key = {(d["kind"], d["metadata"]["name"]): d for d in inst_docs}
        pre = inst_by_key[("AgentgatewayPolicy", "workspace-gateway-internal-prerouting")]
        guards = inst_by_key[("AgentgatewayPolicy", "workspace-gateway-internal-guards")]
        backend_san = inst_by_key[("AgentgatewayPolicy", "workspace-gateway-internal-backend-sanitize")]
        access_log = inst_by_key[("AgentgatewayPolicy", "workspace-gateway-internal-access-log")]
        for pol in (pre, guards, backend_san, access_log):
            self.assertEqual(list(agw_validator.iter_errors(pol)), [])

        self.assertEqual(pre["spec"]["targetRefs"][0]["name"], "model-gateway-internal")
        self.assertEqual(pre["spec"]["targetRefs"][0]["sectionName"], "kernel-mtls")
        self.assertEqual(pre["spec"]["traffic"]["phase"], "PreRouting")
        # PreRouting authorization rejects HTTP Upgrade requests fail-closed before routing/buffer.
        self.assertEqual(pre["spec"]["traffic"]["authorization"]["action"], "Require")
        self.assertEqual(
            pre["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"],
            ["!('upgrade' in request.headers)"],
        )
        # PreRouting captures verified attribution in transformation.request.metadata (survives backend strip).
        pre_meta = pre["spec"]["traffic"]["transformation"]["request"]["metadata"]
        for mkey in ("agw_verified_stream", "agw_verified_epic", "agw_verified_task", "agw_verified_data_class"):
            self.assertIn(kernel_spiffe, pre_meta[mkey])
            self.assertIn(".matches(", pre_meta[mkey])
        pre_removes = set(pre["spec"]["traffic"]["transformation"]["request"]["remove"])
        # raw header removal strips `upgrade` & `connection` BEFORE pol.buffer.apply so even
        # non-UTF-8 `Upgrade` headers (dropped by CEL) can never bypass the <= 8 MiB FailClosed buffer.
        self.assertIn("upgrade", pre_removes)
        self.assertIn("connection", pre_removes)
        pre_sets = {s["name"]: s["value"] for s in pre["spec"]["traffic"]["transformation"]["request"]["set"]}
        for hdr in ("x-agw-verified-stream", "x-agw-verified-epic", "x-agw-verified-task", "x-agw-verified-data-class"):
            # Agentgateway v1.7.0 executes set before remove: x-agw-verified-* MUST NEVER appear in remove!
            self.assertNotIn(hdr, pre_removes)
            self.assertIn(kernel_spiffe, pre_sets[hdr])
            self.assertIn(".matches(", pre_sets[hdr])

        # Guards: traffic-only with strategy.inheritance: Override (never combined with frontend/backend).
        self.assertEqual(guards["spec"]["strategy"], {"inheritance": "Override"})
        self.assertNotIn("frontend", guards["spec"])
        self.assertNotIn("backend", guards["spec"])
        self.assertEqual(guards["spec"]["traffic"]["buffer"]["request"]["maxBytes"], 8388608)
        self.assertEqual(guards["spec"]["traffic"]["buffer"]["request"]["failureMode"], "FailClosed")
        self.assertIn("authorization", guards["spec"]["traffic"]["headerModifiers"]["request"]["remove"])

        # Backend-sanitize strips all 8 internal attribution headers before upstream LLM providers.
        stripped = set(backend_san["spec"]["backend"]["transformation"]["request"]["remove"])
        self.assertEqual(
            stripped,
            {
                "x-nexus-stream", "x-nexus-epic", "x-nexus-task", "x-nexus-data-class",
                "x-agw-verified-stream", "x-agw-verified-epic", "x-agw-verified-task", "x-agw-verified-data-class",
            },
        )

        # Access-log: origin URL + explicit /v1/logs path, Agentgateway v1.7.0 OTel redaction,
        # metadata['agw_verified_*'] reads, dynamic backend provider, net input_tokens.
        otlp = access_log["spec"]["frontend"]["accessLog"]["otlp"]
        self.assertEqual(otlp["protocol"], "HTTP")
        self.assertEqual(otlp["url"], "http://otel-collector.obs-sys.svc.cluster.local:4321")
        self.assertEqual(otlp["path"], "/v1/logs")
        self.assertIn("llm.requestModel", otlp["filter"])
        removed_attrs = set(otlp["attributes"]["remove"])
        self.assertTrue(
            {"client.address", "src.addr", "server.address", "server.port", "endpoint", "url.path", "url.full", "url.query", "user_agent.original"}
            <= removed_attrs
        )
        added_attrs = {a["name"]: a["expression"] for a in otlp["attributes"]["add"]}
        self.assertTrue(
            {
                "stream", "epic", "task", "data_class", "input_inclusive_tokens",
                "cached_input_tokens", "input_tokens", "output_tokens", "streaming", "http_status", "occurred_at",
            }
            <= set(added_attrs.keys())
        )
        for attr_name, mkey in (("stream", "agw_verified_stream"), ("epic", "agw_verified_epic"), ("task", "agw_verified_task"), ("data_class", "agw_verified_data_class")):
            self.assertIn(f"metadata['{mkey}']", added_attrs[attr_name])
        self.assertIn(inst_doc["installation"]["core"]["gateway"]["selfHostedBackend"], added_attrs["provider"])
        self.assertIn(inst_doc["installation"]["core"]["gateway"]["hostedBackend"], added_attrs["provider"])
        self.assertIn("llm.inputTokens - llm.cachedInputTokens", added_attrs["input_tokens"])
        self.assertIn("string(request.startTime)", added_attrs["occurred_at"])

        # custom backend names (suedlicht sl-local-llm / sl-external-llm) drive OTLP provider expression,
        # and bare collector origin URLs default explicit `path` to `/v1/logs`.
        sl_doc = yaml.safe_load((FIXTURES_DIR / "suedlicht" / "installation.yaml").read_text(encoding="utf-8"))
        sl_doc["installation"]["core"]["gateway"]["internalGatewayName"] = "sl-gw-internal"
        sl_doc["installation"]["core"]["gateway"]["internalAccessLogCollector"] = (
            "http://otel-collector.sl-obs.svc.cluster.local:4321"
        )
        sl_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "sl-internal-gw",
            [sl_doc],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        sl_al = {(d["kind"], d["metadata"]["name"]): d for d in sl_docs}[("AgentgatewayPolicy", "workspace-gateway-internal-access-log")]
        self.assertEqual(
            sl_al["spec"]["frontend"]["accessLog"]["otlp"]["url"],
            "http://otel-collector.sl-obs.svc.cluster.local:4321",
        )
        self.assertEqual(sl_al["spec"]["frontend"]["accessLog"]["otlp"]["path"], "/v1/logs")
        sl_provider = {a["name"]: a["expression"] for a in sl_al["spec"]["frontend"]["accessLog"]["otlp"]["attributes"]["add"]}["provider"]
        self.assertIn(sl_doc["installation"]["core"]["gateway"]["selfHostedBackend"], sl_provider)
        self.assertIn(sl_doc["installation"]["core"]["gateway"]["hostedBackend"], sl_provider)

        # Reject out-of-range OTLP collector ports (:99999 / :0) and >2048-char URLs (BOTH with and without internalGatewayName),
        # and preserve explicit `/` path.
        over_2048_url = "http://otel-collector.sl-obs.svc.cluster.local:4321/" + ("a" * 2010)
        self.assertGreater(len(over_2048_url), 2048)
        for bad_port_url in (
            "http://otel-collector.sl-obs.svc.cluster.local:99999/v1/logs",
            "http://otel-collector.sl-obs.svc.cluster.local:0/v1/logs",
            over_2048_url,
        ):
            for omit_igw in (False, True):
                with self.subTest(bad_collector=bad_port_url[:48], omit_igw=omit_igw):
                    bad_port_doc = copy.deepcopy(sl_doc)
                    if omit_igw:
                        bad_port_doc["installation"]["core"]["gateway"].pop("internalGatewayName", None)
                    bad_port_doc["installation"]["core"]["gateway"]["internalAccessLogCollector"] = bad_port_url
                    with self.assertRaises(AssertionError):
                        self._helm_render(
                            REPO_ROOT / "charts" / "installation",
                            "sl-internal-gw-badport",
                            [bad_port_doc],
                            [
                                "--set", "controller.image.digest=sha256:" + "1" * 64,
                                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
                            ],
                        )
        slash_doc = copy.deepcopy(sl_doc)
        slash_doc["installation"]["core"]["gateway"]["internalAccessLogCollector"] = (
            "http://otel-collector.sl-obs.svc.cluster.local:4321/"
        )
        slash_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "sl-internal-gw-slash",
            [slash_doc],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        slash_al = {(d["kind"], d["metadata"]["name"]): d for d in slash_docs}[("AgentgatewayPolicy", "workspace-gateway-internal-access-log")]
        self.assertEqual(slash_al["spec"]["frontend"]["accessLog"]["otlp"]["path"], "/")

        # Cost-disabled parity: omitting `internalAccessLogCollector` omits `workspace-gateway-internal-access-log`
        # cleanly (zero dead :4321 OTLP traffic) while retaining the 3 security policies on kernel-mtls.
        inst_no_otlp = copy.deepcopy(inst_doc)
        inst_no_otlp["installation"]["core"]["gateway"].pop("internalAccessLogCollector")
        def_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "nw-internal-gw-no-otlp",
            [inst_no_otlp],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        def_keys = {(d["kind"], d["metadata"]["name"]): d for d in def_docs}
        self.assertNotIn(("AgentgatewayPolicy", "workspace-gateway-internal-access-log"), def_keys)
        self.assertIn(("AgentgatewayPolicy", "workspace-gateway-internal-prerouting"), def_keys)
        self.assertIn(("AgentgatewayPolicy", "workspace-gateway-internal-guards"), def_keys)
        self.assertIn(("AgentgatewayPolicy", "workspace-gateway-internal-backend-sanitize"), def_keys)

        # 2. Boundary chart internal routes + collision-free policies for cleared Stream (normal <= intern).
        cleared_stream = copy.deepcopy(stream_doc)
        cleared_stream["stream"]["dataClass"] = "normal"
        cleared_stream["stream"]["usesKernel"] = True
        b_docs = self._helm_render(
            BOUNDARY_CHART,
            "vc-lagerplanung",
            [inst_doc, cleared_stream],
        )
        b_by_key = {(d["kind"], d["metadata"]["name"]): d for d in b_docs}
        route = b_by_key[("HTTPRoute", "workspace-internal-lagerplanung-models")]
        # Validate against pinned Gateway API HTTPRoute CRD OpenAPI schema + ReplacePrefixMatch size(matches) == 1 rule.
        hr_crd = yaml.safe_load(
            (REPO_ROOT / "deploy" / "throwaway-gateway" / "crds" / "gateway-api-httproutes.yaml").read_text(encoding="utf-8")
        )
        hr_validator = jsonschema.Draft202012Validator(hr_crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"])
        self.assertEqual(list(hr_validator.iter_errors(route)), [])
        self.assertEqual(route["spec"]["parentRefs"][0]["name"], "model-gateway-internal")
        self.assertEqual(route["spec"]["parentRefs"][0]["sectionName"], "kernel-mtls")
        self.assertEqual(route["spec"]["parentRefs"][0]["port"], 9443)
        rules_by_name = {r["name"]: r for r in route["spec"]["rules"]}
        self.assertIn("hosted-models", rules_by_name)
        self.assertIn("hosted-models-clearance-deny", rules_by_name)
        self.assertNotIn("backendRefs", rules_by_name["hosted-models-clearance-deny"])
        self.assertIn("backendRefs", rules_by_name["self-hosted-models"])
        # Every rule with ReplacePrefixMatch MUST have exactly ONE PathPrefix match!
        for rule in route["spec"]["rules"]:
            if any(f.get("type") == "URLRewrite" and f.get("urlRewrite", {}).get("path", {}).get("type") == "ReplacePrefixMatch" for f in rule.get("filters", [])):
                self.assertEqual(len(rule["matches"]), 1, f"ReplacePrefixMatch rule {rule['name']} must have exactly 1 match")
                self.assertEqual(rule["matches"][0]["path"]["type"], "PathPrefix")
        clearance_idx = inst_doc["installation"]["dataClasses"].index(inst_doc["installation"]["hostedModelClearance"])
        expected_cleared = inst_doc["installation"]["dataClasses"][: clearance_idx + 1]
        dc_hdr_match = next(
            h for h in rules_by_name["hosted-models"]["matches"][0]["headers"] if h["name"] == "x-agw-verified-data-class"
        )
        if len(expected_cleared) == 1:
            self.assertEqual(dc_hdr_match["type"], "Exact")
            self.assertEqual(dc_hdr_match["value"], expected_cleared[0])
        else:
            self.assertEqual(dc_hdr_match["type"], "RegularExpression")
            self.assertEqual(dc_hdr_match["value"], "^(" + "|".join(expected_cleared) + ")$")

        # Also prove multi-class clearanceIdx >= 1 (2 cleared classes -> single RegularExpression match!)
        multi_inst = copy.deepcopy(inst_doc)
        multi_inst["installation"]["hostedModelClearance"] = multi_inst["installation"]["dataClasses"][1]
        multi_docs = self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [multi_inst, cleared_stream])
        multi_route = {(d["kind"], d["metadata"]["name"]): d for d in multi_docs}[("HTTPRoute", "workspace-internal-lagerplanung-models")]
        self.assertEqual(list(hr_validator.iter_errors(multi_route)), [])
        multi_hosted = next(r for r in multi_route["spec"]["rules"] if r["name"] == "hosted-models")
        self.assertEqual(len(multi_hosted["matches"]), 1)
        multi_dc_hdr = next(h for h in multi_hosted["matches"][0]["headers"] if h["name"] == "x-agw-verified-data-class")
        self.assertEqual(multi_dc_hdr["type"], "RegularExpression")
        self.assertEqual(multi_dc_hdr["value"], "^(" + "|".join(multi_inst["installation"]["dataClasses"][:2]) + ")$")

        pol_main = b_by_key[("AgentgatewayPolicy", "workspace-internal-stream-lagerplanung")]
        pol_deny = b_by_key[("AgentgatewayPolicy", "workspace-internal-deny-lagerplanung")]
        self.assertEqual(list(agw_validator.iter_errors(pol_main)), [])
        self.assertEqual(list(agw_validator.iter_errors(pol_deny)), [])
        self.assertEqual(pol_deny["spec"]["traffic"]["directResponse"]["status"], 403)
        self.assertEqual(pol_main["spec"]["traffic"]["buffer"]["request"]["maxBytes"], 8388608)
        self.assertEqual(pol_main["spec"]["traffic"]["rateLimit"]["global"]["failureMode"], "FailClosed")
        resp_sets = {s["name"]: s["value"] for s in pol_main["spec"]["traffic"]["transformation"]["response"]["set"]}
        self.assertEqual(resp_sets["x-agw-verified-epic"], "'agw_verified_epic' in metadata ? metadata['agw_verified_epic'] : ''")
        self.assertEqual(resp_sets["x-agw-verified-task"], "'agw_verified_task' in metadata ? metadata['agw_verified_task'] : ''")
        self.assertEqual(resp_sets["x-agw-verified-data-class"], "'agw_verified_data_class' in metadata ? metadata['agw_verified_data_class'] : ''")
        auth_expr = pol_main["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"][0]
        self.assertIn(kernel_spiffe, auth_expr)
        self.assertIn("x-agw-verified-epic", auth_expr)
        self.assertIn("x-agw-verified-task", auth_expr)
        self.assertIn("x-agw-verified-data-class", auth_expr)

        # > 32 dataClasses MUST fail closed in charts/boundary.
        too_many_dc = copy.deepcopy(inst_doc)
        too_many_dc["installation"]["dataClasses"] = [f"c{i}" for i in range(33)]
        too_many_dc["installation"]["hostedModelClearance"] = "c0"
        s_c0 = copy.deepcopy(cleared_stream); s_c0["stream"]["dataClass"] = "c0"
        with self.assertRaises(AssertionError):
            self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [too_many_dc, s_c0], ["--skip-schema-validation"])

        # Collision freedom: Stream `alpha` vs `alpha-hosted-deny` have strictly distinct policy names.
        s_a = copy.deepcopy(cleared_stream); s_a["stream"]["name"] = "alpha"
        s_b = copy.deepcopy(cleared_stream); s_b["stream"]["name"] = "alpha-hosted-deny"
        a_pols = {d["metadata"]["name"] for d in self._helm_render(BOUNDARY_CHART, "vc-alpha", [inst_doc, s_a]) if d["kind"] == "AgentgatewayPolicy"}
        b_pols = {d["metadata"]["name"] for d in self._helm_render(BOUNDARY_CHART, "vc-alpha-hosted-deny", [inst_doc, s_b]) if d["kind"] == "AgentgatewayPolicy"}
        self.assertEqual(a_pols & b_pols, set())

        # --skip-schema-validation hardening: rejects /scheduler kernelSpiffeId and bad dataClasses.
        bad_ksp = copy.deepcopy(inst_doc)
        bad_ksp["installation"]["core"]["kernelSpiffeId"] = f"spiffe://{inst_doc['installation']['core']['trustDomain']}/scheduler/evil"
        with self.assertRaises(AssertionError):
            self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [bad_ksp, cleared_stream], ["--skip-schema-validation"])

        # 3. Elevated Stream (dataClass > hostedModelClearance): hosted-models has ZERO backendRefs + 403 directResponse.
        elevated_stream = copy.deepcopy(stream_doc)
        elevated_stream["stream"]["dataClass"] = inst_doc["installation"]["dataClasses"][-1]
        elevated_stream["stream"]["usesKernel"] = True
        e_docs = self._helm_render(
            BOUNDARY_CHART,
            "vc-lagerplanung",
            [inst_doc, elevated_stream],
        )
        e_by_key = {(d["kind"], d["metadata"]["name"]): d for d in e_docs}
        e_route = e_by_key[("HTTPRoute", "workspace-internal-lagerplanung-models")]
        e_rules = {r["name"]: r for r in e_route["spec"]["rules"]}
        self.assertNotIn("backendRefs", e_rules["hosted-models"])
        e_deny = e_by_key[("AgentgatewayPolicy", "workspace-internal-deny-lagerplanung")]
        self.assertEqual(e_deny["spec"]["targetRefs"][0]["sectionName"], "hosted-models")
        self.assertEqual(e_deny["spec"]["traffic"]["directResponse"]["status"], 403)

    def test_dokument_leser_sandboxed_kata_push_broker_zero_egress_isolation(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )
        td = inst_doc["installation"]["core"]["trustDomain"]
        prefix = inst_doc["installation"]["labelPrefix"]
        inst_doc["installation"]["core"]["gateway"]["internalGatewayName"] = "model-gateway-internal"

        doc_stream = copy.deepcopy(stream_doc)
        doc_stream["stream"].update(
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
                    "allowedCallerPodSelector": {
                        "app.kubernetes.io/name": "binding-adapter",
                        "app.kubernetes.io/instance": "doc-broker",
                    },
                    "allowedCallerSpiffeIds": [f"spiffe://{td}/adapter/doc-broker"],
                },
            }
        )

        docs = self._helm_render(BOUNDARY_CHART, "vc-dokument-leser", [inst_doc, doc_stream])
        by_key = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # 1. Namespace marks sandboxed + zero-egress-push-broker; NodePool targets Kata sandboxedNodeClass.
        ns = by_key[("Namespace", "stream-dokument-leser")]
        self.assertEqual(ns["metadata"]["labels"][f"{prefix}/runtime"], "sandboxed")
        self.assertEqual(ns["metadata"]["labels"][f"{prefix}/isolation-profile"], "zero-egress-push-broker")
        np_pool = by_key[("NodePool", "workspace-own-dokument-leser")]
        self.assertEqual(
            np_pool["spec"]["template"]["spec"]["nodeClassRef"]["name"],
            inst_doc["installation"]["pools"]["own"]["sandboxedNodeClass"],
        )

        # 2. ZERO workload egress rules and ZERO workload DNS rules across ALL NetworkPolicies & CiliumNetworkPolicies,
        #    including wildcard {} or superset podSelectors that could match workload pods!
        workload_labels = {"vcluster.loft.sh/managed-by": "vc-dokument-leser"}
        for d in docs:
            if d["kind"] == "NetworkPolicy":
                if d["metadata"]["name"] == "default-deny-all":
                    continue
                sel = d["spec"].get("podSelector", {}).get("matchLabels", {})
                matches_workload = all(workload_labels.get(k) == v for k, v in sel.items())
                if matches_workload:
                    self.assertNotIn("Egress", d["spec"].get("policyTypes", []), f"workload egress found in {d['metadata']['name']}")
                    self.assertNotIn("egress", d["spec"], f"workload egress rules found in {d['metadata']['name']}")
            elif d["kind"] == "CiliumNetworkPolicy":
                sel = d["spec"].get("endpointSelector", {}).get("matchLabels", {})
                matches_workload = all(workload_labels.get(k) == v for k, v in sel.items())
                if matches_workload:
                    self.assertEqual(d["spec"].get("egress"), [], f"expected empty egress in {d['metadata']['name']}")
                    self.assertNotIn("dns", yaml.safe_dump(d["spec"]))

        # 3. Ingress admitted strictly from adapter-doc-broker on TCP 8443 + SPIFFE allowlist ConfigMap + ClusterSPIFFEID.
        self.assertIn(("ClusterSPIFFEID", "workspace-stream-dokument-leser"), by_key)
        pb_np = by_key[("NetworkPolicy", "allow-push-broker-ingress")]
        self.assertEqual(pb_np["spec"]["policyTypes"], ["Ingress"])
        self.assertEqual(
            pb_np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "adapter-doc-broker",
        )
        self.assertEqual(pb_np["spec"]["ingress"][0]["ports"], [{"protocol": "TCP", "port": 8443}])

        pb_cnp = by_key[("CiliumNetworkPolicy", "allow-push-broker-isolation")]
        self.assertEqual(pb_cnp["spec"]["egress"], [])
        self.assertEqual(
            pb_cnp["spec"]["ingress"][0]["fromEndpoints"][0]["matchLabels"]["k8s:io.kubernetes.pod.namespace"],
            "adapter-doc-broker",
        )

        pb_cm = by_key[("ConfigMap", "push-broker-authz")]
        self.assertEqual(
            json.loads(pb_cm["data"]["allowed-caller-spiffe-ids.json"]),
            [f"spiffe://{td}/adapter/doc-broker"],
        )

        # 4. ZERO gateway routes or policies rendered for zero-egress dokument-leser!
        gw_docs = [d for d in docs if d["kind"] in ("HTTPRoute", "AgentgatewayPolicy")]
        self.assertEqual(gw_docs, [])

        # 5. (W29): vcluster-values MUST omit sync.fromHost.configMaps (zero cluster-wide ConfigMap list/watch),
        #    set toHost: [], and omit workspace/{gateway,telemetry,kernel} service replication!
        vc_docs = self._helm_render(VCLUSTER_VALUES_CHART, "vc-dokument-leser", [inst_doc, doc_stream])
        vc_vals = vc_docs[0]
        self.assertNotIn("configMaps", vc_vals["sync"]["fromHost"])
        self.assertEqual(vc_vals["networking"]["replicateServices"]["toHost"], [])
        from_targets = [r["to"] for r in vc_vals["networking"]["replicateServices"]["fromHost"]]
        self.assertEqual(from_targets, ["kube-system/kube-dns"])

        # 6. Fail-closed: stream.offers, invalid/reserved podSelector labels, malformed SPIFFE ID,
        #    and weakened runtime/usesKernel/tokens/zeroEgress rejected even with --skip-schema-validation.
        bad_offers = copy.deepcopy(doc_stream)
        bad_offers["stream"]["offers"] = [{"namespace": "default", "service": "doc", "port": 8443}]
        with self.assertRaises(AssertionError):
            self._helm_render(BOUNDARY_CHART, "vc-dokument-leser", [inst_doc, bad_offers], ["--skip-schema-validation"])
        with self.assertRaises(AssertionError):
            self._helm_render(VCLUSTER_VALUES_CHART, "vc-dokument-leser", [inst_doc, bad_offers], ["--skip-schema-validation"])
        for bad_label, mut in (
            ("runtime-default", lambda d: d["stream"].__setitem__("runtime", "default")),
            ("uses-kernel-true", lambda d: d["stream"].__setitem__("usesKernel", True)),
            ("nonzero-tokens", lambda d: d["stream"].__setitem__("modelTokensPerDay", 100)),
            ("zero-egress-false", lambda d: d["stream"]["pushBroker"].__setitem__("zeroEgress", False)),
        ):
            with self.subTest(bad_vc_push_broker=bad_label):
                bad_vc = copy.deepcopy(doc_stream)
                mut(bad_vc)
                with self.assertRaises(AssertionError):
                    self._helm_render(VCLUSTER_VALUES_CHART, "vc-dokument-leser", [inst_doc, bad_vc], ["--skip-schema-validation"])
        for bad_sel_key in ("bad key!", "io.kubernetes.pod.namespace", "io.cilium.k8s.policy.cluster"):
            bad_sel = copy.deepcopy(doc_stream)
            bad_sel["stream"]["pushBroker"]["allowedCallerPodSelector"] = {bad_sel_key: "v"}
            with self.assertRaises(AssertionError):
                self._helm_render(BOUNDARY_CHART, "vc-dokument-leser", [inst_doc, bad_sel], ["--skip-schema-validation"])
        bad_sid = copy.deepcopy(doc_stream)
        bad_sid["stream"]["pushBroker"]["allowedCallerSpiffeIds"] = [f"spiffe://{td}/../evil"]
        with self.assertRaises(AssertionError):
            self._helm_render(BOUNDARY_CHART, "vc-dokument-leser", [inst_doc, bad_sid], ["--skip-schema-validation"])

        # 7. renderScope=gateway, vcluster-values, ApplicationSet/workspace-streams, and
        #    ApplicationSet/workspace-stream-gateway MUST all fail closed on pushBroker parity violations!
        gw_valid_docs = self._helm_render(
            BOUNDARY_CHART,
            "vc-dokument-leser-gw",
            [inst_doc, doc_stream],
            ["--set", "renderScope=gateway"],
        )
        self.assertEqual([d for d in gw_valid_docs if d["kind"] in ("HTTPRoute", "AgentgatewayPolicy")], [])
        # Exact 254-char prefix using strictly <=63-char DNS labels (63+1+63+1+63+1+62 == 254)
        # so the 253-char total prefix guard (not the 63-char label regex) is specifically exercised.
        prefix_254 = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])
        self.assertEqual(len(prefix_254), 254)
        spiffe_2049 = f"spiffe://{td}/adapter/" + ("x" * (2049 - len(f"spiffe://{td}/adapter/")))
        self.assertEqual(len(spiffe_2049), 2049)

        argocd_test_path = Path(__file__).resolve().parent / "test_installation_argocd.py"
        argocd_spec = importlib.util.spec_from_file_location("nexus_p3_argocd_pb", argocd_test_path)
        assert argocd_spec is not None and argocd_spec.loader is not None
        argocd_mod = importlib.util.module_from_spec(argocd_spec)
        argocd_spec.loader.exec_module(argocd_mod)
        inst_pb_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "inst-pb-appsets",
            [inst_doc],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        inst_pb_keys = {(d["kind"], d["metadata"]["name"]): d for d in inst_pb_docs}
        streams_patch = inst_pb_keys[("ApplicationSet", "workspace-streams")]["spec"]["templatePatch"]
        gw_appset_patch = inst_pb_keys[("ApplicationSet", "workspace-stream-gateway")]["spec"]["templatePatch"]

        # ApplicationSet/workspace-stream-gateway MUST reject explicit `pushBroker: null`, empty `{}`,
        # and non-map values directly in templatePatch before Helm value coalescing drops null!
        for bad_gw_as_label, bad_pb_val in (
            ("explicit-null", None),
            ("empty-map", {}),
            ("string", "invalid"),
            ("list", []),
            ("bool-false", False),
        ):
            with self.subTest(gateway_appset_push_broker=bad_gw_as_label):
                bad_as_stream = copy.deepcopy(doc_stream["stream"])
                bad_as_stream["pushBroker"] = bad_pb_val
                gw_ctx = {
                    "installation": inst_doc["installation"],
                    "stream": bad_as_stream,
                    "streamFile": {"path": {"filename": "dokument-leser.yaml"}},
                }
                with self.assertRaises(RuntimeError):
                    argocd_mod.evaluate_go_template_via_helm(gw_appset_patch, gw_ctx)
        # Valid dokument-leser evaluates cleanly through workspace-stream-gateway and emits 0 routes/policies.
        ok_gw_rendered = yaml.safe_load(
            argocd_mod.evaluate_go_template_via_helm(
                gw_appset_patch,
                {
                    "installation": inst_doc["installation"],
                    "stream": doc_stream["stream"],
                    "streamFile": {"path": {"filename": "dokument-leser.yaml"}},
                },
            )
        )
        ok_gw_vo = ok_gw_rendered["spec"]["sources"][0]["helm"]["valuesObject"]
        ok_gw_boundary = self._helm_render(BOUNDARY_CHART, "vc-dokument-leser-as-gw", [ok_gw_vo])
        self.assertEqual([d for d in ok_gw_boundary if d["kind"] in ("HTTPRoute", "AgentgatewayPolicy")], [])

        for bad_gw_label, mut, expected_substr in (
            ("empty-map", lambda d: d["stream"].__setitem__("pushBroker", {}), "non-empty mapping"),
            ("list", lambda d: d["stream"].__setitem__("pushBroker", []), "non-empty mapping"),
            ("bool-false", lambda d: d["stream"].__setitem__("pushBroker", False), "non-empty mapping"),
            ("unknown-key", lambda d: d["stream"]["pushBroker"].__setitem__("rogue", True), "unexpected property"),
            ("uses-kernel-int-zero", lambda d: d["stream"].__setitem__("usesKernel", 0), "usesKernel"),
            ("uses-kernel-omitted", lambda d: d["stream"].pop("usesKernel", None), "usesKernel"),
            ("offers-omitted", lambda d: d["stream"].pop("offers", None), "offers"),
            ("reaches-omitted", lambda d: d["stream"].pop("reaches", None), "reaches"),
            ("fractional-tokens", lambda d: d["stream"].__setitem__("modelTokensPerDay", 0.5), "modelTokensPerDay"),
            ("string-tokens", lambda d: d["stream"].__setitem__("modelTokensPerDay", "bad"), "modelTokensPerDay"),
            ("label-prefix-254", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerPodSelector", {f"{prefix_254}/k": "v"}), "prefix exceeds 253"),
            ("spiffe-2049", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerSpiffeIds", [spiffe_2049]), "2048"),
            ("offers-map", lambda d: d["stream"].__setitem__("offers", {}), "offers"),
            ("applications-empty-list", lambda d: d["stream"].__setitem__("applications", []), "applications"),
        ):
            with self.subTest(bad_gateway_scope_pb=bad_gw_label):
                bad_gw = copy.deepcopy(doc_stream)
                mut(bad_gw)
                with self.assertRaises(AssertionError) as b_ctx:
                    self._helm_render(
                        BOUNDARY_CHART,
                        "vc-dokument-leser-gw",
                        [inst_doc, bad_gw],
                        ["--set", "renderScope=gateway", "--skip-schema-validation"],
                    )
                self.assertIn(expected_substr, str(b_ctx.exception))
                with self.assertRaises(AssertionError) as v_ctx:
                    self._helm_render(
                        VCLUSTER_VALUES_CHART,
                        "vc-dokument-leser",
                        [inst_doc, bad_gw],
                        ["--skip-schema-validation"],
                    )
                self.assertIn(expected_substr, str(v_ctx.exception))
                # Parity on ApplicationSet/workspace-streams templatePatch as well!
                as_ctx = {
                    "installation": inst_doc["installation"],
                    "stream": bad_gw["stream"],
                    "streamFile": {"path": {"filename": "dokument-leser.yaml"}},
                }
                with self.assertRaises((RuntimeError, KeyError)) as a_ctx:
                    argocd_mod.evaluate_go_template_via_helm(streams_patch, as_ctx)
                self.assertIn(expected_substr, str(a_ctx.exception))

    def test_ux1a_mcp_receiving_boundary_and_isolated_confirmation_origin(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        inst_doc["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        prefix = inst_doc["installation"]["labelPrefix"]
        entry_dp_ns = inst_doc["installation"]["entry"]["dataPlaneNamespace"]
        stream_doc = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )

        # 0. Zero drift when stream.mcp and isolatedConfirmationOrigin are omitted.
        base_docs = self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [inst_doc, stream_doc])
        base_keys = {(d["kind"], d["metadata"]["name"]) for d in base_docs}
        self.assertNotIn(("NetworkPolicy", "allow-app-mcp-ingress"), base_keys)
        self.assertNotIn(("ReferenceGrant", "allow-entry-mcp-backend"), base_keys)
        base_ns = next(d for d in base_docs if d["kind"] == "Namespace")
        self.assertNotIn(f"{prefix}/mcp", base_ns["metadata"].get("labels", {}))
        self.assertNotIn(f"{prefix}/mcp-config-json", base_ns["metadata"].get("annotations", {}))
        base_intra = next(d for d in base_docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "allow-workload-intra-stream")
        self.assertNotIn("matchExpressions", base_intra["spec"]["podSelector"])

        # 1. Full UX-1a Stream: isolatedConfirmationOrigin + mcp + applications + usesKernel=true.
        mcp_stream = copy.deepcopy(stream_doc)
        mcp_stream["stream"].update(
            {
                "usesKernel": True,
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
                        "subjectDn": "CN=managed.nordwerk.example.org",
                        "redirectUris": ["http://127.0.0.1/callback"],
                    },
                    "cloudConnectors": [
                        {
                            "vendor": "partner",
                            "redirectUris": ["https://partner.example.org/oauth/cb"],
                        }
                    ],
                },
            }
        )
        proxy_vals = {"loginProxyImage": OAUTH2_PROXY_IMAGE}
        docs = self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [inst_doc, mcp_stream, proxy_vals])
        by_key = {(d["kind"], d["metadata"]["name"]): d for d in docs}

        # Namespace labels & annotations for controller identity reconciliation.
        ns = by_key[("Namespace", "stream-lagerplanung")]
        self.assertEqual(ns["metadata"]["labels"][f"{prefix}/mcp"], "true")
        self.assertEqual(ns["metadata"]["labels"][f"{prefix}/isolated-confirmation-origin"], "true")
        self.assertEqual(ns["metadata"]["annotations"][f"{prefix}/data-class"], mcp_stream["stream"]["dataClass"])
        self.assertEqual(
            json.loads(ns["metadata"]["annotations"][f"{prefix}/application-roles-json"]),
            ["admin", "operator"],
        )
        self.assertEqual(
            json.loads(ns["metadata"]["annotations"][f"{prefix}/mcp-config-json"]),
            mcp_stream["stream"]["mcp"],
        )

        # W5 isolated confirmation origin & MCP backend isolation: BOTH `ui-app` and `mcp-gw` are
        # excluded from allow-workload-intra-stream (podSelector, ingress, egress) AND
        # allow-workload-from-control-plane (podSelector).
        intra = by_key[("NetworkPolicy", "allow-workload-intra-stream")]
        expected_not_in = [
            {
                "key": "vcluster.loft.sh/namespace",
                "operator": "NotIn",
                "values": ["ui-app", "mcp-gw"],
            }
        ]
        self.assertEqual(intra["spec"]["podSelector"]["matchExpressions"], expected_not_in)
        self.assertEqual(intra["spec"]["ingress"][0]["from"][0]["podSelector"]["matchExpressions"], expected_not_in)
        self.assertEqual(intra["spec"]["egress"][0]["to"][0]["podSelector"]["matchExpressions"], expected_not_in)
        from_cp = by_key[("NetworkPolicy", "allow-workload-from-control-plane")]
        self.assertEqual(from_cp["spec"]["podSelector"]["matchExpressions"], expected_not_in)

        # Receiving-side MCP NetworkPolicy + ReferenceGrant (and ZERO MCP HTTPRoute/AgentgatewayPolicy in boundary chart).
        mcp_np = by_key[("NetworkPolicy", "allow-app-mcp-ingress")]
        self.assertEqual(mcp_np["spec"]["policyTypes"], ["Ingress"])
        self.assertEqual(
            mcp_np["spec"]["podSelector"]["matchLabels"],
            {
                "vcluster.loft.sh/managed-by": "vc-lagerplanung",
                "vcluster.loft.sh/namespace": "mcp-gw",
            },
        )
        self.assertEqual(
            mcp_np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"],
            {"kubernetes.io/metadata.name": entry_dp_ns},
        )
        self.assertEqual(mcp_np["spec"]["ingress"][0]["ports"], [{"protocol": "TCP", "port": 8443}])

        mcp_rg = by_key[("ReferenceGrant", "allow-entry-mcp-backend")]
        self.assertEqual(mcp_rg["apiVersion"], "gateway.networking.k8s.io/v1beta1")
        self.assertEqual(mcp_rg["metadata"]["namespace"], "stream-lagerplanung")
        self.assertEqual(
            mcp_rg["spec"]["from"],
            [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": entry_dp_ns}],
        )
        self.assertEqual(
            mcp_rg["spec"]["to"],
            [{"group": "", "kind": "Service", "name": "app-mcp-server"}],
        )
        mcp_routes = [
            d for d in docs
            if d["kind"] == "HTTPRoute" and "mcp" in d["metadata"]["name"]
        ]
        self.assertEqual(mcp_routes, [], "MCP HTTPRoute belongs to nexus_iac, never charts/boundary")

        # 2. Detached lifecycle suppresses MCP NetworkPolicy, ReferenceGrant, and MCP/isolated Namespace labels/annotations.
        detached_mcp = copy.deepcopy(mcp_stream)
        detached_mcp["stream"]["lifecycle"] = "detached"
        det_docs = self._helm_render(BOUNDARY_CHART, "vc-lagerplanung", [inst_doc, detached_mcp, proxy_vals])
        det_keys = {(d["kind"], d["metadata"]["name"]) for d in det_docs}
        self.assertNotIn(("NetworkPolicy", "allow-app-mcp-ingress"), det_keys)
        self.assertNotIn(("ReferenceGrant", "allow-entry-mcp-backend"), det_keys)
        det_ns = next(d for d in det_docs if d["kind"] == "Namespace")
        self.assertNotIn(f"{prefix}/mcp", det_ns["metadata"].get("labels", {}))
        self.assertNotIn(f"{prefix}/isolated-confirmation-origin", det_ns["metadata"].get("labels", {}))
        self.assertNotIn(f"{prefix}/mcp-config-json", det_ns["metadata"].get("annotations", {}))

        # 3. Fail-closed negative boundary rendering cases.
        for bad_label, mut_inst, mut_stream in (
            (
                "mcp-without-app-domain",
                lambda i: i["installation"]["entry"].pop("appDomain"),
                lambda s: None,
            ),
            (
                "mcp-without-application-roles",
                lambda i: None,
                lambda s: s["stream"].pop("applicationRoles"),
            ),
            (
                "mcp-apps-kernel-without-isolated-origin",
                lambda i: None,
                lambda s: s["stream"].__setitem__("isolatedConfirmationOrigin", False),
            ),
            (
                "isolated-origin-two-apps",
                lambda i: None,
                lambda s: s["stream"]["applications"].append(
                    {"namespace": "other-ns", "service": "other-svc", "port": 9090, "path": "/other/"}
                ),
            ),
            (
                "isolated-origin-subpath",
                lambda i: None,
                lambda s: s["stream"]["applications"][0].__setitem__("path", "/app/"),
            ),
            (
                "mcp-service-collision-with-app",
                lambda i: None,
                lambda s: s["stream"]["mcp"].__setitem__("service", "ui-http"),
            ),
            (
                "app-service-reserved-mcp-ingress",
                lambda i: None,
                lambda s: s["stream"]["applications"][0].__setitem__("service", "mcp-ingress"),
            ),
            (
                "mcp-service-reserved-mcp-ingress",
                lambda i: None,
                lambda s: s["stream"]["mcp"].__setitem__("service", "mcp-ingress"),
            ),
            (
                "mcp-kube-system-ns",
                lambda i: None,
                lambda s: s["stream"]["mcp"].__setitem__("namespace", "kube-system"),
            ),
            (
                "mcp-isolated-ns-collision",
                lambda i: None,
                lambda s: s["stream"]["mcp"].__setitem__("namespace", "ui-app"),
            ),
            (
                "mcp-port-collision-same-ns-unisolated",
                lambda i: None,
                lambda s: (
                    s["stream"].__setitem__("usesKernel", False),
                    s["stream"].__setitem__("isolatedConfirmationOrigin", False),
                    s["stream"]["mcp"].__setitem__("namespace", "ui-app"),
                    s["stream"]["mcp"].__setitem__("port", 8080),
                ),
            ),
            (
                "offer-targets-isolated-app-ns",
                lambda i: None,
                lambda s: s["stream"]["offers"].append(
                    {"namespace": "ui-app", "service": "shared-offer", "port": 8080}
                ),
            ),
            (
                "offer-targets-mcp-ns",
                lambda i: None,
                lambda s: s["stream"]["offers"].append(
                    {"namespace": "mcp-gw", "service": "mcp-offer", "port": 8443}
                ),
            ),
            (
                "mcp-hostname-over-253",
                lambda i: i["installation"]["entry"].__setitem__(
                    "appDomain", ".".join(["a" * 60, "b" * 60, "c" * 60, "d" * 60])
                ),
                lambda s: None,
            ),
        ):
            with self.subTest(bad_boundary_mcp=bad_label):
                bi = copy.deepcopy(inst_doc)
                bs = copy.deepcopy(mcp_stream)
                mut_inst(bi)
                mut_stream(bs)
                with self.assertRaises(AssertionError, msg=f"charts/boundary must reject {bad_label}"):
                    self._helm_render(
                        BOUNDARY_CHART,
                        "vc-lagerplanung",
                        [bi, bs, proxy_vals],
                        ["--skip-schema-validation"],
                    )

    def test_scheduler_runtime_wiring_schedules_bundle_pg_read_bindings_and_project_calls(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        inst = inst_doc["installation"]
        reg_host = inst["registry"]["url"].removeprefix("https://").removeprefix("oci://").rstrip("/")
        td = inst["core"]["trustDomain"]
        shared_k = next(iter(inst["pools"]["shared"]["nodeSelector"]))
        cp_k = next(iter(inst["pools"]["controlPlane"]["nodeSelector"]))
        core_sel = {shared_k: "core-system", cp_k: "core-system"}
        scheduler_chart = REPO_ROOT / "charts" / "scheduler"

        # 1. Zero-drift baseline when optional runtime wiring fields are omitted.
        base_vals = {
            "schema": "workspaces/v1",
            "installation": inst,
            "scheduler": {
                "name": "ci-ticker",
                "lifecycle": "active",
                "image": f"{reg_host}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "spiffeHelperImage": f"{reg_host}/spiffe-helper:0.12.3@sha256:" + "b" * 64,
                "podSecurityVersion": "v1.35",
                "replicas": 1,
                "runAsUser": 65532,
                "intervalSeconds": 60,
                "nodeSelector": core_sel,
                "bindings": ["state-events"],
                "startCapabilities": ["cap-target"],
                "adapters": [{"name": "pg-adapter", "port": 8443}],
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                },
            },
        }
        base_docs = self._helm_render(scheduler_chart, "ci-ticker-base", [base_vals])
        base_keys = {(d["kind"], d["metadata"]["name"]): d for d in base_docs}
        base_dep = base_keys[("Deployment", "scheduler")]
        base_ctr = base_dep["spec"]["template"]["spec"]["containers"][0]
        base_env_names = {e["name"] for e in base_ctr["env"]}
        self.assertEqual(base_env_names, {"SCHEDULER_NAME", "SCHEDULER_CONFIG_FILE", "SCHEDULER_SVID_DIR"})
        base_vols = {v["name"]: v for v in base_dep["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("configMap", base_vols["scheduler-config"])
        self.assertNotIn("projected", base_vols["scheduler-config"])
        self.assertNotIn("scheduler-db-ca", base_vols)
        base_rq = base_keys[("ResourceQuota", "scheduler-quota")]["spec"]["hard"]
        self.assertEqual(base_rq["configmaps"], "4")
        self.assertEqual(base_rq["secrets"], "0")
        base_cm = base_keys[("ConfigMap", "scheduler-config")]["data"]
        self.assertEqual(set(base_cm.keys()), {"config.json", "installation-calls.json", "installation-authority.json"})
        base_cfg = json.loads(base_cm["config.json"])
        self.assertEqual(base_cfg["readBindings"], [])
        self.assertEqual(base_cfg["projectCapabilities"], [])
        self.assertEqual(base_cfg["viewSource"], "kernel")
        self.assertEqual(base_cfg["viewObjectTypes"], [])
        self.assertNotIn("adapters", base_cfg)
        self.assertNotIn("schedulesFile", base_cfg)
        self.assertEqual(
            json.loads(base_cm["installation-calls.json"]),
            [{"subject": f"spiffe://{td}/scheduler/ci-ticker", "call": "inbound", "capability": "", "object_type": "state-events"}],
        )

        # 2. Full HA runtime wiring: schedulesBundleConfigMap + external private VPC PG + TLS CA +
        #    unsorted readBindings/projectCapabilities/bindings/viewObjectTypes/adapters -> deterministic sorted JSON
        #    with call: "project" and call: "view", strict RuntimeConfig keys (zero "adapters" key in config.json).
        full_vals = copy.deepcopy(base_vals)
        full_vals["scheduler"].update(
            {
                "replicas": 2,
                "bindings": ["z-inbound", "a-inbound"],
                "readBindings": ["z-read", "a-read"],
                "startCapabilities": ["cap-z", "cap-a"],
                "projectCapabilities": ["proj-z", "proj-a"],
                "viewObjectTypes": ["ex:Contract", "ex:Asset"],
                "adapters": [
                    {"name": "z-adapter", "port": 8444},
                    {"name": "a-adapter", "port": 8443},
                ],
                "schedulesBundleConfigMap": {
                    "name": "ci-schedules-bundle",
                    "key": "schedules.json",
                },
                "database": {
                    "secret": {"name": "ci-ticker-pg-db", "key": "dsn"},
                    "caConfigMap": {"name": "ci-ticker-pg-ca", "key": "ca.crt"},
                    "target": {
                        "host": "scheduler-pg.internal.example.invalid",
                        "port": 5432,
                        "cidrs": ["10.42.1.0/24", "10.42.0.0/24"],
                    },
                },
            }
        )
        full_docs = self._helm_render(scheduler_chart, "ci-ticker-full", [full_vals])
        full_keys = {(d["kind"], d["metadata"]["name"]): d for d in full_docs}

        # Determinism check: reversed input order produces byte-identical config.json, installation-calls.json,
        # installation-authority.json, NetworkPolicy, and CiliumNetworkPolicy.
        rev_vals = copy.deepcopy(full_vals)
        rev_vals["scheduler"]["bindings"] = list(reversed(full_vals["scheduler"]["bindings"]))
        rev_vals["scheduler"]["readBindings"] = list(reversed(full_vals["scheduler"]["readBindings"]))
        rev_vals["scheduler"]["startCapabilities"] = list(reversed(full_vals["scheduler"]["startCapabilities"]))
        rev_vals["scheduler"]["projectCapabilities"] = list(reversed(full_vals["scheduler"]["projectCapabilities"]))
        rev_vals["scheduler"]["viewObjectTypes"] = list(reversed(full_vals["scheduler"]["viewObjectTypes"]))
        rev_vals["scheduler"]["adapters"] = list(reversed(full_vals["scheduler"]["adapters"]))
        rev_vals["scheduler"]["database"]["target"]["cidrs"] = list(
            reversed(full_vals["scheduler"]["database"]["target"]["cidrs"])
        )
        rev_docs = self._helm_render(scheduler_chart, "ci-ticker-full", [rev_vals])
        rev_keys = {(d["kind"], d["metadata"]["name"]): d for d in rev_docs}
        self.assertEqual(full_keys[("ConfigMap", "scheduler-config")]["data"], rev_keys[("ConfigMap", "scheduler-config")]["data"])
        self.assertEqual(full_keys[("NetworkPolicy", "allow-scheduler-egress")], rev_keys[("NetworkPolicy", "allow-scheduler-egress")])
        self.assertEqual(full_keys[("CiliumNetworkPolicy", "allow-scheduler-egress")], rev_keys[("CiliumNetworkPolicy", "allow-scheduler-egress")])

        full_cm = full_keys[("ConfigMap", "scheduler-config")]["data"]
        full_cfg = json.loads(full_cm["config.json"])
        runtime_config_allowed_keys = {
            "name",
            "spiffeId",
            "kernelUrl",
            "kernelSpiffeId",
            "intervalSeconds",
            "bindings",
            "readBindings",
            "startCapabilities",
            "projectCapabilities",
            "viewSource",
            "viewObjectTypes",
            "schedulesFile",
            "schedules",
        }
        self.assertLessEqual(set(full_cfg.keys()), runtime_config_allowed_keys)
        self.assertNotIn("adapters", full_cfg)
        self.assertEqual(full_cfg["bindings"], ["a-inbound", "z-inbound"])
        self.assertEqual(full_cfg["readBindings"], ["a-read", "z-read"])
        self.assertEqual(full_cfg["startCapabilities"], ["cap-a", "cap-z"])
        self.assertEqual(full_cfg["projectCapabilities"], ["proj-a", "proj-z"])
        self.assertEqual(full_cfg["viewSource"], "kernel")
        self.assertEqual(full_cfg["viewObjectTypes"], ["ex:Asset", "ex:Contract"])
        self.assertEqual(full_cfg["schedulesFile"], "/etc/scheduler/schedules.json")

        # Pure kernel-view scheduler without legacy adapters[] renders cleanly and omits adapter egress rules.
        no_adapters_vals = copy.deepcopy(full_vals)
        del no_adapters_vals["scheduler"]["adapters"]
        no_adapters_docs = self._helm_render(scheduler_chart, "ci-ticker-no-adapters", [no_adapters_vals])
        no_adapters_keys = {(d["kind"], d["metadata"]["name"]): d for d in no_adapters_docs}
        no_adapters_cfg = json.loads(no_adapters_keys[("ConfigMap", "scheduler-config")]["data"]["config.json"])
        self.assertNotIn("adapters", no_adapters_cfg)
        self.assertEqual(no_adapters_cfg["viewSource"], "kernel")
        self.assertEqual(no_adapters_cfg["viewObjectTypes"], ["ex:Asset", "ex:Contract"])

        # Negative checks for malformed / duplicate / oversized viewObjectTypes in charts/scheduler.
        for bad_vot_label, bad_vot in (
            ("missing-colon", ["Contract"]),
            ("invalid-char", ["ex:Bad Type"]),
            ("duplicate", ["ex:Asset", "ex:Asset"]),
            ("too-many", [f"ex:T{i:02d}" for i in range(17)]),
            ("too-long", ["ex:" + ("A" * 94)]),
            ("non-string", [123]),
        ):
            with self.subTest(bad_view_object_types=bad_vot_label):
                bad_vals = copy.deepcopy(full_vals)
                bad_vals["scheduler"]["viewObjectTypes"] = bad_vot
                with self.assertRaises(AssertionError, msg=f"charts/scheduler admitted {bad_vot_label}"):
                    self._helm_render(scheduler_chart, "ci-ticker-bad-vot", [bad_vals], ["--skip-schema-validation"])

        spiffe_id = f"spiffe://{td}/scheduler/ci-ticker"
        self.assertEqual(
            json.loads(full_cm["installation-calls.json"]),
            [
                {"subject": spiffe_id, "call": "inbound", "capability": "", "object_type": "a-inbound"},
                {"subject": spiffe_id, "call": "inbound", "capability": "", "object_type": "z-inbound"},
                {"subject": spiffe_id, "call": "project", "capability": "proj-a", "object_type": ""},
                {"subject": spiffe_id, "call": "project", "capability": "proj-z", "object_type": ""},
                {"subject": spiffe_id, "call": "view", "capability": "", "object_type": "ex:Asset"},
                {"subject": spiffe_id, "call": "view", "capability": "", "object_type": "ex:Contract"},
            ],
        )

        # Deployment env, secretKeyRef confinement, projected ConfigMap-only volume, CA volume, and zero initContainer secret leak.
        full_dep = full_keys[("Deployment", "scheduler")]
        pod_spec = full_dep["spec"]["template"]["spec"]
        for init_c in pod_spec["initContainers"]:
            self.assertNotIn("env", init_c)
        ctr = pod_spec["containers"][0]
        env_by_name = {e["name"]: e for e in ctr["env"]}
        self.assertEqual(env_by_name["SCHEDULER_SCHEDULES_FILE"]["value"], "/etc/scheduler/schedules.json")
        self.assertEqual(env_by_name["PGSSLMODE"]["value"], "verify-full")
        self.assertEqual(env_by_name["PGSSLROOTCERT"]["value"], "/etc/scheduler-db-ca/ca.crt")
        self.assertNotIn("value", env_by_name["SCHEDULER_PG_DSN"])
        self.assertEqual(
            env_by_name["SCHEDULER_PG_DSN"]["valueFrom"]["secretKeyRef"],
            {"name": "ci-ticker-pg-db", "key": "dsn", "optional": False},
        )
        vols = {v["name"]: v for v in pod_spec["volumes"]}
        self.assertEqual(
            vols["scheduler-config"]["projected"]["sources"],
            [
                {"configMap": {"name": "scheduler-config"}},
                {
                    "configMap": {
                        "name": "ci-schedules-bundle",
                        "items": [{"key": "schedules.json", "path": "schedules.json"}],
                    }
                },
            ],
        )
        self.assertEqual(vols["scheduler-db-ca"], {"name": "scheduler-db-ca", "configMap": {"name": "ci-ticker-pg-ca"}})
        mounts = {m["name"]: m for m in ctr["volumeMounts"]}
        self.assertEqual(mounts["scheduler-config"]["mountPath"], "/etc/scheduler")
        self.assertEqual(mounts["scheduler-db-ca"]["mountPath"], "/etc/scheduler-db-ca")
        self.assertTrue(mounts["scheduler-db-ca"]["readOnly"])

        # ResourceQuota reflects +1 schedules CM, +1 CA CM, +1 PG Secret.
        full_rq = full_keys[("ResourceQuota", "scheduler-quota")]["spec"]["hard"]
        self.assertEqual(full_rq["configmaps"], "6")
        self.assertEqual(full_rq["secrets"], "1")
        self.assertEqual(full_rq["services"], "0")

        # NetworkPolicy + CiliumNetworkPolicy: default-deny-all preserved, zero ingress, scoped external PG CIDRs + exact DNS.
        self.assertIn(("NetworkPolicy", "default-deny-all"), full_keys)
        np_eg = full_keys[("NetworkPolicy", "allow-scheduler-egress")]
        self.assertEqual(np_eg["spec"]["policyTypes"], ["Egress"])
        self.assertNotIn("ingress", np_eg["spec"])
        cidr_rules = [r for r in np_eg["spec"]["egress"] if any("ipBlock" in t for t in r["to"])]
        self.assertEqual(len(cidr_rules), 1)
        self.assertEqual([t["ipBlock"]["cidr"] for t in cidr_rules[0]["to"]], ["10.42.0.0/24", "10.42.1.0/24"])
        self.assertEqual(cidr_rules[0]["ports"], [{"protocol": "TCP", "port": 5432}])

        cnp = full_keys[("CiliumNetworkPolicy", "allow-scheduler-egress")]
        cnp_cidr_rules = [r for r in cnp["spec"]["egress"] if "toCIDR" in r]
        self.assertEqual(len(cnp_cidr_rules), 1)
        self.assertEqual(cnp_cidr_rules[0]["toCIDR"], ["10.42.0.0/24", "10.42.1.0/24"])
        self.assertEqual(cnp_cidr_rules[0]["toPorts"], [{"ports": [{"port": "5432", "protocol": "TCP"}]}])
        dns_rule = next(r for r in cnp["spec"]["egress"] if "rules" in r["toPorts"][0])
        dns_names = {entry["matchName"] for entry in dns_rule["toPorts"][0]["rules"]["dns"]}
        self.assertIn("scheduler-pg.internal.example.invalid", dns_names)
        self.assertFalse(any("*" in n for n in dns_names))
        for pol in (np_eg, cnp):
            pol_yaml = yaml.safe_dump(pol)
            self.assertNotIn("model-gateway", pol_yaml)
            self.assertNotIn("stream-", pol_yaml)

        # 3. Inline schedulesBundleJson + in-cluster Kubernetes Service PG target without caConfigMap.
        inline_vals = copy.deepcopy(base_vals)
        inline_vals["scheduler"]["schedulesBundleJson"] = '{"schema":"nexus-bound-schedules/v1","schedules":[]}'
        inline_vals["scheduler"]["database"] = {
            "secret": {"name": "ci-ticker-pg-db", "key": "dsn"},
            "target": {
                "service": "ops-db/scheduler-pg",
                "port": 5432,
                "podSelector": {"app.kubernetes.io/name": "scheduler-pg"},
            },
        }
        inline_docs = self._helm_render(scheduler_chart, "ci-ticker-inline", [inline_vals])
        inline_keys = {(d["kind"], d["metadata"]["name"]): d for d in inline_docs}
        inline_cm = inline_keys[("ConfigMap", "scheduler-config")]["data"]
        self.assertEqual(inline_cm["schedules.json"], '{"schema":"nexus-bound-schedules/v1","schedules":[]}')
        self.assertEqual(json.loads(inline_cm["config.json"])["schedulesFile"], "/etc/scheduler/schedules.json")
        inline_dep = inline_keys[("Deployment", "scheduler")]
        inline_env = {e["name"]: e for e in inline_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(inline_env["SCHEDULER_SCHEDULES_FILE"]["value"], "/etc/scheduler/schedules.json")
        self.assertNotIn("PGSSLROOTCERT", inline_env)
        inline_vols = {v["name"]: v for v in inline_dep["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("configMap", inline_vols["scheduler-config"])
        self.assertNotIn("scheduler-db-ca", inline_vols)
        inline_rq = inline_keys[("ResourceQuota", "scheduler-quota")]["spec"]["hard"]
        self.assertEqual(inline_rq["configmaps"], "4")
        self.assertEqual(inline_rq["secrets"], "1")
        # Mutating inline schedulesBundleJson MUST roll checksum/config.
        inline_vals2 = copy.deepcopy(inline_vals)
        inline_vals2["scheduler"]["schedulesBundleJson"] = '{"schema":"nexus-bound-schedules/v1","schedules":[{"id":"s1"}]}'
        inline_docs2 = self._helm_render(scheduler_chart, "ci-ticker-inline", [inline_vals2])
        inline_dep2 = {(d["kind"], d["metadata"]["name"]): d for d in inline_docs2}[("Deployment", "scheduler")]
        self.assertNotEqual(
            inline_dep["spec"]["template"]["metadata"]["annotations"]["checksum/config"],
            inline_dep2["spec"]["template"]["metadata"]["annotations"]["checksum/config"],
        )
        # In-cluster PG egress in NetworkPolicy + CiliumNetworkPolicy + exact DNS.
        incl_np = inline_keys[("NetworkPolicy", "allow-scheduler-egress")]
        self.assertTrue(
            any(
                r["to"][0].get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "ops-db"
                and r["to"][0].get("podSelector", {}).get("matchLabels") == {"app.kubernetes.io/name": "scheduler-pg"}
                and r["ports"] == [{"protocol": "TCP", "port": 5432}]
                for r in incl_np["spec"]["egress"]
            )
        )
        incl_cnp = inline_keys[("CiliumNetworkPolicy", "allow-scheduler-egress")]
        self.assertTrue(
            any(
                "toEndpoints" in r
                and r["toEndpoints"][0]["matchLabels"].get("k8s:io.kubernetes.pod.namespace") == "ops-db"
                and r["toEndpoints"][0]["matchLabels"].get("k8s:app.kubernetes.io/name") == "scheduler-pg"
                and r["toPorts"] == [{"ports": [{"port": "5432", "protocol": "TCP"}]}]
                for r in incl_cnp["spec"]["egress"]
            )
        )
        incl_dns = next(r for r in incl_cnp["spec"]["egress"] if "rules" in r["toPorts"][0])
        incl_dns_names = {entry["matchName"] for entry in incl_dns["toPorts"][0]["rules"]["dns"]}
        self.assertIn("scheduler-pg.ops-db.svc.cluster.local", incl_dns_names)

        # 4. Disabled lifecycle revokes PG egress, ClusterSPIFFEID, and ConfigMaps while retaining default-deny-all.
        dis_vals = copy.deepcopy(full_vals)
        dis_vals["scheduler"]["lifecycle"] = "disabled"
        dis_docs = self._helm_render(scheduler_chart, "ci-ticker-dis", [dis_vals])
        dis_keys = {(d["kind"], d["metadata"]["name"]): d for d in dis_docs}
        self.assertEqual(dis_keys[("Deployment", "scheduler")]["spec"]["replicas"], 0)
        self.assertIn(("NetworkPolicy", "default-deny-all"), dis_keys)
        self.assertNotIn(("NetworkPolicy", "allow-scheduler-egress"), dis_keys)
        self.assertNotIn(("CiliumNetworkPolicy", "allow-scheduler-egress"), dis_keys)
        self.assertNotIn(("ConfigMap", "scheduler-config"), dis_keys)

        # 5. Fail-closed negative cases in charts/scheduler (even under --skip-schema-validation).
        gw_ns = inst["core"]["gateway"]["service"].split("/")[0]
        kernel_ns = inst["core"]["kernel"]["service"].split("/")[0]
        tel_ns = inst["core"]["telemetry"]["service"].split("/")[0]
        spire_ns = inst["core"]["spiffeTrustBundleConfigMap"].split("/")[0]
        entry_gw_ns = inst["entry"]["gateway"].split("/")[0]
        entry_dp_ns = inst["entry"]["dataPlaneNamespace"]
        ctrl_ns = inst["controller"]["namespace"]
        deliv_ns = inst["delivery"]["namespace"]
        inline_with_platform = copy.deepcopy(inline_vals)
        inline_with_platform["installation"]["host"]["dns"]["namespace"] = "dns-system"
        inline_with_platform["installation"]["core"]["adapters"] = {
            "credentialGateway": {"service": "cred-gw/credential-gateway"}
        }
        for neg_label, base_src, mut in (
            ("both-bundle-sources", full_vals, lambda d: d["scheduler"].__setitem__("schedulesBundleJson", '{"schedules":[]}')),
            ("invalid-bundle-json", inline_vals, lambda d: d["scheduler"].__setitem__("schedulesBundleJson", "{not-json")),
            ("non-object-bundle-json", inline_vals, lambda d: d["scheduler"].__setitem__("schedulesBundleJson", "[]")),
            ("private-key-in-bundle", inline_vals, lambda d: d["scheduler"].__setitem__("schedulesBundleJson", '{"k":"-----BEGIN ' + 'PRIVATE KEY-----"}')),
            ("reserved-bundle-cm", full_vals, lambda d: d["scheduler"]["schedulesBundleConfigMap"].__setitem__("name", "scheduler-config")),
            ("cm-name-collision", full_vals, lambda d: d["scheduler"]["database"]["caConfigMap"].__setitem__("name", "ci-schedules-bundle")),
            ("db-secret-bad-suffix", full_vals, lambda d: d["scheduler"]["database"]["secret"].__setitem__("name", "bad-secret")),
            ("db-plaintext-password", full_vals, lambda d: d["scheduler"]["database"].__setitem__("password", "nope")),
            ("db-non-canonical-cidr", full_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("cidrs", ["10.42.0.1/24"])),
            ("db-public-cidr", full_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("cidrs", ["8.8.8.0/24"])),
            ("db-stream-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "stream-alpha/pg")),
            ("db-kernel-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{kernel_ns}/pg")),
            ("db-gateway-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{gw_ns}/pg")),
            ("db-telemetry-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{tel_ns}/pg")),
            ("db-spire-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{spire_ns}/spire-server")),
            ("db-entry-gw-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{entry_gw_ns}/pg")),
            ("db-entry-dp-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{entry_dp_ns}/pg")),
            ("db-dns-ns", inline_with_platform, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "dns-system/coredns")),
            ("db-cred-gw-ns", inline_with_platform, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", "cred-gw/credential-gateway")),
            ("db-controller-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{ctrl_ns}/pg")),
            ("db-delivery-ns", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("service", f"{deliv_ns}/pg")),
            ("db-reserved-sel-key", inline_vals, lambda d: d["scheduler"]["database"]["target"].__setitem__("podSelector", {"io.kubernetes.pod.namespace": "ops-db"})),
            ("read-bindings-dup", full_vals, lambda d: d["scheduler"].__setitem__("readBindings", ["a-read", "a-read"])),
            ("project-caps-dup", full_vals, lambda d: d["scheduler"].__setitem__("projectCapabilities", ["proj-a", "proj-a"])),
        ):
            with self.subTest(bad_sched_runtime=neg_label):
                bad = copy.deepcopy(base_src)
                mut(bad)
                with self.assertRaises(AssertionError, msg=f"charts/scheduler unexpectedly admitted {neg_label}"):
                    self._helm_render(scheduler_chart, f"bad-{neg_label}", [bad], ["--skip-schema-validation"])

        # 6. End-to-end charts/installation overlay + ApplicationSet/workspace-schedulers -> charts/scheduler
        #    -> workspace-admission-scheduler-pods VAP!
        inst_sched = copy.deepcopy(inst_doc)
        inst_sched["installation"]["core"]["adapters"] = {
            "adapterChart": f"oci://{reg_host}/charts/adapter:0.1.0@sha256:" + "1" * 64,
            "spiffeHelperImage": f"{reg_host}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "declared": [
                {"name": "a-adapter", "port": 8443},
                {"name": "z-adapter", "port": 8444},
            ],
            "nodeSelector": core_sel,
        }
        inst_sched["installation"]["core"]["schedulerRuntime"] = {
            "schedulerChart": f"oci://{reg_host}/charts/scheduler:0.1.0@sha256:" + "3" * 64,
            "spiffeHelperImage": f"{reg_host}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "nodeSelector": core_sel,
        }
        inst_sched["installation"]["core"]["schedulers"] = [
            {
                "name": "ci-ticker",
                "lifecycle": "active",
                "bindings": ["z-inbound", "a-inbound"],
                "readBindings": ["z-read", "a-read"],
                "startCapabilities": ["cap-z", "cap-a"],
                "projectCapabilities": ["proj-z", "proj-a"],
                "viewObjectTypes": ["ex:Contract", "ex:Asset"],
                "adapters": [
                    {"name": "z-adapter", "port": 8444},
                    {"name": "a-adapter", "port": 8443},
                ],
            },
            {
                "name": "dormant-ticker",
                "lifecycle": "disabled",
                "bindings": ["dormant-b"],
                "readBindings": ["dormant-rb"],
                "startCapabilities": ["cap-a"],
                "projectCapabilities": ["proj-a"],
                "viewObjectTypes": ["ex:Dormant"],
                "adapters": [{"name": "a-adapter", "port": 8443}],
            },
        ]
        inst_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "nw-sched-wiring",
            [inst_sched],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        inst_keys = {(d["kind"], d["metadata"]["name"]): d for d in inst_docs}
        overlay = json.loads(inst_keys[("ConfigMap", "workspace-scheduler-kernel-overlay")]["data"]["kernel-values-overlay.json"])
        self.assertEqual(overlay["installationCalls"], json.loads(full_cm["installation-calls.json"]))
        self.assertEqual(overlay["installationAuthority"], json.loads(full_cm["installation-authority.json"]))

        # Execute workspace-schedulers templatePatch -> charts/scheduler -> real VAP CEL evaluation!
        _argocd_spec = importlib.util.spec_from_file_location("nexus_wiring_argocd", REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py")
        assert _argocd_spec is not None and _argocd_spec.loader is not None
        _argocd_mod = importlib.util.module_from_spec(_argocd_spec)
        _argocd_spec.loader.exec_module(_argocd_mod)
        sched_patch = inst_keys[("ApplicationSet", "workspace-schedulers")]["spec"]["templatePatch"]
        for _m in _argocd_mod.GO_TEMPLATE_ACTION_RE.finditer(sched_patch):
            _stripped = _argocd_mod.GO_TEMPLATE_STRING_RE.sub('""', _m.group(1))
            for _im in _argocd_mod.GO_TEMPLATE_IDENT_RE.finditer(_stripped):
                self.assertIn(_im.group(1), _argocd_mod.ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS)
        patch_ctx = {
            "installation": inst_sched["installation"],
            "scheduler": {
                "name": "ci-ticker",
                "image": f"{reg_host}/scheduler-runner:1.0.0@sha256:" + "a" * 64,
                "replicas": 2,
                "schedulesBundleConfigMap": {"name": "ci-schedules-bundle", "key": "schedules.json"},
                "database": {
                    "secret": {"name": "ci-ticker-pg-db", "key": "dsn"},
                    "caConfigMap": {"name": "ci-ticker-pg-ca", "key": "ca.crt"},
                    "target": {
                        "host": "scheduler-pg.internal.example.invalid",
                        "port": 5432,
                        "cidrs": ["10.42.0.0/24"],
                    },
                },
                "resources": {
                    "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                    "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"},
                },
            },
            "schedulerFile": {
                "path": {
                    "filename": "scheduler.yaml",
                    "basename": "ci-ticker",
                    "path": "schedulers/ci-ticker",
                }
            },
        }
        rendered_patch = yaml.safe_load(_argocd_mod.evaluate_go_template_via_helm(sched_patch, patch_ctx))
        rendered_vals_obj = rendered_patch["spec"]["sources"][0]["helm"]["valuesObject"]
        self.assertEqual(rendered_vals_obj["installation"]["entry"]["gateway"], inst["entry"]["gateway"])
        self.assertEqual(rendered_vals_obj["installation"]["core"]["telemetry"]["service"], inst["core"]["telemetry"]["service"])
        self.assertEqual(
            rendered_vals_obj["installation"]["core"]["spiffeTrustBundleConfigMap"],
            inst["core"]["spiffeTrustBundleConfigMap"],
        )
        # End-to-end ApplicationSet -> charts/scheduler MUST reject targeting SPIRE/telemetry/entry.gateway namespaces!
        bad_spire_vals_obj = copy.deepcopy(rendered_vals_obj)
        bad_spire_vals_obj["scheduler"]["database"]["target"] = {
            "service": f"{spire_ns}/spire-server",
            "port": 8081,
            "podSelector": {"app": "spire-server"},
        }
        with self.assertRaises(AssertionError, msg="ApplicationSet -> charts/scheduler unexpectedly admitted SPIRE namespace PG target"):
            self._helm_render(scheduler_chart, "ci-ticker-bad-spire", [bad_spire_vals_obj], ["--skip-schema-validation"])
        e2e_docs = self._helm_render(
            scheduler_chart,
            "ci-ticker",
            [rendered_vals_obj],
        )
        e2e_keys = {(d["kind"], d["metadata"]["name"]): d for d in e2e_docs}
        self.assertEqual(
            json.loads(e2e_keys[("ConfigMap", "scheduler-config")]["data"]["installation-calls.json"]),
            overlay["installationCalls"],
        )

        # Feed the real rendered Deployment pod template and Namespace through workspace-admission-scheduler-pods VAP!
        _pol_spec = importlib.util.spec_from_file_location("nexus_wiring_pol", REPO_ROOT / "charts" / "tests" / "test_installation_policies.py")
        assert _pol_spec is not None and _pol_spec.loader is not None
        _pol_mod = importlib.util.module_from_spec(_pol_spec)
        sys.modules[_pol_spec.name] = _pol_mod
        _pol_spec.loader.exec_module(_pol_mod)
        policies, bindings = _pol_mod.split_policies_and_bindings(inst_docs)
        rendered_ns = e2e_keys[("Namespace", "scheduler-ci-ticker")]
        rendered_dep = e2e_keys[("Deployment", "scheduler")]
        rendered_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "scheduler-0",
                "namespace": "scheduler-ci-ticker",
                "labels": rendered_dep["spec"]["template"]["metadata"]["labels"],
            },
            "spec": rendered_dep["spec"]["template"]["spec"],
        }
        self.assertEqual(
            _pol_mod.evaluate_admission(policies, bindings, resource="namespaces", operation="CREATE", obj=rendered_ns, namespace_obj=rendered_ns),
            [],
        )
        self.assertEqual(
            _pol_mod.evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=rendered_pod, namespace_obj=rendered_ns),
            [],
        )

        # templatePatch fail-closed negative checks: unknown scheduler.yaml key (including viewObjectTypes,
        # which belongs exclusively in installation.core.schedulers[] under W6) and null fields.
        for bad_tp_label, mut_ctx, expected_err in (
            ("unknown-scheduler-key", lambda c: c["scheduler"].__setitem__("rogue", 1), "unexpected key scheduler.rogue"),
            (
                "scheduler-yaml-view-object-types-forbidden",
                lambda c: (
                    c["installation"]["core"]["schedulers"][0].pop("viewObjectTypes", None),
                    c["scheduler"].__setitem__("viewObjectTypes", ["ex:Asset"]),
                ),
                "unexpected key scheduler.viewObjectTypes",
            ),
            ("null-database", lambda c: c["scheduler"].__setitem__("database", None), "scheduler.database must be a non-null mapping when present"),
            ("null-schedules-cm", lambda c: c["scheduler"].__setitem__("schedulesBundleConfigMap", None), "scheduler.schedulesBundleConfigMap must be a non-null mapping when present"),
            ("null-read-bindings", lambda c: c["installation"]["core"]["schedulers"][0].__setitem__("readBindings", None), "installation.core.schedulers\\[\\]\\.readBindings must be a list when present"),
            ("null-project-caps", lambda c: c["installation"]["core"]["schedulers"][0].__setitem__("projectCapabilities", None), "installation.core.schedulers\\[\\]\\.projectCapabilities must be a list when present"),
            ("null-inst-view-object-types", lambda c: c["installation"]["core"]["schedulers"][0].__setitem__("viewObjectTypes", None), "installation.core.schedulers\\[\\]\\.viewObjectTypes must be a list when present"),
        ):
            with self.subTest(bad_sched_template_patch=bad_tp_label):
                bad_ctx = copy.deepcopy(patch_ctx)
                mut_ctx(bad_ctx)
                with self.assertRaisesRegex(
                    RuntimeError,
                    expected_err,
                    msg=f"workspace-schedulers templatePatch admitted {bad_tp_label}",
                ):
                    _argocd_mod.evaluate_go_template_via_helm(sched_patch, bad_ctx)

        # Worst-case 32 schedulers x (16 bindings + 16 projectCapabilities + 16 startCapabilities + 16 viewObjectTypes) <= 512 KiB.
        max_proj_inst = copy.deepcopy(inst_sched)
        max_proj_inst["installation"]["core"]["schedulers"] = [
            {
                "name": f"s{i:02d}-" + ("a" * 41),
                "lifecycle": "active",
                "bindings": [f"b{j:02d}-" + ("b" * 59) for j in range(16)],
                "readBindings": [f"r{j:02d}-" + ("r" * 59) for j in range(16)],
                "startCapabilities": [f"c{j:02d}-" + ("c" * 59) for j in range(16)],
                "projectCapabilities": [f"p{j:02d}-" + ("p" * 59) for j in range(16)],
                "viewObjectTypes": [f"ex:T{j:02d}" + ("v" * 89) for j in range(16)],
                "adapters": [{"name": "a-adapter", "port": 8443}],
            }
            for i in range(32)
        ]
        max_proj_docs = self._helm_render(
            REPO_ROOT / "charts" / "installation",
            "inst-sched-max-proj",
            [max_proj_inst],
            [
                "--set", "controller.image.digest=sha256:" + "1" * 64,
                "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
            ],
        )
        max_proj_cm = {(d["kind"], d["metadata"]["name"]): d for d in max_proj_docs}[
            ("ConfigMap", "workspace-scheduler-kernel-overlay")
        ]
        self.assertLessEqual(len(max_proj_cm["data"]["kernel-values-overlay.json"].encode("utf-8")), 524288)

    def test_core_host_services_boundary_networkpolicies_and_fail_closed(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        sa_inst = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
        ab_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "abrechnung.yaml").read_text(encoding="utf-8"))
        vs_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        sa_stream = yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml").read_text(encoding="utf-8"))

        # 1. Omitted and empty hostServices render zero allow-workload-to-host-services policies (zero drift).
        base_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-base", [nw_inst, ab_stream])
        self.assertEqual(
            [d for d in base_docs if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]],
            [],
        )
        empty_inst = copy.deepcopy(nw_inst)
        empty_inst["installation"]["core"]["hostServices"] = []
        empty_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-empty", [empty_inst, ab_stream])
        self.assertEqual(base_docs, empty_docs)

        # 2. Single scoped entry renders exact NetworkPolicy/allow-workload-to-host-services-<workloadNamespace>
        #    (always suffixed so adding another group never causes rename churn, L1).
        scoped_inst = copy.deepcopy(nw_inst)
        scoped_entry = {
            "alias": "catalog-api",
            "service": "platform-mod/catalog-svc",
            "port": 8443,
            "podLabels": {"app.kubernetes.io/name": "catalog-svc"},
            "streams": ["abrechnung"],
            "workloadNamespace": "apps",
            "audience": "mod-catalog-api",
        }
        scoped_inst["installation"]["core"]["hostServices"] = [scoped_entry]
        scoped_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-scoped", [scoped_inst, ab_stream])
        hs_nps = [d for d in scoped_docs if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]]
        self.assertEqual([d["metadata"]["name"] for d in hs_nps], ["allow-workload-to-host-services-apps"])
        self.assertEqual(
            hs_nps[0]["spec"]["podSelector"],
            {"matchLabels": {"vcluster.loft.sh/managed-by": "vc-abrechnung", "vcluster.loft.sh/namespace": "apps"}},
        )
        self.assertEqual(
            hs_nps[0]["spec"]["egress"],
            [
                {
                    "to": [
                        {
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "platform-mod"}},
                            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "catalog-svc"}},
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                }
            ],
        )

        # 3. Non-matching Stream (via `streams` filter), `usesKernel: false` Stream, and `pushBroker` Stream emit zero host-services NP.
        other_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-other", [scoped_inst, vs_stream])
        self.assertEqual(
            [d for d in other_docs if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]],
            [],
        )
        no_kern_stream = copy.deepcopy(ab_stream)
        no_kern_stream["stream"]["usesKernel"] = False
        unscoped_inst = copy.deepcopy(nw_inst)
        unscoped_inst["installation"]["core"]["hostServices"] = [
            {
                "alias": "shared-helper",
                "service": "platform-mod/helper-svc",
                "port": 9443,
                "podLabels": {"app": "helper"},
            }
        ]
        no_kern_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-nokern", [unscoped_inst, no_kern_stream])
        self.assertEqual(
            [d for d in no_kern_docs if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]],
            [],
        )

        # 4. Multiple distinct workloadNamespace groups split policies cleanly so no namespace bleeds egress.
        multi_inst = copy.deepcopy(nw_inst)
        multi_inst["installation"]["core"]["hostServices"] = [
            scoped_entry,
            {
                "alias": "shared-helper",
                "service": "platform-mod/helper-svc",
                "port": 9443,
                "podLabels": {"app": "helper"},
            },
        ]
        multi_docs = self._helm_render(REPO_ROOT / "charts" / "boundary", "bd-hs-multi", [multi_inst, ab_stream])
        multi_nps = {
            d["metadata"]["name"]: d
            for d in multi_docs
            if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]
        }
        self.assertEqual(set(multi_nps.keys()), {"allow-workload-to-host-services", "allow-workload-to-host-services-apps"})
        self.assertEqual(
            multi_nps["allow-workload-to-host-services"]["spec"]["podSelector"],
            {"matchLabels": {"vcluster.loft.sh/managed-by": "vc-abrechnung"}},
        )
        self.assertEqual(
            multi_nps["allow-workload-to-host-services-apps"]["spec"]["podSelector"],
            {"matchLabels": {"vcluster.loft.sh/managed-by": "vc-abrechnung", "vcluster.loft.sh/namespace": "apps"}},
        )

        # 5. M3: Top-level `hostServices` values override is unconditionally forbidden (boundary reads
        #    exclusively from `installation.core.hostServices`).
        for bad_top_label, base_inst_doc, base_stream_doc in (
            ("with-core-matching", scoped_inst, ab_stream),
            ("with-core-undeclared", nw_inst, ab_stream),
            ("standalone", sa_inst, sa_stream),
        ):
            with self.subTest(forbidden_top_level_hostServices=bad_top_label):
                with self.assertRaises(AssertionError):
                    self._helm_render(
                        REPO_ROOT / "charts" / "boundary",
                        f"bd-hs-top-{bad_top_label}",
                        [base_inst_doc, base_stream_doc, {"hostServices": [scoped_entry]}],
                    )

        # 6. Fail-closed invalid hostServices cases (including real nordwerk core/identity/trust/entry namespaces, C1/H1/L4/L5).
        nw_with_app = copy.deepcopy(nw_inst)
        nw_with_app["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        for bad_label, base_doc, bad_hs in (
            ("reserved-alias-kernel", nw_inst, [{**scoped_entry, "alias": "kernel"}]),
            ("service-leading-digit", nw_inst, [{**scoped_entry, "service": "platform-mod/1catalog"}]),
            ("reserved-ns-default", nw_inst, [{**scoped_entry, "service": "default/kubernetes"}]),
            ("reserved-ns-kube-system", nw_inst, [{**scoped_entry, "service": "kube-system/kube-dns"}]),
            ("reserved-ns-kube-public", nw_inst, [{**scoped_entry, "service": "kube-public/svc"}]),
            ("reserved-ns-stream", nw_inst, [{**scoped_entry, "service": "stream-alpha/svc"}]),
            ("reserved-ns-adapter", nw_inst, [{**scoped_entry, "service": "adapter-erp/proxy"}]),
            ("reserved-ns-scheduler", nw_inst, [{**scoped_entry, "service": "scheduler-main/worker"}]),
            ("nordwerk-identity-ns", nw_inst, [{**scoped_entry, "service": "id-sys/idp-http"}]),
            ("nordwerk-kernel-ns", nw_inst, [{**scoped_entry, "service": "kern-sys/kernel-api"}]),
            ("nordwerk-trust-ns", nw_inst, [{**scoped_entry, "service": "trust-root/spire-server"}]),
            ("nordwerk-gateway-ns", nw_inst, [{**scoped_entry, "service": "edge-gw/other-svc"}]),
            ("nordwerk-telemetry-ns", nw_inst, [{**scoped_entry, "service": "obs-sys/otel"}]),
            ("nordwerk-entry-ns", nw_inst, [{**scoped_entry, "service": "edge-entry/gw"}]),
            ("reserved-ns-controller", nw_inst, [{**scoped_entry, "service": f"{nw_inst['installation']['controller']['namespace']}/webhook"}]),
            ("empty-podLabels", nw_inst, [{**scoped_entry, "podLabels": {}}]),
            ("audience-stream-prefix", nw_inst, [{**scoped_entry, "audience": "stream-abrechnung"}]),
            ("audience-forgejo", nw_inst, [{**scoped_entry, "audience": "forgejo"}]),
            ("audience-kc-realm-management", nw_inst, [{**scoped_entry, "audience": "realm-management"}]),
            ("audience-kernel-collision", nw_inst, [{**scoped_entry, "audience": nw_inst["installation"]["core"]["kernelAudience"]}]),
            ("audience-mcp-uri-undeclared-stream", nw_with_app, [{**scoped_entry, "audience": "https://ledger-mcp.apps.nordwerk.example.org/mcp"}]),
            ("reach-alias-collision", nw_inst, [{**scoped_entry, "alias": "lagerplanung-lager-api"}]),
        ):
            with self.subTest(bad_boundary_hs=bad_label):
                bad_inst = copy.deepcopy(base_doc)
                bad_inst["installation"]["core"]["hostServices"] = bad_hs
                with self.assertRaises(AssertionError, msg=f"boundary admitted invalid hostServices case {bad_label}"):
                    self._helm_render(REPO_ROOT / "charts" / "boundary", f"bd-hs-bad-{bad_label}", [bad_inst, ab_stream])


def _cpu_milli(qty: str) -> int:
    return int(qty[:-1]) if qty.endswith("m") else round(float(qty) * 1000)


if __name__ == "__main__":
    unittest.main()
