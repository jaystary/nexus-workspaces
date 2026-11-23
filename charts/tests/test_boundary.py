#!/usr/bin/env python3
# Feature: WS1c
"""Offline Helm render tests for charts/boundary and charts/vcluster-values (W1, W3, W7, W20, W21, W23, W24, W32, W37)."""

from __future__ import annotations

import copy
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


def _is_w21_forbidden_key(key: str) -> bool:
    if key.lower() == "modeltokensperday":
        return True
    tokens = {tok.lower() for tok in CAMEL_SPLIT_RE.split(key) if tok}
    return bool(tokens & W21_FORBIDDEN_TOKENS)
SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
COREDNS_FORWARD_RE = re.compile(r"(?m)^\s*(?:forward|proxy)\b|/etc/resolv\.conf")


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
) -> str:
    cmd = ["helm", "template", release_name, str(chart_dir)]
    for vf in value_files or []:
        cmd.extend(["-f", str(vf)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(
            f"helm template failed (rc={proc.returncode}) for {' '.join(cmd)}:\n{proc.stderr}"
        )
    return proc.stdout


def render_boundary(
    inst_path: Path | None = None,
    stream_path: Path | None = None,
    release_name: str = "pre-ci-check",
) -> tuple[str, list[dict[str, Any]]]:
    files = [p for p in (inst_path, stream_path) if p is not None]
    raw = _helm_template(BOUNDARY_CHART, release_name, files)
    docs = [d for d in yaml.safe_load_all(raw) if d is not None]
    return raw, docs


def render_vcluster_values(
    inst_path: Path | None = None,
    stream_path: Path | None = None,
    release_name: str = "pre-ci-check",
) -> tuple[str, dict[str, Any]]:
    files = [p for p in (inst_path, stream_path) if p is not None]
    raw = _helm_template(VCLUSTER_VALUES_CHART, release_name, files)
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


def _has_marker_does_not_exist(selector: dict[str, Any] | None) -> bool:
    if not isinstance(selector, dict):
        return False
    exprs = selector.get("matchExpressions", [])
    return any(
        isinstance(e, dict)
        and e.get("key") == "vcluster.loft.sh/managed-by"
        and e.get("operator") == "DoesNotExist"
        for e in exprs
    )


def _split_service(ref: str) -> tuple[str, str]:
    ns, svc = ref.split("/", 1)
    return ns, svc


def audit_boundary_manifests(
    docs: list[dict[str, Any]],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
) -> list[str]:
    """Audits rendered charts/boundary manifests against W1, W3, W8, W20, W21, W23, W37, and SPEC.md §§4.4-5.3."""
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    lifecycle = stream["lifecycle"]
    expected_replicas = 1 if lifecycle in ("active", "draining") else 0
    size = inst["sizes"][stream["size"]]
    ring = inst["rings"][str(stream["ring"])]
    identity_host = urlparse(inst["identity"]["issuer"]).hostname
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
            violations.append(f"W21_FORBIDDEN_KEY {kind}/{obj_name}: {hit}")

        key = (kind, obj_name, obj_ns)
        if key in seen_ids:
            violations.append(f"W1_DUPLICATE_OBJECT: {kind}/{obj_name} in {obj_ns}")
        seen_ids.add(key)
        by_kind_name[(kind, obj_name)] = doc

        sync_opts = (meta.get("annotations") or {}).get("argocd.argoproj.io/sync-options", "")
        if kind == "Namespace":
            if obj_name != ns:
                violations.append(f"W1_NAMESPACE_NAME: expected {ns!r}, found {obj_name!r}")
            if "Prune=false" not in sync_opts or "Delete=false" not in sync_opts:
                violations.append(f"W37_NAMESPACE_PRUNE_PROTECT: missing Prune=false,Delete=false on {obj_name}")
        else:
            if obj_ns != ns:
                violations.append(f"W1_OBJECT_NAMESPACE {kind}/{obj_name}: expected {ns!r}, found {obj_ns!r}")
            if "Prune=false" in str(sync_opts) or "Delete=false" in str(sync_opts):
                violations.append(f"W37_EXTRA_PRUNE_PROTECT {kind}/{obj_name}: only Namespace may carry Prune/Delete=false")

    # 1. Namespace checks.
    ns_docs = [d for d in docs if d.get("kind") == "Namespace"]
    if len(ns_docs) != 1:
        violations.append(f"W1_NAMESPACE_COUNT: expected 1 Namespace, found {len(ns_docs)}")
    else:
        ns_labels = ns_docs[0].get("metadata", {}).get("labels", {})
        expected_ns_labels = {
            f"{prefix}/stream": name,
            f"{prefix}/lifecycle": lifecycle,
            f"{prefix}/pool": stream["pool"],
            f"{prefix}/runtime": stream["runtime"],
            f"{prefix}/uses-kernel": str(stream["usesKernel"]).lower(),
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/warn": "restricted",
        }
        for lk, lv in expected_ns_labels.items():
            if ns_labels.get(lk) != lv:
                violations.append(f"W1_NAMESPACE_LABEL {lk}: expected {lv!r}, found {ns_labels.get(lk)!r}")

    # 2. W23: Three ResourceQuotas + one LimitRange.
    rq_docs = [d for d in docs if d.get("kind") == "ResourceQuota"]
    if len(rq_docs) != 3:
        violations.append(f"W23_QUOTA_COUNT: expected 3 ResourceQuotas, found {len(rq_docs)}")

    cp_rq = by_kind_name.get(("ResourceQuota", "control-plane-quota"))
    wl_rq = by_kind_name.get(("ResourceQuota", "workload-quota"))
    st_rq = by_kind_name.get(("ResourceQuota", "storage-objects-quota"))
    if cp_rq is None:
        violations.append("W23_MISSING_CP_QUOTA: control-plane-quota missing")
    else:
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

    if wl_rq is None:
        violations.append("W23_MISSING_WL_QUOTA: workload-quota missing")
    else:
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

    if st_rq is None:
        violations.append("W23_MISSING_STORAGE_QUOTA: storage-objects-quota missing")
    else:
        if "scopeSelector" in st_rq.get("spec", {}) or "scopes" in st_rq.get("spec", {}):
            violations.append("W23_STORAGE_QUOTA_SCOPED: storage-objects-quota must be unscoped")
        hard = st_rq.get("spec", {}).get("hard", {})
        exp_storage_bytes = _parse_byte_quantity(size["controlPlane"]["storage"]) + _parse_byte_quantity(
            size["workloads"]["storage"]
        )
        exp_eph_bytes = _parse_byte_quantity(size["controlPlane"]["ephemeralStorage"]) + _parse_byte_quantity(
            size["workloads"]["ephemeralStorage"]
        )
        if _parse_byte_quantity(str(hard.get("requests.storage", "0"))) != exp_storage_bytes:
            violations.append(f"W23_STORAGE_QUOTA_SUM: requests.storage {hard.get('requests.storage')!r}")
        for eph_key in ("requests.ephemeral-storage", "limits.ephemeral-storage"):
            if _parse_byte_quantity(str(hard.get(eph_key, "0"))) != exp_eph_bytes:
                violations.append(f"W23_EPHEMERAL_QUOTA_SUM: {eph_key} {hard.get(eph_key)!r}")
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

    lr_docs = [d for d in docs if d.get("kind") == "LimitRange"]
    if len(lr_docs) != 1:
        violations.append(f"W23_LIMITRANGE_COUNT: expected 1 LimitRange, found {len(lr_docs)}")
    else:
        limits = lr_docs[0].get("spec", {}).get("limits", [])
        if not limits or limits[0].get("type") != "Container":
            violations.append("W23_LIMITRANGE_TYPE: missing Container LimitRange")
        else:
            for field in ("defaultRequest", "default"):
                block = limits[0].get(field, {})
                for res_key in ("cpu", "memory", "ephemeral-storage"):
                    if res_key not in block:
                        violations.append(f"W23_LIMITRANGE_KEY: missing {field}.{res_key}")

    # 3. Host-side CoreDNS checks (U9, U10, U19, W32).
    cm = by_kind_name.get(("ConfigMap", "coredns"))
    dep = by_kind_name.get(("Deployment", "coredns"))
    svc_name = f"kube-dns-x-kube-system-x-{release}"
    svc = by_kind_name.get(("Service", svc_name))
    if len(svc_name) > 63:
        violations.append(f"U9_DNS_SVC_LEN: {svc_name} exceeds 63 chars")
    if cm is None:
        violations.append("U9_COREDNS_CM_MISSING: ConfigMap/coredns missing")
    else:
        corefile = (cm.get("data") or {}).get("Corefile", "")
        if ".:1053" not in corefile:
            violations.append("U9_COREDNS_PORT: Corefile must listen on .:1053")
        if "kubernetes cluster.local" not in corefile:
            violations.append("U9_COREDNS_ZONE: Corefile must serve cluster.local")
        if "/var/run/coredns/kubeconfig/config" not in corefile:
            violations.append("U9_COREDNS_KUBECONFIG: Corefile must reference mounted kubeconfig")
        if COREDNS_FORWARD_RE.search(corefile):
            violations.append("U9_COREDNS_FORWARDER: Corefile must not define forward/proxy or /etc/resolv.conf")

    if dep is None:
        violations.append("U9_COREDNS_DEPLOY_MISSING: Deployment/coredns missing")
    else:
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

    if svc is None:
        violations.append(f"U9_COREDNS_SVC_MISSING: Service/{svc_name} missing")
    else:
        if svc.get("spec", {}).get("type") != "ClusterIP":
            violations.append("U9_COREDNS_SVC_TYPE: Service must be ClusterIP")
        ports = {(p.get("protocol"), p.get("port"), p.get("targetPort")) for p in svc.get("spec", {}).get("ports", [])}
        if ports != {("UDP", 53, 1053), ("TCP", 53, 1053)}:
            violations.append(f"U9_COREDNS_SVC_PORTS: expected UDP/TCP 53->1053, found {ports!r}")

    # 4. W20: No kernel deployment in workspace render.
    kernel_ns, kernel_svc = _split_service(inst["core"]["kernel"]["service"])
    for doc in docs:
        if doc.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob"):
            text_blob = yaml.safe_dump(doc)
            if kernel_svc in text_blob or inst["core"]["kernel"]["service"] in text_blob:
                violations.append(f"W20_KERNEL_WORKLOAD: workspace rendered kernel workload in {doc['kind']}/{doc['metadata']['name']}")

    # 5. NetworkPolicies and host.cniPolicyKind (§5.2, W20, U8, U19).
    nps = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "NetworkPolicy"}
    cni_kind = inst["host"]["cniPolicyKind"]
    cni_docs = {d["metadata"]["name"]: d for d in docs if d.get("kind") == cni_kind}

    deny = nps.get("default-deny-all")
    if deny is None:
        violations.append("NP_MISSING_DENY_ALL: default-deny-all missing")
    else:
        if deny.get("spec", {}).get("podSelector") != {} or deny.get("spec", {}).get("policyTypes") != ["Ingress", "Egress"]:
            violations.append("NP_INVALID_DENY_ALL: must select {} with [Ingress, Egress]")
        if "ingress" in deny.get("spec", {}) or "egress" in deny.get("spec", {}):
            violations.append("NP_DENY_ALL_HAS_RULES: default-deny-all must have no allow rules")

    # Adversarial check: every standard NP selecting layer-owned pods (non-workload) must enforce DoesNotExist.
    layer_owned_np_names = [
        "allow-control-plane-to-workloads",
        "allow-coredns-ingress",
        "allow-coredns-egress",
        "allow-control-plane-to-identity",
        "allow-control-plane-ingress",
        "allow-control-plane-to-host-apiserver",
        "allow-snapshot-to-host-apiserver",
        "allow-snapshot-to-control-plane",
    ]
    for np_name in layer_owned_np_names:
        if np_name in nps:
            if not _has_marker_does_not_exist(nps[np_name].get("spec", {}).get("podSelector")):
                violations.append(f"NP_LAYER_POD_GUARD {np_name}: missing vcluster.loft.sh/managed-by DoesNotExist")

    # Workload -> control plane: API port 8443 TCP only (U19).
    wl_cp = nps.get("allow-workload-to-control-plane")
    if wl_cp is None:
        violations.append("NP_MISSING_WL_TO_CP")
    else:
        eg = wl_cp.get("spec", {}).get("egress", [])
        if len(eg) != 1 or eg[0].get("ports") != [{"protocol": "TCP", "port": 8443}]:
            violations.append(f"U19_WL_TO_CP_PORTS: must allow TCP 8443 only, found {eg!r}")

    # Control plane <-> workloads (U19).
    for req_np in ("allow-control-plane-to-workloads", "allow-workload-from-control-plane", "allow-workload-intra-stream"):
        if req_np not in nps:
            violations.append(f"NP_MISSING_{req_np}")

    # Workload <-> CoreDNS 1053 UDP/TCP only (U9, U19).
    for dns_np in ("allow-workload-to-coredns", "allow-coredns-ingress"):
        obj = nps.get(dns_np)
        if obj is None:
            violations.append(f"NP_MISSING_{dns_np}")
        else:
            rules = obj.get("spec", {}).get("egress" if "to-coredns" in dns_np else "ingress", [])
            ports = {(p.get("protocol"), p.get("port")) for r in rules for p in r.get("ports", [])}
            if ports != {("UDP", 1053), ("TCP", 1053)}:
                violations.append(f"U19_COREDNS_NP_PORTS {dns_np}: expected UDP/TCP 1053, found {ports!r}")

    # CoreDNS egress -> control plane 8443 + host.dns.
    cd_eg = nps.get("allow-coredns-egress")
    if cd_eg is None:
        violations.append("NP_MISSING_COREDNS_EGRESS")
    else:
        eg = cd_eg.get("spec", {}).get("egress", [])
        dns_match = any(
            to.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
            == inst["host"]["dns"]["namespace"]
            and to.get("podSelector", {}).get("matchLabels") == inst["host"]["dns"]["podSelector"]
            and {(p.get("protocol"), p.get("port")) for p in r.get("ports", [])}
            == {("UDP", inst["host"]["dns"]["port"]), ("TCP", inst["host"]["dns"]["port"])}
            for r in eg
            for to in r.get("to", [])
        )
        if not dns_match:
            violations.append("U9_COREDNS_HOST_DNS_EGRESS: missing host.dns egress rule")

    # Workload -> core (gateway, telemetry, kernel iff usesKernel: true — W20).
    wl_core = nps.get("allow-workload-to-core")
    if wl_core is None:
        violations.append("NP_MISSING_WL_TO_CORE")
    else:
        eg = wl_core.get("spec", {}).get("egress", [])
        gw_ns, _ = _split_service(inst["core"]["gateway"]["service"])
        tel_ns, _ = _split_service(inst["core"]["telemetry"]["service"])

        def _has_core_egress(target_ns: str, target_sel: dict[str, str], target_port: int) -> bool:
            return any(
                r.get("ports") == [{"protocol": "TCP", "port": target_port}]
                and any(
                    t.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == target_ns
                    and t.get("podSelector", {}).get("matchLabels") == target_sel
                    for t in r.get("to", [])
                )
                for r in eg
            )

        if not _has_core_egress(gw_ns, inst["core"]["gateway"]["podSelector"], inst["core"]["gateway"]["port"]):
            violations.append("NP_MISSING_GATEWAY_EGRESS")
        if not _has_core_egress(tel_ns, inst["core"]["telemetry"]["podSelector"], inst["core"]["telemetry"]["port"]):
            violations.append("NP_MISSING_TELEMETRY_EGRESS")
        has_kernel = _has_core_egress(kernel_ns, inst["core"]["kernel"]["podSelector"], inst["core"]["kernel"]["port"])
        if stream["usesKernel"] and not has_kernel:
            violations.append("W20_MISSING_KERNEL_EGRESS: usesKernel=true must allow core.kernel")
        if not stream["usesKernel"] and has_kernel:
            violations.append("W20_LEAKED_KERNEL_EGRESS: usesKernel=false must not allow core.kernel")
        if not stream["usesKernel"]:
            # Ensure core.kernel namespace/selector never appears in ANY policy when usesKernel is false.
            for np_name, np_obj in nps.items():
                for r in np_obj.get("spec", {}).get("egress", []):
                    for t in r.get("to", []):
                        t_ns = t.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                        if t_ns == kernel_ns:
                            violations.append(f"W20_KERNEL_NS_IN_NP {np_name}: kernel namespace leaked when usesKernel=false")

    # Cross-Stream offers / reaches.
    for offer in stream.get("offers", []):
        o_name = f"allow-offer-{offer['service']}"
        o_np = nps.get(o_name)
        if o_np is None:
            violations.append(f"NP_MISSING_OFFER {o_name}")
        else:
            ml = o_np.get("spec", {}).get("podSelector", {}).get("matchLabels", {})
            if ml != {"vcluster.loft.sh/managed-by": release, "vcluster.loft.sh/namespace": offer["namespace"]}:
                violations.append(f"U3_OFFER_SELECTOR {o_name}: unexpected matchLabels {ml!r}")
            ing = o_np.get("spec", {}).get("ingress", [])
            if not ing or ing[0].get("ports") != [{"protocol": "TCP", "port": offer["port"]}]:
                violations.append(f"NP_OFFER_PORT {o_name}: unexpected ingress {ing!r}")

    reaches = stream.get("reaches", [])
    if reaches:
        r_np = nps.get("allow-workload-reaches")
        if r_np is None:
            violations.append("NP_MISSING_REACHES")
        else:
            eg = r_np.get("spec", {}).get("egress", [])
            for reach in reaches:
                matched = any(
                    r.get("ports") == [{"protocol": "TCP", "port": reach["port"]}]
                    and any(
                        t.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                        == f"stream-{reach['stream']}"
                        and t.get("podSelector", {}).get("matchLabels", {}).get("vcluster.loft.sh/managed-by")
                        == f"vc-{reach['stream']}"
                        for t in r.get("to", [])
                    )
                    for r in eg
                )
                if not matched:
                    violations.append(f"NP_REACH_MISSING {reach['stream']}:{reach['port']}")
    elif "allow-workload-reaches" in nps:
        violations.append("NP_UNEXPECTED_REACHES: reaches is empty")

    # Control plane -> identity (service+podSelector XOR egressCidrs), NEVER host.dns in standard NP!
    cp_id = nps.get("allow-control-plane-to-identity")
    if cp_id is None:
        violations.append("NP_MISSING_CP_TO_IDENTITY")
    else:
        eg = cp_id.get("spec", {}).get("egress", [])
        if "service" in inst["identity"]:
            id_ns, _ = _split_service(inst["identity"]["service"])
            ok = (
                len(eg) == 1
                and eg[0].get("ports") == [{"protocol": "TCP", "port": inst["identity"]["port"]}]
                and eg[0].get("to")
                == [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": id_ns}},
                        "podSelector": {"matchLabels": inst["identity"]["podSelector"]},
                    }
                ]
            )
            if not ok:
                violations.append(f"NP_CP_IDENTITY_INCLUSTER: unexpected egress {eg!r}")
        else:
            expected_to = [{"ipBlock": {"cidr": c}} for c in inst["identity"]["egressCidrs"]]
            ok = (
                len(eg) == 1
                and eg[0].get("ports") == [{"protocol": "TCP", "port": inst["identity"]["port"]}]
                and eg[0].get("to") == expected_to
            )
            if not ok:
                violations.append(f"NP_CP_IDENTITY_CIDRS: unexpected egress {eg!r}")

    # U8 CRITICAL: NO standard NetworkPolicy targeting control plane or workloads may open host.dns!
    host_dns_ns = inst["host"]["dns"]["namespace"]
    for np_name, np_obj in nps.items():
        if np_name == "allow-coredns-egress":
            continue
        for r in np_obj.get("spec", {}).get("egress", []):
            for t in r.get("to", []):
                t_ns = t.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                t_ps = t.get("podSelector", {}).get("matchLabels")
                if t_ns == host_dns_ns and t_ps == inst["host"]["dns"]["podSelector"]:
                    violations.append(
                        f"U8_STD_NP_HOST_DNS {np_name}: control plane/workloads must never get host.dns in standard NetworkPolicy"
                    )

    # U8: host.cniPolicyKind MUST exist in BOTH cniEntity and cidrs modes with identity.issuer hostname filter.
    cni_cp = cni_docs.get("allow-control-plane-cni-egress")
    if cni_cp is None:
        violations.append(f"U8_MISSING_CNI_POLICY: {cni_kind}/allow-control-plane-cni-egress missing")
    else:
        cni_blob = yaml.safe_dump(cni_cp)
        if not identity_host or identity_host not in cni_blob:
            violations.append(f"U8_CNI_DNS_HOST: {cni_kind} must filter DNS to {identity_host!r}")
        if cni_kind == "CiliumNetworkPolicy":
            if not _has_marker_does_not_exist(cni_cp.get("spec", {}).get("endpointSelector")):
                violations.append("U8_CILIUM_MARKER_GUARD: missing vcluster.loft.sh/managed-by DoesNotExist")
            cni_eg = cni_cp.get("spec", {}).get("egress", [])
            has_entity = any(r.get("toEntities") == ["kube-apiserver"] for r in cni_eg)
            if inst["host"]["apiServerEgress"] == "cniEntity" and not has_entity:
                violations.append("U8_CILIUM_MISSING_APISERVER_ENTITY")
            if inst["host"]["apiServerEgress"] == "cidrs" and has_entity:
                violations.append("U8_CILIUM_UNEXPECTED_APISERVER_ENTITY")

    if inst["host"]["apiServerEgress"] == "cidrs":
        cp_api = nps.get("allow-control-plane-to-host-apiserver")
        if cp_api is None:
            violations.append("U8_MISSING_CIDRS_APISERVER_NP")
        else:
            expected_to = [{"ipBlock": {"cidr": c}} for c in inst["host"]["apiServerCidrs"]]
            if cp_api.get("spec", {}).get("egress", [{}])[0].get("to") != expected_to:
                violations.append("U8_CIDRS_APISERVER_MISMATCH")
    else:
        if "allow-control-plane-to-host-apiserver" in nps:
            violations.append("U8_UNEXPECTED_CIDRS_APISERVER_NP_IN_CNIENTITY_MODE")

    # Control plane ingress: API port 8443 TCP only from workloads, CoreDNS, delivery, controller, entry (+ snapshot iff admin).
    cp_in = nps.get("allow-control-plane-ingress")
    if cp_in is None:
        violations.append("NP_MISSING_CP_INGRESS")
    else:
        ing = cp_in.get("spec", {}).get("ingress", [])
        if len(ing) != 1 or ing[0].get("ports") != [{"protocol": "TCP", "port": 8443}]:
            violations.append(f"U19_CP_INGRESS_PORTS: expected TCP 8443 only, found {ing!r}")
        else:
            peers = ing[0].get("from", [])
            for expected_ns, expected_sel, label in (
                (inst["delivery"]["namespace"], inst["delivery"]["podSelector"], "delivery"),
                (inst["controller"]["namespace"], inst["controller"]["podSelector"], "controller"),
                (inst["entry"]["dataPlaneNamespace"], inst["entry"]["podSelector"], "entry"),
            ):
                found = any(
                    p.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == expected_ns
                    and p.get("podSelector", {}).get("matchLabels") == expected_sel
                    for p in peers
                )
                if not found:
                    violations.append(f"NP_CP_INGRESS_MISSING_{label.upper()}")

    # Snapshot job policies present iff access == admin.
    is_admin = stream["access"] == "admin"
    has_snap_cp = "allow-snapshot-to-control-plane" in nps
    has_snap_api = "allow-snapshot-to-host-apiserver" in nps or "allow-snapshot-to-host-apiserver" in cni_docs
    if is_admin and (not has_snap_cp or not has_snap_api):
        violations.append("NP_ADMIN_SNAPSHOT_MISSING")
    if not is_admin and (has_snap_cp or has_snap_api):
        violations.append("NP_GITOPS_SNAPSHOT_UNEXPECTED")

    return sorted(violations)


def audit_rendered_vcluster_values(
    vals: dict[str, Any],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
    approved_images: dict[str, list[tuple[str, str]]] | None = None,
    allow_short_mirror_repo: bool = False,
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
    if allow_short_mirror_repo:
        # Synthetic disjoint fixtures may mirror images without upstream `loft-sh/` org prefix.
        w32_violations = [
            v
            for v in w32_violations
            if not v.startswith(("W32_VCLUSTER_IMAGE_REPO ", "W32_K8S_IMAGE_REPO "))
        ]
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
    pod_labels = sts.get("pods", {}).get("labels", {})
    if pod_labels.get(f"{prefix}/stream") != name or pod_labels.get(f"{prefix}/task") != "betrieb":
        violations.append(f"W12_CP_POD_LABELS: {pod_labels!r}")
    if "vcluster.loft.sh/managed-by" in pod_labels:
        violations.append("U3_CP_MARKER_LABEL")

    expected_issuer_arg = f"--service-account-issuer=https://sa.{name}.{inst['entry']['domain']}"
    extra_args = cp.get("distro", {}).get("k8s", {}).get("apiServer", {}).get("extraArgs", [])
    if expected_issuer_arg not in extra_args:
        violations.append(f"U5_SA_ISSUER_MISSING: expected {expected_issuer_arg!r} in {extra_args!r}")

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
    expected_fh = [
        {"from": inst["core"]["gateway"]["service"], "to": "workspace/gateway"},
        {"from": inst["core"]["telemetry"]["service"], "to": "workspace/telemetry"},
    ]
    if stream["usesKernel"]:
        expected_fh.append({"from": inst["core"]["kernel"]["service"], "to": "workspace/kernel"})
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
        item.get("to") == "workspace/kernel" or item.get("from") == inst["core"]["kernel"]["service"]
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
            b_raw, b_docs = render_boundary(inst_p, stream_p, release_name=rel)
            v_raw, v_vals = render_vcluster_values(inst_p, stream_p, release_name=rel)
            return b_raw, b_docs, v_raw, v_vals

    def test_chart_defaults_validate_against_schemas_and_render_cleanly(self) -> None:
        inst_validator = jsonschema.Draft202012Validator(self.inst_schema)
        stream_validator = jsonschema.Draft202012Validator(self.stream_schema)

        for chart_dir in (BOUNDARY_CHART, VCLUSTER_VALUES_CHART):
            with self.subTest(chart=chart_dir.name):
                inst_doc = yaml.safe_load((chart_dir / "defaults" / "installation.yaml").read_text(encoding="utf-8"))
                stream_doc = yaml.safe_load((chart_dir / "defaults" / "stream.yaml").read_text(encoding="utf-8"))
                self.assertEqual(list(inst_validator.iter_errors(inst_doc)), [])
                self.assertEqual(list(stream_validator.iter_errors(stream_doc)), [])

        # Bare renders with NO -f flags (exactly as `make check-helm` runs).
        default_inst = yaml.safe_load((BOUNDARY_CHART / "defaults" / "installation.yaml").read_text(encoding="utf-8"))[
            "installation"
        ]
        default_stream = yaml.safe_load((BOUNDARY_CHART / "defaults" / "stream.yaml").read_text(encoding="utf-8"))[
            "stream"
        ]
        _, b_docs = render_boundary(release_name="pre-ci-check")
        self.assertEqual(
            audit_boundary_manifests(b_docs, default_inst, default_stream, self.compliance),
            [],
        )
        _, v_vals = render_vcluster_values(release_name="pre-ci-check")
        self.assertEqual(
            audit_rendered_vcluster_values(
                v_vals,
                default_inst,
                default_stream,
                self.compliance,
                approved_images=self.approved_images,
            ),
            [],
        )

    def test_all_fixtures_across_lifecycles_modes_and_uses_kernel(self) -> None:
        fixture_sets = [
            ("nordwerk", FIXTURES_DIR / "nordwerk" / "installation.yaml", FIXTURES_DIR / "nordwerk" / "streams", False),
            (
                "nordwerk-zentrale-swap",
                FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml",
                FIXTURES_DIR / "nordwerk" / "streams",
                False,
            ),
            ("suedlicht", FIXTURES_DIR / "suedlicht" / "installation.yaml", FIXTURES_DIR / "suedlicht" / "streams", True),
        ]
        seen_lifecycles: set[str] = set()
        seen_uses_kernel: set[bool] = set()
        seen_pools: set[str] = set()
        seen_runtimes: set[str] = set()
        seen_access: set[str] = set()

        for label, inst_path, streams_dir, allow_short_mirror in fixture_sets:
            inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream = yaml.safe_load(stream_path.read_text(encoding="utf-8"))["stream"]
                rel = f"vc-{stream['name']}"
                seen_lifecycles.add(stream["lifecycle"])
                seen_uses_kernel.add(stream["usesKernel"])
                seen_pools.add(stream["pool"])
                seen_runtimes.add(stream["runtime"])
                seen_access.add(stream["access"])
                with self.subTest(fixture=label, stream=stream["name"]):
                    b_raw, b_docs = render_boundary(inst_path, stream_path, release_name=rel)
                    self.assertNotIn("workspace.example.org", b_raw, "placeholder default leaked into boundary")
                    b_violations = audit_boundary_manifests(b_docs, inst, stream, self.compliance)
                    self.assertEqual(b_violations, [], f"boundary violations: {b_violations}")

                    v_raw, v_vals = render_vcluster_values(inst_path, stream_path, release_name=rel)
                    self.assertNotIn("workspace.example.org", v_raw, "placeholder default leaked into vcluster-values")
                    v_violations = audit_rendered_vcluster_values(
                        v_vals,
                        inst,
                        stream,
                        self.compliance,
                        allow_short_mirror_repo=allow_short_mirror,
                    )
                    self.assertEqual(v_violations, [], f"vcluster-values violations: {v_violations}")

        self.assertEqual(seen_lifecycles, {"active", "draining", "sleeping", "detached"})
        self.assertEqual(seen_uses_kernel, {True, False})
        self.assertEqual(seen_pools, {"shared", "own"})
        self.assertEqual(seen_runtimes, {"default", "sandboxed"})
        self.assertEqual(seen_access, {"gitops", "admin"})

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
            "CiliumNetworkPolicy",
            "cilium.io",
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
            "CalicoNetworkPolicy",
            "projectcalico.org",
            "cp-nodes",
            "general-nodes",
            "198.51.100.0/24",
            "192.0.2.10/32",
        ]

        nw_inst = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        sl_inst = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        for sp in sorted((FIXTURES_DIR / "nordwerk" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = render_boundary(nw_inst, sp, rel)[0] + "\n" + render_vcluster_values(nw_inst, sp, rel)[0]
            for tok in suedlicht_literals:
                self.assertNotIn(tok, combined, f"suedlicht literal {tok!r} leaked into nordwerk/{sp.stem}")

        for sp in sorted((FIXTURES_DIR / "suedlicht" / "streams").glob("*.yaml")):
            rel = f"vc-{sp.stem}"
            combined = render_boundary(sl_inst, sp, rel)[0] + "\n" + render_vcluster_values(sl_inst, sp, rel)[0]
            for tok in nordwerk_literals:
                self.assertNotIn(tok, combined, f"nordwerk literal {tok!r} leaked into suedlicht/{sp.stem}")

        # 3. Structural proof: two disjoint vocabularies with identical topology differ ONLY where inputs differ.
        inst_alpha = yaml.safe_load(nw_inst.read_text(encoding="utf-8"))
        stream_alpha = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        replacements = sorted(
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
                ("workspace-controller", "tenant-operator"),
                ("kern-sys", "engine-ns"),
                ("kernel-api", "engine-rpc"),
                ("kernel-node", "engine-pod"),
                ("edge-gw", "egress-ns"),
                ("model-gateway", "egress-svc"),
                ("edge-gateway", "egress-pod"),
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
        # Note: keep Kubernetes/layer constants (`workspace-control-plane`, `kube-system/kube-dns`, `kube-dns-x-kube-system-x-`)
        # untouched in input substitution by transforming only the input dicts directly.
        inst_beta = copy.deepcopy(inst_alpha)
        stream_beta = copy.deepcopy(stream_alpha)
        inst_beta = _substitute_tokens(inst_beta, replacements)
        stream_beta = _substitute_tokens(stream_beta, replacements)
        # Also vary control-plane pool nodeSelector value and numeric inputs (ports) to prove zero hardcoding.
        inst_beta["installation"]["pools"]["controlPlane"]["nodeSelector"] = {
            "node.meridian.example.invalid/pool": "cp-tier"
        }
        inst_beta["installation"]["host"]["dns"]["port"] = 1054
        inst_beta["installation"]["core"]["gateway"]["port"] = 18080
        inst_beta["installation"]["core"]["telemetry"]["port"] = 14317
        inst_beta["installation"]["core"]["kernel"]["port"] = 18443
        inst_beta["installation"]["identity"]["port"] = 18444

        _, b_docs_alpha, _, v_vals_alpha = self._render_from_dicts(inst_alpha, stream_alpha)
        _, b_docs_beta, _, v_vals_beta = self._render_from_dicts(inst_beta, stream_beta)

        # Normalize alpha output by substituting ONLY input-derived tokens (protecting K8s/layer constants).
        protected = [
            ("kube-dns-x-kube-system-x-", "__CONST_KUBE_DNS_PREFIX__"),
            ("kube-system/kube-dns", "__CONST_KUBE_DNS_VIRTUAL__"),
            ("  namespace: kube-system", "__CONST_KUBE_SYS_NS__"),
        ]

        def _normalize_to_beta(obj: Any) -> Any:
            s = yaml.safe_dump(obj, sort_keys=True)
            for k, tok in protected:
                s = s.replace(k, tok)
            for old, new in replacements:
                s = s.replace(old, new)
            s = s.replace(
                "node.meridian.example.invalid/pool: control-plane",
                "node.meridian.example.invalid/pool: cp-tier",
            )
            for k, tok in protected:
                s = s.replace(tok, k)
            data = yaml.safe_load(s)
            # Apply the numeric port substitutions on the normalized AST.
            port_map = {53: 1054, 8080: 18080, 4317: 14317}

            def _map_ports(node: Any, ctx_name: str = "") -> Any:
                if isinstance(node, dict):
                    cur_name = str(node.get("metadata", {}).get("name", ctx_name))
                    out: dict[str, Any] = {}
                    for k, v in node.items():
                        if k == "port" and isinstance(v, int):
                            if cur_name == "allow-coredns-egress" and v == 53:
                                out[k] = 1054
                            elif cur_name == "allow-workload-to-core" and v in port_map:
                                out[k] = port_map[v]
                            elif cur_name == "allow-workload-to-core" and v == 8443:
                                out[k] = 18443
                            elif cur_name == "allow-control-plane-to-identity" and v == 8443:
                                out[k] = 18444
                            else:
                                out[k] = v
                        elif k == "port" and v == "53" and cur_name == "allow-control-plane-cni-egress":
                            out[k] = "1054"
                        else:
                            out[k] = _map_ports(v, cur_name)
                    return out
                if isinstance(node, list):
                    return [_map_ports(x, ctx_name) for x in node]
                return node

            return _map_ports(data)

        self.assertEqual(
            _normalize_to_beta(b_docs_alpha),
            b_docs_beta,
            "charts/boundary differed outside input-derived fields (W7)",
        )
        self.assertEqual(
            _normalize_to_beta(v_vals_alpha),
            v_vals_beta,
            "charts/vcluster-values differed outside input-derived fields (W7)",
        )

    def test_w18_zentrale_swap_changes_only_zentrale_targets(self) -> None:
        base_inst = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        swap_inst = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"
        stream_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        _, b_base = render_boundary(base_inst, stream_p, "vc-lagerplanung")
        _, b_swap = render_boundary(swap_inst, stream_p, "vc-lagerplanung")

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
        inst_doc["installation"]["sizes"]["small"]["controlPlane"]["ephemeralStorage"] = "1.5Gi"
        inst_doc["installation"]["sizes"]["small"]["workloads"]["ephemeralStorage"] = "2.5Gi"
        _, b_docs, _, _ = self._render_from_dicts(inst_doc, stream_doc)
        st_rq = next(d for d in b_docs if d["metadata"]["name"] == "storage-objects-quota")
        self.assertEqual(st_rq["spec"]["hard"]["requests.storage"], "2548Mi")
        self.assertEqual(st_rq["spec"]["hard"]["requests.ephemeral-storage"], "4Gi")
        self.assertEqual(st_rq["spec"]["hard"]["limits.ephemeral-storage"], "4Gi")

    def test_invalid_inputs_fail_closed_in_helm_template(self) -> None:
        base_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        base_stream = yaml.safe_load(
            (FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8")
        )

        # Partial input (installation without stream) must fail loudly rather than falling back to defaults.
        proc = subprocess.run(
            ["helm", "template", "vc-bad", str(BOUNDARY_CHART), "-f", str(FIXTURES_DIR / "nordwerk" / "installation.yaml")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0, "partial -f installation.yaml without stream.yaml must fail")

        cases: list[tuple[str, Path, Any]] = []
        # 1. Unknown size
        s_bad_size = copy.deepcopy(base_stream)
        s_bad_size["stream"]["size"] = "nonexistent"
        cases.append(("unknown_size", BOUNDARY_CHART, (base_inst, s_bad_size)))
        # 2. Unknown ring
        s_bad_ring = copy.deepcopy(base_stream)
        s_bad_ring["stream"]["ring"] = 99
        cases.append(("unknown_ring", VCLUSTER_VALUES_CHART, (base_inst, s_bad_ring)))
        # 3. Invalid lifecycle
        s_bad_lc = copy.deepcopy(base_stream)
        s_bad_lc["stream"]["lifecycle"] = "paused"
        cases.append(("invalid_lifecycle", BOUNDARY_CHART, (base_inst, s_bad_lc)))
        # 4. Identity both service and egressCidrs
        i_both_id = copy.deepcopy(base_inst)
        i_both_id["installation"]["identity"]["egressCidrs"] = ["198.51.100.1/32"]
        cases.append(("identity_both", BOUNDARY_CHART, (i_both_id, base_stream)))
        # 5. apiServerEgress: cidrs with empty apiServerCidrs
        i_empty_cidrs = copy.deepcopy(base_inst)
        i_empty_cidrs["installation"]["host"]["apiServerEgress"] = "cidrs"
        i_empty_cidrs["installation"]["host"]["apiServerCidrs"] = []
        cases.append(("cidrs_empty", BOUNDARY_CHART, (i_empty_cidrs, base_stream)))
        # 6. Unpinned vcluster image
        i_unpinned = copy.deepcopy(base_inst)
        i_unpinned["installation"]["rings"]["1"]["images"]["vcluster"] = "registry.nordwerk.example.org/mirror/loft-sh/vcluster-oss:0.37.7"
        cases.append(("unpinned_image", VCLUSTER_VALUES_CHART, (i_unpinned, base_stream)))

        for case_name, chart_dir, (i_doc, s_doc) in cases:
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

    def test_planted_faults_are_rejected(self) -> None:
        nw_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        nw_inst = yaml.safe_load(nw_inst_p.read_text(encoding="utf-8"))["installation"]

        # Baseline: werkstatt (usesKernel: false, sleeping) and lagerplanung (usesKernel: true, active).
        lp_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        lp_stream = yaml.safe_load(lp_p.read_text(encoding="utf-8"))["stream"]
        ws_p = FIXTURES_DIR / "nordwerk" / "streams" / "werkstatt.yaml"
        ws_stream = yaml.safe_load(ws_p.read_text(encoding="utf-8"))["stream"]

        _, lp_b_docs = render_boundary(nw_inst_p, lp_p, "vc-lagerplanung")
        _, lp_v_vals = render_vcluster_values(nw_inst_p, lp_p, "vc-lagerplanung")
        _, ws_b_docs = render_boundary(nw_inst_p, ws_p, "vc-werkstatt")
        _, ws_v_vals = render_vcluster_values(nw_inst_p, ws_p, "vc-werkstatt")

        # Sanity: baselines pass cleanly.
        self.assertEqual(audit_boundary_manifests(lp_b_docs, nw_inst, lp_stream, self.compliance), [])
        self.assertEqual(audit_rendered_vcluster_values(lp_v_vals, nw_inst, lp_stream, self.compliance), [])
        self.assertEqual(audit_boundary_manifests(ws_b_docs, nw_inst, ws_stream, self.compliance), [])
        self.assertEqual(audit_rendered_vcluster_values(ws_v_vals, nw_inst, ws_stream, self.compliance), [])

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
                    "to": [
                        {
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                        }
                    ],
                    "ports": [{"protocol": "UDP", "port": 53}],
                }
            )
            v = audit_boundary_manifests(mutated, nw_inst, lp_stream, self.compliance)
            self.assertTrue(any("U8_STD_NP_HOST_DNS" in m for m in v), v)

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
            self.assertTrue(any("NP_LAYER_POD_GUARD" in m for m in v), v)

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


if __name__ == "__main__":
    unittest.main()
