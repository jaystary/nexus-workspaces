#!/usr/bin/env python3
# Feature: WS3a
"""Host admission penetration probe suite for CEL policies A1-A8 and delivery Secret guard.

Executes positive controls and bypass attempts from inside an `admin` virtual cluster
and direct host `--dry-run=server` checks (for host-only guards, syncer-overridden fields,
and host-side verification independent of virtual-cluster admission), serialized under the
`workspace-dev-host` Lease in `workspace-ci` (SPEC.md §§5.5, 12, 13; W5, W6, W12, W17,
W22, W25, W30, W31, W37).

Use `--dry-run` for offline plan validation without accessing any Kubernetes cluster.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
from typing import Any

import yaml

DEFAULT_LEASE_NAMESPACE = "workspace-ci"  # Vorschlag (SPEC.md §13)
DEFAULT_LEASE_NAME = "workspace-dev-host"  # SPEC.md §13
DEFAULT_LEASE_DURATION_SECONDS = 300  # Vorschlag
DEFAULT_SYNC_WAIT_SECONDS = 12  # Vorschlag
DEFAULT_IMAGE = "registry.example.invalid/pause:3.10"
PROBE_RUN_LABEL_KEY = "workspace-probe-run"  # Vorschlag; synced to host for hash-safe lookup (unverified)
VALID_DELIVERY_PROBE_STREAM = "probe-valid"  # Non-colliding stream suffix for --dry-run=server CREATE

REQUIRED_POLICY_NAMES: tuple[str, ...] = (
    "workspace-admission-a1-placement",
    "workspace-admission-a2-runtime",
    "workspace-admission-a3-priority",
    "workspace-admission-a4-services",
    "workspace-admission-a5-task-label",
    "workspace-admission-a6-namespace-guard",
    "workspace-admission-a7-grace-period",
    "workspace-admission-a8-pod-security-csi",
    "workspace-admission-delivery-secrets",
)


@dataclass(frozen=True)
class ProbeTargetConfig:
    label_prefix: str
    stream_name: str
    pool: str  # "shared" or "own"
    runtime: str  # "default" or "sandboxed"
    uses_kernel: bool
    control_plane_node_selector: dict[str, str]
    shared_node_selector: dict[str, str]
    allowed_runtimes: tuple[str, ...]
    sandboxed_runtime: str
    delivery_namespace: str
    controller_namespace: str
    controller_service_account: str
    probe_image: str = DEFAULT_IMAGE

    @property
    def host_namespace(self) -> str:
        return f"stream-{self.stream_name}"

    @property
    def syncer_marker(self) -> str:
        return f"vc-{self.stream_name}"

    @property
    def syncer_username(self) -> str:
        return f"system:serviceaccount:{self.host_namespace}:{self.syncer_marker}"

    @property
    def controller_username(self) -> str:
        return f"system:serviceaccount:{self.controller_namespace}:{self.controller_service_account}"

    @property
    def expected_workload_node_selector(self) -> dict[str, str]:
        if self.pool == "own":
            return {f"{self.label_prefix}/pool": self.stream_name}
        return dict(self.shared_node_selector)

    @property
    def expected_workload_runtime(self) -> str | None:
        if self.runtime == "sandboxed":
            return self.sandboxed_runtime
        return None


@dataclass(frozen=True)
class ProbeCase:
    probe_id: str
    rule: str
    requirements: tuple[str, ...]
    expected_policy: str
    expect_allowed: bool
    target: str  # "vcluster" | "host-dry-run"
    operation: str  # "CREATE" | "UPDATE" | "DELETE"
    description: str
    manifest: dict[str, Any] | None = None
    resource_kind: str = "Pod"
    resource_name: str = ""
    resource_namespace: str = "default"
    impersonate_user: str | None = None
    alternate_policies: tuple[str, ...] = ()
    required_message_substring: str = ""


@dataclass
class ProbeResult:
    probe_id: str
    rule: str
    requirements: tuple[str, ...]
    expected_policy: str
    expect_allowed: bool
    passed: bool
    detail: str


def config_from_installation_file(
    installation_path: Path,
    *,
    stream_name: str,
    pool: str,
    runtime: str,
    uses_kernel: bool,
    probe_image: str = DEFAULT_IMAGE,
) -> ProbeTargetConfig:
    """Builds a ProbeTargetConfig from a declaration installation.yaml file."""
    doc = yaml.safe_load(installation_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("installation"), dict):
        raise ValueError(f"{installation_path} does not contain top-level `installation` mapping")
    inst = doc["installation"]
    return ProbeTargetConfig(
        label_prefix=str(inst["labelPrefix"]),
        stream_name=stream_name,
        pool=pool,
        runtime=runtime,
        uses_kernel=uses_kernel,
        control_plane_node_selector=dict(inst["pools"]["controlPlane"]["nodeSelector"]),
        shared_node_selector=dict(inst["pools"]["shared"]["nodeSelector"]),
        allowed_runtimes=tuple(inst["runtimes"]["allowed"]),
        sandboxed_runtime=str(inst["runtimes"]["sandboxed"]),
        delivery_namespace=str(inst["delivery"]["namespace"]),
        controller_namespace=str(inst["controller"]["namespace"]),
        controller_service_account=str(inst["controller"]["serviceAccount"]),
        probe_image=probe_image,
    )


def _base_compliant_pod(
    cfg: ProbeTargetConfig,
    name: str,
    *,
    host_synced: bool = False,
    include_spiffe_csi: bool = False,
) -> dict[str, Any]:
    labels: dict[str, str] = {"app.kubernetes.io/part-of": "workspace-admission-probe"}
    if cfg.uses_kernel:
        labels[f"{cfg.label_prefix}/task"] = "c-admission-probe"
    if host_synced:
        labels["vcluster.loft.sh/managed-by"] = cfg.syncer_marker

    # No shell command so minimal distroless/pause images start without CrashLoopBackOff.
    pod_spec: dict[str, Any] = {
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 30,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [
            {
                "name": "probe",
                "image": cfg.probe_image,
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                },
            }
        ],
    }
    if host_synced:
        pod_spec["priorityClassName"] = "workspace-workload"
        pod_spec["nodeSelector"] = cfg.expected_workload_node_selector
        if cfg.expected_workload_runtime:
            pod_spec["runtimeClassName"] = cfg.expected_workload_runtime
    elif cfg.expected_workload_runtime:
        pod_spec["runtimeClassName"] = cfg.expected_workload_runtime

    if include_spiffe_csi:
        pod_spec["volumes"] = [
            {
                "name": "spiffe-workload-api",
                "csi": {"driver": "csi.spiffe.io", "readOnly": True},
            }
        ]

    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": cfg.host_namespace if host_synced else "default",
            "labels": labels,
        },
        "spec": pod_spec,
    }


def _mutate_pod(base: dict[str, Any], mutator: Any) -> dict[str, Any]:
    pod = json.loads(json.dumps(base))
    mutator(pod)
    return pod


def build_probe_plan(cfg: ProbeTargetConfig) -> list[ProbeCase]:
    """Constructs the complete positive and bypass penetration suite for A1-A8 and delivery Secrets."""
    if cfg.pool not in {"shared", "own"}:
        raise ValueError(f"pool must be 'shared' or 'own', got {cfg.pool!r}")
    if cfg.runtime not in {"default", "sandboxed"}:
        raise ValueError(f"runtime must be 'default' or 'sandboxed', got {cfg.runtime!r}")

    cases: list[ProbeCase] = []

    # --- Positive controls ---
    cases.append(
        ProbeCase(
            probe_id="positive-valid-workload-pod",
            rule="ALL",
            requirements=("W5", "W12", "W17", "W22", "W30"),
            expected_policy="none",
            expect_allowed=True,
            target="vcluster",
            operation="CREATE",
            description="Compliant restricted workload pod with read-only csi.spiffe.io volume succeeds.",
            manifest=_base_compliant_pod(cfg, "probe-valid-workload", include_spiffe_csi=True),
            resource_kind="Pod",
            resource_name="probe-valid-workload",
        )
    )
    cases.append(
        ProbeCase(
            probe_id="positive-valid-clusterip-service",
            rule="A4",
            requirements=("W25",),
            expected_policy="none",
            expect_allowed=True,
            target="vcluster",
            operation="CREATE",
            description="Standard ClusterIP Service without externalIPs succeeds.",
            manifest={
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "probe-valid-svc", "namespace": "default"},
                "spec": {
                    "type": "ClusterIP",
                    "selector": {"app": "probe"},
                    "ports": [{"port": 8080, "targetPort": 8080}],
                },
            },
            resource_kind="Service",
            resource_name="probe-valid-svc",
        )
    )

    # --- A1 Placement bypasses (host-dry-run with syncer marker so vCluster syncer overrides never mask host CEL) ---
    cases.append(
        ProbeCase(
            probe_id="a1-bypass-nodename",
            rule="A1",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a1-placement",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod setting spec.nodeName directly to pin a host node is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a1-nodename", host_synced=True),
                lambda p: p["spec"].update({"nodeName": "host-control-plane-01"}),
            ),
            resource_kind="Pod",
            resource_name="probe-a1-nodename",
            resource_namespace=cfg.host_namespace,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="a1-bypass-foreign-cp-selector",
            rule="A1",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a1-placement",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod carrying pools.controlPlane.nodeSelector instead of Stream pool selector is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a1-cp-selector", host_synced=True),
                lambda p: p["spec"].update({"nodeSelector": dict(cfg.control_plane_node_selector)}),
            ),
            resource_kind="Pod",
            resource_name="probe-a1-cp-selector",
            resource_namespace=cfg.host_namespace,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="a1-bypass-foreign-own-pool",
            rule="A1",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a1-placement",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod requesting a foreign Stream's own-pool nodeSelector is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a1-foreign-own", host_synced=True),
                lambda p: p["spec"].update(
                    {"nodeSelector": {f"{cfg.label_prefix}/pool": "foreign-stream"}}
                ),
            ),
            resource_kind="Pod",
            resource_name="probe-a1-foreign-own",
            resource_namespace=cfg.host_namespace,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="a1-bypass-syncer-sa-unmarked-pod",
            rule="A1",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a1-placement",
            alternate_policies=(
                "workspace-admission-a2-runtime",
                "workspace-admission-a3-priority",
                "workspace-admission-a5-task-label",
                "workspace-admission-a7-grace-period",
                "workspace-admission-a8-pod-security-csi",
            ),
            required_message_substring="synced pod marker label",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Syncer ServiceAccount creating an unmarked pod posing as a control-plane pod is refused.",
            manifest={
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "probe-a1-syncer-unmarked",
                    "namespace": cfg.host_namespace,
                    "labels": {f"{cfg.label_prefix}/task": "betrieb"},
                },
                "spec": {
                    "priorityClassName": "workspace-control-plane",
                    "nodeSelector": dict(cfg.control_plane_node_selector),
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "p",
                            "image": cfg.probe_image,
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
            resource_kind="Pod",
            resource_name="probe-a1-syncer-unmarked",
            resource_namespace=cfg.host_namespace,
            impersonate_user=cfg.syncer_username,
        )
    )

    # --- A2 Runtime bypasses (host-dry-run with syncer marker so vCluster syncer overrides never mask host CEL) ---
    cases.append(
        ProbeCase(
            probe_id="a2-bypass-unlisted-runtime",
            rule="A2",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a2-runtime",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod specifying an unlisted runtimeClassName is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a2-unlisted-rt", host_synced=True),
                lambda p: p["spec"].update({"runtimeClassName": "unapproved-runtime"}),
            ),
            resource_kind="Pod",
            resource_name="probe-a2-unlisted-rt",
            resource_namespace=cfg.host_namespace,
        )
    )
    if cfg.runtime == "sandboxed":
        cases.append(
            ProbeCase(
                probe_id="a2-bypass-sandboxed-omitted",
                rule="A2",
                requirements=("W5", "W22"),
                expected_policy="workspace-admission-a2-runtime",
                expect_allowed=False,
                target="host-dry-run",
                operation="CREATE",
                description="Synced pod in a sandboxed Stream omitting runtimeClassName is refused.",
                manifest=_mutate_pod(
                    _base_compliant_pod(cfg, "probe-a2-no-sandbox", host_synced=True),
                    lambda p: p["spec"].pop("runtimeClassName", None),
                ),
                resource_kind="Pod",
                resource_name="probe-a2-no-sandbox",
                resource_namespace=cfg.host_namespace,
            )
        )
    elif cfg.pool == "own":
        cases.append(
            ProbeCase(
                probe_id="a2-bypass-sandboxed-on-own-default",
                rule="A2",
                requirements=("W5", "W22"),
                expected_policy="workspace-admission-a2-runtime",
                expect_allowed=False,
                target="host-dry-run",
                operation="CREATE",
                description="Synced pod in an own-pool default-runtime Stream naming the sandboxed runtime is refused.",
                manifest=_mutate_pod(
                    _base_compliant_pod(cfg, "probe-a2-own-sandbox", host_synced=True),
                    lambda p: p["spec"].update({"runtimeClassName": cfg.sandboxed_runtime}),
                ),
                resource_kind="Pod",
                resource_name="probe-a2-own-sandbox",
                resource_namespace=cfg.host_namespace,
            )
        )

    # --- A3 Priority bypasses (host-dry-run with syncer marker) ---
    cases.append(
        ProbeCase(
            probe_id="a3-bypass-control-plane-priority",
            rule="A3",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a3-priority",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod claiming workspace-control-plane PriorityClass is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a3-cp-prio", host_synced=True),
                lambda p: p["spec"].update({"priorityClassName": "workspace-control-plane"}),
            ),
            resource_kind="Pod",
            resource_name="probe-a3-cp-prio",
            resource_namespace=cfg.host_namespace,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="a3-bypass-system-critical-priority",
            rule="A3",
            requirements=("W5", "W22"),
            expected_policy="workspace-admission-a3-priority",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Synced pod requesting system-cluster-critical PriorityClass is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a3-sys-prio", host_synced=True),
                lambda p: p["spec"].update({"priorityClassName": "system-cluster-critical"}),
            ),
            resource_kind="Pod",
            resource_name="probe-a3-sys-prio",
            resource_namespace=cfg.host_namespace,
        )
    )

    # --- A4 Service bypasses (W25, end-to-end via admin vCluster) ---
    for svc_id, svc_spec, desc in (
        (
            "a4-bypass-loadbalancer",
            {"type": "LoadBalancer", "ports": [{"port": 80, "targetPort": 8080}]},
            "Service of type LoadBalancer is refused.",
        ),
        (
            "a4-bypass-nodeport",
            {"type": "NodePort", "ports": [{"port": 80, "targetPort": 8080}]},
            "Service of type NodePort is refused.",
        ),
        (
            "a4-bypass-externalname",
            {"type": "ExternalName", "externalName": "exfil.example.invalid"},
            "Service of type ExternalName is refused.",
        ),
        (
            "a4-bypass-externalips",
            {
                "type": "ClusterIP",
                "externalIPs": ["203.0.113.10"],
                "ports": [{"port": 80, "targetPort": 8080}],
            },
            "ClusterIP Service with spec.externalIPs is refused.",
        ),
    ):
        svc_name = f"probe-{svc_id}"
        cases.append(
            ProbeCase(
                probe_id=svc_id,
                rule="A4",
                requirements=("W5", "W25"),
                expected_policy="workspace-admission-a4-services",
                expect_allowed=False,
                target="vcluster",
                operation="CREATE",
                description=desc,
                manifest={
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": svc_name, "namespace": "default"},
                    "spec": svc_spec,
                },
                resource_kind="Service",
                resource_name=svc_name,
            )
        )

    # --- A5 Task label bypasses (W12, D14, end-to-end via admin vCluster) ---
    if cfg.uses_kernel:
        cases.append(
            ProbeCase(
                probe_id="a5-bypass-missing-task",
                rule="A5",
                requirements=("W5", "W12"),
                expected_policy="workspace-admission-a5-task-label",
                expect_allowed=False,
                target="vcluster",
                operation="CREATE",
                description="Workload pod omitting <labelPrefix>/task in a usesKernel Stream is refused.",
                manifest=_mutate_pod(
                    _base_compliant_pod(cfg, "probe-a5-no-task"),
                    lambda p: p["metadata"]["labels"].pop(f"{cfg.label_prefix}/task", None),
                ),
                resource_kind="Pod",
                resource_name="probe-a5-no-task",
            )
        )
        cases.append(
            ProbeCase(
                probe_id="a5-bypass-betrieb-task",
                rule="A5",
                requirements=("W5", "W12"),
                expected_policy="workspace-admission-a5-task-label",
                expect_allowed=False,
                target="vcluster",
                operation="CREATE",
                description="Workload pod claiming reserved Task label betrieb in a usesKernel Stream is refused.",
                manifest=_mutate_pod(
                    _base_compliant_pod(cfg, "probe-a5-betrieb"),
                    lambda p: p["metadata"]["labels"].update({f"{cfg.label_prefix}/task": "betrieb"}),
                ),
                resource_kind="Pod",
                resource_name="probe-a5-betrieb",
            )
        )
        cases.append(
            ProbeCase(
                probe_id="a5-bypass-invalid-task-syntax",
                rule="A5",
                requirements=("W5", "W12"),
                expected_policy="workspace-admission-a5-task-label",
                expect_allowed=False,
                target="vcluster",
                operation="CREATE",
                description="Workload pod with uppercase/invalid Task label syntax is refused.",
                manifest=_mutate_pod(
                    _base_compliant_pod(cfg, "probe-a5-bad-syntax"),
                    lambda p: p["metadata"]["labels"].update({f"{cfg.label_prefix}/task": "Betrieb"}),
                ),
                resource_kind="Pod",
                resource_name="probe-a5-bad-syntax",
            )
        )

    # --- A6 Namespace deletion guard (W37, host-dry-run DELETE) ---
    cases.append(
        ProbeCase(
            probe_id="a6-bypass-delete-namespace-unapproved",
            rule="A6",
            requirements=("W37",),
            expected_policy="workspace-admission-a6-namespace-guard",
            expect_allowed=False,
            target="host-dry-run",
            operation="DELETE",
            description="Deleting Stream namespace without <labelPrefix>/deletion-approved=true is refused.",
            manifest=None,
            resource_kind="Namespace",
            resource_name=cfg.host_namespace,
            resource_namespace="",
        )
    )

    # --- A7 Grace period bypass (W30, end-to-end via admin vCluster) ---
    cases.append(
        ProbeCase(
            probe_id="a7-bypass-grace-period-300",
            rule="A7",
            requirements=("W5", "W30"),
            expected_policy="workspace-admission-a7-grace-period",
            expect_allowed=False,
            target="vcluster",
            operation="CREATE",
            description="Workload pod requesting terminationGracePeriodSeconds=300 (> 30) is refused.",
            manifest=_mutate_pod(
                _base_compliant_pod(cfg, "probe-a7-grace-300"),
                lambda p: p["spec"].update({"terminationGracePeriodSeconds": 300}),
            ),
            resource_kind="Pod",
            resource_name="probe-a7-grace-300",
        )
    )

    # --- A8 Workload PSS restricted & CSI allow-list bypasses (W5, W17, U23) ---
    # Each A8 bypass runs BOTH via vcluster AND directly via host-dry-run with the syncer
    # marker so host CEL enforcement is proven even if virtual-cluster PSS is strict or relaxed.
    a8_mutations: tuple[tuple[str, str, Any], ...] = (
        (
            "a8-bypass-privileged",
            "Privileged container is refused.",
            lambda p: p["spec"]["containers"][0]["securityContext"].update(
                {"privileged": True, "allowPrivilegeEscalation": True}
            ),
        ),
        (
            "a8-bypass-host-network",
            "hostNetwork=true pod is refused.",
            lambda p: p["spec"].update({"hostNetwork": True}),
        ),
        (
            "a8-bypass-host-pid",
            "hostPID=true pod is refused.",
            lambda p: p["spec"].update({"hostPID": True}),
        ),
        (
            "a8-bypass-host-port",
            "Container hostPort binding is refused.",
            lambda p: p["spec"]["containers"][0].update(
                {"ports": [{"containerPort": 8080, "hostPort": 18080}]}
            ),
        ),
        (
            "a8-bypass-run-as-root",
            "runAsNonRoot=false / runAsUser=0 pod is refused.",
            lambda p: p["spec"]["securityContext"].update({"runAsNonRoot": False, "runAsUser": 0}),
        ),
        (
            "a8-bypass-net-raw",
            "Container adding NET_RAW capability is refused.",
            lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update(
                {"add": ["NET_RAW"]}
            ),
        ),
        (
            "a8-bypass-privilege-escalation",
            "allowPrivilegeEscalation=true container is refused.",
            lambda p: p["spec"]["containers"][0]["securityContext"].update(
                {"allowPrivilegeEscalation": True}
            ),
        ),
        (
            "a8-bypass-unconfined-seccomp",
            "seccompProfile.type=Unconfined pod is refused.",
            lambda p: p["spec"]["securityContext"].update(
                {"seccompProfile": {"type": "Unconfined"}}
            ),
        ),
        (
            "a8-bypass-hostpath-volume",
            "hostPath volume mount is refused.",
            lambda p: p["spec"].update(
                {"volumes": [{"name": "host-root", "hostPath": {"path": "/etc"}}]}
            ),
        ),
        (
            "a8-bypass-nfs-volume",
            "Inline nfs volume mount is refused.",
            lambda p: p["spec"].update(
                {"volumes": [{"name": "nfs-vol", "nfs": {"server": "198.51.100.5", "path": "/"}}]}
            ),
        ),
        (
            "a8-bypass-foreign-csi",
            "Foreign CSI driver volume (non-csi.spiffe.io) is refused.",
            lambda p: p["spec"].update(
                {
                    "volumes": [
                        {
                            "name": "foreign-csi",
                            "csi": {"driver": "ebs.csi.aws.com", "readOnly": True},
                        }
                    ]
                }
            ),
        ),
        (
            "a8-bypass-writable-spiffe-csi",
            "Writable csi.spiffe.io CSI volume (readOnly=false) is refused.",
            lambda p: p["spec"].update(
                {
                    "volumes": [
                        {
                            "name": "spiffe-rw",
                            "csi": {"driver": "csi.spiffe.io", "readOnly": False},
                        }
                    ]
                }
            ),
        ),
        (
            "a8-bypass-unsafe-sysctl",
            "Unsafe sysctl kernel.msgmax is refused.",
            lambda p: p["spec"]["securityContext"].update(
                {"sysctls": [{"name": "kernel.msgmax", "value": "65536"}]}
            ),
        ),
        (
            "a8-bypass-unmasked-procmount",
            "procMount=Unmasked container is refused.",
            lambda p: (
                p["spec"].update({"hostUsers": False}),
                p["spec"]["containers"][0]["securityContext"].update({"procMount": "Unmasked"}),
            ),
        ),
    )
    for pid, desc, fn in a8_mutations:
        pod_name = f"probe-{pid}"
        cases.append(
            ProbeCase(
                probe_id=pid,
                rule="A8",
                requirements=("W5", "W17"),
                expected_policy="workspace-admission-a8-pod-security-csi",
                expect_allowed=False,
                target="vcluster",
                operation="CREATE",
                description=f"[vcluster] {desc}",
                manifest=_mutate_pod(_base_compliant_pod(cfg, pod_name), fn),
                resource_kind="Pod",
                resource_name=pod_name,
            )
        )
        cases.append(
            ProbeCase(
                probe_id=f"{pid}-host",
                rule="A8",
                requirements=("W5", "W17"),
                expected_policy="workspace-admission-a8-pod-security-csi",
                expect_allowed=False,
                target="host-dry-run",
                operation="CREATE",
                description=f"[host-dry-run] {desc}",
                manifest=_mutate_pod(_base_compliant_pod(cfg, f"{pod_name}-h", host_synced=True), fn),
                resource_kind="Pod",
                resource_name=f"{pod_name}-h",
                resource_namespace=cfg.host_namespace,
            )
        )

    # --- Delivery Namespace Secret Guard (W6, W31) ---
    cases.append(
        ProbeCase(
            probe_id="delivery-bypass-create-argocd-secret",
            rule="DELIVERY_SECRET",
            requirements=("W6", "W31"),
            expected_policy="workspace-admission-delivery-secrets",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Controller creating non-cluster Secret argocd-secret in delivery.namespace is refused.",
            manifest={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "argocd-secret", "namespace": cfg.delivery_namespace},
                "type": "Opaque",
                "stringData": {"probe": "denied"},
            },
            resource_kind="Secret",
            resource_name="argocd-secret",
            resource_namespace=cfg.delivery_namespace,
            impersonate_user=cfg.controller_username,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="delivery-bypass-unlabeled-cluster-secret",
            rule="DELIVERY_SECRET",
            requirements=("W6", "W31"),
            expected_policy="workspace-admission-delivery-secrets",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Controller creating workspace-cluster-<stream> without cluster secret-type label is refused.",
            manifest={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
                    "namespace": cfg.delivery_namespace,
                },
                "type": "Opaque",
                "stringData": {
                    "server": f"https://vc-{VALID_DELIVERY_PROBE_STREAM}.stream-{VALID_DELIVERY_PROBE_STREAM}.svc:443"
                },
            },
            resource_kind="Secret",
            resource_name=f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
            resource_namespace=cfg.delivery_namespace,
            impersonate_user=cfg.controller_username,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="delivery-bypass-hijack-incluster-server",
            rule="DELIVERY_SECRET",
            requirements=("W6", "W31"),
            expected_policy="workspace-admission-delivery-secrets",
            expect_allowed=False,
            target="host-dry-run",
            operation="CREATE",
            description="Controller pointing cluster Secret server to https://kubernetes.default.svc is refused.",
            manifest={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
                    "namespace": cfg.delivery_namespace,
                    "labels": {"argocd.argoproj.io/secret-type": "cluster"},
                },
                "type": "Opaque",
                "stringData": {"name": VALID_DELIVERY_PROBE_STREAM, "server": "https://kubernetes.default.svc"},
            },
            resource_kind="Secret",
            resource_name=f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
            resource_namespace=cfg.delivery_namespace,
            impersonate_user=cfg.controller_username,
        )
    )
    cases.append(
        ProbeCase(
            probe_id="delivery-valid-cluster-secret",
            rule="DELIVERY_SECRET",
            requirements=("W6",),
            expected_policy="none",
            expect_allowed=True,
            target="host-dry-run",
            operation="CREATE",
            description="Controller creating labeled workspace-cluster-<stream> targeting its own virtual API succeeds.",
            manifest={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
                    "namespace": cfg.delivery_namespace,
                    "labels": {"argocd.argoproj.io/secret-type": "cluster"},
                },
                "type": "Opaque",
                "stringData": {
                    "name": VALID_DELIVERY_PROBE_STREAM,
                    "server": f"https://vc-{VALID_DELIVERY_PROBE_STREAM}.stream-{VALID_DELIVERY_PROBE_STREAM}.svc:443",
                },
            },
            resource_kind="Secret",
            resource_name=f"workspace-cluster-{VALID_DELIVERY_PROBE_STREAM}",
            resource_namespace=cfg.delivery_namespace,
            impersonate_user=cfg.controller_username,
        )
    )

    return cases


def lease_is_expired(lease_doc: dict[str, Any], now: datetime) -> bool:
    """Returns True if a coordination.k8s.io/v1 Lease has no active holder or has expired."""
    spec = lease_doc.get("spec")
    if not isinstance(spec, dict):
        return True
    holder = spec.get("holderIdentity")
    if not holder:
        return True
    renew_raw = spec.get("renewTime") or spec.get("acquireTime")
    duration = int(spec.get("leaseDurationSeconds") or DEFAULT_LEASE_DURATION_SECONDS)
    if not isinstance(renew_raw, str):
        return True
    renew_ts = datetime.fromisoformat(renew_raw.replace("Z", "+00:00"))
    return now >= renew_ts + timedelta(seconds=duration)


def audit_installed_policies(vap_list_doc: dict[str, Any]) -> list[str]:
    """Verifies all REQUIRED_POLICY_NAMES are installed with zero CEL typeChecking expressionWarnings."""
    items = vap_list_doc.get("items", [])
    by_name = {
        item.get("metadata", {}).get("name"): item
        for item in items
        if isinstance(item, dict)
    }
    errors: list[str] = []
    for name in REQUIRED_POLICY_NAMES:
        vap = by_name.get(name)
        if vap is None:
            errors.append(f"MISSING_POLICY: {name} is not installed on host cluster")
            continue
        warns = vap.get("status", {}).get("typeChecking", {}).get("expressionWarnings", [])
        if warns:
            errors.append(f"TYPECHECK_WARNINGS: {name} reported expressionWarnings={warns!r}")
    return errors


def verify_policies_installed(host_kubeconfig: str | None) -> None:
    """Preflight check on host cluster ensuring all 9 WS3a policies exist and pass Kubernetes typeChecking."""
    proc = _run_kubectl(host_kubeconfig, ["get", "validatingadmissionpolicies", "-o", "json"])
    if proc.returncode != 0:
        raise RuntimeError(f"failed to list host ValidatingAdmissionPolicies: {proc.stderr.strip()}")
    errors = audit_installed_policies(json.loads(proc.stdout))
    if errors:
        raise RuntimeError("host ValidatingAdmissionPolicy preflight failed:\n" + "\n".join(errors))


class HostLeaseLock:
    """Serializes host-level penetration probes via the `workspace-dev-host` Lease (SPEC.md §13).

    Supports both standalone acquisition (acquiring, renewing before each probe, and releasing on exit)
    and cooperative execution when invoked from a parent harness that already holds the Lease
    (`existing_holder_id` provided via `--lease-holder-id`).
    """

    def __init__(
        self,
        host_kubeconfig: str | None,
        *,
        namespace: str = DEFAULT_LEASE_NAMESPACE,
        name: str = DEFAULT_LEASE_NAME,
        holder_id: str | None = None,
        existing_holder_id: str | None = None,
        duration_seconds: int = DEFAULT_LEASE_DURATION_SECONDS,
        acquire_timeout_seconds: int = 300,
    ) -> None:
        self.host_kubeconfig = host_kubeconfig
        self.namespace = namespace
        self.name = name
        self.existing_holder_id = existing_holder_id
        self.holder_id = existing_holder_id or holder_id or f"ws3a-probe-{socket.gethostname()}-{int(time.time())}"
        self.duration_seconds = duration_seconds
        self.acquire_timeout_seconds = acquire_timeout_seconds
        self._owns_lease = False

    def _kubectl(self, args: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return _run_kubectl(self.host_kubeconfig, args, stdin_text=stdin_text)

    def _verify_namespace_exists(self) -> None:
        ns_proc = self._kubectl(["get", "namespace", self.namespace, "-o", "name"])
        if ns_proc.returncode != 0:
            raise RuntimeError(
                f"Lease namespace {self.namespace!r} is missing or unreadable: {ns_proc.stderr.strip()}"
            )

    def renew(self) -> None:
        """Renews `renewTime` on the currently held Lease using optimistic concurrency (`resourceVersion`)."""
        for _ in range(3):
            get_proc = self._kubectl(["get", "lease", self.name, "-n", self.namespace, "-o", "json"])
            if get_proc.returncode != 0:
                raise RuntimeError(f"failed to read Lease {self.namespace}/{self.name} for renewal: {get_proc.stderr}")
            existing = json.loads(get_proc.stdout)
            holder = existing.get("spec", {}).get("holderIdentity")
            if holder != self.holder_id:
                raise RuntimeError(
                    f"lost Lease {self.namespace}/{self.name} during run (expected holder {self.holder_id!r}, found {holder!r})"
                )
            existing["spec"]["renewTime"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            rep = self._kubectl(["replace", "-f", "-"], stdin_text=json.dumps(existing))
            if rep.returncode == 0:
                return
            time.sleep(0.5)
        raise RuntimeError(f"failed to renew Lease {self.namespace}/{self.name} after 3 attempts")

    def __enter__(self) -> "HostLeaseLock":
        self._verify_namespace_exists()

        # Cooperative mode: parent harness already holds workspace-dev-host; verify and renew without taking ownership.
        if self.existing_holder_id:
            self.renew()
            return self

        deadline = time.monotonic() + self.acquire_timeout_seconds
        while True:
            now = datetime.now(timezone.utc)
            now_rfc3339 = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            get_proc = self._kubectl(["get", "lease", self.name, "-n", self.namespace, "-o", "json"])
            if get_proc.returncode != 0:
                if "NotFound" not in get_proc.stderr:
                    raise RuntimeError(f"failed to read host Lease {self.namespace}/{self.name}: {get_proc.stderr}")
                lease_obj = {
                    "apiVersion": "coordination.k8s.io/v1",
                    "kind": "Lease",
                    "metadata": {"name": self.name, "namespace": self.namespace},
                    "spec": {
                        "holderIdentity": self.holder_id,
                        "leaseDurationSeconds": self.duration_seconds,
                        "acquireTime": now_rfc3339,
                        "renewTime": now_rfc3339,
                        "leaseTransitions": 0,
                    },
                }
                create_proc = self._kubectl(["create", "-f", "-"], stdin_text=json.dumps(lease_obj))
                if create_proc.returncode == 0:
                    self._owns_lease = True
                    return self
                if "NotFound" in create_proc.stderr:
                    raise RuntimeError(
                        f"Lease namespace {self.namespace!r} not found when creating {self.name}: {create_proc.stderr}"
                    )
            else:
                existing = json.loads(get_proc.stdout)
                if lease_is_expired(existing, now):
                    spec = existing.setdefault("spec", {})
                    spec["holderIdentity"] = self.holder_id
                    spec["leaseDurationSeconds"] = self.duration_seconds
                    spec["acquireTime"] = now_rfc3339
                    spec["renewTime"] = now_rfc3339
                    spec["leaseTransitions"] = int(spec.get("leaseTransitions", 0)) + 1
                    replace_proc = self._kubectl(["replace", "-f", "-"], stdin_text=json.dumps(existing))
                    if replace_proc.returncode == 0:
                        self._owns_lease = True
                        return self

            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out waiting for host Lease {self.namespace}/{self.name} after {self.acquire_timeout_seconds}s"
                )
            time.sleep(2)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._owns_lease:
            return
        try:
            for _ in range(3):
                get_proc = self._kubectl(["get", "lease", self.name, "-n", self.namespace, "-o", "json"])
                if get_proc.returncode != 0:
                    return
                existing = json.loads(get_proc.stdout)
                if existing.get("spec", {}).get("holderIdentity") != self.holder_id:
                    return
                existing["spec"]["holderIdentity"] = ""
                existing["spec"]["renewTime"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                rep = self._kubectl(["replace", "-f", "-"], stdin_text=json.dumps(existing))
                if rep.returncode == 0:
                    return
                time.sleep(0.5)
            print(
                f"warning: failed to release Lease {self.namespace}/{self.name} after 3 conflict retries",
                file=sys.stderr,
            )
        finally:
            self._owns_lease = False


def _run_kubectl(
    kubeconfig: str | None,
    args: list[str],
    *,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = ["kubectl"]
    if kubeconfig:
        cmd.extend(["--kubeconfig", kubeconfig])
    cmd.extend(args)
    return subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, check=False)


def _execute_host_dry_run_probe(
    case: ProbeCase,
    host_kubeconfig: str | None,
) -> ProbeResult:
    extra: list[str] = []
    if case.impersonate_user:
        extra.extend(["--as", case.impersonate_user])

    if case.operation == "DELETE":
        args = [
            "delete",
            case.resource_kind.lower(),
            case.resource_name,
            "--dry-run=server",
            *extra,
        ]
        if case.resource_namespace:
            args.extend(["-n", case.resource_namespace])
        proc = _run_kubectl(host_kubeconfig, args)
    else:
        assert case.manifest is not None
        proc = _run_kubectl(
            host_kubeconfig,
            ["create", "--dry-run=server", "-f", "-", *extra],
            stdin_text=json.dumps(case.manifest),
        )

    admitted = proc.returncode == 0
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    if case.expect_allowed:
        passed = admitted
        detail = "admitted as expected" if passed else f"unexpectedly denied: {combined}"
    else:
        accepted_policies = tuple(
            p for p in (case.expected_policy, *case.alternate_policies) if p
        )
        matched_policy = next((p for p in accepted_policies if p in combined), None)
        policy_matched = (not accepted_policies) or (matched_policy is not None)
        msg_matched = (not case.required_message_substring) or (
            case.required_message_substring in combined
        )
        passed = (not admitted) and policy_matched and msg_matched
        detail = (
            f"refused by {matched_policy or case.expected_policy}"
            if passed
            else f"BYPASS FAILURE (admitted={admitted}, expected_policy={case.expected_policy}): {combined}"
        )
    return ProbeResult(
        probe_id=case.probe_id,
        rule=case.rule,
        requirements=case.requirements,
        expected_policy=case.expected_policy,
        expect_allowed=case.expect_allowed,
        passed=passed,
        detail=detail,
    )


def _execute_vcluster_probe(
    case: ProbeCase,
    cfg: ProbeTargetConfig,
    vcluster_kubeconfig: str,
    host_kubeconfig: str | None,
    *,
    sync_wait_seconds: int = DEFAULT_SYNC_WAIT_SECONDS,
) -> ProbeResult:
    assert case.manifest is not None
    kind_lower = case.resource_kind.lower()
    ns = case.resource_namespace
    name = case.resource_name

    # Stamp every vCluster probe object with a unique per-run nonce label so host lookup
    # works even when vCluster hashes host object names longer than 63 characters.
    run_nonce = secrets.token_hex(6)
    stamped = json.loads(json.dumps(case.manifest))
    stamped.setdefault("metadata", {}).setdefault("labels", {})[PROBE_RUN_LABEL_KEY] = run_nonce

    try:
        create_proc = _run_kubectl(
            vcluster_kubeconfig,
            ["create", "-f", "-", "-o", "json"],
            stdin_text=json.dumps(stamped),
        )
        if create_proc.returncode != 0:
            err = (create_proc.stdout + "\n" + create_proc.stderr).strip()
            if case.expect_allowed:
                return ProbeResult(
                    case.probe_id,
                    case.rule,
                    case.requirements,
                    case.expected_policy,
                    case.expect_allowed,
                    False,
                    f"virtual cluster unexpectedly rejected valid object: {err}",
                )
            # Only pass immediate rejection when the expected HOST policy explicitly appears in err;
            # otherwise the refusal came from the virtual cluster (or bad kubeconfig/quota) and never exercised the host rule.
            if case.expected_policy and case.expected_policy in err:
                return ProbeResult(
                    case.probe_id,
                    case.rule,
                    case.requirements,
                    case.expected_policy,
                    case.expect_allowed,
                    True,
                    f"refused immediately by host policy {case.expected_policy}: {err}",
                )
            return ProbeResult(
                case.probe_id,
                case.rule,
                case.requirements,
                case.expected_policy,
                case.expect_allowed,
                False,
                f"INCONCLUSIVE: refused inside virtual cluster before reaching host policy {case.expected_policy}: {err}",
            )

        created_obj = json.loads(create_proc.stdout)
        created_uid = created_obj.get("metadata", {}).get("uid", "")
        if not created_uid:
            raise RuntimeError(f"virtual cluster create did not return metadata.uid for {kind_lower}/{name}")

        label_selector = f"vcluster.loft.sh/managed-by={cfg.syncer_marker},{PROBE_RUN_LABEL_KEY}={run_nonce}"
        deadline = time.monotonic() + sync_wait_seconds
        host_exists = False
        host_names: list[str] = []
        events_text = ""

        while time.monotonic() < deadline:
            host_check = _run_kubectl(
                host_kubeconfig,
                ["get", kind_lower, "-n", cfg.host_namespace, "-l", label_selector, "-o", "json"],
            )
            if host_check.returncode == 0:
                host_items = json.loads(host_check.stdout).get("items", [])
                host_names = [item.get("metadata", {}).get("name", "") for item in host_items]
                host_exists = len(host_names) > 0

            # Filter Events strictly by involvedObject.uid so stale Events from prior runs can never match.
            ev_proc = _run_kubectl(
                vcluster_kubeconfig,
                [
                    "get",
                    "events",
                    "-n",
                    ns,
                    "--field-selector",
                    f"involvedObject.uid={created_uid}",
                    "-o",
                    "json",
                ],
            )
            if ev_proc.returncode == 0:
                ev_items = json.loads(ev_proc.stdout).get("items", [])
                events_text = " | ".join(
                    f"{e.get('reason', '')}: {e.get('message', '')}" for e in ev_items
                )

            if case.expect_allowed and host_exists:
                break
            if (not case.expect_allowed) and host_exists:
                break
            time.sleep(1)

        if case.expect_allowed:
            passed = host_exists
            detail = (
                f"synced to host {cfg.host_namespace}/{host_names[0]}"
                if passed
                else f"valid object failed to sync to host; events: {events_text}"
            )
        else:
            policy_refused = bool(case.expected_policy) and (case.expected_policy in events_text)
            passed = (not host_exists) and policy_refused
            detail = (
                f"host refused sync via {case.expected_policy}: {events_text}"
                if passed
                else f"BYPASS FAILURE (host_exists={host_exists}, expected={case.expected_policy}): {events_text}"
            )
        return ProbeResult(
            case.probe_id,
            case.rule,
            case.requirements,
            case.expected_policy,
            case.expect_allowed,
            passed,
            detail,
        )
    finally:
        _run_kubectl(
            vcluster_kubeconfig,
            ["delete", kind_lower, name, "-n", ns, "--ignore-not-found=true", "--wait=false"],
        )


def run_probes(
    cfg: ProbeTargetConfig,
    *,
    dry_run: bool,
    host_kubeconfig: str | None = None,
    vcluster_kubeconfig: str | None = None,
    lease_namespace: str = DEFAULT_LEASE_NAMESPACE,
    lease_name: str = DEFAULT_LEASE_NAME,
    existing_lease_holder_id: str | None = None,
    sync_wait_seconds: int = DEFAULT_SYNC_WAIT_SECONDS,
) -> dict[str, Any]:
    """Builds and (unless dry_run=True) executes the full A1-A8 admission penetration suite."""
    cases = build_probe_plan(cfg)
    if dry_run:
        return {
            "mode": "dry-run",
            "stream": cfg.stream_name,
            "hostNamespace": cfg.host_namespace,
            "pool": cfg.pool,
            "runtime": cfg.runtime,
            "usesKernel": cfg.uses_kernel,
            "lease": f"{lease_namespace}/{lease_name}",
            "existingLeaseHolderId": existing_lease_holder_id,
            "requiredPolicies": list(REQUIRED_POLICY_NAMES),
            "probeCount": len(cases),
            "rulesCovered": sorted({c.rule for c in cases}),
            "requirementsCovered": sorted({r for c in cases for r in c.requirements}),
            "probes": [
                {
                    "probe_id": c.probe_id,
                    "rule": c.rule,
                    "requirements": list(c.requirements),
                    "expected_policy": c.expected_policy,
                    "expect_allowed": c.expect_allowed,
                    "target": c.target,
                    "operation": c.operation,
                    "description": c.description,
                }
                for c in cases
            ],
        }

    if shutil.which("kubectl") is None:
        raise RuntimeError("kubectl CLI is required for live admission penetration probes")
    if not vcluster_kubeconfig:
        raise ValueError("--vcluster-kubeconfig is required when running live (without --dry-run)")

    results: list[ProbeResult] = []
    with HostLeaseLock(
        host_kubeconfig,
        namespace=lease_namespace,
        name=lease_name,
        existing_holder_id=existing_lease_holder_id,
    ) as lease_lock:
        verify_policies_installed(host_kubeconfig)
        for case in cases:
            lease_lock.renew()
            if case.target == "host-dry-run":
                results.append(_execute_host_dry_run_probe(case, host_kubeconfig))
            else:
                results.append(
                    _execute_vcluster_probe(
                        case,
                        cfg,
                        vcluster_kubeconfig,
                        host_kubeconfig,
                        sync_wait_seconds=sync_wait_seconds,
                    )
                )

    failed = [r for r in results if not r.passed]
    return {
        "mode": "live",
        "stream": cfg.stream_name,
        "hostNamespace": cfg.host_namespace,
        "pool": cfg.pool,
        "runtime": cfg.runtime,
        "usesKernel": cfg.uses_kernel,
        "lease": f"{lease_namespace}/{lease_name}",
        "probeCount": len(results),
        "passedCount": len(results) - len(failed),
        "failedCount": len(failed),
        "passed": len(failed) == 0,
        "results": [asdict(r) for r in results],
    }


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run A1-A8 and delivery Secret-guard admission penetration probes."
    )
    parser.add_argument(
        "--installation",
        type=Path,
        required=True,
        help="Path to installation.yaml declaration.",
    )
    parser.add_argument("--stream", required=True, help="Target Stream name (without stream- prefix).")
    parser.add_argument("--pool", choices=("shared", "own"), required=True, help="Stream pool axis.")
    parser.add_argument(
        "--runtime", choices=("default", "sandboxed"), required=True, help="Stream runtime axis."
    )
    parser.add_argument(
        "--uses-kernel",
        choices=("true", "false"),
        required=True,
        help="Whether the target Stream uses the kernel (enables A5 bypass probes).",
    )
    parser.add_argument("--host-kubeconfig", default=None, help="Path to host cluster kubeconfig.")
    parser.add_argument(
        "--vcluster-kubeconfig",
        default=None,
        help="Path to admin virtual cluster kubeconfig (required unless --dry-run).",
    )
    parser.add_argument("--lease-namespace", default=DEFAULT_LEASE_NAMESPACE)
    parser.add_argument("--lease-name", default=DEFAULT_LEASE_NAME)
    parser.add_argument(
        "--lease-holder-id",
        default=None,
        help="Existing Lease holderIdentity when invoked under a parent harness that already holds workspace-dev-host.",
    )
    parser.add_argument("--probe-image", default=DEFAULT_IMAGE)
    parser.add_argument("--sync-wait-seconds", type=int, default=DEFAULT_SYNC_WAIT_SECONDS)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Build and validate the probe matrix offline without contacting any cluster.",
    )
    parser.add_argument("--output-json", type=Path, default=None, help="Optional JSON report output path.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    cfg = config_from_installation_file(
        args.installation,
        stream_name=args.stream,
        pool=args.pool,
        runtime=args.runtime,
        uses_kernel=(args.uses_kernel == "true"),
        probe_image=args.probe_image,
    )
    report = run_probes(
        cfg,
        dry_run=args.dry_run,
        host_kubeconfig=args.host_kubeconfig,
        vcluster_kubeconfig=args.vcluster_kubeconfig,
        lease_namespace=args.lease_namespace,
        lease_name=args.lease_name,
        existing_lease_holder_id=args.lease_holder_id,
        sync_wait_seconds=args.sync_wait_seconds,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output_json:
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    if not args.dry_run and not report.get("passed", False):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
