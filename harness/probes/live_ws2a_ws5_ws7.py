#!/usr/bin/env python3
# Feature: WS2a, WS5, WS7
"""Opt-in live k3s + vCluster 0.38.0 verification runner for WS2a (#9), WS5 (#16), and WS7 (#18)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping, Sequence
import uuid

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.probes.early.probes import default_command_runner, load_ring_defaults  # noqa: E402
from harness.probes.e2e_kernel.models import CheckRecord, compute_teardown_diff  # noqa: E402
from harness.probes.e2e_kernel.sandbox import (  # noqa: E402
    LiveVClusterHandle,
    build_synthetic_installation_doc,
    build_synthetic_stream_doc,
    render_vcluster_and_boundary_charts,
    rewrite_kubeconfig_local,
    snapshot_namespace_resources,
    snapshot_processes,
)
from harness.runner.cli import execute_dry_run, run_live_sandbox_lease_smoke  # noqa: E402
from harness.runner.lease import DEFAULT_LEASE_NAMESPACE  # noqa: E402
from harness.runner.report import validate_report  # noqa: E402
from harness.runner.teardown import (  # noqa: E402
    KUBECTL_RESOURCE_MAP,
    ClusterResource,
    KubectlTeardownBackend,
    _escape_jsonpath_label,
    verify_teardown,
)

RESERVED_NAMESPACES: frozenset[str] = frozenset(
    {
        DEFAULT_LEASE_NAMESPACE,
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
    }
)
EXPECTED_VCLUSTER_CHART_VERSION = "0.38.0"
PROOF_PR_NUMBER = 91618
WORKLOAD_DEPLOYMENT_NAME = "ws7-workload"
WORKLOAD_POD_PREFIX = f"{WORKLOAD_DEPLOYMENT_NAME}-"


@dataclass(frozen=True)
class SuiteResult:
    suite: str
    passed: bool
    elapsed_ms: int
    checks: tuple[CheckRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite,
            "passed": self.passed,
            "elapsedMs": self.elapsed_ms,
            "checks": [
                {
                    "name": c.name,
                    "passed": c.passed,
                    "detail": c.detail,
                    "elapsedMs": c.elapsed_ms,
                }
                for c in self.checks
            ],
        }


def validate_live_namespace(namespace: str) -> str:
    cleaned = namespace.strip()
    if not cleaned:
        raise ValueError("--live-namespace must be a non-empty Kubernetes namespace")
    if cleaned in RESERVED_NAMESPACES or cleaned.startswith("stream-"):
        raise ValueError(
            f"refusing live proof against reserved or production-shaped namespace {cleaned!r}"
        )
    return cleaned


def _kubectl_cmd(kube_context: str | None, *args: str) -> list[str]:
    base = ["kubectl", "--context", kube_context] if kube_context else ["kubectl"]
    return base + list(args)


def _materialize_context_kubeconfig(kube_context: str, work_dir: Path) -> Path:
    """Exports an isolated 0600 kubeconfig locked to `kube_context` so Rust `kube::Config::infer()` targets it."""
    res = subprocess.run(
        ["kubectl", "config", "view", "--minify", "--flatten", "--context", kube_context],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0 or not res.stdout.strip():
        err = res.stderr.strip() or res.stdout.strip() or f"rc={res.returncode}"
        raise RuntimeError(
            f"failed to materialize isolated kubeconfig for --kube-context {kube_context!r}: {err}"
        )
    out_path = work_dir / f"host-context-{uuid.uuid4().hex[:8]}.kubeconfig"
    fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(res.stdout)
    except Exception:
        out_path.unlink(missing_ok=True)
        raise
    out_path.chmod(0o600)
    return out_path


class SandboxNamespaceTeardownBackend(KubectlTeardownBackend):
    """Real kubectl-backed teardown backend scoped to a single sandbox namespace (no cluster-wide RBAC needed)."""

    def __init__(
        self,
        namespace: str,
        *,
        context: str | None = None,
    ) -> None:
        clean_ns = validate_live_namespace(namespace)
        super().__init__(context=context, allowed_namespaces=[clean_ns])
        self._sandbox_namespace = clean_ns

    def _list_secrets_metadata_only(self, label_prefix: str | None) -> list[ClusterResource]:
        stream_key = f"{label_prefix}/stream" if label_prefix else ""
        escaped_stream = _escape_jsonpath_label(stream_key) if stream_key else ""
        stream_expr = f"{{.metadata.labels.{escaped_stream}}}" if escaped_stream else ""
        jsonpath = (
            "{range .items[*]}{.metadata.namespace}{\"\\t\"}{.metadata.name}{\"\\t\"}"
            f"{stream_expr}"
            "{\"\\t\"}{.metadata.labels.vcluster\\.loft\\.sh/managed-by}{\"\\n\"}{end}"
        )
        res = self._run(
            ["get", "secrets", "-n", self._sandbox_namespace, "-o", f"jsonpath={jsonpath}"]
        )
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            raise RuntimeError(
                f"kubectl get secrets -n {self._sandbox_namespace} (metadata-only) failed: {err}"
            )
        out: list[ClusterResource] = []
        for line in res.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            while len(parts) < 4:
                parts.append("")
            ns, name, stream_val, managed_val = parts[0], parts[1], parts[2], parts[3]
            labels: dict[str, str] = {}
            if stream_key and stream_val:
                labels[stream_key] = stream_val
            if managed_val:
                labels["vcluster.loft.sh/managed-by"] = managed_val
            out.append(
                ClusterResource(
                    kind="Secret",
                    name=name,
                    namespace=ns,
                    scope="namespaced",
                    labels=labels,
                )
            )
        return out

    def list_resources(
        self,
        kind: str,
        scope: str,
        *,
        delivery_namespace: str | None = None,
        label_prefix: str | None = None,
    ) -> list[ClusterResource]:
        if scope == "cluster":
            # Namespace-scoped sandbox slots intentionally lack cluster-wide RBAC.
            return []
        if kind == "Secret":
            return self._list_secrets_metadata_only(label_prefix)

        resource_spec = KUBECTL_RESOURCE_MAP.get(kind)
        if resource_spec is None:
            raise ValueError(f"unsupported teardown scan kind {kind!r}")
        plural, optional_crd = resource_spec
        res = self._run(["get", plural, "-n", self._sandbox_namespace, "-o", "json"])
        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            low = err.lower()
            if (
                optional_crd
                and res.returncode != 127
                and (
                    "the server doesn't have a resource type" in low
                    or "no matches for kind" in low
                )
            ):
                return []
            raise RuntimeError(
                f"kubectl get {plural} -n {self._sandbox_namespace} failed (rc={res.returncode}): {err}"
            )
        payload = json.loads(res.stdout)
        items = payload.get("items", [])
        return [
            ClusterResource.from_k8s_dict(item, kind, scope)
            for item in items
            if isinstance(item, Mapping)
        ]


def _run_cmd_in_new_pgrp(
    cmd: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_seconds: int,
) -> tuple[int, str, str, bool]:
    """Runs a subprocess in its own process group and kills the entire group on timeout/interrupt."""
    proc = subprocess.Popen(
        list(cmd),
        env=dict(env),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise
    return proc.returncode, stdout or "", stderr or "", timed_out


def _precompile_rust_test_targets(
    targets: Sequence[str],
    *,
    timeout_seconds: int = 600,
) -> tuple[bool, str, int]:
    """Pre-compiles Rust integration test binaries before booting a vCluster so build time never eats live timeouts."""
    t0 = time.monotonic_ns()
    cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(REPO_ROOT / "controller" / "Cargo.toml"),
        "--locked",
        "--no-run",
    ]
    for target in targets:
        cmd.extend(["--test", target])
    rc, stdout, stderr, timed_out = _run_cmd_in_new_pgrp(
        cmd,
        env=os.environ,
        timeout_seconds=timeout_seconds,
    )
    elapsed_ms = int((time.monotonic_ns() - t0) // 1_000_000)
    combined = (stdout + "\n" + stderr).strip()
    if timed_out:
        return False, f"cargo precompile timed out after {timeout_seconds}s", elapsed_ms
    tail = " | ".join(combined.splitlines()[-8:])[:320]
    return rc == 0, f"rc={rc} targets={list(targets)} {tail}".strip(), elapsed_ms


def _run_rust_ignored_test(
    *,
    test_target: str,
    test_name: str,
    env_overrides: Mapping[str, str],
    timeout_seconds: int = 240,
) -> tuple[bool, str, int]:
    t0 = time.monotonic_ns()
    env = dict(os.environ)
    env.update(env_overrides)
    cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(REPO_ROOT / "controller" / "Cargo.toml"),
        "--locked",
        "--test",
        test_target,
        test_name,
        "--",
        "--exact",
        "--ignored",
        "--nocapture",
    ]
    rc, stdout, stderr, timed_out = _run_cmd_in_new_pgrp(
        cmd,
        env=env,
        timeout_seconds=timeout_seconds,
    )
    elapsed_ms = int((time.monotonic_ns() - t0) // 1_000_000)
    if timed_out:
        return False, f"timed out after {timeout_seconds}s (process group terminated)", elapsed_ms
    combined = (stdout + "\n" + stderr).strip()
    ok = (
        rc == 0
        and f"test {test_name} ... ok" in stdout
        and "1 passed; 0 failed" in stdout
    )
    tail = " | ".join(combined.splitlines()[-10:])[:360]
    return ok, tail, elapsed_ms


def _apply_boundary_coredns_service(
    vc: LiveVClusterHandle,
    boundary_docs: Sequence[Mapping[str, Any]],
    *,
    namespace: str,
    release_name: str,
) -> bool:
    target_name = f"kube-dns-x-kube-system-x-{release_name}"
    svc = next(
        (
            d
            for d in boundary_docs
            if d.get("kind") == "Service" and (d.get("metadata") or {}).get("name") == target_name
        ),
        None,
    )
    if svc is None:
        return False
    svc_copy = json.loads(json.dumps(svc))
    svc_copy["metadata"]["namespace"] = namespace
    res = vc._kubectl(
        "apply",
        "-n",
        namespace,
        "-f",
        "-",
        stdin_text=yaml.safe_dump(svc_copy, sort_keys=False),
    )
    return res.returncode == 0


def _build_workload_deployment_manifest(*, name: str, image: str) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "automountServiceAccountToken": False,
                    "terminationGracePeriodSeconds": 5,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "fsGroup": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "worker",
                            "image": image,
                            "command": ["sh", "-c", "sleep 600"],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "runAsUser": 65532,
                                "runAsGroup": 65532,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "resources": {
                                "requests": {"cpu": "20m", "memory": "32Mi"},
                                "limits": {"cpu": "50m", "memory": "64Mi"},
                            },
                        }
                    ],
                },
            },
        },
    }


def _build_live_installation_doc() -> dict[str, Any]:
    return build_synthetic_installation_doc(
        installation_name="kestrel-live",
        factory_name="kestrel-fac",
        label_prefix="ws.kestrellive.example",
        entry_domain="streams.kestrellive.example",
        delivery_namespace="delivery-live",
        controller_namespace="ctrl-live",
        controller_sa="workspace-controller",
        repo_slug="kestrel-org/declarations",
        with_core=True,
        trust_domain="trust.kestrellive.example",
        ring_defaults=load_ring_defaults(),
    )


def run_ws2a_live_proof(
    namespace: str,
    *,
    kube_context: str | None = None,
) -> SuiteResult:
    """Proves real coordination.k8s.io/v1 Lease lifecycle, dry-run preflight, planted leak, and zero-leak diff."""
    namespace = validate_live_namespace(namespace)
    t_suite = time.monotonic_ns()
    checks: list[CheckRecord] = []
    suffix = uuid.uuid4().hex[:6]
    inst_doc = _build_live_installation_doc()
    label_prefix = str(inst_doc["installation"]["labelPrefix"])
    delivery_ns = str(inst_doc["installation"]["delivery"]["namespace"])

    baseline_res, base_errs = snapshot_namespace_resources(namespace, kube_context=kube_context)
    baseline_procs, base_proc_errs = snapshot_processes()
    checks.append(
        CheckRecord(
            "ws2a_baseline_snapshot",
            len(base_errs) == 0 and len(base_proc_errs) == 0,
            f"existing_resources={len(baseline_res)} errs={base_errs + base_proc_errs}",
        )
    )

    leak_cm_name = f"ws2a-planted-leak-{suffix}"
    try:
        # 1. Real coordination.k8s.io/v1 Lease acquire, contention refusal, renew, release, handoff, cleanup.
        t0 = time.monotonic_ns()
        lease_name = f"ws2a-live-lease-{suffix}"
        try:
            rec = run_live_sandbox_lease_smoke(
                namespace,
                lease_name,
                PROOF_PR_NUMBER,
                context=kube_context,
            )
            checks.append(
                CheckRecord(
                    "ws2a_real_k8s_lease_acquire_contend_renew_release",
                    rec.acquired and rec.namespace == namespace and rec.lease_name == lease_name,
                    f"lease={namespace}/{lease_name} holder={rec.holder_identity} rv={rec.resource_version}",
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(
                CheckRecord(
                    "ws2a_real_k8s_lease_acquire_contend_renew_release",
                    False,
                    f"{type(exc).__name__}: {exc}",
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )

        # 2. WS2a CLI dry-run pipeline (WS0c preflight + 6-stream PR matrix + live sandbox Lease + schema check).
        t0 = time.monotonic_ns()
        try:
            rc, report = execute_dry_run(
                installation_doc=inst_doc,
                pr_number=PROOF_PR_NUMBER,
                changed_paths=["charts/installation/templates/applicationset.yaml"],
                live_sandbox_lease_ns=namespace,
                live_sandbox_lease_name=f"ws2a-dry-lease-{suffix}",
                kube_context=kube_context,
            )
            schema_errs = validate_report(report)
            checks.append(
                CheckRecord(
                    "ws2a_cli_dry_run_preflight_matrix_and_live_lease",
                    rc == 0
                    and not schema_errs
                    and report.get("overallStatus") == "PASS"
                    and report.get("preflight", {}).get("status") == "PASS"
                    and report.get("matrix", {}).get("streamCount") == 6
                    and bool((report.get("lease") or {}).get("acquired")),
                    f"rc={rc} mode={report.get('executionMode')} preflight={report.get('preflight', {}).get('status')} "
                    f"streams={report.get('matrix', {}).get('streamCount')} schema_errs={len(schema_errs)}",
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(
                CheckRecord(
                    "ws2a_cli_dry_run_preflight_matrix_and_live_lease",
                    False,
                    f"{type(exc).__name__}: {exc}",
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )

        # 3. Live planted-fault leak detection via real kubectl-backed teardown backend -> delete -> clean verify.
        t0 = time.monotonic_ns()
        try:
            cm_manifest = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": leak_cm_name,
                    "namespace": namespace,
                    "labels": {f"{label_prefix}/stream": f"pr{PROOF_PR_NUMBER}-core-offer"},
                },
                "data": {"probe": "planted-leak"},
            }
            apply_res = subprocess.run(
                _kubectl_cmd(kube_context, "apply", "-f", "-"),
                input=yaml.safe_dump(cm_manifest, sort_keys=False),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            planted_ok = False
            cleaned_ok = False
            detail = f"apply_rc={apply_res.returncode}"
            if apply_res.returncode == 0:
                live_backend = SandboxNamespaceTeardownBackend(namespace, context=kube_context)
                audit_leak = verify_teardown(
                    live_backend,
                    PROOF_PR_NUMBER,
                    label_prefix=label_prefix,
                    delivery_namespace=delivery_ns,
                )
                planted_ok = (not audit_leak.ok) and any(
                    obj.name == leak_cm_name for obj in audit_leak.leaked_objects
                )

                live_backend.delete_namespaced_resource("ConfigMap", namespace, leak_cm_name)
                # Wait briefly for deletion to propagate so verify_teardown sees live state.
                deadline = time.monotonic() + 15.0
                audit_clean = verify_teardown(
                    live_backend,
                    PROOF_PR_NUMBER,
                    label_prefix=label_prefix,
                    delivery_namespace=delivery_ns,
                )
                while not audit_clean.ok and time.monotonic() < deadline:
                    time.sleep(0.5)
                    audit_clean = verify_teardown(
                        live_backend,
                        PROOF_PR_NUMBER,
                        label_prefix=label_prefix,
                        delivery_namespace=delivery_ns,
                    )
                cleaned_ok = audit_clean.ok and len(audit_clean.leaked_objects) == 0
                detail = (
                    f"backend=SandboxNamespaceTeardownBackend planted_detected={planted_ok} "
                    f"leaks_planted={len(audit_leak.leaked_objects)} "
                    f"clean_after_delete={cleaned_ok} leaks_clean={len(audit_clean.leaked_objects)}"
                )
            checks.append(
                CheckRecord(
                    "ws2a_live_planted_leak_detection_and_clean_verify",
                    planted_ok and cleaned_ok,
                    detail,
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(
                CheckRecord(
                    "ws2a_live_planted_leak_detection_and_clean_verify",
                    False,
                    f"{type(exc).__name__}: {exc}",
                    int((time.monotonic_ns() - t0) // 1_000_000),
                )
            )
    finally:
        default_command_runner(
            _kubectl_cmd(
                kube_context,
                "delete",
                "configmap",
                leak_cm_name,
                "-n",
                namespace,
                "--ignore-not-found=true",
            ),
            30,
        )

    final_res, final_errs = snapshot_namespace_resources(namespace, kube_context=kube_context)
    final_procs, final_proc_errs = snapshot_processes()
    diff = compute_teardown_diff(
        baseline_res,
        final_res,
        baseline_procs,
        final_procs,
        scan_errors=list(base_errs) + list(base_proc_errs) + list(final_errs) + list(final_proc_errs),
    )
    checks.append(
        CheckRecord(
            "ws2a_zero_leak_teardown_diff",
            diff.ok,
            f"leaked_resources={list(diff.leaked_resources)} leaked_procs={list(diff.leaked_processes)} "
            f"scan_errs={list(diff.scan_errors)}",
        )
    )
    elapsed_ms = int((time.monotonic_ns() - t_suite) // 1_000_000)
    return SuiteResult("ws2a", all(c.passed for c in checks), elapsed_ms, tuple(checks))


def run_ws5_ws7_live_proof(
    namespace: str,
    *,
    run_ws5: bool,
    run_ws7: bool,
    kube_context: str | None = None,
) -> list[SuiteResult]:
    """Boots one real vCluster 0.38.0 in `namespace` and runs live WS5 (#16) and/or WS7 (#18) proofs."""
    namespace = validate_live_namespace(namespace)
    results: list[SuiteResult] = []
    suffix = uuid.uuid4().hex[:6]
    stream_name = f"live-{suffix}"
    release_name = f"vc-{stream_name}"
    ring_defaults = load_ring_defaults()
    chart_ver = str(ring_defaults["vclusterChart"]["version"])
    probe_image = str(ring_defaults["defaultRing"]["images"]["rewriteHosts"]["ref"])
    inst_doc = _build_live_installation_doc()
    stream_doc = build_synthetic_stream_doc(
        stream_name=stream_name,
        lifecycle="active",
        uses_kernel=False,
    )

    baseline_res, base_errs = snapshot_namespace_resources(namespace, kube_context=kube_context)
    baseline_procs, base_proc_errs = snapshot_processes()
    ws5_checks: list[CheckRecord] = []
    ws7_checks: list[CheckRecord] = []
    t_ws5 = time.monotonic_ns()
    t_ws7 = time.monotonic_ns()

    # Pre-compile Rust test targets before booting vCluster so cold builds never eat live timeouts.
    targets: list[str] = []
    if run_ws5:
        targets.append("delivery_tests")
    if run_ws7:
        targets.append("lifecycle_rbac_tests")
    if targets:
        pre_ok, pre_detail, pre_ms = _precompile_rust_test_targets(targets)
        if not pre_ok:
            fail_rec = CheckRecord("rust_live_test_precompile", False, pre_detail, pre_ms)
            if run_ws5:
                results.append(SuiteResult("ws5", False, pre_ms, (fail_rec,)))
            if run_ws7:
                results.append(SuiteResult("ws7", False, pre_ms, (fail_rec,)))
            return results

    vc: LiveVClusterHandle | None = None
    with tempfile.TemporaryDirectory(prefix=f"ws-live-91618-{suffix}-") as tmpdir:
        tmp = Path(tmpdir)
        host_kube_env: dict[str, str] = {}
        try:
            if kube_context:
                host_kc = _materialize_context_kubeconfig(kube_context, tmp)
                host_kube_env["KUBECONFIG"] = str(host_kc)

            t0 = time.monotonic_ns()
            _, adapted_vc, boundary_docs = render_vcluster_and_boundary_charts(
                installation_doc=inst_doc,
                stream_doc=stream_doc,
                namespace=namespace,
                ring_defaults=ring_defaults,
            )
            vc = LiveVClusterHandle(
                namespace=namespace,
                stream_name=stream_name,
                release_name=release_name,
                entry_domain=str(inst_doc["installation"]["entry"]["domain"]),
                work_dir=tmp,
                kube_context=kube_context,
                timeout_seconds=240,
            )
            vc.create(adapted_vc, chart_version=chart_ver)
            boot_ms = int((time.monotonic_ns() - t0) // 1_000_000)
            boot_ok = (
                chart_ver == EXPECTED_VCLUSTER_CHART_VERSION
                and bool(vc.access_kubeconfig_raw)
                and vc.local_kubeconfig_path is not None
            )
            boot_check = CheckRecord(
                "vcluster_0_37_7_boot_and_exported_access",
                boot_ok,
                f"release={release_name} chart={chart_ver} expected={EXPECTED_VCLUSTER_CHART_VERSION} "
                f"local_port={vc.local_port}",
                boot_ms,
            )
            if run_ws5:
                ws5_checks.append(boot_check)
            if run_ws7:
                ws7_checks.append(boot_check)

            if vc.local_kubeconfig_path is None:
                raise RuntimeError("vCluster boot completed without exporting a local kubeconfig path")

            if run_ws5:
                t_ws5 = time.monotonic_ns()
                # 1. Host k3s namespace §5.6 write-only RBAC smoke test.
                ok_k3s, detail_k3s, ms_k3s = _run_rust_ignored_test(
                    test_target="delivery_tests",
                    test_name="live_k3s_delivery_secret_smoke_test",
                    env_overrides={**host_kube_env, "LIVE_K3S_NAMESPACE": namespace},
                )
                ws5_checks.append(
                    CheckRecord("ws5_live_k3s_spec_rbac_smoke", ok_k3s, detail_k3s, ms_k3s)
                )

                # 2. Full lifecycle against REAL vCluster 0.38.0 exported access kubeconfig:
                #    active -> live TLS auth -> noop -> rotate (unowned untouched) -> sleeping -> wake -> detached.
                canonical_kc = rewrite_kubeconfig_local(
                    vc.access_kubeconfig_raw,
                    local_port=443,
                    server_url=f"https://{release_name}.stream-{stream_name}.svc:443",
                )
                canonical_kc_path = tmp / f"{release_name}-canonical.kubeconfig"
                canonical_kc_path.write_text(canonical_kc, encoding="utf-8")
                canonical_kc_path.chmod(0o600)

                ok_vc, detail_vc, ms_vc = _run_rust_ignored_test(
                    test_target="delivery_tests",
                    test_name="live_vcluster_delivery_reconciler_full_lifecycle_proof",
                    env_overrides={
                        "WS5_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WS5_LIVE_EXPORTED_KUBECONFIG": str(canonical_kc_path),
                        "WS5_LIVE_STREAM_NAME": stream_name,
                    },
                )
                ws5_checks.append(
                    CheckRecord(
                        "ws5_live_vcluster_active_rotate_sleep_wake_detached",
                        ok_vc,
                        detail_vc,
                        ms_vc,
                    )
                )

            if run_ws7:
                t_ws7 = time.monotonic_ns()
                # 1. Live virtual RBAC proof: gitops (SAR get/list allow, create/delete/secrets deny,
                #    rogue aggregationRule + direct-rule self-heal) & admin (SAR get/list/create/delete/secrets
                #    allow, immutable roleRef / preserved UID) & W8 second-object refusal.
                ok_rbac, detail_rbac, ms_rbac = _run_rust_ignored_test(
                    test_target="lifecycle_rbac_tests",
                    test_name="live_real_vcluster_rbac_reconciler_proof",
                    env_overrides={
                        "WS7_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WS7_LIVE_STREAM_NAME": stream_name,
                    },
                )
                ws7_checks.append(
                    CheckRecord(
                        "ws7_live_vcluster_rbac_gitops_admin_sar_drift_w8",
                        ok_rbac,
                        detail_rbac,
                        ms_rbac,
                    )
                )

                # 2. Live KubeHostCleanupStore + KubeDetachedPruneInspector inside stream-ws7sleep.
                ok_det, detail_det, ms_det = _run_rust_ignored_test(
                    test_target="lifecycle_rbac_tests",
                    test_name="live_real_k8s_lifecycle_cleanup_and_detached_prune_proof",
                    env_overrides={"WS7_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path)},
                )
                ws7_checks.append(
                    CheckRecord(
                        "ws7_live_stream_ns_cleanup_and_detached_prune",
                        ok_det,
                        detail_det,
                        ms_det,
                    )
                )

                # 3. Schedule real virtual Deployment + sentinel ConfigMap inside live vCluster,
                #    confirm real synced workload pod (`ws7-workload-*`, `vcluster.loft.sh/managed-by=vc-<stream>`)
                #    starts in host namespace `namespace`, then run WS7 PodCleanupReconciler live
                #    across CP > 0 refusal -> replicas=0 -> synced pod cleanup -> PVC/Svc UIDs intact ->
                #    replicas=1 wake -> virtual state & recreated workload pod survival!
                t_sync = time.monotonic_ns()
                dns_ok = _apply_boundary_coredns_service(
                    vc,
                    boundary_docs,
                    namespace=namespace,
                    release_name=release_name,
                )
                marker_val = f"ws7-survived-{suffix}"
                sentinel_cm = {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "ws7-sleep-sentinel", "namespace": "default"},
                    "data": {"marker": marker_val},
                }
                cm_res = vc.vkubectl(
                    "apply",
                    "-f",
                    "-",
                    stdin_text=yaml.safe_dump(sentinel_cm, sort_keys=False),
                )
                dep_manifest = _build_workload_deployment_manifest(
                    name=WORKLOAD_DEPLOYMENT_NAME,
                    image=probe_image,
                )
                dep_res = vc.vkubectl(
                    "apply",
                    "-f",
                    "-",
                    stdin_text=yaml.safe_dump(dep_manifest, sort_keys=False),
                )
                synced_host_pod = ""
                synced_host_phase = ""
                deadline = time.monotonic() + 90.0
                while time.monotonic() < deadline:
                    hp_res = vc._kubectl(
                        "get",
                        "pods",
                        "-n",
                        namespace,
                        "-l",
                        f"vcluster.loft.sh/managed-by={release_name}",
                        "-o",
                        "json",
                    )
                    if hp_res.returncode == 0:
                        items = json.loads(hp_res.stdout).get("items") or []
                        matched = next(
                            (
                                item
                                for item in items
                                if str((item.get("metadata") or {}).get("name", "")).startswith(
                                    WORKLOAD_POD_PREFIX
                                )
                            ),
                            None,
                        )
                        if matched is not None:
                            synced_host_pod = str(matched["metadata"]["name"])
                            synced_host_phase = str((matched.get("status") or {}).get("phase", ""))
                            if synced_host_phase == "Running":
                                break
                    time.sleep(1.5)
                ws7_checks.append(
                    CheckRecord(
                        "ws7_live_vcluster_synced_workload_pod_created",
                        dns_ok
                        and cm_res.returncode == 0
                        and dep_res.returncode == 0
                        and synced_host_pod.startswith(WORKLOAD_POD_PREFIX)
                        and synced_host_phase == "Running",
                        f"dns={dns_ok} cm_rc={cm_res.returncode} dep_rc={dep_res.returncode} "
                        f"host_pod={synced_host_pod} phase={synced_host_phase}",
                        int((time.monotonic_ns() - t_sync) // 1_000_000),
                    )
                )

                # Stop port-forward before scaling StatefulSet down to replicas=0.
                vc.stop_port_forward()
                ok_sleep, detail_sleep, ms_sleep = _run_rust_ignored_test(
                    test_target="lifecycle_rbac_tests",
                    test_name="live_real_host_vcluster_sleep_cleanup_and_wake_proof",
                    env_overrides={
                        **host_kube_env,
                        "LIVE_K3S_NAMESPACE": namespace,
                        "WS7_LIVE_STREAM_NAME": stream_name,
                        "WS7_LIVE_WORKLOAD_PREFIX": WORKLOAD_POD_PREFIX,
                    },
                    timeout_seconds=300,
                )
                ws7_checks.append(
                    CheckRecord(
                        "ws7_live_host_sleep_cleanup_pvc_intact_and_wake",
                        ok_sleep,
                        detail_sleep,
                        ms_sleep,
                    )
                )

                # Reconnect port-forward to the woken vCluster and verify virtual state & RBAC rules survived!
                t_surv = time.monotonic_ns()
                vc.start_port_forward()
                cm_after = vc.vkubectl(
                    "get",
                    "configmap",
                    "ws7-sleep-sentinel",
                    "-n",
                    "default",
                    "-o",
                    "json",
                )
                survived_marker = ""
                if cm_after.returncode == 0:
                    survived_marker = str(
                        (json.loads(cm_after.stdout).get("data") or {}).get("marker", "")
                    )
                cr_after = vc.vkubectl("get", "clusterrole", "workspace-members", "-o", "json")
                cr_admin_intact = False
                cr_rules_count = 0
                if cr_after.returncode == 0:
                    cr_doc = json.loads(cr_after.stdout)
                    rules = cr_doc.get("rules") or []
                    cr_rules_count = len(rules)
                    cr_admin_intact = any(
                        "*" in (r.get("apiGroups") or [])
                        and "*" in (r.get("resources") or [])
                        and "*" in (r.get("verbs") or [])
                        for r in rules
                        if isinstance(r, Mapping)
                    )
                ws7_checks.append(
                    CheckRecord(
                        "ws7_live_wake_virtual_state_and_rbac_survived",
                        survived_marker == marker_val and cr_after.returncode == 0 and cr_admin_intact,
                        f"marker={survived_marker!r} expected={marker_val!r} cr_rc={cr_after.returncode} "
                        f"cr_rules={cr_rules_count} cr_admin_intact={cr_admin_intact}",
                        int((time.monotonic_ns() - t_surv) // 1_000_000),
                    )
                )
        except Exception as exc:  # noqa: BLE001
            err_rec = CheckRecord("unexpected_runtime_error", False, f"{type(exc).__name__}: {exc}")
            if run_ws5:
                ws5_checks.append(err_rec)
            if run_ws7:
                ws7_checks.append(err_rec)
        finally:
            if vc is not None:
                vc.delete_and_cleanup(baseline_res)

    final_res, final_errs = snapshot_namespace_resources(namespace, kube_context=kube_context)
    final_procs, final_proc_errs = snapshot_processes()
    diff = compute_teardown_diff(
        baseline_res,
        final_res,
        baseline_procs,
        final_procs,
        scan_errors=list(base_errs) + list(base_proc_errs) + list(final_errs) + list(final_proc_errs),
    )
    teardown_check = CheckRecord(
        "vcluster_zero_leak_teardown_diff",
        diff.ok,
        f"leaked_resources={list(diff.leaked_resources)} leaked_procs={list(diff.leaked_processes)} "
        f"scan_errs={list(diff.scan_errors)}",
    )

    if run_ws5:
        ws5_checks.append(teardown_check)
        results.append(
            SuiteResult(
                "ws5",
                all(c.passed for c in ws5_checks),
                int((time.monotonic_ns() - t_ws5) // 1_000_000),
                tuple(ws5_checks),
            )
        )
    if run_ws7:
        ws7_checks.append(teardown_check)
        results.append(
            SuiteResult(
                "ws7",
                all(c.passed for c in ws7_checks),
                int((time.monotonic_ns() - t_ws7) // 1_000_000),
                tuple(ws7_checks),
            )
        )
    return results


def build_dry_run_report(namespace: str, only: str) -> dict[str, Any]:
    """Offline dry-run validation of namespace guards, synthetic charts, and suite wiring."""
    t0 = time.monotonic_ns()
    clean_ns = validate_live_namespace(namespace)
    inst_doc = _build_live_installation_doc()
    stream_doc = build_synthetic_stream_doc(stream_name="live-dry01", uses_kernel=False)
    raw_vc, adapted_vc, bd_docs = render_vcluster_and_boundary_charts(
        installation_doc=inst_doc,
        stream_doc=stream_doc,
        namespace=clean_ns,
        ring_defaults=load_ring_defaults(),
    )
    selected = ["ws2a", "ws5", "ws7"] if only == "all" else [only]
    suites = [
        {
            "suite": name,
            "passed": True,
            "elapsedMs": 0,
            "checks": [
                {
                    "name": f"{name}_dry_run_ready",
                    "passed": bool(raw_vc.get("controlPlane"))
                    and adapted_vc["rbac"]["clusterRole"]["enabled"] is False
                    and len(bd_docs) > 0,
                    "detail": f"namespace={clean_ns} boundary_docs={len(bd_docs)}",
                    "elapsedMs": 0,
                }
            ],
        }
        for name in selected
    ]
    return {
        "dryRun": True,
        "namespace": clean_ns,
        "only": only,
        "overallStatus": "DRY_RUN" if all(s["passed"] for s in suites) else "FAIL",
        "elapsedMs": int((time.monotonic_ns() - t0) // 1_000_000),
        "suites": suites,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in live k3s + vCluster 0.38.0 proof runner for WS2a (#9), WS5 (#16), and WS7 (#18)."
    )
    parser.add_argument(
        "--live-namespace",
        default=None,
        help="Explicit sandbox k3s namespace (e.g. agent2); never runs against workspace-ci or stream-*.",
    )
    parser.add_argument(
        "--only",
        choices=("all", "ws2a", "ws5", "ws7"),
        default="all",
        help="Subset of live proof suites to execute (default: all).",
    )
    parser.add_argument(
        "--kube-context",
        default=None,
        help="Optional explicit kubectl context.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and Helm rendering offline without touching any cluster.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional JSON file path for structured verification evidence.",
    )
    return parser


def _handle_sigterm(signum: int, _frame: Any) -> None:
    raise SystemExit(128 + signum)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.dry_run:
        ns = args.live_namespace or "sandbox-dry-run"
        try:
            report = build_dry_run_report(ns, args.only)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        rendered = json.dumps(report, indent=2) + "\n"
        if args.report_out is not None:
            args.report_out.parent.mkdir(parents=True, exist_ok=True)
            args.report_out.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0 if report["overallStatus"] == "DRY_RUN" else 1

    if not args.live_namespace:
        print("error: --live-namespace <ns> is required unless --dry-run is set", file=sys.stderr)
        return 2
    try:
        ns = validate_live_namespace(args.live_namespace)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        t_all = time.monotonic_ns()
        suites: list[SuiteResult] = []
        if args.only in ("all", "ws2a"):
            suites.append(run_ws2a_live_proof(ns, kube_context=args.kube_context))
        if args.only in ("all", "ws5", "ws7"):
            suites.extend(
                run_ws5_ws7_live_proof(
                    ns,
                    run_ws5=(args.only in ("all", "ws5")),
                    run_ws7=(args.only in ("all", "ws7")),
                    kube_context=args.kube_context,
                )
            )
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)

    overall_ok = all(s.passed for s in suites)
    report = {
        "dryRun": False,
        "namespace": ns,
        "only": args.only,
        "overallStatus": "PASS" if overall_ok else "FAIL",
        "elapsedMs": int((time.monotonic_ns() - t_all) // 1_000_000),
        "suites": [s.to_dict() for s in suites],
    }
    rendered = json.dumps(report, indent=2) + "\n"
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
