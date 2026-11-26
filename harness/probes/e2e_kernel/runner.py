# Feature: WS10a, WS8a, WS8b, WS8c
"""Dual-plane live E2E orchestrator: Track 1 (Standalone) + Track 2 (Kernel-Integrated 9 phases + real-Forgejo step)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping, Sequence
import uuid

import yaml

from harness.probes.early.probes import (
    default_command_runner,
    load_ring_defaults,
)
from harness.probes.e2e_kernel.kernel_client import (
    CAPABILITY_NAME,
    CONSENT_ROLE,
    NO_READS_SUBJECT,
    NativeKernelStack,
    OPERATOR_SUBJECT,
    REVIEWER_SUBJECT,
    STARTER_SUBJECT,
    TOOL_PROBE_ACTION,
    capability_version_digest,
    subject_answer_digest,
)
from harness.probes.e2e_kernel.forgejo import FORGE_ADMIN_USER, RealForgejo, container_runtime_missing, forgejo_image_ref
from harness.probes.e2e_kernel.mocks import (
    MockForgejoServer,
    MockPodUsageSample,
    MockPrometheusServer,
    RecordedCommitStatus,
)
from harness.probes.e2e_kernel.models import (
    CheckRecord,
    DualPlaneE2eReport,
    E2eConfig,
    KernelPinMeasurement,
    PINNED_VCLUSTER_VERSION,
    PhaseResult,
    ProcessEntry,
    TrackReport,
    compute_teardown_diff,
    measure_and_verify_kernel_pin,
    process_matches_binary,
    resolve_kernel_artifacts,
)
from harness.probes.e2e_kernel.pki import (
    EphemeralE2ePki,
    canonical_gate_request_key,
    compute_webhook_hmac_header,
    verify_c2sp_checkpoint_note,
    verify_ed25519_digest_signature,
)
from harness.probes.e2e_kernel.sandbox import (
    LiveVClusterHandle,
    REPO_ROOT,
    build_synthetic_installation_doc,
    build_synthetic_stream_doc,
    render_installation_admission_and_priority_manifests,
    render_vcluster_and_boundary_charts,
    rewrite_kubeconfig_local,
    run_live_ws3a_cel_admission_suite,
    snapshot_namespace_resources,
    snapshot_processes,
)


STANDALONE_STEPS: tuple[tuple[str, str], ...] = (
    ("SA-1", "Baseline snapshot & zero-kernel process isolation check"),
    ("SA-2", "Standalone workspace-controller check & chart render (usesKernel: false, no core)"),
    ("SA-3", "Real vCluster 0.38.0 boot, strict TLS extraSANs, and coredns SA bearer check"),
    ("SA-4", "Live WS3a CEL ValidatingAdmissionPolicies (A1-A8, A5 admits Task-free workload)"),
    ("SA-5", "Live Standalone workspace-controller serve (probes, WS5, WS8a check-only) + WS6/WS7 Rust vCluster tests"),
    ("SA-6", "Live workload sync + direct active->sleeping cleanup, PVC survival, and wake (U2)"),
    ("SA-7", "Zero-leak standalone teardown diff"),
)

KERNEL_PHASES: tuple[tuple[str, str], ...] = (
    ("Phase-0", "Baseline, measured kernel pin, SPIFFE PKI, mock Forgejo/Prometheus, real nexus_v2 kernel-node + key-stand-in"),
    ("Phase-1", "Render charts/vcluster-values (usesKernel: true + core) and boot real vCluster 0.38.0 (U1, U6)"),
    ("Phase-2", "Live WS3a CEL ValidatingAdmissionPolicies (A1-A8 + delivery guard + A5 Task-label refusal)"),
    ("Phase-3", "Live workspace-controller serve over real SPIFFE X.509-SVID mTLS (probes, WS5) + WS6/WS7 Rust vCluster tests"),
    ("Phase-4", "WS8a webhook -> WS4b -> real POST /v1/gate (#140 Forgejo, Ed25519, D21 Class 2 vs Class 3, verletzt, C2SP checkpoint, sibling isolation)"),
    ("Phase-5", "Real capability run + N55d read-denied controls (begin, project/fold/records/mode allow & 403 read-denied, authorize, holds 4-eyes, answer, unused)"),
    ("Phase-6", "Synced pod + live WS8b K4 stream-open/quiesce/resume + sleep/cleanup/wake (U2)"),
    ("Phase-7", "Live WS8c metering -> real POST /v1/usage-append + operator POST /v1/budgets + controller-restart backfill replay + signerless replay + outage fail-closed"),
    ("Phase-8", "Zero-leak kernel-integrated teardown diff"),
    ("Phase-F", "WS8a against a real Forgejo container: required gate status, controller Gate kind code, status written back, merge blocked or allowed"),
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_get_plain(port: int, path: str, timeout: float = 5.0) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def _http_post_webhook(port: int, path: str, secret: bytes, payload: Mapping[str, Any]) -> tuple[int, str]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = compute_webhook_hmac_header(secret, raw)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30.0)
    try:
        conn.request(
            "POST",
            path,
            body=raw,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(raw)),
                "X-Hub-Signature-256": sig,
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": uuid.uuid4().hex,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def _wait_http_200(port: int, path: str, timeout_seconds: float = 20.0) -> tuple[bool, int, str]:
    deadline = time.monotonic() + timeout_seconds
    last_status = 0
    last_body = ""
    while time.monotonic() < deadline:
        try:
            st, body = _http_get_plain(port, path, timeout=2.0)
            last_status, last_body = st, body
            if st == 200:
                return True, st, body
        except OSError as exc:
            last_body = str(exc)
        time.sleep(0.25)
    return False, last_status, last_body


def _apply_boundary_coredns_service_for_sandbox(
    vc: LiveVClusterHandle,
    boundary_docs: Sequence[Mapping[str, Any]],
    *,
    namespace: str,
    release_name: str,
) -> bool:
    """Applies the rendered charts/boundary host CoreDNS Service into `namespace` so vCluster syncs pods."""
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
    res = vc._kubectl("apply", "-n", namespace, "-f", "-", stdin_text=yaml.safe_dump(svc_copy, sort_keys=False))
    return res.returncode == 0


def _build_workload_pod_manifest(
    *,
    name: str,
    namespace: str,
    image: str,
    labels: Mapping[str, str],
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace, "labels": dict(labels)},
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
                    "command": ["sh", "-c", "sleep 300"],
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
    }


def _seed_stream_runtime_objects(
    vc: LiveVClusterHandle,
    *,
    stream_name: str,
    access_kubeconfig_raw: str,
    label_prefix: str,
    shared_selector: Mapping[str, str],
    probe_image: str,
    uses_kernel: bool,
) -> None:
    """Seeds canonical vc-<stream>-access Secret, StatefulSet/vc-<stream>, PVC, and synced pod in stream-<stream>."""
    stream_ns = f"stream-{stream_name}"
    release = f"vc-{stream_name}"
    canonical_kc = rewrite_kubeconfig_local(
        access_kubeconfig_raw,
        local_port=443,
        server_url=f"https://{release}.{stream_ns}.svc:443",
    )
    pod_labels = {
        "vcluster.loft.sh/managed-by": release,
        "vcluster.loft.sh/namespace": "default",
    }
    if uses_kernel:
        pod_labels[f"{label_prefix}/task"] = "c-kestrel-probe"

    manifests = [
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": f"{release}-access", "namespace": stream_ns},
            "type": "Opaque",
            "stringData": {"config": canonical_kc},
        },
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": f"data-{release}-0", "namespace": stream_ns},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "2Gi"}},
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": release, "namespace": stream_ns},
            "spec": {
                "serviceName": release,
                "replicas": 1,
                "selector": {"matchLabels": {"app": release}},
                "template": {
                    "metadata": {
                        "labels": {
                            "app": release,
                            f"{label_prefix}/task": "betrieb",
                        }
                    },
                    "spec": {
                        "priorityClassName": "workspace-control-plane",
                        "nodeSelector": {f"{label_prefix}/pool": "control-plane"},
                        "containers": [{"name": "cp", "image": probe_image}],
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": f"workload-x-default-x-{release}", "namespace": stream_ns, "labels": pod_labels},
            "spec": {
                "restartPolicy": "Never",
                "terminationGracePeriodSeconds": 10,
                "priorityClassName": "workspace-workload",
                "nodeSelector": dict(shared_selector),
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "worker",
                        "image": probe_image,
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    }
                ],
            },
        },
    ]
    raw = "\n---\n".join(yaml.safe_dump(m, sort_keys=False) for m in manifests)
    res = vc.vkubectl("apply", "-f", "-", stdin_text=raw, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"failed seeding stream runtime objects in {stream_ns}: {res.stderr}")


def _run_rust_live_verifier(
    *,
    test_target: str,
    test_name: str,
    env_overrides: Mapping[str, str],
    timeout_seconds: int = 120,
) -> tuple[bool, str]:
    """Runs one exact ignored Rust library integration test against a live vCluster API server."""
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
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout_seconds, check=False)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    executed_one = (
        proc.returncode == 0
        and f"test {test_name} ... ok" in proc.stdout
        and "1 passed; 0 failed" in proc.stdout
    )
    tail = combined.splitlines()[-12:]
    return executed_one, " | ".join(tail)[:320]


def _stop_process(proc: subprocess.Popen[Any] | None, *, sig: int = signal.SIGTERM) -> int | None:
    if proc is None:
        return None
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            return proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait(timeout=5)
    return proc.returncode


def _with_board_item(files: Mapping[str, str], board_item: int) -> dict[str, str]:
    """`files` with every Stream file's `boardItem` set to `board_item` (an issue of a real forge)."""
    out = dict(files)
    for path, text in files.items():
        if path.startswith("streams/"):
            doc = yaml.safe_load(text)
            doc["stream"]["boardItem"] = board_item
            out[path] = yaml.safe_dump(doc, sort_keys=False)
    return out


class DualPlaneE2eRunner:
    """Executes Track 1 (Standalone) and Track 2 (Kernel-Integrated 9 phases) end-to-end."""

    def __init__(self, config: E2eConfig) -> None:
        config.validate()
        self.config = config
        self.ring_defaults = load_ring_defaults()
        self._last_kernel_pin: KernelPinMeasurement | None = None

    def _log(self, msg: str) -> None:
        print(f"[e2e-kernel] {msg}", file=sys.stderr, flush=True)

    def _resolve_controller_bin(self) -> Path:
        if self.config.controller_bin is not None:
            if not self.config.controller_bin.is_file():
                raise FileNotFoundError(f"controller binary not found: {self.config.controller_bin}")
            return self.config.controller_bin
        candidate = REPO_ROOT / "controller" / "target" / "debug" / "workspace-controller"
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(
            "workspace-controller binary not found; build with `cargo build --manifest-path controller/Cargo.toml --bin workspace-controller --locked` or pass --controller-bin"
        )

    def _resolve_kernel_artifacts(self) -> tuple[Path | None, Path, Path, Path | None, Path | None]:
        handover_dir, kn, ks, kw, oa = resolve_kernel_artifacts(
            self.config,
            allow_default_handover_dir=True,
        )
        if self.config.kernel_handover_dir is not None and not self.config.kernel_handover_dir.is_dir():
            raise FileNotFoundError(
                f"kernel handover directory not found: {self.config.kernel_handover_dir}"
            )
        if kn is None or not kn.is_file():
            raise FileNotFoundError(
                f"kernel-node binary required for kernel track (got {kn}; pass --kernel-handover-dir or --kernel-node-bin)"
            )
        if ks is None or not ks.is_file():
            raise FileNotFoundError(
                f"key-stand-in binary required for kernel track (got {ks}; pass --kernel-handover-dir or --key-stand-in-bin)"
            )
        return handover_dir, kn, ks, kw, oa

    def _build_dry_run_report(self) -> DualPlaneE2eReport:
        """Offline dry-run validation of pin digests, schemas, fixtures, charts, CEL VAPs, and node input."""
        import jsonschema
        import shutil
        from harness.probes.e2e_kernel.kernel_client import build_native_kernel_node_input

        t0 = time.monotonic_ns()
        cfg = self.config
        ns = cfg.namespace or "e2e-dry-run"
        tracks: list[TrackReport] = []

        # Dry-run stays strictly offline unless --kernel-handover-dir or explicit artifact paths were passed.
        handover_dir, kn_bin, ks_bin, kw_bin, oa_json = resolve_kernel_artifacts(
            cfg,
            allow_default_handover_dir=False,
        )
        pin_measurement = measure_and_verify_kernel_pin(
            pin_path=cfg.kernel_pin_path,
            kernel_node_bin=kn_bin,
            kernel_worker_bin=kw_bin,
            key_stand_in_bin=ks_bin,
            openapi_json=oa_json,
            require_binaries=handover_dir is not None,
            require_worker=handover_dir is not None,
            require_openapi=handover_dir is not None,
        )

        # Load Draft 2020-12 schemas and pinned ring defaults once for real offline validation.
        schema_err = ""
        inst_val: jsonschema.Draft202012Validator | None = None
        stream_val: jsonschema.Draft202012Validator | None = None
        try:
            inst_schema = json.loads((REPO_ROOT / "schemas" / "installation.schema.json").read_text(encoding="utf-8"))
            stream_schema = json.loads((REPO_ROOT / "schemas" / "stream.schema.json").read_text(encoding="utf-8"))
            inst_val = jsonschema.Draft202012Validator(inst_schema)
            stream_val = jsonschema.Draft202012Validator(stream_schema)
        except Exception as exc:  # noqa: BLE001
            schema_err = f"schema load error: {exc}"

        chart_ver = str((self.ring_defaults.get("vclusterChart") or {}).get("version", ""))
        ring_ok = chart_ver == PINNED_VCLUSTER_VERSION and bool(
            ((self.ring_defaults.get("defaultRing") or {}).get("images") or {}).get("vcluster", {}).get("ref")
        )
        helm_available = shutil.which("helm") is not None

        def _validate_fixture_dir(fixture_dir: Path) -> tuple[bool, str]:
            if inst_val is None or stream_val is None:
                return False, schema_err or "validators unavailable"
            inst_file = fixture_dir / "installation.yaml"
            if not inst_file.is_file():
                return False, f"missing {inst_file.name}"
            try:
                inst_doc = yaml.safe_load(inst_file.read_text(encoding="utf-8"))
                errs = list(inst_val.iter_errors(inst_doc))
                if errs:
                    return False, f"installation schema error: {errs[0].message}"
                stream_files = sorted((fixture_dir / "streams").glob("*.yaml"))
                if not stream_files:
                    return False, "no stream YAML files in fixture"
                for sf in stream_files:
                    sdoc = yaml.safe_load(sf.read_text(encoding="utf-8"))
                    s_errs = list(stream_val.iter_errors(sdoc))
                    if s_errs:
                        return False, f"{sf.name} schema error: {s_errs[0].message}"
                return True, f"validated installation + {len(stream_files)} streams"
            except Exception as exc:  # noqa: BLE001
                return False, f"fixture parse error: {exc}"

        def _validate_charts_and_vaps(inst_doc: Mapping[str, Any], stream_doc: Mapping[str, Any]) -> tuple[bool, str]:
            if not helm_available:
                return False, "helm binary not found on PATH"
            try:
                raw_vc, _, bd_docs = render_vcluster_and_boundary_charts(
                    installation_doc=inst_doc,
                    stream_doc=stream_doc,
                    namespace=ns,
                    ring_defaults=self.ring_defaults,
                )
                vaps = render_installation_admission_and_priority_manifests(inst_doc)
                vap_names = {
                    str((m.get("metadata") or {}).get("name", ""))
                    for m in vaps
                    if m.get("kind") == "ValidatingAdmissionPolicy"
                }
                expected_vaps = {
                    "workspace-admission-a1-placement",
                    "workspace-admission-a2-runtime",
                    "workspace-admission-a3-priority",
                    "workspace-admission-a4-services",
                    "workspace-admission-a5-task-label",
                    "workspace-admission-a6-namespace-guard",
                    "workspace-admission-a7-grace-period",
                    "workspace-admission-a8-pod-security-csi",
                    "workspace-admission-delivery-secrets",
                }
                missing = sorted(expected_vaps - vap_names)
                if missing:
                    return False, f"missing VAPs: {missing}"
                if not raw_vc.get("controlPlane") or not bd_docs:
                    return False, "empty chart render"
                return True, f"vaps={len(vap_names)} boundary_docs={len(bd_docs)}"
            except Exception as exc:  # noqa: BLE001
                return False, f"helm render error: {exc}"

        if cfg.mode in {"dual", "standalone"}:
            sa_inst = build_synthetic_installation_doc(
                installation_name="kestrel-sa",
                factory_name=cfg.factory_name,
                label_prefix=cfg.label_prefix,
                entry_domain=cfg.entry_domain,
                delivery_namespace=cfg.delivery_namespace,
                controller_namespace=cfg.controller_namespace,
                controller_sa=cfg.controller_sa,
                repo_slug=cfg.repo_slug,
                with_core=False,
                trust_domain=cfg.trust_domain,
                ring_defaults=self.ring_defaults,
            )
            sa_stream = build_synthetic_stream_doc(stream_name="sa-dry01", uses_kernel=False)
            sa_fix_ok, sa_fix_detail = _validate_fixture_dir(REPO_ROOT / "fixtures" / "standalone")
            sa_synth_ok = (
                inst_val is not None
                and stream_val is not None
                and not list(inst_val.iter_errors(sa_inst))
                and not list(stream_val.iter_errors(sa_stream))
            )
            sa_chart_ok, sa_chart_detail = _validate_charts_and_vaps(sa_inst, sa_stream)

            sa_phase_checks: dict[str, tuple[CheckRecord, ...]] = {
                "SA-1": (CheckRecord("dry_run_ring_pin_valid", ring_ok, f"vcluster={chart_ver}"),),
                "SA-2": (
                    CheckRecord("dry_run_standalone_fixture_schema_valid", sa_fix_ok, sa_fix_detail),
                    CheckRecord("dry_run_standalone_synthetic_schema_valid", sa_synth_ok, "core absent, usesKernel=false"),
                ),
                "SA-3": (CheckRecord("dry_run_standalone_charts_render", sa_chart_ok, sa_chart_detail),),
                "SA-4": (CheckRecord("dry_run_ws3a_vaps_a1_to_a8_rendered", sa_chart_ok, sa_chart_detail),),
                "SA-5": (CheckRecord("dry_run_standalone_zero_core_contract", "core" not in sa_inst["installation"], "core omitted"),),
                "SA-6": (CheckRecord("dry_run_standalone_lifecycle_schema", sa_synth_ok, "active/sleeping schema valid"),),
                "SA-7": (CheckRecord("dry_run_teardown_namespace_valid", bool(ns), f"ns={ns}"),),
            }
            sa_phases = tuple(
                PhaseResult(
                    phase_id=pid,
                    title=title,
                    status="DRY_RUN" if all(c.passed for c in sa_phase_checks[pid]) else "FAIL",
                    elapsed_ms=0,
                    checks=sa_phase_checks[pid],
                )
                for pid, title in STANDALONE_STEPS
            )
            sa_ok = all(p.status == "DRY_RUN" for p in sa_phases)
            tracks.append(
                TrackReport(
                    track_id="standalone",
                    title="Standalone Workspace (usesKernel: false, zero kernel)",
                    status="DRY_RUN" if sa_ok else "FAIL",
                    elapsed_ms=0,
                    phases=sa_phases,
                    metadata={"zeroKernel": "core" not in sa_inst["installation"]},
                )
            )

        if cfg.mode in {"dual", "kernel"}:
            kn_inst = build_synthetic_installation_doc(
                installation_name="kestrel-kn",
                factory_name=cfg.factory_name,
                label_prefix=cfg.label_prefix,
                entry_domain=cfg.entry_domain,
                delivery_namespace=cfg.delivery_namespace,
                controller_namespace=cfg.controller_namespace,
                controller_sa=cfg.controller_sa,
                repo_slug=cfg.repo_slug,
                with_core=True,
                trust_domain=cfg.trust_domain,
                ring_defaults=self.ring_defaults,
            )
            kn_stream = build_synthetic_stream_doc(stream_name="kn-dry01", uses_kernel=True)
            kn_synth_ok = (
                inst_val is not None
                and stream_val is not None
                and not list(inst_val.iter_errors(kn_inst))
                and not list(stream_val.iter_errors(kn_stream))
            )
            kn_chart_ok, kn_chart_detail = _validate_charts_and_vaps(kn_inst, kn_stream)

            node_input_ok = False
            node_input_detail = ""
            try:
                edge_keys = {"keys": [{"alg": "EdDSA", "crv": "Ed25519", "kid": "dry-1", "kty": "OKP", "use": "sig", "x": "AAAA"}]}
                ctrl_id = f"spiffe://{cfg.trust_domain}/controller/workspace"
                ni, _ = build_native_kernel_node_input(
                    factory=cfg.factory_name,
                    trust_domain=cfg.trust_domain,
                    kernel_svid=f"spiffe://{cfg.trust_domain}/kernel/node",
                    controller_svid=ctrl_id,
                    gateway_svid=f"spiffe://{cfg.trust_domain}/core/gateway",
                    stream_svid_pattern=f"spiffe://{cfg.trust_domain}/stream/{{stream}}",
                    spiffe_bundle_path="/tmp/dry-bundle.pem",
                    kernel_cert_path="/tmp/dry-kernel.pem",
                    kernel_key_path="/tmp/dry-kernel.key",
                    svid_dir_path="/tmp/dry-svid",
                    forge_repo_slug=cfg.repo_slug,
                    forge_endpoint="127.0.0.1:18443",
                    edge_issuer=kn_inst["installation"]["identity"]["issuer"],
                    edge_audience="nexus-kernel",
                    edge_keys=edge_keys,
                    key_service_endpoint="127.0.0.1:19000",
                    node_public_hex="ab" * 32,
                )
                ctrl_calls = {c["call"] for c in ni["calls"] if c["subject"] == ctrl_id}
                stream_pattern = f"spiffe://{cfg.trust_domain}/stream/{{stream}}"
                stream_calls = {c["call"] for c in ni["calls"] if c["subject"] == stream_pattern}
                rule_names = {r["name"] for r in ni["gate"]["rules"]["rules"]}
                node_input_ok = (
                    ni.get("spiffe_id") == f"spiffe://{cfg.trust_domain}/kernel/node"
                    and ctrl_calls == {"gate", "usage-append", "stream-open", "stream-quiesce", "stream-resume"}
                    and {"project", "fold", "records", "mode"}.isdisjoint(ctrl_calls)
                    and stream_calls == {"project", "fold", "records"}
                    and "workspace-class3-two-approvals" in rule_names
                    and "budgets" not in ctrl_calls
                )
                node_input_detail = (
                    f"ctrl_calls={sorted(ctrl_calls)} stream_calls={sorted(stream_calls)} rules={sorted(rule_names)}"
                )
            except Exception as exc:  # noqa: BLE001
                node_input_detail = f"node_input error: {exc}"

            try:
                forgejo_detail = forgejo_image_ref()
                forgejo_ok = True
            except ValueError as exc:
                forgejo_ok, forgejo_detail = False, str(exc)

            kn_phase_checks: dict[str, tuple[CheckRecord, ...]] = {
                "Phase-0": (
                    CheckRecord(
                        "dry_run_kernel_pin_verified",
                        pin_measurement.verified,
                        f"commit={pin_measurement.pinned_commit[:7]} subset={pin_measurement.subset_sha256[:12]} errs={list(pin_measurement.errors)}",
                    ),
                    CheckRecord("dry_run_native_node_input_valid", node_input_ok, node_input_detail),
                ),
                "Phase-1": (
                    CheckRecord("dry_run_kernel_ring_pin_valid", ring_ok, f"vcluster={chart_ver}"),
                    CheckRecord("dry_run_kernel_charts_render", kn_chart_ok, kn_chart_detail),
                ),
                "Phase-2": (CheckRecord("dry_run_kernel_ws3a_vaps_rendered", kn_chart_ok, kn_chart_detail),),
                "Phase-3": (CheckRecord("dry_run_kernel_synthetic_schema_valid", kn_synth_ok, "core present, usesKernel=true"),),
                "Phase-4": (CheckRecord("dry_run_d21_class2_vs_class3_rules_valid", node_input_ok, node_input_detail),),
                "Phase-5": (CheckRecord("dry_run_capability_and_stream_pattern_valid", node_input_ok, CAPABILITY_NAME),),
                "Phase-6": (CheckRecord("dry_run_k4_quiesce_contract_valid", node_input_ok, "stream-open/quiesce/resume present"),),
                "Phase-7": (CheckRecord("dry_run_k3_least_privilege_metering_valid", node_input_ok, "controller usage-append only; operator budgets"),),
                "Phase-8": (CheckRecord("dry_run_teardown_namespace_valid", bool(ns), f"ns={ns}"),),
                "Phase-F": (CheckRecord("dry_run_forgejo_image_pinned_by_digest", forgejo_ok, forgejo_detail),),
            }
            kn_phases = tuple(
                PhaseResult(
                    phase_id=pid,
                    title=title,
                    status="DRY_RUN" if all(c.passed for c in kn_phase_checks[pid]) else "FAIL",
                    elapsed_ms=0,
                    checks=kn_phase_checks[pid],
                )
                for pid, title in KERNEL_PHASES
            )
            kn_ok = all(p.status == "DRY_RUN" for p in kn_phases)
            tracks.append(
                TrackReport(
                    track_id="kernel-integrated",
                    title="Kernel-Integrated Workspace (native nexus_v2 SPIFFE mTLS)",
                    status="DRY_RUN" if kn_ok else "FAIL",
                    elapsed_ms=0,
                    phases=kn_phases,
                    metadata={"capability": CAPABILITY_NAME, "kernelPinVerified": pin_measurement.verified},
                )
            )

        return DualPlaneE2eReport.build(
            mode=cfg.mode,
            dry_run=True,
            namespace=ns,
            elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
            tracks=tracks,
            kernel_pin=pin_measurement,
        )

    def run(self) -> DualPlaneE2eReport:
        if self.config.dry_run:
            report = self._build_dry_run_report()
        else:
            t_all = time.monotonic_ns()
            tracks: list[TrackReport] = []
            if self.config.mode in {"dual", "standalone"}:
                tracks.append(self._run_standalone_track())
            if self.config.mode in {"dual", "kernel"}:
                tracks.append(self._run_kernel_track())

            report = DualPlaneE2eReport.build(
                mode=self.config.mode,
                dry_run=False,
                namespace=self.config.namespace,
                elapsed_ms=int((time.monotonic_ns() - t_all) // 1_000_000),
                tracks=tracks,
                kernel_pin=self._last_kernel_pin,
            )
        if self.config.report_out is not None:
            self.config.report_out.parent.mkdir(parents=True, exist_ok=True)
            self.config.report_out.write_text(report.to_json(), encoding="utf-8")
        return report

    # =========================================================================
    # Track 1 — Standalone Workspace Live End-to-End (ZERO kernel-node process)
    # =========================================================================

    def _run_standalone_track(self) -> TrackReport:
        t_track = time.monotonic_ns()
        phases: list[PhaseResult] = []
        suffix = uuid.uuid4().hex[:6]
        sa_stream = f"sa-{suffix}"
        release_name = f"vc-{sa_stream}"
        cfg = self.config
        probe_image = str(self.ring_defaults["defaultRing"]["images"]["rewriteHosts"]["ref"])
        chart_ver = str(self.ring_defaults["vclusterChart"]["version"])

        controller_bin = self._resolve_controller_bin()
        self._log(f"=== Track 1 (Standalone): stream={sa_stream} ns={cfg.namespace} ===")

        # Step 1: Baseline & zero-kernel process isolation check.
        t0 = time.monotonic_ns()
        baseline_res, base_errs = snapshot_namespace_resources(cfg.namespace, kube_context=cfg.kube_context)
        baseline_procs, base_proc_errs = snapshot_processes()
        kernel_procs = [
            p
            for p in baseline_procs
            if process_matches_binary(p, "kernel-node") or process_matches_binary(p, "key-stand-in")
        ]
        s1_checks = (
            CheckRecord(
                "baseline_k8s_snapshot",
                len(base_errs) == 0 and len(base_proc_errs) == 0,
                f"existing={len(baseline_res)} errs={base_errs + base_proc_errs}",
            ),
            CheckRecord("zero_kernel_processes_running", len(base_proc_errs) == 0 and len(kernel_procs) == 0, f"found={len(kernel_procs)}"),
        )
        s1_ok = all(c.passed for c in s1_checks)
        phases.append(
            PhaseResult(
                phase_id="SA-1",
                title=STANDALONE_STEPS[0][1],
                status="PASS" if s1_ok else "FAIL",
                elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                checks=s1_checks,
            )
        )
        if not s1_ok:
            return TrackReport("standalone", "Standalone Workspace", "FAIL", int((time.monotonic_ns() - t_track) // 1_000_000), tuple(phases))

        sa_zero_kernel_verified = False
        vc: LiveVClusterHandle | None = None
        ctrl_proc: subprocess.Popen[bytes] | None = None
        ctrl_stderr: Any = None
        forge: MockForgejoServer | None = None
        teardown_diff = None

        with tempfile.TemporaryDirectory(prefix=f"ws-e2e-sa-{suffix}-") as tmpdir:
            tmp = Path(tmpdir)
            try:
                # Step 2: Standalone workspace-controller check & chart render.
                t0 = time.monotonic_ns()
                sa_fixture = REPO_ROOT / "fixtures" / "standalone"
                chk_res = default_command_runner(
                    [
                        str(controller_bin),
                        "check",
                        "--base",
                        str(sa_fixture),
                        "--head",
                        str(sa_fixture),
                        "--format",
                        "json",
                    ],
                    30,
                )
                chk_doc = json.loads(chk_res.stdout) if chk_res.stdout.strip() else {}
                inst_doc = build_synthetic_installation_doc(
                    installation_name="kestrel-sa",
                    factory_name=cfg.factory_name,
                    label_prefix=cfg.label_prefix,
                    entry_domain=cfg.entry_domain,
                    delivery_namespace=cfg.delivery_namespace,
                    controller_namespace=cfg.controller_namespace,
                    controller_sa=cfg.controller_sa,
                    repo_slug=cfg.repo_slug,
                    with_core=False,
                    trust_domain=cfg.trust_domain,
                    ring_defaults=self.ring_defaults,
                )
                stream_doc = build_synthetic_stream_doc(stream_name=sa_stream, lifecycle="active", uses_kernel=False)
                raw_vc, adapted_vc, boundary_docs = render_vcluster_and_boundary_charts(
                    installation_doc=inst_doc,
                    stream_doc=stream_doc,
                    namespace=cfg.namespace,
                    ring_defaults=self.ring_defaults,
                )
                extra_sans = raw_vc["controlPlane"]["proxy"]["extraSANs"]
                extra_args = raw_vc["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"]
                from_host = raw_vc["networking"]["replicateServices"]["fromHost"]
                bd_kinds = {d.get("kind") for d in boundary_docs}
                bd_np_names = {d["metadata"]["name"] for d in boundary_docs if d.get("kind") == "NetworkPolicy"}
                s2_checks = (
                    CheckRecord(
                        "standalone_controller_check_ok",
                        chk_res.returncode == 0 and chk_doc.get("status") == "ok" and chk_doc.get("findings") == [],
                        f"rc={chk_res.returncode} status={chk_doc.get('status')}",
                    ),
                    CheckRecord(
                        "vcluster_values_standalone_invariants",
                        (
                            f"{sa_stream}.{cfg.entry_domain}" in extra_sans
                            and f"vc-{sa_stream}.stream-{sa_stream}.svc" in extra_sans
                            and any(str(a).startswith("--api-audiences=") for a in extra_args)
                            and len(from_host) == 1
                            and from_host[0].get("to") == "kube-system/kube-dns"
                        ),
                        f"extraSANs={extra_sans} fromHost={from_host}",
                    ),
                    CheckRecord(
                        "boundary_chart_omits_core_objects",
                        "ClusterSPIFFEID" not in bd_kinds and "allow-workload-to-core" not in bd_np_names,
                        f"kinds={sorted(str(k) for k in bd_kinds)}",
                    ),
                )
                phases.append(
                    PhaseResult(
                        phase_id="SA-2",
                        title=STANDALONE_STEPS[1][1],
                        status="PASS" if all(c.passed for c in s2_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=s2_checks,
                    )
                )

                # Step 3: Boot throwaway standalone vCluster 0.38.0 + strict TLS + coredns SA bearer.
                t0 = time.monotonic_ns()
                vc = LiveVClusterHandle(
                    namespace=cfg.namespace,
                    stream_name=sa_stream,
                    release_name=release_name,
                    entry_domain=cfg.entry_domain,
                    work_dir=tmp,
                    kube_context=cfg.kube_context,
                    timeout_seconds=cfg.timeout_seconds,
                )
                vc.create(adapted_vc, chart_version=chart_ver)
                s3_checks = tuple(vc.verify_strict_tls_and_coredns())
                phases.append(
                    PhaseResult(
                        phase_id="SA-3",
                        title=STANDALONE_STEPS[2][1],
                        status="PASS" if all(c.passed for c in s3_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=s3_checks,
                    )
                )

                # Step 4: Live WS3a CEL ValidatingAdmissionPolicies (A1-A8, A5 admits Task-free pod).
                t0 = time.monotonic_ns()
                s4_checks = tuple(
                    run_live_ws3a_cel_admission_suite(
                        vc,
                        installation_doc=inst_doc,
                        stream_name=sa_stream,
                        uses_kernel=False,
                        probe_image=probe_image,
                    )
                )
                phases.append(
                    PhaseResult(
                        phase_id="SA-4",
                        title=STANDALONE_STEPS[3][1],
                        status="PASS" if all(c.passed for c in s4_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=s4_checks,
                    )
                )

                # Step 5: Live Standalone workspace-controller serve (ZERO kernel env vars!) + WS5/WS6/WS7/WS8a.
                t0 = time.monotonic_ns()
                shared_sel = inst_doc["installation"]["pools"]["shared"]["nodeSelector"]
                _seed_stream_runtime_objects(
                    vc,
                    stream_name=sa_stream,
                    access_kubeconfig_raw=vc.access_kubeconfig_raw,
                    label_prefix=cfg.label_prefix,
                    shared_selector=shared_sel,
                    probe_image=probe_image,
                    uses_kernel=False,
                )

                # Start local HTTPS mock Forgejo for standalone WS8a check-only webhook verification.
                sa_pki = EphemeralE2ePki.generate(
                    tmp,
                    trust_domain=cfg.trust_domain,
                    stream_name=sa_stream,
                    oidc_issuer=inst_doc["installation"]["identity"]["issuer"],
                    oidc_audience="unused-standalone",
                )
                forge = MockForgejoServer(
                    repo_slug=cfg.repo_slug,
                    cert_path=sa_pki.forge_cert_path,
                    key_path=sa_pki.forge_key_path,
                )
                forge.start()

                base_files = {
                    "installation.yaml": yaml.safe_dump(inst_doc, sort_keys=False),
                    "tombstones.yaml": "schema: workspaces/v1\ntombstones: []\n",
                    f"streams/{sa_stream}.yaml": yaml.safe_dump(stream_doc, sort_keys=False),
                }
                head_ok_stream = build_synthetic_stream_doc(stream_name=sa_stream, lifecycle="active", size="medium", uses_kernel=False)
                head_ok_files = dict(base_files)
                head_ok_files[f"streams/{sa_stream}.yaml"] = yaml.safe_dump(head_ok_stream, sort_keys=False)

                head_bad_stream = build_synthetic_stream_doc(stream_name=sa_stream, lifecycle="active", uses_kernel=True)
                head_bad_files = dict(base_files)
                head_bad_files[f"streams/{sa_stream}.yaml"] = yaml.safe_dump(head_bad_stream, sort_keys=False)

                sha_base = "a1" * 20
                sha_ok = "a2" * 20
                sha_bad = "a3" * 20
                forge.register_commit_tree(sha_base, base_files)
                forge.register_commit_tree(sha_ok, head_ok_files)
                forge.register_commit_tree(sha_bad, head_bad_files)
                from harness.probes.e2e_kernel.mocks import MockPullRequest

                forge.register_pr(MockPullRequest(number=51, base_ref="main", base_sha=sha_base, head_sha=sha_ok, merge_base=sha_base))
                forge.register_pr(MockPullRequest(number=52, base_ref="main", base_sha=sha_base, head_sha=sha_bad, merge_base=sha_base))

                git_jwt = sa_pki.sign_oidc_jwt(sub="ws-controller-sa", audience="forgejo")
                git_jwt_path = tmp / "git-oidc.jwt"
                git_jwt_path.write_text(git_jwt, encoding="utf-8")
                git_jwt_path.chmod(0o600)

                probe_port = _find_free_port()
                webhook_port = _find_free_port()
                hmac_secret = b"e2e-standalone-hmac-secret"
                ctrl_env = {
                    k: v
                    for k, v in os.environ.items()
                    if not k.startswith("WORKSPACE_CONTROLLER_")
                }
                assert vc.local_kubeconfig_path is not None
                ctrl_env.update(
                    {
                        "KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WORKSPACE_CONTROLLER_NAMESPACE": cfg.controller_namespace,
                        "WORKSPACE_CONTROLLER_LEASE_NAME": f"ws-e2e-sa-{suffix}",
                        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY": f"sa-ctrl-{suffix}",
                        "WORKSPACE_CONTROLLER_LEASE_DURATION_SECS": "15",
                        "WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS": "5",
                        "WORKSPACE_CONTROLLER_PROBE_ADDR": f"127.0.0.1:{probe_port}",
                        "WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS": "5",
                        "WORKSPACE_CONTROLLER_INSTALLATION_NAME": "kestrel-sa",
                        "WORKSPACE_CONTROLLER_FACTORY_NAME": cfg.factory_name,
                        "WORKSPACE_CONTROLLER_LABEL_PREFIX": cfg.label_prefix,
                        "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE": cfg.delivery_namespace,
                        "WORKSPACE_CONTROLLER_DELIVERY_RESYNC_SECS": "60",
                        "WORKSPACE_CONTROLLER_DELIVERY_POLL_SECS": "2",
                        "WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED": "true",
                        "WORKSPACE_CONTROLLER_LIFECYCLE_RESYNC_SECS": "5",
                        "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR": f"127.0.0.1:{webhook_port}",
                        "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET": hmac_secret.decode("ascii"),
                        "WORKSPACE_CONTROLLER_GIT_API_URL": forge.api_url,
                        "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO": forge.declaration_repo_url,
                        "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT": "workspace",
                        "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE": str(sa_pki.ca_cert_path),
                        "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE": str(git_jwt_path),
                    }
                )
                ctrl_stderr_path = tmp / "sa-controller.stderr"
                ctrl_stderr = ctrl_stderr_path.open("wb")
                ctrl_proc = subprocess.Popen(
                    [str(controller_bin), "serve"],
                    env=ctrl_env,
                    stdout=subprocess.DEVNULL,
                    stderr=ctrl_stderr,
                )

                s5_checks: list[CheckRecord] = []
                hz_ok, hz_st, _ = _wait_http_200(probe_port, "/healthz", 20.0)
                rz_ok, rz_st, _ = _wait_http_200(probe_port, "/readyz", 20.0)
                mt_ok, mt_st, mt_body = _wait_http_200(probe_port, "/metrics", 10.0)
                s5_checks.append(CheckRecord("standalone_probes_200", hz_ok and rz_ok and mt_ok, f"healthz={hz_st} readyz={rz_st} metrics={mt_st} len={len(mt_body)}"))

                # Wait for WS5 delivery Secret `workspace-cluster-<sa_stream>` in delivery_namespace.
                ws5_sec_ok = False
                ws5_detail = ""
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    sec_res = vc.vkubectl("get", "secret", f"workspace-cluster-{sa_stream}", "-n", cfg.delivery_namespace, "-o", "json")
                    if sec_res.returncode == 0:
                        sdoc = json.loads(sec_res.stdout)
                        lbl = (sdoc.get("metadata") or {}).get("labels") or {}
                        if lbl.get("argocd.argoproj.io/secret-type") == "cluster":
                            ws5_sec_ok = True
                            ws5_detail = f"secret=workspace-cluster-{sa_stream} rv={sdoc['metadata'].get('resourceVersion')}"
                            break
                    time.sleep(0.5)
                s5_checks.append(CheckRecord("ws5_delivery_secret_created", ws5_sec_ok, ws5_detail))

                # Standalone webhook PR #51 (valid standalone) -> workspace/check=success, zero /gate!
                wh_st, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 51}})
                st_ok = forge.wait_for_status(sha=sha_ok, context="workspace/check", states=["success"], timeout_seconds=20.0)
                gate_posts_ok = [s for s in forge.recorded_statuses(sha_ok) if s.context == "workspace/gate"]
                s5_checks.append(
                    CheckRecord(
                        "ws8a_standalone_webhook_check_success_no_gate",
                        wh_st in (200, 202) and st_ok is not None and len(gate_posts_ok) == 0,
                        f"wh={wh_st} check={st_ok} gate_posts={len(gate_posts_ok)}",
                    )
                )

                # Standalone webhook PR #52 (attempts usesKernel: true) -> fail closed with exact cause!
                wh_bad, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 52}})
                st_bad = forge.wait_for_status(sha=sha_bad, context="workspace/gate", states=["error"], timeout_seconds=20.0)
                s5_checks.append(
                    CheckRecord(
                        "ws8a_standalone_fails_closed_on_uses_kernel_true",
                        wh_bad in (200, 202)
                        and st_bad is not None
                        and st_bad.state == "error"
                        and "gate-kernel-not-configured" in st_bad.description,
                        f"wh={wh_bad} gate_err={st_bad}",
                    )
                )

                # Rust library integration tests executed directly against the live standalone vCluster API server
                # (outside workspace-controller serve).
                ws6_ok, ws6_detail = _run_rust_live_verifier(
                    test_target="identity_tests",
                    test_name="live_vcluster_jwks_sandbox_verifier",
                    env_overrides={"WS6_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path)},
                )
                s5_checks.append(CheckRecord("ws6_jwks_live_vcluster_rust_test", ws6_ok, ws6_detail))

                ws7_ok, ws7_detail = _run_rust_live_verifier(
                    test_target="lifecycle_rbac_tests",
                    test_name="live_real_vcluster_rbac_reconciler_proof",
                    env_overrides={
                        "WS7_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WS7_LIVE_STREAM_NAME": sa_stream,
                    },
                )
                s5_checks.append(CheckRecord("ws7_rbac_live_vcluster_rust_test", ws7_ok, ws7_detail))

                # Confirm zero kernel-node processes still running.
                mid_snap, mid_proc_errs = snapshot_processes()
                mid_procs = [
                    p
                    for p in mid_snap
                    if process_matches_binary(p, "kernel-node") or process_matches_binary(p, "key-stand-in")
                ]
                sa_zero_kernel_verified = (
                    len(kernel_procs) == 0
                    and len(mid_proc_errs) == 0
                    and len(mid_procs) == 0
                    and not any(
                        k.startswith(("WORKSPACE_CONTROLLER_KERNEL_", "WORKSPACE_CONTROLLER_SPIFFE_"))
                        for k in ctrl_env
                    )
                )
                s5_checks.append(
                    CheckRecord(
                        "standalone_still_zero_kernel_processes",
                        sa_zero_kernel_verified,
                        f"found={len(mid_procs)} errs={mid_proc_errs}",
                    )
                )

                phases.append(
                    PhaseResult(
                        phase_id="SA-5",
                        title=STANDALONE_STEPS[4][1],
                        status="PASS" if all(c.passed for c in s5_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(s5_checks),
                    )
                )

                # Step 6: Live workload sync + direct active->sleeping cleanup + intact PVC + wake (U2).
                t0 = time.monotonic_ns()
                s6_checks: list[CheckRecord] = []

                # Apply rendered charts/boundary CoreDNS Service so vCluster pod syncer resolves kube-dns.
                dns_applied = _apply_boundary_coredns_service_for_sandbox(
                    vc, boundary_docs, namespace=cfg.namespace, release_name=release_name
                )
                # Write virtual sentinel ConfigMap + schedule real synced workload pod inside standalone vCluster.
                sentinel_cm = {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "u2-sleep-sentinel", "namespace": "default"},
                    "data": {"marker": f"sa-survived-{suffix}"},
                }
                cm_res = vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(sentinel_cm, sort_keys=False))
                wl_pod = _build_workload_pod_manifest(
                    name="sa-workload",
                    namespace="default",
                    image=probe_image,
                    labels={"app": "e2e-sa-wl"},
                )
                wl_res = vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(wl_pod, sort_keys=False))
                synced_host_pod = ""
                deadline = time.monotonic() + 60.0
                while time.monotonic() < deadline:
                    hp_res = vc._kubectl(
                        "get",
                        "pods",
                        "-n",
                        cfg.namespace,
                        "-l",
                        f"vcluster.loft.sh/managed-by={release_name}",
                        "-o",
                        "json",
                    )
                    if hp_res.returncode == 0:
                        items = json.loads(hp_res.stdout).get("items") or []
                        if items:
                            synced_host_pod = str(items[0]["metadata"]["name"])
                            break
                    time.sleep(1.5)
                pvc_res = vc._kubectl("get", "pvc", f"data-{release_name}-0", "-n", cfg.namespace, "-o", "json")
                pvc_bound = pvc_res.returncode == 0 and (json.loads(pvc_res.stdout).get("status") or {}).get("phase") == "Bound"
                s6_checks.append(
                    CheckRecord(
                        "standalone_synced_pod_and_sqlite_pvc",
                        dns_applied and cm_res.returncode == 0 and wl_res.returncode == 0 and bool(synced_host_pod) and pvc_bound,
                        f"dns={dns_applied} wl_rc={wl_res.returncode} host_pod={synced_host_pod} pvc_bound={pvc_bound}",
                    )
                )

                # Direct active -> sleeping (NO draining, NO kernel!) inside vCluster host view:
                # verify seeded synced pod exists BEFORE sleep, check scale & label return codes,
                # then verify WS5 removes delivery Secret & WS7 cleans synced pod while PVC survives!
                ws7_pod_existed_before = (
                    vc.vkubectl("get", "pod", f"workload-x-default-x-{release_name}", "-n", f"stream-{sa_stream}", "-o", "name").returncode == 0
                )
                scale_res = vc.vkubectl("scale", f"statefulset/{release_name}", "-n", f"stream-{sa_stream}", "--replicas=0")
                label_res = vc.vkubectl("label", "namespace", f"stream-{sa_stream}", f"{cfg.label_prefix}/lifecycle=sleeping", "--overwrite")

                ws5_removed = False
                ws7_pod_cleaned = False
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    if not ws5_removed:
                        sr = vc.vkubectl("get", "secret", f"workspace-cluster-{sa_stream}", "-n", cfg.delivery_namespace, "--ignore-not-found", "-o", "name")
                        if sr.returncode == 0 and not sr.stdout.strip():
                            ws5_removed = True
                    if not ws7_pod_cleaned:
                        pr = vc.vkubectl("get", "pod", f"workload-x-default-x-{release_name}", "-n", f"stream-{sa_stream}", "--ignore-not-found", "-o", "name")
                        if pr.returncode == 0 and not pr.stdout.strip():
                            ws7_pod_cleaned = True
                    if ws5_removed and ws7_pod_cleaned:
                        break
                    time.sleep(1.0)
                pvc_still_in_ns = vc.vkubectl("get", "pvc", f"data-{release_name}-0", "-n", f"stream-{sa_stream}", "-o", "name").returncode == 0
                s6_checks.append(
                    CheckRecord(
                        "standalone_direct_sleep_ws5_removed_ws7_cleaned_pvc_intact",
                        ws7_pod_existed_before
                        and scale_res.returncode == 0
                        and label_res.returncode == 0
                        and ws5_removed
                        and ws7_pod_cleaned
                        and pvc_still_in_ns,
                        f"existed_before={ws7_pod_existed_before} scale_rc={scale_res.returncode} label_rc={label_res.returncode} ws5_removed={ws5_removed} ws7_cleaned={ws7_pod_cleaned} pvc_intact={pvc_still_in_ns}",
                    )
                )

                # Stop standalone controller cleanly before sleeping the real vCluster itself.
                ctrl_rc = _stop_process(ctrl_proc)
                ctrl_proc = None
                s6_checks.append(CheckRecord("standalone_controller_sigterm_clean_exit", ctrl_rc == 0, f"rc={ctrl_rc}"))

                # Real host vCluster sleep (`replicas: 0`), remove synced host pod, verify SQLite PVC survives, then wake (`replicas: 1`, `U2`)!
                vc.stop_port_forward()
                vc.scale_replicas(0)
                vc.wait_cp_stopped(90)
                if synced_host_pod:
                    vc._kubectl("delete", "pod", synced_host_pod, "-n", cfg.namespace, "--grace-period=5", "--ignore-not-found", "--wait=true", timeout=60)
                pvc_sleep_ok = vc._kubectl("get", "pvc", f"data-{release_name}-0", "-n", cfg.namespace, "-o", "name").returncode == 0

                t_wake = time.monotonic_ns()
                vc.scale_replicas(1)
                vc.wait_cp_ready(cfg.timeout_seconds)
                vc.start_port_forward()
                cm_after = vc.vkubectl("get", "configmap", "u2-sleep-sentinel", "-n", "default", "-o", "json")
                survived_val = ""
                if cm_after.returncode == 0:
                    survived_val = str((json.loads(cm_after.stdout).get("data") or {}).get("marker", ""))
                wake_ms = int((time.monotonic_ns() - t_wake) // 1_000_000)
                s6_checks.append(
                    CheckRecord(
                        "standalone_real_vcluster_sleep_wake_u2_intact",
                        pvc_sleep_ok and survived_val == f"sa-survived-{suffix}",
                        f"pvc_during_sleep={pvc_sleep_ok} wake_ms={wake_ms} marker={survived_val}",
                        wake_ms,
                    )
                )

                phases.append(
                    PhaseResult(
                        phase_id="SA-6",
                        title=STANDALONE_STEPS[5][1],
                        status="PASS" if all(c.passed for c in s6_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(s6_checks),
                    )
                )
            except Exception as exc:  # noqa: BLE001
                phases.append(
                    PhaseResult(
                        phase_id="SA-ERR",
                        title="Standalone unexpected runtime error",
                        status="FAIL",
                        elapsed_ms=0,
                        detail=f"{type(exc).__name__}: {exc}",
                    )
                )
            finally:
                _stop_process(ctrl_proc)
                if ctrl_stderr is not None:
                    ctrl_stderr.close()
                if forge is not None:
                    forge.stop()
                t_td = time.monotonic_ns()
                if vc is not None:
                    vc.delete_and_cleanup(baseline_res)
                final_res, final_errs = snapshot_namespace_resources(cfg.namespace, kube_context=cfg.kube_context)
                final_procs, final_proc_errs = snapshot_processes()
                teardown_diff = compute_teardown_diff(
                    baseline_res,
                    final_res,
                    baseline_procs,
                    final_procs,
                    scan_errors=list(final_errs) + list(final_proc_errs),
                )
                phases.append(
                    PhaseResult(
                        phase_id="SA-7",
                        title=STANDALONE_STEPS[6][1],
                        status="PASS" if teardown_diff.ok else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t_td) // 1_000_000),
                        checks=(
                            CheckRecord(
                                "standalone_zero_leak_resources",
                                len(teardown_diff.leaked_resources) == 0 and len(final_errs) == 0,
                                f"leaked={teardown_diff.leaked_resources} errs={final_errs}",
                            ),
                            CheckRecord(
                                "standalone_zero_leak_processes",
                                len(teardown_diff.leaked_processes) == 0 and len(final_proc_errs) == 0,
                                f"leaked={[p.comm for p in teardown_diff.leaked_processes]} errs={final_proc_errs}",
                            ),
                        ),
                    )
                )

        ok_all = all(p.status == "PASS" for p in phases) and (teardown_diff is not None and teardown_diff.ok)
        return TrackReport(
            track_id="standalone",
            title="Standalone Workspace (usesKernel: false, zero kernel)",
            status="PASS" if ok_all else "FAIL",
            elapsed_ms=int((time.monotonic_ns() - t_track) // 1_000_000),
            phases=tuple(phases),
            teardown=teardown_diff,
            metadata={"stream": sa_stream, "zeroKernel": sa_zero_kernel_verified},
        )

    # =========================================================================
    # Track 2 — Kernel-Integrated Workspace Live End-to-End (Phases 0-8)
    # =========================================================================

    def _run_real_forgejo_phase(
        self,
        *,
        tmp: Path,
        suffix: str,
        pki: EphemeralE2ePki,
        ctrl_env: Mapping[str, str],
        kubeconfig: Path,
        controller_bin: Path,
        kernel_node_bin: Path,
        key_stand_in_bin: Path,
        base_decl: Mapping[str, str],
        kn_stream: str,
        changed: Mapping[str, str],
    ) -> PhaseResult:
        """WS8a against a real Forgejo: the required `workspace/gate` status written by the controller blocks
        the merge until a peer approval re-runs the Gate, then the merge goes through."""
        t0 = time.monotonic_ns()
        cfg = self.config
        title = KERNEL_PHASES[9][1]
        missing = container_runtime_missing()
        if missing and cfg.require_container_runtime:
            return PhaseResult(
                phase_id="Phase-F",
                title=title,
                status="FAIL",
                elapsed_ms=0,
                checks=(CheckRecord("container_runtime_available", False, f"{missing} (runtime required)"),),
            )
        if missing:
            self._log(f"Phase-F skipped: {missing}")
            return PhaseResult(phase_id="Phase-F", title=title, status="SKIPPED", elapsed_ms=0, detail=missing)

        checks: list[CheckRecord] = []
        work = tmp / "forgejo"
        work.mkdir()
        forge = RealForgejo(
            work_dir=work,
            name=f"ws-e2e-forgejo-{suffix}",
            image=forgejo_image_ref(),
            cert_path=pki.forge_cert_path,
            key_path=pki.forge_key_path,
            ca_path=pki.ca_cert_path,
        )
        kernel: NativeKernelStack | None = None
        ctrl: subprocess.Popen[bytes] | None = None
        ctrl_stderr: Any = None
        author, reviewer, controller_user, ci_user = "e2e-author", "e2e-peer-reviewer", "e2e-controller", "e2e-ci"
        try:
            version = forge.start()
            forge.seed(repo_slug=cfg.repo_slug, writers=(author, reviewer, controller_user, ci_user))
            forge.register_signing_key(author)
            # The board item must exist before any Stream file names it (SPEC.md section 4.3).
            board_item = forge.create_board_issue(user=FORGE_ADMIN_USER)
            base_decl = _with_board_item(base_decl, board_item)
            changed = _with_board_item(changed, board_item)
            forge.push(branch="main", files=base_decl, user=author)
            protect_status, _ = forge.api(
                "POST",
                f"/repos/{cfg.repo_slug}/branch_protections",
                {"rule_name": "main", "enable_status_check": True, "status_check_contexts": ["workspace/gate"]},
                user=FORGE_ADMIN_USER,
            )
            checks.append(CheckRecord("forgejo_started_branch_protection_requires_gate", protect_status == 201, f"version={version} image={forge.image} protection={protect_status}"))

            kernel_dir = work / "kernel"
            kernel_dir.mkdir()
            kernel = NativeKernelStack(
                work_dir=kernel_dir,
                kernel_node_bin=kernel_node_bin,
                key_stand_in_bin=key_stand_in_bin,
                pki=pki,
                factory=cfg.factory_name,
                forge_repo_slug=cfg.repo_slug,
                forge_endpoint=forge.endpoint_addr,
            )
            kernel.start()
            token_path = work / "controller.token"
            # U24: no static PAT; a Forgejo-issued 900 s OAuth2 JWT, re-read by the controller on every call.
            # shortcut: one token for the whole step, refresh it once the step can outlast 900 s.
            token_path.write_text(forge.oauth_access_token(controller_user), encoding="utf-8")
            token_path.chmod(0o600)
            probe_port, webhook_port = _find_free_port(), _find_free_port()
            hmac_secret = secrets.token_hex(16)
            env = dict(ctrl_env)
            env.update(
                {
                    "KUBECONFIG": str(kubeconfig),
                    "WORKSPACE_CONTROLLER_LEASE_NAME": f"ws-e2e-kn-fj-{suffix}",
                    "WORKSPACE_CONTROLLER_HOLDER_IDENTITY": f"kn-ctrl-fj-{suffix}",
                    "WORKSPACE_CONTROLLER_PROBE_ADDR": f"127.0.0.1:{probe_port}",
                    "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR": f"127.0.0.1:{webhook_port}",
                    "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET": hmac_secret,
                    "WORKSPACE_CONTROLLER_GIT_API_URL": forge.api_url,
                    "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO": f"https://{forge.endpoint_addr}/{cfg.repo_slug}.git",
                    "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE": str(token_path),
                    "WORKSPACE_CONTROLLER_KERNEL_API_URL": kernel.base_url,
                    "WORKSPACE_CONTROLLER_KERNEL_URL": kernel.base_url,
                    "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE": str(kernel.key_list_path),
                    # This step proves the forge path only; metering and lifecycle were proven in Phases 6 and 7.
                    "WORKSPACE_CONTROLLER_METERING_ENABLED": "false",
                    "WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED": "false",
                }
            )
            ctrl_stderr = (work / "controller.stderr").open("wb")
            ctrl = subprocess.Popen([str(controller_bin), "serve"], env=env, stdout=subprocess.DEVNULL, stderr=ctrl_stderr)
            ready, ready_status, _ = _wait_http_200(probe_port, "/readyz", 30.0)
            hook_status, _ = forge.api(
                "POST",
                f"/repos/{cfg.repo_slug}/hooks",
                {
                    "type": "forgejo",
                    "active": True,
                    "events": ["pull_request", "pull_request_review", "push"],
                    "config": {"url": f"http://127.0.0.1:{webhook_port}/webhooks/git", "content_type": "json", "secret": hmac_secret},
                },
                user=FORGE_ADMIN_USER,
            )
            checks.append(CheckRecord("controller_ready_and_forgejo_webhook_registered", ready and hook_status == 201, f"readyz={ready_status} hook={hook_status}"))

            head = forge.push(branch="resize", files=changed, user=author, base="main")
            ci_status, _ = forge.api("POST", f"/repos/{cfg.repo_slug}/statuses/{head}", {"state": "success", "context": "ci"}, user=ci_user)
            number = forge.open_pr("resize", user=author)

            refused = forge.wait_for_status(head, "workspace/gate", ("failure", "error"), timeout_seconds=60.0)
            checked = forge.wait_for_status(head, "workspace/check", ("success",), timeout_seconds=5.0)
            checks.append(
                CheckRecord(
                    "ws8a_real_forgejo_gate_refuses_without_approval",
                    ci_status == 201
                    and checked is not None
                    and (checked.get("creator") or {}).get("login") == controller_user
                    and refused is not None
                    and refused.get("status") == "failure"
                    and "at least one peer approval is required" in str(refused.get("description"))
                    and (refused.get("creator") or {}).get("login") == controller_user,
                    f"pr={number} ci={ci_status} check={(checked or {}).get('status')} gate={(refused or {}).get('status')}: {str((refused or {}).get('description'))[:160]}",
                )
            )
            blocked_status, blocked_msg = forge.merge(number, user=author)
            checks.append(
                CheckRecord(
                    "ws8a_real_forgejo_merge_blocked_by_required_gate",
                    blocked_status == 405 and "status check" in blocked_msg,
                    f"merge={blocked_status} {blocked_msg[:120]}",
                )
            )

            review_status, _ = forge.api("POST", f"/repos/{cfg.repo_slug}/pulls/{number}/reviews", {"event": "APPROVED", "body": "e2e"}, user=reviewer)
            opened = forge.wait_for_status(head, "workspace/gate", ("success",), timeout_seconds=60.0)
            checks.append(
                CheckRecord(
                    "ws8a_real_forgejo_approval_webhook_reruns_gate_open",
                    review_status == 200
                    and opened is not None
                    and "risk class 2" in str(opened.get("description"))
                    and (opened.get("creator") or {}).get("login") == controller_user,
                    f"review={review_status} gate={(opened or {}).get('status')}: {str((opened or {}).get('description'))[:160]}",
                )
            )
            merged_status, merged_msg = forge.merge(number, user=author)
            _, pr_doc = forge.api("GET", f"/repos/{cfg.repo_slug}/pulls/{number}")
            changed_path = f"streams/{kn_stream}.yaml"
            raw_status, raw_main = forge.api("GET", f"/repos/{cfg.repo_slug}/raw/{changed_path}?ref=main")
            checks.append(
                CheckRecord(
                    "ws8a_real_forgejo_merge_allowed_after_gate_success",
                    merged_status == 200 and (pr_doc or {}).get("merged") is True and raw_status == 200 and str(raw_main) == changed[changed_path],
                    f"merge={merged_status} {merged_msg[:80]} merged={(pr_doc or {}).get('merged')} main_has_change={str(raw_main) == changed[changed_path]}",
                )
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(CheckRecord("ws8a_real_forgejo_step_ran", False, f"{type(exc).__name__}: {exc} | {forge.logs()[-300:]}"))
        finally:
            # Each stop runs even when the one before raises or a signal interrupts it; the container goes last.
            ctrl_rc: int | None = None
            try:
                ctrl_rc = _stop_process(ctrl)
            finally:
                try:
                    if ctrl_stderr is not None:
                        ctrl_stderr.close()
                    if kernel is not None:
                        kernel.stop_all()
                finally:
                    removed = forge.remove()
                    checks.append(CheckRecord("forgejo_container_removed", removed, f"container={forge.name} controller_rc={ctrl_rc}"))
        passed = all(c.passed for c in checks)
        log = work / "controller.stderr"
        # The temporary directory goes with the run, so a failure keeps the controller's warnings here.
        warnings = [ln for ln in log.read_text(errors="replace").splitlines() if '"WARN"' in ln or '"ERROR"' in ln] if log.exists() else []
        return PhaseResult(
            phase_id="Phase-F",
            title=title,
            status="PASS" if passed else "FAIL",
            elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
            checks=tuple(checks),
            detail="" if passed else " | ".join(warnings[-4:])[-1200:],
        )

    def _run_kernel_track(self) -> TrackReport:
        t_track = time.monotonic_ns()
        phases: list[PhaseResult] = []
        suffix = uuid.uuid4().hex[:6]
        kn_stream = f"kn-{suffix}"
        sb_stream = f"sb-{suffix}"
        release_name = f"vc-{kn_stream}"
        cfg = self.config
        probe_image = str(self.ring_defaults["defaultRing"]["images"]["rewriteHosts"]["ref"])
        chart_ver = str(self.ring_defaults["vclusterChart"]["version"])

        controller_bin = self._resolve_controller_bin()
        handover_dir, kernel_node_bin, key_stand_in_bin, kernel_worker_bin, openapi_json = (
            self._resolve_kernel_artifacts()
        )
        self._log(
            f"=== Track 2 (Kernel-Integrated): stream={kn_stream} sibling={sb_stream} ns={cfg.namespace} "
            f"handover_dir={handover_dir or 'explicit-bins'} ==="
        )

        # Measure and verify kernel-node, kernel-worker, key-stand-in, and openapi.json SHA-256 against kernel-pin.json BEFORE execution.
        pin_measurement = measure_and_verify_kernel_pin(
            pin_path=cfg.kernel_pin_path,
            kernel_node_bin=kernel_node_bin,
            kernel_worker_bin=kernel_worker_bin,
            key_stand_in_bin=key_stand_in_bin,
            openapi_json=openapi_json,
            require_binaries=True,
            require_worker=handover_dir is not None,
            require_openapi=handover_dir is not None,
        )
        self._last_kernel_pin = pin_measurement

        baseline_res, base_errs = snapshot_namespace_resources(cfg.namespace, kube_context=cfg.kube_context)
        baseline_procs, base_proc_errs = snapshot_processes()

        zero_shim_derived = False
        vc: LiveVClusterHandle | None = None
        ctrl_proc: subprocess.Popen[bytes] | None = None
        ctrl_stderr: Any = None
        kernel: NativeKernelStack | None = None
        forge: MockForgejoServer | None = None
        prom: MockPrometheusServer | None = None
        teardown_diff = None

        if not pin_measurement.verified:
            p0_fail = PhaseResult(
                phase_id="Phase-0",
                title=KERNEL_PHASES[0][1],
                status="FAIL",
                elapsed_ms=0,
                checks=(
                    CheckRecord(
                        "kernel_binary_and_openapi_pin_sha256_match",
                        False,
                        f"commit={pin_measurement.pinned_commit[:8]} errs={list(pin_measurement.errors)}",
                    ),
                ),
            )
            return TrackReport(
                track_id="kernel-integrated",
                title="Kernel-Integrated Workspace (native nexus_v2 SPIFFE mTLS)",
                status="FAIL",
                elapsed_ms=int((time.monotonic_ns() - t_track) // 1_000_000),
                phases=(p0_fail,),
                metadata={
                    "stream": kn_stream,
                    "sibling": sb_stream,
                    "zeroShim": False,
                    "kernelPin": pin_measurement.to_dict(),
                },
            )

        with tempfile.TemporaryDirectory(prefix=f"ws-e2e-kn-{suffix}-") as tmpdir:
            tmp = Path(tmpdir)
            try:
                # ------------------------------------------------------------------
                # Phase 0: PKI, Mock Forgejo (#140), Mock Prometheus, Real nexus_v2
                #          key-stand-in + kernel-node (SPIFFE TLS 1.3 mTLS, zero shim)
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                inst_doc = build_synthetic_installation_doc(
                    installation_name="kestrel-kn",
                    factory_name=cfg.factory_name,
                    label_prefix=cfg.label_prefix,
                    entry_domain=cfg.entry_domain,
                    delivery_namespace=cfg.delivery_namespace,
                    controller_namespace=cfg.controller_namespace,
                    controller_sa=cfg.controller_sa,
                    repo_slug=cfg.repo_slug,
                    with_core=True,
                    trust_domain=cfg.trust_domain,
                    ring_defaults=self.ring_defaults,
                )
                kn_stream_doc = build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="active", uses_kernel=True)
                sb_stream_doc = build_synthetic_stream_doc(stream_name=sb_stream, lifecycle="active", uses_kernel=False)

                pki = EphemeralE2ePki.generate(
                    tmp,
                    trust_domain=cfg.trust_domain,
                    stream_name=kn_stream,
                    oidc_issuer=inst_doc["installation"]["identity"]["issuer"],
                    oidc_audience="nexus-kernel",
                )
                forge = MockForgejoServer(
                    repo_slug=cfg.repo_slug,
                    cert_path=pki.forge_cert_path,
                    key_path=pki.forge_key_path,
                )
                forge.start()

                prom = MockPrometheusServer()
                prom.start()

                kernel = NativeKernelStack(
                    work_dir=tmp,
                    kernel_node_bin=kernel_node_bin,
                    key_stand_in_bin=key_stand_in_bin,
                    pki=pki,
                    factory=cfg.factory_name,
                    forge_repo_slug=cfg.repo_slug,
                    forge_endpoint=forge.endpoint_addr,
                )
                kernel.start()

                hz_resp = kernel.request("GET", "/healthz")
                rz_resp = kernel.request("GET", "/readyz")

                # D19 wrong-audience OIDC JWT -> 401 token-audience.
                wrong_aud_jwt = pki.sign_oidc_jwt(sub=STARTER_SUBJECT, audience=f"stream-{kn_stream}")
                d19_resp = kernel.request("POST", "/v1/holds", body={"factory": cfg.factory_name}, bearer_token=wrong_aud_jwt)

                # Both SPIFFE client cert AND Authorization header -> 401 caller-both (#137).
                good_jwt = pki.sign_oidc_jwt(sub=REVIEWER_SUBJECT, roles=[CONSENT_ROLE])
                both_resp = kernel.request(
                    "POST",
                    "/v1/stream-open",
                    body={"factory": cfg.factory_name, "stream": kn_stream},
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                    bearer_token=good_jwt,
                )

                # Stream-bound SVID (`spiffe://<td>/stream/<kn_stream>`) calling /v1/gate (unheld) -> 403 gate-denied (#137).
                # Positive + negative cross-Stream and N55d `read-denied` controls run on REAL runs in Phase 5!
                stream_gate_resp = kernel.request(
                    "POST",
                    "/v1/gate",
                    body={
                        "kind": "code",
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "task": f"betrieb/{kn_stream}",
                        "objects": [f"streams/{kn_stream}.yaml"],
                        "body": {
                            "repository": cfg.repo_slug,
                            "pull_request": 101,
                            "base_sha": "1" * 40,
                            "head_sha": "2" * 40,
                        },
                        "time": int(time.time() * 1000),
                    },
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )

                p0_checks = (
                    CheckRecord(
                        "kernel_binary_and_openapi_pin_sha256_match",
                        pin_measurement.verified,
                        (
                            f"commit={pin_measurement.pinned_commit[:8]} "
                            f"node_sha={pin_measurement.kernel_node_sha256[:12]} "
                            f"worker_sha={pin_measurement.kernel_worker_sha256[:12] or 'omitted'} "
                            f"standin_sha={pin_measurement.key_stand_in_sha256[:12]} "
                            f"openapi_sha={pin_measurement.openapi_sha256[:12] or 'omitted'}"
                        ),
                    ),
                    CheckRecord(
                        "baseline_k8s_snapshot",
                        len(base_errs) == 0 and len(base_proc_errs) == 0,
                        f"existing={len(baseline_res)} errs={base_errs + base_proc_errs}",
                    ),
                    CheckRecord(
                        "kernel_healthz_readyz_200",
                        hz_resp.status == 200 and rz_resp.status == 200 and pki.kernel_svid_id in hz_resp.peer_uri_sans,
                        f"healthz={hz_resp.status} readyz={rz_resp.status} sans={hz_resp.peer_uri_sans}",
                    ),
                    CheckRecord(
                        "d19_wrong_audience_401_token_audience",
                        d19_resp.status == 401 and (d19_resp.body_json or {}).get("refused") == "token-audience",
                        f"status={d19_resp.status} body={d19_resp.body_text[:120]}",
                    ),
                    CheckRecord(
                        "k2_dual_auth_401_caller_both",
                        both_resp.status == 401 and (both_resp.body_json or {}).get("refused") == "caller-both",
                        f"status={both_resp.status} body={both_resp.body_text[:120]}",
                    ),
                    CheckRecord(
                        "k2_stream_bound_svid_403_gate_denied_on_gate",
                        stream_gate_resp.status == 403 and (stream_gate_resp.body_json or {}).get("refused") == "gate-denied",
                        f"status={stream_gate_resp.status} body={stream_gate_resp.body_text[:120]}",
                    ),
                )
                phases.append(
                    PhaseResult(
                        phase_id="Phase-0",
                        title=KERNEL_PHASES[0][1],
                        status="PASS" if all(c.passed for c in p0_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=p0_checks,
                    )
                )

                # ------------------------------------------------------------------
                # Phase 1: Render charts/vcluster-values (usesKernel: true + core)
                #          and boot real vCluster 0.38.0 (U1, U6)
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                raw_vc, adapted_vc, boundary_docs = render_vcluster_and_boundary_charts(
                    installation_doc=inst_doc,
                    stream_doc=kn_stream_doc,
                    namespace=cfg.namespace,
                    ring_defaults=self.ring_defaults,
                )
                from_host_targets = {e["to"] for e in raw_vc["networking"]["replicateServices"]["fromHost"]}
                bd_kinds = {d.get("kind") for d in boundary_docs}
                vc = LiveVClusterHandle(
                    namespace=cfg.namespace,
                    stream_name=kn_stream,
                    release_name=release_name,
                    entry_domain=cfg.entry_domain,
                    work_dir=tmp,
                    kube_context=cfg.kube_context,
                    timeout_seconds=cfg.timeout_seconds,
                )
                vc.create(adapted_vc, chart_version=chart_ver)
                p1_checks = [
                    CheckRecord(
                        "kernel_chart_includes_core_services_and_spiffe",
                        {"workspace/kernel", "workspace/gateway", "workspace/telemetry", "kube-system/kube-dns"}.issubset(from_host_targets)
                        and "ClusterSPIFFEID" in bd_kinds,
                        f"fromHost={sorted(from_host_targets)} has_spiffe={'ClusterSPIFFEID' in bd_kinds}",
                    ),
                    *vc.verify_strict_tls_and_coredns(),
                ]
                phases.append(
                    PhaseResult(
                        phase_id="Phase-1",
                        title=KERNEL_PHASES[1][1],
                        status="PASS" if all(c.passed for c in p1_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(p1_checks),
                    )
                )

                # ------------------------------------------------------------------
                # Phase 2: Apply rendered WS3a CEL policies (A1-A8 + delivery guard)
                #          and prove A5 rejects Task-free & betrieb pods, admits valid Task
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                p2_checks = run_live_ws3a_cel_admission_suite(
                    vc,
                    installation_doc=inst_doc,
                    stream_name=kn_stream,
                    uses_kernel=True,
                    probe_image=probe_image,
                )
                # Also create sibling `usesKernel: false` Stream namespace (`stream-<sb_stream>`)!
                sb_ns_doc = {
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": f"stream-{sb_stream}",
                        "labels": {
                            f"{cfg.label_prefix}/installation": "kestrel-kn",
                            f"{cfg.label_prefix}/stream": sb_stream,
                            f"{cfg.label_prefix}/lifecycle": "active",
                            f"{cfg.label_prefix}/pool": "shared",
                            f"{cfg.label_prefix}/runtime": "default",
                            f"{cfg.label_prefix}/access": "gitops",
                            f"{cfg.label_prefix}/uses-kernel": "false",
                        },
                    },
                }
                sb_res = vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(sb_ns_doc, sort_keys=False))
                p2_checks.append(CheckRecord("create_sibling_standalone_stream_ns", sb_res.returncode == 0, f"ns=stream-{sb_stream}"))
                phases.append(
                    PhaseResult(
                        phase_id="Phase-2",
                        title=KERNEL_PHASES[2][1],
                        status="PASS" if all(c.passed for c in p2_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(p2_checks),
                    )
                )

                # ------------------------------------------------------------------
                # Phase 3: Start real workspace-controller serve over SPIFFE mTLS
                #          proving WS5, WS6, WS7
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                shared_sel = inst_doc["installation"]["pools"]["shared"]["nodeSelector"]
                _seed_stream_runtime_objects(
                    vc,
                    stream_name=kn_stream,
                    access_kubeconfig_raw=vc.access_kubeconfig_raw,
                    label_prefix=cfg.label_prefix,
                    shared_selector=shared_sel,
                    probe_image=probe_image,
                    uses_kernel=True,
                )
                # Seed mock Prometheus sample pinned to ONE exact completed UTC hour (`now_hour - 1`) so
                # even a top-of-hour clock rollover cannot double-book during controller-restart backfill replay!
                # 3.6 CPU seconds -> 3600 mcpu-s; 104857600 byte-seconds -> 100 mib-s.
                prev_hour_dt = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
                prev_hour_end_unix = int((prev_hour_dt + timedelta(hours=1)).timestamp())
                prev_hour_key = f"host-usage.{cfg.factory_name}.{kn_stream}.{prev_hour_dt.strftime('%Y-%m-%dT%HZ')}"
                prom.set_samples(
                    [
                        MockPodUsageSample(
                            namespace=f"stream-{kn_stream}",
                            pod_name=f"{release_name}-0",
                            cpu_seconds="3.6",
                            memory_byte_seconds="104857600",
                            labels={f"{cfg.label_prefix}/task": "betrieb"},
                            only_eval_time=prev_hour_end_unix,
                        )
                    ]
                )

                git_jwt = pki.sign_oidc_jwt(sub="ws-controller-sa", audience="forgejo")
                git_jwt_path = tmp / "kn-git-oidc.jwt"
                git_jwt_path.write_text(git_jwt, encoding="utf-8")
                git_jwt_path.chmod(0o600)

                probe_port = _find_free_port()
                webhook_port = _find_free_port()
                hmac_secret = b"e2e-kernel-hmac-secret"
                usage_kinds_json = json.dumps(
                    {
                        "cpu": {"name": "host_cpu", "unit": "mcpu-s"},
                        "memory": {"name": "host_mem", "unit": "mib-s"},
                        "storage": {"name": "host_storage", "unit": "gib-h"},
                        "ownNode": {"name": "host_own_node", "unit": "node-s"},
                    },
                    separators=(",", ":"),
                )
                ctrl_env = {
                    k: v
                    for k, v in os.environ.items()
                    if not k.startswith("WORKSPACE_CONTROLLER_")
                }
                assert vc.local_kubeconfig_path is not None
                ctrl_env.update(
                    {
                        "KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WORKSPACE_CONTROLLER_NAMESPACE": cfg.controller_namespace,
                        "WORKSPACE_CONTROLLER_LEASE_NAME": f"ws-e2e-kn-{suffix}",
                        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY": f"kn-ctrl-{suffix}",
                        "WORKSPACE_CONTROLLER_LEASE_DURATION_SECS": "15",
                        "WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS": "5",
                        "WORKSPACE_CONTROLLER_PROBE_ADDR": f"127.0.0.1:{probe_port}",
                        "WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS": "5",
                        "WORKSPACE_CONTROLLER_INSTALLATION_NAME": "kestrel-kn",
                        "WORKSPACE_CONTROLLER_FACTORY_NAME": cfg.factory_name,
                        "WORKSPACE_CONTROLLER_LABEL_PREFIX": cfg.label_prefix,
                        "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE": cfg.delivery_namespace,
                        "WORKSPACE_CONTROLLER_DELIVERY_RESYNC_SECS": "60",
                        "WORKSPACE_CONTROLLER_DELIVERY_POLL_SECS": "2",
                        "WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED": "true",
                        "WORKSPACE_CONTROLLER_LIFECYCLE_RESYNC_SECS": "5",
                        "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR": f"127.0.0.1:{webhook_port}",
                        "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET": hmac_secret.decode("ascii"),
                        "WORKSPACE_CONTROLLER_GIT_API_URL": forge.api_url,
                        "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO": forge.declaration_repo_url,
                        "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT": "workspace",
                        "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE": str(pki.ca_cert_path),
                        "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE": str(git_jwt_path),
                        # 100% Native SPIFFE X.509-SVID mTLS across WS8a, WS8b, WS8c!
                        "WORKSPACE_CONTROLLER_KERNEL_API_URL": kernel.base_url,
                        "WORKSPACE_CONTROLLER_KERNEL_URL": kernel.base_url,
                        "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE": str(kernel.key_list_path),
                        "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE": str(pki.controller_cert_path),
                        "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE": str(pki.controller_key_path),
                        "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE": str(pki.ca_cert_path),
                        "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID": pki.controller_svid_id,
                        "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID": pki.kernel_svid_id,
                        "WORKSPACE_CONTROLLER_QUIESCE_ENABLED": "true",
                        "WORKSPACE_CONTROLLER_QUIESCE_RESYNC_SECS": "5",
                        "WORKSPACE_CONTROLLER_METERING_ENABLED": "true",
                        "WORKSPACE_CONTROLLER_METRICS_QUERY_URL": prom.base_url,
                        "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON": usage_kinds_json,
                        "WORKSPACE_CONTROLLER_METERING_POLL_SECS": "2",
                        "WORKSPACE_CONTROLLER_METERING_SETTLE_DELAY_SECS": "0",
                        "WORKSPACE_CONTROLLER_METERING_BACKFILL_HOURS": "2",
                    }
                )
                # Derive zero-shim directly from controller's kernel env pointing verbatim to kernel-node listener.
                expected_direct_url = f"https://127.0.0.1:{kernel.listen_port}"
                zero_shim_derived = (
                    ctrl_env.get("WORKSPACE_CONTROLLER_KERNEL_API_URL") == expected_direct_url
                    and ctrl_env.get("WORKSPACE_CONTROLLER_KERNEL_URL") == expected_direct_url
                    and kernel.base_url == expected_direct_url
                )
                ctrl_stderr_path = tmp / "kn-controller.stderr"
                ctrl_stderr = ctrl_stderr_path.open("wb")
                ctrl_proc = subprocess.Popen(
                    [str(controller_bin), "serve"],
                    env=ctrl_env,
                    stdout=subprocess.DEVNULL,
                    stderr=ctrl_stderr,
                )

                p3_checks: list[CheckRecord] = []
                hz_ok, hz_st, _ = _wait_http_200(probe_port, "/healthz", 20.0)
                rz_ok, rz_st, _ = _wait_http_200(probe_port, "/readyz", 20.0)
                mt_ok, mt_st, _ = _wait_http_200(probe_port, "/metrics", 10.0)
                p3_checks.append(CheckRecord("kernel_controller_probes_200", hz_ok and rz_ok and mt_ok, f"healthz={hz_st} readyz={rz_st} metrics={mt_st}"))

                expected_server = f"https://vc-{kn_stream}.stream-{kn_stream}.svc:443"
                ws5_sec_ok = False
                ws5_detail = ""
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    sr = vc.vkubectl("get", "secret", f"workspace-cluster-{kn_stream}", "-n", cfg.delivery_namespace, "-o", "json")
                    if sr.returncode == 0:
                        sdoc = json.loads(sr.stdout)
                        lbl = (sdoc.get("metadata") or {}).get("labels") or {}
                        raw_srv = (sdoc.get("data") or {}).get("server", "")
                        decoded_srv = base64.b64decode(raw_srv).decode("utf-8", errors="replace") if raw_srv else ""
                        if lbl.get("argocd.argoproj.io/secret-type") == "cluster" and decoded_srv == expected_server:
                            ws5_sec_ok = True
                            ws5_detail = f"secret=workspace-cluster-{kn_stream} server={decoded_srv}"
                            break
                    time.sleep(0.5)
                p3_checks.append(CheckRecord("ws5_delivery_secret_created", ws5_sec_ok, ws5_detail))

                ws6_ok, ws6_detail = _run_rust_live_verifier(
                    test_target="identity_tests",
                    test_name="live_vcluster_jwks_sandbox_verifier",
                    env_overrides={"WS6_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path)},
                )
                p3_checks.append(CheckRecord("ws6_jwks_live_vcluster_rust_test", ws6_ok, ws6_detail))

                ws7_ok, ws7_detail = _run_rust_live_verifier(
                    test_target="lifecycle_rbac_tests",
                    test_name="live_real_vcluster_rbac_reconciler_proof",
                    env_overrides={
                        "WS7_LIVE_VCLUSTER_KUBECONFIG": str(vc.local_kubeconfig_path),
                        "WS7_LIVE_STREAM_NAME": kn_stream,
                    },
                )
                p3_checks.append(CheckRecord("ws7_rbac_live_vcluster_rust_test", ws7_ok, ws7_detail))

                phases.append(
                    PhaseResult(
                        phase_id="Phase-3",
                        title=KERNEL_PHASES[3][1],
                        status="PASS" if all(c.passed for c in p3_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(p3_checks),
                    )
                )

                # ------------------------------------------------------------------
                # Phase 4: WS8a Webhook -> WS4b -> Real POST /v1/gate over SPIFFE mTLS
                #          via #140 Forgejo (Ed25519 sig, key parity, D21 Class 2 vs 3,
                #          closed verletzt, checkpoint, sibling standalone isolation)
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                from harness.probes.e2e_kernel.mocks import MockPullRequest

                base_decl = {
                    "installation.yaml": yaml.safe_dump(inst_doc, sort_keys=False),
                    "tombstones.yaml": "schema: workspaces/v1\ntombstones: []\n",
                    f"streams/{kn_stream}.yaml": yaml.safe_dump(kn_stream_doc, sort_keys=False),
                    f"streams/{sb_stream}.yaml": yaml.safe_dump(sb_stream_doc, sort_keys=False),
                }
                sha_base = "b0" * 20
                sha_c2 = "b1" * 20
                sha_c3_one = "b4" * 20
                sha_c3 = "b2" * 20
                sha_closed = "b3" * 20

                head_c2 = dict(base_decl)
                head_c2[f"streams/{kn_stream}.yaml"] = yaml.safe_dump(
                    build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="active", size="medium", uses_kernel=True),
                    sort_keys=False,
                )

                inst_c3_one = yaml.safe_load(base_decl["installation.yaml"])
                inst_c3_one["installation"]["modelTokensPerDay"] = 5500000
                head_c3_one = dict(base_decl)
                head_c3_one["installation.yaml"] = yaml.safe_dump(inst_c3_one, sort_keys=False)

                inst_c3 = yaml.safe_load(base_decl["installation.yaml"])
                inst_c3["installation"]["modelTokensPerDay"] = 6000000
                head_c3 = dict(base_decl)
                head_c3["installation.yaml"] = yaml.safe_dump(inst_c3, sort_keys=False)

                head_closed = dict(base_decl)
                head_closed[f"streams/{kn_stream}.yaml"] = yaml.safe_dump(
                    build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="draining", uses_kernel=True),
                    sort_keys=False,
                )

                forge.register_commit_tree(sha_base, base_decl)
                forge.register_commit_tree(sha_c2, head_c2)
                forge.register_commit_tree(sha_c3_one, head_c3_one)
                forge.register_commit_tree(sha_c3, head_c3)
                forge.register_commit_tree(sha_closed, head_closed)

                def _approved_pr(
                    num: int,
                    head_sha: str,
                    changed_file: str,
                    *,
                    approved: bool = True,
                    approvals: int | None = None,
                ) -> MockPullRequest:
                    count = approvals if approvals is not None else (1 if approved else 0)
                    reviews = [
                        {
                            "id": 1000 + num * 10 + i,
                            "user": {"login": f"e2e-peer-reviewer-{i + 1}"},
                            "state": "APPROVED",
                            "commit_id": head_sha,
                            "dismissed": False,
                            "official": True,
                            "stale": False,
                        }
                        for i in range(count)
                    ]
                    return MockPullRequest(
                        number=num,
                        base_ref="main",
                        base_sha=sha_base,
                        head_sha=head_sha,
                        author="e2e-author",
                        reviews=reviews,
                        commits=[{"sha": head_sha, "commit": {"verification": {"verified": True}}}],
                        files=[{"filename": changed_file}],
                        extra_statuses=[{"context": "ci", "status": "success"}],
                        merge_base=sha_base,
                    )

                forge.register_pr(_approved_pr(101, sha_c2, f"streams/{kn_stream}.yaml", approvals=1))
                forge.register_pr(_approved_pr(106, sha_c3_one, "installation.yaml", approvals=1))
                forge.register_pr(_approved_pr(102, sha_c3, "installation.yaml", approvals=2))
                forge.register_pr(_approved_pr(103, sha_closed, f"streams/{kn_stream}.yaml", approvals=0))

                p4_checks: list[CheckRecord] = []

                # PR #101 via live webhook -> workspace-controller -> POST /v1/gate (D21 Class 2, 1 approval -> OPEN!).
                w101, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 101}})
                st101_chk = forge.wait_for_status(sha=sha_c2, context="workspace/check", states=["success"], timeout_seconds=20.0)
                st101_gate = forge.wait_for_status(sha=sha_c2, context="workspace/gate", states=["success"], timeout_seconds=20.0)
                p4_checks.append(
                    CheckRecord(
                        "ws8a_webhook_pr101_class2_1_approval_open",
                        w101 in (200, 202)
                        and st101_chk is not None
                        and st101_gate is not None
                        and "risk class 2" in st101_gate.description,
                        f"wh={w101} check={st101_chk} gate={st101_gate}",
                    )
                )

                # PR #106 via live webhook -> D21 Class 3 (`installation.yaml`) with ONLY 1 approval -> CLOSED (`verletzt`)!
                # Proves D21 Class 3 is genuinely distinguished from Class 2 (same 1 approval opens Class 2, closes Class 3).
                w106, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 106}})
                st106_chk = forge.wait_for_status(sha=sha_c3_one, context="workspace/check", states=["success"], timeout_seconds=20.0)
                st106_gate = forge.wait_for_status(sha=sha_c3_one, context="workspace/gate", states=["failure"], timeout_seconds=20.0)
                p4_checks.append(
                    CheckRecord(
                        "ws8a_webhook_pr106_class3_1_approval_closed_verletzt",
                        w106 in (200, 202)
                        and st106_chk is not None
                        and st106_gate is not None
                        and "risk class 3" in st106_gate.description
                        and "two peer approvals" in st106_gate.description
                        and "decision sha256:" in st106_gate.description,
                        f"wh={w106} check={st106_chk} gate={st106_gate}",
                    )
                )

                # PR #102 via live webhook -> D21 Class 3 (`installation.yaml`) with 2 distinct peer approvals -> OPEN!
                w102, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 102}})
                st102_gate = forge.wait_for_status(sha=sha_c3, context="workspace/gate", states=["success"], timeout_seconds=20.0)
                p4_checks.append(
                    CheckRecord(
                        "ws8a_webhook_pr102_class3_2_approvals_open",
                        w102 in (200, 202)
                        and st102_gate is not None
                        and "risk class 3" in st102_gate.description,
                        f"wh={w102} gate={st102_gate}",
                    )
                )

                # PR #103 via live webhook -> check=success, 0 approvals -> closed verletzt with exact cause!
                w103, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 103}})
                st103_chk = forge.wait_for_status(sha=sha_closed, context="workspace/check", states=["success"], timeout_seconds=20.0)
                st103_gate = forge.wait_for_status(sha=sha_closed, context="workspace/gate", states=["failure"], timeout_seconds=20.0)
                p4_checks.append(
                    CheckRecord(
                        "ws8a_webhook_pr103_zero_approvals_closed_verletzt",
                        w103 in (200, 202)
                        and st103_chk is not None
                        and st103_gate is not None
                        and "at least one peer approval is required" in st103_gate.description
                        and "risk class 2" in st103_gate.description
                        and "decision sha256:" in st103_gate.description,
                        f"wh={w103} check={st103_chk} gate={st103_gate}",
                    )
                )

                # Direct SPIFFE mTLS POST /v1/gate verification proving exact Ed25519 signature,
                # parsed.key == canonical_request_key(controller_svid), D21 Class 2 vs Class 3 separation, and verletzt!
                now_ms = int(time.time() * 1000)
                direct_c2_req = {
                    "kind": "code",
                    "factory": cfg.factory_name,
                    "stream": kn_stream,
                    "task": f"betrieb/{kn_stream}",
                    "objects": [f"streams/{kn_stream}.yaml"],
                    "body": {
                        "repository": cfg.repo_slug,
                        "pull_request": 101,
                        "base_sha": sha_base,
                        "head_sha": sha_c2,
                    },
                    "time": now_ms,
                }
                c2_resp = kernel.request(
                    "POST",
                    "/v1/gate",
                    body=direct_c2_req,
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                c2_doc = c2_resp.body_json or {}
                c2_expected_key = canonical_gate_request_key(direct_c2_req, pki.controller_svid_id)
                c2_sig_ok = (
                    c2_resp.status == 200
                    and c2_doc.get("open") is True
                    and c2_doc.get("class") == 2
                    and c2_doc.get("key") == c2_expected_key
                    and verify_ed25519_digest_signature(kernel.node_public_hex, str(c2_doc.get("digest", "")), str(c2_doc.get("sig", "")))
                )
                p4_checks.append(
                    CheckRecord(
                        "gate_receipt_ed25519_sig_key_and_class2",
                        c2_sig_ok,
                        f"status={c2_resp.status} open={c2_doc.get('open')} class={c2_doc.get('class')} key_match={c2_doc.get('key') == c2_expected_key}",
                    )
                )

                direct_c3_closed_req = {
                    "kind": "code",
                    "factory": cfg.factory_name,
                    "stream": "kestrel-kn",
                    "task": "betrieb",
                    "objects": ["installation.yaml"],
                    "body": {
                        "repository": cfg.repo_slug,
                        "pull_request": 106,
                        "base_sha": sha_base,
                        "head_sha": sha_c3_one,
                    },
                    "time": now_ms + 1,
                }
                c3_closed_resp = kernel.request(
                    "POST",
                    "/v1/gate",
                    body=direct_c3_closed_req,
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                c3_closed_doc = c3_closed_resp.body_json or {}
                c3_closed_key = canonical_gate_request_key(direct_c3_closed_req, pki.controller_svid_id)
                c3_closed_violated = any(
                    r.get("rule") == "workspace-class3-two-approvals" and r.get("outcome") == "verletzt"
                    for r in (c3_closed_doc.get("results") or [])
                )
                c3_closed_ok = (
                    c3_closed_resp.status == 200
                    and c3_closed_doc.get("open") is False
                    and c3_closed_doc.get("class") == 3
                    and c3_closed_doc.get("key") == c3_closed_key
                    and c3_closed_violated
                    and verify_ed25519_digest_signature(
                        kernel.node_public_hex,
                        str(c3_closed_doc.get("digest", "")),
                        str(c3_closed_doc.get("sig", "")),
                    )
                )
                p4_checks.append(
                    CheckRecord(
                        "gate_receipt_d21_class3_1_approval_closed_verletzt",
                        c3_closed_ok,
                        f"status={c3_closed_resp.status} open={c3_closed_doc.get('open')} class={c3_closed_doc.get('class')} rule_verletzt={c3_closed_violated}",
                    )
                )

                direct_c3_req = {
                    "kind": "code",
                    "factory": cfg.factory_name,
                    "stream": "kestrel-kn",
                    "task": "betrieb",
                    "objects": ["installation.yaml"],
                    "body": {
                        "repository": cfg.repo_slug,
                        "pull_request": 102,
                        "base_sha": sha_base,
                        "head_sha": sha_c3,
                    },
                    "time": now_ms + 2,
                }
                c3_resp = kernel.request(
                    "POST",
                    "/v1/gate",
                    body=direct_c3_req,
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                c3_doc = c3_resp.body_json or {}
                c3_expected_key = canonical_gate_request_key(direct_c3_req, pki.controller_svid_id)
                c3_sig_ok = (
                    c3_resp.status == 200
                    and c3_doc.get("open") is True
                    and c3_doc.get("class") == 3
                    and c3_doc.get("key") == c3_expected_key
                    and verify_ed25519_digest_signature(kernel.node_public_hex, str(c3_doc.get("digest", "")), str(c3_doc.get("sig", "")))
                )
                p4_checks.append(
                    CheckRecord(
                        "gate_receipt_d21_class3_2_approvals_open_and_sig",
                        c3_sig_ok,
                        f"status={c3_resp.status} open={c3_doc.get('open')} class={c3_doc.get('class')} key_match={c3_doc.get('key') == c3_expected_key}",
                    )
                )

                # POST /v1/checkpoint: cryptographically verify the C2SP signed note (key hash + Ed25519 signature!).
                op_jwt = pki.sign_oidc_jwt(sub=OPERATOR_SUBJECT, roles=["operator"])
                cp_resp = kernel.request("POST", "/v1/checkpoint", body={}, bearer_token=op_jwt)
                cp_note = str((cp_resp.body_json or {}).get("note", ""))
                cp_sig_ok, cp_sig_detail = verify_c2sp_checkpoint_note(
                    cp_note,
                    f"{cfg.trust_domain}/journal",
                    kernel.node_public_hex,
                )
                p4_checks.append(
                    CheckRecord(
                        "kernel_checkpoint_c2sp_ed25519_verified",
                        cp_resp.status == 200 and cp_sig_ok,
                        f"status={cp_resp.status} {cp_sig_detail}",
                    )
                )

                # Sibling standalone Stream (`usesKernel: false`): transition to draining -> ZERO stream-quiesce calls!
                sb_label_res = vc.vkubectl(
                    "label",
                    "namespace",
                    f"stream-{sb_stream}",
                    f"{cfg.label_prefix}/lifecycle=draining",
                    "--overwrite",
                )
                time.sleep(6.0)
                sb_open = kernel.request(
                    "POST",
                    "/v1/stream-open",
                    body={"factory": cfg.factory_name, "stream": sb_stream},
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                sb_quiesced = (sb_open.body_json or {}).get("quiesced")
                p4_checks.append(
                    CheckRecord(
                        "sibling_standalone_stream_zero_kernel_quiesce",
                        sb_label_res.returncode == 0 and sb_open.status == 200 and sb_quiesced is False,
                        f"label_rc={sb_label_res.returncode} sibling={sb_stream} quiesced={sb_quiesced}",
                    )
                )

                phases.append(
                    PhaseResult(
                        phase_id="Phase-4",
                        title=KERNEL_PHASES[4][1],
                        status="PASS" if all(c.passed for c in p4_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=tuple(p4_checks),
                    )
                )

                # ------------------------------------------------------------------
                # Phase 5: Real Capability Run in kernel-node
                #          (begin, authorize allow & not-in-state, holds 4-eyes refusal
                #           + reviewer answer, unused readback)
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                cap_ver = capability_version_digest()
                starter_jwt = pki.sign_oidc_jwt(sub=STARTER_SUBJECT, roles=[CONSENT_ROLE], human=True)
                reviewer_jwt = pki.sign_oidc_jwt(sub=REVIEWER_SUBJECT, roles=[CONSENT_ROLE], human=True)

                begin_resp = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "run": "r-phase5-1",
                        "capability_version": cap_ver,
                        "input": {"case": "phase5"},
                    },
                    bearer_token=starter_jwt,
                )
                run_chain = str((begin_resp.body_json or {}).get("chain", ""))

                # Point 1 + N55d (`#173`): Real-run read-right positive & negative controls (`403 read-denied`):
                #   1) Positive controls: `kn_stream` workload SVID reads `project`/`fold`/`records` on its OWN run -> 200 OK;
                #      human reviewer with explicit read rows reads `project` and `mode` -> 200 OK.
                #   2) Cross-Stream negative controls (`N55d`): `kn_stream` SVID on sibling's REAL run, `unauth` SVID on
                #      primary REAL run, and `kn_stream` SVID on a nonexistent chain -> all 403 `read-denied`!
                #   3) Least-privilege negative controls (`N55d`): controller SPIFFE SVID (ZERO read rows!) AND an
                #      authenticated edge-token caller with ZERO read rows (`NO_READS_SUBJECT`) calling `project`,
                #      `fold`, `records` (on BOTH real `run_chain` and a nonexistent chain) and `mode` -> all 403 `read-denied`!
                own_project_resp = kernel.request(
                    "POST",
                    "/v1/project",
                    body={"chain": run_chain},
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )
                own_fold_resp = kernel.request(
                    "POST",
                    "/v1/fold",
                    body={"chain": run_chain},
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )
                own_records_resp = kernel.request(
                    "POST",
                    "/v1/records",
                    body={"chain": run_chain},
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )
                reviewer_project_resp = kernel.request(
                    "POST",
                    "/v1/project",
                    body={"chain": run_chain},
                    bearer_token=reviewer_jwt,
                )
                reviewer_mode_resp = kernel.request(
                    "POST",
                    "/v1/mode",
                    body={"factory": cfg.factory_name},
                    bearer_token=reviewer_jwt,
                )
                sibling_begin_resp = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": sb_stream,
                        "run": "r-phase5-sibling",
                        "capability_version": cap_ver,
                        "input": {"case": "phase5-sibling"},
                    },
                    bearer_token=starter_jwt,
                )
                sibling_run_chain = str((sibling_begin_resp.body_json or {}).get("chain", ""))
                nonexistent_chain = f"ausfuehrung/{cfg.factory_name}/{kn_stream}/{CAPABILITY_NAME}/nonexistent-read-probe"

                def _check_reads_denied(
                    probe_calls: Sequence[tuple[str, dict[str, Any], str]],
                    *,
                    client_cert: Path | None = None,
                    client_key: Path | None = None,
                    bearer_token: str | None = None,
                ) -> tuple[bool, str]:
                    failures: list[str] = []
                    for route, payload, tag in probe_calls:
                        r = kernel.request(
                            "POST",
                            route,
                            body=payload,
                            client_cert=client_cert,
                            client_key=client_key,
                            bearer_token=bearer_token,
                        )
                        refused = (r.body_json or {}).get("refused")
                        if r.status != 403 or refused != "read-denied":
                            failures.append(f"{tag}=>{r.status}:{refused or r.body_text[:60]}")
                    if failures:
                        return False, "unexpected: " + ", ".join(failures)
                    return True, f"all {len(probe_calls)}/{len(probe_calls)} read probes returned 403 read-denied"

                all_read_probes: tuple[tuple[str, dict[str, Any], str], ...] = (
                    ("/v1/project", {"chain": run_chain}, "project:real"),
                    ("/v1/project", {"chain": nonexistent_chain}, "project:missing"),
                    ("/v1/fold", {"chain": run_chain}, "fold:real"),
                    ("/v1/fold", {"chain": nonexistent_chain}, "fold:missing"),
                    ("/v1/records", {"chain": run_chain}, "records:real"),
                    ("/v1/records", {"chain": nonexistent_chain}, "records:missing"),
                    ("/v1/mode", {"factory": cfg.factory_name}, "mode:factory"),
                )
                sibling_read_probes: tuple[tuple[str, dict[str, Any], str], ...] = (
                    ("/v1/project", {"chain": sibling_run_chain}, "project:sibling"),
                    ("/v1/fold", {"chain": sibling_run_chain}, "fold:sibling"),
                    ("/v1/records", {"chain": sibling_run_chain}, "records:sibling"),
                )
                stream_missing_and_mode_probes: tuple[tuple[str, dict[str, Any], str], ...] = (
                    ("/v1/project", {"chain": nonexistent_chain}, "project:missing"),
                    ("/v1/fold", {"chain": nonexistent_chain}, "fold:missing"),
                    ("/v1/records", {"chain": nonexistent_chain}, "records:missing"),
                    ("/v1/mode", {"factory": cfg.factory_name}, "mode:factory"),
                )

                cross_sibling_ok, cross_sibling_detail = _check_reads_denied(
                    sibling_read_probes,
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )
                stream_missing_mode_ok, stream_missing_mode_detail = _check_reads_denied(
                    stream_missing_and_mode_probes,
                    client_cert=pki.stream_cert_path,
                    client_key=pki.stream_key_path,
                )
                unauth_stream_ok, unauth_stream_detail = _check_reads_denied(
                    all_read_probes,
                    client_cert=pki.unauth_cert_path,
                    client_key=pki.unauth_key_path,
                )
                ctrl_reads_denied_ok, ctrl_reads_denied_detail = _check_reads_denied(
                    all_read_probes,
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                no_reads_jwt = pki.sign_oidc_jwt(sub=NO_READS_SUBJECT, roles=[], human=True)
                unauth_reads_denied_ok, unauth_reads_denied_detail = _check_reads_denied(
                    all_read_probes,
                    bearer_token=no_reads_jwt,
                )
                if sibling_run_chain:
                    kernel.request(
                        "POST",
                        "/v1/stop",
                        body={"chain": sibling_run_chain, "reason": "e2e-phase5-cleanup"},
                        bearer_token=starter_jwt,
                    )

                # Wait for drive_forever to advance the run into `review` and open its consent hold.
                open_hold: dict[str, Any] | None = None
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline and run_chain:
                    holds_resp = kernel.request(
                        "POST",
                        "/v1/holds",
                        body={"factory": cfg.factory_name},
                        bearer_token=reviewer_jwt,
                    )
                    if holds_resp.status == 200:
                        for h in (holds_resp.body_json or {}).get("holds") or []:
                            if h.get("run") == run_chain:
                                open_hold = h
                                break
                    if open_hold is not None:
                        break
                    time.sleep(0.2)

                # Authorize allow (matching state `review`) & refuse (`not-in-state`).
                auth_allow = kernel.request(
                    "POST",
                    "/v1/authorize",
                    body={
                        "reference": {"chain": run_chain, "state": "review"},
                        "call": {
                            "action": TOOL_PROBE_ACTION,
                            "object_type": "",
                            "facts": {"class": 2},
                            "amount": 0,
                        },
                    },
                    client_cert=pki.gateway_cert_path,
                    client_key=pki.gateway_key_path,
                )
                auth_wrong_state = kernel.request(
                    "POST",
                    "/v1/authorize",
                    body={
                        "reference": {"chain": run_chain, "state": "done"},
                        "call": {
                            "action": TOOL_PROBE_ACTION,
                            "object_type": "",
                            "facts": {"class": 2},
                            "amount": 0,
                        },
                    },
                    client_cert=pki.gateway_cert_path,
                    client_key=pki.gateway_key_path,
                )

                # 4-eyes refusal: starter (even holding reviewer role) MUST be refused with `403 hold-denied`!
                four_eyes_status = 0
                four_eyes_refused = ""
                four_eyes_body = ""
                rev_answer_status = 0
                rev_answer_body = ""
                if open_hold is not None:
                    hold_chain = str(open_hold["hold"])
                    hold_rev = str(open_hold["revision"])
                    r_self = kernel.request(
                        "POST",
                        "/v1/answer",
                        body={
                            "hold": hold_chain,
                            "key": f"{hold_chain}/{STARTER_SUBJECT}",
                            "digest": subject_answer_digest(STARTER_SUBJECT),
                            "revision": hold_rev,
                            "choice": "verweigert",
                        },
                        bearer_token=starter_jwt,
                    )
                    four_eyes_status = r_self.status
                    four_eyes_refused = str((r_self.body_json or {}).get("refused", ""))
                    four_eyes_body = r_self.body_text[:120]

                    r_rev = kernel.request(
                        "POST",
                        "/v1/answer",
                        body={
                            "hold": hold_chain,
                            "key": f"{hold_chain}/{REVIEWER_SUBJECT}",
                            "digest": subject_answer_digest(REVIEWER_SUBJECT),
                            "revision": hold_rev,
                            "choice": "verweigert",
                        },
                        bearer_token=reviewer_jwt,
                    )
                    rev_answer_status = r_rev.status
                    rev_answer_body = r_rev.body_text[:120]

                # Wait for run to drain to end (`runs: []` in stream-open), then read `/v1/unused`.
                p5_drained = False
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    so = kernel.request(
                        "POST",
                        "/v1/stream-open",
                        body={"factory": cfg.factory_name, "stream": kn_stream},
                        client_cert=pki.controller_cert_path,
                        client_key=pki.controller_key_path,
                    )
                    if so.status == 200 and run_chain not in ((so.body_json or {}).get("runs") or []):
                        p5_drained = True
                        break
                    time.sleep(0.2)

                unused_resp = kernel.request(
                    "POST",
                    "/v1/unused",
                    body={"version": cap_ver, "runs": 1, "days": 1},
                    bearer_token=starter_jwt,
                )
                unused_doc = unused_resp.body_json or {}

                p5_checks = (
                    CheckRecord("capability_begin_200", begin_resp.status == 200 and bool(run_chain), f"status={begin_resp.status} chain={run_chain}"),
                    CheckRecord(
                        "k2_stream_svid_own_run_reads_200_positive_control",
                        own_project_resp.status == 200
                        and own_fold_resp.status == 200
                        and own_records_resp.status == 200
                        and reviewer_project_resp.status == 200
                        and reviewer_mode_resp.status == 200,
                        f"project={own_project_resp.status} fold={own_fold_resp.status} records={own_records_resp.status} reviewer_project={reviewer_project_resp.status} reviewer_mode={reviewer_mode_resp.status} chain={run_chain}",
                    ),
                    CheckRecord(
                        "k2_stream_svid_sibling_real_run_403_read_denied",
                        sibling_begin_resp.status == 200
                        and bool(sibling_run_chain)
                        and cross_sibling_ok
                        and stream_missing_mode_ok,
                        f"sibling_begin={sibling_begin_resp.status} sibling=({cross_sibling_detail}) missing_and_mode=({stream_missing_mode_detail})",
                    ),
                    CheckRecord(
                        "k2_unauth_stream_svid_primary_real_run_403_read_denied",
                        unauth_stream_ok,
                        unauth_stream_detail,
                    ),
                    CheckRecord(
                        "n55d_controller_zero_read_rows_403_read_denied",
                        ctrl_reads_denied_ok,
                        ctrl_reads_denied_detail,
                    ),
                    CheckRecord(
                        "n55d_unauth_caller_all_reads_403_read_denied",
                        unauth_reads_denied_ok,
                        unauth_reads_denied_detail,
                    ),
                    CheckRecord("capability_consent_hold_listed", open_hold is not None, f"hold={(open_hold or {}).get('hold')}"),
                    CheckRecord(
                        "authorize_allow_true",
                        auth_allow.status == 200 and (auth_allow.body_json or {}).get("allow") is True,
                        f"status={auth_allow.status} body={auth_allow.body_text[:140]}",
                    ),
                    CheckRecord(
                        "authorize_refuse_not_in_state",
                        auth_wrong_state.status == 200
                        and (auth_wrong_state.body_json or {}).get("allow") is False
                        and (auth_wrong_state.body_json or {}).get("reason") == "not-in-state",
                        f"status={auth_wrong_state.status} body={auth_wrong_state.body_text[:140]}",
                    ),
                    CheckRecord(
                        "holds_four_eyes_refusal_403_hold_denied",
                        four_eyes_status == 403 and four_eyes_refused == "hold-denied",
                        f"status={four_eyes_status} refused={four_eyes_refused} body={four_eyes_body}",
                    ),
                    CheckRecord(
                        "holds_reviewer_answer_200_and_run_completed",
                        rev_answer_status == 200 and p5_drained,
                        f"status={rev_answer_status} drained={p5_drained} body={rev_answer_body}",
                    ),
                    CheckRecord(
                        "unused_report_200",
                        unused_resp.status == 200 and isinstance(unused_doc.get("rows"), list) and unused_doc.get("runs", 0) >= 1,
                        f"status={unused_resp.status} runs={unused_doc.get('runs')} unused_rows={len(unused_doc.get('rows') or [])}",
                    ),
                )
                phases.append(
                    PhaseResult(
                        phase_id="Phase-5",
                        title=KERNEL_PHASES[5][1],
                        status="PASS" if all(c.passed for c in p5_checks) else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t0) // 1_000_000),
                        checks=p5_checks,
                    )
                )

                # ------------------------------------------------------------------
                # Phase 6: Synced pod + live WS8b K4 stream-open/quiesce/resume +
                #          sleep/cleanup/wake (U2)
                # ------------------------------------------------------------------
                t0 = time.monotonic_ns()
                p6_checks: list[CheckRecord] = []

                # Apply rendered charts/boundary CoreDNS Service so vCluster pod syncer resolves kube-dns.
                kn_dns_applied = _apply_boundary_coredns_service_for_sandbox(
                    vc, boundary_docs, namespace=cfg.namespace, release_name=release_name
                )
                # Write sentinel ConfigMap + schedule real synced workload pod inside kernel vCluster.
                kn_sentinel = {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "u2-kn-sentinel", "namespace": "default"},
                    "data": {"marker": f"kn-survived-{suffix}"},
                }
                vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(kn_sentinel, sort_keys=False))
                kn_wl_pod = _build_workload_pod_manifest(
                    name="kn-workload",
                    namespace="default",
                    image=probe_image,
                    labels={"app": "e2e-kn-wl", f"{cfg.label_prefix}/task": "c-kestrel-probe"},
                )
                wl_apply = vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(kn_wl_pod, sort_keys=False))
                synced_host_pod = ""
                deadline = time.monotonic() + 60.0
                while time.monotonic() < deadline:
                    hp_res = vc._kubectl(
                        "get",
                        "pods",
                        "-n",
                        cfg.namespace,
                        "-l",
                        f"vcluster.loft.sh/managed-by={release_name}",
                        "-o",
                        "json",
                    )
                    if hp_res.returncode == 0:
                        items = json.loads(hp_res.stdout).get("items") or []
                        if items:
                            synced_host_pod = str(items[0]["metadata"]["name"])
                            break
                    time.sleep(1.5)
                p6_checks.append(
                    CheckRecord(
                        "kernel_synced_workload_pod_in_host_ns",
                        kn_dns_applied and wl_apply.returncode == 0 and bool(synced_host_pod),
                        f"dns={kn_dns_applied} wl_rc={wl_apply.returncode} host_pod={synced_host_pod}",
                    )
                )

                # Open a live capability run `r-drain-1`, then transition `stream-<kn_stream>` to `draining`!
                drain_begin = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "run": "r-drain-1",
                        "capability_version": cap_ver,
                        "input": {"case": "phase6-drain"},
                    },
                    bearer_token=starter_jwt,
                )
                drain_chain = str((drain_begin.body_json or {}).get("chain", ""))

                # Wait for drain_chain consent hold to appear.
                drain_hold: dict[str, Any] | None = None
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline and drain_chain:
                    hr = kernel.request("POST", "/v1/holds", body={"factory": cfg.factory_name}, bearer_token=reviewer_jwt)
                    if hr.status == 200:
                        for h in (hr.body_json or {}).get("holds") or []:
                            if h.get("run") == drain_chain:
                                drain_hold = h
                                break
                    if drain_hold is not None:
                        break
                    time.sleep(0.2)

                # Relabel stream-<kn_stream> lifecycle=draining -> live WS8b reconciler calls POST /v1/stream-quiesce!
                vc.vkubectl("label", "namespace", f"stream-{kn_stream}", f"{cfg.label_prefix}/lifecycle=draining", "--overwrite")
                quiesced_with_run = False
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    so = kernel.request(
                        "POST",
                        "/v1/stream-open",
                        body={"factory": cfg.factory_name, "stream": kn_stream},
                        client_cert=pki.controller_cert_path,
                        client_key=pki.controller_key_path,
                    )
                    sdoc = so.body_json or {}
                    if so.status == 200 and sdoc.get("quiesced") is True and drain_chain in (sdoc.get("runs") or []):
                        quiesced_with_run = True
                        break
                    time.sleep(0.5)
                p6_checks.append(
                    CheckRecord(
                        "ws8b_quiesce_triggered_and_stream_open_reports_run",
                        quiesced_with_run,
                        f"chain={drain_chain} hold={(drain_hold or {}).get('hold')}",
                    )
                )

                # While quiesced, new POST /v1/begin MUST fail with 403 begin-stream-quiesced!
                blocked_begin = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "run": "r-drain-blocked",
                        "capability_version": cap_ver,
                        "input": {"case": "blocked"},
                    },
                    bearer_token=starter_jwt,
                )
                p6_checks.append(
                    CheckRecord(
                        "quiesced_stream_refuses_begin_403",
                        blocked_begin.status == 403 and (blocked_begin.body_json or {}).get("refused") == "begin-stream-quiesced",
                        f"status={blocked_begin.status} body={blocked_begin.body_text[:120]}",
                    )
                )

                # Register PR #104 (`draining -> sleeping` on kn_stream): while run is open, LivePreGateHook MUST REFUSE (K4)!
                sha_draining = "d1" * 20
                sha_sleeping = "d2" * 20
                base_drain = dict(base_decl)
                base_drain[f"streams/{kn_stream}.yaml"] = yaml.safe_dump(
                    build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="draining", uses_kernel=True),
                    sort_keys=False,
                )
                head_sleep = dict(base_decl)
                head_sleep[f"streams/{kn_stream}.yaml"] = yaml.safe_dump(
                    build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="sleeping", uses_kernel=True),
                    sort_keys=False,
                )
                forge.register_commit_tree(sha_draining, base_drain)
                forge.register_commit_tree(sha_sleeping, head_sleep)
                pr104 = MockPullRequest(
                    number=104,
                    base_ref="main",
                    base_sha=sha_draining,
                    head_sha=sha_sleeping,
                    author="e2e-author",
                    reviews=[
                        {
                            "id": 204,
                            "user": {"login": "e2e-peer-reviewer"},
                            "state": "APPROVED",
                            "commit_id": sha_sleeping,
                            "dismissed": False,
                            "official": True,
                            "stale": False,
                        }
                    ],
                    commits=[{"sha": sha_sleeping, "commit": {"verification": {"verified": True}}}],
                    files=[{"filename": f"streams/{kn_stream}.yaml"}],
                    extra_statuses=[{"context": "ci", "status": "success"}],
                    merge_base=sha_draining,
                )
                forge.register_pr(pr104)

                w104_refuse, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 104}})
                st104_fail = forge.wait_for_status(sha=sha_sleeping, context="workspace/gate", states=["failure"], timeout_seconds=20.0)
                p6_checks.append(
                    CheckRecord(
                        "k4_live_pre_gate_hook_refuses_sleep_while_run_open",
                        w104_refuse in (200, 202) and st104_fail is not None and "quiesce" in st104_fail.description.lower(),
                        f"wh={w104_refuse} gate={st104_fail}",
                    )
                )

                # Answer drain_hold -> run completes -> stream-open returns empty runs/holds/timers -> resend PR #104 -> ADMITS!
                if drain_hold is not None:
                    kernel.request(
                        "POST",
                        "/v1/answer",
                        body={
                            "hold": str(drain_hold["hold"]),
                            "key": f"{drain_hold['hold']}/{REVIEWER_SUBJECT}",
                            "digest": subject_answer_digest(REVIEWER_SUBJECT),
                            "revision": str(drain_hold["revision"]),
                            "choice": "verweigert",
                        },
                        bearer_token=reviewer_jwt,
                    )
                drained_empty = False
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    so = kernel.request(
                        "POST",
                        "/v1/stream-open",
                        body={"factory": cfg.factory_name, "stream": kn_stream},
                        client_cert=pki.controller_cert_path,
                        client_key=pki.controller_key_path,
                    )
                    sdoc = so.body_json or {}
                    if (
                        so.status == 200
                        and sdoc.get("quiesced") is True
                        and not (sdoc.get("runs") or [])
                        and not (sdoc.get("holds") or [])
                        and not (sdoc.get("timers") or [])
                    ):
                        drained_empty = True
                        break
                    time.sleep(0.25)

                w104_admit, _ = _http_post_webhook(webhook_port, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 104}})
                st104_ok = forge.wait_for_status(sha=sha_sleeping, context="workspace/gate", states=["success"], timeout_seconds=20.0)
                p6_checks.append(
                    CheckRecord(
                        "k4_live_pre_gate_hook_admits_sleep_once_drained",
                        drained_empty and w104_admit in (200, 202) and st104_ok is not None,
                        f"drained={drained_empty} gate={st104_ok}",
                    )
                )

                # Sleep in host view: verify synced pod existed BEFORE sleep, check scale & label return codes,
                # then verify WS5 removes delivery Secret & WS7 cleans synced pod while PVC survives!
                kn_pod_existed_before = (
                    vc.vkubectl("get", "pod", f"workload-x-default-x-{release_name}", "-n", f"stream-{kn_stream}", "-o", "name").returncode == 0
                )
                kn_scale_res = vc.vkubectl("scale", f"statefulset/{release_name}", "-n", f"stream-{kn_stream}", "--replicas=0")
                kn_label_res = vc.vkubectl("label", "namespace", f"stream-{kn_stream}", f"{cfg.label_prefix}/lifecycle=sleeping", "--overwrite")
                ws5_removed = False
                ws7_cleaned = False
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline:
                    if not ws5_removed:
                        sr = vc.vkubectl("get", "secret", f"workspace-cluster-{kn_stream}", "-n", cfg.delivery_namespace, "--ignore-not-found", "-o", "name")
                        if sr.returncode == 0 and not sr.stdout.strip():
                            ws5_removed = True
                    if not ws7_cleaned:
                        pr = vc.vkubectl("get", "pod", f"workload-x-default-x-{release_name}", "-n", f"stream-{kn_stream}", "--ignore-not-found", "-o", "name")
                        if pr.returncode == 0 and not pr.stdout.strip():
                            ws7_cleaned = True
                    if ws5_removed and ws7_cleaned:
                        break
                    time.sleep(1.0)
                pvc_intact_v = vc.vkubectl("get", "pvc", f"data-{release_name}-0", "-n", f"stream-{kn_stream}", "-o", "name").returncode == 0
                p6_checks.append(
                    CheckRecord(
                        "kernel_sleep_ws5_removed_ws7_cleaned_pvc_intact",
                        kn_pod_existed_before
                        and kn_scale_res.returncode == 0
                        and kn_label_res.returncode == 0
                        and ws5_removed
                        and ws7_cleaned
                        and pvc_intact_v,
                        f"existed_before={kn_pod_existed_before} scale_rc={kn_scale_res.returncode} label_rc={kn_label_res.returncode} ws5_removed={ws5_removed} ws7_cleaned={ws7_cleaned} pvc_intact={pvc_intact_v}",
                    )
                )

                # Transition namespace back to active -> live WS8b reconciler calls POST /v1/stream-resume -> new begin passes!
                kn_resume_label_res = vc.vkubectl("label", "namespace", f"stream-{kn_stream}", f"{cfg.label_prefix}/lifecycle=active", "--overwrite")
                resumed_ok = False
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    so = kernel.request(
                        "POST",
                        "/v1/stream-open",
                        body={"factory": cfg.factory_name, "stream": kn_stream},
                        client_cert=pki.controller_cert_path,
                        client_key=pki.controller_key_path,
                    )
                    if so.status == 200 and (so.body_json or {}).get("quiesced") is False:
                        resumed_ok = True
                        break
                    time.sleep(0.5)
                resumed_begin = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "run": "r-after-resume",
                        "capability_version": cap_ver,
                        "input": {"case": "resumed"},
                    },
                    bearer_token=starter_jwt,
                )
                resumed_chain = str((resumed_begin.body_json or {}).get("chain", ""))
                if resumed_chain:
                    kernel.request("POST", "/v1/stop", body={"chain": resumed_chain, "reason": "e2e-cleanup"}, bearer_token=starter_jwt)
                p6_checks.append(
                    CheckRecord(
                        "ws8b_stream_resume_and_new_begin_200",
                        kn_resume_label_res.returncode == 0 and resumed_ok and resumed_begin.status == 200,
                        f"label_rc={kn_resume_label_res.returncode} resumed={resumed_ok} begin_status={resumed_begin.status}",
                    )
                )

                # WS8b Hold case: a Stream with an open Hold is quiesced and resumed; the Hold survives and is answerable.
                def _stream_open() -> dict[str, Any]:
                    so = kernel.request(
                        "POST",
                        "/v1/stream-open",
                        body={"factory": cfg.factory_name, "stream": kn_stream},
                        client_cert=pki.controller_cert_path,
                        client_key=pki.controller_key_path,
                    )
                    return (so.body_json or {}) if so.status == 200 else {}

                def _open_hold(chain: str) -> dict[str, Any] | None:
                    hr = kernel.request("POST", "/v1/holds", body={"factory": cfg.factory_name}, bearer_token=reviewer_jwt)
                    return next((h for h in (hr.body_json or {}).get("holds") or [] if h.get("run") == chain), None) if hr.status == 200 else None

                def _wait(pred: Callable[[], Any], seconds: float) -> Any:
                    end = time.monotonic() + seconds
                    while time.monotonic() < end:
                        got = pred()
                        if got:
                            return got
                        time.sleep(0.5)
                    return None

                hold_begin = kernel.request(
                    "POST",
                    "/v1/begin",
                    body={
                        "factory": cfg.factory_name,
                        "stream": kn_stream,
                        "run": "r-hold-1",
                        "capability_version": cap_ver,
                        "input": {"case": "phase6-hold"},
                    },
                    bearer_token=starter_jwt,
                )
                hold_chain = str((hold_begin.body_json or {}).get("chain", ""))
                held = _wait(lambda: hold_chain and _open_hold(hold_chain), 10.0)
                held_id = str((held or {}).get("hold", ""))
                hq_label = vc.vkubectl("label", "namespace", f"stream-{kn_stream}", f"{cfg.label_prefix}/lifecycle=draining", "--overwrite")
                quiesced_doc = _wait(
                    lambda: (d := _stream_open()).get("quiesced") is True and held_id in {h.get("hold") for h in d.get("holds") or []} and d,
                    25.0,
                )
                p6_checks.append(
                    CheckRecord(
                        "ws8b_open_hold_reported_while_quiesced",
                        hold_begin.status == 200 and bool(held_id) and hq_label.returncode == 0 and quiesced_doc is not None,
                        f"begin={hold_begin.status} hold={held_id} label_rc={hq_label.returncode} open={quiesced_doc}",
                    )
                )
                hr_label = vc.vkubectl("label", "namespace", f"stream-{kn_stream}", f"{cfg.label_prefix}/lifecycle=active", "--overwrite")
                hold_resumed = _wait(lambda: _stream_open().get("quiesced") is False, 25.0)
                held_after = _open_hold(hold_chain) if hold_chain else None
                p6_checks.append(
                    CheckRecord(
                        "ws8b_open_hold_survives_resume",
                        hr_label.returncode == 0 and bool(hold_resumed) and held_after is not None and str(held_after.get("hold")) == held_id,
                        f"label_rc={hr_label.returncode} resumed={bool(hold_resumed)} hold_after={held_after} "
                        f"revision_unchanged={(held_after or {}).get('revision') == (held or {}).get('revision')}",
                    )
                )
                hold_answer_status = 0
                if held_after is not None:
                    hold_answer_status = kernel.request(
                        "POST",
                        "/v1/answer",
                        body={
                            "hold": held_id,
                            "key": f"{held_id}/{REVIEWER_SUBJECT}",
                            "digest": subject_answer_digest(REVIEWER_SUBJECT),
                            "revision": str(held_after["revision"]),
                            "choice": "verweigert",
                        },
                        bearer_token=reviewer_jwt,
                    ).status
                hold_run_ended = _wait(
                    lambda: (d := _stream_open())
                    and hold_chain not in (d.get("runs") or [])
                    and held_id not in {h.get("hold") for h in d.get("holds") or []},
                    15.0,
                )
                p6_checks.append(
                    CheckRecord(
                        "ws8b_hold_answered_after_resume_and_run_ends",
                        hold_answer_status == 200 and bool(hold_run_ended),
                        f"answer={hold_answer_status} run_ended={bool(hold_run_ended)}",
                    )
                )

                p6_part1_ms = int((time.monotonic_ns() - t0) // 1_000_000)

                # ------------------------------------------------------------------
                # Phase 7: Live WS8c Metering -> real POST /v1/usage-append +
                #          operator POST /v1/budgets + controller-restart backfill
                #          replay + signerless replay + kernel outage fail-closed
                # ------------------------------------------------------------------
                t_p7 = time.monotonic_ns()
                p7_checks: list[CheckRecord] = []

                standing_task = f"betrieb/{kn_stream}"

                # Least privilege (Point 8): controller SPIFFE cert MUST NOT hold `budgets` -> 403 budgets-denied!
                ctrl_bud_refused = kernel.request(
                    "POST",
                    "/v1/budgets",
                    body={"factory": cfg.factory_name, "stream": kn_stream, "task": standing_task},
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                p7_checks.append(
                    CheckRecord(
                        "ws8c_controller_least_privilege_403_budgets_denied",
                        ctrl_bud_refused.status == 403
                        and (ctrl_bud_refused.body_json or {}).get("refused") == "budgets-denied",
                        f"status={ctrl_bud_refused.status} body={ctrl_bud_refused.body_text[:120]}",
                    )
                )

                # Read booked host usage via separate OPERATOR_SUBJECT JWT (`POST /v1/budgets`) and assert EXACT == 3600 / 100!
                booked_balance: dict[str, str] = {}
                deadline = time.monotonic() + 25.0
                while time.monotonic() < deadline:
                    bud = kernel.request(
                        "POST",
                        "/v1/budgets",
                        body={"factory": cfg.factory_name, "stream": kn_stream, "task": standing_task},
                        bearer_token=op_jwt,
                    )
                    if bud.status == 200:
                        bal = (bud.body_json or {}).get("balance") or {}
                        if int(bal.get("host_cpu", "0")) == 3600 and int(bal.get("host_mem", "0")) == 100:
                            booked_balance = bal
                            break
                    time.sleep(0.5)
                prom_queries_run1 = len(prom.query_log())
                p7_checks.append(
                    CheckRecord(
                        "ws8c_live_usage_append_and_operator_budgets_exact",
                        booked_balance.get("host_cpu") == "3600"
                        and booked_balance.get("host_mem") == "100"
                        and not any(k in booked_balance for k in ("price", "cost", "currency", "eur", "usd")),
                        f"task={standing_task} key={prev_hour_key} prom_queries={prom_queries_run1} balance={booked_balance}",
                    )
                )

                # Controller-driven restart backfill idempotent replay (Point 7):
                # Stop Controller #1 cleanly and boot Controller #2 with BACKFILL_HOURS=2 against the SAME
                # pinned UTC hour in MockPrometheusServer + SAME kernel-node; prove Controller #2 re-queries
                # Prometheus and replays POST /v1/usage-append under `prev_hour_key` while balance stays EXACTLY 3600/100!
                ctrl1_rc = _stop_process(ctrl_proc)
                ctrl_proc = None
                if ctrl_stderr is not None:
                    ctrl_stderr.close()
                    ctrl_stderr = None

                probe_port2 = _find_free_port()
                webhook_port2 = _find_free_port()
                ctrl2_env = dict(ctrl_env)
                ctrl2_env.update(
                    {
                        "WORKSPACE_CONTROLLER_LEASE_NAME": f"ws-e2e-kn-bf-{suffix}",
                        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY": f"kn-ctrl-bf-{suffix}",
                        "WORKSPACE_CONTROLLER_PROBE_ADDR": f"127.0.0.1:{probe_port2}",
                        "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR": f"127.0.0.1:{webhook_port2}",
                    }
                )
                ctrl_stderr_path2 = tmp / "kn-controller-restart.stderr"
                ctrl_stderr = ctrl_stderr_path2.open("wb")
                ctrl_proc = subprocess.Popen(
                    [str(controller_bin), "serve"],
                    env=ctrl2_env,
                    stdout=subprocess.DEVNULL,
                    stderr=ctrl_stderr,
                )
                rz2_ok, _, _ = _wait_http_200(probe_port2, "/readyz", 20.0)
                replay_queried = False
                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    if len(prom.query_log()) >= prom_queries_run1 + 3:
                        replay_queried = True
                        break
                    time.sleep(0.3)
                time.sleep(1.5)
                bud_after_bf = kernel.request(
                    "POST",
                    "/v1/budgets",
                    body={"factory": cfg.factory_name, "stream": kn_stream, "task": standing_task},
                    bearer_token=op_jwt,
                )
                bal_after = (bud_after_bf.body_json or {}).get("balance") or {}
                p7_checks.append(
                    CheckRecord(
                        "ws8c_controller_restart_backfill_idempotent_replay",
                        ctrl1_rc == 0
                        and rz2_ok
                        and replay_queried
                        and bud_after_bf.status == 200
                        and bal_after.get("host_cpu") == "3600"
                        and bal_after.get("host_mem") == "100",
                        f"ctrl1_rc={ctrl1_rc} ready2={rz2_ok} queries={prom_queries_run1}->{len(prom.query_log())} key={prev_hour_key} balance={bal_after}",
                    )
                )

                # Stop key-stand-in -> prove idempotent POST /v1/gate replay still returns 200 identical receipt!
                kernel.stop_key_stand_in()
                c2_replay = kernel.request(
                    "POST",
                    "/v1/gate",
                    body=direct_c2_req,
                    client_cert=pki.controller_cert_path,
                    client_key=pki.controller_key_path,
                )
                p7_checks.append(
                    CheckRecord(
                        "gate_idempotent_replay_without_key_stand_in",
                        c2_replay.status == 200 and c2_replay.body_json == c2_resp.body_json,
                        f"status={c2_replay.status} identical={c2_replay.body_json == c2_resp.body_json}",
                    )
                )

                # Stop kernel-node -> send PR #105 webhook to live Controller #2 -> fail closed with exact cause!
                kn_rc = kernel.stop_kernel_node()
                sha_outage = "e5" * 20
                head_outage = dict(base_decl)
                head_outage[f"streams/{kn_stream}.yaml"] = yaml.safe_dump(
                    build_synthetic_stream_doc(stream_name=kn_stream, lifecycle="active", size="medium", uses_kernel=True),
                    sort_keys=False,
                )
                forge.register_commit_tree(sha_outage, head_outage)
                forge.register_pr(_approved_pr(105, sha_outage, f"streams/{kn_stream}.yaml", approved=True))
                w105, _ = _http_post_webhook(webhook_port2, "/webhooks/git", hmac_secret, {"action": "synchronize", "pull_request": {"number": 105}})
                st105_err = forge.wait_for_status(sha=sha_outage, context="workspace/gate", states=["error"], timeout_seconds=20.0)
                p7_checks.append(
                    CheckRecord(
                        "ws8a_fail_closed_on_kernel_outage",
                        w105 in (200, 202)
                        and st105_err is not None
                        and st105_err.state == "error"
                        and "kernel-gate-transport" in st105_err.description
                        and kn_rc == 0,
                        f"kernel_sigterm_rc={kn_rc} wh={w105} gate_err={st105_err}",
                    )
                )
                p7_elapsed_ms = int((time.monotonic_ns() - t_p7) // 1_000_000)

                # Stop workspace-controller cleanly, then execute real host vCluster sleep (`replicas: 0`) + PVC + wake (`U2`)!
                t_p6_part2 = time.monotonic_ns()
                ctrl_rc = _stop_process(ctrl_proc)
                ctrl_proc = None
                p6_checks.append(CheckRecord("kernel_controller_sigterm_clean_exit", ctrl_rc == 0, f"rc={ctrl_rc}"))

                vc.stop_port_forward()
                vc.scale_replicas(0)
                vc.wait_cp_stopped(90)
                if synced_host_pod:
                    vc._kubectl("delete", "pod", synced_host_pod, "-n", cfg.namespace, "--grace-period=5", "--ignore-not-found", "--wait=true", timeout=60)
                pvc_sleep_ok = vc._kubectl("get", "pvc", f"data-{release_name}-0", "-n", cfg.namespace, "-o", "name").returncode == 0
                t_wake = time.monotonic_ns()
                vc.scale_replicas(1)
                vc.wait_cp_ready(cfg.timeout_seconds)
                vc.start_port_forward()
                cm_after = vc.vkubectl("get", "configmap", "u2-kn-sentinel", "-n", "default", "-o", "json")
                survived = ""
                if cm_after.returncode == 0:
                    survived = str((json.loads(cm_after.stdout).get("data") or {}).get("marker", ""))
                wake_ms = int((time.monotonic_ns() - t_wake) // 1_000_000)
                p6_checks.append(
                    CheckRecord(
                        "kernel_real_vcluster_sleep_wake_u2_intact",
                        pvc_sleep_ok and survived == f"kn-survived-{suffix}",
                        f"pvc_during_sleep={pvc_sleep_ok} wake_ms={wake_ms} marker={survived}",
                        wake_ms,
                    )
                )
                p6_part2_ms = int((time.monotonic_ns() - t_p6_part2) // 1_000_000)

                phases.append(
                    PhaseResult(
                        phase_id="Phase-6",
                        title=KERNEL_PHASES[6][1],
                        status="PASS" if all(c.passed for c in p6_checks) else "FAIL",
                        elapsed_ms=p6_part1_ms + p6_part2_ms,
                        checks=tuple(p6_checks),
                    )
                )
                phases.append(
                    PhaseResult(
                        phase_id="Phase-7",
                        title=KERNEL_PHASES[7][1],
                        status="PASS" if all(c.passed for c in p7_checks) else "FAIL",
                        elapsed_ms=p7_elapsed_ms,
                        checks=tuple(p7_checks),
                    )
                )

                # Phase F: WS8a against a real Forgejo container (skipped without a container runtime).
                assert vc.local_kubeconfig_path is not None
                phases.append(
                    self._run_real_forgejo_phase(
                        tmp=tmp,
                        suffix=suffix,
                        pki=pki,
                        ctrl_env=ctrl_env,
                        kubeconfig=vc.local_kubeconfig_path,
                        controller_bin=controller_bin,
                        kernel_node_bin=kernel_node_bin,
                        key_stand_in_bin=key_stand_in_bin,
                        base_decl=base_decl,
                        kn_stream=kn_stream,
                        changed=head_c2,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                phases.append(
                    PhaseResult(
                        phase_id="Phase-ERR",
                        title="Kernel-integrated unexpected runtime error",
                        status="FAIL",
                        elapsed_ms=0,
                        detail=f"{type(exc).__name__}: {exc}",
                    )
                )
            finally:
                _stop_process(ctrl_proc)
                if ctrl_stderr is not None:
                    ctrl_stderr.close()
                if kernel is not None:
                    kernel.stop_all()
                if forge is not None:
                    forge.stop()
                if prom is not None:
                    prom.stop()
                t_td = time.monotonic_ns()
                if vc is not None:
                    vc.delete_and_cleanup(baseline_res)
                final_res, final_errs = snapshot_namespace_resources(cfg.namespace, kube_context=cfg.kube_context)
                final_procs, final_proc_errs = snapshot_processes()
                teardown_diff = compute_teardown_diff(
                    baseline_res,
                    final_res,
                    baseline_procs,
                    final_procs,
                    scan_errors=list(final_errs) + list(final_proc_errs),
                )
                phases.append(
                    PhaseResult(
                        phase_id="Phase-8",
                        title=KERNEL_PHASES[8][1],
                        status="PASS" if teardown_diff.ok else "FAIL",
                        elapsed_ms=int((time.monotonic_ns() - t_td) // 1_000_000),
                        checks=(
                            CheckRecord(
                                "kernel_zero_leak_resources",
                                len(teardown_diff.leaked_resources) == 0 and len(final_errs) == 0,
                                f"leaked={teardown_diff.leaked_resources} errs={final_errs}",
                            ),
                            CheckRecord(
                                "kernel_zero_leak_processes",
                                len(teardown_diff.leaked_processes) == 0 and len(final_proc_errs) == 0,
                                f"leaked={[p.comm for p in teardown_diff.leaked_processes]} errs={final_proc_errs}",
                            ),
                        ),
                    )
                )

        ok_all = all(p.status in ("PASS", "SKIPPED") for p in phases) and (teardown_diff is not None and teardown_diff.ok)
        skipped = any(p.status == "SKIPPED" for p in phases)
        return TrackReport(
            track_id="kernel-integrated",
            title="Kernel-Integrated Workspace (native nexus_v2 SPIFFE mTLS)",
            # A skipped phase is its own result, never a pass.
            status=("SKIPPED" if skipped else "PASS") if ok_all else "FAIL",
            elapsed_ms=int((time.monotonic_ns() - t_track) // 1_000_000),
            phases=tuple(phases),
            teardown=teardown_diff,
            metadata={
                "stream": kn_stream,
                "sibling": sb_stream,
                "zeroShim": zero_shim_derived,
                "capability": CAPABILITY_NAME,
                "kernelPin": pin_measurement.to_dict(),
            },
        )
