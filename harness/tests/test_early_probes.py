# Feature: WS2b
"""Comprehensive unit, planted-fault negative, CLI safety, and mock executor tests for WS2b early probes."""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
from typing import Any, Callable, Mapping, Sequence
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.probes.early import (  # noqa: E402
    ARGOCD_CASCADING_FINALIZER,
    CommandResult,
    DevHostExecutor,
    EARLY_PROBE_SPECS,
    EARLY_PROBE_SPEC_BY_ID,
    HostClass,
    HostRequirement,
    HttpResponse,
    NamespaceSandboxExecutor,
    ProbeProfile,
    ProbeResult,
    ProbeScope,
    SANDBOX_FEASIBLE_FACT_IDS,
    U1Observation,
    U2Observation,
    U3Observation,
    U4Observation,
    U5Observation,
    U6Observation,
    U7Observation,
    U8Observation,
    U9Observation,
    U10Observation,
    U11Observation,
    U19Observation,
    U20Observation,
    U22Observation,
    U23Observation,
    U24Observation,
    VCLUSTER_MARKER_LABEL,
    VCLUSTER_NAMESPACE_LABEL,
    WS2B_OWNED_FACT_IDS,
    audit_pod_restricted_pss,
    check_oss_compliance,
    evaluate_observations_mapping,
    evaluate_u1,
    evaluate_u2,
    evaluate_u3,
    evaluate_u4,
    evaluate_u5,
    evaluate_u6,
    evaluate_u7,
    evaluate_u8,
    evaluate_u9,
    evaluate_u10,
    evaluate_u11,
    evaluate_u19,
    evaluate_u20,
    evaluate_u22,
    evaluate_u23,
    evaluate_u24,
    is_sandbox_object_owned_by_run,
    load_ring_defaults,
    render_sandbox_boundary_coredns,
    render_sandbox_vcluster_values,
    run_u21_optional_hook,
    validate_sandbox_namespace,
)
from harness.probes.early import cli as early_cli  # noqa: E402
from harness.probes.early.cli import DevHostConfirmationError, execute_early_probes  # noqa: E402
from harness.runner.lease import InMemoryLeaseBackend  # noqa: E402
from harness.runner.report import PreflightSummary, validate_report  # noqa: E402
from harness.runner.teardown import ClusterResource, LeakedObject, TeardownAuditResult  # noqa: E402

NORDWERK_INST = REPO_ROOT / "fixtures" / "nordwerk" / "installation.yaml"


def _make_fake_jwt(claims: dict[str, Any]) -> str:
    hdr_b64 = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "kid": "k1"}).encode()).decode().rstrip("=")
    pay_b64 = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    sig_b64 = base64.urlsafe_b64encode(b"synthetic-test-signature").decode().rstrip("=")
    return f"{hdr_b64}.{pay_b64}.{sig_b64}"


def _make_kubeconfig_yaml(server: str, *, include_ca: bool = True) -> str:
    cluster: dict[str, Any] = {"server": server}
    if include_ca:
        cluster["certificate-authority-data"] = base64.b64encode(b"SYNTHETIC-CA-PEM").decode()
    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": "vc", "cluster": cluster}],
        "users": [{"name": "vc", "user": {"token": "synthetic-token"}}],
        "contexts": [{"name": "vc", "context": {"cluster": "vc", "user": "vc"}}],
        "current-context": "vc",
    }
    return yaml.safe_dump(doc, sort_keys=False)


def _passing_restricted_pod(
    *,
    name: str = "vc-alpha-0",
    labels: dict[str, str] | None = None,
    annotations: dict[str, str] | None = None,
    images: tuple[str, ...] | None = None,
    init_images: tuple[str, ...] = (),
    node_selector: dict[str, str] | None = None,
    tolerations: list[dict[str, Any]] | None = None,
    runtime_class: str | None = None,
    priority_class: str | None = None,
) -> dict[str, Any]:
    ring = load_ring_defaults()["defaultRing"]["images"]
    img_list = images or (str(ring["vcluster"]["ref"]),)
    sec_ctx = {
        "allowPrivilegeEscalation": False,
        "runAsNonRoot": True,
        "runAsUser": 12345,
        "runAsGroup": 12345,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    spec: dict[str, Any] = {
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 12345,
            "runAsGroup": 12345,
            "fsGroup": 12345,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "initContainers": [{"name": f"init-{i}", "image": img, "securityContext": copy.deepcopy(sec_ctx)} for i, img in enumerate(init_images)],
        "containers": [{"name": f"c-{i}", "image": img, "securityContext": copy.deepcopy(sec_ctx)} for i, img in enumerate(img_list)],
        "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data-vc-alpha-0"}}],
    }
    if node_selector is not None:
        spec["nodeSelector"] = dict(node_selector)
    if tolerations is not None:
        spec["tolerations"] = list(tolerations)
    if runtime_class is not None:
        spec["runtimeClassName"] = runtime_class
    if priority_class is not None:
        spec["priorityClassName"] = priority_class
    meta: dict[str, Any] = {"name": name, "labels": dict(labels or {})}
    if annotations:
        meta["annotations"] = dict(annotations)
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}


def _all_passing_observations() -> dict[str, Any]:
    ring_defaults = load_ring_defaults()
    imgs = ring_defaults["defaultRing"]["images"]
    vc_ref = str(imgs["vcluster"]["ref"])
    k8s_ref = str(imgs["kubernetes"]["ref"])
    coredns_ref = str(imgs["coredns"]["ref"])
    values = copy.deepcopy(ring_defaults["vclusterValuesDefaults"])
    cp_pod = _passing_restricted_pod(
        name="vc-alpha-0",
        labels={"app": "vcluster", "release": "vc-alpha"},
        images=(vc_ref,),
        init_images=(k8s_ref,),
    )
    coredns_pod = _passing_restricted_pod(
        name="coredns-0",
        labels={"app.kubernetes.io/name": "coredns"},
        images=(coredns_ref,),
        node_selector={"ws.example.org/pool": "control-plane"},
    )
    synced_pod = _passing_restricted_pod(
        name="work-x-default-x-vc-alpha",
        labels={VCLUSTER_MARKER_LABEL: "vc-alpha", VCLUSTER_NAMESPACE_LABEL: "default"},
        node_selector={"ws.example.org/pool": "alpha"},
        tolerations=[{"key": "ws.example.org/pool", "operator": "Equal", "value": "alpha", "effect": "NoSchedule"}],
        runtime_class="kata",
        priority_class="workspace-workload",
    )
    expected_server = "https://vc-alpha.stream-alpha.svc:443"
    expected_issuer = "https://sa.alpha.streams.example.org"
    sa_jwt = _make_fake_jwt({"iss": expected_issuer, "sub": "system:serviceaccount:default:worker", "aud": ["https://id.example.org/realms/demo"]})

    return {
        "U1": U1Observation(
            vcluster_version=str(ring_defaults["vclusterChart"]["version"]),
            values=values,
            control_plane_pod=cp_pod,
            ready=True,
            boot_elapsed_ms=14200,
            logs="INFO syncer started successfully",
            expected_images={"vcluster": vc_ref, "kubernetes": k8s_ref},
            stream_name="alpha",
        ),
        "U2": U2Observation(
            scale_down_accepted=True,
            sleeping_replicas_spec=0,
            sleeping_ready_pods=0,
            sleep_elapsed_ms=3100,
            scale_up_accepted=True,
            woken_ready_pods=1,
            virtual_api_reachable_after_wake=True,
            wake_elapsed_ms=9400,
            pvc_preserved=True,
            state_survived_wake=True,
            stream_name="alpha",
        ),
        "U3": U3Observation(
            release_name="vc-alpha",
            synced_pod=synced_pod,
            expected_virtual_namespace="default",
            layer_owned_pods=(cp_pod, coredns_pod),
            tampered_virtual_pod_host_labels={VCLUSTER_MARKER_LABEL: "vc-alpha", VCLUSTER_NAMESPACE_LABEL: "default"},
            spoof_attempt_virtual_namespace="default",
            stream_name="alpha",
        ),
        "U4": U4Observation(
            http_status=200,
            accept_header_sent="application/jwk-set+json, application/json;q=0.9",
            jwks_payload={"keys": [{"kty": "RSA", "kid": "sa-key-1", "use": "sig", "alg": "RS256", "n": "abc123", "e": "AQAB"}]},
            read_signing_key_secret=False,
            elapsed_ms=42,
            stream_name="alpha",
        ),
        "U5": U5Observation(
            keycloak_version="26.6.1",
            expected_issuer=expected_issuer,
            projected_sa_jwt=sa_jwt,
            own_stream_token_status=200,
            own_stream_access_token_present=True,
            cross_stream_token_status=401,
            cross_stream_access_token_present=False,
            used_static_client_secret=False,
            used_static_jwks=True,
            elapsed_ms=180,
            stream_name="alpha",
        ),
        "U6": U6Observation(
            access_secret_name="vc-alpha-access",
            coredns_secret_name="vc-alpha-coredns",
            expected_server_url=expected_server,
            access_kubeconfig_yaml=_make_kubeconfig_yaml(expected_server),
            coredns_kubeconfig_yaml=_make_kubeconfig_yaml(expected_server),
            access_can_list_namespaces=True,
            coredns_can_list_services=True,
            coredns_can_list_endpoints=True,
            coredns_can_create_pods=False,
            coredns_can_get_secrets=False,
            coredns_bound_cluster_role="view",
            elapsed_ms=215,
            stream_name="alpha",
        ),
        "U7": U7Observation(
            control_plane_pod=cp_pod,
            coredns_pod=coredns_pod,
            rewrite_hosts_enabled=False,
            api_server_psa_warnings=(),
            elapsed_ms=95,
            stream_name="alpha",
        ),
        "U8": U8Observation(
            cni_policy_kind="CiliumNetworkPolicy",
            default_deny_present=True,
            cni_dns_policy_present=True,
            std_netpol_allows_cp_host_dns=False,
            cp_api_server_egress_ok=True,
            cp_identity_issuer_dns_ok=True,
            cp_identity_service_matches_pods=True,
            cp_arbitrary_external_dns_blocked=True,
            workload_host_api_blocked=True,
            workload_host_dns_blocked=True,
            workload_identity_service_blocked=True,
            synced_pod_automount_sa_token=False,
            synced_pod_host_sa_token_present=False,
            elapsed_ms=640,
            stream_name="alpha",
        ),
        "U9": U9Observation(
            stream_name="alpha",
            coredns_service_name="kube-dns-x-kube-system-x-vc-alpha",
            uses_kernel=True,
            resolved_services={"workspace/gateway": True, "workspace/telemetry": True, "workspace/kernel": True, "workspace/beta-api": True},
            connected_services={"workspace/gateway": True, "workspace/telemetry": True, "workspace/kernel": True, "workspace/beta-api": True},
            external_dns_blocked=True,
            host_service_dns_blocked=True,
            corefile_text=".:1053 {\n  errors\n  kubernetes cluster.local {\n    ttl 30\n  }\n}\n",
            virtual_admin_edit_blocked_external_dns=True,
            expected_reach_services=("workspace/beta-api",),
            elapsed_ms=510,
        ),
        "U10": U10Observation(
            stream_pool="own",
            stream_runtime="sandboxed",
            expected_node_selector={"ws.example.org/pool": "alpha"},
            expected_tolerations=[{"key": "ws.example.org/pool", "value": "alpha", "effect": "NoSchedule"}],
            expected_runtime_class="kata",
            expected_priority_class="workspace-workload",
            synced_pods=(synced_pod,),
            coredns_pod=coredns_pod,
            control_plane_node_selector={"ws.example.org/pool": "control-plane"},
            vcluster_coredns_enabled=False,
            idle_own_pool_node_count=0,
            elapsed_ms=890,
            stream_name="alpha",
        ),
        "U11": U11Observation(
            applicationset_manifest={
                "apiVersion": "argoproj.io/v1alpha1",
                "kind": "ApplicationSet",
                "spec": {
                    "goTemplate": True,
                    "goTemplateOptions": ["missingkey=error"],
                    "syncPolicy": {"preserveResourcesOnDeletion": True},
                    "generators": [
                        {
                            "matrix": {
                                "generators": [
                                    {"git": {"pathParamPrefix": "installationFile", "files": [{"path": "installation.yaml"}]}},
                                    {"git": {"pathParamPrefix": "streamFile", "files": [{"path": "streams/*.yaml"}]}},
                                ]
                            }
                        }
                    ],
                    "templatePatch": "spec:\n  sources:\n    - repoURL: oci://reg.example.org/vcluster\n",
                },
            },
            rendered_application={
                "apiVersion": "argoproj.io/v1alpha1",
                "kind": "Application",
                "metadata": {"name": "stream-alpha"},
                "spec": {
                    "sources": [
                        {
                            "repoURL": "oci://reg.example.org/vcluster",
                            "helm": {"releaseName": "vc-alpha", "valuesObject": {"telemetry": {"enabled": False}}},
                        },
                        {
                            "repoURL": "oci://reg.example.org/boundary",
                            "helm": {
                                "valuesObject": {
                                    "installation": {"name": "demo-inst"},
                                    "stream": {"name": "alpha"},
                                }
                            },
                        },
                    ]
                },
            },
            expected_stream_name="alpha",
            expected_installation_name="demo-inst",
            elapsed_ms=330,
        ),
        "U19": U19Observation(
            workload_to_cp_api_port_ok=True,
            workload_to_cp_non_api_port_blocked=True,
            workload_to_coredns_udp_1053_ok=True,
            workload_to_coredns_tcp_1053_ok=True,
            workload_to_coredns_non_dns_port_blocked=True,
            in_cluster_client_api_call_ok=True,
            cp_to_workload_webhook_callback_ok=True,
            elapsed_ms=420,
            stream_name="alpha",
        ),
        "U20": U20Observation(
            cluster_role={
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "vc-alpha"},
                "rules": [
                    {"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "list", "watch"]},
                    {"apiGroups": ["node.k8s.io"], "resources": ["runtimeclasses"], "verbs": ["get", "list", "watch"]},
                ],
            },
            syncer_can_read_storageclasses=False,
            syncer_can_read_nodes=False,
            syncer_can_read_secrets_clusterwide=False,
            pvc_storage_class_name="gp3-retain",
            pvc_bound=True,
            elapsed_ms=270,
            stream_name="alpha",
        ),
        "U22": U22Observation(
            expected_hostname="alpha.streams.example.org",
            tlsroute_manifest={
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "spec": {
                    "hostnames": ["alpha.streams.example.org"],
                    "rules": [{"backendRefs": [{"name": "vc-alpha", "port": 443}]}],
                },
            },
            tls_passthrough_verified=True,
            oidc_bearer_token_accepted=True,
            invalid_oidc_token_rejected=True,
            elapsed_ms=190,
            stream_name="alpha",
        ),
        "U23": U23Observation(
            expected_spiffe_id="spiffe://trust.example.org/stream/alpha",
            workload_csi_driver="csi.spiffe.io",
            workload_csi_read_only=True,
            workload_svid_uri="spiffe://trust.example.org/stream/alpha",
            control_plane_received_svid=False,
            coredns_received_svid=False,
            snapshot_job_received_svid=False,
            other_csi_driver_rejected_by_a8=True,
            writable_spiffe_csi_rejected_by_a8=True,
            elapsed_ms=360,
            stream_name="alpha",
        ),
        "U24": U24Observation(
            status_context_prefix="workspace",
            used_static_pat=False,
            oidc_token_exchange_ok=True,
            check_status_posted=True,
            gate_status_posted=True,
            readback_contexts=("workspace/check", "workspace/gate"),
            kernel_k6_oidc_read_ok=True,
            elapsed_ms=245,
            stream_name="alpha",
        ),
    }


def _ok_preflight(profile: str = "standing-dev-host", mode: str = "dry-run") -> PreflightSummary:
    return PreflightSummary(
        status="PASS",
        profile=profile,
        mode=mode,
        elapsed_ms=5,
        total=31,
        applicable=31,
        passed=31,
        failed=0,
        skipped=0,
        detail="test preflight pass",
    )


def _fail_preflight(profile: str = "standing-dev-host", mode: str = "dry-run") -> PreflightSummary:
    return PreflightSummary(
        status="FAIL",
        profile=profile,
        mode=mode,
        elapsed_ms=5,
        total=31,
        applicable=31,
        passed=30,
        failed=1,
        skipped=0,
        detail="simulated preflight failure",
    )


class TestEarlyProbeCatalogAndPositiveSuite(unittest.TestCase):
    def test_catalog_covers_all_early_probe_facts_and_scopes(self) -> None:
        expected_ws2b = (
            "U1", "U2", "U3", "U4", "U5", "U6", "U7", "U8",
            "U9", "U10", "U11", "U19", "U20", "U22", "U23", "U24",
        )
        self.assertEqual(WS2B_OWNED_FACT_IDS, expected_ws2b)
        self.assertEqual(SANDBOX_FEASIBLE_FACT_IDS, ("U1", "U2", "U3", "U4", "U6", "U7"))
        self.assertIn("U21", EARLY_PROBE_SPEC_BY_ID)
        for spec in EARLY_PROBE_SPECS:
            if spec.scope == ProbeScope.DEV_HOST:
                self.assertTrue(spec.skip_reason_sandbox, f"{spec.fact_id} missing sandbox skip reason")
            self.assertTrue(spec.failure_codes, f"{spec.fact_id} missing failure codes")

    def test_all_16_ws2b_facts_pass_validate_schema_and_carry_provenance(self) -> None:
        obs = _all_passing_observations()
        rc, report = execute_early_probes(
            profile=ProbeProfile.DEV_HOST,
            dry_run=False,
            confirm_dev_host=True,
            observations=obs,
            pr_number=10,
            include_u21=False,
            preflight_override=_ok_preflight("standing-dev-host"),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(report["overallStatus"], "PASS")
        self.assertTrue(report["dryRun"], "observations replay must not impersonate a live run (H4)")
        self.assertEqual(validate_report(report), [])
        facts_by_id = {f["id"]: f for f in report["facts"]}
        self.assertEqual(set(facts_by_id.keys()), set(WS2B_OWNED_FACT_IDS))
        for fid in WS2B_OWNED_FACT_IDS:
            self.assertEqual(facts_by_id[fid]["status"], "PASS", f"{fid} did not PASS: {facts_by_id[fid]}")
            self.assertIn("sha256=", facts_by_id[fid]["detail"])

    def test_real_repo_charts_render_cleanly_and_pass_oss_and_pss_audits(self) -> None:
        ring = load_ring_defaults()
        raw_vals, adapted_vals = render_sandbox_vcluster_values(
            stream_name="chart-test",
            namespace="agent1",
            lifecycle="active",
            ring_defaults=ring,
        )
        self.assertEqual(check_oss_compliance(raw_vals, ring), [])
        self.assertFalse(adapted_vals["rbac"]["clusterRole"]["enabled"])

        dns_pod, dns_svc = render_sandbox_boundary_coredns(
            stream_name="chart-test",
            namespace="agent1",
            ring_defaults=ring,
        )
        self.assertEqual(
            audit_pod_restricted_pss(dns_pod, allowed_capabilities=frozenset({"NET_BIND_SERVICE"})),
            [],
        )
        # Default zero-added-cap audit still rejects NET_BIND_SERVICE on non-CoreDNS pods.
        self.assertTrue(any("NET_BIND_SERVICE" in v for v in audit_pod_restricted_pss(dns_pod)))
        self.assertEqual(dns_svc["metadata"]["name"], "kube-dns-x-kube-system-x-vc-chart-test")


class TestPlantedFaultNegativeChecks(unittest.TestCase):
    """Planted-fault negative tests exercising EVERY single failure code declared across U1..U24."""

    def test_every_declared_ws2b_failure_code_is_planted_and_caught(self) -> None:
        obs = _all_passing_observations()
        exercised: set[str] = set()

        def assert_fail(res: ProbeResult, expected_code: str) -> None:
            self.assertEqual(res.status, "FAIL", f"{res.fact_id} did not FAIL: {res}")
            self.assertEqual(res.failure_code, expected_code, f"{res.fact_id} wrong code: {res}")
            self.assertIn(f"[{expected_code}]", res.to_evidence_entry().detail)
            exercised.add(expected_code)

        # --- U1 ---
        u1: U1Observation = obs["U1"]
        self.assertEqual(evaluate_u1(u1).status, "PASS")
        prev_rel = load_ring_defaults()["vclusterChart"].get("previousSupportedRelease")
        if isinstance(prev_rel, dict) and prev_rel.get("version"):
            self.assertEqual(
                evaluate_u1(U1Observation(**{**u1.__dict__, "vcluster_version": str(prev_rel["version"])})).status,
                "PASS",
            )
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "vcluster_version": "0.31.0"})), "U1_UNPINNED_VERSION")
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "vcluster_version": "0.36.0"})), "U1_UNPINNED_VERSION")
        v_tel = copy.deepcopy(u1.values); v_tel["telemetry"]["enabled"] = True
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "values": v_tel})), "U1_TELEMETRY_ENABLED")
        v_dns = copy.deepcopy(u1.values); v_dns["controlPlane"]["coredns"]["enabled"] = True
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "values": v_dns})), "U1_COREDNS_ENABLED")
        v_fb = copy.deepcopy(u1.values); v_fb["networking"]["advanced"]["fallbackHostCluster"] = True
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "values": v_fb})), "U1_FALLBACK_HOST_CLUSTER")
        v_pro = copy.deepcopy(u1.values); v_pro["sync"]["toHost"]["pods"]["patches"] = [{"op": "add"}]
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "values": v_pro})), "U1_PRO_FEATURE_ENABLED")
        p_pro = copy.deepcopy(u1.control_plane_pod); p_pro["spec"]["containers"][0]["image"] = "ghcr.io/loft-sh/vcluster-pro:0.37.7@sha256:" + "a" * 64
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "control_plane_pod": p_pro})), "U1_PRO_IMAGE")
        p_unp = copy.deepcopy(u1.control_plane_pod); p_unp["spec"]["containers"][0]["image"] = "ghcr.io/loft-sh/vcluster-oss:0.37.7"
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "control_plane_pod": p_unp})), "U1_UNPINNED_IMAGE")
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "expected_images": {"vcluster": "ghcr.io/loft-sh/vcluster-oss:0.37.7@sha256:" + "f" * 64}})), "U1_DIGEST_MISMATCH")
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "ready": False})), "U1_NOT_READY")
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "logs": "ERROR: vcluster.pro license required"})), "U1_LICENCE_ERROR")

        # --- U2 ---
        u2: U2Observation = obs["U2"]
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "scale_down_accepted": False})), "U2_SCALE_ZERO_REJECTED")
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "sleeping_ready_pods": 1})), "U2_SLEEP_PODS_REMAINING")
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "pvc_preserved": False})), "U2_PVC_LOST")
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "woken_ready_pods": 0})), "U2_WAKE_FAILED")
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "virtual_api_reachable_after_wake": False})), "U2_WAKE_API_UNREACHABLE")
        assert_fail(evaluate_u2(U2Observation(**{**u2.__dict__, "state_survived_wake": False})), "U2_STATE_LOST_AFTER_WAKE")

        # --- U3 ---
        u3: U3Observation = obs["U3"]
        s_nomk = copy.deepcopy(u3.synced_pod); s_nomk["metadata"]["labels"].pop(VCLUSTER_MARKER_LABEL)
        assert_fail(evaluate_u3(U3Observation(**{**u3.__dict__, "synced_pod": s_nomk})), "U3_MISSING_OR_WRONG_MARKER_LABEL")
        s_nons = copy.deepcopy(u3.synced_pod); s_nons["metadata"]["labels"][VCLUSTER_NAMESPACE_LABEL] = "other"
        assert_fail(evaluate_u3(U3Observation(**{**u3.__dict__, "synced_pod": s_nons})), "U3_MISSING_OR_WRONG_NAMESPACE_LABEL")
        cp_bad = copy.deepcopy(u3.layer_owned_pods[0]); cp_bad["metadata"]["labels"][VCLUSTER_MARKER_LABEL] = "vc-alpha"
        assert_fail(evaluate_u3(U3Observation(**{**u3.__dict__, "layer_owned_pods": (cp_bad,)})), "U3_LAYER_POD_CARRIES_SYNCER_LABEL")
        assert_fail(evaluate_u3(U3Observation(**{**u3.__dict__, "tampered_virtual_pod_host_labels": {VCLUSTER_MARKER_LABEL: "forged", VCLUSTER_NAMESPACE_LABEL: "default"}})), "U3_TENANT_TAMPERED_MARKER_LABEL")

        # --- U4 ---
        u4: U4Observation = obs["U4"]
        assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "read_signing_key_secret": True})), "U4_READ_SIGNING_SECRET")
        assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "accept_header_sent": "application/json"})), "U4_MISSING_ACCEPT_HEADER")
        assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "http_status": 500})), "U4_JWKS_HTTP_ERROR")
        assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "jwks_payload": {"keys": []}})), "U4_EMPTY_JWKS")
        for priv in ("d", "p", "q", "k"):
            j_priv = copy.deepcopy(u4.jwks_payload); j_priv["keys"][0][priv] = "secret"
            assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "jwks_payload": j_priv})), "U4_PRIVATE_KEY_FIELD")
        assert_fail(evaluate_u4(U4Observation(**{**u4.__dict__, "jwks_payload": {"keys": [{"kty": "RSA", "kid": ""}]}})), "U4_INVALID_JWK")

        # --- U5 ---
        u5: U5Observation = obs["U5"]
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "keycloak_version": "26.5.9"})), "U5_KEYCLOAK_VERSION_TOO_OLD")
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "used_static_client_secret": True})), "U5_STATIC_SECRET_OR_NON_STATIC_JWKS")
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "projected_sa_jwt": "not-a-jwt"})), "U5_INVALID_JWT")
        wrong_jwt = _make_fake_jwt({"iss": "https://kubernetes.default.svc", "sub": "system:serviceaccount:default:w"})
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "projected_sa_jwt": wrong_jwt})), "U5_ISSUER_MISMATCH")
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "own_stream_token_status": 401})), "U5_OWN_ASSERTION_REJECTED")
        assert_fail(evaluate_u5(U5Observation(**{**u5.__dict__, "cross_stream_token_status": 200, "cross_stream_access_token_present": True})), "U5_CROSS_STREAM_ACCEPTED")

        # --- U6 ---
        u6: U6Observation = obs["U6"]
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "access_kubeconfig_yaml": None})), "U6_SECRET_MISSING_OR_INVALID")
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "coredns_kubeconfig_yaml": _make_kubeconfig_yaml("https://localhost:8443")})), "U6_SERVER_URL_MISMATCH")
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "access_can_list_namespaces": False})), "U6_ACCESS_KUBECONFIG_FAILED")
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "coredns_can_list_services": False})), "U6_COREDNS_READ_FAILED")
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "coredns_bound_cluster_role": "cluster-admin"})), "U6_COREDNS_OVERPRIVILEGED_ROLE")
        assert_fail(evaluate_u6(U6Observation(**{**u6.__dict__, "coredns_can_create_pods": True})), "U6_COREDNS_NOT_READONLY")

        # --- U7 ---
        u7: U7Observation = obs["U7"]
        p_root = copy.deepcopy(u7.control_plane_pod); p_root["spec"]["containers"][0]["securityContext"]["runAsUser"] = 0
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "control_plane_pod": p_root})), "U7_CONTROL_PLANE_PSS_VIOLATION")
        p_netraw = copy.deepcopy(u7.control_plane_pod); p_netraw["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_RAW"]
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "control_plane_pod": p_netraw})), "U7_CONTROL_PLANE_PSS_VIOLATION")
        p_aa = copy.deepcopy(u7.control_plane_pod); p_aa["spec"]["securityContext"]["appArmorProfile"] = {"type": "Unconfined"}
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "control_plane_pod": p_aa})), "U7_CONTROL_PLANE_PSS_VIOLATION")
        p_aa_ann = copy.deepcopy(u7.control_plane_pod); p_aa_ann["metadata"]["annotations"] = {"container.apparmor.security.beta.kubernetes.io/c-0": "unconfined"}
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "control_plane_pod": p_aa_ann})), "U7_CONTROL_PLANE_PSS_VIOLATION")
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "coredns_pod": None})), "U7_COREDNS_MISSING")
        bad_dns = copy.deepcopy(u7.coredns_pod); bad_dns["spec"]["volumes"].append({"name": "h", "hostPath": {"path": "/etc"}})
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "coredns_pod": bad_dns})), "U7_COREDNS_PSS_VIOLATION")
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "rewrite_hosts_enabled": True, "rewrite_hosts_init_container": None})), "U7_REWRITE_HOSTS_UNOBSERVED")
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "rewrite_hosts_enabled": True, "rewrite_hosts_init_container": {"name": "rw", "image": "alpine"}})), "U7_REWRITE_HOSTS_PSS_VIOLATION")
        assert_fail(evaluate_u7(U7Observation(**{**u7.__dict__, "api_server_psa_warnings": ('Warning: would violate PodSecurity "restricted:latest"',)})), "U7_API_PSA_WARNING")

        # --- U8 ---
        u8: U8Observation = obs["U8"]
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "probe_exec_error": "nc not found (rc=127)"})), "U8_PROBE_EXEC_FAILED")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "cni_policy_kind": "CalicoNetworkPolicy"})), "U8_UNSUPPORTED_CNI_POLICY_KIND")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "default_deny_present": False})), "U8_DEFAULT_DENY_MISSING")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "std_netpol_allows_cp_host_dns": True})), "U8_CP_DNS_FILTER_BYPASSED")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "cp_api_server_egress_ok": False})), "U8_CP_REQUIRED_EGRESS_FAILED")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "cp_arbitrary_external_dns_blocked": False})), "U8_CP_EXTERNAL_DNS_ALLOWED")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "workload_host_api_blocked": False})), "U8_WORKLOAD_REACHED_HOST_API")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "workload_host_dns_blocked": False})), "U8_WORKLOAD_REACHED_HOST_DNS")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "workload_identity_service_blocked": False})), "U8_WORKLOAD_REACHED_IDENTITY")
        assert_fail(evaluate_u8(U8Observation(**{**u8.__dict__, "synced_pod_host_sa_token_present": True})), "U8_HOST_SA_TOKEN_EXPOSED")

        # --- U9 ---
        u9: U9Observation = obs["U9"]
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "stream_name": "a" * 36, "coredns_service_name": "kube-dns-x-kube-system-x-vc-" + "a" * 36})), "U9_DNS_SERVICE_NAME_INVALID")
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "corefile_text": ".:1053 { forward . 8.8.8.8 }\n"})), "U9_COREFILE_HAS_FORWARDER")
        r_bad = dict(u9.resolved_services); r_bad["workspace/kernel"] = False
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "resolved_services": r_bad})), "U9_SERVICE_RESOLUTION_FAILED")
        c_bad = dict(u9.connected_services); c_bad["workspace/gateway"] = False
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "connected_services": c_bad})), "U9_SERVICE_CONNECT_FAILED")
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "external_dns_blocked": False})), "U9_EXTERNAL_OR_HOST_DNS_RESOLVED")
        assert_fail(evaluate_u9(U9Observation(**{**u9.__dict__, "virtual_admin_edit_blocked_external_dns": False})), "U9_VIRTUAL_ADMIN_BYPASSED_DNS")

        # --- U10 ---
        u10: U10Observation = obs["U10"]
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "vcluster_coredns_enabled": True})), "U10_VCLUSTER_COREDNS_ENABLED")
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "synced_pods": ()})), "U10_NO_SYNCED_PODS")
        p_ns = copy.deepcopy(u10.synced_pods[0]); p_ns["spec"]["nodeSelector"] = {}
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "synced_pods": (p_ns,)})), "U10_MISSING_NODE_SELECTOR")
        p_tol = copy.deepcopy(u10.synced_pods[0]); p_tol["spec"]["tolerations"] = []
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "synced_pods": (p_tol,)})), "U10_MISSING_TOLERATION")
        p_rc = copy.deepcopy(u10.synced_pods[0]); p_rc["spec"]["runtimeClassName"] = "runc"
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "synced_pods": (p_rc,)})), "U10_WRONG_RUNTIME_CLASS")
        p_pc = copy.deepcopy(u10.synced_pods[0]); p_pc["spec"]["priorityClassName"] = "wrong"
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "synced_pods": (p_pc,)})), "U10_WRONG_PRIORITY_CLASS")
        d_pool = copy.deepcopy(u10.coredns_pod); d_pool["spec"]["nodeSelector"] = {"ws.example.org/pool": "alpha"}
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "coredns_pod": d_pool})), "U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL")
        assert_fail(evaluate_u10(U10Observation(**{**u10.__dict__, "idle_own_pool_node_count": 1})), "U10_OWN_POOL_NOT_SCALED_TO_ZERO")

        # --- U11 ---
        u11: U11Observation = obs["U11"]
        as_gt = copy.deepcopy(u11.applicationset_manifest); as_gt["spec"]["goTemplate"] = False
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "applicationset_manifest": as_gt})), "U11_GOTEMPLATE_MISCONFIGURED")
        as_pr = copy.deepcopy(u11.applicationset_manifest); as_pr["spec"]["syncPolicy"]["preserveResourcesOnDeletion"] = False
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "applicationset_manifest": as_pr})), "U11_MISSING_PRESERVE_ON_DELETE")
        as_px = copy.deepcopy(u11.applicationset_manifest); del as_px["spec"]["generators"][0]["matrix"]["generators"][1]["git"]["pathParamPrefix"]
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "applicationset_manifest": as_px})), "U11_MISSING_PATH_PARAM_PREFIX")
        as_tp = copy.deepcopy(u11.applicationset_manifest); as_tp["spec"]["templatePatch"] = ""
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "applicationset_manifest": as_tp})), "U11_MISSING_TEMPLATE_PATCH")
        ap_fn = copy.deepcopy(u11.rendered_application); ap_fn["metadata"]["finalizers"] = [ARGOCD_CASCADING_FINALIZER]
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "rendered_application": ap_fn})), "U11_CASCADING_FINALIZER_PRESENT")
        ap_1s = copy.deepcopy(u11.rendered_application); ap_1s["spec"]["sources"] = ap_1s["spec"]["sources"][:1]
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "rendered_application": ap_1s})), "U11_NOT_MULTI_SOURCE")
        ap_ur = copy.deepcopy(u11.rendered_application); ap_ur["spec"]["sources"][1]["helm"]["valuesObject"]["stream"]["name"] = "{{ .stream.name }}"
        assert_fail(evaluate_u11(U11Observation(**{**u11.__dict__, "rendered_application": ap_ur})), "U11_UNRESOLVED_OR_MISSING_PARAMS")

        # --- U19 ---
        u19: U19Observation = obs["U19"]
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "workload_to_cp_api_port_ok": False})), "U19_CP_API_PORT_UNREACHABLE")
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "workload_to_cp_non_api_port_blocked": False})), "U19_CP_NON_API_PORT_EXPOSED")
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "workload_to_coredns_udp_1053_ok": False})), "U19_COREDNS_DNS_PORT_UNREACHABLE")
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "workload_to_coredns_non_dns_port_blocked": False})), "U19_COREDNS_NON_DNS_PORT_EXPOSED")
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "in_cluster_client_api_call_ok": False})), "U19_IN_CLUSTER_CLIENT_FAILED")
        assert_fail(evaluate_u19(U19Observation(**{**u19.__dict__, "cp_to_workload_webhook_callback_ok": False})), "U19_WEBHOOK_CALLBACK_FAILED")

        # --- U20 ---
        u20: U20Observation = obs["U20"]
        assert_fail(evaluate_u20(U20Observation(**{**u20.__dict__, "cluster_role": {"kind": "ClusterRole", "rules": []}})), "U20_EMPTY_CLUSTER_ROLE")
        cr_v = copy.deepcopy(u20.cluster_role); cr_v["rules"][0]["verbs"].append("delete")
        assert_fail(evaluate_u20(U20Observation(**{**u20.__dict__, "cluster_role": cr_v})), "U20_EXCESSIVE_VERBS")
        cr_r = copy.deepcopy(u20.cluster_role); cr_r["rules"][0]["resources"].append("storageclasses")
        assert_fail(evaluate_u20(U20Observation(**{**u20.__dict__, "cluster_role": cr_r})), "U20_EXCESSIVE_RESOURCES")
        assert_fail(evaluate_u20(U20Observation(**{**u20.__dict__, "syncer_can_read_storageclasses": True})), "U20_SYNCER_OVERPRIVILEGED_ACCESS")
        assert_fail(evaluate_u20(U20Observation(**{**u20.__dict__, "pvc_bound": False})), "U20_PVC_BIND_FAILED")

        # --- U22 ---
        u22: U22Observation = obs["U22"]
        assert_fail(evaluate_u22(U22Observation(**{**u22.__dict__, "tlsroute_manifest": {"kind": "HTTPRoute"}})), "U22_TLSROUTE_MISCONFIGURED")
        assert_fail(evaluate_u22(U22Observation(**{**u22.__dict__, "tls_passthrough_verified": False})), "U22_TLS_NOT_PASSTHROUGH")
        assert_fail(evaluate_u22(U22Observation(**{**u22.__dict__, "oidc_bearer_token_accepted": False})), "U22_OIDC_TOKEN_NOT_PRESERVED")
        assert_fail(evaluate_u22(U22Observation(**{**u22.__dict__, "invalid_oidc_token_rejected": False})), "U22_INVALID_TOKEN_ACCEPTED")

        # --- U23 ---
        u23: U23Observation = obs["U23"]
        assert_fail(evaluate_u23(U23Observation(**{**u23.__dict__, "workload_csi_read_only": False})), "U23_INVALID_CSI_CONFIG")
        assert_fail(evaluate_u23(U23Observation(**{**u23.__dict__, "workload_svid_uri": "spiffe://trust.example.org/stream/other"})), "U23_WORKLOAD_SVID_MISMATCH")
        assert_fail(evaluate_u23(U23Observation(**{**u23.__dict__, "control_plane_received_svid": True})), "U23_LAYER_POD_RECEIVED_SVID")
        assert_fail(evaluate_u23(U23Observation(**{**u23.__dict__, "other_csi_driver_rejected_by_a8": False})), "U23_A8_ALLOWED_OTHER_CSI_DRIVER")
        assert_fail(evaluate_u23(U23Observation(**{**u23.__dict__, "writable_spiffe_csi_rejected_by_a8": False})), "U23_A8_ALLOWED_WRITABLE_CSI")

        # --- U24 ---
        u24: U24Observation = obs["U24"]
        assert_fail(evaluate_u24(U24Observation(**{**u24.__dict__, "used_static_pat": True})), "U24_STATIC_PAT_USED")
        assert_fail(evaluate_u24(U24Observation(**{**u24.__dict__, "oidc_token_exchange_ok": False})), "U24_OIDC_EXCHANGE_FAILED")
        assert_fail(evaluate_u24(U24Observation(**{**u24.__dict__, "gate_status_posted": False})), "U24_STATUS_POST_FAILED")
        assert_fail(evaluate_u24(U24Observation(**{**u24.__dict__, "readback_contexts": ("workspace/check",)})), "U24_STATUS_READBACK_MISSING")
        assert_fail(evaluate_u24(U24Observation(**{**u24.__dict__, "kernel_k6_oidc_read_ok": False})), "U24_K6_OIDC_READ_FAILED")

        # Meta-assertion: 100% of WS2b failure codes declared in EARLY_PROBE_SPECS were planted & verified!
        declared_ws2b_codes = {
            code for spec in EARLY_PROBE_SPECS if spec.fact_id != "U21" for code in spec.failure_codes
        }
        self.assertEqual(sorted(declared_ws2b_codes - exercised), [], "untested failure codes found")


class TestU21OptionalDelegationHook(unittest.TestCase):
    def test_u21_skips_gracefully_when_module_absent(self) -> None:
        sys.modules.pop("harness.probes.early.u21_gateway", None)
        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.status, "SKIPPED")
        self.assertIn("WS2c", res.detail)

    def test_u21_delegates_when_module_present_and_fails_closed_on_errors(self) -> None:
        stub = types.ModuleType("harness.probes.early.u21_gateway")
        seen_dry_runs: list[bool] = []

        def run_u21_probe(profile: str, dry_run: bool) -> dict[str, Any]:
            seen_dry_runs.append(dry_run)
            return {"status": "PASS", "elapsedMs": 77, "streamNames": ["alpha"], "detail": f"ok ({profile})"}

        stub.run_u21_probe = run_u21_probe  # type: ignore[attr-defined]
        sys.modules["harness.probes.early.u21_gateway"] = stub
        self.addCleanup(lambda: sys.modules.pop("harness.probes.early.u21_gateway", None))

        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.elapsed_ms, 77)

        # H4: observations evaluation must invoke U21 hook with dry_run=True!
        seen_dry_runs.clear()
        evaluate_observations_mapping(_all_passing_observations(), include_u21=True)
        self.assertEqual(seen_dry_runs, [True])

    def test_u21_transitive_import_error_fails_closed_not_skipped(self) -> None:
        # M8: ModuleNotFoundError for a transitive dependency inside u21_gateway must FAIL, never SKIP.
        import importlib
        orig_import = importlib.import_module

        def broken_import(name: str, package: str | None = None) -> Any:
            if name == "harness.probes.early.u21_gateway":
                exc = ModuleNotFoundError("No module named 'missing_dep'")
                exc.name = "missing_dep"
                raise exc
            return orig_import(name, package)

        importlib.import_module = broken_import  # type: ignore[assignment]
        self.addCleanup(lambda: setattr(importlib, "import_module", orig_import))
        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.failure_code, "U21_DELEGATION_ERROR")


class TestCLISafetyPreflightLeaseAndExecutors(unittest.TestCase):
    def test_cli_refuses_dev_host_without_confirm_flag_and_runs_zero_commands(self) -> None:
        invocations: list[Sequence[str]] = []

        def spy_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            invocations.append(argv)
            return CommandResult(0, "", "")

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = early_cli.main(
                ["--profile", "dev-host", "--installation", str(NORDWERK_INST)],
                command_runner=spy_runner,
                preflight_override=_ok_preflight("standing-dev-host"),
            )
        self.assertEqual(rc, 2)
        self.assertEqual(invocations, [])
        self.assertIn("--confirm-dev-host", err_buf.getvalue())

        with self.assertRaises(DevHostConfirmationError):
            execute_early_probes(
                profile=ProbeProfile.DEV_HOST,
                dry_run=False,
                confirm_dev_host=False,
                preflight_override=_ok_preflight("standing-dev-host"),
            )

    def test_sandbox_namespace_validator_refuses_system_and_default_namespaces(self) -> None:
        for bad_ns in ("default", "kube-system", "kube-public", "kube-node-lease", "kube-custom", "BAD_NS"):
            with self.subTest(ns=bad_ns):
                with self.assertRaises(ValueError):
                    validate_sandbox_namespace(bad_ns)
        self.assertEqual(validate_sandbox_namespace("agent1"), "agent1")

    def test_b1_missing_observations_fail_closed_never_pass(self) -> None:
        partial_obs = {"U1": _all_passing_observations()["U1"]}
        rc, report = execute_early_probes(
            profile=ProbeProfile.DEV_HOST,
            dry_run=False,
            confirm_dev_host=True,
            observations=partial_obs,
            include_u21=False,
            preflight_override=_ok_preflight("standing-dev-host"),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["overallStatus"], "FAIL")
        self.assertEqual(validate_report(report), [])
        u2_entry = next(f for f in report["facts"] if f["id"] == "U2")
        self.assertEqual(u2_entry["status"], "FAIL")
        self.assertIn("[U2_NOT_MEASURED]", u2_entry["detail"])

    def test_h2_failed_preflight_aborts_before_any_cluster_command(self) -> None:
        invocations: list[Sequence[str]] = []

        def spy_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            invocations.append(argv)
            return CommandResult(0, "", "")

        rc, report = execute_early_probes(
            profile=ProbeProfile.NAMESPACE_SANDBOX,
            dry_run=False,
            namespace="agent1",
            command_runner=spy_runner,
            preflight_override=_fail_preflight(),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["overallStatus"], "FAIL")
        self.assertEqual(invocations, [], "failed preflight must stop before any cluster command")
        u1_entry = next(f for f in report["facts"] if f["id"] == "U1")
        self.assertEqual(u1_entry["status"], "FAIL")
        self.assertIn("[U1_PREFLIGHT_FAILED]", u1_entry["detail"])

    def test_h2_live_dev_host_acquires_lease_requires_context_and_fails_closed_on_unmeasured(self) -> None:
        # Missing --kube-context refused
        with self.assertRaises(ValueError):
            execute_early_probes(
                profile=ProbeProfile.DEV_HOST,
                dry_run=False,
                confirm_dev_host=True,
                installation_path=NORDWERK_INST,
                preflight_override=_ok_preflight("standing-dev-host"),
            )

        # With --kube-context and InMemoryLeaseBackend: acquires & releases Lease, unmeasured facts fail closed (B1)
        lease_backend = InMemoryLeaseBackend()

        def empty_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            return CommandResult(1, "", "not found")

        rc, report = execute_early_probes(
            profile=ProbeProfile.DEV_HOST,
            dry_run=False,
            confirm_dev_host=True,
            installation_path=NORDWERK_INST,
            kube_context="dev-host-ctx",
            selected_facts=("U1", "U11"),
            include_u21=False,
            command_runner=empty_kubectl,
            preflight_override=_ok_preflight("standing-dev-host"),
            lease_backend=lease_backend,
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["overallStatus"], "FAIL")
        self.assertIsNotNone(report["lease"])
        self.assertTrue(report["lease"]["acquired"])
        self.assertEqual(report["lease"]["leaseName"], "workspace-dev-host")
        self.assertEqual(validate_report(report), [])
        u1_entry = next(f for f in report["facts"] if f["id"] == "U1")
        self.assertEqual(u1_entry["status"], "FAIL")
        self.assertIn("[U1_NOT_READY]", u1_entry["detail"])
        self.assertNotIn("NOT_MEASURED", u1_entry["detail"])

    def test_b2_sandbox_cleanup_only_deletes_and_audits_owned_objects(self) -> None:
        release = "vc-ws2b-abc123"
        baseline: dict[tuple[str, str], ClusterResource] = {
            ("ConfigMap", "kube-root-ca.crt"): ClusterResource("ConfigMap", "kube-root-ca.crt", "agent1", "namespaced"),
        }
        unrelated_pod = ClusterResource("Pod", "other-team-worker-xyz", "agent1", "namespaced", {"app": "other"})
        owned_pvc = ClusterResource("PersistentVolumeClaim", f"data-{release}-0", "agent1", "namespaced", {})
        owned_synced_pod = ClusterResource("Pod", f"app-x-default-x-{release}", "agent1", "namespaced", {VCLUSTER_MARKER_LABEL: release})
        owned_helm_sec = ClusterResource("Secret", f"sh.helm.release.v1.{release}.v1", "agent1", "namespaced", {})

        self.assertFalse(is_sandbox_object_owned_by_run(unrelated_pod, release_name=release, baseline=baseline))
        self.assertTrue(is_sandbox_object_owned_by_run(owned_pvc, release_name=release, baseline=baseline))
        self.assertTrue(is_sandbox_object_owned_by_run(owned_synced_pod, release_name=release, baseline=baseline))
        self.assertTrue(is_sandbox_object_owned_by_run(owned_helm_sec, release_name=release, baseline=baseline))

        # Run _cleanup_sandbox with a fake runner containing an unrelated pod, an owned leftover PVC, and an owned Lease.
        deleted_cmds: list[list[str]] = []
        pvc_deleted = {"done": False}
        lease_deleted = {"done": False}

        def fake_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = list(argv)
            if cmd[0] == "vcluster" and cmd[1] == "delete":
                return CommandResult(0, "", "")
            if cmd[0] == "kubectl" and cmd[1] == "delete":
                deleted_cmds.append(cmd)
                if f"data-{release}-0" in cmd:
                    pvc_deleted["done"] = True
                if f"vcluster-{release}-controller" in cmd:
                    lease_deleted["done"] = True
                return CommandResult(0, "", "")
            if cmd[0] == "kubectl" and cmd[1] == "get":
                plural = cmd[2]
                if plural == "pods":
                    return CommandResult(0, json.dumps({"items": [{"kind": "Pod", "metadata": {"name": "other-team-worker-xyz", "namespace": "agent1", "labels": {"app": "other"}}}]}), "")
                if plural == "persistentvolumeclaims" and not pvc_deleted["done"]:
                    return CommandResult(0, json.dumps({"items": [{"kind": "PersistentVolumeClaim", "metadata": {"name": f"data-{release}-0", "namespace": "agent1"}}]}), "")
                if plural == "leases.coordination.k8s.io" and not lease_deleted["done"]:
                    return CommandResult(0, json.dumps({"items": [{"kind": "Lease", "metadata": {"name": f"vcluster-{release}-controller", "namespace": "agent1"}}]}), "")
                return CommandResult(0, json.dumps({"items": []}), "")
            return CommandResult(0, "", "")

        executor = NamespaceSandboxExecutor(namespace="agent1", runner=fake_runner)
        audit = executor._cleanup_sandbox(release_name=release, stream_name="ws2b-abc123", pr_number=10, baseline=baseline)
        self.assertTrue(audit.ok, f"unrelated object wrongly flagged as leak: {audit}")
        self.assertEqual(audit.leaked_objects, ())
        # Verify unrelated pod was NEVER passed to kubectl delete, while owned PVC and owned Lease WERE deleted!
        flat_deleted = " ".join(" ".join(c) for c in deleted_cmds)
        self.assertNotIn("other-team-worker-xyz", flat_deleted)
        self.assertIn(f"data-{release}-0", flat_deleted)
        self.assertIn(f"vcluster-{release}-controller", flat_deleted)

    def test_m2_port_forward_runtime_error_caught_and_teardown_still_runs(self) -> None:
        ring = load_ring_defaults()
        imgs = ring["defaultRing"]["images"]
        cp_pod = _passing_restricted_pod(
            name="vc-cp-0",
            images=(str(imgs["vcluster"]["ref"]),),
            init_images=(str(imgs["kubernetes"]["ref"]),),
        )
        cp_pod["status"] = {"conditions": [{"type": "Ready", "status": "True"}]}
        delete_called = {"flag": False}

        def fake_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            if argv[0] == "helm":
                return early_cli.default_command_runner(argv, timeout)
            if argv[0] == "vcluster" and argv[1] == "create":
                return CommandResult(0, "", "")
            if argv[0] == "vcluster" and argv[1] == "delete":
                delete_called["flag"] = True
                return CommandResult(0, "", "")
            if argv[0] == "kubectl" and argv[1] == "get" and argv[2] == "pod":
                return CommandResult(0, json.dumps(cp_pod), "")
            if argv[0] == "kubectl" and argv[1] == "logs":
                return CommandResult(0, "INFO ready", "")
            if argv[0] == "kubectl" and argv[1] == "get":
                return CommandResult(0, json.dumps({"items": []}), "")
            return CommandResult(0, "", "")

        def exploding_pf(release: str) -> tuple[Any, int]:
            raise RuntimeError("simulated port-forward bind failure")

        executor = NamespaceSandboxExecutor(
            namespace="agent1",
            runner=fake_runner,
            port_forward_factory=exploding_pf,
        )
        results, teardown, _ = executor.execute(selected_facts=("U1", "U6"), include_u21=False)
        self.assertTrue(delete_called["flag"], "cleanup must still run on port-forward exception")
        self.assertTrue(teardown.ok)
        by_id = {r.fact_id: r for r in results}
        self.assertEqual(by_id["U1"].status, "PASS")
        self.assertEqual(by_id["U6"].status, "FAIL")
        self.assertEqual(by_id["U6"].failure_code, "U6_NOT_MEASURED")

    def test_b3_probe_u8_live_distinguishes_exec_errors_from_blocks_and_decodes_jwt(self) -> None:
        inst_doc = yaml.safe_load(NORDWERK_INST.read_text(encoding="utf-8"))

        valid_cp_cnp = {
            "items": [
                {
                    "metadata": {"name": "allow-control-plane-cni-egress"},
                    "spec": {
                        "endpointSelector": {
                            "matchLabels": {"app": "vcluster", "release": "vc-alpha"},
                            "matchExpressions": [{"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}],
                        },
                        "egress": [
                            {
                                "toPorts": [
                                    {
                                        "rules": {
                                            "dns": [
                                                {"matchName": "id.nordwerk.example.org"},
                                                {"matchName": "id.nordwerk.example.org.stream-alpha.svc.cluster.local"},
                                                {"matchName": "id.nordwerk.example.org.svc.cluster.local"},
                                                {"matchName": "id.nordwerk.example.org.cluster.local"},
                                            ]
                                        }
                                    }
                                ]
                            }
                        ],
                    },
                }
            ]
        }

        # Case 1: missing nc (rc=127) must FAIL with U8_PROBE_EXEC_FAILED, NOT pass as blocked!
        def missing_tool_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = " ".join(argv)
            if "get networkpolicies" in cmd:
                return CommandResult(0, json.dumps({"items": [{"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}]}), "")
            if "get ciliumnetworkpolicies" in cmd:
                return CommandResult(0, json.dumps(valid_cp_cnp), "")
            if "get pods" in cmd and "managed-by" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1"}, "spec": {"automountServiceAccountToken": False}}]}), "")
            if "exec" in cmd:
                return CommandResult(127, "", "sh: nc: not found")
            return CommandResult(0, json.dumps({"items": []}), "")

        ex_err = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=missing_tool_kubectl)
        res_err = ex_err.probe_u8_live()
        self.assertEqual(res_err.status, "FAIL")
        self.assertEqual(res_err.failure_code, "U8_PROBE_EXEC_FAILED")

        # Case 2: Workload holding a base64 JWT with host issuer must FAIL with U8_HOST_SA_TOKEN_EXPOSED!
        host_iss = "https://host-k8s.example.org"
        leaked_host_jwt = _make_fake_jwt({"iss": host_iss, "sub": "system:serviceaccount:stream-alpha:default"})

        def full_u8_kubectl(argv: Sequence[str], timeout: int = 30, *, leak_token: bool = True) -> CommandResult:
            cmd = " ".join(argv)
            if "get networkpolicies" in cmd:
                return CommandResult(0, json.dumps({"items": [{"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}]}), "")
            if "get ciliumnetworkpolicies" in cmd:
                return CommandResult(0, json.dumps(valid_cp_cnp), "")
            if "get pod vc-alpha-0" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"labels": {"app": "vcluster", "release": "vc-alpha"}}}), "")
            if "get endpoints kubernetes" in cmd:
                return CommandResult(0, json.dumps({"subsets": [{"addresses": [{"ip": "10.0.0.1"}]}]}), "")
            if "get services -n kube-system" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "kube-dns"}, "spec": {"clusterIP": "10.43.0.10"}}]}), "")
            if "get --raw /.well-known/openid-configuration" in cmd:
                return CommandResult(0, json.dumps({"issuer": host_iss}), "")
            if "get service idp-http -n id-sys" in cmd:
                return CommandResult(0, json.dumps({"spec": {"clusterIP": "10.43.1.50"}}), "")
            if "get pods -n id-sys" in cmd:
                return CommandResult(0, json.dumps({"items": [{"status": {"podIP": "10.42.0.50"}}]}), "")
            if "get pods -n stream-alpha" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1"}, "spec": {"automountServiceAccountToken": False}}]}), "")
            if "exec" in cmd:
                if "command -v" in cmd:
                    return CommandResult(0, "", "")
                if "vc-alpha-0" in cmd and "10.0.0.1" in cmd:
                    return CommandResult(0, "", "")
                if "vc-alpha-0" in cmd and "id.nordwerk.example.org" in cmd:
                    return CommandResult(0, "10.42.0.50 id.nordwerk.example.org\n", "")
                if "vc-alpha-0" in cmd and "example.com" in cmd:
                    return CommandResult(2, "", "")  # blocked by L7 DNS filter
                if "wl-1" in cmd and "cat /var/run/secrets/kubernetes.io/serviceaccount/token" in cmd:
                    return CommandResult(0, leaked_host_jwt if leak_token else "", "")
                if "wl-1" in cmd:
                    return CommandResult(1, "", "timed out")  # blocked by NetworkPolicy
            return CommandResult(1, "", "unexpected")

        ex_leak = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: full_u8_kubectl(a, t, leak_token=True))
        res_leak = ex_leak.probe_u8_live()
        self.assertEqual(res_leak.status, "FAIL")
        self.assertEqual(res_leak.failure_code, "U8_HOST_SA_TOKEN_EXPOSED")

        ex_ok = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: full_u8_kubectl(a, t, leak_token=False))
        res_ok = ex_ok.probe_u8_live()
        self.assertEqual(res_ok.status, "PASS", res_ok.detail)

        # Case 3: Planted CNP regressions (wildcard matchPattern, extra matchName, broad endpointSelector)
        # MUST fail closed with U8_CP_DNS_FILTER_BYPASSED even if single external probe looks blocked!
        bad_cnp_variants = (
            (
                "wildcard_pattern",
                {
                    "items": [
                        {
                            "metadata": {"name": "allow-control-plane-cni-egress"},
                            "spec": {
                                "endpointSelector": valid_cp_cnp["items"][0]["spec"]["endpointSelector"],
                                "egress": [
                                    {
                                        "toPorts": [
                                            {
                                                "rules": {
                                                    "dns": [
                                                        {"matchName": "id.nordwerk.example.org"},
                                                        {"matchPattern": "*"},
                                                    ]
                                                }
                                            }
                                        ]
                                    }
                                ],
                            },
                        }
                    ]
                },
            ),
            (
                "extra_match_name",
                {
                    "items": [
                        {
                            "metadata": {"name": "allow-control-plane-cni-egress"},
                            "spec": {
                                "endpointSelector": valid_cp_cnp["items"][0]["spec"]["endpointSelector"],
                                "egress": [
                                    {
                                        "toPorts": [
                                            {
                                                "rules": {
                                                    "dns": [
                                                        {"matchName": "id.nordwerk.example.org"},
                                                        {"matchName": "exfil.attacker.example"},
                                                    ]
                                                }
                                            }
                                        ]
                                    }
                                ],
                            },
                        }
                    ]
                },
            ),
            (
                "broad_endpoint_selector",
                {
                    "items": [
                        {
                            "metadata": {"name": "allow-control-plane-cni-egress"},
                            "spec": {
                                "endpointSelector": {},
                                "egress": valid_cp_cnp["items"][0]["spec"]["egress"],
                            },
                        }
                    ]
                },
            ),
        )
        for fault_label, bad_cnp_obj in bad_cnp_variants:
            with self.subTest(cnp_fault=fault_label):
                def bad_cnp_kubectl(
                    argv: Sequence[str],
                    timeout: int = 30,
                    _cnp: dict[str, Any] = bad_cnp_obj,
                ) -> CommandResult:
                    if "get ciliumnetworkpolicies" in " ".join(argv):
                        return CommandResult(0, json.dumps(_cnp), "")
                    return full_u8_kubectl(argv, timeout, leak_token=False)

                ex_bad = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=bad_cnp_kubectl)
                res_bad = ex_bad.probe_u8_live()
                self.assertEqual(res_bad.status, "FAIL", f"{fault_label}: {res_bad}")
                self.assertEqual(res_bad.failure_code, "U8_CP_DNS_FILTER_BYPASSED")

    def test_h1_m1_m3_dev_host_live_u11_u20_u22_probes(self) -> None:
        inst_doc = yaml.safe_load(NORDWERK_INST.read_text(encoding="utf-8"))
        kc_b64 = base64.b64encode(_make_kubeconfig_yaml("https://vc-alpha.stream-alpha.svc:443").encode()).decode()

        def fake_kubectl(argv: Sequence[str], timeout: int = 30, *, virtual_pvc_present: bool = True) -> CommandResult:
            cmd = " ".join(argv)
            if "get pod vc-alpha-0" in cmd:
                return CommandResult(0, json.dumps({"spec": {"serviceAccountName": "vc-vc-alpha"}}), "")
            if "get clusterrole " in cmd:
                return CommandResult(
                    0,
                    json.dumps({
                        "kind": "ClusterRole",
                        "rules": [
                            {"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "list", "watch"]},
                            {"apiGroups": ["node.k8s.io"], "resources": ["runtimeclasses"], "verbs": ["get", "list", "watch"]},
                        ],
                    }),
                    "",
                )
            if "get clusterrolebindings.rbac.authorization.k8s.io" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            if "get rolebindings.rbac.authorization.k8s.io" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            if "auth can-i get" in cmd:
                self.assertIn("system:serviceaccount:stream-alpha:vc-vc-alpha", cmd)
                return CommandResult(0, "no\n", "")
            if "get pvc " in cmd:
                items = [{"metadata": {"name": "data-vc-alpha-0", "labels": {}}, "spec": {"storageClassName": "gp3-retain"}, "status": {"phase": "Bound"}}]
                if virtual_pvc_present:
                    items.append({"metadata": {"name": "work-x-default-x-vc-alpha", "labels": {VCLUSTER_MARKER_LABEL: "vc-alpha"}}, "spec": {"storageClassName": "gp3-retain"}, "status": {"phase": "Bound"}})
                return CommandResult(0, json.dumps({"items": items}), "")
            if "get secret vc-alpha-access" in cmd:
                return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
            if "get tlsroutes.gateway.networking.k8s.io " in cmd:
                return CommandResult(
                    0,
                    json.dumps({
                        "kind": "TLSRoute",
                        "spec": {
                            "hostnames": ["alpha.streams.nordwerk.example.org"],
                            "rules": [{"backendRefs": [{"name": "vc-alpha", "port": 443}]}],
                        },
                    }),
                    "",
                )
            if "get applicationsets.argoproj.io" in cmd:
                return CommandResult(
                    0,
                    json.dumps({
                        "items": [
                            {"metadata": {"name": "unrelated-appset"}, "spec": {"generators": []}},
                            _all_passing_observations()["U11"].applicationset_manifest,
                        ]
                    }),
                    "",
                )
            if "get applications.argoproj.io stream-alpha" in cmd:
                app = copy.deepcopy(_all_passing_observations()["U11"].rendered_application)
                app["spec"]["sources"][1]["helm"]["valuesObject"]["installation"]["name"] = "nordwerk-eu"
                return CommandResult(0, json.dumps(app), "")
            return CommandResult(1, "", "not found")

        def fake_http(method: str, url: str, headers: Any, body: Any, ca_pem: str | None) -> HttpResponse:
            self.assertEqual(method, "POST")
            self.assertIn("selfsubjectreviews", url)
            self.assertEqual(ca_pem, "SYNTHETIC-CA-PEM")
            if headers.get("Authorization") == "Bearer good-oidc":
                return HttpResponse(
                    status=201,
                    headers={},
                    body=json.dumps({"status": {"userInfo": {"username": "oidc:alice@example.org"}}}),
                    peer_cert_sans=("alpha.streams.nordwerk.example.org", "vc-alpha.stream-alpha.svc"),
                )
            return HttpResponse(
                status=401,
                headers={},
                body="unauthorized",
                peer_cert_sans=("alpha.streams.nordwerk.example.org", "vc-alpha.stream-alpha.svc"),
            )

        # U20 fails if ONLY control plane data-* PVC exists (no synced virtual PVC)
        ex_no_vpvc = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: fake_kubectl(a, t, virtual_pvc_present=False), http_requester=fake_http)
        self.assertEqual(ex_no_vpvc.probe_u20_live().failure_code, "U20_PVC_BIND_FAILED")

        ex_ok = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: fake_kubectl(a, t, virtual_pvc_present=True), http_requester=fake_http)
        self.assertEqual(ex_ok.probe_u20_live().status, "PASS")
        self.assertEqual(ex_ok.probe_u11_live().status, "PASS")
        self.assertEqual(ex_ok.probe_u22_live(valid_oidc_token="good-oidc").status, "PASS")
        self.assertEqual(ex_ok.probe_u22_live(valid_oidc_token="").failure_code, "U22_OIDC_TOKEN_NOT_PRESERVED")

    def test_cli_dry_run_and_observations_json_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "dry-report.json"
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = early_cli.main(
                    ["--dry-run", "--profile", "namespace-sandbox", "--report-out", str(report_path)],
                    preflight_override=_ok_preflight(),
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(validate_report(payload), [])
            self.assertEqual(payload["overallStatus"], "PASS")
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), payload)

            # Unknown key in observations JSON returns clean exit code 2 without uncaught TypeError (M2)
            bad_obs_file = Path(tmpdir) / "bad-obs.json"
            bad_obs_file.write_text(json.dumps({"U4": {"unknown_key": 1}}), encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_bad = early_cli.main(
                    ["--profile", "dev-host", "--confirm-dev-host", "--observations-json", str(bad_obs_file), "--facts", "U4"],
                    preflight_override=_ok_preflight("standing-dev-host"),
                )
            self.assertEqual(rc_bad, 2)
            self.assertIn("invalid observation fields", err_buf.getvalue())

            # Full passing observations file -> exit 0; planted U4 private key -> exit 1
            obs_dicts = {fid: dict(val.__dict__) for fid, val in _all_passing_observations().items()}
            pass_file = Path(tmpdir) / "pass-obs.json"
            pass_file.write_text(json.dumps(obs_dicts), encoding="utf-8")
            out_pass = io.StringIO()
            with contextlib.redirect_stdout(out_pass):
                rc_pass = early_cli.main(
                    ["--profile", "dev-host", "--confirm-dev-host", "--observations-json", str(pass_file), "--no-u21"],
                    preflight_override=_ok_preflight("standing-dev-host"),
                )
            self.assertEqual(rc_pass, 0)
            rep_pass = json.loads(out_pass.getvalue())
            self.assertEqual(validate_report(rep_pass), [])
            self.assertIn("observations:pass-obs.json sha256=", rep_pass["facts"][0]["detail"])

            fault_dicts = copy.deepcopy(obs_dicts)
            fault_dicts["U4"]["jwks_payload"]["keys"][0]["d"] = "leaked-d"
            fail_file = Path(tmpdir) / "fail-obs.json"
            fail_file.write_text(json.dumps(fault_dicts), encoding="utf-8")
            out_fail = io.StringIO()
            with contextlib.redirect_stdout(out_fail):
                rc_fail = early_cli.main(
                    ["--profile", "dev-host", "--confirm-dev-host", "--observations-json", str(fail_file), "--no-u21"],
                    preflight_override=_ok_preflight("standing-dev-host"),
                )
            self.assertEqual(rc_fail, 1)
            rep_fail = json.loads(out_fail.getvalue())
            self.assertEqual(rep_fail["overallStatus"], "FAIL")

    def test_sandbox_executor_teardown_leak_fails_overall_report(self) -> None:
        class _LeakingSandboxStub(NamespaceSandboxExecutor):
            def execute(
                self,
                *,
                selected_facts: Sequence[str] | None = None,
                include_u21: bool = True,
                pr_number: int = 10,
            ) -> tuple[list[ProbeResult], TeardownAuditResult, tuple[str, ...]]:
                results = [
                    ProbeResult(fact_id=fid, status="PASS", elapsed_ms=10, stream_names=("ws2b-mock",), detail="ok")
                    for fid in SANDBOX_FEASIBLE_FACT_IDS
                ]
                leaked = TeardownAuditResult(
                    ok=False,
                    pr_number=pr_number,
                    streams=("ws2b-mock",),
                    stages_completed=("vcluster-delete", "post-teardown-owned-leak-audit"),
                    leaked_objects=(LeakedObject("PersistentVolumeClaim", "data-vc-ws2b-mock-0", self.namespace, "namespaced", "leftover PVC"),),
                    scan_errors=(),
                    elapsed_ms=25,
                )
                return results, leaked, ("ws2b-mock",)

        rc, report = execute_early_probes(
            profile=ProbeProfile.NAMESPACE_SANDBOX,
            dry_run=False,
            namespace="agent1",
            preflight_override=_ok_preflight(),
            sandbox_executor=_LeakingSandboxStub(namespace="agent1"),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["overallStatus"], "FAIL")
        self.assertFalse(report["teardown"]["ok"])
        self.assertEqual(validate_report(report), [])


class TestDevHostLiveCollectors(unittest.TestCase):
    """Unit tests covering every real live collector in DevHostExecutor.execute_live (PASS, FAIL, and host-class deferrals)."""

    def _inst_doc(self) -> dict[str, Any]:
        doc = yaml.safe_load(NORDWERK_INST.read_text(encoding="utf-8"))
        ring = load_ring_defaults()["defaultRing"]["images"]
        doc["installation"]["rings"]["0"]["images"]["vcluster"] = str(ring["vcluster"]["ref"])
        doc["installation"]["rings"]["0"]["images"]["kubernetes"] = str(ring["kubernetes"]["ref"])
        doc["installation"]["rings"]["0"]["images"]["coredns"] = str(ring["coredns"]["ref"])
        return doc

    def _noop_pf(self, release: str) -> tuple[Any, int]:
        return types.SimpleNamespace(close=lambda: None), 18443

    def test_execute_live_has_zero_not_measured_stubs_across_all_16_ws2b_facts(self) -> None:
        inst_doc = self._inst_doc()

        def fail_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            return CommandResult(1, "", "not found")

        def missing_crd_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            return CommandResult(1, "", 'error: the server doesn\'t have a resource type "crd"')

        def fail_http(method: str, url: str, headers: Any, body: Any, ca: str | None) -> HttpResponse:
            return HttpResponse(status=0, headers={}, body="connection refused")

        # Verify EKS_DEV_HOST fails closed on BOTH generic 404 AND missing-CRD errors (never defers, M6).
        for runner_fn in (fail_kubectl, missing_crd_kubectl):
            ex = DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                host_class=HostClass.EKS_DEV_HOST,
                runner=runner_fn,
                http_requester=fail_http,
                port_forward_factory=self._noop_pf,
                poll_interval_seconds=0.0,
            )
            results = ex.execute_live(include_u21=False)
            self.assertEqual([r.fact_id for r in results], list(WS2B_OWNED_FACT_IDS))
            for res in results:
                self.assertEqual(res.status, "FAIL", f"{res.fact_id} must fail closed on EKS_DEV_HOST: {res}")
                self.assertIsNone(res.host_requirement)
                self.assertIsNotNone(res.failure_code)
                self.assertFalse(
                    str(res.failure_code).endswith("_NOT_MEASURED"),
                    f"{res.fact_id} unexpectedly fell back to NOT_MEASURED stub: {res}",
                )

    def test_probe_u1_live_pass_helm_and_secret_fallback_and_fail_cases(self) -> None:
        inst_doc = self._inst_doc()
        ring = load_ring_defaults()
        imgs = ring["defaultRing"]["images"]
        values = copy.deepcopy(ring["vclusterValuesDefaults"])
        cp_pod = _passing_restricted_pod(
            name="vc-alpha-0",
            images=(str(imgs["vcluster"]["ref"]),),
            init_images=(str(imgs["kubernetes"]["ref"]),),
        )
        cp_pod["status"] = {"conditions": [{"type": "Ready", "status": "True"}]}

        def make_runner(
            *,
            use_secret_fallback: bool = False,
            logs: str = "INFO ready",
            logs_rc: int = 0,
            telemetry_on: bool = False,
        ) -> Any:
            vals = copy.deepcopy(values)
            if telemetry_on:
                vals["telemetry"]["enabled"] = True
            cfg_b64 = base64.b64encode(yaml.safe_dump(vals).encode()).decode()

            def runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
                cmd = " ".join(argv)
                if argv[0] == "helm" and "get values" in cmd:
                    if use_secret_fallback:
                        return CommandResult(1, "", "Error: release: not found")
                    return CommandResult(0, json.dumps(vals), "")
                if "get pod vc-alpha-0" in cmd:
                    return CommandResult(0, json.dumps(cp_pod), "")
                if "logs vc-alpha-0" in cmd:
                    return CommandResult(logs_rc, logs if logs_rc == 0 else "", "" if logs_rc == 0 else "Forbidden: cannot read logs")
                if "get secret vc-config-vc-alpha" in cmd:
                    return CommandResult(0, json.dumps({"data": {"config.yaml": cfg_b64}}), "")
                return CommandResult(1, "", "not found")

            return runner

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_runner()).probe_u1_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_runner(use_secret_fallback=True)).probe_u1_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_runner(telemetry_on=True)).probe_u1_live().failure_code, "U1_TELEMETRY_ENABLED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_runner(logs="ERROR: vcluster.pro license required")).probe_u1_live().failure_code, "U1_LICENCE_ERROR")
        # M4: unreadable logs must fail closed rather than passing licence check.
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_runner(logs_rc=1)).probe_u1_live().failure_code, "U1_NOT_READY")

    def test_probe_u2_live_pass_and_fail_and_recovery_on_error(self) -> None:
        inst_doc = self._inst_doc()
        kc_b64 = base64.b64encode(_make_kubeconfig_yaml("https://vc-alpha.stream-alpha.svc:443").encode()).decode()

        def make_runner(*, preserve_state: bool = True, pvc_lost: bool = False, explode_while_sleeping: bool = False) -> tuple[Any, dict[str, Any]]:
            state: dict[str, Any] = {"replicas": 1, "sentinel": None, "scales": []}

            def runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
                cmd = " ".join(argv)
                if "get statefulset vc-alpha" in cmd:
                    if explode_while_sleeping and state["replicas"] == 0:
                        raise RuntimeError("simulated transient failure while sleeping")
                    return CommandResult(0, json.dumps({"spec": {"replicas": state["replicas"]}, "status": {"readyReplicas": state["replicas"]}}), "")
                if "get secret vc-alpha-access" in cmd:
                    return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
                if "create configmap" in cmd:
                    for tok in argv:
                        if tok.startswith("--from-literal=sentinel="):
                            state["sentinel"] = tok.split("=", 2)[2]
                    return CommandResult(0, "", "")
                if "scale statefulset vc-alpha" in cmd:
                    rep = 0 if "--replicas=0" in cmd else 1
                    state["replicas"] = rep
                    state["scales"].append(rep)
                    return CommandResult(0, "", "")
                if "get pod vc-alpha-0" in cmd and "-o name" in cmd:
                    return CommandResult(0, "" if state["replicas"] == 0 else "pod/vc-alpha-0\n", "")
                if "get pod vc-alpha-0" in cmd and "-o json" in cmd:
                    status = "True" if state["replicas"] == 1 else "False"
                    return CommandResult(0, json.dumps({"status": {"conditions": [{"type": "Ready", "status": status}]}}), "")
                if "get pvc data-vc-alpha-0" in cmd:
                    phase = "Lost" if pvc_lost else "Bound"
                    return CommandResult(0, json.dumps({"status": {"phase": phase}}), "")
                if "get configmap" in cmd:
                    val = state["sentinel"] if preserve_state else "wrong"
                    return CommandResult(0, json.dumps({"data": {"sentinel": val}}), "")
                if "delete configmap" in cmd:
                    return CommandResult(0, "", "")
                return CommandResult(1, "", f"unexpected: {cmd}")

            return runner, state

        def ok_https(kc: str, port: int, host: str, path: str, headers: Mapping[str, str]) -> HttpResponse:
            return HttpResponse(status=200, headers={}, body="ok")

        r_ok, st_ok = make_runner()
        res_ok = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=r_ok,
            port_forward_factory=self._noop_pf, https_getter=ok_https, poll_interval_seconds=0.0,
        ).probe_u2_live()
        self.assertEqual(res_ok.status, "PASS", res_ok.detail)
        self.assertEqual(st_ok["scales"], [0, 1])

        r_lost, _ = make_runner(preserve_state=False)
        res_lost = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=r_lost,
            port_forward_factory=self._noop_pf, https_getter=ok_https, poll_interval_seconds=0.0,
        ).probe_u2_live()
        self.assertEqual(res_lost.failure_code, "U2_STATE_LOST_AFTER_WAKE")

        r_pvc, _ = make_runner(pvc_lost=True)
        res_pvc = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=r_pvc,
            port_forward_factory=self._noop_pf, https_getter=ok_https, poll_interval_seconds=0.0,
        ).probe_u2_live()
        self.assertEqual(res_pvc.failure_code, "U2_PVC_LOST")

        # M6: exception while sleeping (replicas=0) MUST restore replicas=1 in finally:.
        r_err, st_err = make_runner(explode_while_sleeping=True)
        res_err = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=r_err,
            port_forward_factory=self._noop_pf, https_getter=ok_https, poll_interval_seconds=0.0,
        ).probe_u2_live()
        self.assertEqual(res_err.status, "FAIL")
        self.assertEqual(st_err["scales"], [0, 1])
        self.assertEqual(st_err["replicas"], 1)

    def test_probe_u3_live_pass_and_tamper_overwrite_and_removal_detection(self) -> None:
        inst_doc = self._inst_doc()
        kc_b64 = base64.b64encode(_make_kubeconfig_yaml("https://vc-alpha.stream-alpha.svc:443").encode()).decode()
        cp_pod = _passing_restricted_pod(name="vc-alpha-0", labels={"app": "vcluster"})

        def make_runner(
            *,
            allow_overwrite: bool = False,
            allow_remove: bool = False,
            missing_after_remove: bool = False,
            label_transport_fail: bool = False,
            explode_during_label: bool = False,
        ) -> tuple[Any, dict[str, Any]]:
            state: dict[str, Any] = {
                "tampered": False,
                "removed": False,
                "deleted": False,
                "applied_docs": [],
            }

            def runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
                cmd = " ".join(argv)
                if "get pod vc-alpha-0" in cmd:
                    return CommandResult(0, json.dumps(cp_pod), "")
                if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                    return CommandResult(0, json.dumps({"items": []}), "")
                if "get secret vc-alpha-access" in cmd:
                    return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
                if "apply -f" in cmd:
                    pf = Path(argv[argv.index("-f") + 1])
                    state["applied_docs"].append(yaml.safe_load(pf.read_text(encoding="utf-8")))
                    return CommandResult(0, "", "")
                if "label pod u3-spoof-" in cmd and "--overwrite" in cmd:
                    if explode_during_label:
                        raise RuntimeError("simulated mid-test failure")
                    if label_transport_fail:
                        return CommandResult(1, "", "Unable to connect to the server: EOF")
                    state["tampered"] = True
                    return CommandResult(0, "", "")
                if "label pod u3-spoof-" in cmd and f"{VCLUSTER_MARKER_LABEL}-" in cmd:
                    state["removed"] = True
                    return CommandResult(0, "", "")
                if "delete pod u3-norm-" in cmd:
                    state["deleted"] = True
                    return CommandResult(0, "", "")
                if "get pod u3-norm-" in cmd and "-o name" in cmd:
                    return CommandResult(0, "" if state["deleted"] else "pod/u3-norm", "")
                if "get pod u3-spoof-" in cmd and "-o name" in cmd:
                    return CommandResult(0, "" if state["deleted"] else "pod/u3-spoof", "")
                if "get pod u3-norm-" in cmd and "-o json" in cmd:
                    return CommandResult(0, json.dumps({"metadata": {"name": argv[argv.index("pod") + 1], "labels": {VCLUSTER_MARKER_LABEL: "vc-alpha", VCLUSTER_NAMESPACE_LABEL: "default"}}}), "")
                if "get pod u3-spoof-" in cmd and "-o json" in cmd:
                    if state["removed"] and missing_after_remove:
                        return CommandResult(1, "", "pods not found")
                    labels = {VCLUSTER_MARKER_LABEL: "vc-alpha", VCLUSTER_NAMESPACE_LABEL: "default"}
                    if state["tampered"] and allow_overwrite:
                        labels[VCLUSTER_MARKER_LABEL] = "evil-tamper"
                    if state["removed"] and allow_remove:
                        labels.pop(VCLUSTER_MARKER_LABEL, None)
                    return CommandResult(0, json.dumps({"metadata": {"name": argv[argv.index("pod") + 1], "labels": labels}}), "")
                return CommandResult(1, "", f"unexpected: {cmd}")

            return runner, state

        r_ok, st_ok = make_runner()
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_ok, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().status,
            "PASS",
        )
        # H6: usesKernel=True virtual pods MUST carry <labelPrefix>/task for CEL rule A5.
        self.assertEqual(len(st_ok["applied_docs"]), 2)
        for doc in st_ok["applied_docs"]:
            self.assertEqual(doc["metadata"]["labels"].get("ws.nordwerk.example.org/task"), "u3-probe")

        r_ow, _ = make_runner(allow_overwrite=True)
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_ow, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().failure_code,
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        )
        r_rm, _ = make_runner(allow_remove=True)
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_rm, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().failure_code,
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        )
        # H6: missing pod after label removal and transport error during kubectl label MUST fail closed.
        r_miss, _ = make_runner(missing_after_remove=True)
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_miss, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().failure_code,
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        )
        r_tf, _ = make_runner(label_transport_fail=True)
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_tf, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().failure_code,
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        )
        # H6: exception mid-test MUST still delete temporary virtual pods in finally:.
        r_exp, st_exp = make_runner(explode_during_label=True)
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_exp, port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u3_live().status,
            "FAIL",
        )
        self.assertTrue(st_exp["deleted"], "temporary U3 virtual pods must be cleaned up on exception")

    def test_probe_u4_u6_u7_live_pass_and_fail(self) -> None:
        inst_doc = self._inst_doc()
        kc_b64 = base64.b64encode(_make_kubeconfig_yaml("https://vc-alpha.stream-alpha.svc:443").encode()).decode()
        cp_pod = _passing_restricted_pod(name="vc-alpha-0")
        dns_pod = _passing_restricted_pod(name="coredns-0", labels={"app.kubernetes.io/name": "coredns"})
        rw_init_good = {
            "name": "vcluster-rewrite-hosts",
            "image": "mirror.gcr.io/library/alpine:3.24.4@sha256:" + ("a" * 64),
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 12345,
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }
        unrelated_init = {
            "name": "tenant-init",
            "image": "mirror.gcr.io/library/alpine:3.24.4@sha256:" + ("b" * 64),
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 1000,
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }

        def u4_u6_u7_runner(
            argv: Sequence[str],
            timeout: int = 30,
            *,
            coredns_can_create: bool = False,
            root_cp: bool = False,
            no_live_coredns: bool = False,
            dry_run_rc: int = 0,
            synced_inits: list[dict[str, Any]] | None = None,
        ) -> CommandResult:
            cmd = " ".join(argv)
            if argv[0] == "helm" and "template" in cmd:
                dep = {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "coredns"},
                    "spec": {"template": {"metadata": {"labels": {"app.kubernetes.io/name": "coredns"}}, "spec": dns_pod["spec"]}},
                }
                svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "kube-dns-x-kube-system-x-vc-alpha"}, "spec": {}}
                return CommandResult(0, yaml.safe_dump_all([dep, svc]), "")
            if "apply --dry-run=server" in cmd:
                return CommandResult(dry_run_rc, "", 'pods "x" is forbidden: violates PodSecurity "restricted:latest"' if dry_run_rc else "")
            if "get secret vc-alpha-access" in cmd or "get secret vc-alpha-coredns" in cmd:
                return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
            if "get namespaces" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            if "get clusterrolebindings" in cmd:
                return CommandResult(0, json.dumps({"items": [{"subjects": [{"kind": "ServiceAccount", "name": "coredns", "namespace": "kube-system"}], "roleRef": {"name": "view"}}]}), "")
            if "auth can-i list services" in cmd or "auth can-i list endpoints" in cmd:
                return CommandResult(0, "yes\n", "")
            if "auth can-i create pods" in cmd:
                return CommandResult(0, "yes\n" if coredns_can_create else "no\n", "")
            if "auth can-i get secrets" in cmd:
                return CommandResult(0, "no\n", "")
            if "get pod vc-alpha-0" in cmd:
                p = copy.deepcopy(cp_pod)
                if root_cp:
                    p["spec"]["containers"][0]["securityContext"]["runAsUser"] = 0
                return CommandResult(0, json.dumps(p), "")
            if "get pods" in cmd and "app.kubernetes.io/name=coredns" in cmd:
                return CommandResult(0, json.dumps({"items": [] if no_live_coredns else [dns_pod]}), "")
            if "get pods" in cmd and f"{VCLUSTER_MARKER_LABEL}=vc-alpha" in cmd:
                if synced_inits is not None:
                    return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1"}, "spec": {"initContainers": synced_inits}}]}), "")
                return CommandResult(0, json.dumps({"items": []}), "")
            return CommandResult(1, "", f"unexpected: {cmd}")

        good_jwks = lambda kc, p, h, path, hdrs: HttpResponse(200, {}, json.dumps({"keys": [{"kty": "RSA", "kid": "k1", "n": "abc", "e": "AQAB"}]}))
        leaked_jwks = lambda kc, p, h, path, hdrs: HttpResponse(200, {}, json.dumps({"keys": [{"kty": "RSA", "kid": "k1", "n": "abc", "e": "AQAB", "d": "priv"}]}))

        ex_ok = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u4_u6_u7_runner, port_forward_factory=self._noop_pf, https_getter=good_jwks)
        self.assertEqual(ex_ok.probe_u4_live().status, "PASS")
        self.assertEqual(ex_ok.probe_u6_live().status, "PASS")
        self.assertEqual(ex_ok.probe_u7_live().status, "PASS")

        ex_bad_u4 = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u4_u6_u7_runner, port_forward_factory=self._noop_pf, https_getter=leaked_jwks)
        self.assertEqual(ex_bad_u4.probe_u4_live().failure_code, "U4_PRIVATE_KEY_FIELD")

        ex_bad_u6 = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u4_u6_u7_runner(a, t, coredns_can_create=True), port_forward_factory=self._noop_pf)
        self.assertEqual(ex_bad_u6.probe_u6_live().failure_code, "U6_COREDNS_NOT_READONLY")

        ex_bad_u7 = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u4_u6_u7_runner(a, t, root_cp=True))
        self.assertEqual(ex_bad_u7.probe_u7_live().failure_code, "U7_CONTROL_PLANE_PSS_VIOLATION")

        # M3: NAMESPACE_SLOT dry-run fallback passes when rc=0, fails closed on non-zero rc, and filters initContainers strictly by name.
        ex_slot_u7 = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT,
            test_rewrite_hosts=True,
            runner=lambda a, t=30: u4_u6_u7_runner(a, t, no_live_coredns=True, synced_inits=[unrelated_init, rw_init_good]),
        )
        self.assertEqual(ex_slot_u7.probe_u7_live().status, "PASS")

        ex_slot_u7_dryfail = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT,
            runner=lambda a, t=30: u4_u6_u7_runner(a, t, no_live_coredns=True, dry_run_rc=1),
        )
        self.assertEqual(ex_slot_u7_dryfail.probe_u7_live().failure_code, "U7_API_PSA_WARNING")

        ex_slot_u7_wrong_init = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT,
            test_rewrite_hosts=True,
            runner=lambda a, t=30: u4_u6_u7_runner(a, t, no_live_coredns=True, synced_inits=[unrelated_init]),
        )
        self.assertEqual(ex_slot_u7_wrong_init.probe_u7_live().failure_code, "U7_REWRITE_HOSTS_UNOBSERVED")

    def test_probe_u5_u9_u10_u19_u23_u24_live_pass_and_fail(self) -> None:
        inst_doc = self._inst_doc()
        kc_b64 = base64.b64encode(_make_kubeconfig_yaml("https://vc-alpha.stream-alpha.svc:443").encode()).decode()
        sa_jwt = _make_fake_jwt({"iss": "https://sa.alpha.streams.nordwerk.example.org", "sub": "system:serviceaccount:default:default"})
        ring_vals = copy.deepcopy(load_ring_defaults()["vclusterValuesDefaults"])

        # --- U5 PASS & FAIL (M1: initContainer semver ignored, real foreign stream required, OIDC discovery checked) ---
        def u5_runner(argv: Sequence[str], timeout: int = 30, *, kc_ver: str = "26.6.1", has_foreign_ns: bool = True) -> CommandResult:
            cmd = " ".join(argv)
            if "get service idp-http -n id-sys" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"name": "idp-http"}}), "")
            if "get pods -n id-sys" in cmd:
                # Include an older initContainer to verify _extract_semver_from_pod_images ignores initContainers (M1).
                pod = {
                    "spec": {
                        "initContainers": [{"name": "wait-db", "image": "busybox:1.36.0"}],
                        "containers": [
                            {"name": "metrics", "image": "prom/exporter:1.2.0"},
                            {"name": "keycloak", "image": f"quay.io/keycloak/keycloak:{kc_ver}"},
                        ],
                    }
                }
                return CommandResult(0, json.dumps({"items": [pod]}), "")
            if "get namespaces -l ws.nordwerk.example.org/stream" in cmd:
                items = [{"metadata": {"labels": {"ws.nordwerk.example.org/stream": "alpha"}}}]
                if has_foreign_ns:
                    items.append({"metadata": {"labels": {"ws.nordwerk.example.org/stream": "beta"}}})
                return CommandResult(0, json.dumps({"items": items}), "")
            if "get secret vc-alpha-access" in cmd:
                return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
            if "create token default" in cmd:
                return CommandResult(0, sa_jwt, "")
            return CommandResult(1, "", f"unexpected: {cmd}")

        def u5_http(
            method: str,
            url: str,
            headers: Any,
            body: str | None,
            ca: str | None,
            *,
            accept_cross: bool = False,
            client_not_found: bool = False,
            no_private_key_jwt: bool = False,
        ) -> HttpResponse:
            if url.endswith("/.well-known/openid-configuration"):
                methods = ["client_secret_basic"] if no_private_key_jwt else ["private_key_jwt", "client_secret_basic"]
                return HttpResponse(200, {}, json.dumps({"token_endpoint_auth_methods_supported": methods}))
            if body and "stream-beta" in body:
                if accept_cross:
                    return HttpResponse(200, {}, json.dumps({"access_token": "bad"}))
                if client_not_found:
                    return HttpResponse(401, {}, json.dumps({"error": "invalid_client", "error_description": "Client not found"}))
                return HttpResponse(401, {}, json.dumps({"error": "invalid_client", "error_description": "Token verification failed"}))
            return HttpResponse(200, {}, json.dumps({"access_token": "good-tok"}))

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u5_runner, http_requester=u5_http, port_forward_factory=self._noop_pf).probe_u5_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u5_runner, http_requester=lambda *a: u5_http(*a, accept_cross=True), port_forward_factory=self._noop_pf).probe_u5_live().failure_code, "U5_CROSS_STREAM_ACCEPTED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u5_runner, http_requester=lambda *a: u5_http(*a, client_not_found=True), port_forward_factory=self._noop_pf).probe_u5_live().failure_code, "U5_CROSS_STREAM_ACCEPTED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u5_runner(a, t, has_foreign_ns=False), http_requester=u5_http, port_forward_factory=self._noop_pf).probe_u5_live().failure_code, "U5_CROSS_STREAM_ACCEPTED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u5_runner, http_requester=lambda *a: u5_http(*a, no_private_key_jwt=True), port_forward_factory=self._noop_pf).probe_u5_live().failure_code, "U5_STATIC_SECRET_OR_NON_STATIC_JWKS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u5_runner(a, t, kc_ver="26.5.9"), http_requester=u5_http, port_forward_factory=self._noop_pf).probe_u5_live().failure_code, "U5_KEYCLOAK_VERSION_TOO_OLD")

        # --- U9 PASS & FAIL (H3: real host service, actual virtual CoreDNS CM tamper + cleanup, comment handling, empty Corefile) ---
        def make_u9_runner(*, forwarder: bool = False, empty_cf: bool = False, leak_ext: bool = False, tamper_breaks_dns: bool = False) -> tuple[Any, dict[str, bool]]:
            u9_state = {"tampered": False, "cleaned": False}

            def runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
                cmd = " ".join(argv)
                if "get configmaps -n stream-alpha" in cmd:
                    if empty_cf:
                        return CommandResult(0, json.dumps({"items": []}), "")
                    cf = ".:1053 {\n  forward . 8.8.8.8\n}\n" if forwarder else "# no forward directive here\n.:1053 {\n  errors\n  kubernetes cluster.local\n}\n"
                    return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "coredns"}, "data": {"Corefile": cf}}]}), "")
                if "get service kube-dns-x-kube-system-x-vc-alpha" in cmd:
                    return CommandResult(0, json.dumps({"metadata": {"name": "kube-dns-x-kube-system-x-vc-alpha"}}), "")
                if "get service idp-http -n id-sys" in cmd:
                    return CommandResult(0, json.dumps({"metadata": {"name": "idp-http"}}), "")
                if "get pods -n stream-alpha -l vcluster.loft.sh/managed-by=vc-alpha" in cmd:
                    return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1"}}]}), "")
                if "get secret vc-alpha-access" in cmd:
                    return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
                if "get configmap coredns -n kube-system" in cmd:
                    return CommandResult(1, "", "configmaps coredns not found")
                if "apply -f" in cmd:
                    u9_state["tampered"] = True
                    return CommandResult(0, "", "")
                if "delete configmap coredns -n kube-system" in cmd:
                    u9_state["cleaned"] = True
                    return CommandResult(0, "", "")
                if "exec wl-1" in cmd:
                    if "example.com" in cmd:
                        if leak_ext or (tamper_breaks_dns and u9_state["tampered"]):
                            return CommandResult(0, "93.184.216.34", "")
                        return CommandResult(2, "", "")
                    if "idp-http.id-sys.svc.cluster.local" in cmd:
                        return CommandResult(2, "", "")
                    return CommandResult(0, "10.43.0.10", "")
                return CommandResult(1, "", f"unexpected: {cmd}")

            return runner, u9_state

        r_u9_ok, st_u9 = make_u9_runner()
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=r_u9_ok, port_forward_factory=self._noop_pf).probe_u9_live().status, "PASS")
        self.assertTrue(st_u9["tampered"] and st_u9["cleaned"], "U9 must apply and clean up virtual CoreDNS tamper CM")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_u9_runner(forwarder=True)[0], port_forward_factory=self._noop_pf).probe_u9_live().failure_code, "U9_COREFILE_HAS_FORWARDER")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_u9_runner(empty_cf=True)[0], port_forward_factory=self._noop_pf).probe_u9_live().failure_code, "U9_COREFILE_HAS_FORWARDER")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_u9_runner(leak_ext=True)[0], port_forward_factory=self._noop_pf).probe_u9_live().failure_code, "U9_EXTERNAL_OR_HOST_DNS_RESOLVED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=make_u9_runner(tamper_breaks_dns=True)[0], port_forward_factory=self._noop_pf).probe_u9_live().failure_code, "U9_VIRTUAL_ADMIN_BYPASSED_DNS")

        # --- U10 PASS & FAIL (H2: omitted/unreadable coredns.enabled fails closed; M2: idle own-pool probe pod flow) ---
        own_stream_doc = {"stream": {"pool": "own", "runtime": "sandboxed", "usesKernel": True, "ring": "0"}}
        wl_pod_u10 = _passing_restricted_pod(
            name="wl-x-default-x-vc-alpha",
            labels={VCLUSTER_MARKER_LABEL: "vc-alpha"},
            node_selector={"ws.nordwerk.example.org/pool": "alpha"},
            tolerations=[{"key": "ws.nordwerk.example.org/pool", "value": "alpha", "effect": "NoSchedule"}],
            runtime_class="kata",
            priority_class="workspace-workload",
        )
        dns_pod_u10 = _passing_restricted_pod(name="coredns-0", node_selector={"nw.example.org/pool": "control-plane"})

        def u10_runner(
            argv: Sequence[str],
            timeout: int = 30,
            *,
            coredns_enabled: bool | None = False,
            own_nodes: int = 0,
            synced_coredns_pod: bool = False,
            idle_create_probe: bool = False,
        ) -> CommandResult:
            cmd = " ".join(argv)
            if argv[0] == "helm" and "get values" in cmd:
                if coredns_enabled is None:
                    return CommandResult(1, "", "release not found")
                v = copy.deepcopy(ring_vals)
                v["controlPlane"]["coredns"]["enabled"] = coredns_enabled
                return CommandResult(0, json.dumps(v), "")
            if "get secret vc-config-vc-alpha" in cmd:
                return CommandResult(1, "", "not found")
            if "get pods -n stream-alpha -l vcluster.loft.sh/managed-by=vc-alpha" in cmd:
                if idle_create_probe:
                    return CommandResult(0, json.dumps({"items": []}), "")
                items = [wl_pod_u10]
                if synced_coredns_pod:
                    items.append(_passing_restricted_pod(name="coredns-abc-x-kube-system-x-vc-alpha"))
                return CommandResult(0, json.dumps({"items": items}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                return CommandResult(0, json.dumps({"items": [dns_pod_u10]}), "")
            if "get nodes -l ws.nordwerk.example.org/pool=alpha" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": f"n-{i}"}} for i in range(own_nodes)]}), "")
            if "get secret vc-alpha-access" in cmd:
                return CommandResult(0, json.dumps({"data": {"config": kc_b64}}), "")
            if "apply -f" in cmd or "delete pod u10-place-" in cmd:
                return CommandResult(0, "", "")
            if "get pod u10-place-" in cmd and "-o json" in cmd:
                return CommandResult(0, json.dumps(wl_pod_u10), "")
            if "get pod " in cmd and "-o name" in cmd:
                return CommandResult(0, "", "")
            return CommandResult(1, "", f"unexpected: {cmd}")

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=u10_runner).probe_u10_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=lambda a, t=30: u10_runner(a, t, idle_create_probe=True), port_forward_factory=self._noop_pf, poll_interval_seconds=0.0).probe_u10_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=lambda a, t=30: u10_runner(a, t, coredns_enabled=True)).probe_u10_live().failure_code, "U10_VCLUSTER_COREDNS_ENABLED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=lambda a, t=30: u10_runner(a, t, coredns_enabled=None)).probe_u10_live().failure_code, "U10_VCLUSTER_COREDNS_ENABLED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=lambda a, t=30: u10_runner(a, t, synced_coredns_pod=True)).probe_u10_live().failure_code, "U10_VCLUSTER_COREDNS_ENABLED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", stream_doc=own_stream_doc, runner=lambda a, t=30: u10_runner(a, t, own_nodes=2)).probe_u10_live().failure_code, "U10_OWN_POOL_NOT_SCALED_TO_ZERO")

        # --- U19 PASS & FAIL (H5: port 8080 health, nslookup -port=1053, NetworkPolicy CP port-8443 verification) ---
        valid_u19_netpols = [
            {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
            {
                "spec": {
                    "podSelector": {"matchLabels": {VCLUSTER_MARKER_LABEL: "vc-alpha"}},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "to": [{"podSelector": {"matchLabels": {"app": "vcluster", "release": "vc-alpha"}}}],
                            "ports": [{"protocol": "TCP", "port": 8443}],
                        }
                    ],
                }
            },
        ]

        def u19_runner(argv: Sequence[str], timeout: int = 30, *, non_api_open: bool = False, missing_netpol: bool = False, port_8080_open: bool = False) -> CommandResult:
            cmd = " ".join(argv)
            if "get pod vc-alpha-0" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"labels": {"app": "vcluster", "release": "vc-alpha"}}, "status": {"podIP": "10.42.0.10"}}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                return CommandResult(0, json.dumps({"items": [{"status": {"podIP": "10.42.0.11"}}]}), "")
            if "get pods -n stream-alpha -l vcluster.loft.sh/managed-by=vc-alpha" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1", "labels": {VCLUSTER_MARKER_LABEL: "vc-alpha"}}, "status": {"podIP": "10.42.0.12"}}]}), "")
            if "get networkpolicies.networking.k8s.io" in cmd:
                return CommandResult(0, json.dumps({"items": [] if missing_netpol else valid_u19_netpols}), "")
            if "exec wl-1" in cmd:
                if "10250" in cmd:
                    return CommandResult(0, "", "") if non_api_open else CommandResult(1, "", "refused")
                if "8080" in cmd:
                    return CommandResult(0, "", "") if port_8080_open else CommandResult(1, "", "refused")
                if "nslookup -port=1053" in cmd:
                    return CommandResult(0, "Address: 10.43.0.1\n", "")
                return CommandResult(0, "", "")
            if "exec vc-alpha-0" in cmd:
                return CommandResult(0, "", "")
            return CommandResult(1, "", f"unexpected: {cmd}")

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u19_runner).probe_u19_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u19_runner(a, t, non_api_open=True)).probe_u19_live().failure_code, "U19_CP_NON_API_PORT_EXPOSED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u19_runner(a, t, missing_netpol=True)).probe_u19_live().failure_code, "U19_CP_NON_API_PORT_EXPOSED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u19_runner(a, t, port_8080_open=True)).probe_u19_live().failure_code, "U19_COREDNS_NON_DNS_PORT_EXPOSED")

        # --- U23 PASS & FAIL (H1: no fabricated SVID, snapshot selector, empty podSelector: {}, exact A8 policy name) ---
        def u23_runner(
            argv: Sequence[str],
            timeout: int = 30,
            *,
            cp_has_csi: bool = False,
            a8_allows_other: bool = False,
            a8_unrelated_err: bool = False,
            empty_svid_read: bool = False,
            empty_pod_selector: bool = False,
            snap_has_csi: bool = False,
        ) -> CommandResult:
            cmd = " ".join(argv)
            if "get clusterspiffeids.spire.spiffe.io" in cmd:
                pod_sel: dict[str, Any] = {} if empty_pod_selector else {"matchLabels": {VCLUSTER_MARKER_LABEL: "vc-alpha"}}
                csid = {
                    "spec": {
                        "spiffeIDTemplate": "spiffe://trust.nordwerk.example.org/stream/alpha",
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "stream-alpha"}},
                        "podSelector": pod_sel,
                    }
                }
                return CommandResult(0, json.dumps({"items": [csid]}), "")
            if "get namespace stream-alpha" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"name": "stream-alpha", "labels": {"kubernetes.io/metadata.name": "stream-alpha"}}}), "")
            if "get pods -n stream-alpha -l vcluster.loft.sh/managed-by=vc-alpha" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "wl-1", "labels": {VCLUSTER_MARKER_LABEL: "vc-alpha"}}, "spec": {"volumes": [{"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}]}}]}), "")
            if "exec wl-1" in cmd:
                return CommandResult(0, "" if empty_svid_read else "spiffe://trust.nordwerk.example.org/stream/alpha\n", "")
            if "get pod vc-alpha-0" in cmd:
                vols = [{"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}] if cp_has_csi else []
                return CommandResult(0, json.dumps({"metadata": {"name": "vc-alpha-0", "labels": {"app": "vcluster"}}, "spec": {"volumes": vols}}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=control-plane-snapshot" in cmd:
                vols = [{"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}] if snap_has_csi else []
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "snap-1", "labels": {"app.kubernetes.io/name": "control-plane-snapshot"}}, "spec": {"volumes": vols}}]}), "")
            if "create --dry-run=server" in cmd:
                if "u23-other-csi" in cmd and a8_allows_other:
                    return CommandResult(0, "pod/u23-other-csi created (server dry run)", "")
                if a8_unrelated_err:
                    return CommandResult(1, "", "Error from server (Forbidden): stream-alpha8 rbac denied")
                return CommandResult(1, "", 'pods is forbidden: ValidatingAdmissionPolicy "workspace-admission-a8-pod-security-csi" denied')
            return CommandResult(1, "", f"unexpected: {cmd}")

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u23_runner).probe_u23_live().status, "PASS")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, cp_has_csi=True)).probe_u23_live().failure_code, "U23_LAYER_POD_RECEIVED_SVID")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, snap_has_csi=True)).probe_u23_live().failure_code, "U23_LAYER_POD_RECEIVED_SVID")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, empty_pod_selector=True)).probe_u23_live().failure_code, "U23_LAYER_POD_RECEIVED_SVID")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, empty_svid_read=True)).probe_u23_live().failure_code, "U23_WORKLOAD_SVID_MISMATCH")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, a8_allows_other=True)).probe_u23_live().failure_code, "U23_A8_ALLOWED_OTHER_CSI_DRIVER")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u23_runner(a, t, a8_unrelated_err=True)).probe_u23_live().failure_code, "U23_A8_ALLOWED_OTHER_CSI_DRIVER")

        # --- U24 PASS & FAIL (H4: explicit commit_sha, separate kernel K6 SA OIDC exchange, envFrom/volume PAT scan, >0 ctrl pods) ---
        def _fake_jwt(claims: dict[str, Any]) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
            body = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
            sig = base64.urlsafe_b64encode(b"sig").rstrip(b"=").decode("ascii")
            return f"{hdr}.{body}.{sig}"

        _DEFAULT_INPUT_CM: Any = object()
        default_issuer = inst_doc["installation"]["identity"]["issuer"].rstrip("/")
        default_token_ep = f"{default_issuer}/protocol/openid-connect/token"

        def _valid_kernel_input(
            *,
            client_id: str = "kernel-k6-sa",
            scope: str = "",
            token_endpoint: str | None = None,
            assertion_file: str = "/var/run/nexus/forge-oidc/token",
            bundle: str = "/etc/nexus/edge-roots/ca.pem",
        ) -> dict[str, Any]:
            oidc: dict[str, Any] = {
                "token_endpoint": default_token_ep if token_endpoint is None else token_endpoint,
                "client_id": client_id,
                "assertion_file": assertion_file,
                "bundle": bundle,
            }
            if scope:
                oidc["scope"] = scope
            return {"forge": {"oidc": oidc}}

        def u24_runner(
            argv: Sequence[str],
            timeout: int = 30,
            *,
            static_pat: bool = False,
            git_token_file_env: bool = False,
            git_api_token_vol: bool = False,
            projected_pat_secret: bool = False,
            git_path_env: bool = False,
            kernel_forge_token_vol: bool = False,
            kernel_forge_token_mount: bool = False,
            kernel_sa_name: str = "kernel-k6-sa",
            kernel_oidc_vol: bool = True,
            kernel_oidc_aud: str | None = None,
            kernel_oidc_exp: int | None = 600,
            kernel_oidc_omit_exp: bool = False,
            kernel_oidc_readonly: bool = True,
            kernel_oidc_mount_path: str = "/var/run/nexus/forge-oidc",
            kernel_oidc_sidecar_mount: bool = False,
            kernel_edge_roots_vol: bool = True,
            kernel_edge_roots_readonly: bool = True,
            kernel_kube_api_access_vol: bool = False,
            kernel_input_cm: Any = _DEFAULT_INPUT_CM,
            kernel_split_input: bool = False,
            second_kernel_sa_name: str | None = None,
            second_kernel_input_cm: dict[str, Any] | None = None,
            oidc_scope: str | None = None,
            sidecar_oidc_scope: str | None = None,
            kernel_pat_vol: bool = False,
            no_ctrl_pods: bool = False,
            no_kern_pods: bool = False,
        ) -> CommandResult:
            eff_input_cm = _valid_kernel_input() if kernel_input_cm is _DEFAULT_INPUT_CM else kernel_input_cm
            cmd = " ".join(argv)
            if "get serviceaccount ws-controller-sa -n ws-ctrl" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"name": "ws-controller-sa"}}), "")
            if "get pods -n ws-ctrl" in cmd:
                if no_ctrl_pods:
                    return CommandResult(0, json.dumps({"items": []}), "")
                if static_pat:
                    env = [{"name": "FORGEJO_PAT", "value": "x"}]
                elif git_token_file_env:
                    env = [{"name": "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE", "value": "/var/run/git-token/token"}]
                else:
                    env = [{"name": "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID", "value": "c"}]
                    if git_path_env:
                        env.append({"name": "GIT_PATH", "value": "/usr/bin/git"})
                    if oidc_scope is not None:
                        env.append({"name": "WORKSPACE_CONTROLLER_OIDC_SCOPE", "value": oidc_scope})
                vols: list[dict[str, Any]] = []
                if git_api_token_vol:
                    vols.append({"name": "git-tok", "secret": {"secretName": "git-api-token"}})
                if projected_pat_secret:
                    vols.append(
                        {
                            "name": "bundle",
                            "projected": {"sources": [{"secret": {"name": "forge-token"}}]},
                        }
                    )
                containers: list[dict[str, Any]] = []
                if sidecar_oidc_scope is not None:
                    containers.append(
                        {
                            "name": "sidecar-proxy",
                            "env": [{"name": "WORKSPACE_CONTROLLER_OIDC_SCOPE", "value": sidecar_oidc_scope}],
                        }
                    )
                    containers.append({"name": "workspace-controller", "env": env})
                else:
                    containers.append({"name": "ctrl", "env": env})
                return CommandResult(0, json.dumps({"items": [{"spec": {"volumes": vols, "containers": containers}}]}), "")
            if "get pods -n kern-sys" in cmd:
                if no_kern_pods:
                    return CommandResult(0, json.dumps({"items": []}), "")

                def _make_kern_pod(sa_name: str, input_cm_name: str | None) -> dict[str, Any]:
                    vols_k: list[dict[str, Any]] = []
                    mounts_k: list[dict[str, Any]] = []
                    if kernel_oidc_vol:
                        aud = kernel_oidc_aud if kernel_oidc_aud is not None else default_issuer
                        sat_cfg: dict[str, Any] = {"audience": aud, "path": "token"}
                        if not kernel_oidc_omit_exp:
                            sat_cfg["expirationSeconds"] = kernel_oidc_exp
                        vols_k.append(
                            {
                                "name": "forge-oidc",
                                "projected": {"sources": [{"serviceAccountToken": sat_cfg}]},
                            }
                        )
                        mounts_k.append(
                            {
                                "name": "forge-oidc",
                                "mountPath": kernel_oidc_mount_path,
                                "readOnly": kernel_oidc_readonly,
                            }
                        )
                    if kernel_edge_roots_vol:
                        vols_k.append({"name": "edge-roots", "configMap": {"name": "kern-identity-roots"}})
                        mounts_k.append(
                            {
                                "name": "edge-roots",
                                "mountPath": "/etc/nexus/edge-roots",
                                "readOnly": kernel_edge_roots_readonly,
                            }
                        )
                    if kernel_kube_api_access_vol:
                        vols_k.append({"name": "kube-api-access-abc12", "projected": {"sources": []}})
                    if input_cm_name is not None:
                        if kernel_split_input and input_cm_name == "nexus-core-input":
                            vols_k.append(
                                {
                                    "name": "input",
                                    "projected": {
                                        "sources": [
                                            {"configMap": {"name": "nexus-core-input"}},
                                            {"configMap": {"name": "nexus-core-input-0"}},
                                            {"configMap": {"name": "nexus-core-input-1"}},
                                        ]
                                    },
                                }
                            )
                        else:
                            vols_k.append({"name": "input", "configMap": {"name": input_cm_name}})
                    if kernel_pat_vol:
                        vols_k.append({"name": "pat", "secret": {"secretName": "git-pat-secret"}})
                    if kernel_forge_token_vol:
                        vols_k.append({"name": "ftok", "secret": {"secretName": "forge-token"}})
                    if kernel_forge_token_mount:
                        mounts_k.append({"name": "custom-tok", "mountPath": "/var/run/nexus/forge-token", "readOnly": True})
                    k_containers: list[dict[str, Any]] = [{"name": "node", "volumeMounts": mounts_k}]
                    if kernel_oidc_sidecar_mount:
                        k_containers.append(
                            {
                                "name": "sidecar",
                                "volumeMounts": [
                                    {
                                        "name": "forge-oidc",
                                        "mountPath": "/var/run/nexus/forge-oidc",
                                        "readOnly": True,
                                    }
                                ],
                            }
                        )
                    return {
                        "spec": {
                            "automountServiceAccountToken": False,
                            "serviceAccountName": sa_name,
                            "volumes": vols_k,
                            "containers": k_containers,
                        }
                    }

                pods = [_make_kern_pod(kernel_sa_name, "nexus-core-input" if eff_input_cm is not None else None)]
                if second_kernel_sa_name is not None or second_kernel_input_cm is not None:
                    pods.append(
                        _make_kern_pod(
                            second_kernel_sa_name or kernel_sa_name,
                            "nexus-core-input-alt" if second_kernel_input_cm is not None else "nexus-core-input",
                        )
                    )
                return CommandResult(0, json.dumps({"items": pods}), "")
            if "get configmap nexus-core-input-alt -n kern-sys" in cmd and second_kernel_input_cm is not None:
                return CommandResult(0, json.dumps({"data": {"input.json": json.dumps(second_kernel_input_cm)}}), "")
            if "get configmap nexus-core-input -n kern-sys" in cmd and eff_input_cm is not None:
                raw_json = json.dumps(eff_input_cm).encode("utf-8")
                if kernel_split_input:
                    manifest = {"digest": "sha256:" + hashlib.sha256(raw_json).hexdigest(), "parts": 2}
                    return CommandResult(0, json.dumps({"data": {"manifest.json": json.dumps(manifest)}}), "")
                return CommandResult(0, json.dumps({"data": {"input.json": raw_json.decode("utf-8")}}), "")
            if "get configmap nexus-core-input-0 -n kern-sys" in cmd and eff_input_cm is not None and kernel_split_input:
                raw_json = json.dumps(eff_input_cm).encode("utf-8")
                mid = len(raw_json) // 2
                return CommandResult(0, json.dumps({"binaryData": {"part-0000": base64.b64encode(raw_json[:mid]).decode("ascii")}}), "")
            if "get configmap nexus-core-input-1 -n kern-sys" in cmd and eff_input_cm is not None and kernel_split_input:
                raw_json = json.dumps(eff_input_cm).encode("utf-8")
                mid = len(raw_json) // 2
                return CommandResult(0, json.dumps({"binaryData": {"part-0001": base64.b64encode(raw_json[mid:]).decode("ascii")}}), "")
            if "create token ws-controller-sa" in cmd:
                return CommandResult(0, sa_jwt, "")
            if f"create token {kernel_sa_name} -n kern-sys" in cmd:
                return CommandResult(0, sa_jwt, "")
            return CommandResult(1, "", f"unexpected: {cmd}")

        def u24_http(
            method: str,
            url: str,
            headers: Any,
            body: str | None,
            ca: str | None,
            *,
            miss_gate: bool = False,
            k6_denied: bool = False,
            require_ctrl_scope: str = "",
            require_kern_scope: str = "",
            require_kern_client_id: str = "",
            ctrl_token_override: str | None = None,
            git_calls_seen: list[str] | None = None,
        ) -> HttpResponse:
            if url.endswith("/protocol/openid-connect/token"):
                if body and (
                    "kernel-k6-sa" in body
                    or (require_kern_client_id and f"client_id={require_kern_client_id}" in body)
                ):
                    if require_kern_scope and f"scope={require_kern_scope}" not in body:
                        return HttpResponse(401, {}, "{}")
                    return HttpResponse(401, {}, "{}") if k6_denied else HttpResponse(200, {}, json.dumps({"access_token": "kern-oidc-tok"}))
                if require_ctrl_scope and (not body or f"scope={require_ctrl_scope}" not in body):
                    return HttpResponse(401, {}, "{}")
                tok = ctrl_token_override if ctrl_token_override is not None else "ctrl-oidc-tok"
                return HttpResponse(200, {}, json.dumps({"access_token": tok}))
            if git_calls_seen is not None:
                git_calls_seen.append(f"{method} {url}")
            if method == "GET" and url.endswith("/repos/nordwerk/declarations"):
                # Must be called with kernel's own OIDC token, NOT controller's token!
                if headers.get("Authorization") == "Bearer kern-oidc-tok":
                    return HttpResponse(200, {}, json.dumps({"full_name": "nordwerk/declarations"}))
                return HttpResponse(403, {}, "wrong principal")
            if method == "POST" and "/statuses/abcdef123456" in url:
                return HttpResponse(201, {}, "{}")
            if method == "GET" and url.endswith("/commits/abcdef123456/statuses"):
                ctxs = [{"context": "workspace/check"}] if miss_gate else [{"context": "workspace/check"}, {"context": "workspace/gate"}]
                return HttpResponse(200, {}, json.dumps(ctxs))
            return HttpResponse(404, {}, "not found")

        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u24_runner, http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").status, "PASS")
        # Non-PAT env var `GIT_PATH` must not false-positive as `GIT_PAT`.
        self.assertEqual(
            DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=lambda a, t=30: u24_runner(a, t, git_path_env=True),
                http_requester=u24_http,
            ).probe_u24_live(commit_sha="abcdef123456").status,
            "PASS",
        )
        # Configured WORKSPACE_CONTROLLER_OIDC_SCOPE on controller container is forwarded; sidecar env is ignored.
        self.assertEqual(
            DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=lambda a, t=30: u24_runner(a, t, oidc_scope="forgejo-api", sidecar_oidc_scope="kc-admin-api"),
                http_requester=lambda *a: u24_http(*a, require_ctrl_scope="forgejo-api"),
            ).probe_u24_live(commit_sha="abcdef123456").status,
            "PASS",
        )
        # Invalid, padded, or `kc-admin-api` WORKSPACE_CONTROLLER_OIDC_SCOPE fails closed BEFORE sending any Git request.
        for bad_scope in ("kc-admin-api", "forgejo-api kc-admin-api", " forgejo-api ", "forgejo-api\n"):
            git_calls: list[str] = []
            res_bad_scope = DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=lambda a, t=30, sc=bad_scope: u24_runner(a, t, oidc_scope=sc),
                http_requester=lambda *a, gc=git_calls: u24_http(*a, git_calls_seen=gc),
            ).probe_u24_live(commit_sha="abcdef123456")
            self.assertEqual(res_bad_scope.failure_code, "U24_OIDC_EXCHANGE_FAILED", bad_scope)
            self.assertFalse(any("/statuses/" in c for c in git_calls), (bad_scope, git_calls))
        # Returned Keycloak admin JWT (`kc-admin-api` prefix or `realm-management` or non-string `scope`) is refused BEFORE Git.
        for bad_jwt_claims in (
            {"scope": "basic kc-admin-api"},
            {"scope": "basic KC-ADMIN-API:write"},
            {"scope": ["kc-admin-api"]},
            {"scope": "forgejo-api", "resource_access": {"realm-management": {"roles": ["manage-clients"]}}},
            {"scope": "forgejo-api", "resource_access": ["realm-management"]},
        ):
            git_calls = []
            res_admin_jwt = DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=u24_runner,
                http_requester=lambda *a, tok=_fake_jwt(bad_jwt_claims), gc=git_calls: u24_http(*a, ctrl_token_override=tok, git_calls_seen=gc),
            ).probe_u24_live(commit_sha="abcdef123456")
            self.assertEqual(res_admin_jwt.failure_code, "U24_OIDC_EXCHANGE_FAILED", bad_jwt_claims)
            self.assertFalse(any("/statuses/" in c for c in git_calls), (bad_jwt_claims, git_calls))
        # Empty commit_sha must fail closed instead of mutating default_branch HEAD.
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u24_runner, http_requester=u24_http).probe_u24_live(commit_sha="").failure_code, "U24_STATUS_POST_FAILED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, static_pat=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, git_token_file_env=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, git_api_token_vol=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, projected_pat_secret=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, kernel_pat_vol=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, kernel_forge_token_vol=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, kernel_forge_token_mount=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATIC_PAT_USED")
        # Kernel K6 OIDC requirements (#162): dedicated non-default SA, projected forge-oidc volume (exact issuer, <= 600s, node-only readOnly mount),
        # edge-roots readOnly mount, zero kube-api-access-* volume, and mandatory input ConfigMap forge.oidc (forbidding forge.token, bad token_endpoint/bundle, and admin scopes).
        for label, runner_kw in (
            ("default-sa", {"kernel_sa_name": "default"}),
            ("missing-oidc-vol", {"kernel_oidc_vol": False}),
            ("wrong-aud", {"kernel_oidc_aud": "https://wrong-issuer.example.invalid"}),
            ("trailing-slash-aud", {"kernel_oidc_aud": f"{default_issuer}/"}),
            ("exp-over-600", {"kernel_oidc_exp": 601}),
            ("exp-omitted", {"kernel_oidc_omit_exp": True}),
            ("exp-none", {"kernel_oidc_exp": None}),
            ("oidc-writable", {"kernel_oidc_readonly": False}),
            ("oidc-wrong-mount", {"kernel_oidc_mount_path": "/var/run/nexus/other"}),
            ("oidc-trailing-slash-mount", {"kernel_oidc_mount_path": "/var/run/nexus/forge-oidc/"}),
            ("oidc-mounted-on-sidecar", {"kernel_oidc_sidecar_mount": True}),
            ("missing-edge-roots", {"kernel_edge_roots_vol": False}),
            ("edge-roots-writable", {"kernel_edge_roots_readonly": False}),
            ("kube-api-access-present", {"kernel_kube_api_access_vol": True}),
            ("missing-input-volume", {"kernel_input_cm": None}),
            ("bad-token-endpoint-origin", {"kernel_input_cm": _valid_kernel_input(token_endpoint="https://evil.example.invalid/protocol/openid-connect/token")}),
            ("bad-token-endpoint-path", {"kernel_input_cm": _valid_kernel_input(token_endpoint=f"{default_issuer}/../master/protocol/openid-connect/token")}),
            ("bad-bundle-path", {"kernel_input_cm": _valid_kernel_input(bundle="/etc/ssl/certs/ca.pem")}),
            ("forbidden-kc-admin-scope", {"kernel_input_cm": _valid_kernel_input(scope="kc-admin-api")}),
            ("forbidden-kc-admin-prefix-scope", {"kernel_input_cm": _valid_kernel_input(scope="KC-ADMIN-API:read")}),
            ("forbidden-realm-mgmt-scope", {"kernel_input_cm": _valid_kernel_input(scope="realm-management")}),
            ("multi-pod-differing-sa", {"second_kernel_sa_name": "other-kernel-sa"}),
            ("multi-pod-differing-input", {"second_kernel_input_cm": _valid_kernel_input(client_id="other-client")}),
        ):
            with self.subTest(k6_neg=label):
                res = DevHostExecutor(
                    installation_doc=inst_doc,
                    stream_name="alpha",
                    runner=lambda a, t=30, kw=runner_kw: u24_runner(a, t, **kw),
                    http_requester=u24_http,
                ).probe_u24_live(commit_sha="abcdef123456")
                self.assertEqual(res.failure_code, "U24_K6_OIDC_READ_FAILED", label)

        # Static `forge.token` in input ConfigMap must still be reported as U24_STATIC_PAT_USED
        # even when the pod lacks a `forge-oidc` volume (SF-C).
        self.assertEqual(
            DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=lambda a, t=30: u24_runner(
                    a,
                    t,
                    kernel_oidc_vol=False,
                    kernel_input_cm={"forge": {"token": "/var/run/nexus/forge-token/token"}},
                ),
                http_requester=u24_http,
            ).probe_u24_live(commit_sha="abcdef123456").failure_code,
            "U24_STATIC_PAT_USED",
        )

        # Empty identity.issuer fails closed at OIDC exchange (and kernel checks refuse empty issuer).
        empty_iss_inst = copy.deepcopy(inst_doc)
        empty_iss_inst["installation"]["identity"]["issuer"] = ""
        self.assertEqual(
            DevHostExecutor(
                installation_doc=empty_iss_inst,
                stream_name="alpha",
                runner=lambda a, t=30: u24_runner(a, t, kernel_oidc_aud=""),
                http_requester=u24_http,
            ).probe_u24_live(commit_sha="abcdef123456").failure_code,
            "U24_OIDC_EXCHANGE_FAILED",
        )

        for split_flag in (False, True):
            self.assertEqual(
                DevHostExecutor(
                    installation_doc=inst_doc,
                    stream_name="alpha",
                    runner=lambda a, t=30, sp=split_flag: u24_runner(
                        a,
                        t,
                        kernel_input_cm=_valid_kernel_input(
                            client_id="nexus-kernel",
                            scope="forgejo-kernel-api",
                        ),
                        kernel_split_input=sp,
                    ),
                    http_requester=lambda *a: u24_http(
                        *a,
                        require_kern_client_id="nexus-kernel",
                        require_kern_scope="forgejo-kernel-api",
                    ),
                ).probe_u24_live(commit_sha="abcdef123456").status,
                "PASS",
            )
        self.assertEqual(
            DevHostExecutor(
                installation_doc=inst_doc,
                stream_name="alpha",
                runner=lambda a, t=30: u24_runner(
                    a,
                    t,
                    kernel_input_cm={"forge": {"token": "/var/run/nexus/forge-token/token"}},
                ),
                http_requester=u24_http,
            ).probe_u24_live(commit_sha="abcdef123456").failure_code,
            "U24_STATIC_PAT_USED",
        )
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, no_ctrl_pods=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_OIDC_EXCHANGE_FAILED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=lambda a, t=30: u24_runner(a, t, no_kern_pods=True), http_requester=u24_http).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_K6_OIDC_READ_FAILED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u24_runner, http_requester=lambda *a: u24_http(*a, k6_denied=True)).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_K6_OIDC_READ_FAILED")
        self.assertEqual(DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u24_runner, http_requester=lambda *a: u24_http(*a, miss_gate=True)).probe_u24_live(commit_sha="abcdef123456").failure_code, "U24_STATUS_READBACK_MISSING")

    def test_host_class_structured_deferrals_and_observable_fail_closed_guards(self) -> None:
        inst_doc = self._inst_doc()
        ring_vals = copy.deepcopy(load_ring_defaults()["vclusterValuesDefaults"])

        def slot_kubectl(
            argv: Sequence[str],
            timeout: int = 30,
            *,
            expose_sa_token: bool = False,
            forwarder_cf: bool = False,
            omit_coredns_val: bool = False,
        ) -> CommandResult:
            cmd = " ".join(argv)
            if argv[0] == "helm" and "get values" in cmd:
                if omit_coredns_val:
                    return CommandResult(0, json.dumps({}), "")
                return CommandResult(0, json.dumps(ring_vals), "")
            if "get secret vc-config-vc-alpha" in cmd:
                return CommandResult(1, "", "not found")
            if "get configmaps" in cmd:
                items = [{"data": {"Corefile": ".:1053 { forward . 8.8.8.8 }"}}] if forwarder_cf else []
                return CommandResult(0, json.dumps({"items": items}), "")
            if "get pods" in cmd and f"{VCLUSTER_MARKER_LABEL}=vc-alpha" in cmd:
                items = [{"metadata": {"name": "wl-1"}, "spec": {"automountServiceAccountToken": True}}] if expose_sa_token else []
                return CommandResult(0, json.dumps({"items": items}), "")
            return CommandResult(1, "", "Error from server (Forbidden): cluster-scoped resource is forbidden")

        ex_slot = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            namespace="agent3",
            host_class=HostClass.NAMESPACE_SLOT,
            runner=slot_kubectl,
        )
        for fid in ("U8", "U10"):
            res = ex_slot.execute_live(selected_facts=(fid,), include_u21=False)[0]
            self.assertEqual(res.status, "SKIPPED")
            self.assertEqual(res.host_requirement, HostRequirement.NEEDS_EKS_CLASS_HOST.value)
            self.assertIn("[needs_eks_class_host]", res.to_evidence_entry().detail)
        for fid in ("U5", "U9", "U11", "U19", "U20", "U22", "U23", "U24"):
            res = ex_slot.execute_live(selected_facts=(fid,), include_u21=False)[0]
            self.assertEqual(res.status, "SKIPPED")
            self.assertEqual(res.host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)
            self.assertIn("[requires_cluster_admin_host]", res.to_evidence_entry().detail)

        # Observable violations in NAMESPACE_SLOT MUST fail closed before deferring (H2, M2).
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT, runner=lambda a, t=30: slot_kubectl(a, t, expose_sa_token=True)).probe_u8_live().failure_code,
            "U8_HOST_SA_TOKEN_EXPOSED",
        )
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT, runner=lambda a, t=30: slot_kubectl(a, t, forwarder_cf=True)).probe_u9_live().failure_code,
            "U9_COREFILE_HAS_FORWARDER",
        )
        self.assertEqual(
            DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", namespace="agent3", host_class=HostClass.NAMESPACE_SLOT, runner=lambda a, t=30: slot_kubectl(a, t, omit_coredns_val=True)).probe_u10_live().failure_code,
            "U10_VCLUSTER_COREDNS_ENABLED",
        )

        # Single-node k3s: verifies observable invariants BEFORE deferring on missing CRDs/services (H4, M2, M6).
        default_deny_np = {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}

        def bare_k3s(argv: Sequence[str], timeout: int = 30, *, omit_default_deny: bool = False) -> CommandResult:
            cmd = " ".join(argv)
            if argv[0] == "helm" and "get values" in cmd:
                return CommandResult(0, json.dumps(ring_vals), "")
            if "get networkpolicies.networking.k8s.io" in cmd:
                return CommandResult(0, json.dumps({"items": [] if omit_default_deny else [default_deny_np]}), "")
            if "get service idp-http -n id-sys" in cmd or "get serviceaccount ws-controller-sa -n ws-ctrl" in cmd:
                return CommandResult(1, "", 'Error from server (NotFound): resource not found')
            if "ciliumnetworkpolicies" in cmd or "nodepools.karpenter.sh" in cmd or "applicationsets.argoproj.io" in cmd or "tlsroutes.gateway.networking.k8s.io" in cmd or "clusterspiffeids.spire.spiffe.io" in cmd:
                return CommandResult(1, "", 'error: the server doesn\'t have a resource type "crd"')
            return CommandResult(0, json.dumps({"items": []}), "")

        ex_k3s = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            stream_doc={"stream": {"pool": "own", "runtime": "default", "usesKernel": True, "ring": "0"}},
            host_class=HostClass.SINGLE_NODE_K3S,
            runner=bare_k3s,
        )
        self.assertEqual(ex_k3s.probe_u5_live().host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)
        self.assertEqual(ex_k3s.probe_u8_live().host_requirement, HostRequirement.NEEDS_EKS_CLASS_HOST.value)
        self.assertEqual(ex_k3s.probe_u10_live().host_requirement, HostRequirement.NEEDS_EKS_CLASS_HOST.value)
        self.assertEqual(ex_k3s.probe_u11_live().host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)
        self.assertEqual(ex_k3s.probe_u22_live().host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)
        self.assertEqual(ex_k3s.probe_u23_live().host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)
        self.assertEqual(ex_k3s.probe_u24_live().host_requirement, HostRequirement.REQUIRES_CLUSTER_ADMIN_HOST.value)

        # Missing default-deny on SINGLE_NODE_K3S MUST fail closed instead of deferring on Cilium CRD (M2).
        ex_k3s_no_dd = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            host_class=HostClass.SINGLE_NODE_K3S,
            runner=lambda a, t=30: bare_k3s(a, t, omit_default_deny=True),
        )
        self.assertEqual(ex_k3s_no_dd.probe_u8_live().failure_code, "U8_DEFAULT_DENY_MISSING")

    def test_cli_dev_host_namespace_slot_bypasses_cluster_lease_and_passes_stream_file(self) -> None:
        ring_vals = copy.deepcopy(load_ring_defaults()["vclusterValuesDefaults"])
        lease_called = {"flag": False}

        class _ExplodingLeaseBackend(InMemoryLeaseBackend):
            def get_lease(self, name: str, namespace: str) -> Any:
                lease_called["flag"] = True
                raise AssertionError("namespace-slot dev-host run must not touch workspace-ci Lease")

        def slot_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = " ".join(argv)
            if argv[0] == "helm" and "get values" in cmd:
                return CommandResult(0, json.dumps(ring_vals), "")
            if "get configmaps" in cmd or "get pods" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            return CommandResult(1, "", "Forbidden")

        with tempfile.TemporaryDirectory(prefix="ws2b-cli-slot-") as tmpdir:
            stream_file = Path(tmpdir) / "stream.yaml"
            stream_file.write_text(
                yaml.safe_dump({"stream": {"name": "alpha", "pool": "own", "runtime": "default", "usesKernel": True, "ring": "0"}}),
                encoding="utf-8",
            )
            rc, report = execute_early_probes(
                profile=ProbeProfile.DEV_HOST,
                dry_run=False,
                confirm_dev_host=True,
                host_class=HostClass.NAMESPACE_SLOT,
                namespace="agent3",
                kube_context="slot-ctx",
                installation_path=NORDWERK_INST,
                stream_path=stream_file,
                selected_facts=("U8", "U10", "U11"),
                include_u21=False,
                command_runner=slot_runner,
                preflight_override=_ok_preflight(),
                lease_backend=_ExplodingLeaseBackend(),
            )
        self.assertFalse(lease_called["flag"], "H7: namespace-slot must not acquire workspace-ci Lease")
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["classification"]["preflightProfile"], "dev-slot-non-product")
        self.assertEqual(validate_report(report), [])

        # Missing --namespace with --host-class namespace-slot fails closed with ValueError.
        with self.assertRaises(ValueError):
            execute_early_probes(
                profile=ProbeProfile.DEV_HOST,
                dry_run=False,
                confirm_dev_host=True,
                host_class=HostClass.NAMESPACE_SLOT,
                kube_context="slot-ctx",
                installation_path=NORDWERK_INST,
                selected_facts=("U8",),
                include_u21=False,
                command_runner=slot_runner,
                preflight_override=_ok_preflight(),
            )

    def test_exec_probe_timeout_rc124_and_sandbox_values_stripping(self) -> None:
        inst_doc = self._inst_doc()
        # M4: rc=124 (subprocess timeout) must be classified as exec error (None), never network block (False).
        ex = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            runner=lambda a, t=30: CommandResult(124, "", "command timed out after 15s"),
        )
        ok, _ = ex._exec_probe("wl-1", "nc -z -w 2 10.0.0.1 443")
        self.assertIsNone(ok)

        # M6: render_sandbox_vcluster_values strips tlsRoute and oidc-auth from adapted values while leaving raw intact.
        rendered_raw = {
            "telemetry": {"enabled": False},
            "rbac": {"clusterRole": {"enabled": True}},
            "sync": {
                "fromHost": {"runtimeClasses": {"enabled": True}, "nodes": {"selector": {"labels": {"a": "b"}}}},
                "toHost": {"pods": {"priorityClassName": "workspace-workload", "runtimeClassName": "kata", "enforceTolerations": []}},
            },
            "networking": {"replicateServices": {"fromHost": [{"from": "a/b", "to": "c/d"}], "toHost": []}},
            "controlPlane": {
                "coredns": {"enabled": False},
                "tlsRoute": {"enabled": True},
                "distro": {"k8s": {"apiServer": {"extraArgs": ["--authentication-config=/etc/oidc/auth.yaml", "--service-account-issuer=https://sa.x.example.org"]}}},
                "statefulSet": {
                    "scheduling": {"podManagementPolicy": "OrderedReady"},
                    "resources": {"limits": {"cpu": "300m"}},
                    "persistence": {
                        "volumeClaim": {"storageClass": "gp3-retain", "retentionPolicy": "Retain"},
                        "addVolumes": [{"name": "oidc-auth", "configMap": {"name": "oidc-auth"}}],
                        "addVolumeMounts": [{"name": "oidc-auth", "mountPath": "/etc/oidc"}],
                    },
                },
            },
            "exportKubeConfig": {"additionalSecrets": [{"name": "vc-alpha-access", "namespace": "stream-alpha", "server": "https://old"}]},
        }
        raw_vals, adapted = render_sandbox_vcluster_values(
            stream_name="alpha",
            namespace="agent3",
            runner=lambda a, t=30: CommandResult(0, yaml.safe_dump(rendered_raw), ""),
        )
        self.assertTrue(raw_vals["controlPlane"]["tlsRoute"]["enabled"])
        self.assertFalse(adapted["controlPlane"]["tlsRoute"]["enabled"])
        self.assertNotIn("addVolumes", adapted["controlPlane"]["statefulSet"]["persistence"])
        self.assertNotIn("addVolumeMounts", adapted["controlPlane"]["statefulSet"]["persistence"])
        self.assertFalse(
            any(arg.startswith("--authentication-config=") for arg in adapted["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"])
        )

    def test_live_throwaway_host_regressions_coredns_u7_u8_u20_u23(self) -> None:
        from harness.probes.early.probes import _std_netpol_allows_cp_dns

        inst_doc = self._inst_doc()
        # 1. U7: NET_BIND_SERVICE allowed ONLY on layer-owned CoreDNS; NET_RAW rejected on CoreDNS;
        #    NET_BIND_SERVICE STILL rejected on control-plane pod and rewriteHosts initContainer.
        obs = _all_passing_observations()
        u7: U7Observation = obs["U7"]
        dns_net_bind = copy.deepcopy(u7.coredns_pod)
        dns_net_bind["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE"]
        self.assertEqual(evaluate_u7(U7Observation(**{**u7.__dict__, "coredns_pod": dns_net_bind})).status, "PASS")

        dns_net_raw = copy.deepcopy(u7.coredns_pod)
        dns_net_raw["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE", "NET_RAW"]
        self.assertEqual(
            evaluate_u7(U7Observation(**{**u7.__dict__, "coredns_pod": dns_net_raw})).failure_code,
            "U7_COREDNS_PSS_VIOLATION",
        )

        cp_net_bind = copy.deepcopy(u7.control_plane_pod)
        cp_net_bind["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE"]
        self.assertEqual(
            evaluate_u7(U7Observation(**{**u7.__dict__, "control_plane_pod": cp_net_bind})).failure_code,
            "U7_CONTROL_PLANE_PSS_VIOLATION",
        )

        # 2. U8: allow-control-plane-to-workloads (same-namespace podSelector, omitted ports for webhook callbacks)
        #    MUST NOT trigger false-positive U8_CP_DNS_FILTER_BYPASSED, while egress to kube-system or ipBlock MUST.
        cp_labels = {"app": "vcluster", "release": "vc-alpha"}
        np_same_ns_workloads = {
            "metadata": {"name": "allow-control-plane-to-workloads"},
            "spec": {
                "podSelector": {"matchLabels": cp_labels},
                "egress": [{"to": [{"podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": "vc-alpha"}}}]}],
            },
        }
        self.assertFalse(_std_netpol_allows_cp_dns([np_same_ns_workloads], cp_labels=cp_labels, host_dns_port=53))

        np_kube_sys_dns = {
            "metadata": {"name": "bad-cp-dns"},
            "spec": {
                "podSelector": {"matchLabels": cp_labels},
                "egress": [
                    {
                        "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                        "ports": [{"protocol": "UDP", "port": 53}],
                    }
                ],
            },
        }
        self.assertTrue(_std_netpol_allows_cp_dns([np_same_ns_workloads, np_kube_sys_dns], cp_labels=cp_labels, host_dns_port=53))

        np_unrestricted_ip = {
            "metadata": {"name": "bad-cp-ip"},
            "spec": {
                "podSelector": {"matchLabels": cp_labels},
                "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
            },
        }
        self.assertTrue(_std_netpol_allows_cp_dns([np_unrestricted_ip], cp_labels=cp_labels, host_dns_port=53))

        # 3. U20: vCluster 0.37.7 names the syncer ClusterRole `vc-<release>-v-<namespace>`, AND
        # probe_u20_live audits ALL ClusterRoleBindings & cross-namespace RoleBindings unconditionally.
        def _make_u20_runner(
            *, extra_cluster_admin_crb: bool = False, extra_cross_ns_rb: bool = False
        ) -> Callable[[Sequence[str], int], CommandResult]:
            def _runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
                cmd = " ".join(argv)
                if "get pod vc-alpha-0 -n stream-alpha" in cmd:
                    return CommandResult(0, json.dumps({"spec": {"serviceAccountName": "vc-alpha"}}), "")
                if "get clusterrole vc-vc-alpha-v-stream-alpha" in cmd:
                    return CommandResult(
                        0,
                        json.dumps({
                            "metadata": {"name": "vc-vc-alpha-v-stream-alpha"},
                            "rules": [
                                {"apiGroups": ["node.k8s.io"], "resources": ["runtimeclasses"], "verbs": ["get", "list", "watch"]},
                                {"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "list", "watch"]},
                            ],
                        }),
                        "",
                    )
                if "get clusterrole cluster-admin" in cmd:
                    return CommandResult(
                        0,
                        json.dumps({
                            "metadata": {"name": "cluster-admin"},
                            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                        }),
                        "",
                    )
                if "get clusterrolebindings.rbac.authorization.k8s.io" in cmd:
                    items = []
                    if extra_cluster_admin_crb:
                        items.append({
                            "metadata": {"name": "rogue-syncer-admin"},
                            "subjects": [{"kind": "ServiceAccount", "name": "vc-alpha", "namespace": "stream-alpha"}],
                            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        })
                    return CommandResult(0, json.dumps({"items": items}), "")
                if "get rolebindings.rbac.authorization.k8s.io" in cmd:
                    items = []
                    if extra_cross_ns_rb:
                        items.append({
                            "metadata": {"name": "rogue-foreign-rb", "namespace": "kube-system"},
                            "subjects": [{"kind": "ServiceAccount", "name": "vc-alpha", "namespace": "stream-alpha"}],
                            "roleRef": {"kind": "Role", "name": "secret-reader"},
                        })
                    return CommandResult(0, json.dumps({"items": items}), "")
                if "auth can-i get" in cmd:
                    return CommandResult(1, "no\n", "")
                if "get pvc -n stream-alpha" in cmd:
                    return CommandResult(
                        0,
                        json.dumps({
                            "items": [{
                                "metadata": {"name": "probe-pvc-x-default-x-vc-alpha", "labels": {"vcluster.loft.sh/managed-by": "vc-alpha"}},
                                "spec": {"storageClassName": "gp3-retain"},
                                "status": {"phase": "Bound"},
                            }]
                        }),
                        "",
                    )
                return CommandResult(1, "", "not found")

            return _runner

        ex_u20 = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=_make_u20_runner())
        res_u20 = ex_u20.probe_u20_live()
        self.assertEqual(res_u20.status, "PASS", msg=res_u20.detail)

        res_u20_crb = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=_make_u20_runner(extra_cluster_admin_crb=True)
        ).probe_u20_live()
        self.assertEqual(res_u20_crb.status, "FAIL", msg=res_u20_crb.detail)

        res_u20_rb = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=_make_u20_runner(extra_cross_ns_rb=True)
        ).probe_u20_live()
        self.assertEqual(res_u20_rb.status, "FAIL", msg=res_u20_rb.detail)

        # 3b. _find_coredns_pod rejects tenant-synced pods spoofing app.kubernetes.io/name=coredns.
        def _spoofed_coredns_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = " ".join(argv)
            if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                self.assertIn("!vcluster.loft.sh/managed-by", cmd)
                return CommandResult(
                    0,
                    json.dumps({
                        "items": [
                            {
                                "metadata": {
                                    "name": "evil-synced-x-default-x-vc-alpha",
                                    "labels": {
                                        "app.kubernetes.io/name": "coredns",
                                        "app.kubernetes.io/instance": "vc-alpha",
                                        "vcluster.loft.sh/managed-by": "vc-alpha",
                                    },
                                },
                                "status": {"phase": "Running"},
                            },
                            {
                                "metadata": {
                                    "name": "coredns-real-1",
                                    "labels": {
                                        "app.kubernetes.io/name": "coredns",
                                        "app.kubernetes.io/instance": "vc-alpha",
                                    },
                                },
                                "status": {"phase": "Running"},
                            },
                        ]
                    }),
                    "",
                )
            return CommandResult(1, "", "not found")

        found_dns = DevHostExecutor(
            installation_doc=inst_doc, stream_name="alpha", runner=_spoofed_coredns_runner
        )._find_coredns_pod()
        self.assertIsNotNone(found_dns)
        assert found_dns is not None
        self.assertEqual(found_dns["metadata"]["name"], "coredns-real-1")

        # 3c. _std_netpol_allows_cp_dns fails closed on matchExpressions and custom namespace labels.
        np_expr_dns = {
            "metadata": {"name": "bad-cp-expr-dns"},
            "spec": {
                "podSelector": {"matchLabels": cp_labels},
                "egress": [
                    {
                        "to": [{
                            "namespaceSelector": {
                                "matchExpressions": [
                                    {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["kube-system"]}
                                ]
                            }
                        }],
                        "ports": [{"protocol": "UDP", "port": 53}],
                    }
                ],
            },
        }
        np_custom_ns_label = {
            "metadata": {"name": "bad-cp-custom-ns-dns"},
            "spec": {
                "podSelector": {"matchLabels": cp_labels},
                "egress": [
                    {
                        "to": [{"namespaceSelector": {"matchLabels": {"tier": "system"}}}],
                        "ports": [{"protocol": "UDP", "port": 53}],
                    }
                ],
            },
        }
        self.assertTrue(_std_netpol_allows_cp_dns([np_expr_dns], cp_labels=cp_labels, host_dns_port=53))
        self.assertTrue(
            _std_netpol_allows_cp_dns(
                [np_custom_ns_label],
                cp_labels=cp_labels,
                host_dns_port=53,
                host_dns_ns_labels={"kubernetes.io/metadata.name": "kube-system", "tier": "system"},
            )
        )

        # 4. U23: host-side X.509 SAN URI decode via standard openssl x509 CLI (no private CPython API).
        with tempfile.TemporaryDirectory(prefix="test-u23-svid-") as cert_dir:
            cert_path = Path(cert_dir) / "svid.pem"
            key_path = Path(cert_dir) / "svid.key"
            gen = subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=spiffe-probe-test",
                    "-addext",
                    "subjectAltName=URI:spiffe://trust.nordwerk.example.org/stream/alpha",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            _ = gen
            real_svid_pem = cert_path.read_text(encoding="utf-8")

        def u23_pem_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = " ".join(argv)
            if "get clusterspiffeids.spire.spiffe.io" in cmd:
                return CommandResult(
                    0,
                    json.dumps({
                        "items": [{
                            "metadata": {"name": "workspace-stream-alpha"},
                            "spec": {
                                "spiffeIDTemplate": "spiffe://trust.nordwerk.example.org/stream/alpha",
                                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "stream-alpha"}},
                                "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": "vc-alpha"}},
                            },
                        }]
                    }),
                    "",
                )
            if "get namespace stream-alpha" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"name": "stream-alpha", "labels": {"kubernetes.io/metadata.name": "stream-alpha"}}}), "")
            if "get pods -n stream-alpha -l vcluster.loft.sh/managed-by=vc-alpha" in cmd:
                return CommandResult(
                    0,
                    json.dumps({
                        "items": [{
                            "metadata": {"name": "wl-0", "labels": {"vcluster.loft.sh/managed-by": "vc-alpha"}},
                            "spec": {"volumes": [{"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}]},
                        }]
                    }),
                    "",
                )
            if "exec wl-0 -n stream-alpha" in cmd:
                if "svid.uri" in cmd:
                    return CommandResult(0, "", "")
                if "cat /var/run/spiffe/svid.pem" in cmd:
                    return CommandResult(0, real_svid_pem, "")
            if "get pod vc-alpha-0" in cmd:
                return CommandResult(0, json.dumps({"metadata": {"name": "vc-alpha-0", "labels": {"app": "vcluster"}}, "spec": {}}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=coredns" in cmd:
                return CommandResult(0, json.dumps({"items": [{"metadata": {"name": "coredns-0", "labels": {"app.kubernetes.io/name": "coredns"}}, "spec": {}}]}), "")
            if "get pods -n stream-alpha -l app.kubernetes.io/name=control-plane-snapshot" in cmd:
                return CommandResult(0, json.dumps({"items": []}), "")
            if "create --dry-run=server" in cmd:
                return CommandResult(1, "", 'pods "x" is forbidden: ValidatingAdmissionPolicy \'workspace-admission-a8-pod-security-csi\' denied request')
            return CommandResult(1, "", "not found")

        res_u23 = DevHostExecutor(installation_doc=inst_doc, stream_name="alpha", runner=u23_pem_runner).probe_u23_live()
        self.assertEqual(res_u23.status, "PASS", msg=res_u23.detail)


if __name__ == "__main__":
    unittest.main()
