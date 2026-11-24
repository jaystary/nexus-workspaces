# Feature: WS2b
"""Comprehensive unit, planted-fault negative, CLI safety, and mock executor tests for WS2b early probes."""

from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import types
from typing import Any, Sequence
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
            vcluster_version="0.37.7",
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


def _ok_preflight(profile: str = "namespace-sandbox", mode: str = "dry-run") -> PreflightSummary:
    return PreflightSummary(
        status="PASS",
        profile=profile,
        mode=mode,
        elapsed_ms=5,
        total=5,
        applicable=5,
        passed=5,
        failed=0,
        skipped=0,
        detail="test preflight pass",
    )


def _fail_preflight(profile: str = "namespace-sandbox", mode: str = "live") -> PreflightSummary:
    return PreflightSummary(
        status="FAIL",
        profile=profile,
        mode=mode,
        elapsed_ms=5,
        total=5,
        applicable=5,
        passed=4,
        failed=1,
        skipped=0,
        detail="simulated preflight RBAC failure",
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
        self.assertEqual(audit_pod_restricted_pss(dns_pod), [])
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
        assert_fail(evaluate_u1(U1Observation(**{**u1.__dict__, "vcluster_version": "0.31.0"})), "U1_UNPINNED_VERSION")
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
            preflight_override=_fail_preflight("namespace-sandbox", "live"),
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
        self.assertIn("[U1_NOT_MEASURED]", u1_entry["detail"])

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

        # Run _cleanup_sandbox with a fake runner containing BOTH an unrelated pod and an owned leftover PVC.
        deleted_cmds: list[list[str]] = []
        pvc_deleted = {"done": False}

        def fake_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = list(argv)
            if cmd[0] == "vcluster" and cmd[1] == "delete":
                return CommandResult(0, "", "")
            if cmd[0] == "kubectl" and cmd[1] == "delete":
                deleted_cmds.append(cmd)
                if f"data-{release}-0" in cmd:
                    pvc_deleted["done"] = True
                return CommandResult(0, "", "")
            if cmd[0] == "kubectl" and cmd[1] == "get":
                plural = cmd[2]
                if plural == "pods":
                    return CommandResult(0, json.dumps({"items": [{"kind": "Pod", "metadata": {"name": "other-team-worker-xyz", "namespace": "agent1", "labels": {"app": "other"}}}]}), "")
                if plural == "persistentvolumeclaims" and not pvc_deleted["done"]:
                    return CommandResult(0, json.dumps({"items": [{"kind": "PersistentVolumeClaim", "metadata": {"name": f"data-{release}-0", "namespace": "agent1"}}]}), "")
                return CommandResult(0, json.dumps({"items": []}), "")
            return CommandResult(0, "", "")

        executor = NamespaceSandboxExecutor(namespace="agent1", runner=fake_runner)
        audit = executor._cleanup_sandbox(release_name=release, stream_name="ws2b-abc123", pr_number=10, baseline=baseline)
        self.assertTrue(audit.ok, f"unrelated object wrongly flagged as leak: {audit}")
        self.assertEqual(audit.leaked_objects, ())
        # Verify unrelated pod was NEVER passed to kubectl delete, while owned PVC WAS deleted!
        flat_deleted = " ".join(" ".join(c) for c in deleted_cmds)
        self.assertNotIn("other-team-worker-xyz", flat_deleted)
        self.assertIn(f"data-{release}-0", flat_deleted)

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

        # Case 1: missing nc (rc=127) must FAIL with U8_PROBE_EXEC_FAILED, NOT pass as blocked!
        def missing_tool_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd = " ".join(argv)
            if "get networkpolicies" in cmd:
                return CommandResult(0, json.dumps({"items": [{"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}]}), "")
            if "get ciliumnetworkpolicies" in cmd:
                return CommandResult(0, json.dumps({"items": [{"spec": {"egress": [{"toPorts": [{"rules": {"dns": [{"matchName": "id.nordwerk.example.org"}]}}]}]}}]}), "")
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
                return CommandResult(0, json.dumps({"items": [{"spec": {"egress": [{"toPorts": [{"rules": {"dns": [{"matchName": "id.nordwerk.example.org"}]}}]}]}}]}), "")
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
            preflight_override=_ok_preflight("namespace-sandbox", "live"),
            sandbox_executor=_LeakingSandboxStub(namespace="agent1"),
        )
        self.assertEqual(rc, 1)
        self.assertEqual(report["overallStatus"], "FAIL")
        self.assertFalse(report["teardown"]["ok"])
        self.assertEqual(validate_report(report), [])


if __name__ == "__main__":
    unittest.main()
