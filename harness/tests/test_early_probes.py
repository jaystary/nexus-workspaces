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
    build_sandbox_coredns_probe_pod,
    build_sandbox_vcluster_values,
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
    load_ring_defaults,
    run_u21_optional_hook,
)
from harness.probes.early import cli as early_cli  # noqa: E402
from harness.probes.early.cli import DevHostConfirmationError, execute_early_probes  # noqa: E402
from harness.runner.report import PreflightSummary, validate_report  # noqa: E402
from harness.runner.teardown import LeakedObject, TeardownAuditResult  # noqa: E402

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
    images: tuple[str, ...] | None = None,
    init_images: tuple[str, ...] = (),
    node_selector: dict[str, str] | None = None,
    tolerations: list[dict[str, Any]] | None = None,
    runtime_class: str | None = None,
    priority_class: str | None = None,
) -> dict[str, Any]:
    ring = load_ring_defaults()["defaultRing"]["images"]
    img_list = images or (str(ring["vcluster"]["ref"]),)
    init_list = [
        {
            "name": f"init-{idx}",
            "image": img,
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "runAsNonRoot": True,
                "runAsUser": 12345,
                "runAsGroup": 12345,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }
        for idx, img in enumerate(init_images)
    ]
    containers = [
        {
            "name": f"c-{idx}",
            "image": img,
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "runAsNonRoot": True,
                "runAsUser": 12345,
                "runAsGroup": 12345,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }
        for idx, img in enumerate(img_list)
    ]
    spec: dict[str, Any] = {
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 12345,
            "runAsGroup": 12345,
            "fsGroup": 12345,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "initContainers": init_list,
        "containers": containers,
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
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": dict(labels or {})},
        "spec": spec,
    }


def _all_passing_observations() -> dict[str, Any]:
    ring_defaults = load_ring_defaults()
    imgs = ring_defaults["defaultRing"]["images"]
    vc_ref = str(imgs["vcluster"]["ref"])
    k8s_ref = str(imgs["kubernetes"]["ref"])
    values = build_sandbox_vcluster_values(
        release_name="vc-alpha",
        stream_name="alpha",
        namespace="stream-alpha",
        replicas=1,
        ring_defaults=ring_defaults,
    )
    cp_pod = _passing_restricted_pod(
        name="vc-alpha-0",
        labels={"app": "vcluster", "release": "vc-alpha"},
        images=(vc_ref,),
        init_images=(k8s_ref,),
    )
    coredns_pod = build_sandbox_coredns_probe_pod(
        release_name="vc-alpha",
        namespace="stream-alpha",
        ring_defaults=ring_defaults,
    )
    coredns_pod["spec"]["nodeSelector"] = {"ws.example.org/pool": "control-plane"}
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
    sa_jwt = _make_fake_jwt(
        {
            "iss": expected_issuer,
            "sub": "system:serviceaccount:default:worker",
            "aud": ["https://id.example.org/realms/demo"],
        }
    )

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
            stream_name="alpha",
        ),
        "U3": U3Observation(
            release_name="vc-alpha",
            synced_pod=synced_pod,
            expected_virtual_namespace="default",
            layer_owned_pods=(cp_pod, coredns_pod),
            tampered_virtual_pod_host_labels={
                VCLUSTER_MARKER_LABEL: "vc-alpha",
                VCLUSTER_NAMESPACE_LABEL: "default",
            },
            spoof_attempt_virtual_namespace="default",
            stream_name="alpha",
        ),
        "U4": U4Observation(
            http_status=200,
            accept_header_sent="application/jwk-set+json, application/json;q=0.9",
            jwks_payload={
                "keys": [
                    {"kty": "RSA", "kid": "sa-key-1", "use": "sig", "alg": "RS256", "n": "abc123", "e": "AQAB"}
                ]
            },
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
            resolved_services={
                "workspace/gateway": True,
                "workspace/telemetry": True,
                "workspace/kernel": True,
                "workspace/beta-api": True,
            },
            connected_services={
                "workspace/gateway": True,
                "workspace/telemetry": True,
                "workspace/kernel": True,
                "workspace/beta-api": True,
            },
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
                "metadata": {
                    "name": "stream-alpha",
                    "labels": {"ws.example.org/installation": "demo-inst", "ws.example.org/stream": "alpha"},
                },
                "spec": {
                    "sources": [
                        {"repoURL": "oci://reg.example.org/vcluster", "helm": {"releaseName": "vc-alpha"}},
                        {"repoURL": "oci://reg.example.org/boundary", "helm": {"valuesObject": {"installation": "demo-inst"}}},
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


class TestEarlyProbeCatalogAndPositiveSuite(unittest.TestCase):
    def test_catalog_covers_all_early_probe_facts_and_scopes(self) -> None:
        expected_ws2b = (
            "U1",
            "U2",
            "U3",
            "U4",
            "U5",
            "U6",
            "U7",
            "U8",
            "U9",
            "U10",
            "U11",
            "U19",
            "U20",
            "U22",
            "U23",
            "U24",
        )
        self.assertEqual(WS2B_OWNED_FACT_IDS, expected_ws2b)
        self.assertEqual(SANDBOX_FEASIBLE_FACT_IDS, ("U1", "U2", "U3", "U4", "U6", "U7"))
        self.assertIn("U21", EARLY_PROBE_SPEC_BY_ID)
        for spec in EARLY_PROBE_SPECS:
            if spec.scope == ProbeScope.DEV_HOST:
                self.assertTrue(spec.skip_reason_sandbox, f"{spec.fact_id} missing sandbox skip reason")
            self.assertTrue(spec.failure_codes, f"{spec.fact_id} missing failure codes")

    def test_all_16_ws2b_facts_pass_and_validate_against_report_schema(self) -> None:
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
        self.assertEqual(validate_report(report), [])
        facts_by_id = {f["id"]: f for f in report["facts"]}
        self.assertEqual(set(facts_by_id.keys()), set(WS2B_OWNED_FACT_IDS))
        for fid in WS2B_OWNED_FACT_IDS:
            self.assertEqual(facts_by_id[fid]["status"], "PASS", f"{fid} did not PASS: {facts_by_id[fid]}")
            self.assertGreaterEqual(facts_by_id[fid]["elapsedMs"], 0)
        self.assertEqual(facts_by_id["U1"]["elapsedMs"], 14200)
        self.assertEqual(facts_by_id["U2"]["elapsedMs"], 12500)


class TestPlantedFaultNegativeChecks(unittest.TestCase):
    """Every single WS2b fact must fail with an exact machine-readable failure code when its invariant breaks."""

    def setUp(self) -> None:
        self.obs = _all_passing_observations()

    def _assert_fails(self, result: ProbeResult, expected_code: str) -> None:
        self.assertEqual(result.status, "FAIL", f"{result.fact_id} unexpectedly did not FAIL: {result}")
        self.assertEqual(result.failure_code, expected_code, f"wrong code for {result.fact_id}: {result}")
        entry = result.to_evidence_entry()
        self.assertIn(f"[{expected_code}]", entry.detail)

    def test_u1_planted_faults(self) -> None:
        base: U1Observation = self.obs["U1"]

        # Pro image planted
        pro_pod = copy.deepcopy(base.control_plane_pod)
        pro_pod["spec"]["containers"][0]["image"] = "ghcr.io/loft-sh/vcluster-pro:0.37.7@sha256:" + "a" * 64
        self._assert_fails(evaluate_u1(U1Observation(**{**base.__dict__, "control_plane_pod": pro_pod})), "U1_PRO_IMAGE")

        # Unpinned image (no digest)
        unpinned_pod = copy.deepcopy(base.control_plane_pod)
        unpinned_pod["spec"]["containers"][0]["image"] = "ghcr.io/loft-sh/vcluster-oss:0.37.7"
        self._assert_fails(
            evaluate_u1(U1Observation(**{**base.__dict__, "control_plane_pod": unpinned_pod})), "U1_UNPINNED_IMAGE"
        )

        # Telemetry enabled
        tel_vals = copy.deepcopy(base.values)
        tel_vals["telemetry"]["enabled"] = True
        self._assert_fails(evaluate_u1(U1Observation(**{**base.__dict__, "values": tel_vals})), "U1_TELEMETRY_ENABLED")

        # CoreDNS enabled
        dns_vals = copy.deepcopy(base.values)
        dns_vals["controlPlane"]["coredns"]["enabled"] = True
        self._assert_fails(evaluate_u1(U1Observation(**{**base.__dict__, "values": dns_vals})), "U1_COREDNS_ENABLED")

        # Pro feature key (sync.toHost.pods.patches)
        patch_vals = copy.deepcopy(base.values)
        patch_vals["sync"]["toHost"]["pods"]["patches"] = [{"op": "add", "path": "/x", "value": "y"}]
        self._assert_fails(
            evaluate_u1(U1Observation(**{**base.__dict__, "values": patch_vals})), "U1_PRO_FEATURE_ENABLED"
        )

        # Unpinned version
        self._assert_fails(evaluate_u1(U1Observation(**{**base.__dict__, "vcluster_version": "0.31.0"})), "U1_UNPINNED_VERSION")

        # Licence error in logs
        self._assert_fails(
            evaluate_u1(U1Observation(**{**base.__dict__, "logs": "ERROR: vcluster.pro license required"})),
            "U1_LICENCE_ERROR",
        )

        # Digest mismatch
        self._assert_fails(
            evaluate_u1(
                U1Observation(**{**base.__dict__, "expected_images": {"vcluster": "ghcr.io/loft-sh/vcluster-oss:0.37.7@sha256:" + "f" * 64}})
            ),
            "U1_DIGEST_MISMATCH",
        )

        # Not ready
        self._assert_fails(evaluate_u1(U1Observation(**{**base.__dict__, "ready": False})), "U1_NOT_READY")

    def test_u2_planted_faults(self) -> None:
        base: U2Observation = self.obs["U2"]
        self._assert_fails(evaluate_u2(U2Observation(**{**base.__dict__, "scale_down_accepted": False})), "U2_SCALE_ZERO_REJECTED")
        self._assert_fails(evaluate_u2(U2Observation(**{**base.__dict__, "sleeping_replicas_spec": 1})), "U2_SCALE_ZERO_REJECTED")
        self._assert_fails(evaluate_u2(U2Observation(**{**base.__dict__, "sleeping_ready_pods": 1})), "U2_SLEEP_PODS_REMAINING")
        self._assert_fails(evaluate_u2(U2Observation(**{**base.__dict__, "pvc_preserved": False})), "U2_PVC_LOST")
        self._assert_fails(evaluate_u2(U2Observation(**{**base.__dict__, "woken_ready_pods": 0})), "U2_WAKE_FAILED")
        self._assert_fails(
            evaluate_u2(U2Observation(**{**base.__dict__, "virtual_api_reachable_after_wake": False})),
            "U2_WAKE_API_UNREACHABLE",
        )

    def test_u3_planted_faults(self) -> None:
        base: U3Observation = self.obs["U3"]

        # Missing marker label on synced pod
        bad_synced = copy.deepcopy(base.synced_pod)
        bad_synced["metadata"]["labels"].pop(VCLUSTER_MARKER_LABEL)
        self._assert_fails(
            evaluate_u3(U3Observation(**{**base.__dict__, "synced_pod": bad_synced})),
            "U3_MISSING_OR_WRONG_MARKER_LABEL",
        )

        # Missing namespace label on synced pod
        bad_ns = copy.deepcopy(base.synced_pod)
        bad_ns["metadata"]["labels"][VCLUSTER_NAMESPACE_LABEL] = "other"
        self._assert_fails(
            evaluate_u3(U3Observation(**{**base.__dict__, "synced_pod": bad_ns})),
            "U3_MISSING_OR_WRONG_NAMESPACE_LABEL",
        )

        # Control plane carries syncer marker label
        bad_cp = copy.deepcopy(base.layer_owned_pods[0])
        bad_cp["metadata"]["labels"][VCLUSTER_MARKER_LABEL] = "vc-alpha"
        self._assert_fails(
            evaluate_u3(U3Observation(**{**base.__dict__, "layer_owned_pods": (bad_cp,)})),
            "U3_LAYER_POD_CARRIES_SYNCER_LABEL",
        )

        # Tenant admin tampered/removed marker label on host pod
        self._assert_fails(
            evaluate_u3(
                U3Observation(
                    **{
                        **base.__dict__,
                        "tampered_virtual_pod_host_labels": {
                            VCLUSTER_MARKER_LABEL: "forged-vc",
                            VCLUSTER_NAMESPACE_LABEL: "default",
                        },
                    }
                )
            ),
            "U3_TENANT_TAMPERED_MARKER_LABEL",
        )

    def test_u4_planted_faults(self) -> None:
        base: U4Observation = self.obs["U4"]

        # Private JWK fields d, p, q, k must all fail with U4_PRIVATE_KEY_FIELD
        for priv_field in ("d", "p", "q", "k", "dp", "dq", "qi"):
            bad_jwks = copy.deepcopy(base.jwks_payload)
            bad_jwks["keys"][0][priv_field] = "leaked-secret-material"
            with self.subTest(private_field=priv_field):
                self._assert_fails(
                    evaluate_u4(U4Observation(**{**base.__dict__, "jwks_payload": bad_jwks})),
                    "U4_PRIVATE_KEY_FIELD",
                )

        # Read signing-key secret directly
        self._assert_fails(
            evaluate_u4(U4Observation(**{**base.__dict__, "read_signing_key_secret": True})),
            "U4_READ_SIGNING_SECRET",
        )
        # Missing Accept header
        self._assert_fails(
            evaluate_u4(U4Observation(**{**base.__dict__, "accept_header_sent": "application/json"})),
            "U4_MISSING_ACCEPT_HEADER",
        )
        # Empty keys
        self._assert_fails(
            evaluate_u4(U4Observation(**{**base.__dict__, "jwks_payload": {"keys": []}})),
            "U4_EMPTY_JWKS",
        )
        # HTTP 500
        self._assert_fails(
            evaluate_u4(U4Observation(**{**base.__dict__, "http_status": 500})),
            "U4_JWKS_HTTP_ERROR",
        )

    def test_u5_planted_faults(self) -> None:
        base: U5Observation = self.obs["U5"]
        # Cross-Stream assertion accepted
        self._assert_fails(
            evaluate_u5(
                U5Observation(
                    **{
                        **base.__dict__,
                        "cross_stream_token_status": 200,
                        "cross_stream_access_token_present": True,
                    }
                )
            ),
            "U5_CROSS_STREAM_ACCEPTED",
        )
        # Keycloak version too old
        self._assert_fails(
            evaluate_u5(U5Observation(**{**base.__dict__, "keycloak_version": "26.5.9"})),
            "U5_KEYCLOAK_VERSION_TOO_OLD",
        )
        # Wrong issuer
        wrong_jwt = _make_fake_jwt({"iss": "https://kubernetes.default.svc", "sub": "system:serviceaccount:default:a"})
        self._assert_fails(
            evaluate_u5(U5Observation(**{**base.__dict__, "projected_sa_jwt": wrong_jwt})),
            "U5_ISSUER_MISMATCH",
        )
        # Static client secret used
        self._assert_fails(
            evaluate_u5(U5Observation(**{**base.__dict__, "used_static_client_secret": True})),
            "U5_STATIC_SECRET_OR_NON_STATIC_JWKS",
        )
        # Own assertion rejected
        self._assert_fails(
            evaluate_u5(U5Observation(**{**base.__dict__, "own_stream_token_status": 401})),
            "U5_OWN_ASSERTION_REJECTED",
        )

    def test_u6_planted_faults(self) -> None:
        base: U6Observation = self.obs["U6"]
        # cluster-admin on vc-*-coredns
        self._assert_fails(
            evaluate_u6(U6Observation(**{**base.__dict__, "coredns_bound_cluster_role": "cluster-admin"})),
            "U6_COREDNS_OVERPRIVILEGED_ROLE",
        )
        # coredns can create pods or read secrets
        self._assert_fails(
            evaluate_u6(U6Observation(**{**base.__dict__, "coredns_can_create_pods": True})),
            "U6_COREDNS_NOT_READONLY",
        )
        self._assert_fails(
            evaluate_u6(U6Observation(**{**base.__dict__, "coredns_can_get_secrets": True})),
            "U6_COREDNS_NOT_READONLY",
        )
        # Wrong server URL
        self._assert_fails(
            evaluate_u6(
                U6Observation(
                    **{**base.__dict__, "coredns_kubeconfig_yaml": _make_kubeconfig_yaml("https://localhost:8443")}
                )
            ),
            "U6_SERVER_URL_MISMATCH",
        )
        # Missing Secret
        self._assert_fails(
            evaluate_u6(U6Observation(**{**base.__dict__, "access_kubeconfig_yaml": None})),
            "U6_SECRET_MISSING_OR_INVALID",
        )

    def test_u7_planted_faults(self) -> None:
        base: U7Observation = self.obs["U7"]

        # Root UID 0 on control plane
        root_pod = copy.deepcopy(base.control_plane_pod)
        root_pod["spec"]["containers"][0]["securityContext"]["runAsUser"] = 0
        self._assert_fails(
            evaluate_u7(U7Observation(**{**base.__dict__, "control_plane_pod": root_pod})),
            "U7_CONTROL_PLANE_PSS_VIOLATION",
        )

        # NET_RAW capability added
        netraw_pod = copy.deepcopy(base.control_plane_pod)
        netraw_pod["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_RAW"]
        self._assert_fails(
            evaluate_u7(U7Observation(**{**base.__dict__, "control_plane_pod": netraw_pod})),
            "U7_CONTROL_PLANE_PSS_VIOLATION",
        )

        # hostPath volume on CoreDNS
        bad_dns = copy.deepcopy(base.coredns_pod)
        bad_dns["spec"]["volumes"].append({"name": "host", "hostPath": {"path": "/etc"}})
        self._assert_fails(
            evaluate_u7(U7Observation(**{**base.__dict__, "coredns_pod": bad_dns})),
            "U7_COREDNS_PSS_VIOLATION",
        )

        # rewriteHosts initContainer missing drop ALL / runAsNonRoot
        self._assert_fails(
            evaluate_u7(
                U7Observation(
                    **{
                        **base.__dict__,
                        "rewrite_hosts_enabled": True,
                        "rewrite_hosts_init_container": {"name": "rewrite-hosts", "image": "alpine:3.24.4"},
                    }
                )
            ),
            "U7_REWRITE_HOSTS_PSS_VIOLATION",
        )

        # API server restricted PSA warning
        self._assert_fails(
            evaluate_u7(
                U7Observation(
                    **{
                        **base.__dict__,
                        "api_server_psa_warnings": (
                            'Warning: would violate PodSecurity "restricted:latest": allowPrivilegeEscalation != false',
                        ),
                    }
                )
            ),
            "U7_API_PSA_WARNING",
        )

    def test_u8_planted_faults(self) -> None:
        base: U8Observation = self.obs["U8"]
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "workload_host_api_blocked": False})),
            "U8_WORKLOAD_REACHED_HOST_API",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "workload_host_dns_blocked": False})),
            "U8_WORKLOAD_REACHED_HOST_DNS",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "workload_identity_service_blocked": False})),
            "U8_WORKLOAD_REACHED_IDENTITY",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "synced_pod_host_sa_token_present": True})),
            "U8_HOST_SA_TOKEN_EXPOSED",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "std_netpol_allows_cp_host_dns": True})),
            "U8_CP_DNS_FILTER_BYPASSED",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "cp_arbitrary_external_dns_blocked": False})),
            "U8_CP_EXTERNAL_DNS_ALLOWED",
        )
        self._assert_fails(
            evaluate_u8(U8Observation(**{**base.__dict__, "cni_policy_kind": "CalicoNetworkPolicy"})),
            "U8_UNSUPPORTED_CNI_POLICY_KIND",
        )

    def test_u9_planted_faults(self) -> None:
        base: U9Observation = self.obs["U9"]
        # External DNS resolving
        self._assert_fails(
            evaluate_u9(U9Observation(**{**base.__dict__, "external_dns_blocked": False})),
            "U9_EXTERNAL_OR_HOST_DNS_RESOLVED",
        )
        # Forwarder present in Corefile
        self._assert_fails(
            evaluate_u9(U9Observation(**{**base.__dict__, "corefile_text": ".:1053 {\n  forward . 8.8.8.8\n}\n"})),
            "U9_COREFILE_HAS_FORWARDER",
        )
        # Required workspace/kernel unresolved
        bad_res = dict(base.resolved_services)
        bad_res["workspace/kernel"] = False
        self._assert_fails(
            evaluate_u9(U9Observation(**{**base.__dict__, "resolved_services": bad_res})),
            "U9_SERVICE_RESOLUTION_FAILED",
        )
        # Virtual admin edit bypassed DNS
        self._assert_fails(
            evaluate_u9(U9Observation(**{**base.__dict__, "virtual_admin_edit_blocked_external_dns": False})),
            "U9_VIRTUAL_ADMIN_BYPASSED_DNS",
        )
        # Stream name > 35 chars
        long_stream = "a" * 36
        self._assert_fails(
            evaluate_u9(
                U9Observation(
                    **{
                        **base.__dict__,
                        "stream_name": long_stream,
                        "coredns_service_name": f"kube-dns-x-kube-system-x-vc-{long_stream}",
                    }
                )
            ),
            "U9_DNS_SERVICE_NAME_INVALID",
        )

    def test_u10_planted_faults(self) -> None:
        base: U10Observation = self.obs["U10"]
        # Missing workspace-workload priorityClassName
        bad_pc = copy.deepcopy(base.synced_pods[0])
        bad_pc["spec"]["priorityClassName"] = "system-cluster-critical"
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "synced_pods": (bad_pc,)})),
            "U10_WRONG_PRIORITY_CLASS",
        )
        # Missing nodeSelector
        bad_ns = copy.deepcopy(base.synced_pods[0])
        bad_ns["spec"]["nodeSelector"] = {}
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "synced_pods": (bad_ns,)})),
            "U10_MISSING_NODE_SELECTOR",
        )
        # Missing toleration
        bad_tol = copy.deepcopy(base.synced_pods[0])
        bad_tol["spec"]["tolerations"] = []
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "synced_pods": (bad_tol,)})),
            "U10_MISSING_TOLERATION",
        )
        # Wrong runtimeClassName
        bad_rc = copy.deepcopy(base.synced_pods[0])
        bad_rc["spec"]["runtimeClassName"] = "runc"
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "synced_pods": (bad_rc,)})),
            "U10_WRONG_RUNTIME_CLASS",
        )
        # Idle own pool did not scale to 0
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "idle_own_pool_node_count": 1})),
            "U10_OWN_POOL_NOT_SCALED_TO_ZERO",
        )
        # CoreDNS on wrong pool
        bad_dns = copy.deepcopy(base.coredns_pod)
        bad_dns["spec"]["nodeSelector"] = {"ws.example.org/pool": "alpha"}
        self._assert_fails(
            evaluate_u10(U10Observation(**{**base.__dict__, "coredns_pod": bad_dns})),
            "U10_COREDNS_NOT_ON_CONTROL_PLANE_POOL",
        )

    def test_u11_planted_faults(self) -> None:
        base: U11Observation = self.obs["U11"]
        # Missing pathParamPrefix
        bad_appset = copy.deepcopy(base.applicationset_manifest)
        del bad_appset["spec"]["generators"][0]["matrix"]["generators"][1]["git"]["pathParamPrefix"]
        self._assert_fails(
            evaluate_u11(U11Observation(**{**base.__dict__, "applicationset_manifest": bad_appset})),
            "U11_MISSING_PATH_PARAM_PREFIX",
        )
        # Cascading finalizer present
        bad_app = copy.deepcopy(base.rendered_application)
        bad_app["metadata"]["finalizers"] = [ARGOCD_CASCADING_FINALIZER]
        self._assert_fails(
            evaluate_u11(U11Observation(**{**base.__dict__, "rendered_application": bad_app})),
            "U11_CASCADING_FINALIZER_PRESENT",
        )
        # Single source instead of multi-source
        one_src = copy.deepcopy(base.rendered_application)
        one_src["spec"]["sources"] = one_src["spec"]["sources"][:1]
        self._assert_fails(
            evaluate_u11(U11Observation(**{**base.__dict__, "rendered_application": one_src})),
            "U11_NOT_MULTI_SOURCE",
        )
        # Unresolved Go template token
        unres = copy.deepcopy(base.rendered_application)
        unres["metadata"]["name"] = "stream-{{ .stream.name }}"
        self._assert_fails(
            evaluate_u11(U11Observation(**{**base.__dict__, "rendered_application": unres})),
            "U11_UNRESOLVED_OR_MISSING_PARAMS",
        )

    def test_u19_planted_faults(self) -> None:
        base: U19Observation = self.obs["U19"]
        self._assert_fails(
            evaluate_u19(U19Observation(**{**base.__dict__, "workload_to_cp_api_port_ok": False})),
            "U19_CP_API_PORT_UNREACHABLE",
        )
        self._assert_fails(
            evaluate_u19(U19Observation(**{**base.__dict__, "workload_to_cp_non_api_port_blocked": False})),
            "U19_CP_NON_API_PORT_EXPOSED",
        )
        self._assert_fails(
            evaluate_u19(U19Observation(**{**base.__dict__, "workload_to_coredns_udp_1053_ok": False})),
            "U19_COREDNS_DNS_PORT_UNREACHABLE",
        )
        self._assert_fails(
            evaluate_u19(U19Observation(**{**base.__dict__, "cp_to_workload_webhook_callback_ok": False})),
            "U19_WEBHOOK_CALLBACK_FAILED",
        )

    def test_u20_planted_faults(self) -> None:
        base: U20Observation = self.obs["U20"]
        # Excessive verb
        bad_verbs = copy.deepcopy(base.cluster_role)
        bad_verbs["rules"][0]["verbs"].append("delete")
        self._assert_fails(
            evaluate_u20(U20Observation(**{**base.__dict__, "cluster_role": bad_verbs})),
            "U20_EXCESSIVE_VERBS",
        )
        # Excessive resource (secrets / storageclasses)
        bad_res = copy.deepcopy(base.cluster_role)
        bad_res["rules"][0]["resources"].append("storageclasses")
        self._assert_fails(
            evaluate_u20(U20Observation(**{**base.__dict__, "cluster_role": bad_res})),
            "U20_EXCESSIVE_RESOURCES",
        )
        # Syncer can read StorageClasses
        self._assert_fails(
            evaluate_u20(U20Observation(**{**base.__dict__, "syncer_can_read_storageclasses": True})),
            "U20_SYNCER_OVERPRIVILEGED_ACCESS",
        )
        # PVC failed to bind
        self._assert_fails(
            evaluate_u20(U20Observation(**{**base.__dict__, "pvc_bound": False})),
            "U20_PVC_BIND_FAILED",
        )

    def test_u22_planted_faults(self) -> None:
        base: U22Observation = self.obs["U22"]
        self._assert_fails(
            evaluate_u22(U22Observation(**{**base.__dict__, "tls_passthrough_verified": False})),
            "U22_TLS_NOT_PASSTHROUGH",
        )
        self._assert_fails(
            evaluate_u22(U22Observation(**{**base.__dict__, "oidc_bearer_token_accepted": False})),
            "U22_OIDC_TOKEN_NOT_PRESERVED",
        )
        self._assert_fails(
            evaluate_u22(U22Observation(**{**base.__dict__, "invalid_oidc_token_rejected": False})),
            "U22_INVALID_TOKEN_ACCEPTED",
        )

    def test_u23_planted_faults(self) -> None:
        base: U23Observation = self.obs["U23"]
        self._assert_fails(
            evaluate_u23(U23Observation(**{**base.__dict__, "control_plane_received_svid": True})),
            "U23_LAYER_POD_RECEIVED_SVID",
        )
        self._assert_fails(
            evaluate_u23(U23Observation(**{**base.__dict__, "workload_svid_uri": "spiffe://trust.example.org/stream/other"})),
            "U23_WORKLOAD_SVID_MISMATCH",
        )
        self._assert_fails(
            evaluate_u23(U23Observation(**{**base.__dict__, "workload_csi_read_only": False})),
            "U23_INVALID_CSI_CONFIG",
        )
        self._assert_fails(
            evaluate_u23(U23Observation(**{**base.__dict__, "other_csi_driver_rejected_by_a8": False})),
            "U23_A8_ALLOWED_OTHER_CSI_DRIVER",
        )
        self._assert_fails(
            evaluate_u23(U23Observation(**{**base.__dict__, "writable_spiffe_csi_rejected_by_a8": False})),
            "U23_A8_ALLOWED_WRITABLE_CSI",
        )

    def test_u24_planted_faults(self) -> None:
        base: U24Observation = self.obs["U24"]
        self._assert_fails(
            evaluate_u24(U24Observation(**{**base.__dict__, "used_static_pat": True})),
            "U24_STATIC_PAT_USED",
        )
        self._assert_fails(
            evaluate_u24(U24Observation(**{**base.__dict__, "oidc_token_exchange_ok": False})),
            "U24_OIDC_EXCHANGE_FAILED",
        )
        self._assert_fails(
            evaluate_u24(U24Observation(**{**base.__dict__, "gate_status_posted": False})),
            "U24_STATUS_POST_FAILED",
        )
        self._assert_fails(
            evaluate_u24(U24Observation(**{**base.__dict__, "readback_contexts": ("workspace/check",)})),
            "U24_STATUS_READBACK_MISSING",
        )


class TestU21OptionalDelegationHook(unittest.TestCase):
    def test_u21_skips_gracefully_when_module_absent(self) -> None:
        sys.modules.pop("harness.probes.early.u21_gateway", None)
        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.fact_id, "U21")
        self.assertEqual(res.status, "SKIPPED")
        self.assertIn("WS2c", res.detail)

    def test_u21_delegates_when_module_present(self) -> None:
        stub = types.ModuleType("harness.probes.early.u21_gateway")

        def run_u21_probe(profile: str, dry_run: bool) -> dict[str, Any]:
            return {
                "status": "PASS",
                "elapsedMs": 77,
                "streamNames": ["alpha"],
                "detail": f"delegated ok ({profile}, dry_run={dry_run})",
            }

        stub.run_u21_probe = run_u21_probe  # type: ignore[attr-defined]
        sys.modules["harness.probes.early.u21_gateway"] = stub
        self.addCleanup(lambda: sys.modules.pop("harness.probes.early.u21_gateway", None))

        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.status, "PASS")
        self.assertEqual(res.elapsed_ms, 77)
        self.assertIn("delegated ok", res.detail)

        # Sandbox profile still cleanly skips U21
        res_sb = run_u21_optional_hook(profile=ProbeProfile.NAMESPACE_SANDBOX, dry_run=False)
        self.assertEqual(res_sb.status, "SKIPPED")

    def test_u21_fails_closed_on_delegation_exception(self) -> None:
        stub = types.ModuleType("harness.probes.early.u21_gateway")

        def run_u21_probe() -> None:
            raise RuntimeError("boom")

        stub.run_u21_probe = run_u21_probe  # type: ignore[attr-defined]
        sys.modules["harness.probes.early.u21_gateway"] = stub
        self.addCleanup(lambda: sys.modules.pop("harness.probes.early.u21_gateway", None))

        res = run_u21_optional_hook(profile=ProbeProfile.DEV_HOST, dry_run=False)
        self.assertEqual(res.status, "FAIL")
        self.assertEqual(res.failure_code, "U21_DELEGATION_ERROR")


class TestCLISafetyAndExecutors(unittest.TestCase):
    def test_cli_refuses_dev_host_without_confirm_flag_and_runs_zero_commands(self) -> None:
        invocations: list[Sequence[str]] = []

        def spy_runner(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            invocations.append(argv)
            return CommandResult(0, "", "")

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = early_cli.main(
                ["--profile", "dev-host", "--installation", str(NORDWERK_INST)],
                command_runner=spy_runner,
                preflight_override=_ok_preflight("standing-dev-host"),
            )
        self.assertEqual(rc, 2)
        self.assertEqual(invocations, [], "refused --profile dev-host must execute zero cluster commands")
        self.assertIn("--confirm-dev-host", err_buf.getvalue())

        with self.assertRaises(DevHostConfirmationError):
            execute_early_probes(
                profile=ProbeProfile.DEV_HOST,
                dry_run=False,
                confirm_dev_host=False,
                preflight_override=_ok_preflight("standing-dev-host"),
            )

    def test_cli_refuses_live_namespace_sandbox_without_namespace(self) -> None:
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = early_cli.main(
                ["--profile", "namespace-sandbox"],
                preflight_override=_ok_preflight(),
            )
        self.assertEqual(rc, 2)
        self.assertIn("--namespace", err_buf.getvalue())

    def test_cli_dry_run_emits_schema_valid_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "report.json"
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
            self.assertTrue(payload["dryRun"])
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), payload)

            facts_by_id = {f["id"]: f for f in payload["facts"]}
            for fid in SANDBOX_FEASIBLE_FACT_IDS:
                self.assertEqual(facts_by_id[fid]["status"], "NOT_RUN")
            for fid in ("U5", "U8", "U9", "U10", "U11", "U19", "U20", "U22", "U23", "U24"):
                self.assertEqual(facts_by_id[fid]["status"], "SKIPPED")

    def test_cli_dev_host_with_confirm_and_observations_file_passes_and_fails_on_fault(self) -> None:
        obs_objs = _all_passing_observations()
        obs_dicts = {fid: dict(val.__dict__) for fid, val in obs_objs.items()}

        with tempfile.TemporaryDirectory() as tmpdir:
            pass_file = Path(tmpdir) / "pass-obs.json"
            pass_file.write_text(json.dumps(obs_dicts), encoding="utf-8")

            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = early_cli.main(
                    [
                        "--profile",
                        "dev-host",
                        "--confirm-dev-host",
                        "--observations-json",
                        str(pass_file),
                        "--no-u21",
                    ],
                    preflight_override=_ok_preflight("standing-dev-host"),
                )
            self.assertEqual(rc, 0)
            report = json.loads(out_buf.getvalue())
            self.assertEqual(validate_report(report), [])
            self.assertEqual(report["overallStatus"], "PASS")

            # Plant a fault in U4 (private key d leaked) and verify exit code 1 + FAIL status
            fault_dicts = copy.deepcopy(obs_dicts)
            fault_dicts["U4"]["jwks_payload"]["keys"][0]["d"] = "planted-private-exponent"
            fail_file = Path(tmpdir) / "fail-obs.json"
            fail_file.write_text(json.dumps(fault_dicts), encoding="utf-8")

            out_buf2 = io.StringIO()
            with contextlib.redirect_stdout(out_buf2):
                rc2 = early_cli.main(
                    [
                        "--profile",
                        "dev-host",
                        "--confirm-dev-host",
                        "--observations-json",
                        str(fail_file),
                        "--no-u21",
                    ],
                    preflight_override=_ok_preflight("standing-dev-host"),
                )
            self.assertEqual(rc2, 1)
            report2 = json.loads(out_buf2.getvalue())
            self.assertEqual(validate_report(report2), [])
            self.assertEqual(report2["overallStatus"], "FAIL")
            u4_entry = next(f for f in report2["facts"] if f["id"] == "U4")
            self.assertEqual(u4_entry["status"], "FAIL")
            self.assertIn("[U4_PRIVATE_KEY_FIELD]", u4_entry["detail"])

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
                    stages_completed=("vcluster-delete", "post-teardown-leak-audit"),
                    leaked_objects=(
                        LeakedObject(
                            kind="PersistentVolumeClaim",
                            name="data-vc-ws2b-mock-0",
                            namespace=self.namespace,
                            scope="namespaced",
                            reason="leftover PVC",
                        ),
                    ),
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
        self.assertEqual(report["teardown"]["leakedCount"], 1)
        self.assertEqual(validate_report(report), [])

    def test_dev_host_executor_live_u20_and_u22_verify_passthrough_and_rbac(self) -> None:
        inst_doc = yaml.safe_load(NORDWERK_INST.read_text(encoding="utf-8"))

        def fake_kubectl(argv: Sequence[str], timeout: int = 30) -> CommandResult:
            cmd_str = " ".join(argv)
            if "get clusterrole " in cmd_str:
                return CommandResult(
                    0,
                    json.dumps(
                        {
                            "kind": "ClusterRole",
                            "rules": [
                                {"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "list", "watch"]},
                                {"apiGroups": ["node.k8s.io"], "resources": ["runtimeclasses"], "verbs": ["get", "list", "watch"]},
                            ],
                        }
                    ),
                    "",
                )
            if "auth can-i get" in cmd_str:
                return CommandResult(0, "no\n", "")
            if "get pvc " in cmd_str:
                return CommandResult(
                    0,
                    json.dumps(
                        {
                            "items": [
                                {
                                    "spec": {"storageClassName": "gp3-retain"},
                                    "status": {"phase": "Bound"},
                                }
                            ]
                        }
                    ),
                    "",
                )
            if "get tlsroutes.gateway.networking.k8s.io " in cmd_str:
                return CommandResult(
                    0,
                    json.dumps(
                        {
                            "kind": "TLSRoute",
                            "spec": {
                                "hostnames": ["alpha.streams.nordwerk.example.org"],
                                "rules": [{"backendRefs": [{"name": "vc-alpha", "port": 443}]}],
                            },
                        }
                    ),
                    "",
                )
            return CommandResult(1, "", "not found")

        def fake_http(method: str, url: str, headers: Any, body: Any) -> HttpResponse:
            auth = headers.get("Authorization", "")
            if auth == "Bearer good-oidc":
                return HttpResponse(
                    status=200,
                    headers={},
                    body='{"gitVersion":"v1.36.6"}',
                    peer_cert_sans=("alpha.streams.nordwerk.example.org", "vc-alpha.stream-alpha.svc"),
                )
            return HttpResponse(
                status=401,
                headers={},
                body="unauthorized",
                peer_cert_sans=("alpha.streams.nordwerk.example.org", "vc-alpha.stream-alpha.svc"),
            )

        executor = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            runner=fake_kubectl,
            http_requester=fake_http,
        )
        u20_res = executor.probe_u20_live()
        self.assertEqual(u20_res.status, "PASS", u20_res.detail)

        u22_pass = executor.probe_u22_live(valid_oidc_token="good-oidc")
        self.assertEqual(u22_pass.status, "PASS", u22_pass.detail)

        # Gateway-terminated cert (missing virtual API SAN) must fail U22_TLS_NOT_PASSTHROUGH
        def gw_terminated_http(method: str, url: str, headers: Any, body: Any) -> HttpResponse:
            return HttpResponse(
                status=200,
                headers={},
                body="{}",
                peer_cert_sans=("*.streams.nordwerk.example.org",),
            )

        executor_bad_tls = DevHostExecutor(
            installation_doc=inst_doc,
            stream_name="alpha",
            runner=fake_kubectl,
            http_requester=gw_terminated_http,
        )
        u22_fail = executor_bad_tls.probe_u22_live(valid_oidc_token="good-oidc")
        self.assertEqual(u22_fail.status, "FAIL")
        self.assertEqual(u22_fail.failure_code, "U22_TLS_NOT_PASSTHROUGH")

    def test_default_sandbox_values_pass_w32_oss_compliance_and_coredns_passes_pss(self) -> None:
        ring_defaults = load_ring_defaults()
        vals = build_sandbox_vcluster_values(
            release_name="vc-check",
            stream_name="check",
            namespace="agent1",
            replicas=1,
            ring_defaults=ring_defaults,
        )
        self.assertEqual(check_oss_compliance(vals, ring_defaults), [])
        dns_pod = build_sandbox_coredns_probe_pod(
            release_name="vc-check",
            namespace="agent1",
            ring_defaults=ring_defaults,
        )
        self.assertEqual(audit_pod_restricted_pss(dns_pod), [])


if __name__ == "__main__":
    unittest.main()
