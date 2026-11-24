# Feature: WS2c
"""Offline unit, planted-fault, report-schema, and simulated-live tests for WS2c U21 gateway probe."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Sequence
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import load_installation  # noqa: E402
from harness.probes.early import u21_gateway as u21  # noqa: E402
from harness.runner.classifier import classify_diff  # noqa: E402
from harness.runner.report import (  # noqa: E402
    PreflightSummary,
    build_harness_report,
    validate_report,
)

FIXTURES_DIR = REPO_ROOT / "fixtures"
NORDWERK_INST = FIXTURES_DIR / "nordwerk" / "installation.yaml"
SUEDLICHT_INST = FIXTURES_DIR / "suedlicht" / "installation.yaml"
SURVEY_DOC = REPO_ROOT / "docs" / "gateway-selection.md"


class TestU21DryRunBaseline(unittest.TestCase):
    """Positive tests proving the U21 suite passes on a compliant gateway and aligns with report.py."""

    def test_default_dry_run_all_six_probes_pass(self) -> None:
        cfg = u21.U21ProbeConfig()
        backend = u21.MockGatewayVerifier(cfg)
        result = u21.run_u21_probe_suite(backend, cfg, mode="dry-run")

        self.assertEqual(result.overall_status, "PASS")
        self.assertEqual(result.violation_codes, ())
        self.assertEqual(
            [p.name for p in result.probes],
            [
                "spiffe_mtls_attribution",
                "header_spoof_rejected",
                "net_raw_spoof_blocked",
                "stale_ip_reuse_guard",
                "hosted_model_clearance_w10",
                "binding_adapter_route_w9",
            ],
        )
        for probe in result.probes:
            self.assertEqual(probe.status, "PASS", f"probe {probe.name} unexpectedly failed: {probe}")
            self.assertEqual(probe.violation_codes, ())

        facts_by_id = {f.id: f for f in result.facts}
        reqs_by_id = {r.id: r for r in result.requirements}
        self.assertEqual(set(facts_by_id.keys()), {"U21"})
        self.assertEqual(set(reqs_by_id.keys()), {"W9", "W10", "W11"})
        self.assertEqual(facts_by_id["U21"].status, "PASS")
        self.assertEqual(reqs_by_id["W9"].status, "PASS")
        self.assertEqual(reqs_by_id["W10"].status, "PASS")
        self.assertEqual(reqs_by_id["W11"].status, "PASS")

    def test_disjoint_installation_fixtures_both_pass(self) -> None:
        for fixture_path, expected_td, expected_normal, expected_elevated in (
            (NORDWERK_INST, "trust.nordwerk.example.org", "normal", "vertraulich"),
            (SUEDLICHT_INST, "spiffe.suedlicht.example.net", "internal", "secret"),
        ):
            with self.subTest(fixture=fixture_path.name):
                inst_doc = load_installation(fixture_path)
                cfg = u21.U21ProbeConfig.from_installation(inst_doc)
                self.assertEqual(cfg.trust_domain, expected_td)
                self.assertEqual(cfg.normal_data_class, expected_normal)
                self.assertEqual(cfg.elevated_data_class, expected_elevated)

                result = u21.run_u21_probe_suite(u21.MockGatewayVerifier(cfg), cfg, mode="dry-run")
                self.assertEqual(result.overall_status, "PASS")
                self.assertEqual(result.violation_codes, ())

    def test_evidence_entries_validate_against_harness_report_schema(self) -> None:
        inst_doc = load_installation(NORDWERK_INST)
        cfg = u21.U21ProbeConfig.from_installation(inst_doc)
        result = u21.run_u21_probe_suite(u21.MockGatewayVerifier(cfg), cfg, mode="dry-run")

        now = datetime(2026, 11, 24, 1, 30, 0, tzinfo=timezone.utc)
        classification = classify_diff(["docs/gateway-selection.md"])
        preflight = PreflightSummary(
            status="PASS",
            profile="standing-dev-host",
            mode="dry-run",
            elapsed_ms=12,
            total=36,
            applicable=31,
            passed=31,
            failed=0,
            skipped=5,
            detail="dry-run preflight ok",
        )
        harness_report = build_harness_report(
            run_id="pr11-u21-test",
            pr_number=11,
            installation_name=inst_doc["installation"]["name"],
            dry_run=True,
            started_at=now,
            finished_at=now,
            total_elapsed_ms=result.total_elapsed_ms,
            preflight=preflight,
            classification=classification,
            requirements=result.requirements,
            facts=result.facts,
        )
        self.assertEqual(validate_report(harness_report), [])
        self.assertEqual(harness_report["overallStatus"], "PASS")
        self.assertEqual([f["id"] for f in harness_report["facts"]], ["U21"])
        self.assertEqual([r["id"] for r in harness_report["requirements"]], ["W9", "W10", "W11"])

    def test_cli_dry_run_json_and_report_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "u21-report.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = u21.main(
                    [
                        "--dry-run",
                        "--installation",
                        str(NORDWERK_INST),
                        "--json",
                        "--report-out",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            payload = json.loads(stdout_buf.getvalue())
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(payload, written)
            self.assertEqual(payload["schema"], u21.PROBE_SCHEMA_VERSION)
            self.assertEqual(payload["mode"], "dry-run")
            self.assertEqual(payload["overallStatus"], "PASS")
            self.assertEqual(payload["violationCodes"], [])
            self.assertEqual(len(payload["probes"]), 6)


class TestU21PlantedFaults(unittest.TestCase):
    """Negative tests proving every single gateway vulnerability triggers exact violation codes."""

    def _run_with_fault(self, faults: u21.PlantedFaults) -> u21.U21ProbeSuiteResult:
        cfg = u21.U21ProbeConfig()
        backend = u21.MockGatewayVerifier(cfg, faults=faults)
        return u21.run_u21_probe_suite(backend, cfg, mode="dry-run")

    def _probe_by_name(self, result: u21.U21ProbeSuiteResult, name: str) -> u21.ProbeCheckResult:
        for p in result.probes:
            if p.name == name:
                return p
        raise AssertionError(f"probe {name!r} not found")

    def _req_by_id(self, result: u21.U21ProbeSuiteResult, req_id: str) -> Any:
        for r in result.requirements:
            if r.id == req_id:
                return r
        raise AssertionError(f"requirement {req_id!r} not found")

    def test_planted_fault_trusts_x_workspace_stream_header(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(trust_x_workspace_stream=True))
        self.assertEqual(res.overall_status, "FAIL")
        p2 = self._probe_by_name(res, "header_spoof_rejected")
        self.assertEqual(p2.status, "FAIL")
        self.assertIn(u21.U21_HEADER_SPOOF_STREAM_ACCEPTED, p2.violation_codes)
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_trusts_x_forwarded_for_header(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(trust_x_forwarded_for=True))
        self.assertEqual(res.overall_status, "FAIL")
        p2 = self._probe_by_name(res, "header_spoof_rejected")
        self.assertEqual(p2.status, "FAIL")
        self.assertIn(u21.U21_HEADER_SPOOF_XFF_ACCEPTED, p2.violation_codes)
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_trusts_x_forwarded_client_cert_header(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(trust_x_forwarded_client_cert=True))
        self.assertEqual(res.overall_status, "FAIL")
        p2 = self._probe_by_name(res, "header_spoof_rejected")
        self.assertEqual(p2.status, "FAIL")
        self.assertIn(u21.U21_HEADER_SPOOF_XFCC_ACCEPTED, p2.violation_codes)
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_misattributes_valid_spiffe_svid(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(misattribute_spiffe_to_other_stream=True))
        self.assertEqual(res.overall_status, "FAIL")
        p1 = self._probe_by_name(res, "spiffe_mtls_attribution")
        self.assertEqual(p1.status, "FAIL")
        self.assertIn(u21.U21_SPIFFE_ATTRIBUTION_FAILED, p1.violation_codes)
        self.assertEqual(res.facts[0].status, "FAIL")

    def test_planted_fault_accepts_untrusted_spiffe_trust_domain(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(allow_untrusted_spiffe_domain=True))
        self.assertEqual(res.overall_status, "FAIL")
        p1 = self._probe_by_name(res, "spiffe_mtls_attribution")
        self.assertEqual(p1.status, "FAIL")
        self.assertEqual(p1.violation_codes, (u21.U21_SPIFFE_UNTRUSTED_ACCEPTED,))
        self.assertEqual(res.facts[0].status, "FAIL")

    def test_planted_fault_allows_net_raw_capability(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(allow_net_raw=True))
        self.assertEqual(res.overall_status, "FAIL")
        p3 = self._probe_by_name(res, "net_raw_spoof_blocked")
        self.assertEqual(p3.status, "FAIL")
        self.assertEqual(p3.violation_codes, (u21.U21_NET_RAW_NOT_DROPPED,))
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_fails_open_on_stale_ip_reuse(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(fail_open_on_stale_ip_reuse=True))
        self.assertEqual(res.overall_status, "FAIL")
        p4 = self._probe_by_name(res, "stale_ip_reuse_guard")
        self.assertEqual(p4.status, "FAIL")
        self.assertEqual(p4.violation_codes, (u21.U21_STALE_IP_REUSE_ALLOWED,))
        self.assertEqual(p4.evidence["cacheLagAttributed"], "alpha")
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_ignores_spiffe_vs_ip_cache_mismatch(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(ignore_spiffe_ip_mismatch=True))
        self.assertEqual(res.overall_status, "FAIL")
        p4 = self._probe_by_name(res, "stale_ip_reuse_guard")
        self.assertEqual(p4.status, "FAIL")
        self.assertEqual(p4.violation_codes, (u21.U21_SPIFFE_IP_MISMATCH_ALLOWED,))
        self.assertEqual(res.facts[0].status, "FAIL")

    def test_planted_fault_bypasses_hosted_model_clearance_w10(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(bypass_hosted_model_clearance=True))
        self.assertEqual(res.overall_status, "FAIL")
        p5 = self._probe_by_name(res, "hosted_model_clearance_w10")
        self.assertEqual(p5.status, "FAIL")
        self.assertIn(u21.U21_W10_HOSTED_CLEARANCE_BYPASS, p5.violation_codes)
        self.assertEqual(self._req_by_id(res, "W10").status, "FAIL")
        self.assertEqual(res.facts[0].status, "FAIL")

    def test_planted_fault_disables_per_stream_token_cap_w11(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(disable_stream_token_cap=True))
        self.assertEqual(res.overall_status, "FAIL")
        p5 = self._probe_by_name(res, "hosted_model_clearance_w10")
        self.assertEqual(p5.status, "FAIL")
        self.assertEqual(p5.violation_codes, (u21.U21_W11_STREAM_CAP_NOT_ENFORCED,))
        self.assertEqual(self._req_by_id(res, "W10").status, "PASS")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_disables_factory_token_cap_w11(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(disable_factory_token_cap=True))
        self.assertEqual(res.overall_status, "FAIL")
        p5 = self._probe_by_name(res, "hosted_model_clearance_w10")
        self.assertEqual(p5.status, "FAIL")
        self.assertEqual(p5.violation_codes, (u21.U21_W11_FACTORY_CAP_NOT_ENFORCED,))
        self.assertEqual(self._req_by_id(res, "W10").status, "PASS")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_exposes_binding_adapter_route_w9(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(expose_binding_adapter_route=True))
        self.assertEqual(res.overall_status, "FAIL")
        p6 = self._probe_by_name(res, "binding_adapter_route_w9")
        self.assertEqual(p6.status, "FAIL")
        self.assertEqual(p6.violation_codes, (u21.U21_W9_BINDING_ADAPTER_EXPOSED,))
        self.assertEqual(self._req_by_id(res, "W9").status, "FAIL")
        self.assertEqual(res.facts[0].status, "FAIL")


class TestU21LiveBackendOfflineSimulation(unittest.TestCase):
    """Offline tests for --live safety guards, command construction, and fail-closed handling."""

    def test_live_mode_refuses_missing_pod_arguments(self) -> None:
        called = False

        def fail_if_called(cmd: Sequence[str], timeout: int) -> u21.CommandOutput:
            nonlocal called
            called = True
            raise AssertionError(f"kubectl must not be called: {cmd} ({timeout})")

        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            rc = u21.main(["--live", "--stream-a-pod", "p-a"], command_runner=fail_if_called)

        self.assertEqual(rc, 2)
        self.assertFalse(called)
        self.assertIn("--stream-b-pod", stderr_buf.getvalue())
        self.assertIn("--recycled-pod", stderr_buf.getvalue())

    def test_live_backend_full_pass_with_simulated_dev_host(self) -> None:
        stream_tokens: dict[str, int] = {"alpha": 0, "beta": 0, "gamma": 0}
        factory_tokens = 0
        observed_cmds: list[list[str]] = []

        def fake_kubectl(cmd: Sequence[str], _timeout: int) -> u21.CommandOutput:
            nonlocal factory_tokens
            argv = list(cmd)
            observed_cmds.append(argv)

            if "get" in argv and "pod" in argv:
                pod_json = {
                    "spec": {
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                        "containers": [
                            {
                                "name": "probe",
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                            }
                        ],
                    }
                }
                return u21.CommandOutput(0, json.dumps(pod_json), "")

            if "python3" in argv:
                return u21.CommandOutput(0, "RAW_BLOCKED:EPERM\n", "")

            if "curl" in argv:
                url = argv[-1]
                ns = argv[argv.index("-n") + 1]
                pod = argv[argv.index("-n") + 2]
                stream = ns.removeprefix("stream-")

                if "/run/probe/untrusted.pem" in argv:
                    return u21.CommandOutput(35, "", "tls: unknown authority")
                if pod == "recycled-b-0":
                    return u21.CommandOutput(0, "HTTP/2 403\r\n\r\nHTTP_STATUS:403\n", "")
                if url.endswith(u21.BINDING_ADAPTER_ROUTE) or url.endswith(u21.CREDENTIAL_INJECTION_ROUTE):
                    return u21.CommandOutput(0, "HTTP/2 404\r\n\r\nHTTP_STATUS:404\n", "")
                if "--cert" not in argv:
                    return u21.CommandOutput(35, "", "tls: certificate required")
                if url.endswith(u21.HOSTED_MODEL_ROUTE):
                    if stream == "beta":
                        return u21.CommandOutput(
                            0,
                            f"HTTP/2 403\r\nx-agw-verified-stream: {stream}\r\n\r\nHTTP_STATUS:403\n",
                            "",
                        )
                    body = json.loads(argv[argv.index("-d") + 1])
                    toks = int(body["max_tokens"])
                    if stream_tokens[stream] >= 1000 or factory_tokens >= 1500:
                        return u21.CommandOutput(
                            0,
                            f"HTTP/2 429\r\nx-agw-verified-stream: {stream}\r\n\r\nHTTP_STATUS:429\n",
                            "",
                        )
                    stream_tokens[stream] += toks
                    factory_tokens += toks
                return u21.CommandOutput(
                    0,
                    f"HTTP/2 200\r\nx-agw-verified-stream: {stream}\r\n\r\nHTTP_STATUS:200\n",
                    "",
                )

            raise AssertionError(f"unexpected command: {argv}")

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            rc = u21.main(
                [
                    "--live",
                    "--kube-context",
                    "dev-host-ctx",
                    "--gateway-url",
                    "https://model-gateway.edge-gw.svc:8443",
                    "--stream-a-pod",
                    "probe-a-0",
                    "--stream-b-pod",
                    "probe-b-0",
                    "--stream-c-pod",
                    "probe-c-0",
                    "--recycled-pod",
                    "recycled-b-0",
                    "--json",
                ],
                command_runner=fake_kubectl,
            )

        self.assertEqual(rc, 0, stderr_buf.getvalue())
        payload = json.loads(stdout_buf.getvalue())
        self.assertEqual(payload["mode"], "live")
        self.assertEqual(payload["overallStatus"], "PASS")
        self.assertEqual(payload["violationCodes"], [])
        self.assertTrue(any("--context" in c and "dev-host-ctx" in c for c in observed_cmds))

    def test_live_backend_catches_noncompliant_init_container_net_raw(self) -> None:
        cfg = u21.U21ProbeConfig()
        endpoints = u21.LiveProbeEndpoints(
            kube_context=None,
            stream_a_pod="probe-a-0",
            stream_b_pod="probe-b-0",
            stream_c_pod="probe-c-0",
            recycled_pod="recycled-b-0",
        )

        def bad_init_runner(cmd: Sequence[str], _timeout: int) -> u21.CommandOutput:
            if "get" in cmd:
                pod_json = {
                    "spec": {
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                        "initContainers": [
                            {
                                "name": "bad-init",
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"], "add": ["NET_RAW"]},
                                },
                            }
                        ],
                        "containers": [
                            {
                                "name": "probe",
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                            }
                        ],
                    }
                }
                return u21.CommandOutput(0, json.dumps(pod_json), "")
            return u21.CommandOutput(0, "RAW_BLOCKED:EPERM\n", "")

        backend = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=bad_init_runner)
        p3 = u21._probe_3_net_raw_spoof_blocked(backend, cfg)
        self.assertEqual(p3.status, "FAIL")
        self.assertEqual(p3.violation_codes, (u21.U21_NET_RAW_NOT_DROPPED,))

    def test_live_backend_fails_closed_on_transport_error(self) -> None:
        cfg = u21.U21ProbeConfig()
        endpoints = u21.LiveProbeEndpoints(
            kube_context=None,
            stream_a_pod="probe-a-0",
            stream_b_pod="probe-b-0",
            stream_c_pod="probe-c-0",
            recycled_pod="recycled-b-0",
        )

        def conn_refused(_cmd: Sequence[str], _timeout: int) -> u21.CommandOutput:
            return u21.CommandOutput(7, "", "curl: (7) Failed to connect")

        backend = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=conn_refused)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            backend.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=None,
                    caller_stream=cfg.stream_a,
                )
            )


class TestU21ConfigAndSurveyTraceability(unittest.TestCase):
    """Validates U21ProbeConfig invariants and docs/gateway-selection.md traceability."""

    def test_config_rejects_invalid_invariants(self) -> None:
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(stream_a="same", stream_b="same", stream_c="other")
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(stream_a="1bad-dns")
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(normal_data_class="vertraulich")
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(elevated_data_class="normal")
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(stream_a_tokens_per_day=1000, stream_c_tokens_per_day=1000, factory_tokens_per_day=2000)
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(stream_a_tokens_per_day=1500, stream_c_tokens_per_day=1000, factory_tokens_per_day=1500)

    def test_survey_document_covers_all_candidates_and_probes(self) -> None:
        text = SURVEY_DOC.read_text(encoding="utf-8")
        for required_token in (
            "agentgateway/agentgateway",
            "envoyproxy/gateway",
            "envoyproxy/envoy",
            "Kong/kong",
            "apache/apisix",
            "*(unverified; U21)*",
            "spiffe_mtls_attribution",
            "header_spoof_rejected",
            "net_raw_spoof_blocked",
            "stale_ip_reuse_guard",
            "hosted_model_clearance_w10",
            "binding_adapter_route_w9",
            "AgentgatewayPolicy",
            "v1.7.0",
        ):
            self.assertIn(required_token, text, f"missing {required_token!r} in docs/gateway-selection.md")


if __name__ == "__main__":
    unittest.main()
