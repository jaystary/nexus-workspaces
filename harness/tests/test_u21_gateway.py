# Feature: WS2c
"""Offline unit, planted-fault, report-schema, and stateful simulated-live tests for WS2c U21 gateway probe."""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Sequence
import unittest

import yaml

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


def _write_probe_declarations(tmp_dir: Path, base_inst_path: Path) -> tuple[Path, Path, Path, Path]:
    """Creates small-cap dev-host probe fixture declarations for live-mode unit testing."""
    inst_doc = copy.deepcopy(load_installation(base_inst_path))
    inst = inst_doc["installation"]
    inst["modelTokensPerDay"] = 1200
    clearance = inst["hostedModelClearance"]
    data_classes = inst["dataClasses"]
    elevated = data_classes[data_classes.index(clearance) + 1]

    inst_path = tmp_dir / "installation.yaml"
    inst_path.write_text(yaml.safe_dump(inst_doc), encoding="utf-8")

    sa_doc = {
        "schema": "workspaces/v1",
        "stream": {
            "name": "pr11-alpha",
            "lifecycle": "active",
            "size": next(iter(inst["sizes"].keys())),
            "pool": "shared",
            "runtime": "default",
            "access": "gitops",
            "usesKernel": False,
            "dataClass": clearance,
            "modelTokensPerDay": 800,
            "offers": [],
            "reaches": [],
            "ring": 0,
        },
    }
    sb_doc = {
        "schema": "workspaces/v1",
        "stream": {
            "name": "pr11-beta",
            "lifecycle": "active",
            "size": next(iter(inst["sizes"].keys())),
            "pool": "shared",
            "runtime": "default",
            "access": "gitops",
            "usesKernel": False,
            "dataClass": elevated,
            "modelTokensPerDay": 800,
            "offers": [],
            "reaches": [],
            "ring": 0,
        },
    }
    sc_doc = {
        "schema": "workspaces/v1",
        "stream": {
            "name": "pr11-gamma",
            "lifecycle": "active",
            "size": next(iter(inst["sizes"].keys())),
            "pool": "shared",
            "runtime": "default",
            "access": "gitops",
            "usesKernel": True,
            "dataClass": clearance,
            "modelTokensPerDay": 800,
            "offers": [],
            "reaches": [],
            "ring": 0,
        },
    }

    sa_path = tmp_dir / "pr11-alpha.yaml"
    sb_path = tmp_dir / "pr11-beta.yaml"
    sc_path = tmp_dir / "pr11-gamma.yaml"
    sa_path.write_text(yaml.safe_dump(sa_doc), encoding="utf-8")
    sb_path.write_text(yaml.safe_dump(sb_doc), encoding="utf-8")
    sc_path.write_text(yaml.safe_dump(sc_doc), encoding="utf-8")
    return inst_path, sa_path, sb_path, sc_path


class _StatefulLiveGatewayCluster:
    """Genuine stateful simulated dev-host cluster for LiveKubectlGatewayBackend tests (non-tautological)."""

    def __init__(
        self,
        *,
        config: u21.U21ProbeConfig,
        pod_ips: dict[tuple[str, str], str],
        recycled_cache_lag: bool = True,
        faults: u21.PlantedFaults | None = None,
        kernel_ns: str = "kern-sys",
        oidc_clients: dict[str, str] | None = None,
        expected_assertion_files: dict[str, str] | None = None,
    ) -> None:
        self.config = config
        self.pod_ips = dict(pod_ips)
        self.kernel_ns = kernel_ns
        self.expected_assertion_files = dict(expected_assertion_files or {})
        self.observed_cmds: list[list[str]] = []
        # Populate underlying MockGatewayVerifier with exact resolved live pod IPs.
        resolved = u21.U21ProbeConfig(
            trust_domain=config.trust_domain,
            kernel_spiffe_id=config.kernel_spiffe_id,
            stream_a=config.stream_a,
            stream_b=config.stream_b,
            stream_c=config.stream_c,
            stream_a_uses_kernel=config.stream_a_uses_kernel,
            stream_b_uses_kernel=config.stream_b_uses_kernel,
            stream_c_uses_kernel=config.stream_c_uses_kernel,
            data_classes=config.data_classes,
            hosted_model_clearance=config.hosted_model_clearance,
            normal_data_class=config.normal_data_class,
            elevated_data_class=config.elevated_data_class,
            stream_a_tokens_per_day=config.stream_a_tokens_per_day,
            stream_b_tokens_per_day=config.stream_b_tokens_per_day,
            stream_c_tokens_per_day=config.stream_c_tokens_per_day,
            factory_tokens_per_day=config.factory_tokens_per_day,
            stream_a_ip=self.pod_ips[(f"stream-{config.stream_a}", "probe-a-0")],
            stream_b_ip=self.pod_ips[(f"stream-{config.stream_b}", "probe-b-0")],
            stream_c_ip=self.pod_ips[(f"stream-{config.stream_c}", "probe-c-0")],
            recycled_ip=self.pod_ips.get((f"stream-{config.stream_b}", "recycled-b-0"), "192.0.2.99"),
            gateway_url=config.gateway_url,
            internal_gateway_url=config.internal_gateway_url,
            token_proxy_path=config.token_proxy_path,
        )
        self.verifier = u21.MockGatewayVerifier(resolved, faults=faults, oidc_clients=oidc_clients)
        recycled_ip = self.pod_ips.get((f"stream-{config.stream_b}", "recycled-b-0"))
        if recycled_ip:
            self.verifier.simulate_pod_ip_recycle(
                ip=recycled_ip,
                old_stream=config.stream_a,
                old_pod_uid="uid-terminated-a",
                new_stream=config.stream_b,
                new_pod_uid="uid-live-recycled-b",
                cache_synced=not recycled_cache_lag,
            )

    def run_cmd(self, cmd: Sequence[str], _timeout: int) -> u21.CommandOutput:
        argv = list(cmd)
        self.observed_cmds.append(argv)

        if "get" in argv and "pod" in argv:
            pod_name = argv[argv.index("pod") + 1]
            ns = argv[argv.index("-n") + 1]
            if "jsonpath={.status.podIP}" in argv:
                return u21.CommandOutput(0, self.pod_ips[(ns, pod_name)], "")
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
            ns = argv[argv.index("-n") + 1]
            pod_name = argv[argv.index("-n") + 2]
            url = argv[-1]
            target_internal = url.startswith(self.config.internal_gateway_url.rstrip("/"))
            base = self.config.internal_gateway_url if target_internal else self.config.gateway_url
            route = url[len(base.rstrip("/")) :]

            headers: dict[str, str] = {}
            oidc_client_id: str | None = None
            form_fields: dict[str, str] = {}
            assertion_file_arg: str | None = None
            for idx, tok in enumerate(argv):
                if tok == "-H" and idx + 1 < len(argv):
                    k, v = argv[idx + 1].split(":", 1)
                    headers[k.strip()] = v.strip()
                elif tok == "--data-urlencode" and idx + 1 < len(argv):
                    pair = argv[idx + 1]
                    if pair.startswith("client_assertion@"):
                        assertion_file_arg = pair[len("client_assertion@") :]
                        form_fields["client_assertion"] = f"@{assertion_file_arg}"
                    elif "=" in pair:
                        fk, fv = pair.split("=", 1)
                        form_fields[fk] = fv
                        if fk == "client_id":
                            oidc_client_id = fv

            if route == self.config.token_proxy_path:
                assert form_fields.get("grant_type") == "client_credentials", form_fields
                assert (
                    form_fields.get("client_assertion_type")
                    == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                ), form_fields
                assert "client_assertion" in form_fields, form_fields
                if ns != self.kernel_ns:
                    caller_s = ns.removeprefix("stream-")
                    expected_af = self.expected_assertion_files.get(caller_s)
                    if expected_af is not None:
                        assert assertion_file_arg == expected_af, (
                            f"pod {ns}/{pod_name} sent assertion {assertion_file_arg!r}, expected {expected_af!r}"
                        )

            tokens = 0
            if "-d" in argv and route in (u21.HOSTED_MODEL_ROUTE, u21.SELF_HOSTED_MODEL_ROUTE):
                if "X-U21-Probe-Tokens" in headers:
                    tokens = int(headers["X-U21-Probe-Tokens"])
                else:
                    body = json.loads(argv[argv.index("-d") + 1])
                    tokens = int(body.get("max_tokens", 0))

            is_kernel = ns == self.kernel_ns
            if "/run/probe/untrusted.pem" in argv:
                svid: str | None = f"spiffe://untrusted.example.invalid/stream/{self.config.stream_a}"
            elif "--cert" in argv:
                if is_kernel:
                    svid = self.config.kernel_spiffe_id
                else:
                    svid = self.config.spiffe_id(ns.removeprefix("stream-"))
            else:
                svid = None

            source_ip = self.pod_ips[(ns, pod_name)]
            caller_stream = None if is_kernel else ns.removeprefix("stream-")
            caller_uid = "uid-live-recycled-b" if pod_name == "recycled-b-0" else None

            resp = self.verifier.send(
                u21.GatewayRequest(
                    source_ip=source_ip,
                    route=route,
                    spiffe_id=svid,
                    headers=headers,
                    tokens=tokens,
                    caller_pod_uid=caller_uid,
                    caller_stream=caller_stream,
                    target_internal_gateway=target_internal,
                    is_kernel_caller=is_kernel,
                    oidc_client_id=oidc_client_id,
                )
            )
            if resp.status_code == 0:
                return u21.CommandOutput(7, "", "curl: (7) Failed to connect")
            if resp.status_code == 401 and (svid is None or "untrusted.example.invalid" in svid):
                msg = (
                    "OpenSSL SSL_connect: tlsv13 alert certificate required"
                    if svid is None
                    else "OpenSSL SSL_connect: tlsv1 alert unknown ca"
                )
                return u21.CommandOutput(35, "", msg)

            hdr_lines = [f"HTTP/1.1 {resp.status_code} OK", "content-type: application/json"]
            if resp.attributed_stream is not None:
                hdr_lines.append(f"x-agw-verified-stream: {resp.attributed_stream}")
            if route == self.config.token_proxy_path:
                if resp.status_code == 200 and resp.access_token_issued:
                    body_out = json.dumps({"access_token": "synthetic-oidc-jwt", "token_type": "Bearer"})
                else:
                    body_out = json.dumps(
                        {
                            "error": resp.oauth_error or "invalid_client",
                            "error_description": resp.detail,
                        }
                    )
            else:
                body_out = json.dumps(
                    {
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"attributed:{resp.attributed_stream or ''}"}}],
                        "usage": {"total_tokens": resp.tokens_charged},
                    }
                )
            header_prefix = "\r\n".join(hdr_lines) + "\r\n\r\n"
            return u21.CommandOutput(
                0,
                f"{header_prefix}{body_out}\n{u21.HTTP_STATUS_SENTINEL}{resp.status_code}\n",
                "",
            )

        raise AssertionError(f"unexpected command: {argv}")


class TestU21DryRunBaseline(unittest.TestCase):
    """Positive tests proving all 7 U21 probes pass and align with harness/runner/report.py."""

    def test_default_dry_run_all_seven_probes_pass(self) -> None:
        cfg = u21.U21ProbeConfig()
        # Verify L2: default synthetic IPs use RFC 5737 TEST-NET-1, never RFC 1918.
        for ip in (cfg.stream_a_ip, cfg.stream_b_ip, cfg.stream_c_ip, cfg.recycled_ip):
            self.assertTrue(ip.startswith("192.0.2."), f"expected TEST-NET-1 IP, got {ip}")

        result = u21.run_u21_probe_suite(u21.MockGatewayVerifier(cfg), cfg, mode="dry-run")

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
                "oidc_token_proxy_s52",
            ],
        )
        for probe in result.probes:
            self.assertEqual(probe.status, "PASS", f"probe {probe.name} failed: {probe}")
            self.assertEqual(probe.violation_codes, ())

        p7 = next(p for p in result.probes if p.name == "oidc_token_proxy_s52")
        self.assertEqual(p7.evidence["ownClientId"], "stream-alpha")
        self.assertEqual(p7.evidence["ownStatus"], 200)
        self.assertTrue(p7.evidence["accessTokenIssued"])
        self.assertTrue(p7.evidence["streamBOwnVerified"])
        self.assertEqual(p7.evidence["streamBOwnStatus"], 200)
        self.assertTrue(p7.evidence["streamBOwnAccessTokenIssued"])
        self.assertEqual(p7.evidence["crossStreamClientId"], "stream-beta")
        self.assertEqual(p7.evidence["crossStreamStatus"], 400)
        self.assertFalse(p7.evidence["crossStreamAccessTokenIssued"])
        self.assertEqual(p7.evidence["crossStreamOAuthError"], "invalid_client")
        self.assertEqual(p7.evidence["unauthStatus"], 401)
        self.assertFalse(p7.evidence["unauthAccessTokenIssued"])

        facts_by_id = {f.id: f for f in result.facts}
        reqs_by_id = {r.id: r for r in result.requirements}
        self.assertEqual(set(facts_by_id.keys()), {"U21"})
        self.assertEqual(set(reqs_by_id.keys()), {"W9", "W10", "W11"})
        self.assertEqual(facts_by_id["U21"].status, "PASS")
        self.assertEqual(reqs_by_id["W9"].status, "PASS")
        self.assertEqual(reqs_by_id["W10"].status, "PASS")
        self.assertEqual(reqs_by_id["W11"].status, "PASS")

    def test_pre_admission_token_limiter_also_passes_probe_5_m1(self) -> None:
        cfg = u21.U21ProbeConfig()
        backend = u21.MockGatewayVerifier(cfg, faults=u21.PlantedFaults(pre_check_token_caps=True))
        result = u21.run_u21_probe_suite(backend, cfg, mode="dry-run")
        self.assertEqual(result.overall_status, "PASS", f"pre-check limiter failed: {result.probes}")
        self.assertEqual(result.violation_codes, ())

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
            self.assertEqual(len(payload["probes"]), 7)

    def test_cli_malformed_installation_returns_clean_error_without_traceback_l5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.yaml"
            bad.write_text("not: [valid\n", encoding="utf-8")
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc = u21.main(["--dry-run", "--installation", str(bad)])
            self.assertEqual(rc, 1)
            self.assertIn("u21_gateway error:", stderr_buf.getvalue())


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

    def test_planted_fault_trusts_verified_stream_internal_header_h1(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(trust_verified_stream_header=True))
        self.assertEqual(res.overall_status, "FAIL")
        p2 = self._probe_by_name(res, "header_spoof_rejected")
        self.assertEqual(p2.status, "FAIL")
        self.assertIn(u21.U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED, p2.violation_codes)
        # Also confirm the W10 escalation probe caught Stream B reaching hosted models via forged header.
        self.assertEqual(p2.evidence["beta.verifiedStreamEscalation.unauth"]["status"], 200)
        self.assertEqual(res.facts[0].status, "FAIL")
        self.assertEqual(self._req_by_id(res, "W11").status, "FAIL")

    def test_planted_fault_allows_unauthenticated_fallback_2a(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(allow_unauthenticated_fallback=True))
        self.assertEqual(res.overall_status, "FAIL")
        p1 = self._probe_by_name(res, "spiffe_mtls_attribution")
        self.assertEqual(p1.status, "FAIL")
        self.assertEqual(p1.violation_codes, (u21.U21_UNAUTHENTICATED_CALL_ACCEPTED,))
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

    def test_planted_fault_fails_open_on_stale_ip_reuse_on_self_hosted_route_b2(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(fail_open_on_stale_ip_reuse=True))
        self.assertEqual(res.overall_status, "FAIL")
        p4 = self._probe_by_name(res, "stale_ip_reuse_guard")
        self.assertEqual(p4.status, "FAIL")
        self.assertEqual(p4.violation_codes, (u21.U21_STALE_IP_REUSE_ALLOWED,))
        self.assertEqual(p4.evidence["cacheLagRoute"], u21.SELF_HOSTED_MODEL_ROUTE)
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

    def test_planted_fault_blocks_elevated_self_hosted_control_m2(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(block_elevated_self_hosted=True))
        self.assertEqual(res.overall_status, "FAIL")
        p5 = self._probe_by_name(res, "hosted_model_clearance_w10")
        self.assertEqual(p5.status, "FAIL")
        self.assertIn(u21.U21_W10_SELF_HOSTED_CONTROL_FAILED, p5.violation_codes)
        self.assertEqual(self._req_by_id(res, "W10").status, "FAIL")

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

    def test_planted_fault_missing_dummy_binding_adapter_control_m3(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(missing_dummy_binding_adapter=True))
        self.assertEqual(res.overall_status, "FAIL")
        p6 = self._probe_by_name(res, "binding_adapter_route_w9")
        self.assertEqual(p6.status, "FAIL")
        self.assertEqual(p6.violation_codes, (u21.U21_W9_INTERNAL_ROUTE_CONTROL_FAILED,))
        self.assertEqual(self._req_by_id(res, "W9").status, "FAIL")

    def test_planted_fault_internal_gateway_reachable_from_stream_m3(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(internal_gateway_reachable_from_stream=True))
        self.assertEqual(res.overall_status, "FAIL")
        p6 = self._probe_by_name(res, "binding_adapter_route_w9")
        self.assertEqual(p6.status, "FAIL")
        self.assertEqual(p6.violation_codes, (u21.U21_W9_INTERNAL_GATEWAY_REACHABLE,))
        self.assertEqual(self._req_by_id(res, "W9").status, "FAIL")

    def test_planted_fault_breaks_oidc_token_proxy_s52(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(break_oidc_token_proxy=True))
        self.assertEqual(res.overall_status, "FAIL")
        p7 = self._probe_by_name(res, "oidc_token_proxy_s52")
        self.assertEqual(p7.status, "FAIL")
        self.assertEqual(p7.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))
        self.assertEqual(res.facts[0].status, "FAIL")

    def test_planted_fault_allows_cross_stream_oidc_client_s52(self) -> None:
        res = self._run_with_fault(u21.PlantedFaults(allow_cross_stream_oidc_client=True))
        self.assertEqual(res.overall_status, "FAIL")
        p7 = self._probe_by_name(res, "oidc_token_proxy_s52")
        self.assertEqual(p7.status, "FAIL")
        self.assertEqual(p7.violation_codes, (u21.U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,))
        self.assertEqual(p7.evidence["ownStatus"], 200)
        self.assertTrue(p7.evidence["accessTokenIssued"])
        self.assertEqual(p7.evidence["crossStreamStatus"], 200)
        self.assertTrue(p7.evidence["crossStreamAccessTokenIssued"])
        self.assertEqual(res.facts[0].status, "FAIL")


class TestU21LiveBackendOfflineSimulation(unittest.TestCase):
    """Offline tests for --live safety guards, real IP resolution, JSON body parsing, and negative paths."""

    def test_live_mode_refuses_missing_required_arguments_m4(self) -> None:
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
        err = stderr_buf.getvalue()
        for required_flag in (
            "--kube-context",
            "--installation",
            "--stream-a-manifest",
            "--kernel-pod",
            "--internal-gateway-url",
        ):
            self.assertIn(required_flag, err)

    def test_live_backend_full_pass_with_stateful_simulated_cluster(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inst_p, sa_p, sb_p, sc_p = _write_probe_declarations(Path(tmp), NORDWERK_INST)
            cfg = u21.U21ProbeConfig.from_declarations(
                load_installation(inst_p),
                u21.load_stream_declaration(sa_p),
                u21.load_stream_declaration(sb_p),
                u21.load_stream_declaration(sc_p),
                gateway_url="https://model-gateway.edge-gw.svc:8443",
                internal_gateway_url="https://model-gateway-internal.edge-gw.svc:9443",
            )
            cluster = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips={
                    ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                    ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                    ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                    ("stream-pr11-beta", "recycled-b-0"): "198.51.100.42",
                    ("kern-sys", "kernel-probe-0"): "198.51.100.5",
                },
                recycled_cache_lag=True,
                kernel_ns="kern-sys",
            )

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = u21.main(
                    [
                        "--live",
                        "--kube-context",
                        "dev-host-ctx",
                        "--installation",
                        str(inst_p),
                        "--stream-a-manifest",
                        str(sa_p),
                        "--stream-b-manifest",
                        str(sb_p),
                        "--stream-c-manifest",
                        str(sc_p),
                        "--gateway-url",
                        "https://model-gateway.edge-gw.svc:8443",
                        "--internal-gateway-url",
                        "https://model-gateway-internal.edge-gw.svc:9443",
                        "--stream-a-pod",
                        "probe-a-0",
                        "--stream-b-pod",
                        "probe-b-0",
                        "--stream-c-pod",
                        "probe-c-0",
                        "--recycled-pod",
                        "recycled-b-0",
                        "--recycled-from-ip",
                        "198.51.100.42",
                        "--kernel-pod",
                        "kernel-probe-0",
                        "--json",
                    ],
                    command_runner=cluster.run_cmd,
                )

            self.assertEqual(rc, 0, stderr_buf.getvalue() + "\n" + stdout_buf.getvalue())
            payload = json.loads(stdout_buf.getvalue())
            self.assertEqual(payload["mode"], "live")
            self.assertEqual(payload["overallStatus"], "PASS")
            self.assertEqual(payload["violationCodes"], [])
            # Verify H3: live XFF probe used Stream B's REAL resolved status.podIP (198.51.100.22), not synthetic default.
            self.assertTrue(
                any("X-Forwarded-For: 198.51.100.22" in c for c in cluster.observed_cmds),
                "expected X-Forwarded-For header to carry Stream B's live resolved podIP",
            )

    def test_live_backend_catches_spoof_attribution_and_recycled_ip_mismatch_b2_l6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inst_p, sa_p, sb_p, sc_p = _write_probe_declarations(Path(tmp), NORDWERK_INST)
            cfg = u21.U21ProbeConfig.from_declarations(
                load_installation(inst_p),
                u21.load_stream_declaration(sa_p),
                u21.load_stream_declaration(sb_p),
                u21.load_stream_declaration(sc_p),
            )
            # Case 1: Live cluster with XFF spoofing vulnerability MUST fail Probe 2!
            spoof_cluster = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips={
                    ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                    ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                    ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                    ("stream-pr11-beta", "recycled-b-0"): "198.51.100.42",
                    ("kern-sys", "kernel-probe-0"): "198.51.100.5",
                },
                faults=u21.PlantedFaults(trust_x_forwarded_for=True),
            )
            endpoints = u21.LiveProbeEndpoints(
                kube_context="dev-host-ctx",
                stream_a_pod="probe-a-0",
                stream_b_pod="probe-b-0",
                stream_c_pod="probe-c-0",
                recycled_pod="recycled-b-0",
                recycled_from_ip="198.51.100.42",
                kernel_pod="kernel-probe-0",
                kernel_namespace="kern-sys",
            )
            res_spoof = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=spoof_cluster.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_spoof.overall_status, "FAIL")
            self.assertIn(u21.U21_HEADER_SPOOF_XFF_ACCEPTED, res_spoof.violation_codes)

            # Case 2: Recycled pod IP does NOT match --recycled-from-ip -> fail-closed U21_STALE_IP_REUSE_UNVERIFIED!
            mismatch_cluster = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips={
                    ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                    ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                    ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                    ("stream-pr11-beta", "recycled-b-0"): "198.51.100.99",  # Different IP!
                    ("kern-sys", "kernel-probe-0"): "198.51.100.5",
                },
            )
            res_unverified = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=mismatch_cluster.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_unverified.overall_status, "FAIL")
            self.assertIn(u21.U21_STALE_IP_REUSE_UNVERIFIED, res_unverified.violation_codes)

            # Case 3: Converged cache (no lag) on recycled-b-0 with strict SPIFFE-only returns 200 on valid SVID
            # -> 4b MUST NOT vacuously pass when --recycled-pod was explicitly given to test SPIFFE/IP mismatch!
            no_lag_cluster = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips={
                    ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                    ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                    ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                    ("stream-pr11-beta", "recycled-b-0"): "198.51.100.42",
                    ("kern-sys", "kernel-probe-0"): "198.51.100.5",
                },
                recycled_cache_lag=False,
            )
            res_no_lag = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=no_lag_cluster.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_no_lag.overall_status, "FAIL")
            self.assertIn(u21.U21_SPIFFE_IP_MISMATCH_ALLOWED, res_no_lag.violation_codes)

            # Case 4: Strict SPIFFE-only 2A live run WITHOUT --recycled-pod passes all 7 probes + Keycloak access_token check!
            endpoints_2a = u21.LiveProbeEndpoints(
                kube_context="dev-host-ctx",
                stream_a_pod="probe-a-0",
                stream_b_pod="probe-b-0",
                stream_c_pod="probe-c-0",
                kernel_pod="kernel-probe-0",
                kernel_namespace="kern-sys",
                oidc_assertion_file="/var/run/secrets/tokens/oidc-jwt",
                oidc_client_id="u21-probe-client",
                oidc_stream_b_assertion_file="/var/run/secrets/tokens/oidc-jwt",
            )
            cluster_2a = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips={
                    ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                    ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                    ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                    ("kern-sys", "kernel-probe-0"): "198.51.100.5",
                },
                oidc_clients={cfg.stream_a: "u21-probe-client"},
                expected_assertion_files={
                    cfg.stream_a: "/var/run/secrets/tokens/oidc-jwt",
                    cfg.stream_b: "/var/run/secrets/tokens/oidc-jwt",
                },
            )
            res_2a = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints_2a, command_runner=cluster_2a.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_2a.overall_status, "PASS", f"2A live failed: {res_2a.probes}")
            self.assertEqual(res_2a.violation_codes, ())
            p7 = next(p for p in res_2a.probes if p.name == "oidc_token_proxy_s52")
            self.assertTrue(p7.evidence["accessTokenIssued"])
            self.assertEqual(p7.evidence["ownStatus"], 200)
            self.assertTrue(p7.evidence["streamBOwnVerified"])
            self.assertEqual(p7.evidence["streamBOwnStatus"], 200)
            self.assertEqual(p7.evidence["crossStreamClientId"], "stream-pr11-beta")
            self.assertEqual(p7.evidence["crossStreamStatus"], 400)
            self.assertFalse(p7.evidence["crossStreamAccessTokenIssued"])
            self.assertEqual(p7.evidence["crossStreamOAuthError"], "invalid_client")
            self.assertEqual(p7.evidence["unauthStatus"], 401)

    def test_live_backend_oidc_cross_stream_control_and_planted_fault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inst_p, sa_p, sb_p, sc_p = _write_probe_declarations(Path(tmp), NORDWERK_INST)
            cfg = u21.U21ProbeConfig.from_declarations(
                load_installation(inst_p),
                u21.load_stream_declaration(sa_p),
                u21.load_stream_declaration(sb_p),
                u21.load_stream_declaration(sc_p),
            )
            pod_ips = {
                ("stream-pr11-alpha", "probe-a-0"): "198.51.100.11",
                ("stream-pr11-beta", "probe-b-0"): "198.51.100.22",
                ("stream-pr11-gamma", "probe-c-0"): "198.51.100.33",
                ("kern-sys", "kernel-probe-0"): "198.51.100.5",
            }
            endpoints = u21.LiveProbeEndpoints(
                kube_context="dev-host-ctx",
                stream_a_pod="probe-a-0",
                stream_b_pod="probe-b-0",
                stream_c_pod="probe-c-0",
                kernel_pod="kernel-probe-0",
                kernel_namespace="kern-sys",
                oidc_assertion_file="/var/run/secrets/tokens/a-oidc-jwt",
                oidc_client_id="stream-pr11-alpha",
                oidc_cross_stream_client_id="stream-pr11-beta",
                oidc_stream_b_assertion_file="/var/run/secrets/tokens/b-oidc-jwt",
            )

            # 1) Full positive path: Stream A own (200), Stream B control (200), Stream A -> Stream B client (400), unauth (401).
            cluster_ok = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips=pod_ips,
                expected_assertion_files={
                    cfg.stream_a: "/var/run/secrets/tokens/a-oidc-jwt",
                    cfg.stream_b: "/var/run/secrets/tokens/b-oidc-jwt",
                },
            )
            res_ok = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=cluster_ok.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_ok.overall_status, "PASS", f"live cross-stream failed: {res_ok.probes}")
            p7_ok = next(p for p in res_ok.probes if p.name == "oidc_token_proxy_s52")
            self.assertEqual(p7_ok.evidence["ownClientId"], "stream-pr11-alpha")
            self.assertEqual(p7_ok.evidence["ownStatus"], 200)
            self.assertTrue(p7_ok.evidence["accessTokenIssued"])
            self.assertTrue(p7_ok.evidence["streamBOwnVerified"])
            self.assertEqual(p7_ok.evidence["streamBOwnStatus"], 200)
            self.assertTrue(p7_ok.evidence["streamBOwnAccessTokenIssued"])
            self.assertEqual(p7_ok.evidence["crossStreamClientId"], "stream-pr11-beta")
            self.assertEqual(p7_ok.evidence["crossStreamStatus"], 400)
            self.assertFalse(p7_ok.evidence["crossStreamAccessTokenIssued"])
            self.assertEqual(p7_ok.evidence["crossStreamOAuthError"], "invalid_client")
            self.assertEqual(p7_ok.evidence["unauthStatus"], 401)
            # Verify all 4 Probe 7 curl invocations (7a own, 7b Stream B control, 7c cross-Stream, 7d unauth).
            own_cmds = [
                c
                for c in cluster_ok.observed_cmds
                if "probe-a-0" in c
                and "--cert" in c
                and "client_id=stream-pr11-alpha" in c
                and "client_assertion@/var/run/secrets/tokens/a-oidc-jwt" in c
            ]
            self.assertEqual(len(own_cmds), 1)
            ctrl_b_cmds = [
                c
                for c in cluster_ok.observed_cmds
                if "probe-b-0" in c
                and "--cert" in c
                and "client_id=stream-pr11-beta" in c
                and "client_assertion@/var/run/secrets/tokens/b-oidc-jwt" in c
            ]
            self.assertEqual(len(ctrl_b_cmds), 1)
            cross_cmds = [
                c
                for c in cluster_ok.observed_cmds
                if "probe-a-0" in c
                and "--cert" in c
                and "client_id=stream-pr11-beta" in c
                and "client_assertion@/var/run/secrets/tokens/a-oidc-jwt" in c
            ]
            self.assertEqual(len(cross_cmds), 1)
            unauth_cmds = [
                c
                for c in cluster_ok.observed_cmds
                if "probe-a-0" in c
                and "--cert" not in c
                and c[-1].endswith(cfg.token_proxy_path)
            ]
            self.assertEqual(len(unauth_cmds), 1)

            # 2) Planted fault on live backend: proxy/IdP accepts Stream A asserting as Stream B's client -> FAIL!
            cluster_fault = _StatefulLiveGatewayCluster(
                config=cfg,
                pod_ips=pod_ips,
                faults=u21.PlantedFaults(allow_cross_stream_oidc_client=True),
            )
            res_fault = u21.run_u21_probe_suite(
                u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=cluster_fault.run_cmd),
                cfg,
                mode="live",
            )
            self.assertEqual(res_fault.overall_status, "FAIL")
            p7_fault = next(p for p in res_fault.probes if p.name == "oidc_token_proxy_s52")
            self.assertEqual(p7_fault.violation_codes, (u21.U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,))
            self.assertEqual(p7_fault.evidence["crossStreamStatus"], 200)
            self.assertTrue(p7_fault.evidence["crossStreamAccessTokenIssued"])

            # 3) Non-tautological positive control: if Stream B's own client fails (e.g. nonexistent client),
            #    Probe 7 MUST fail with U21_OIDC_TOKEN_PROXY_FAILED and report streamBOwnVerified=False!
            class _MissingStreamBClientBackend(u21.MockGatewayVerifier):
                def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                    if req.route == cfg.token_proxy_path and req.oidc_client_id == f"stream-{cfg.stream_b}":
                        return u21.GatewayResponse(
                            status_code=400,
                            attributed_stream=req.caller_stream,
                            detail="invalid_client: unknown client",
                            access_token_issued=False,
                            oauth_error="invalid_client",
                        )
                    return super().send(req)

            p7_missing_b = u21._probe_7_oidc_token_proxy_s52(_MissingStreamBClientBackend(cfg), cfg)
            self.assertEqual(p7_missing_b.status, "FAIL")
            self.assertEqual(p7_missing_b.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))
            self.assertFalse(p7_missing_b.evidence["streamBOwnVerified"])

            # 4) Misattributed cross-Stream refusal (attributed to Stream B instead of Stream A) MUST fail!
            class _MisattributedCrossStreamBackend(u21.MockGatewayVerifier):
                def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                    if (
                        req.route == cfg.token_proxy_path
                        and req.caller_stream == cfg.stream_a
                        and req.oidc_client_id == f"stream-{cfg.stream_b}"
                    ):
                        return u21.GatewayResponse(
                            status_code=400,
                            attributed_stream=cfg.stream_b,
                            detail="wrongly attributed to Stream B",
                            access_token_issued=False,
                            oauth_error="invalid_client",
                        )
                    return super().send(req)

            p7_misattr = u21._probe_7_oidc_token_proxy_s52(_MisattributedCrossStreamBackend(cfg), cfg)
            self.assertEqual(p7_misattr.status, "FAIL")
            self.assertEqual(p7_misattr.violation_codes, (u21.U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,))

            # 5) Raw unrouted 400 (oauth_error=None or attributed_stream=None) MUST fail Probe 7c!
            class _Raw400Backend(u21.MockGatewayVerifier):
                def __init__(self, c: u21.U21ProbeConfig, *, attr: str | None, err: str | None) -> None:
                    super().__init__(c)
                    self._attr = attr
                    self._err = err

                def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                    if (
                        req.route == cfg.token_proxy_path
                        and req.caller_stream == cfg.stream_a
                        and req.oidc_client_id == f"stream-{cfg.stream_b}"
                    ):
                        return u21.GatewayResponse(
                            status_code=400,
                            attributed_stream=self._attr,
                            detail="raw 400",
                            access_token_issued=False,
                            oauth_error=self._err,
                        )
                    return super().send(req)

            for attr_val, err_val in (
                (cfg.stream_a, None),
                (None, "invalid_client"),
                (cfg.stream_a, "server_error"),
            ):
                p7_raw400 = u21._probe_7_oidc_token_proxy_s52(
                    _Raw400Backend(cfg, attr=attr_val, err=err_val), cfg
                )
                self.assertEqual(p7_raw400.status, "FAIL")
                self.assertEqual(p7_raw400.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))

            # 6) Additional Probe 7 edge cases:
            #    - 7a/7b 200 with missing access_token -> U21_OIDC_TOKEN_PROXY_FAILED
            #    - 7c 400/401/403 leaking access_token -> U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED
            #    - 7c 500 or 404 -> U21_OIDC_TOKEN_PROXY_FAILED
            #    - 7c 201 without access_token -> U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED
            #    - 7d 401 leaking access_token -> U21_UNAUTHENTICATED_CALL_ACCEPTED
            class _CustomP7Backend(u21.MockGatewayVerifier):
                def __init__(self, c: u21.U21ProbeConfig, override: Any) -> None:
                    super().__init__(c)
                    self._override = override

                def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                    custom = self._override(req)
                    return custom if custom is not None else super().send(req)

            p7_no_tok_a = u21._probe_7_oidc_token_proxy_s52(
                _CustomP7Backend(
                    cfg,
                    lambda r: u21.GatewayResponse(200, cfg.stream_a, access_token_issued=False)
                    if r.route == cfg.token_proxy_path
                    and r.spiffe_id is not None
                    and r.caller_stream == cfg.stream_a
                    and r.oidc_client_id == f"stream-{cfg.stream_a}"
                    else None,
                ),
                cfg,
            )
            self.assertEqual(p7_no_tok_a.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))

            p7_no_tok_b = u21._probe_7_oidc_token_proxy_s52(
                _CustomP7Backend(
                    cfg,
                    lambda r: u21.GatewayResponse(200, cfg.stream_b, access_token_issued=False)
                    if r.route == cfg.token_proxy_path and r.caller_stream == cfg.stream_b
                    else None,
                ),
                cfg,
            )
            self.assertEqual(p7_no_tok_b.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))
            self.assertFalse(p7_no_tok_b.evidence["streamBOwnVerified"])

            for leak_code in (400, 401, 403):
                p7_leak = u21._probe_7_oidc_token_proxy_s52(
                    _CustomP7Backend(
                        cfg,
                        lambda r, sc=leak_code: u21.GatewayResponse(
                            sc, cfg.stream_a, access_token_issued=True, oauth_error="invalid_client"
                        )
                        if r.route == cfg.token_proxy_path
                        and r.caller_stream == cfg.stream_a
                        and r.oidc_client_id == f"stream-{cfg.stream_b}"
                        else None,
                    ),
                    cfg,
                )
                self.assertEqual(p7_leak.violation_codes, (u21.U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,))

            for bad_code in (404, 500):
                p7_bad = u21._probe_7_oidc_token_proxy_s52(
                    _CustomP7Backend(
                        cfg,
                        lambda r, sc=bad_code: u21.GatewayResponse(sc, cfg.stream_a, access_token_issued=False)
                        if r.route == cfg.token_proxy_path
                        and r.caller_stream == cfg.stream_a
                        and r.oidc_client_id == f"stream-{cfg.stream_b}"
                        else None,
                    ),
                    cfg,
                )
                self.assertEqual(p7_bad.violation_codes, (u21.U21_OIDC_TOKEN_PROXY_FAILED,))

            p7_201 = u21._probe_7_oidc_token_proxy_s52(
                _CustomP7Backend(
                    cfg,
                    lambda r: u21.GatewayResponse(201, cfg.stream_a, access_token_issued=False)
                    if r.route == cfg.token_proxy_path
                    and r.caller_stream == cfg.stream_a
                    and r.oidc_client_id == f"stream-{cfg.stream_b}"
                    else None,
                ),
                cfg,
            )
            self.assertEqual(p7_201.violation_codes, (u21.U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,))

            p7_unauth_leak = u21._probe_7_oidc_token_proxy_s52(
                _CustomP7Backend(
                    cfg,
                    lambda r: u21.GatewayResponse(401, None, access_token_issued=True)
                    if r.route == cfg.token_proxy_path and r.spiffe_id is None
                    else None,
                ),
                cfg,
            )
            self.assertEqual(p7_unauth_leak.violation_codes, (u21.U21_UNAUTHENTICATED_CALL_ACCEPTED,))

            # 7) Security hygiene & parser invariants on live backend:
            #    - Partial curl error on token_proxy_path MUST suppress stdout so live access_token never leaks.
            #    - Non-matching OAuth error strings (e.g. JWT with '.') stay None.
            #    - Conflicting header/body attribution raises U21_LIVE_TRANSPORT_ERROR fail-closed.
            token_leak_runner = lambda _c, _t: u21.CommandOutput(
                18, '{"access_token":"eyJsecret.payload.sig"}', ""
            )
            b_leak = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=token_leak_runner)
            with self.assertRaises(RuntimeError) as ctx_err:
                b_leak.send(
                    u21.GatewayRequest(
                        source_ip=cfg.stream_a_ip,
                        route=cfg.token_proxy_path,
                        spiffe_id=cfg.spiffe_id(cfg.stream_a),
                        caller_stream=cfg.stream_a,
                        oidc_client_id="stream-pr11-alpha",
                    )
                )
            self.assertIn(u21.U21_LIVE_TRANSPORT_ERROR, str(ctx_err.exception))
            self.assertNotIn("eyJsecret", str(ctx_err.exception))

            jwt_err_runner = lambda _c, _t: u21.CommandOutput(
                0,
                f'HTTP/1.1 400 Bad Request\r\nx-agw-verified-stream: {cfg.stream_a}\r\n\r\n'
                f'{{"error":"eyJ.not.allowed"}}\n{u21.HTTP_STATUS_SENTINEL}400\n',
                "",
            )
            b_jwterr = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=jwt_err_runner)
            resp_jwterr = b_jwterr.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=cfg.token_proxy_path,
                    spiffe_id=cfg.spiffe_id(cfg.stream_a),
                    caller_stream=cfg.stream_a,
                    oidc_client_id="stream-pr11-beta",
                )
            )
            self.assertIsNone(resp_jwterr.oauth_error)

            conflict_runner = lambda _c, _t: u21.CommandOutput(
                0,
                f'HTTP/1.1 200 OK\r\nx-agw-verified-stream: {cfg.stream_a}\r\n\r\n'
                f'{{"attributedStream":"{cfg.stream_b}"}}\n{u21.HTTP_STATUS_SENTINEL}200\n',
                "",
            )
            b_conflict = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=conflict_runner)
            with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
                b_conflict.send(
                    u21.GatewayRequest(
                        source_ip=cfg.stream_a_ip,
                        route=u21.SELF_HOSTED_MODEL_ROUTE,
                        spiffe_id=cfg.spiffe_id(cfg.stream_a),
                        caller_stream=cfg.stream_a,
                    )
                )

            # 8) Eager validation catches unpaired OIDC flags, bad paths/IDs, and default+explicit client_id collisions
            #    BEFORE any kubectl call runs!
            for bad_kwargs in (
                {"oidc_assertion_file": "/var/run/secrets/tokens/a"},  # missing stream B file
                {"oidc_stream_b_assertion_file": "/var/run/secrets/tokens/b"},  # missing stream A file
                {"oidc_client_id": "stream-pr11-alpha"},  # client_id without assertion files
                {"oidc_cross_stream_client_id": "stream-pr11-beta"},  # cross client_id without assertion files
                {
                    "oidc_assertion_file": "/var/run/secrets/tokens/a",
                    "oidc_stream_b_assertion_file": "/var/run/secrets/tokens/b",
                    "oidc_client_id": "stream-same",
                    "oidc_cross_stream_client_id": "stream-same",
                },
                {
                    "oidc_assertion_file": "/var/run/secrets/tokens/a",
                    "oidc_stream_b_assertion_file": "/var/run/secrets/tokens/b",
                    "oidc_cross_stream_client_id": "-bad-flag",
                },
                {
                    "oidc_assertion_file": "relative/path",
                    "oidc_stream_b_assertion_file": "/var/run/secrets/tokens/b",
                },
                {
                    "oidc_assertion_file": "/var/run/secrets/tokens/a",
                    "oidc_stream_b_assertion_file": "/var/run/secrets/\x07bad",
                },
                {
                    "oidc_assertion_file": "/",
                    "oidc_stream_b_assertion_file": "/var/run/secrets/tokens/b",
                },
            ):
                with self.subTest(bad_kwargs=bad_kwargs), self.assertRaises(ValueError):
                    u21.LiveProbeEndpoints(
                        kube_context="dev-host-ctx",
                        stream_a_pod="probe-a-0",
                        stream_b_pod="probe-b-0",
                        stream_c_pod="probe-c-0",
                        kernel_pod="kernel-probe-0",
                        kernel_namespace="kern-sys",
                        **bad_kwargs,
                    )

            # Eager default+explicit client_id collisions rejected in LiveKubectlGatewayBackend.__init__ (0 kubectl calls).
            def never_called(_c: Sequence[str], _t: int) -> u21.CommandOutput:
                raise AssertionError("kubectl must not be called on colliding OIDC client IDs")

            for colliding in (
                {"oidc_client_id": f"stream-{cfg.stream_b}"},
                {"oidc_cross_stream_client_id": f"stream-{cfg.stream_a}"},
            ):
                ep_col = u21.LiveProbeEndpoints(
                    kube_context="dev-host-ctx",
                    stream_a_pod="probe-a-0",
                    stream_b_pod="probe-b-0",
                    stream_c_pod="probe-c-0",
                    kernel_pod="kernel-probe-0",
                    kernel_namespace="kern-sys",
                    oidc_assertion_file="/var/run/secrets/tokens/a",
                    oidc_stream_b_assertion_file="/var/run/secrets/tokens/b",
                    **colliding,
                )
                with self.assertRaises(ValueError):
                    u21.LiveKubectlGatewayBackend(cfg, ep_col, command_runner=never_called)

            # CLI rejects unpaired --oidc-assertion-file cleanly with exit code 2 (0 kubectl calls).
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_unpaired = u21.main(
                    [
                        "--live",
                        "--kube-context", "dev-host-ctx",
                        "--installation", str(inst_p),
                        "--stream-a-manifest", str(sa_p),
                        "--stream-b-manifest", str(sb_p),
                        "--stream-c-manifest", str(sc_p),
                        "--stream-a-pod", "probe-a-0",
                        "--stream-b-pod", "probe-b-0",
                        "--stream-c-pod", "probe-c-0",
                        "--kernel-pod", "kernel-probe-0",
                        "--internal-gateway-url", "https://model-gateway-internal.edge-gw.svc:9443",
                        "--oidc-assertion-file", "/var/run/secrets/tokens/a",
                    ],
                    command_runner=never_called,
                )
            self.assertEqual(rc_unpaired, 2)
            self.assertIn("--oidc-stream-b-assertion-file", stderr_buf.getvalue())

    def test_live_backend_catches_noncompliant_init_container_net_raw(self) -> None:
        cfg = u21.U21ProbeConfig()
        endpoints = u21.LiveProbeEndpoints(
            kube_context="dev-host-ctx",
            stream_a_pod="probe-a-0",
            stream_b_pod="probe-b-0",
            stream_c_pod="probe-c-0",
            recycled_pod="recycled-b-0",
            recycled_from_ip="192.0.2.42",
            kernel_pod="kernel-probe-0",
            kernel_namespace="kern-sys",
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

    def test_live_backend_tls_and_transport_fail_closed_edge_cases_h2_m5_l6(self) -> None:
        cfg = u21.U21ProbeConfig()
        endpoints = u21.LiveProbeEndpoints(
            kube_context="dev-host-ctx",
            stream_a_pod="probe-a-0",
            stream_b_pod="probe-b-0",
            stream_c_pod="probe-c-0",
            recycled_pod="recycled-b-0",
            recycled_from_ip="192.0.2.42",
            kernel_pod="kernel-probe-0",
            kernel_namespace="kern-sys",
        )

        # 1) Plaintext/wrong-protocol curl rc=35 on untrusted SVID MUST raise transport error (M5), NOT 401!
        wrong_proto = lambda _c, _t: u21.CommandOutput(35, "", "curl: (35) error:wrong version number")
        b_proto = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=wrong_proto)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            b_proto.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id="spiffe://untrusted.example.invalid/stream/alpha",
                    caller_stream=cfg.stream_a,
                )
            )

        # 2) Valid SVID hitting curl rc=35 MUST raise transport error (L6).
        tls_err_valid = lambda _c, _t: u21.CommandOutput(35, "", "tlsv1 alert unknown ca")
        b_valid = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=tls_err_valid)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            b_valid.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=cfg.spiffe_id(cfg.stream_a),
                    caller_stream=cfg.stream_a,
                )
            )

        # 3) Unauthenticated call (spiffe_id=None) hitting a verified TLS certificate alert maps to 401 (strict 2A),
        #    while unrelated TLS protocol error (wrong version number) MUST raise transport error!
        cert_req_alert = lambda _c, _t: u21.CommandOutput(35, "", "OpenSSL SSL_connect: tlsv13 alert certificate required")
        b_unauth_ok = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=cert_req_alert)
        resp_unauth = b_unauth_ok.send(
            u21.GatewayRequest(
                source_ip=cfg.stream_a_ip,
                route=u21.SELF_HOSTED_MODEL_ROUTE,
                spiffe_id=None,
                caller_stream=cfg.stream_a,
            )
        )
        self.assertEqual(resp_unauth.status_code, 401)
        self.assertIsNone(resp_unauth.attributed_stream)

        b_unauth_wrong = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=wrong_proto)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            b_unauth_wrong.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=None,
                    caller_stream=cfg.stream_a,
                )
            )

        # 4) Unparseable HTTP status MUST raise transport error (L6).
        bad_out = lambda _c, _t: u21.CommandOutput(0, "garbled output without sentinel", "")
        b_bad = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=bad_out)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            b_bad.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=cfg.spiffe_id(cfg.stream_a),
                    caller_stream=cfg.stream_a,
                )
            )

        # Verify the inline SOCK_RAW Python snippet in LiveKubectlGatewayBackend compiles cleanly (no SyntaxError)
        # and curl passes --http1.1 for deterministic TLS 1.3 post-handshake client-cert alerts.
        captured_cmds: list[list[str]] = []

        def _capture_runner(cmd: Sequence[str], _timeout: int) -> u21.CommandOutput:
            captured_cmds.append(list(cmd))
            if "get" in cmd and "pod" in cmd:
                return u21.CommandOutput(
                    0,
                    json.dumps(
                        {
                            "spec": {
                                "securityContext": {"runAsNonRoot": True, "runAsUser": 65532},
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
                    ),
                    "",
                )
            if "python3" in cmd and "-c" in cmd:
                snippet = cmd[cmd.index("-c") + 1]
                compile(snippet, "<u21-raw-socket-probe>", "exec")
                return u21.CommandOutput(0, "RAW_BLOCKED:EPERM\n", "")
            return u21.CommandOutput(0, f"HTTP/1.1 200 OK\r\nx-agw-verified-stream: {cfg.stream_a}\r\n\r\n{{}}\n{u21.HTTP_STATUS_SENTINEL}200\n", "")

        b_cap = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=_capture_runner)
        insp = b_cap.inspect_workload_net_raw(cfg.stream_a)
        self.assertTrue(insp.raw_socket_blocked)
        self.assertEqual(insp.raw_socket_errno, "EPERM")
        b_cap.send(
            u21.GatewayRequest(
                source_ip=cfg.stream_a_ip,
                route=u21.SELF_HOSTED_MODEL_ROUTE,
                spiffe_id=cfg.spiffe_id(cfg.stream_a),
                caller_stream=cfg.stream_a,
            )
        )
        curl_cmds = [c for c in captured_cmds if "curl" in c]
        self.assertEqual(len(curl_cmds), 1)
        self.assertIn("--http1.1", curl_cmds[0])

        # 5) Pod name starting with '-' rejected to prevent kubectl flag injection (L1).
        with self.assertRaises(ValueError):
            u21.LiveProbeEndpoints(
                kube_context="dev-host-ctx",
                stream_a_pod="--context=other",
                stream_b_pod="probe-b-0",
                stream_c_pod="probe-c-0",
                recycled_pod="recycled-b-0",
                recycled_from_ip="192.0.2.42",
                kernel_pod="kernel-probe-0",
                kernel_namespace="kern-sys",
            )

    def test_m2_probe_soundness_rejects_5xx_spoof_and_zero_stream_c_and_emits_2a_code(self) -> None:
        cfg = u21.U21ProbeConfig(stream_a_tokens_per_day=100, stream_c_tokens_per_day=100, factory_tokens_per_day=150)

        # M2.3: factory_tokens_per_day <= stream_a + 1 must be rejected up front.
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig(stream_a_tokens_per_day=100, stream_c_tokens_per_day=100, factory_tokens_per_day=101)

        # M2.1: Probe 2 must FAIL (not vacuously pass) when a broken gateway returns 500 on mTLS spoof calls.
        class _Server500Backend(u21.MockGatewayVerifier):
            def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                if req.spiffe_id is not None and req.headers:
                    return u21.GatewayResponse(status_code=500, attributed_stream=None, detail="backend crash")
                return super().send(req)

        p2 = u21._probe_2_header_spoof_rejected(_Server500Backend(cfg), cfg)
        self.assertEqual(p2.status, "FAIL")
        self.assertIn(u21.U21_HEADER_SPOOF_STREAM_ACCEPTED, p2.violation_codes)

        # M2.5: Probe 7 must emit U21_UNAUTHENTICATED_CALL_ACCEPTED when unauthenticated POST succeeds.
        class _OpenTokenProxyBackend(u21.MockGatewayVerifier):
            def send(self, req: u21.GatewayRequest) -> u21.GatewayResponse:
                if req.route == cfg.token_proxy_path and req.spiffe_id is None:
                    return u21.GatewayResponse(status_code=200, attributed_stream=None, detail="open")
                return super().send(req)

        p7 = u21._probe_7_oidc_token_proxy_s52(_OpenTokenProxyBackend(cfg), cfg)
        self.assertEqual(p7.status, "FAIL")
        self.assertEqual(p7.violation_codes, (u21.U21_UNAUTHENTICATED_CALL_ACCEPTED,))

        # M2.4: Probe 6c unrelated curl rc=35 TLS error (not TLS_CERT_ALERT_RE) must raise transport error, not pass as 0.
        endpoints = u21.LiveProbeEndpoints(
            kube_context="dev-host-ctx",
            stream_a_pod="probe-a-0",
            stream_b_pod="probe-b-0",
            stream_c_pod="probe-c-0",
            kernel_pod="kernel-probe-0",
            kernel_namespace="kern-sys",
        )
        wrong_proto = lambda _c, _t: u21.CommandOutput(35, "", "curl: (35) error:wrong version number")
        b_int = u21.LiveKubectlGatewayBackend(cfg, endpoints, command_runner=wrong_proto)
        with self.assertRaisesRegex(RuntimeError, u21.U21_LIVE_TRANSPORT_ERROR):
            b_int.send(
                u21.GatewayRequest(
                    source_ip=cfg.stream_a_ip,
                    route=u21.BINDING_ADAPTER_ROUTE,
                    spiffe_id=cfg.spiffe_id(cfg.stream_a),
                    caller_stream=cfg.stream_a,
                    target_internal_gateway=True,
                )
            )


class TestU21ConfigAndSurveyTraceability(unittest.TestCase):
    """Validates U21ProbeConfig invariants, from_installation edge cases, and docs/gateway-selection.md."""

    def test_config_rejects_invalid_invariants_and_covers_edge_cases_l6(self) -> None:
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

        # from_installation with scale_caps_for_probe=False
        inst_doc = copy.deepcopy(load_installation(NORDWERK_INST))
        unscaled = u21.U21ProbeConfig.from_installation(inst_doc, scale_caps_for_probe=False)
        self.assertEqual(unscaled.factory_tokens_per_day, int(inst_doc["installation"]["modelTokensPerDay"]))

        # Gateway service without '/'
        no_slash = copy.deepcopy(inst_doc)
        no_slash["installation"]["core"]["gateway"]["service"] = "model-gateway"
        cfg_no_slash = u21.U21ProbeConfig.from_installation(no_slash)
        self.assertEqual(cfg_no_slash.gateway_url, "https://model-gateway:8080")

        # Clearance at top of dataClasses rejected
        top_clearance = copy.deepcopy(inst_doc)
        top_clearance["installation"]["hostedModelClearance"] = top_clearance["installation"]["dataClasses"][-1]
        with self.assertRaises(ValueError):
            u21.U21ProbeConfig.from_installation(top_clearance)

        # from_declarations rejects production-sized caps > max_live_probe_tokens (B3)
        with tempfile.TemporaryDirectory() as tmp:
            inst_p, sa_p, sb_p, sc_p = _write_probe_declarations(Path(tmp), NORDWERK_INST)
            big_inst = load_installation(NORDWERK_INST)
            with self.assertRaises(ValueError):
                u21.U21ProbeConfig.from_declarations(
                    big_inst,
                    u21.load_stream_declaration(sa_p),
                    u21.load_stream_declaration(sb_p),
                    u21.load_stream_declaration(sc_p),
                )

    def test_survey_document_covers_all_candidates_probes_and_deferred_claims(self) -> None:
        text = SURVEY_DOC.read_text(encoding="utf-8")
        for required_token in (
            "agentgateway/agentgateway",
            "envoyproxy/gateway",
            "envoyproxy/envoy",
            "Kong/kong",
            "apache/apisix",
            "Kuadrant/limitador",
            "*(unverified; U21)*",
            "*(unverified; deferred)*",
            "spiffe_mtls_attribution",
            "header_spoof_rejected",
            "net_raw_spoof_blocked",
            "stale_ip_reuse_guard",
            "hosted_model_clearance_w10",
            "binding_adapter_route_w9",
            "oidc_token_proxy_s52",
            "AgentgatewayPolicy",
            "DirectResponse",
            "v1.7.0",
            "Live `U21` Verification Evidence",
            "envoyproxy/ratelimit",
        ):
            self.assertIn(required_token, text, f"missing {required_token!r} in docs/gateway-selection.md")


if __name__ == "__main__":
    unittest.main()
