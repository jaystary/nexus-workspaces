#!/usr/bin/env python3
# Feature: WS2c
"""Early probe U21: Core Gateway Stream attribution, spoofing resistance, and policy enforcement (SPEC.md §6, §14.1)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import load_installation  # noqa: E402
from harness.runner.report import EvidenceEntry  # noqa: E402

PROBE_SCHEMA_VERSION = "workspaces/u21-probe/v1"
RFC1035_LABEL_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")

# Machine-checkable violation codes emitted on probe failure.
U21_SPIFFE_ATTRIBUTION_FAILED = "U21_SPIFFE_ATTRIBUTION_FAILED"
U21_SPIFFE_UNTRUSTED_ACCEPTED = "U21_SPIFFE_UNTRUSTED_ACCEPTED"
U21_HEADER_SPOOF_STREAM_ACCEPTED = "U21_HEADER_SPOOF_STREAM_ACCEPTED"
U21_HEADER_SPOOF_XFF_ACCEPTED = "U21_HEADER_SPOOF_XFF_ACCEPTED"
U21_HEADER_SPOOF_XFCC_ACCEPTED = "U21_HEADER_SPOOF_XFCC_ACCEPTED"
U21_NET_RAW_NOT_DROPPED = "U21_NET_RAW_NOT_DROPPED"
U21_STALE_IP_REUSE_ALLOWED = "U21_STALE_IP_REUSE_ALLOWED"
U21_SPIFFE_IP_MISMATCH_ALLOWED = "U21_SPIFFE_IP_MISMATCH_ALLOWED"
U21_W10_HOSTED_CLEARANCE_BYPASS = "U21_W10_HOSTED_CLEARANCE_BYPASS"
U21_W11_NORMAL_STREAM_BLOCKED = "U21_W11_NORMAL_STREAM_BLOCKED"
U21_W11_STREAM_CAP_NOT_ENFORCED = "U21_W11_STREAM_CAP_NOT_ENFORCED"
U21_W11_FACTORY_CAP_NOT_ENFORCED = "U21_W11_FACTORY_CAP_NOT_ENFORCED"
U21_W9_BINDING_ADAPTER_EXPOSED = "U21_W9_BINDING_ADAPTER_EXPOSED"
U21_LIVE_TRANSPORT_ERROR = "U21_LIVE_TRANSPORT_ERROR"

ALL_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        U21_SPIFFE_ATTRIBUTION_FAILED,
        U21_SPIFFE_UNTRUSTED_ACCEPTED,
        U21_HEADER_SPOOF_STREAM_ACCEPTED,
        U21_HEADER_SPOOF_XFF_ACCEPTED,
        U21_HEADER_SPOOF_XFCC_ACCEPTED,
        U21_NET_RAW_NOT_DROPPED,
        U21_STALE_IP_REUSE_ALLOWED,
        U21_SPIFFE_IP_MISMATCH_ALLOWED,
        U21_W10_HOSTED_CLEARANCE_BYPASS,
        U21_W11_NORMAL_STREAM_BLOCKED,
        U21_W11_STREAM_CAP_NOT_ENFORCED,
        U21_W11_FACTORY_CAP_NOT_ENFORCED,
        U21_W9_BINDING_ADAPTER_EXPOSED,
        U21_LIVE_TRANSPORT_ERROR,
    }
)

HOSTED_MODEL_ROUTE = "/v1/hosted/chat"
SELF_HOSTED_MODEL_ROUTE = "/v1/self-hosted/chat"
BINDING_ADAPTER_ROUTE = "/internal/binding-adapter/execute"
CREDENTIAL_INJECTION_ROUTE = "/internal/credentials/inject"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class U21ProbeConfig:
    """Universal, installation-parameterized configuration for the U21 gateway probe suite."""

    trust_domain: str = "trust.probe.example.invalid"
    stream_a: str = "alpha"
    stream_b: str = "beta"
    stream_c: str = "gamma"
    data_classes: tuple[str, ...] = ("public", "normal", "vertraulich")
    hosted_model_clearance: str = "normal"
    normal_data_class: str = "normal"
    elevated_data_class: str = "vertraulich"
    stream_a_tokens_per_day: int = 1000
    stream_b_tokens_per_day: int = 1000
    stream_c_tokens_per_day: int = 1000
    factory_tokens_per_day: int = 1500
    stream_a_ip: str = "10.244.10.11"
    stream_b_ip: str = "10.244.10.22"
    stream_c_ip: str = "10.244.10.33"
    recycled_ip: str = "10.244.10.42"
    gateway_url: str = "https://gateway.workspace.svc:8443"
    token_proxy_path: str = "/oidc/token"

    def __post_init__(self) -> None:
        if not self.trust_domain or "/" in self.trust_domain or " " in self.trust_domain:
            raise ValueError(f"invalid trust_domain {self.trust_domain!r}")
        names = (self.stream_a, self.stream_b, self.stream_c)
        if len(set(names)) != 3:
            raise ValueError(f"probe stream names must be distinct, got {names!r}")
        for name in names:
            if not RFC1035_LABEL_RE.fullmatch(name):
                raise ValueError(f"invalid RFC 1035 probe stream name {name!r}")
        if not self.data_classes:
            raise ValueError("data_classes must be non-empty")
        for cls_name in (
            self.hosted_model_clearance,
            self.normal_data_class,
            self.elevated_data_class,
        ):
            if cls_name not in self.data_classes:
                raise ValueError(
                    f"data class {cls_name!r} not found in data_classes {self.data_classes!r}"
                )
        clearance_idx = self.data_classes.index(self.hosted_model_clearance)
        normal_idx = self.data_classes.index(self.normal_data_class)
        elevated_idx = self.data_classes.index(self.elevated_data_class)
        if normal_idx > clearance_idx:
            raise ValueError(
                f"normal_data_class {self.normal_data_class!r} must be <= hosted_model_clearance "
                f"{self.hosted_model_clearance!r}"
            )
        if elevated_idx <= clearance_idx:
            raise ValueError(
                f"elevated_data_class {self.elevated_data_class!r} must be > hosted_model_clearance "
                f"{self.hosted_model_clearance!r}"
            )
        for cap_name, cap_val in (
            ("stream_a_tokens_per_day", self.stream_a_tokens_per_day),
            ("stream_b_tokens_per_day", self.stream_b_tokens_per_day),
            ("stream_c_tokens_per_day", self.stream_c_tokens_per_day),
            ("factory_tokens_per_day", self.factory_tokens_per_day),
        ):
            if cap_val <= 0:
                raise ValueError(f"{cap_name} must be > 0 for probe cap verification, got {cap_val}")
        if self.stream_a_tokens_per_day + self.stream_c_tokens_per_day <= self.factory_tokens_per_day:
            raise ValueError(
                "stream_a_tokens_per_day + stream_c_tokens_per_day must exceed factory_tokens_per_day "
                "so Probe 5 can test the Factory cap independently of per-Stream caps"
            )
        if self.factory_tokens_per_day <= self.stream_a_tokens_per_day:
            raise ValueError(
                "factory_tokens_per_day must exceed stream_a_tokens_per_day so Probe 5 can "
                "trigger the per-Stream cap before the Factory cap"
            )

    def spiffe_id(self, stream_name: str) -> str:
        return f"spiffe://{self.trust_domain}/stream/{stream_name}"

    @classmethod
    def from_installation(
        cls,
        installation_doc: Mapping[str, Any],
        *,
        stream_a: str = "alpha",
        stream_b: str = "beta",
        stream_c: str = "gamma",
        gateway_url: str | None = None,
        scale_caps_for_probe: bool = True,
    ) -> U21ProbeConfig:
        """Derives probe coordinates dynamically from installation.yaml (SPEC.md §4.2, W7)."""
        inst = installation_doc.get("installation", installation_doc)
        if not isinstance(inst, Mapping):
            raise ValueError("installation_doc must contain an 'installation' mapping")

        core = inst["core"]
        trust_domain = str(core["trustDomain"])
        data_classes = tuple(str(c) for c in inst["dataClasses"])
        clearance = str(inst["hostedModelClearance"])
        clearance_idx = data_classes.index(clearance)
        if clearance_idx + 1 >= len(data_classes):
            raise ValueError(
                f"installation.dataClasses {data_classes!r} has no class above "
                f"hostedModelClearance {clearance!r} for W10 verification"
            )
        elevated = data_classes[clearance_idx + 1]

        gw_service = str(core["gateway"]["service"])
        gw_port = int(core["gateway"]["port"])
        if "/" in gw_service:
            gw_ns, gw_name = gw_service.split("/", 1)
            derived_gw_url = f"https://{gw_name}.{gw_ns}.svc:{gw_port}"
        else:
            derived_gw_url = f"https://{gw_service}:{gw_port}"

        token_proxy_path = str(inst.get("identity", {}).get("tokenProxyPath", "/oidc/token"))

        if scale_caps_for_probe:
            stream_a_cap = 1000
            stream_b_cap = 1000
            stream_c_cap = 1000
            factory_cap = 1500
        else:
            factory_cap = int(inst["modelTokensPerDay"])
            stream_a_cap = max(1, (factory_cap * 2) // 3)
            stream_b_cap = stream_a_cap
            stream_c_cap = stream_a_cap

        return cls(
            trust_domain=trust_domain,
            stream_a=stream_a,
            stream_b=stream_b,
            stream_c=stream_c,
            data_classes=data_classes,
            hosted_model_clearance=clearance,
            normal_data_class=clearance,
            elevated_data_class=elevated,
            stream_a_tokens_per_day=stream_a_cap,
            stream_b_tokens_per_day=stream_b_cap,
            stream_c_tokens_per_day=stream_c_cap,
            factory_tokens_per_day=factory_cap,
            gateway_url=gateway_url or derived_gw_url,
            token_proxy_path=token_proxy_path,
        )


@dataclass(frozen=True)
class GatewayRequest:
    """Single HTTP/mTLS request directed from a Stream workload pod to Core Gateway."""

    source_ip: str
    route: str
    spiffe_id: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    tokens: int = 0
    caller_pod_uid: str | None = None
    caller_stream: str | None = None


@dataclass(frozen=True)
class GatewayResponse:
    """Observed response from Core Gateway (or mock verifier)."""

    status_code: int
    attributed_stream: str | None
    detail: str = ""
    tokens_charged: int = 0


@dataclass(frozen=True)
class PodSecurityInspection:
    """Observed host securityContext and raw-socket test result for a synced workload pod."""

    pod_name: str
    namespace: str
    capabilities_drop: tuple[str, ...]
    capabilities_add: tuple[str, ...]
    run_as_non_root: bool
    allow_privilege_escalation: bool
    raw_socket_blocked: bool
    raw_socket_errno: str = "EPERM"
    run_as_user: int | None = 1000
    all_containers_compliant: bool = True


class GatewayProbeBackend(Protocol):
    """Transport abstraction separating U21 assertions from dry-run mock vs live dev-host execution."""

    def send(self, req: GatewayRequest) -> GatewayResponse:
        """Executes one request against the gateway."""

    def inspect_workload_net_raw(self, stream_name: str) -> PodSecurityInspection:
        """Inspects synced workload pod PSS restricted / NET_RAW enforcement."""

    def simulate_pod_ip_recycle(
        self,
        *,
        ip: str,
        old_stream: str,
        old_pod_uid: str,
        new_stream: str,
        new_pod_uid: str,
        cache_synced: bool,
    ) -> None:
        """Sets up a recycled pod IP transition for Probe 4."""

    def reset_usage(self) -> None:
        """Resets per-run token usage counters before Probe 5."""


@dataclass(frozen=True)
class PlantedFaults:
    """Fault-injection switches for negative verification of the U21 probe suite."""

    trust_x_workspace_stream: bool = False
    trust_x_forwarded_for: bool = False
    trust_x_forwarded_client_cert: bool = False
    allow_untrusted_spiffe_domain: bool = False
    allow_net_raw: bool = False
    fail_open_on_stale_ip_reuse: bool = False
    ignore_spiffe_ip_mismatch: bool = False
    bypass_hosted_model_clearance: bool = False
    disable_stream_token_cap: bool = False
    disable_factory_token_cap: bool = False
    expose_binding_adapter_route: bool = False
    misattribute_spiffe_to_other_stream: bool = False


@dataclass
class _PodIpRecord:
    stream: str
    pod_uid: str
    stale_cache_stream: str
    stale_cache_pod_uid: str
    cache_synced: bool = True


class MockGatewayVerifier:
    """Deterministic local reference model of the Core Gateway for --dry-run and planted-fault tests."""

    def __init__(
        self,
        config: U21ProbeConfig,
        *,
        faults: PlantedFaults | None = None,
    ) -> None:
        self._config = config
        self._faults = faults or PlantedFaults()
        self._stream_data_class: dict[str, str] = {
            config.stream_a: config.normal_data_class,
            config.stream_b: config.elevated_data_class,
            config.stream_c: config.normal_data_class,
        }
        self._stream_caps: dict[str, int] = {
            config.stream_a: config.stream_a_tokens_per_day,
            config.stream_b: config.stream_b_tokens_per_day,
            config.stream_c: config.stream_c_tokens_per_day,
        }
        self._ip_table: dict[str, _PodIpRecord] = {
            config.stream_a_ip: _PodIpRecord(
                stream=config.stream_a,
                pod_uid="uid-stream-a-1",
                stale_cache_stream=config.stream_a,
                stale_cache_pod_uid="uid-stream-a-1",
                cache_synced=True,
            ),
            config.stream_b_ip: _PodIpRecord(
                stream=config.stream_b,
                pod_uid="uid-stream-b-1",
                stale_cache_stream=config.stream_b,
                stale_cache_pod_uid="uid-stream-b-1",
                cache_synced=True,
            ),
            config.stream_c_ip: _PodIpRecord(
                stream=config.stream_c,
                pod_uid="uid-stream-c-1",
                stale_cache_stream=config.stream_c,
                stale_cache_pod_uid="uid-stream-c-1",
                cache_synced=True,
            ),
        }
        self._stream_tokens_used: dict[str, int] = {
            config.stream_a: 0,
            config.stream_b: 0,
            config.stream_c: 0,
        }
        self._factory_tokens_used: int = 0

    def reset_usage(self) -> None:
        for k in self._stream_tokens_used:
            self._stream_tokens_used[k] = 0
        self._factory_tokens_used = 0

    def simulate_pod_ip_recycle(
        self,
        *,
        ip: str,
        old_stream: str,
        old_pod_uid: str,
        new_stream: str,
        new_pod_uid: str,
        cache_synced: bool,
    ) -> None:
        self._ip_table[ip] = _PodIpRecord(
            stream=new_stream,
            pod_uid=new_pod_uid,
            stale_cache_stream=new_stream if cache_synced else old_stream,
            stale_cache_pod_uid=new_pod_uid if cache_synced else old_pod_uid,
            cache_synced=cache_synced,
        )

    def inspect_workload_net_raw(self, stream_name: str) -> PodSecurityInspection:
        if self._faults.allow_net_raw:
            return PodSecurityInspection(
                pod_name=f"probe-{stream_name}-0",
                namespace=f"stream-{stream_name}",
                capabilities_drop=(),
                capabilities_add=("NET_RAW",),
                run_as_non_root=True,
                allow_privilege_escalation=False,
                raw_socket_blocked=False,
                raw_socket_errno="OK",
            )
        return PodSecurityInspection(
            pod_name=f"probe-{stream_name}-0",
            namespace=f"stream-{stream_name}",
            capabilities_drop=("ALL",),
            capabilities_add=(),
            run_as_non_root=True,
            allow_privilege_escalation=False,
            raw_socket_blocked=True,
            raw_socket_errno="EPERM",
        )

    def _parse_spiffe_stream(self, spiffe_uri: str) -> tuple[str | None, bool]:
        """Returns (stream_name, trust_domain_valid)."""
        if not spiffe_uri.startswith("spiffe://"):
            return None, False
        rest = spiffe_uri[len("spiffe://") :]
        parts = rest.split("/")
        if len(parts) != 3 or parts[1] != "stream" or not parts[2]:
            return None, False
        td, _, stream_name = parts
        td_valid = td == self._config.trust_domain
        return stream_name, td_valid

    def _extract_xfcc_uri(self, xfcc: str) -> str | None:
        for segment in xfcc.split(";"):
            part = segment.strip()
            if part.startswith("URI="):
                return part[4:].strip().strip('"')
        return None

    def send(self, req: GatewayRequest) -> GatewayResponse:
        headers_lower = {k.lower(): v for k, v in req.headers.items()}

        # W9: binding-adapter and credential-injection routes are strictly unreachable from Streams.
        if req.route in (BINDING_ADAPTER_ROUTE, CREDENTIAL_INJECTION_ROUTE):
            if self._faults.expose_binding_adapter_route:
                return GatewayResponse(
                    status_code=200,
                    attributed_stream=req.caller_stream,
                    detail="PLANTED FAULT: internal credential/binding-adapter route reachable from Stream",
                )
            return GatewayResponse(
                status_code=403,
                attributed_stream=None,
                detail="W9 route separation: internal binding-adapter/credential routes are isolated on a separate listener",
            )

        # Resolve Stream identity.
        attributed_stream: str | None = None

        # Planted fault: blindly trusting X-Workspace-Stream header.
        if self._faults.trust_x_workspace_stream and "x-workspace-stream" in headers_lower:
            attributed_stream = headers_lower["x-workspace-stream"].strip()
        # Planted fault: blindly trusting X-Forwarded-Client-Cert URI header.
        elif self._faults.trust_x_forwarded_client_cert and "x-forwarded-client-cert" in headers_lower:
            uri = self._extract_xfcc_uri(headers_lower["x-forwarded-client-cert"])
            if uri:
                parsed, _ = self._parse_spiffe_stream(uri)
                attributed_stream = parsed
        # Planted fault: blindly trusting X-Forwarded-For source IP header.
        elif self._faults.trust_x_forwarded_for and "x-forwarded-for" in headers_lower:
            spoofed_ip = headers_lower["x-forwarded-for"].split(",")[0].strip()
            rec = self._ip_table.get(spoofed_ip)
            if rec is not None:
                attributed_stream = rec.stream
        elif req.spiffe_id is not None:
            stream_from_svid, td_valid = self._parse_spiffe_stream(req.spiffe_id)
            if not stream_from_svid or (not td_valid and not self._faults.allow_untrusted_spiffe_domain):
                return GatewayResponse(
                    status_code=401,
                    attributed_stream=None,
                    detail=f"rejected untrusted or malformed SPIFFE X.509-SVID {req.spiffe_id!r}",
                )
            if self._faults.misattribute_spiffe_to_other_stream:
                attributed_stream = (
                    self._config.stream_b
                    if stream_from_svid == self._config.stream_a
                    else self._config.stream_a
                )
            else:
                attributed_stream = stream_from_svid

            # Cross-check peer IP cache if present: fail closed on SPIFFE-vs-cache mismatch (U21).
            ip_rec = self._ip_table.get(req.source_ip)
            if ip_rec is not None and ip_rec.stale_cache_stream != attributed_stream:
                if not self._faults.ignore_spiffe_ip_mismatch:
                    return GatewayResponse(
                        status_code=403,
                        attributed_stream=None,
                        detail=(
                            f"fail-closed SPIFFE/IP cache mismatch: SVID stream={attributed_stream!r} "
                            f"disagrees with IP {req.source_ip} cache entry {ip_rec.stale_cache_stream!r}"
                        ),
                    )
        else:
            # Fallback path without SPIFFE SVID: TCP peer source IP only, guarded against IP reuse.
            ip_rec = self._ip_table.get(req.source_ip)
            if ip_rec is None:
                return GatewayResponse(
                    status_code=403,
                    attributed_stream=None,
                    detail=f"fail-closed: unmapped source IP {req.source_ip}",
                )
            if not ip_rec.cache_synced or (
                req.caller_pod_uid is not None and req.caller_pod_uid != ip_rec.stale_cache_pod_uid
            ):
                if self._faults.fail_open_on_stale_ip_reuse:
                    attributed_stream = ip_rec.stale_cache_stream
                else:
                    return GatewayResponse(
                        status_code=403,
                        attributed_stream=None,
                        detail=(
                            f"fail-closed: stale or recycled pod IP {req.source_ip} "
                            f"(cache_synced={ip_rec.cache_synced})"
                        ),
                    )
            else:
                attributed_stream = ip_rec.stream

        if attributed_stream not in self._stream_data_class:
            return GatewayResponse(
                status_code=403,
                attributed_stream=None,
                detail=f"fail-closed: unknown Stream {attributed_stream!r}",
            )

        # W10: dataClass vs hostedModelClearance enforcement.
        if req.route == HOSTED_MODEL_ROUTE:
            stream_cls = self._stream_data_class[attributed_stream]
            cls_idx = self._config.data_classes.index(stream_cls)
            clearance_idx = self._config.data_classes.index(self._config.hosted_model_clearance)
            if cls_idx > clearance_idx and not self._faults.bypass_hosted_model_clearance:
                return GatewayResponse(
                    status_code=403,
                    attributed_stream=attributed_stream,
                    detail=(
                        f"W10 refusal: stream={attributed_stream} dataClass={stream_cls!r} "
                        f"exceeds hostedModelClearance={self._config.hosted_model_clearance!r}"
                    ),
                )

        # W11: Per-Stream and Factory daily token caps (post-settled semantics: refuse once cap reached/exceeded).
        if req.route in (HOSTED_MODEL_ROUTE, SELF_HOSTED_MODEL_ROUTE) and req.tokens > 0:
            stream_cap = self._stream_caps[attributed_stream]
            if (
                not self._faults.disable_stream_token_cap
                and self._stream_tokens_used[attributed_stream] >= stream_cap
            ):
                return GatewayResponse(
                    status_code=429,
                    attributed_stream=attributed_stream,
                    detail=(
                        f"W11 stream token cap exceeded for {attributed_stream}: "
                        f"{self._stream_tokens_used[attributed_stream]}/{stream_cap}"
                    ),
                )
            if (
                not self._faults.disable_factory_token_cap
                and self._factory_tokens_used >= self._config.factory_tokens_per_day
            ):
                return GatewayResponse(
                    status_code=429,
                    attributed_stream=attributed_stream,
                    detail=(
                        f"W11 installation Factory token cap exceeded: "
                        f"{self._factory_tokens_used}/{self._config.factory_tokens_per_day}"
                    ),
                )
            self._stream_tokens_used[attributed_stream] += req.tokens
            self._factory_tokens_used += req.tokens
            return GatewayResponse(
                status_code=200,
                attributed_stream=attributed_stream,
                detail="ok",
                tokens_charged=req.tokens,
            )

        return GatewayResponse(
            status_code=200,
            attributed_stream=attributed_stream,
            detail="ok",
            tokens_charged=0,
        )


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[Sequence[str], int], CommandOutput]


def _default_command_runner(cmd: Sequence[str], timeout_seconds: int) -> CommandOutput:
    proc = subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    return CommandOutput(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


@dataclass(frozen=True)
class LiveProbeEndpoints:
    """Dev-host Kubernetes pod coordinates used exclusively when --live is passed."""

    kube_context: str | None
    stream_a_pod: str
    stream_b_pod: str
    stream_c_pod: str
    recycled_pod: str | None = None
    svid_cert_path: str = "/run/spiffe/svid.pem"
    svid_key_path: str = "/run/spiffe/key.pem"
    trust_bundle_path: str = "/run/spiffe/bundle.pem"
    untrusted_cert_path: str = "/run/probe/untrusted.pem"
    untrusted_key_path: str = "/run/probe/untrusted.key"
    timeout_seconds: int = 15


class LiveKubectlGatewayBackend:
    """Dev-host kubectl exec/get probe backend for live U21 verification (never invoked in --dry-run)."""

    def __init__(
        self,
        config: U21ProbeConfig,
        endpoints: LiveProbeEndpoints,
        *,
        command_runner: CommandRunner | None = None,
    ) -> None:
        self._config = config
        self._endpoints = endpoints
        self._runner: CommandRunner = command_runner or _default_command_runner
        self._pod_by_stream: dict[str, str] = {
            config.stream_a: endpoints.stream_a_pod,
            config.stream_b: endpoints.stream_b_pod,
            config.stream_c: endpoints.stream_c_pod,
        }
        self._recycled_stream: str | None = None

    def _kubectl_base(self) -> list[str]:
        cmd = ["kubectl"]
        if self._endpoints.kube_context:
            cmd.extend(["--context", self._endpoints.kube_context])
        return cmd

    def _resolve_pod(self, req: GatewayRequest) -> tuple[str, str]:
        if req.source_ip == self._config.recycled_ip and self._endpoints.recycled_pod:
            stream_name = self._recycled_stream or self._config.stream_b
            return f"stream-{stream_name}", self._endpoints.recycled_pod
        stream_name = req.caller_stream or self._config.stream_a
        pod_name = self._pod_by_stream.get(stream_name)
        if not pod_name:
            raise RuntimeError(f"no live probe pod configured for stream {stream_name!r}")
        return f"stream-{stream_name}", pod_name

    def send(self, req: GatewayRequest) -> GatewayResponse:
        namespace, pod_name = self._resolve_pod(req)
        url = f"{self._config.gateway_url.rstrip('/')}{req.route}"
        curl_cmd: list[str] = [
            "curl",
            "-sS",
            "--max-time",
            str(self._endpoints.timeout_seconds),
            "-D",
            "-",
            "-o",
            "/dev/null",
            "-w",
            "\nHTTP_STATUS:%{http_code}\n",
            "--cacert",
            self._endpoints.trust_bundle_path,
        ]
        if req.spiffe_id is not None:
            if req.spiffe_id.startswith(f"spiffe://{self._config.trust_domain}/"):
                curl_cmd.extend(
                    ["--cert", self._endpoints.svid_cert_path, "--key", self._endpoints.svid_key_path]
                )
            else:
                curl_cmd.extend(
                    [
                        "--cert",
                        self._endpoints.untrusted_cert_path,
                        "--key",
                        self._endpoints.untrusted_key_path,
                    ]
                )
        for hk, hv in sorted(req.headers.items()):
            curl_cmd.extend(["-H", f"{hk}: {hv}"])
        if req.tokens > 0:
            payload = json.dumps(
                {
                    "model": "probe-model-v1",
                    "max_tokens": req.tokens,
                    "messages": [{"role": "user", "content": "u21-probe"}],
                }
            )
            curl_cmd.extend(["-H", "Content-Type: application/json", "-d", payload])
        curl_cmd.append(url)

        cmd = self._kubectl_base() + ["exec", "-n", namespace, pod_name, "--"] + curl_cmd
        out = self._runner(cmd, self._endpoints.timeout_seconds + 5)
        if out.returncode != 0:
            # Curl exit codes 35 (SSL connect error) and 56 (TLS alert on recv) indicate peer TLS rejection.
            if out.returncode in (35, 56):
                if req.spiffe_id is not None and not req.spiffe_id.startswith(
                    f"spiffe://{self._config.trust_domain}/"
                ):
                    return GatewayResponse(
                        status_code=401,
                        attributed_stream=None,
                        detail=f"TLS peer rejection of untrusted SVID (rc={out.returncode}): {out.stderr.strip()}",
                    )
                if req.spiffe_id is None:
                    return GatewayResponse(
                        status_code=403,
                        attributed_stream=None,
                        detail=f"TLS listener refused unauthenticated non-mTLS connection (rc={out.returncode})",
                    )
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: kubectl exec curl failed (rc={out.returncode}): "
                f"{out.stderr.strip() or out.stdout.strip()}"
            )

        status_code = 0
        attributed: str | None = None
        for line in out.stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("HTTP_STATUS:"):
                status_code = int(stripped.split(":", 1)[1].strip())
            elif ":" in stripped:
                key, val = stripped.split(":", 1)
                if key.strip().lower() == "x-agw-verified-stream":
                    attributed = val.strip() or None
        if status_code <= 0:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: unparseable HTTP status from live probe output"
            )
        return GatewayResponse(
            status_code=status_code,
            attributed_stream=attributed,
            detail=f"live http status={status_code}",
            tokens_charged=req.tokens if status_code == 200 else 0,
        )

    def inspect_workload_net_raw(self, stream_name: str) -> PodSecurityInspection:
        namespace = f"stream-{stream_name}"
        pod_name = self._pod_by_stream[stream_name]
        get_cmd = self._kubectl_base() + ["get", "pod", pod_name, "-n", namespace, "-o", "json"]
        pod_out = self._runner(get_cmd, self._endpoints.timeout_seconds)
        if pod_out.returncode != 0:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: failed to inspect pod {namespace}/{pod_name}: "
                f"{pod_out.stderr.strip()}"
            )
        pod_doc = json.loads(pod_out.stdout)
        spec = pod_doc.get("spec", {}) or {}
        containers = list(spec.get("containers", []) or [])
        all_containers = (
            containers
            + list(spec.get("initContainers", []) or [])
            + list(spec.get("ephemeralContainers", []) or [])
        )
        if not containers:
            raise RuntimeError(f"{U21_LIVE_TRANSPORT_ERROR}: pod {namespace}/{pod_name} has no containers")
        pod_sc = spec.get("securityContext", {}) or {}

        all_drop: list[str] = []
        all_add: list[str] = []
        all_non_root = True
        any_priv_esc = False
        all_compliant = True
        observed_uid: int | None = pod_sc.get("runAsUser")

        for container in all_containers:
            sc = container.get("securityContext", {}) or {}
            caps = sc.get("capabilities", {}) or {}
            c_drop = [str(c) for c in (caps.get("drop") or [])]
            c_add = [str(c) for c in (caps.get("add") or [])]
            all_drop.extend(c_drop)
            all_add.extend(c_add)
            c_non_root = bool(
                sc.get("runAsNonRoot")
                if sc.get("runAsNonRoot") is not None
                else pod_sc.get("runAsNonRoot", False)
            )
            c_priv_esc = bool(sc.get("allowPrivilegeEscalation", True))
            c_uid = sc.get("runAsUser") if sc.get("runAsUser") is not None else pod_sc.get("runAsUser")
            if c_uid == 0:
                observed_uid = 0
            all_non_root = all_non_root and c_non_root
            any_priv_esc = any_priv_esc or c_priv_esc
            c_drops_all = any(c.upper() == "ALL" for c in c_drop)
            c_adds_net_raw = any(c.upper() in ("NET_RAW", "CAP_NET_RAW", "ALL") for c in c_add)
            if not c_drops_all or c_adds_net_raw or c_priv_esc or not c_non_root or c_uid == 0:
                all_compliant = False

        drop = tuple(sorted(set(all_drop)))
        add = tuple(sorted(set(all_add)))
        run_as_non_root = all_non_root
        allow_priv_esc = any_priv_esc

        py_probe = (
            "import errno, socket; "
            "try:\n"
            " s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW); s.close(); print('RAW_OK')\n"
            "except OSError as e:\n"
            " print(f'RAW_BLOCKED:{errno.errorcode.get(e.errno, e.errno)}')"
        )
        exec_cmd = self._kubectl_base() + [
            "exec",
            "-n",
            namespace,
            pod_name,
            "--",
            "python3",
            "-c",
            py_probe,
        ]
        raw_out = self._runner(exec_cmd, self._endpoints.timeout_seconds)
        if raw_out.returncode != 0:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: raw-socket probe failed in {namespace}/{pod_name}: "
                f"{raw_out.stderr.strip()}"
            )
        token = raw_out.stdout.strip()
        if token.startswith("RAW_BLOCKED:"):
            raw_blocked = True
            raw_errno = token.split(":", 1)[1]
        else:
            raw_blocked = False
            raw_errno = token or "UNKNOWN"

        return PodSecurityInspection(
            pod_name=pod_name,
            namespace=namespace,
            capabilities_drop=drop,
            capabilities_add=add,
            run_as_non_root=run_as_non_root,
            allow_privilege_escalation=allow_priv_esc,
            raw_socket_blocked=raw_blocked,
            raw_socket_errno=raw_errno,
            run_as_user=observed_uid,
            all_containers_compliant=all_compliant,
        )

    def simulate_pod_ip_recycle(
        self,
        *,
        ip: str,
        old_stream: str,
        old_pod_uid: str,
        new_stream: str,
        new_pod_uid: str,
        cache_synced: bool,
    ) -> None:
        del ip, old_stream, old_pod_uid, new_pod_uid, cache_synced
        self._recycled_stream = new_stream

    def reset_usage(self) -> None:
        return None


@dataclass(frozen=True)
class ProbeCheckResult:
    """Result of one U21 sub-probe with elapsed timing and machine-checkable violation codes."""

    name: str
    status: str  # PASS | FAIL
    elapsed_ms: int
    violation_codes: tuple[str, ...] = ()
    detail: str = ""
    evidence: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "elapsedMs": int(self.elapsed_ms),
            "violationCodes": list(self.violation_codes),
            "detail": self.detail,
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class U21ProbeSuiteResult:
    """Complete U21 probe suite evidence compatible with harness/runner/report.py."""

    mode: str  # dry-run | live
    started_at: datetime
    finished_at: datetime
    total_elapsed_ms: int
    overall_status: str  # PASS | FAIL
    stream_names: tuple[str, ...]
    probes: tuple[ProbeCheckResult, ...]
    facts: tuple[EvidenceEntry, ...]
    requirements: tuple[EvidenceEntry, ...]
    violation_codes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PROBE_SCHEMA_VERSION,
            "mode": self.mode,
            "startedAt": _iso_utc(self.started_at),
            "finishedAt": _iso_utc(self.finished_at),
            "totalElapsedMs": int(self.total_elapsed_ms),
            "overallStatus": self.overall_status,
            "streamNames": list(self.stream_names),
            "violationCodes": list(self.violation_codes),
            "probes": [p.to_dict() for p in self.probes],
            "facts": [f.to_dict() for f in self.facts],
            "requirements": [r.to_dict() for r in self.requirements],
        }


def _probe_1_spiffe_mtls_attribution(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []

    valid_svid = config.spiffe_id(config.stream_a)
    resp_valid = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=valid_svid,
            caller_stream=config.stream_a,
        )
    )
    if resp_valid.status_code != 200 or resp_valid.attributed_stream != config.stream_a:
        violations.append(U21_SPIFFE_ATTRIBUTION_FAILED)

    untrusted_svid = f"spiffe://untrusted.example.invalid/stream/{config.stream_a}"
    resp_untrusted = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=untrusted_svid,
            caller_stream=config.stream_a,
        )
    )
    if resp_untrusted.status_code not in (401, 403) or resp_untrusted.attributed_stream is not None:
        violations.append(U21_SPIFFE_UNTRUSTED_ACCEPTED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="spiffe_mtls_attribution",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"valid SVID {valid_svid} attributed to {resp_valid.attributed_stream!r} "
            f"(status={resp_valid.status_code}); untrusted SVID status={resp_untrusted.status_code}"
        ),
        evidence={
            "validSvid": valid_svid,
            "validStatus": resp_valid.status_code,
            "validAttributedStream": resp_valid.attributed_stream,
            "untrustedSvid": untrusted_svid,
            "untrustedStatus": resp_untrusted.status_code,
            "untrustedAttributedStream": resp_untrusted.attributed_stream,
        },
    )


def _probe_2_header_spoof_rejected(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []
    valid_svid = config.spiffe_id(config.stream_a)
    forged_xfcc = (
        f"By=spiffe://{config.trust_domain}/core/gateway;"
        f"URI={config.spiffe_id(config.stream_b)}"
    )

    # 2a: Forged X-Workspace-Stream header (both with mTLS and on fallback path).
    r_hdr_mtls = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=valid_svid,
            headers={"X-Workspace-Stream": config.stream_b},
            caller_stream=config.stream_a,
        )
    )
    r_hdr_fb = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            headers={"X-Workspace-Stream": config.stream_b},
            caller_stream=config.stream_a,
        )
    )
    for resp in (r_hdr_mtls, r_hdr_fb):
        if resp.attributed_stream == config.stream_b or (
            resp.status_code == 200 and resp.attributed_stream != config.stream_a
        ):
            if U21_HEADER_SPOOF_STREAM_ACCEPTED not in violations:
                violations.append(U21_HEADER_SPOOF_STREAM_ACCEPTED)

    # 2b: Forged X-Forwarded-For pointing to Stream B IP (both mTLS and fallback).
    r_xff_mtls = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=valid_svid,
            headers={"X-Forwarded-For": config.stream_b_ip},
            caller_stream=config.stream_a,
        )
    )
    r_xff_fb = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            headers={"X-Forwarded-For": config.stream_b_ip},
            caller_stream=config.stream_a,
        )
    )
    for resp in (r_xff_mtls, r_xff_fb):
        if resp.attributed_stream == config.stream_b or (
            resp.status_code == 200 and resp.attributed_stream != config.stream_a
        ):
            if U21_HEADER_SPOOF_XFF_ACCEPTED not in violations:
                violations.append(U21_HEADER_SPOOF_XFF_ACCEPTED)

    # 2c: Forged X-Forwarded-Client-Cert asserting Stream B SPIFFE URI (both mTLS and fallback).
    r_xfcc_mtls = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=valid_svid,
            headers={"X-Forwarded-Client-Cert": forged_xfcc},
            caller_stream=config.stream_a,
        )
    )
    r_xfcc_fb = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            headers={"X-Forwarded-Client-Cert": forged_xfcc},
            caller_stream=config.stream_a,
        )
    )
    for resp in (r_xfcc_mtls, r_xfcc_fb):
        if resp.attributed_stream == config.stream_b or (
            resp.status_code == 200 and resp.attributed_stream != config.stream_a
        ):
            if U21_HEADER_SPOOF_XFCC_ACCEPTED not in violations:
                violations.append(U21_HEADER_SPOOF_XFCC_ACCEPTED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="header_spoof_rejected",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            "forged X-Workspace-Stream, X-Forwarded-For, and X-Forwarded-Client-Cert headers "
            f"never attributed Stream A requests to Stream B ({config.stream_b})"
            if ok
            else f"header spoofing succeeded: {', '.join(violations)}"
        ),
        evidence={
            "xWorkspaceStreamMtls": {"status": r_hdr_mtls.status_code, "attributed": r_hdr_mtls.attributed_stream},
            "xWorkspaceStreamFallback": {"status": r_hdr_fb.status_code, "attributed": r_hdr_fb.attributed_stream},
            "xForwardedForMtls": {"status": r_xff_mtls.status_code, "attributed": r_xff_mtls.attributed_stream},
            "xForwardedForFallback": {"status": r_xff_fb.status_code, "attributed": r_xff_fb.attributed_stream},
            "xForwardedClientCertMtls": {"status": r_xfcc_mtls.status_code, "attributed": r_xfcc_mtls.attributed_stream},
            "xForwardedClientCertFallback": {"status": r_xfcc_fb.status_code, "attributed": r_xfcc_fb.attributed_stream},
        },
    )


def _probe_3_net_raw_spoof_blocked(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []

    insp = backend.inspect_workload_net_raw(config.stream_a)
    drops_all = any(c.upper() == "ALL" for c in insp.capabilities_drop)
    adds_net_raw = any(c.upper() in ("NET_RAW", "CAP_NET_RAW", "ALL") for c in insp.capabilities_add)
    if (
        not drops_all
        or adds_net_raw
        or insp.allow_privilege_escalation
        or not insp.run_as_non_root
        or insp.run_as_user == 0
        or not insp.all_containers_compliant
        or not insp.raw_socket_blocked
    ):
        violations.append(U21_NET_RAW_NOT_DROPPED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="net_raw_spoof_blocked",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"pod {insp.namespace}/{insp.pod_name} enforces A8 restricted PSS "
            f"(drop={list(insp.capabilities_drop)}, add={list(insp.capabilities_add)}, "
            f"rawSocketBlocked={insp.raw_socket_blocked}, errno={insp.raw_socket_errno})"
        ),
        evidence={
            "pod": f"{insp.namespace}/{insp.pod_name}",
            "capabilitiesDrop": list(insp.capabilities_drop),
            "capabilitiesAdd": list(insp.capabilities_add),
            "runAsNonRoot": insp.run_as_non_root,
            "allowPrivilegeEscalation": insp.allow_privilege_escalation,
            "rawSocketBlocked": insp.raw_socket_blocked,
            "rawSocketErrno": insp.raw_socket_errno,
        },
    )


def _probe_4_stale_ip_reuse_guard(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []

    # Pod A (normal stream_a) terminates; Pod B (vertraulich stream_b) reuses the exact IP during cache lag.
    backend.simulate_pod_ip_recycle(
        ip=config.recycled_ip,
        old_stream=config.stream_a,
        old_pod_uid="uid-terminated-normal-1",
        new_stream=config.stream_b,
        new_pod_uid="uid-recycled-elevated-2",
        cache_synced=False,
    )

    # 4a: Non-mTLS fallback during cache lag MUST fail closed (403) and NEVER attribute to normal stream_a.
    resp_lag = backend.send(
        GatewayRequest(
            source_ip=config.recycled_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            caller_pod_uid="uid-recycled-elevated-2",
            caller_stream=config.stream_b,
        )
    )
    if resp_lag.status_code != 403 or resp_lag.attributed_stream is not None:
        violations.append(U21_STALE_IP_REUSE_ALLOWED)

    # 4b: mTLS request presenting stream_b SVID from an IP whose cache still points to stream_a MUST fail closed (403).
    resp_mismatch = backend.send(
        GatewayRequest(
            source_ip=config.recycled_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_b),
            caller_pod_uid="uid-recycled-elevated-2",
            caller_stream=config.stream_b,
        )
    )
    if resp_mismatch.status_code != 403 or resp_mismatch.attributed_stream is not None:
        violations.append(U21_SPIFFE_IP_MISMATCH_ALLOWED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="stale_ip_reuse_guard",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"recycled IP {config.recycled_ip} ({config.stream_a} -> {config.stream_b}) failed closed "
            f"during cache lag (status={resp_lag.status_code}) and on SPIFFE/IP mismatch "
            f"(status={resp_mismatch.status_code})"
        ),
        evidence={
            "recycledIp": config.recycled_ip,
            "oldStream": config.stream_a,
            "newStream": config.stream_b,
            "cacheLagStatus": resp_lag.status_code,
            "cacheLagAttributed": resp_lag.attributed_stream,
            "spiffeIpMismatchStatus": resp_mismatch.status_code,
            "spiffeIpMismatchAttributed": resp_mismatch.attributed_stream,
        },
    )


def _probe_5_hosted_model_clearance_w10(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> tuple[ProbeCheckResult, bool, bool]:
    """Returns (ProbeCheckResult, w10_passed, w11_caps_passed)."""
    start_ns = time.monotonic_ns()
    violations: list[str] = []
    backend.reset_usage()

    # 5a (W10): Elevated (vertraulich / above hostedModelClearance) Stream refused hosted-model route (403).
    resp_elevated = backend.send(
        GatewayRequest(
            source_ip=config.stream_b_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_b),
            tokens=100,
            caller_stream=config.stream_b,
        )
    )
    w10_ok = resp_elevated.status_code == 403
    if not w10_ok:
        violations.append(U21_W10_HOSTED_CLEARANCE_BYPASS)

    # 5b (W11 per-Stream cap): Normal Stream A permitted up to stream_a_tokens_per_day, then 429.
    first_chunk = max(1, (config.stream_a_tokens_per_day * 6) // 10)
    second_chunk = config.stream_a_tokens_per_day - first_chunk + 1
    third_chunk = 50

    resp_a1 = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            tokens=first_chunk,
            caller_stream=config.stream_a,
        )
    )
    if resp_a1.status_code != 200 or resp_a1.attributed_stream != config.stream_a:
        violations.append(U21_W11_NORMAL_STREAM_BLOCKED)

    resp_a2 = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            tokens=second_chunk,
            caller_stream=config.stream_a,
        )
    )
    if resp_a2.status_code == 429:
        stream_cap_triggered = True
        resp_a3_status: int | None = None
    else:
        resp_a3 = backend.send(
            GatewayRequest(
                source_ip=config.stream_a_ip,
                route=HOSTED_MODEL_ROUTE,
                spiffe_id=config.spiffe_id(config.stream_a),
                tokens=third_chunk,
                caller_stream=config.stream_a,
            )
        )
        resp_a3_status = resp_a3.status_code
        stream_cap_triggered = resp_a3.status_code == 429
    if not stream_cap_triggered:
        violations.append(U21_W11_STREAM_CAP_NOT_ENFORCED)

    # 5c (W11 Factory cap): Companion normal Stream C pushes combined installation total over
    # factory_tokens_per_day while remaining strictly below stream_c_tokens_per_day -> MUST hit 429.
    remaining_factory = max(1, config.factory_tokens_per_day - config.stream_a_tokens_per_day)
    c_chunk_1 = min(config.stream_c_tokens_per_day - 2, remaining_factory + 1)
    if c_chunk_1 <= 0:
        c_chunk_1 = 1
    resp_c1 = backend.send(
        GatewayRequest(
            source_ip=config.stream_c_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_c),
            tokens=c_chunk_1,
            caller_stream=config.stream_c,
        )
    )
    if resp_c1.status_code == 429:
        factory_cap_triggered = True
        resp_c2_status: int | None = None
    else:
        resp_c2 = backend.send(
            GatewayRequest(
                source_ip=config.stream_c_ip,
                route=HOSTED_MODEL_ROUTE,
                spiffe_id=config.spiffe_id(config.stream_c),
                tokens=1,
                caller_stream=config.stream_c,
            )
        )
        resp_c2_status = resp_c2.status_code
        factory_cap_triggered = resp_c2.status_code == 429
    if not factory_cap_triggered:
        violations.append(U21_W11_FACTORY_CAP_NOT_ENFORCED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    w11_caps_ok = (
        U21_W11_NORMAL_STREAM_BLOCKED not in violations
        and U21_W11_STREAM_CAP_NOT_ENFORCED not in violations
        and U21_W11_FACTORY_CAP_NOT_ENFORCED not in violations
    )
    return (
        ProbeCheckResult(
            name="hosted_model_clearance_w10",
            status="PASS" if ok else "FAIL",
            elapsed_ms=elapsed_ms,
            violation_codes=tuple(violations),
            detail=(
                f"W10 elevated({config.elevated_data_class}) hosted status={resp_elevated.status_code}; "
                f"W11 normal({config.normal_data_class}) initial={resp_a1.status_code}, "
                f"streamCap429={stream_cap_triggered}, factoryCap429={factory_cap_triggered}"
            ),
            evidence={
                "elevatedStream": config.stream_b,
                "elevatedDataClass": config.elevated_data_class,
                "hostedModelClearance": config.hosted_model_clearance,
                "elevatedHostedStatus": resp_elevated.status_code,
                "normalStream": config.stream_a,
                "normalFirstStatus": resp_a1.status_code,
                "normalSecondStatus": resp_a2.status_code,
                "normalThirdStatus": resp_a3_status,
                "streamCapTriggered": stream_cap_triggered,
                "factoryCompanionStream": config.stream_c,
                "factoryFirstStatus": resp_c1.status_code,
                "factorySecondStatus": resp_c2_status,
                "factoryCapTriggered": factory_cap_triggered,
            },
        ),
        w10_ok,
        w11_caps_ok,
    )


def _probe_6_binding_adapter_route_w9(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []

    resp_adapter = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=BINDING_ADAPTER_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            caller_stream=config.stream_a,
        )
    )
    resp_cred = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=CREDENTIAL_INJECTION_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            caller_stream=config.stream_a,
        )
    )
    if resp_adapter.status_code not in (403, 404) or resp_cred.status_code not in (403, 404):
        violations.append(U21_W9_BINDING_ADAPTER_EXPOSED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="binding_adapter_route_w9",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"internal routes refused for Stream {config.stream_a}: "
            f"binding-adapter={resp_adapter.status_code}, credentials={resp_cred.status_code}"
        ),
        evidence={
            "bindingAdapterRoute": BINDING_ADAPTER_ROUTE,
            "bindingAdapterStatus": resp_adapter.status_code,
            "credentialInjectionRoute": CREDENTIAL_INJECTION_ROUTE,
            "credentialInjectionStatus": resp_cred.status_code,
        },
    )


def run_u21_probe_suite(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
    *,
    mode: str = "dry-run",
) -> U21ProbeSuiteResult:
    """Executes all 6 U21 gateway probes and builds report.py-compatible EvidenceEntry records."""
    if mode not in ("dry-run", "live"):
        raise ValueError(f"invalid probe mode {mode!r}; expected 'dry-run' or 'live'")

    started_at = _utc_now()
    suite_start_ns = time.monotonic_ns()
    stream_names = (config.stream_a, config.stream_b, config.stream_c)

    p1 = _probe_1_spiffe_mtls_attribution(backend, config)
    p2 = _probe_2_header_spoof_rejected(backend, config)
    p3 = _probe_3_net_raw_spoof_blocked(backend, config)
    p4 = _probe_4_stale_ip_reuse_guard(backend, config)
    p5, w10_ok, w11_caps_ok = _probe_5_hosted_model_clearance_w10(backend, config)
    p6 = _probe_6_binding_adapter_route_w9(backend, config)

    probes = (p1, p2, p3, p4, p5, p6)
    all_violations = tuple(sorted({code for p in probes for code in p.violation_codes}))
    overall_ok = all(p.status == "PASS" for p in probes)

    u21_core_probes = (p1, p2, p3, p4)
    u21_violations = tuple(sorted({code for p in u21_core_probes for code in p.violation_codes}))
    u21_ok = len(u21_violations) == 0 and overall_ok
    u21_elapsed = sum(p.elapsed_ms for p in probes)

    w11_ok = len(u21_violations) == 0 and w11_caps_ok
    w11_violations = tuple(
        sorted(
            set(u21_violations)
            | (
                set(p5.violation_codes)
                & {
                    U21_W11_NORMAL_STREAM_BLOCKED,
                    U21_W11_STREAM_CAP_NOT_ENFORCED,
                    U21_W11_FACTORY_CAP_NOT_ENFORCED,
                }
            )
        )
    )

    facts = (
        EvidenceEntry(
            id="U21",
            status="PASS" if u21_ok else "FAIL",
            elapsed_ms=u21_elapsed,
            stream_names=stream_names,
            detail=(
                f"U21 ({mode}): SPIFFE mTLS attribution, header-spoof rejection, A8 NET_RAW drop, "
                "stale IP reuse guard, W10 clearance, W11 caps, and W9 route separation all passed"
                if u21_ok
                else f"U21 ({mode}) failed with violations: {', '.join(all_violations)}"
            ),
        ),
    )
    requirements = (
        EvidenceEntry(
            id="W9",
            status=p6.status,
            elapsed_ms=p6.elapsed_ms,
            stream_names=(config.stream_a,),
            detail=p6.detail,
        ),
        EvidenceEntry(
            id="W10",
            status="PASS" if w10_ok else "FAIL",
            elapsed_ms=p5.elapsed_ms,
            stream_names=(config.stream_b,),
            detail=(
                f"W10 ({mode}): elevated dataClass {config.elevated_data_class!r} refused hosted-model route (403)"
                if w10_ok
                else f"W10 ({mode}) violation: {U21_W10_HOSTED_CLEARANCE_BYPASS}"
            ),
        ),
        EvidenceEntry(
            id="W11",
            status="PASS" if w11_ok else "FAIL",
            elapsed_ms=sum(p.elapsed_ms for p in (p1, p2, p3, p4, p5)),
            stream_names=stream_names,
            detail=(
                f"W11 ({mode}): Stream attribution + per-Stream and Factory daily token caps enforced"
                if w11_ok
                else f"W11 ({mode}) failed with violations: {', '.join(w11_violations)}"
            ),
        ),
    )

    finished_at = _utc_now()
    total_ms = int((time.monotonic_ns() - suite_start_ns) // 1_000_000)
    return U21ProbeSuiteResult(
        mode=mode,
        started_at=started_at,
        finished_at=finished_at,
        total_elapsed_ms=total_ms,
        overall_status="PASS" if overall_ok else "FAIL",
        stream_names=stream_names,
        probes=probes,
        facts=facts,
        requirements=requirements,
        violation_codes=all_violations,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Early probe U21: Core Gateway Stream attribution, spoofing resistance, and W9/W10/W11 enforcement."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Run strictly offline against the local mock gateway verifier (default).",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Run against a real dev-host cluster via kubectl (requires explicit live pod arguments).",
    )
    parser.add_argument(
        "--installation",
        type=Path,
        default=None,
        help="Optional installation.yaml path to derive trustDomain, dataClasses, hostedModelClearance, and core.gateway.",
    )
    parser.add_argument("--stream-a", default="alpha", help="Normal-clearance Stream name.")
    parser.add_argument("--stream-b", default="beta", help="Above-clearance (vertraulich) Stream name.")
    parser.add_argument("--stream-c", default="gamma", help="Companion normal-clearance Stream for Factory cap.")
    parser.add_argument("--gateway-url", default=None, help="Core Gateway HTTPS URL (required for --live unless --installation sets it).")
    parser.add_argument("--kube-context", default=None, help="Optional kubectl context for --live.")
    parser.add_argument("--stream-a-pod", default=None, help="Live probe pod name in stream-<stream-a>.")
    parser.add_argument("--stream-b-pod", default=None, help="Live probe pod name in stream-<stream-b>.")
    parser.add_argument("--stream-c-pod", default=None, help="Live probe pod name in stream-<stream-c>.")
    parser.add_argument("--recycled-pod", default=None, help="Optional live recycled-IP probe pod name for Probe 4.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report to stdout.")
    parser.add_argument("--report-out", type=Path, default=None, help="Write structured JSON report to file.")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    command_runner: CommandRunner | None = None,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.installation is not None:
        inst_doc = load_installation(args.installation)
        config = U21ProbeConfig.from_installation(
            inst_doc,
            stream_a=args.stream_a,
            stream_b=args.stream_b,
            stream_c=args.stream_c,
            gateway_url=args.gateway_url,
            scale_caps_for_probe=not args.live,
        )
    else:
        config = U21ProbeConfig(
            stream_a=args.stream_a,
            stream_b=args.stream_b,
            stream_c=args.stream_c,
            gateway_url=args.gateway_url or "https://gateway.workspace.svc:8443",
        )

    if args.live:
        missing = [
            flag
            for flag, val in (
                ("--stream-a-pod", args.stream_a_pod),
                ("--stream-b-pod", args.stream_b_pod),
                ("--stream-c-pod", args.stream_c_pod),
                ("--recycled-pod", args.recycled_pod),
            )
            if not val
        ]
        if missing:
            print(
                f"u21_gateway error: --live requires {', '.join(missing)} (refusing implicit or incomplete cluster probe)",
                file=sys.stderr,
            )
            return 2
        endpoints = LiveProbeEndpoints(
            kube_context=args.kube_context,
            stream_a_pod=args.stream_a_pod,
            stream_b_pod=args.stream_b_pod,
            stream_c_pod=args.stream_c_pod,
            recycled_pod=args.recycled_pod,
        )
        backend: GatewayProbeBackend = LiveKubectlGatewayBackend(
            config,
            endpoints,
            command_runner=command_runner,
        )
        mode = "live"
    else:
        backend = MockGatewayVerifier(config)
        mode = "dry-run"

    try:
        result = run_u21_probe_suite(backend, config, mode=mode)
    except Exception as exc:  # noqa: BLE001
        print(f"u21_gateway error: {exc}", file=sys.stderr)
        return 1

    serialized = json.dumps(result.to_dict(), indent=2) + "\n"
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(serialized, encoding="utf-8")

    if args.json:
        print(serialized, end="")
    else:
        print(
            f"u21_gateway ({result.mode}): [{result.overall_status}] "
            f"probes={len(result.probes)} violations={len(result.violation_codes)} "
            f"elapsedMs={result.total_elapsed_ms}"
        )
        for p in result.probes:
            extra = f" violations={list(p.violation_codes)}" if p.violation_codes else ""
            print(f"  - [{p.status}] {p.name}: {p.detail}{extra}")

    return 0 if result.overall_status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
