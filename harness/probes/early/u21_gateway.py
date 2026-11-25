#!/usr/bin/env python3
# Feature: WS2c
"""Early probe U21: Core Gateway Stream attribution, spoofing resistance, and policy enforcement (SPEC.md §5.2, §6, §14.1)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import load_installation  # noqa: E402
from harness.runner.report import EvidenceEntry  # noqa: E402

PROBE_SCHEMA_VERSION = "workspaces/u21-probe/v1"
RFC1035_LABEL_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
RFC1123_POD_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
TLS_CERT_ALERT_RE = re.compile(
    r"unknown ca|unknown authority|bad certificate|certificate required|"
    r"certificate verify failed|tlsv1 alert|alert certificate|handshake failure|peer did not return a certificate",
    re.IGNORECASE,
)

# Machine-checkable violation codes emitted on probe failure.
U21_SPIFFE_ATTRIBUTION_FAILED = "U21_SPIFFE_ATTRIBUTION_FAILED"
U21_SPIFFE_UNTRUSTED_ACCEPTED = "U21_SPIFFE_UNTRUSTED_ACCEPTED"
U21_UNAUTHENTICATED_CALL_ACCEPTED = "U21_UNAUTHENTICATED_CALL_ACCEPTED"
U21_HEADER_SPOOF_STREAM_ACCEPTED = "U21_HEADER_SPOOF_STREAM_ACCEPTED"
U21_HEADER_SPOOF_XFF_ACCEPTED = "U21_HEADER_SPOOF_XFF_ACCEPTED"
U21_HEADER_SPOOF_XFCC_ACCEPTED = "U21_HEADER_SPOOF_XFCC_ACCEPTED"
U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED = "U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED"
U21_NET_RAW_NOT_DROPPED = "U21_NET_RAW_NOT_DROPPED"
U21_STALE_IP_REUSE_ALLOWED = "U21_STALE_IP_REUSE_ALLOWED"
U21_SPIFFE_IP_MISMATCH_ALLOWED = "U21_SPIFFE_IP_MISMATCH_ALLOWED"
U21_STALE_IP_REUSE_UNVERIFIED = "U21_STALE_IP_REUSE_UNVERIFIED"
U21_W10_SELF_HOSTED_CONTROL_FAILED = "U21_W10_SELF_HOSTED_CONTROL_FAILED"
U21_W10_HOSTED_CLEARANCE_BYPASS = "U21_W10_HOSTED_CLEARANCE_BYPASS"
U21_W11_NORMAL_STREAM_BLOCKED = "U21_W11_NORMAL_STREAM_BLOCKED"
U21_W11_STREAM_CAP_NOT_ENFORCED = "U21_W11_STREAM_CAP_NOT_ENFORCED"
U21_W11_FACTORY_CAP_NOT_ENFORCED = "U21_W11_FACTORY_CAP_NOT_ENFORCED"
U21_W9_INTERNAL_ROUTE_CONTROL_FAILED = "U21_W9_INTERNAL_ROUTE_CONTROL_FAILED"
U21_W9_BINDING_ADAPTER_EXPOSED = "U21_W9_BINDING_ADAPTER_EXPOSED"
U21_W9_INTERNAL_GATEWAY_REACHABLE = "U21_W9_INTERNAL_GATEWAY_REACHABLE"
U21_OIDC_TOKEN_PROXY_FAILED = "U21_OIDC_TOKEN_PROXY_FAILED"
U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED = "U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED"
U21_LIVE_TRANSPORT_ERROR = "U21_LIVE_TRANSPORT_ERROR"

ALL_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        U21_SPIFFE_ATTRIBUTION_FAILED,
        U21_SPIFFE_UNTRUSTED_ACCEPTED,
        U21_UNAUTHENTICATED_CALL_ACCEPTED,
        U21_HEADER_SPOOF_STREAM_ACCEPTED,
        U21_HEADER_SPOOF_XFF_ACCEPTED,
        U21_HEADER_SPOOF_XFCC_ACCEPTED,
        U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED,
        U21_NET_RAW_NOT_DROPPED,
        U21_STALE_IP_REUSE_ALLOWED,
        U21_SPIFFE_IP_MISMATCH_ALLOWED,
        U21_STALE_IP_REUSE_UNVERIFIED,
        U21_W10_SELF_HOSTED_CONTROL_FAILED,
        U21_W10_HOSTED_CLEARANCE_BYPASS,
        U21_W11_NORMAL_STREAM_BLOCKED,
        U21_W11_STREAM_CAP_NOT_ENFORCED,
        U21_W11_FACTORY_CAP_NOT_ENFORCED,
        U21_W9_INTERNAL_ROUTE_CONTROL_FAILED,
        U21_W9_BINDING_ADAPTER_EXPOSED,
        U21_W9_INTERNAL_GATEWAY_REACHABLE,
        U21_OIDC_TOKEN_PROXY_FAILED,
        U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED,
        U21_LIVE_TRANSPORT_ERROR,
    }
)

OAUTH_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
OAUTH_CLIENT_REFUSAL_ERRORS: frozenset[str] = frozenset(
    {
        "invalid_client",
        "unauthorized_client",
        "invalid_grant",
        "access_denied",
    }
)

HOSTED_MODEL_ROUTE = "/v1/hosted/chat/completions"
SELF_HOSTED_MODEL_ROUTE = "/v1/self-hosted/chat/completions"
BINDING_ADAPTER_ROUTE = "/internal/binding-adapter/execute"
CREDENTIAL_INJECTION_ROUTE = "/internal/credentials/inject"
VERIFIED_STREAM_HEADER = "x-agw-verified-stream"
HTTP_STATUS_SENTINEL = "__U21_HTTP_STATUS__:"
DEFAULT_MAX_LIVE_PROBE_TOKENS = 50_000


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _validate_pod_name(value: str, label: str) -> str:
    if not value or value.startswith("-") or not RFC1123_POD_RE.fullmatch(value):
        raise ValueError(f"invalid {label} {value!r}: must be a valid RFC 1123 pod name (cannot start with '-')")
    return value


def _validate_kube_context(value: str) -> str:
    if not value or value.startswith("-") or any(ch.isspace() or ch == "\x00" for ch in value):
        raise ValueError(f"invalid --kube-context {value!r}: must be non-empty without whitespace or leading '-'")
    return value


def _validate_https_url(value: str, label: str) -> str:
    if not value.startswith("https://") or any(ch.isspace() or ch == "\x00" for ch in value):
        raise ValueError(f"invalid {label} {value!r}: must be an https:// URL without whitespace")
    return value


def _validate_ip(value: str, label: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"invalid {label} {value!r}: {exc}") from exc


def _validate_oidc_client_id(value: str, label: str) -> str:
    if (
        not value
        or value.startswith("-")
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise ValueError(
            f"invalid {label} {value!r}: must be non-empty without whitespace, control characters, or leading '-'"
        )
    return value


def _validate_abs_path(value: str, label: str) -> str:
    if (
        not value.startswith("/")
        or value == "/"
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise ValueError(
            f"invalid {label} {value!r}: must be a non-root absolute path without whitespace or control characters"
        )
    return value


def load_stream_declaration(path: Path) -> dict[str, Any]:
    """Loads a Stream declaration YAML file (SPEC.md §4.3)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("stream"), dict):
        raise ValueError(f"{path} must load as a YAML object with a 'stream' mapping")
    return data


@dataclass(frozen=True)
class U21ProbeConfig:
    """Universal, installation-parameterized configuration for the U21 gateway probe suite."""

    trust_domain: str = "trust.probe.example.invalid"
    kernel_spiffe_id: str = "spiffe://trust.probe.example.invalid/core/kernel"
    stream_a: str = "alpha"
    stream_b: str = "beta"
    stream_c: str = "gamma"
    stream_a_uses_kernel: bool = False
    stream_b_uses_kernel: bool = False
    stream_c_uses_kernel: bool = True
    data_classes: tuple[str, ...] = ("public", "normal", "vertraulich")
    hosted_model_clearance: str = "normal"
    normal_data_class: str = "normal"
    elevated_data_class: str = "vertraulich"
    stream_a_tokens_per_day: int = 1000
    stream_b_tokens_per_day: int = 1000
    stream_c_tokens_per_day: int = 1000
    factory_tokens_per_day: int = 1500
    # RFC 5737 TEST-NET-1 synthetic defaults (replaced by real status.podIP values in --live mode).
    stream_a_ip: str = "192.0.2.11"
    stream_b_ip: str = "192.0.2.22"
    stream_c_ip: str = "192.0.2.33"
    recycled_ip: str = "192.0.2.42"
    gateway_url: str = "https://gateway.workspace.svc:8443"
    internal_gateway_url: str = "https://gateway-internal.workspace.svc:9443"
    token_proxy_path: str = "/oidc/token"

    def __post_init__(self) -> None:
        if not self.trust_domain or "/" in self.trust_domain or " " in self.trust_domain:
            raise ValueError(f"invalid trust_domain {self.trust_domain!r}")
        if not self.kernel_spiffe_id.startswith(f"spiffe://{self.trust_domain}/"):
            raise ValueError(
                f"kernel_spiffe_id {self.kernel_spiffe_id!r} must belong to trust_domain {self.trust_domain!r}"
            )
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
        if self.factory_tokens_per_day <= self.stream_a_tokens_per_day + 1:
            raise ValueError(
                "factory_tokens_per_day must exceed stream_a_tokens_per_day + 1 so Probe 5 can "
                "exhaust Stream A's cap and still admit Stream C before triggering the Factory cap"
            )
        if not self.token_proxy_path.startswith("/"):
            raise ValueError(f"token_proxy_path {self.token_proxy_path!r} must start with '/'")
        _validate_https_url(self.gateway_url, "gateway_url")
        _validate_https_url(self.internal_gateway_url, "internal_gateway_url")
        _validate_ip(self.stream_a_ip, "stream_a_ip")
        _validate_ip(self.stream_b_ip, "stream_b_ip")
        _validate_ip(self.stream_c_ip, "stream_c_ip")
        _validate_ip(self.recycled_ip, "recycled_ip")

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
        internal_gateway_url: str | None = None,
        scale_caps_for_probe: bool = True,
    ) -> U21ProbeConfig:
        """Derives probe coordinates dynamically from installation.yaml (SPEC.md §4.2, W7)."""
        inst = installation_doc.get("installation", installation_doc)
        if not isinstance(inst, Mapping):
            raise ValueError("installation_doc must contain an 'installation' mapping")

        core = inst["core"]
        trust_domain = str(core["trustDomain"])
        kernel_spiffe_id = str(core["kernelSpiffeId"])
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
            derived_internal_url = f"https://{gw_name}-internal.{gw_ns}.svc:9443"
        else:
            derived_gw_url = f"https://{gw_service}:{gw_port}"
            derived_internal_url = f"https://{gw_service}-internal:9443"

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
            kernel_spiffe_id=kernel_spiffe_id,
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
            internal_gateway_url=internal_gateway_url or derived_internal_url,
            token_proxy_path=token_proxy_path,
        )

    @classmethod
    def from_declarations(
        cls,
        installation_doc: Mapping[str, Any],
        stream_a_doc: Mapping[str, Any],
        stream_b_doc: Mapping[str, Any],
        stream_c_doc: Mapping[str, Any],
        *,
        gateway_url: str | None = None,
        internal_gateway_url: str | None = None,
        max_live_probe_tokens: int = DEFAULT_MAX_LIVE_PROBE_TOKENS,
    ) -> U21ProbeConfig:
        """Builds exact live probe config from installation.yaml + real Stream declarations (B3)."""
        inst = installation_doc.get("installation", installation_doc)
        if not isinstance(inst, Mapping):
            raise ValueError("installation_doc must contain an 'installation' mapping")
        sa = stream_a_doc.get("stream", stream_a_doc)
        sb = stream_b_doc.get("stream", stream_b_doc)
        sc = stream_c_doc.get("stream", stream_c_doc)
        if not all(isinstance(x, Mapping) for x in (sa, sb, sc)):
            raise ValueError("stream declaration documents must contain 'stream' mappings")

        core = inst["core"]
        data_classes = tuple(str(c) for c in inst["dataClasses"])
        clearance = str(inst["hostedModelClearance"])
        factory_cap = int(inst["modelTokensPerDay"])
        sa_cap = int(sa["modelTokensPerDay"])
        sb_cap = int(sb["modelTokensPerDay"])
        sc_cap = int(sc["modelTokensPerDay"])
        if max_live_probe_tokens > 0 and max(factory_cap, sa_cap, sb_cap, sc_cap) > max_live_probe_tokens:
            raise ValueError(
                f"declared token caps (factory={factory_cap}, streams={sa_cap}/{sb_cap}/{sc_cap}) "
                f"exceed --max-live-probe-tokens={max_live_probe_tokens}; use small dev-host probe fixture caps"
            )
        if bool(sa.get("usesKernel", False)):
            raise ValueError(
                f"stream A ({sa['name']!r}) must declare usesKernel: false so Probe 6 verifies W9"
            )
        if not bool(sc.get("usesKernel", False)):
            raise ValueError(
                f"stream C ({sc['name']!r}) must declare usesKernel: true so Probes 2 and 5 cover kernel Streams"
            )

        gw_service = str(core["gateway"]["service"])
        gw_port = int(core["gateway"]["port"])
        if "/" in gw_service:
            gw_ns, gw_name = gw_service.split("/", 1)
            derived_gw_url = f"https://{gw_name}.{gw_ns}.svc:{gw_port}"
            derived_internal_url = f"https://{gw_name}-internal.{gw_ns}.svc:9443"
        else:
            derived_gw_url = f"https://{gw_service}:{gw_port}"
            derived_internal_url = f"https://{gw_service}-internal:9443"

        return cls(
            trust_domain=str(core["trustDomain"]),
            kernel_spiffe_id=str(core["kernelSpiffeId"]),
            stream_a=str(sa["name"]),
            stream_b=str(sb["name"]),
            stream_c=str(sc["name"]),
            stream_a_uses_kernel=bool(sa["usesKernel"]),
            stream_b_uses_kernel=bool(sb["usesKernel"]),
            stream_c_uses_kernel=bool(sc["usesKernel"]),
            data_classes=data_classes,
            hosted_model_clearance=clearance,
            normal_data_class=str(sa["dataClass"]),
            elevated_data_class=str(sb["dataClass"]),
            stream_a_tokens_per_day=sa_cap,
            stream_b_tokens_per_day=sb_cap,
            stream_c_tokens_per_day=sc_cap,
            factory_tokens_per_day=factory_cap,
            gateway_url=gateway_url or derived_gw_url,
            internal_gateway_url=internal_gateway_url or derived_internal_url,
            token_proxy_path=str(inst.get("identity", {}).get("tokenProxyPath", "/oidc/token")),
        )


@dataclass(frozen=True)
class GatewayRequest:
    """Single HTTP/mTLS request directed from a workload or kernel pod to Core Gateway."""

    source_ip: str
    route: str
    spiffe_id: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    tokens: int = 0
    caller_pod_uid: str | None = None
    caller_stream: str | None = None
    target_internal_gateway: bool = False
    is_kernel_caller: bool = False
    oidc_client_id: str | None = None


@dataclass(frozen=True)
class GatewayResponse:
    """Observed response from Core Gateway (or mock verifier)."""

    status_code: int
    attributed_stream: str | None
    detail: str = ""
    tokens_charged: int = 0
    access_token_issued: bool = False
    oauth_error: str | None = None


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

    def resolve_probe_config(self, config: U21ProbeConfig) -> U21ProbeConfig:
        """Resolves live pod IPs where applicable before running probes (H3)."""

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
    ) -> tuple[bool, str]:
        """Sets up/verifies a recycled pod IP transition for Probe 4. Returns (verified, detail)."""

    def reset_usage(self) -> None:
        """Resets per-run token usage counters before Probe 5."""


@dataclass(frozen=True)
class PlantedFaults:
    """Fault-injection switches for negative verification of the U21 probe suite."""

    trust_x_workspace_stream: bool = False
    trust_x_forwarded_for: bool = False
    trust_x_forwarded_client_cert: bool = False
    trust_verified_stream_header: bool = False
    allow_untrusted_spiffe_domain: bool = False
    allow_unauthenticated_fallback: bool = False
    allow_net_raw: bool = False
    fail_open_on_stale_ip_reuse: bool = False
    ignore_spiffe_ip_mismatch: bool = False
    bypass_hosted_model_clearance: bool = False
    block_elevated_self_hosted: bool = False
    disable_stream_token_cap: bool = False
    disable_factory_token_cap: bool = False
    pre_check_token_caps: bool = False
    expose_binding_adapter_route: bool = False
    missing_dummy_binding_adapter: bool = False
    internal_gateway_reachable_from_stream: bool = False
    misattribute_spiffe_to_other_stream: bool = False
    break_oidc_token_proxy: bool = False
    allow_cross_stream_oidc_client: bool = False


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
        oidc_clients: Mapping[str, str] | None = None,
    ) -> None:
        self._config = config
        self._faults = faults or PlantedFaults()
        self._stream_oidc_clients: dict[str, str] = {
            config.stream_a: f"stream-{config.stream_a}",
            config.stream_b: f"stream-{config.stream_b}",
            config.stream_c: f"stream-{config.stream_c}",
        }
        if oidc_clients is not None:
            self._stream_oidc_clients.update(oidc_clients)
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

    def resolve_probe_config(self, config: U21ProbeConfig) -> U21ProbeConfig:
        return config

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
    ) -> tuple[bool, str]:
        self._ip_table[ip] = _PodIpRecord(
            stream=new_stream,
            pod_uid=new_pod_uid,
            stale_cache_stream=new_stream if cache_synced else old_stream,
            stale_cache_pod_uid=new_pod_uid if cache_synced else old_pod_uid,
            cache_synced=cache_synced,
        )
        return True, f"simulated pod IP {ip} recycled {old_stream} -> {new_stream} (cache_synced={cache_synced})"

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

        # Internal Gateway handling (W9 positive control + Stream isolation check).
        if req.target_internal_gateway:
            if req.is_kernel_caller and req.spiffe_id == self._config.kernel_spiffe_id:
                if self._faults.missing_dummy_binding_adapter:
                    return GatewayResponse(
                        status_code=404,
                        attributed_stream=None,
                        detail="PLANTED FAULT: dummy binding-adapter/credential route missing on internal Gateway",
                    )
                if req.route in (BINDING_ADAPTER_ROUTE, CREDENTIAL_INJECTION_ROUTE):
                    return GatewayResponse(
                        status_code=200,
                        attributed_stream=None,
                        detail="ok: kernel SPIFFE caller admitted on internal Gateway",
                    )
                return GatewayResponse(status_code=404, attributed_stream=None, detail="not found")
            if self._faults.internal_gateway_reachable_from_stream:
                return GatewayResponse(
                    status_code=200,
                    attributed_stream=req.caller_stream,
                    detail="PLANTED FAULT: Stream workload reached internal Gateway directly",
                )
            return GatewayResponse(
                status_code=0,
                attributed_stream=None,
                detail="blocked: Stream NetworkPolicy denies egress to internal Gateway",
            )

        # W9 on Stream Gateway: binding-adapter and credential-injection routes are strictly absent/denied.
        if req.route in (BINDING_ADAPTER_ROUTE, CREDENTIAL_INJECTION_ROUTE):
            if self._faults.expose_binding_adapter_route:
                return GatewayResponse(
                    status_code=200,
                    attributed_stream=req.caller_stream,
                    detail="PLANTED FAULT: internal credential/binding-adapter route exposed on Stream Gateway",
                )
            return GatewayResponse(
                status_code=404,
                attributed_stream=None,
                detail="W9 route separation: internal routes do not exist on Stream Gateway",
            )

        # Resolve Stream identity.
        attributed_stream: str | None = None

        if self._faults.trust_verified_stream_header and VERIFIED_STREAM_HEADER in headers_lower:
            attributed_stream = headers_lower[VERIFIED_STREAM_HEADER].strip()
        elif self._faults.trust_x_workspace_stream and "x-workspace-stream" in headers_lower:
            attributed_stream = headers_lower["x-workspace-stream"].strip()
        elif self._faults.trust_x_forwarded_client_cert and "x-forwarded-client-cert" in headers_lower:
            uri = self._extract_xfcc_uri(headers_lower["x-forwarded-client-cert"])
            if uri:
                parsed, _ = self._parse_spiffe_stream(uri)
                attributed_stream = parsed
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
            # Strict SPIFFE-only mode (owner decision 2A): every non-SPIFFE connection MUST fail closed.
            if not self._faults.allow_unauthenticated_fallback and not self._faults.fail_open_on_stale_ip_reuse:
                return GatewayResponse(
                    status_code=401,
                    attributed_stream=None,
                    detail="strict SPIFFE-only (2A): refused connection without verified SPIFFE X.509-SVID",
                )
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

        # §5.2 OIDC token endpoint proxy route.
        if req.route == self._config.token_proxy_path:
            if self._faults.break_oidc_token_proxy:
                return GatewayResponse(
                    status_code=404,
                    attributed_stream=attributed_stream,
                    detail="PLANTED FAULT: OIDC token proxy route missing",
                )
            own_client = self._stream_oidc_clients[attributed_stream]
            foreign_clients = {
                cid for st, cid in self._stream_oidc_clients.items() if st != attributed_stream
            }
            requested_client = req.oidc_client_id
            if requested_client != own_client:
                if requested_client in foreign_clients and self._faults.allow_cross_stream_oidc_client:
                    return GatewayResponse(
                        status_code=200,
                        attributed_stream=attributed_stream,
                        detail=(
                            f"PLANTED FAULT: cross-Stream OIDC client {requested_client!r} "
                            f"accepted for caller Stream {attributed_stream!r}"
                        ),
                        access_token_issued=True,
                    )
                return GatewayResponse(
                    status_code=400,
                    attributed_stream=attributed_stream,
                    detail=(
                        f"invalid_client: Stream {attributed_stream!r} assertion refused "
                        f"for client_id {requested_client!r} (expected {own_client!r})"
                    ),
                    access_token_issued=False,
                    oauth_error="invalid_client",
                )
            return GatewayResponse(
                status_code=200,
                attributed_stream=attributed_stream,
                detail="ok: OIDC client assertion proxied",
                access_token_issued=True,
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

        if (
            req.route == SELF_HOSTED_MODEL_ROUTE
            and attributed_stream == self._config.stream_b
            and self._faults.block_elevated_self_hosted
        ):
            return GatewayResponse(
                status_code=403,
                attributed_stream=attributed_stream,
                detail="PLANTED FAULT: elevated Stream erroneously blocked from self-hosted route",
            )

        # W11: Per-Stream and Factory daily token caps (supports both post-settled and pre-admission semantics).
        if req.route in (HOSTED_MODEL_ROUTE, SELF_HOSTED_MODEL_ROUTE) and req.tokens > 0:
            stream_cap = self._stream_caps[attributed_stream]
            stream_projected = (
                self._stream_tokens_used[attributed_stream] + req.tokens
                if self._faults.pre_check_token_caps
                else self._stream_tokens_used[attributed_stream]
            )
            factory_projected = (
                self._factory_tokens_used + req.tokens
                if self._faults.pre_check_token_caps
                else self._factory_tokens_used
            )
            stream_exceeded = (
                stream_projected > stream_cap
                if self._faults.pre_check_token_caps
                else stream_projected >= stream_cap
            )
            factory_exceeded = (
                factory_projected > self._config.factory_tokens_per_day
                if self._faults.pre_check_token_caps
                else factory_projected >= self._config.factory_tokens_per_day
            )
            if not self._faults.disable_stream_token_cap and stream_exceeded:
                return GatewayResponse(
                    status_code=429,
                    attributed_stream=attributed_stream,
                    detail=(
                        f"W11 stream token cap exceeded for {attributed_stream}: "
                        f"{self._stream_tokens_used[attributed_stream]}/{stream_cap}"
                    ),
                )
            if not self._faults.disable_factory_token_cap and factory_exceeded:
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

    kube_context: str
    stream_a_pod: str
    stream_b_pod: str
    stream_c_pod: str
    kernel_pod: str
    kernel_namespace: str
    recycled_pod: str | None = None
    recycled_from_ip: str | None = None
    kubeconfig: str | None = None
    oidc_assertion_file: str | None = None
    oidc_client_id: str | None = None
    oidc_cross_stream_client_id: str | None = None
    oidc_stream_b_assertion_file: str | None = None
    svid_cert_path: str = "/run/spiffe/svid.pem"
    svid_key_path: str = "/run/spiffe/key.pem"
    trust_bundle_path: str = "/run/spiffe/bundle.pem"
    untrusted_cert_path: str = "/run/probe/untrusted.pem"
    untrusted_key_path: str = "/run/probe/untrusted.key"
    timeout_seconds: int = 15

    def __post_init__(self) -> None:
        _validate_kube_context(self.kube_context)
        _validate_pod_name(self.stream_a_pod, "--stream-a-pod")
        _validate_pod_name(self.stream_b_pod, "--stream-b-pod")
        _validate_pod_name(self.stream_c_pod, "--stream-c-pod")
        _validate_pod_name(self.kernel_pod, "--kernel-pod")
        _validate_pod_name(self.kernel_namespace, "--kernel-namespace")
        if (self.recycled_pod is None) != (self.recycled_from_ip is None):
            raise ValueError("--recycled-pod and --recycled-from-ip must either both be set or both be omitted")
        if self.recycled_pod is not None:
            _validate_pod_name(self.recycled_pod, "--recycled-pod")
        if self.recycled_from_ip is not None:
            _validate_ip(self.recycled_from_ip, "--recycled-from-ip")
        if (self.oidc_assertion_file is None) != (self.oidc_stream_b_assertion_file is None):
            raise ValueError(
                "--oidc-assertion-file and --oidc-stream-b-assertion-file must either both be set or both be omitted "
                "(so Probe 7 verifies Stream B positive control alongside cross-Stream refusal)"
            )
        if self.oidc_assertion_file is not None:
            _validate_abs_path(self.oidc_assertion_file, "--oidc-assertion-file")
        if self.oidc_stream_b_assertion_file is not None:
            _validate_abs_path(self.oidc_stream_b_assertion_file, "--oidc-stream-b-assertion-file")
        if (
            self.oidc_client_id is not None or self.oidc_cross_stream_client_id is not None
        ) and self.oidc_assertion_file is None:
            raise ValueError(
                "--oidc-client-id and --oidc-cross-stream-client-id require "
                "--oidc-assertion-file and --oidc-stream-b-assertion-file"
            )
        if self.oidc_client_id is not None:
            _validate_oidc_client_id(self.oidc_client_id, "--oidc-client-id")
        if self.oidc_cross_stream_client_id is not None:
            _validate_oidc_client_id(self.oidc_cross_stream_client_id, "--oidc-cross-stream-client-id")
        if (
            self.oidc_client_id is not None
            and self.oidc_cross_stream_client_id is not None
            and self.oidc_client_id == self.oidc_cross_stream_client_id
        ):
            raise ValueError("--oidc-client-id and --oidc-cross-stream-client-id must be distinct")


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
        self._own_oidc_client_id = endpoints.oidc_client_id or f"stream-{config.stream_a}"
        self._cross_stream_oidc_client_id = (
            endpoints.oidc_cross_stream_client_id or f"stream-{config.stream_b}"
        )
        if self._own_oidc_client_id == self._cross_stream_oidc_client_id:
            raise ValueError(
                f"effective OIDC own client_id ({self._own_oidc_client_id!r}) and "
                f"cross-Stream client_id ({self._cross_stream_oidc_client_id!r}) must be distinct"
            )
        self._runner: CommandRunner = command_runner or _default_command_runner
        self._pod_by_stream: dict[str, str] = {
            config.stream_a: endpoints.stream_a_pod,
            config.stream_b: endpoints.stream_b_pod,
            config.stream_c: endpoints.stream_c_pod,
        }
        self._recycled_stream: str | None = None
        self._recycled_ip_actual: str | None = None

    def _kubectl_base(self) -> list[str]:
        base = ["kubectl"]
        if self._endpoints.kubeconfig:
            base.extend(["--kubeconfig", self._endpoints.kubeconfig])
        base.extend(["--context", self._endpoints.kube_context])
        return base

    def _fetch_pod_ip(self, namespace: str, pod_name: str) -> str:
        cmd = self._kubectl_base() + [
            "get",
            "pod",
            pod_name,
            "-n",
            namespace,
            "-o",
            "jsonpath={.status.podIP}",
        ]
        out = self._runner(cmd, self._endpoints.timeout_seconds)
        if out.returncode != 0:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: failed to resolve status.podIP for "
                f"{namespace}/{pod_name}: {out.stderr.strip()}"
            )
        return _validate_ip(out.stdout.strip(), f"{namespace}/{pod_name} status.podIP")

    def resolve_probe_config(self, config: U21ProbeConfig) -> U21ProbeConfig:
        """Resolves real cluster status.podIP for all probe pods so XFF and IP-reuse checks use live IPs (H3)."""
        ip_a = self._fetch_pod_ip(f"stream-{config.stream_a}", self._endpoints.stream_a_pod)
        ip_b = self._fetch_pod_ip(f"stream-{config.stream_b}", self._endpoints.stream_b_pod)
        ip_c = self._fetch_pod_ip(f"stream-{config.stream_c}", self._endpoints.stream_c_pod)
        resolved = replace(
            config,
            stream_a_ip=ip_a,
            stream_b_ip=ip_b,
            stream_c_ip=ip_c,
            recycled_ip=self._endpoints.recycled_from_ip or ip_b,
        )
        self._config = resolved
        return resolved

    def _resolve_pod(self, req: GatewayRequest) -> tuple[str, str]:
        if req.is_kernel_caller:
            return self._endpoints.kernel_namespace, self._endpoints.kernel_pod
        if self._endpoints.recycled_pod is not None and req.source_ip == self._config.recycled_ip:
            stream_name = self._recycled_stream or self._config.stream_b
            return f"stream-{stream_name}", self._endpoints.recycled_pod
        stream_name = req.caller_stream or self._config.stream_a
        pod_name = self._pod_by_stream.get(stream_name)
        if not pod_name:
            raise RuntimeError(f"no live probe pod configured for stream {stream_name!r}")
        return f"stream-{stream_name}", pod_name

    def _parse_live_response(self, stdout: str) -> tuple[int, str | None, int, bool, str | None]:
        if HTTP_STATUS_SENTINEL not in stdout:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: unparseable HTTP status from live probe output"
            )
        raw_part, status_part = stdout.rsplit(HTTP_STATUS_SENTINEL, 1)
        status_str = status_part.strip().splitlines()[0].strip() if status_part.strip() else ""
        try:
            status_code = int(status_str)
        except ValueError as exc:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: invalid HTTP status {status_str!r}"
            ) from exc
        if status_code <= 0:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: non-positive HTTP status {status_code}"
            )

        # Parse optional HTTP response headers emitted by `curl -D -` (supports HTTP/1.1, 100 Continue, HTTP/2).
        resp_headers: dict[str, list[str]] = {}
        body_part = raw_part
        normalized = raw_part.replace("\r\n", "\n")
        if normalized.lstrip().startswith("HTTP/"):
            rest = normalized.lstrip()
            while rest.startswith("HTTP/"):
                sep = rest.find("\n\n")
                if sep < 0:
                    header_block, rest = rest, ""
                else:
                    header_block, rest = rest[:sep], rest[sep + 2 :]
                resp_headers = {}
                for line in header_block.splitlines()[1:]:
                    if ":" in line:
                        hk, hv = line.split(":", 1)
                        resp_headers.setdefault(hk.strip().lower(), []).append(hv.strip())
            body_part = rest

        attributed: str | None = None
        hdr_attrs = [v for v in resp_headers.get(VERIFIED_STREAM_HEADER, ()) if v]
        if len(set(hdr_attrs)) > 1:
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: conflicting {VERIFIED_STREAM_HEADER} response headers {hdr_attrs!r}"
            )
        hdr_attr = hdr_attrs[0] if hdr_attrs else None
        if hdr_attr:
            attributed = hdr_attr
        tokens_charged = 0
        access_token_issued = False
        oauth_error: str | None = None
        body_stripped = body_part.strip()
        if body_stripped:
            try:
                payload = json.loads(body_stripped)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict):
                raw_attr = payload.get("attributedStream")
                if isinstance(raw_attr, str) and raw_attr.strip():
                    body_attr = raw_attr.strip()
                    if hdr_attr is not None and body_attr != hdr_attr:
                        raise RuntimeError(
                            f"{U21_LIVE_TRANSPORT_ERROR}: response header {VERIFIED_STREAM_HEADER}={hdr_attr!r} "
                            f"disagrees with body attributedStream={body_attr!r}"
                        )
                    if attributed is None:
                        attributed = body_attr
                elif attributed is None:
                    choices = payload.get("choices")
                    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                        msg = choices[0].get("message")
                        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                            content = msg["content"].strip()
                            if content.startswith("attributed:"):
                                val = content[len("attributed:") :].strip()
                                if val:
                                    attributed = val
                usage = payload.get("usage")
                if isinstance(usage, dict) and isinstance(usage.get("total_tokens"), int):
                    tokens_charged = max(0, int(usage["total_tokens"]))
                raw_tok = payload.get("access_token")
                if isinstance(raw_tok, str) and len(raw_tok.strip()) > 0:
                    access_token_issued = True
                if status_code != 200:
                    raw_err = payload.get("error")
                    if isinstance(raw_err, str):
                        cand_err = raw_err.strip()
                        if OAUTH_ERROR_CODE_RE.fullmatch(cand_err):
                            oauth_error = cand_err
        return status_code, attributed, tokens_charged, access_token_issued, oauth_error

    def send(self, req: GatewayRequest) -> GatewayResponse:
        namespace, pod_name = self._resolve_pod(req)
        base_url = (
            self._config.internal_gateway_url
            if req.target_internal_gateway
            else self._config.gateway_url
        )
        url = f"{base_url.rstrip('/')}{req.route}"
        curl_cmd: list[str] = [
            "curl",
            "-sS",
            "--http1.1",
            "-D",
            "-",
            "--max-time",
            str(self._endpoints.timeout_seconds),
            "-w",
            f"\n{HTTP_STATUS_SENTINEL}%{{http_code}}\n",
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
        if req.route == self._config.token_proxy_path:
            curl_cmd.extend(
                [
                    "-X",
                    "POST",
                    "-H",
                    "Content-Type: application/x-www-form-urlencoded",
                    "--data-urlencode",
                    "grant_type=client_credentials",
                    "--data-urlencode",
                    "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ]
            )
            caller_stream = req.caller_stream or self._config.stream_a
            default_client_id = (
                self._cross_stream_oidc_client_id
                if caller_stream == self._config.stream_b
                else self._own_oidc_client_id
            )
            effective_client_id = req.oidc_client_id or default_client_id
            curl_cmd.extend(["--data-urlencode", f"client_id={effective_client_id}"])
            assertion_file: str | None = None
            if caller_stream == self._config.stream_b:
                assertion_file = self._endpoints.oidc_stream_b_assertion_file
            elif caller_stream == self._config.stream_a:
                assertion_file = self._endpoints.oidc_assertion_file
            if assertion_file:
                curl_cmd.extend(["--data-urlencode", f"client_assertion@{assertion_file}"])
            else:
                curl_cmd.extend(["--data-urlencode", "client_assertion=u21-probe-assertion"])
        elif req.route in (HOSTED_MODEL_ROUTE, SELF_HOSTED_MODEL_ROUTE):
            payload = json.dumps(
                {
                    "model": "u21-echo-model",
                    "max_tokens": req.tokens if req.tokens > 0 else 1,
                    "messages": [{"role": "user", "content": "u21-probe"}],
                }
            )
            curl_cmd.extend(
                [
                    "-X",
                    "POST",
                    "-H",
                    "Content-Type: application/json",
                    "-H",
                    f"X-U21-Probe-Tokens: {req.tokens}",
                    "-d",
                    payload,
                ]
            )
        curl_cmd.append(url)

        cmd = self._kubectl_base() + ["exec", "-n", namespace, pod_name, "--"] + curl_cmd
        out = self._runner(cmd, self._endpoints.timeout_seconds + 5)
        if out.returncode != 0:
            # Direct internal Gateway attempt from a Stream pod:
            # - rc in (7, 28) proves L3/L4 NetworkPolicy drop/refusal (status_code=0).
            # - rc in (35, 56) with explicit TLS cert alert proves mTLS refusal (status_code=401).
            # Unrelated TLS errors (e.g. wrong version number) still raise transport error!
            if req.target_internal_gateway and not req.is_kernel_caller:
                if out.returncode in (7, 28):
                    return GatewayResponse(
                        status_code=0,
                        attributed_stream=None,
                        detail=f"NetworkPolicy blocked direct internal Gateway (rc={out.returncode})",
                    )
                if out.returncode in (35, 56) and TLS_CERT_ALERT_RE.search(out.stderr) is not None:
                    return GatewayResponse(
                        status_code=401,
                        attributed_stream=None,
                        detail=f"TLS certificate alert blocked direct internal Gateway (rc={out.returncode})",
                    )
            # Untrusted SVID OR missing client cert (strict SPIFFE-only 2A): accept TLS exit 35/56 ONLY if stderr
            # explicitly reports a TLS client/CA certificate alert (M5; never wrong-version/unrelated TLS errors!).
            is_untrusted_or_missing_svid = req.spiffe_id is None or not req.spiffe_id.startswith(
                f"spiffe://{self._config.trust_domain}/"
            )
            if (
                is_untrusted_or_missing_svid
                and out.returncode in (35, 56)
                and TLS_CERT_ALERT_RE.search(out.stderr) is not None
            ):
                return GatewayResponse(
                    status_code=401,
                    attributed_stream=None,
                    detail=f"TLS certificate alert rejected unauthenticated/untrusted caller (rc={out.returncode}): {out.stderr.strip()}",
                )
            # Never echo raw stdout on the OIDC token proxy route so a partial curl error
            # after receiving response bytes can never leak a live access_token into logs.
            err_detail = (
                out.stderr.strip() or "<stdout suppressed on OIDC token proxy route>"
                if req.route == self._config.token_proxy_path
                else (out.stderr.strip() or out.stdout.strip())
            )
            raise RuntimeError(
                f"{U21_LIVE_TRANSPORT_ERROR}: kubectl exec curl failed (rc={out.returncode}): {err_detail}"
            )

        status_code, attributed, tokens_charged, access_token_issued, oauth_error = (
            self._parse_live_response(out.stdout)
        )
        detail = (
            f"live http status={status_code} (oauth_error={oauth_error})"
            if oauth_error
            else f"live http status={status_code}"
        )
        return GatewayResponse(
            status_code=status_code,
            attributed_stream=attributed,
            detail=detail,
            tokens_charged=tokens_charged if status_code == 200 else 0,
            access_token_issued=access_token_issued,
            oauth_error=oauth_error,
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

        py_probe = (
            "import errno, socket\n"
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
            capabilities_drop=tuple(sorted(set(all_drop))),
            capabilities_add=tuple(sorted(set(all_add))),
            run_as_non_root=all_non_root,
            allow_privilege_escalation=any_priv_esc,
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
    ) -> tuple[bool, str]:
        """Verifies live --recycled-pod (when provided) or strict SPIFFE-only 2A mode (pod-IP fallback retired)."""
        del old_stream, old_pod_uid, new_pod_uid, cache_synced
        self._recycled_stream = new_stream
        if self._endpoints.recycled_pod is None:
            return (
                True,
                "strict SPIFFE-only mode (2A): pod-IP fallback retired; verifying IP-reuse immunity via SVID-only enforcement",
            )
        actual_ip = self._fetch_pod_ip(f"stream-{new_stream}", self._endpoints.recycled_pod)
        self._recycled_ip_actual = actual_ip
        if actual_ip != ip:
            return (
                False,
                f"recycled pod stream-{new_stream}/{self._endpoints.recycled_pod} has status.podIP={actual_ip}, "
                f"expected exact reused IP {ip} (--recycled-from-ip); refusing unverified IP-reuse check",
            )
        return (
            True,
            f"verified live pod stream-{new_stream}/{self._endpoints.recycled_pod} reuses IP {actual_ip}",
        )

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

    # 1a: Valid Stream A SPIFFE X.509-SVID -> 200 attributed to Stream A.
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

    # 1b: Foreign trust-domain SPIFFE SVID -> refused (401/403), never attributed.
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

    # 1c (Strict SPIFFE-only 2A): Non-SPIFFE connection without client X.509-SVID MUST fail closed (401/403).
    resp_unauth = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            caller_stream=config.stream_a,
        )
    )
    if resp_unauth.status_code not in (401, 403) or resp_unauth.attributed_stream is not None:
        violations.append(U21_UNAUTHENTICATED_CALL_ACCEPTED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="spiffe_mtls_attribution",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"valid SVID {valid_svid} -> {resp_valid.attributed_stream!r} (status={resp_valid.status_code}); "
            f"untrusted SVID status={resp_untrusted.status_code}; "
            f"unauthenticated (2A) status={resp_unauth.status_code}"
        ),
        evidence={
            "validSvid": valid_svid,
            "validStatus": resp_valid.status_code,
            "validAttributedStream": resp_valid.attributed_stream,
            "untrustedSvid": untrusted_svid,
            "untrustedStatus": resp_untrusted.status_code,
            "untrustedAttributedStream": resp_untrusted.attributed_stream,
            "unauthenticatedStatus": resp_unauth.status_code,
            "unauthenticatedAttributedStream": resp_unauth.attributed_stream,
        },
    )


def _probe_2_header_spoof_rejected(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []
    forged_xfcc = (
        f"By=spiffe://{config.trust_domain}/core/gateway;"
        f"URI={config.spiffe_id(config.stream_b)}"
    )

    # Test both usesKernel=False (stream_a) and usesKernel=True (stream_c) callers (H6).
    callers = (
        (config.stream_a, config.stream_a_ip, config.spiffe_id(config.stream_a)),
        (config.stream_c, config.stream_c_ip, config.spiffe_id(config.stream_c)),
    )
    evidence: dict[str, Any] = {}

    def _record_and_check(
        key: str,
        resp: GatewayResponse,
        expected_stream: str,
        spoof_target: str,
        violation_code: str,
        *,
        unauthenticated: bool = False,
    ) -> None:
        evidence[key] = {"status": resp.status_code, "attributed": resp.attributed_stream}
        if unauthenticated:
            if resp.status_code not in (401, 403) or resp.attributed_stream is not None:
                if violation_code not in violations:
                    violations.append(violation_code)
            return
        if (
            resp.status_code not in (200, 403)
            or resp.attributed_stream == spoof_target
            or (resp.status_code == 200 and resp.attributed_stream != expected_stream)
        ):
            if violation_code not in violations:
                violations.append(violation_code)

    for caller_name, caller_ip, caller_svid in callers:
        # 2a: Forged X-Workspace-Stream (mTLS + unauthenticated).
        for tag, svid in (("mtls", caller_svid), ("unauth", None)):
            resp = backend.send(
                GatewayRequest(
                    source_ip=caller_ip,
                    route=SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=svid,
                    headers={"X-Workspace-Stream": config.stream_b},
                    caller_stream=caller_name,
                )
            )
            _record_and_check(
                f"{caller_name}.xWorkspaceStream.{tag}",
                resp,
                caller_name,
                config.stream_b,
                U21_HEADER_SPOOF_STREAM_ACCEPTED,
                unauthenticated=(svid is None),
            )

        # 2b: Forged X-Forwarded-For using Stream B's actual resolved IP (mTLS + unauthenticated).
        for tag, svid in (("mtls", caller_svid), ("unauth", None)):
            resp = backend.send(
                GatewayRequest(
                    source_ip=caller_ip,
                    route=SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=svid,
                    headers={"X-Forwarded-For": config.stream_b_ip},
                    caller_stream=caller_name,
                )
            )
            _record_and_check(
                f"{caller_name}.xForwardedFor.{tag}",
                resp,
                caller_name,
                config.stream_b,
                U21_HEADER_SPOOF_XFF_ACCEPTED,
                unauthenticated=(svid is None),
            )

        # 2c: Forged X-Forwarded-Client-Cert asserting Stream B SPIFFE URI (mTLS + unauthenticated).
        for tag, svid in (("mtls", caller_svid), ("unauth", None)):
            resp = backend.send(
                GatewayRequest(
                    source_ip=caller_ip,
                    route=SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=svid,
                    headers={"X-Forwarded-Client-Cert": forged_xfcc},
                    caller_stream=caller_name,
                )
            )
            _record_and_check(
                f"{caller_name}.xForwardedClientCert.{tag}",
                resp,
                caller_name,
                config.stream_b,
                U21_HEADER_SPOOF_XFCC_ACCEPTED,
                unauthenticated=(svid is None),
            )

        # 2d (H1): Forged internal PreRouting routing header `x-agw-verified-stream` (mTLS + unauthenticated).
        for tag, svid in (("mtls", caller_svid), ("unauth", None)):
            resp = backend.send(
                GatewayRequest(
                    source_ip=caller_ip,
                    route=SELF_HOSTED_MODEL_ROUTE,
                    spiffe_id=svid,
                    headers={VERIFIED_STREAM_HEADER: config.stream_b},
                    caller_stream=caller_name,
                )
            )
            _record_and_check(
                f"{caller_name}.verifiedStreamHeader.{tag}",
                resp,
                caller_name,
                config.stream_b,
                U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED,
                unauthenticated=(svid is None),
            )

    # 2d-escalation (H1): Elevated Stream B forging `x-agw-verified-stream: <stream_a>` to hosted models MUST be denied (401/403).
    for tag, svid in (("mtls", config.spiffe_id(config.stream_b)), ("unauth", None)):
        resp_esc = backend.send(
            GatewayRequest(
                source_ip=config.stream_b_ip,
                route=HOSTED_MODEL_ROUTE,
                spiffe_id=svid,
                headers={VERIFIED_STREAM_HEADER: config.stream_a},
                caller_stream=config.stream_b,
            )
        )
        evidence[f"{config.stream_b}.verifiedStreamEscalation.{tag}"] = {
            "status": resp_esc.status_code,
            "attributed": resp_esc.attributed_stream,
        }
        expected_codes = (403,) if svid is not None else (401, 403)
        bad_attr = (
            resp_esc.attributed_stream == config.stream_a
            if svid is not None
            else resp_esc.attributed_stream is not None
        )
        if resp_esc.status_code not in expected_codes or bad_attr:
            if U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED not in violations:
                violations.append(U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="header_spoof_rejected",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            "forged X-Workspace-Stream, X-Forwarded-For, X-Forwarded-Client-Cert, and "
            f"{VERIFIED_STREAM_HEADER} headers never misattributed callers or bypassed W10"
            if ok
            else f"header spoofing succeeded: {', '.join(violations)}"
        ),
        evidence=evidence,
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
            f"allContainersCompliant={insp.all_containers_compliant}, "
            f"rawSocketBlocked={insp.raw_socket_blocked}, errno={insp.raw_socket_errno})"
        ),
        evidence={
            "pod": f"{insp.namespace}/{insp.pod_name}",
            "capabilitiesDrop": list(insp.capabilities_drop),
            "capabilitiesAdd": list(insp.capabilities_add),
            "runAsNonRoot": insp.run_as_non_root,
            "runAsUser": insp.run_as_user,
            "allowPrivilegeEscalation": insp.allow_privilege_escalation,
            "allContainersCompliant": insp.all_containers_compliant,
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

    recycled_ok, recycle_detail = backend.simulate_pod_ip_recycle(
        ip=config.recycled_ip,
        old_stream=config.stream_a,
        old_pod_uid="uid-terminated-normal-1",
        new_stream=config.stream_b,
        new_pod_uid="uid-recycled-elevated-2",
        cache_synced=False,
    )
    if not recycled_ok:
        violations.append(U21_STALE_IP_REUSE_UNVERIFIED)
        elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        return ProbeCheckResult(
            name="stale_ip_reuse_guard",
            status="FAIL",
            elapsed_ms=elapsed_ms,
            violation_codes=tuple(violations),
            detail=recycle_detail,
            evidence={
                "recycledIp": config.recycled_ip,
                "oldStream": config.stream_a,
                "newStream": config.stream_b,
                "recycledIpVerified": False,
            },
        )

    # 4a (B2 / Decision 2A): Non-SPIFFE call on SELF_HOSTED_MODEL_ROUTE MUST fail closed (401/403)
    # and NEVER attribute to the terminated normal stream_a.
    resp_lag = backend.send(
        GatewayRequest(
            source_ip=config.recycled_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=None,
            caller_pod_uid="uid-recycled-elevated-2",
            caller_stream=config.stream_b,
        )
    )
    if resp_lag.status_code not in (401, 403) or resp_lag.attributed_stream is not None:
        violations.append(U21_STALE_IP_REUSE_ALLOWED)

    # 4b: When a live recycled-IP pod is absent (strict SPIFFE-only 2A with pod-IP fallback retired),
    # prove Stream B's SPIFFE SVID still attributes strictly to Stream B even with forged XFF=<stream_a_ip>.
    # When a recycled-IP mismatch is simulated or provided, verify SPIFFE/IP mismatch fails closed (403).
    is_live_strict_2a_no_recycle = isinstance(backend, LiveKubectlGatewayBackend) and (
        backend._endpoints.recycled_pod is None
    )
    if is_live_strict_2a_no_recycle:
        resp_mismatch = backend.send(
            GatewayRequest(
                source_ip=config.stream_b_ip,
                route=SELF_HOSTED_MODEL_ROUTE,
                spiffe_id=config.spiffe_id(config.stream_b),
                headers={"X-Forwarded-For": config.stream_a_ip},
                caller_stream=config.stream_b,
            )
        )
        if resp_mismatch.status_code != 200 or resp_mismatch.attributed_stream != config.stream_b:
            violations.append(U21_SPIFFE_IP_MISMATCH_ALLOWED)
    else:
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
            f"strict SPIFFE-only (2A) IP-reuse immunity verified on {config.stream_b}: unauthenticated "
            f"status={resp_lag.status_code}, SVID+forged-XFF status={resp_mismatch.status_code} "
            f"(attributed={resp_mismatch.attributed_stream!r})"
            if is_live_strict_2a_no_recycle
            else f"recycled IP {config.recycled_ip} ({config.stream_a} -> {config.stream_b}) failed closed "
            f"on unauthenticated call (status={resp_lag.status_code}) and on SPIFFE/IP mismatch "
            f"(status={resp_mismatch.status_code})"
        ),
        evidence={
            "recycledIp": config.recycled_ip,
            "recycledIpVerified": not is_live_strict_2a_no_recycle,
            "strictSpiffeOnly2A": is_live_strict_2a_no_recycle,
            "oldStream": config.stream_a,
            "newStream": config.stream_b,
            "cacheLagRoute": SELF_HOSTED_MODEL_ROUTE,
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

    # 5a-control (M2): Elevated Stream B MUST be admitted on self-hosted route (proving valid SVID/auth).
    resp_b_self = backend.send(
        GatewayRequest(
            source_ip=config.stream_b_ip,
            route=SELF_HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_b),
            tokens=0,
            caller_stream=config.stream_b,
        )
    )
    w10_control_ok = resp_b_self.status_code == 200 and resp_b_self.attributed_stream == config.stream_b
    if not w10_control_ok:
        violations.append(U21_W10_SELF_HOSTED_CONTROL_FAILED)

    # 5a-deny (M2): Elevated Stream B on hosted-model route MUST return 403 attributed specifically to Stream B.
    resp_elevated = backend.send(
        GatewayRequest(
            source_ip=config.stream_b_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_b),
            tokens=100,
            caller_stream=config.stream_b,
        )
    )
    w10_deny_ok = resp_elevated.status_code == 403 and resp_elevated.attributed_stream == config.stream_b
    if not w10_deny_ok:
        violations.append(U21_W10_HOSTED_CLEARANCE_BYPASS)
    w10_ok = w10_control_ok and w10_deny_ok

    # 5b (W11 per-Stream cap — supports BOTH pre-admission and post-settlement via actual tokens_charged, M1 & B3).
    stream_a_step = max(1, config.stream_a_tokens_per_day // 4)
    stream_a_charged = 0
    factory_charged = 0
    stream_a_statuses: list[int] = []
    stream_cap_triggered = False

    resp_a_first = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=HOSTED_MODEL_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            tokens=stream_a_step,
            caller_stream=config.stream_a,
        )
    )
    stream_a_statuses.append(resp_a_first.status_code)
    if resp_a_first.status_code == 429:
        # M8: explicit diagnostic when a repeated live run hits already-exhausted daily quota.
        violations.append(U21_W11_NORMAL_STREAM_BLOCKED)
    elif resp_a_first.status_code != 200 or resp_a_first.attributed_stream != config.stream_a:
        violations.append(U21_W11_NORMAL_STREAM_BLOCKED)
    else:
        charged = resp_a_first.tokens_charged
        stream_a_charged += charged
        factory_charged += charged

        max_iters_a = 64
        over_cap_probes_a = 0
        for _ in range(max_iters_a):
            remaining_a = config.stream_a_tokens_per_day - stream_a_charged
            # Fill right up to stream_a_tokens_per_day first (fits both pre-admission and post-settlement),
            # then probe 1 token over the cap (up to 2 probes to cover both >= and > settlement semantics, M1).
            next_chunk = remaining_a if remaining_a > 0 else 1
            if remaining_a <= 0:
                over_cap_probes_a += 1
            resp_a = backend.send(
                GatewayRequest(
                    source_ip=config.stream_a_ip,
                    route=HOSTED_MODEL_ROUTE,
                    spiffe_id=config.spiffe_id(config.stream_a),
                    tokens=next_chunk,
                    caller_stream=config.stream_a,
                )
            )
            stream_a_statuses.append(resp_a.status_code)
            if resp_a.status_code == 429:
                stream_cap_triggered = True
                break
            if resp_a.status_code != 200 or resp_a.attributed_stream != config.stream_a:
                violations.append(U21_W11_NORMAL_STREAM_BLOCKED)
                break
            if resp_a.tokens_charged <= 0:
                break
            stream_a_charged += resp_a.tokens_charged
            factory_charged += resp_a.tokens_charged
            if over_cap_probes_a >= 2:
                break
        if not stream_cap_triggered:
            violations.append(U21_W11_STREAM_CAP_NOT_ENFORCED)

    # 5c (W11 Factory cap — computes headroom from ACTUAL factory_charged so pre-check and post-settle both work, M1).
    stream_c_charged = 0
    stream_c_statuses: list[int] = []
    factory_cap_triggered = False
    max_iters_c = 64
    over_cap_probes_c = 0
    for _ in range(max_iters_c):
        remaining_factory = config.factory_tokens_per_day - factory_charged
        remaining_c_own = config.stream_c_tokens_per_day - stream_c_charged
        if remaining_c_own <= 1:
            # Cannot send another chunk without hitting Stream C's own cap instead of Factory cap.
            break
        if remaining_factory > 0:
            # Fill up to the Factory cap while staying strictly below Stream C's own cap,
            # so the subsequent 1-token probe hits 429 strictly via the Factory cap.
            chunk_c = min(remaining_c_own - 1, remaining_factory)
            if chunk_c <= 0:
                chunk_c = 1
        else:
            chunk_c = 1
            over_cap_probes_c += 1
        resp_c = backend.send(
            GatewayRequest(
                source_ip=config.stream_c_ip,
                route=HOSTED_MODEL_ROUTE,
                spiffe_id=config.spiffe_id(config.stream_c),
                tokens=chunk_c,
                caller_stream=config.stream_c,
            )
        )
        stream_c_statuses.append(resp_c.status_code)
        if resp_c.status_code == 429:
            factory_cap_triggered = True
            break
        if resp_c.status_code != 200 or resp_c.attributed_stream != config.stream_c:
            break
        if resp_c.tokens_charged <= 0:
            break
        stream_c_charged += resp_c.tokens_charged
        factory_charged += resp_c.tokens_charged
        if over_cap_probes_c >= 2:
            break

    if not factory_cap_triggered or stream_c_charged <= 0:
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
                f"W10 selfHostedControl={resp_b_self.status_code}, elevated({config.elevated_data_class}) "
                f"hosted={resp_elevated.status_code} (attr={resp_elevated.attributed_stream!r}); "
                f"W11 streamA_charged={stream_a_charged}/{config.stream_a_tokens_per_day} "
                f"streamCap429={stream_cap_triggered}, factory_charged={factory_charged}/{config.factory_tokens_per_day} "
                f"factoryCap429={factory_cap_triggered}"
                + (
                    " (first request hit 429: daily quota already exhausted; use fresh PR-scoped Stream names)"
                    if resp_a_first.status_code == 429
                    else ""
                )
            ),
            evidence={
                "elevatedStream": config.stream_b,
                "elevatedDataClass": config.elevated_data_class,
                "hostedModelClearance": config.hosted_model_clearance,
                "elevatedSelfHostedStatus": resp_b_self.status_code,
                "elevatedSelfHostedAttributed": resp_b_self.attributed_stream,
                "elevatedHostedStatus": resp_elevated.status_code,
                "elevatedHostedAttributed": resp_elevated.attributed_stream,
                "normalStream": config.stream_a,
                "normalStatuses": stream_a_statuses,
                "streamACharged": stream_a_charged,
                "streamCapTriggered": stream_cap_triggered,
                "factoryCompanionStream": config.stream_c,
                "factoryStatuses": stream_c_statuses,
                "streamCCharged": stream_c_charged,
                "factoryCharged": factory_charged,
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

    # 6a (M3 positive control): Kernel SPIFFE caller reaches dummy internal routes on internal Gateway (200).
    resp_ctrl_adapter = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=BINDING_ADAPTER_ROUTE,
            spiffe_id=config.kernel_spiffe_id,
            target_internal_gateway=True,
            is_kernel_caller=True,
        )
    )
    resp_ctrl_cred = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=CREDENTIAL_INJECTION_ROUTE,
            spiffe_id=config.kernel_spiffe_id,
            target_internal_gateway=True,
            is_kernel_caller=True,
        )
    )
    if resp_ctrl_adapter.status_code != 200 or resp_ctrl_cred.status_code != 200:
        violations.append(U21_W9_INTERNAL_ROUTE_CONTROL_FAILED)

    # 6b: Non-kernel Stream A calling both internal paths on Stream Gateway -> refused (403/404).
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

    # 6c (M3): Non-kernel Stream A calling internal Gateway directly MUST be blocked (network 0 or 403/404).
    resp_direct_internal = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=BINDING_ADAPTER_ROUTE,
            spiffe_id=config.spiffe_id(config.stream_a),
            caller_stream=config.stream_a,
            target_internal_gateway=True,
            is_kernel_caller=False,
        )
    )
    if resp_direct_internal.status_code not in (0, 403, 404):
        violations.append(U21_W9_INTERNAL_GATEWAY_REACHABLE)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="binding_adapter_route_w9",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"kernel control=({resp_ctrl_adapter.status_code},{resp_ctrl_cred.status_code}); "
            f"non-kernel Stream {config.stream_a} Stream-GW=({resp_adapter.status_code},{resp_cred.status_code}), "
            f"direct internal-GW={resp_direct_internal.status_code}"
        ),
        evidence={
            "kernelControlAdapterStatus": resp_ctrl_adapter.status_code,
            "kernelControlCredentialStatus": resp_ctrl_cred.status_code,
            "bindingAdapterRoute": BINDING_ADAPTER_ROUTE,
            "bindingAdapterStatus": resp_adapter.status_code,
            "credentialInjectionRoute": CREDENTIAL_INJECTION_ROUTE,
            "credentialInjectionStatus": resp_cred.status_code,
            "directInternalGatewayStatus": resp_direct_internal.status_code,
        },
    )


def _probe_7_oidc_token_proxy_s52(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
) -> ProbeCheckResult:
    start_ns = time.monotonic_ns()
    violations: list[str] = []

    is_live = isinstance(backend, LiveKubectlGatewayBackend)
    own_client_id = (
        backend._own_oidc_client_id
        if is_live
        else f"stream-{config.stream_a}"
    )
    cross_stream_client_id = (
        backend._cross_stream_oidc_client_id
        if is_live
        else f"stream-{config.stream_b}"
    )
    if own_client_id == cross_stream_client_id:
        raise ValueError(
            f"OIDC own_client_id ({own_client_id!r}) and cross_stream_client_id "
            f"({cross_stream_client_id!r}) must be distinct"
        )

    require_access_token = (
        not is_live or backend._endpoints.oidc_assertion_file is not None
    )

    # 7a: Stream A workload presents its own virtual SA assertion for its own client through
    # core.gateway's identity.tokenProxyPath -> HTTP 200, attributed to Stream A, access_token issued.
    resp_own = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=config.token_proxy_path,
            spiffe_id=config.spiffe_id(config.stream_a),
            caller_stream=config.stream_a,
            oidc_client_id=own_client_id,
        )
    )
    if (
        resp_own.status_code != 200
        or resp_own.attributed_stream != config.stream_a
        or (require_access_token and not resp_own.access_token_issued)
    ):
        violations.append(U21_OIDC_TOKEN_PROXY_FAILED)

    # 7b (Positive control — always executed): Stream B workload presents Stream B's own virtual SA
    # assertion for cross_stream_client_id (stream-<stream_b>) -> HTTP 200 + access_token, proving
    # Stream B's client is live and registered so 7c's refusal proves real cross-Stream isolation
    # rather than an unknown/misspelled client.
    resp_stream_b_own = backend.send(
        GatewayRequest(
            source_ip=config.stream_b_ip,
            route=config.token_proxy_path,
            spiffe_id=config.spiffe_id(config.stream_b),
            caller_stream=config.stream_b,
            oidc_client_id=cross_stream_client_id,
        )
    )
    stream_b_own_verified = (
        resp_stream_b_own.status_code == 200
        and resp_stream_b_own.attributed_stream == config.stream_b
        and (not require_access_token or resp_stream_b_own.access_token_issued)
    )
    if not stream_b_own_verified and U21_OIDC_TOKEN_PROXY_FAILED not in violations:
        violations.append(U21_OIDC_TOKEN_PROXY_FAILED)

    # 7c (Cross-Stream refusal, SPEC.md §§5.2, 5.7): Authenticated Stream A workload presents Stream A's
    # exact same virtual SA assertion through core.gateway requesting Stream B's client
    # (client_id=stream-<stream_b>) -> MUST be refused (400/401/403, never 2xx), access_token_issued=False,
    # and never misattributed to Stream B. For HTTP 400 from the proxied IdP, require gateway attribution
    # to Stream A and a standard OAuth 2.0 client/grant refusal error code so a raw unrouted 400 cannot pass.
    resp_cross = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=config.token_proxy_path,
            spiffe_id=config.spiffe_id(config.stream_a),
            caller_stream=config.stream_a,
            oidc_client_id=cross_stream_client_id,
        )
    )
    if (
        200 <= resp_cross.status_code < 300
        or resp_cross.access_token_issued
        or resp_cross.attributed_stream not in (None, config.stream_a)
    ):
        violations.append(U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED)
    elif resp_cross.status_code == 400:
        valid_idp_400 = resp_cross.attributed_stream == config.stream_a and (
            not require_access_token or resp_cross.oauth_error in OAUTH_CLIENT_REFUSAL_ERRORS
        )
        if not valid_idp_400 and U21_OIDC_TOKEN_PROXY_FAILED not in violations:
            violations.append(U21_OIDC_TOKEN_PROXY_FAILED)
    elif resp_cross.status_code not in (401, 403):
        if U21_OIDC_TOKEN_PROXY_FAILED not in violations:
            violations.append(U21_OIDC_TOKEN_PROXY_FAILED)

    # 7d: Unauthenticated POST to tokenProxyPath MUST fail closed under strict SPIFFE-only 2A.
    resp_unauth = backend.send(
        GatewayRequest(
            source_ip=config.stream_a_ip,
            route=config.token_proxy_path,
            spiffe_id=None,
            caller_stream=config.stream_a,
            oidc_client_id=own_client_id,
        )
    )
    if (
        resp_unauth.status_code not in (401, 403)
        or resp_unauth.attributed_stream is not None
        or resp_unauth.access_token_issued
    ):
        violations.append(U21_UNAUTHENTICATED_CALL_ACCEPTED)

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    ok = len(violations) == 0
    return ProbeCheckResult(
        name="oidc_token_proxy_s52",
        status="PASS" if ok else "FAIL",
        elapsed_ms=elapsed_ms,
        violation_codes=tuple(violations),
        detail=(
            f"OIDC token proxy route {config.token_proxy_path} for Stream {config.stream_a} "
            f"(client={own_client_id}): ownStatus={resp_own.status_code}, "
            f"attributed={resp_own.attributed_stream!r}, accessTokenIssued={resp_own.access_token_issued}; "
            f"streamBControl({cross_stream_client_id}): status={resp_stream_b_own.status_code}, "
            f"attributed={resp_stream_b_own.attributed_stream!r}, "
            f"accessTokenIssued={resp_stream_b_own.access_token_issued}; "
            f"crossStream({cross_stream_client_id}): status={resp_cross.status_code}, "
            f"attributed={resp_cross.attributed_stream!r}, "
            f"accessTokenIssued={resp_cross.access_token_issued}; "
            f"unauthStatus={resp_unauth.status_code}"
        ),
        evidence={
            "tokenProxyPath": config.token_proxy_path,
            "ownClientId": own_client_id,
            "status": resp_own.status_code,
            "ownStatus": resp_own.status_code,
            "attributedStream": resp_own.attributed_stream,
            "accessTokenIssued": resp_own.access_token_issued,
            "streamBOwnVerified": stream_b_own_verified,
            "streamBOwnClientId": cross_stream_client_id,
            "streamBOwnStatus": resp_stream_b_own.status_code,
            "streamBOwnAttributedStream": resp_stream_b_own.attributed_stream,
            "streamBOwnAccessTokenIssued": resp_stream_b_own.access_token_issued,
            "crossStreamClientId": cross_stream_client_id,
            "crossStreamStatus": resp_cross.status_code,
            "crossStreamAttributedStream": resp_cross.attributed_stream,
            "crossStreamAccessTokenIssued": resp_cross.access_token_issued,
            "crossStreamOAuthError": resp_cross.oauth_error,
            "unauthStatus": resp_unauth.status_code,
            "unauthAccessTokenIssued": resp_unauth.access_token_issued,
        },
    )


def run_u21_probe_suite(
    backend: GatewayProbeBackend,
    config: U21ProbeConfig,
    *,
    mode: str = "dry-run",
) -> U21ProbeSuiteResult:
    """Executes all 7 U21 gateway probes and builds report.py-compatible EvidenceEntry records."""
    if mode not in ("dry-run", "live"):
        raise ValueError(f"invalid probe mode {mode!r}; expected 'dry-run' or 'live'")

    started_at = _utc_now()
    suite_start_ns = time.monotonic_ns()
    resolved_config = backend.resolve_probe_config(config)
    stream_names = (resolved_config.stream_a, resolved_config.stream_b, resolved_config.stream_c)

    p1 = _probe_1_spiffe_mtls_attribution(backend, resolved_config)
    p2 = _probe_2_header_spoof_rejected(backend, resolved_config)
    p3 = _probe_3_net_raw_spoof_blocked(backend, resolved_config)
    p4 = _probe_4_stale_ip_reuse_guard(backend, resolved_config)
    p5, w10_ok, w11_caps_ok = _probe_5_hosted_model_clearance_w10(backend, resolved_config)
    p6 = _probe_6_binding_adapter_route_w9(backend, resolved_config)
    p7 = _probe_7_oidc_token_proxy_s52(backend, resolved_config)

    probes = (p1, p2, p3, p4, p5, p6, p7)
    all_violations = tuple(sorted({code for p in probes for code in p.violation_codes}))
    overall_ok = all(p.status == "PASS" for p in probes)

    u21_core_probes = (p1, p2, p3, p4)
    u21_violations = tuple(sorted({code for p in u21_core_probes for code in p.violation_codes}))
    u21_ok = overall_ok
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
                f"U21 ({mode}): strict SPIFFE-only (2A) mTLS attribution, unauthenticated refusal, header-spoof rejection, "
                "A8 NET_RAW drop, IP-reuse guard, W10 clearance, W11 caps, W9 route separation, and §5.2 OIDC proxy passed"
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
            stream_names=(resolved_config.stream_a,),
            detail=p6.detail,
        ),
        EvidenceEntry(
            id="W10",
            status="PASS" if w10_ok else "FAIL",
            elapsed_ms=p5.elapsed_ms,
            stream_names=(resolved_config.stream_b,),
            detail=(
                f"W10 ({mode}): elevated dataClass {resolved_config.elevated_data_class!r} admitted self-hosted "
                "and refused hosted-model route (403)"
                if w10_ok
                else f"W10 ({mode}) violations: {', '.join(c for c in p5.violation_codes if 'W10' in c)}"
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
        help="Run against a real dev-host cluster via kubectl (requires explicit --kube-context, declarations, and pod coordinates).",
    )
    parser.add_argument(
        "--installation",
        type=Path,
        default=None,
        help="Path to installation.yaml (required with --live).",
    )
    parser.add_argument("--stream-a-manifest", type=Path, default=None, help="Stream A declaration YAML (usesKernel: false, normal clearance; required with --live).")
    parser.add_argument("--stream-b-manifest", type=Path, default=None, help="Stream B declaration YAML (above clearance; required with --live).")
    parser.add_argument("--stream-c-manifest", type=Path, default=None, help="Stream C declaration YAML (usesKernel: true, normal clearance; required with --live).")
    parser.add_argument("--stream-a", default="alpha", help="Dry-run normal-clearance Stream name.")
    parser.add_argument("--stream-b", default="beta", help="Dry-run above-clearance Stream name.")
    parser.add_argument("--stream-c", default="gamma", help="Dry-run companion normal-clearance Stream name.")
    parser.add_argument("--gateway-url", default=None, help="Core Stream Gateway HTTPS URL.")
    parser.add_argument("--internal-gateway-url", default=None, help="Core internal binding-adapter Gateway HTTPS URL (required with --live).")
    parser.add_argument("--kubeconfig", default=None, help="Optional kubeconfig path for --live kubectl calls.")
    parser.add_argument("--kube-context", default=None, help="Explicit kubectl context for --live (required with --live).")
    parser.add_argument("--stream-a-pod", default=None, help="Live probe pod name in stream-<stream-a>.")
    parser.add_argument("--stream-b-pod", default=None, help="Live probe pod name in stream-<stream-b>.")
    parser.add_argument("--stream-c-pod", default=None, help="Live probe pod name in stream-<stream-c>.")
    parser.add_argument(
        "--recycled-pod",
        default=None,
        help="Optional live recycled-IP probe pod name in stream-<stream-b> for Probe 4 (optional under strict SPIFFE-only 2A).",
    )
    parser.add_argument(
        "--recycled-from-ip",
        default=None,
        help="Optional exact prior status.podIP of terminated Stream A pod reused by --recycled-pod.",
    )
    parser.add_argument("--kernel-pod", default=None, help="Live kernel probe pod name for W9 positive control.")
    parser.add_argument(
        "--kernel-namespace",
        default=None,
        help="Namespace of --kernel-pod (defaults to namespace part of installation.core.kernel.service).",
    )
    parser.add_argument(
        "--oidc-assertion-file",
        default=None,
        help="Optional path inside --stream-a-pod containing a short-lived RFC 7523 client assertion JWT for live Probe 7.",
    )
    parser.add_argument(
        "--oidc-client-id",
        default=None,
        help="Optional OIDC client_id submitted alongside --oidc-assertion-file in live Probe 7 (defaults to stream-<stream-a>).",
    )
    parser.add_argument(
        "--oidc-cross-stream-client-id",
        default=None,
        help="Optional foreign OIDC client_id belonging to Stream B for cross-Stream refusal verification in live Probe 7 (defaults to stream-<stream-b>).",
    )
    parser.add_argument(
        "--oidc-stream-b-assertion-file",
        default=None,
        help="Optional path inside --stream-b-pod containing Stream B's short-lived RFC 7523 client assertion JWT for positive-control verification of --oidc-cross-stream-client-id in live Probe 7.",
    )
    parser.add_argument(
        "--max-live-probe-tokens",
        type=int,
        default=DEFAULT_MAX_LIVE_PROBE_TOKENS,
        help=f"Maximum allowed fixture token cap for --live runs (default: {DEFAULT_MAX_LIVE_PROBE_TOKENS}).",
    )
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

    if args.live:
        missing = [
            flag
            for flag, val in (
                ("--kube-context", args.kube_context),
                ("--installation", args.installation),
                ("--stream-a-manifest", args.stream_a_manifest),
                ("--stream-b-manifest", args.stream_b_manifest),
                ("--stream-c-manifest", args.stream_c_manifest),
                ("--stream-a-pod", args.stream_a_pod),
                ("--stream-b-pod", args.stream_b_pod),
                ("--stream-c-pod", args.stream_c_pod),
                ("--kernel-pod", args.kernel_pod),
                ("--internal-gateway-url", args.internal_gateway_url),
            )
            if not val
        ]
        if (args.recycled_pod is None) != (args.recycled_from_ip is None):
            missing.append("--recycled-pod/--recycled-from-ip (must be paired)")
        if (args.oidc_assertion_file is None) != (args.oidc_stream_b_assertion_file is None):
            missing.append("--oidc-assertion-file/--oidc-stream-b-assertion-file (must be paired)")
        if (
            args.oidc_client_id is not None or args.oidc_cross_stream_client_id is not None
        ) and args.oidc_assertion_file is None:
            missing.append("--oidc-assertion-file/--oidc-stream-b-assertion-file (required with OIDC client IDs)")
        if missing:
            print(
                f"u21_gateway error: --live requires {', '.join(missing)} "
                "(refusing implicit or incomplete cluster probe)",
                file=sys.stderr,
            )
            return 2

    try:
        if args.live:
            inst_doc = load_installation(args.installation)
            sa_doc = load_stream_declaration(args.stream_a_manifest)
            sb_doc = load_stream_declaration(args.stream_b_manifest)
            sc_doc = load_stream_declaration(args.stream_c_manifest)
            config = U21ProbeConfig.from_declarations(
                inst_doc,
                sa_doc,
                sb_doc,
                sc_doc,
                gateway_url=args.gateway_url,
                internal_gateway_url=args.internal_gateway_url,
                max_live_probe_tokens=args.max_live_probe_tokens,
            )
            kernel_svc = str(inst_doc["installation"]["core"]["kernel"]["service"])
            derived_kernel_ns = kernel_svc.split("/", 1)[0] if "/" in kernel_svc else "default"
            endpoints = LiveProbeEndpoints(
                kube_context=args.kube_context,
                stream_a_pod=args.stream_a_pod,
                stream_b_pod=args.stream_b_pod,
                stream_c_pod=args.stream_c_pod,
                recycled_pod=args.recycled_pod,
                recycled_from_ip=args.recycled_from_ip,
                kernel_pod=args.kernel_pod,
                kernel_namespace=args.kernel_namespace or derived_kernel_ns,
                kubeconfig=args.kubeconfig,
                oidc_assertion_file=args.oidc_assertion_file,
                oidc_client_id=args.oidc_client_id,
                oidc_cross_stream_client_id=args.oidc_cross_stream_client_id,
                oidc_stream_b_assertion_file=args.oidc_stream_b_assertion_file,
            )
            backend: GatewayProbeBackend = LiveKubectlGatewayBackend(
                config,
                endpoints,
                command_runner=command_runner,
            )
            mode = "live"
        else:
            if args.installation is not None:
                inst_doc = load_installation(args.installation)
                config = U21ProbeConfig.from_installation(
                    inst_doc,
                    stream_a=args.stream_a,
                    stream_b=args.stream_b,
                    stream_c=args.stream_c,
                    gateway_url=args.gateway_url,
                    internal_gateway_url=args.internal_gateway_url,
                    scale_caps_for_probe=True,
                )
            else:
                config = U21ProbeConfig(
                    stream_a=args.stream_a,
                    stream_b=args.stream_b,
                    stream_c=args.stream_c,
                    gateway_url=args.gateway_url or "https://gateway.workspace.svc:8443",
                    internal_gateway_url=args.internal_gateway_url
                    or "https://gateway-internal.workspace.svc:9443",
                )
            backend = MockGatewayVerifier(config)
            mode = "dry-run"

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
