# Feature: WS2a
"""Declarative 6-Stream fixture matrix generator for the cloud development harness (SPEC.md §13)."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

from jsonschema import Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "schemas"
INSTALLATION_SCHEMA_PATH = SCHEMAS_DIR / "installation.schema.json"
STREAM_SCHEMA_PATH = SCHEMAS_DIR / "stream.schema.json"
TOMBSTONES_SCHEMA_PATH = SCHEMAS_DIR / "tombstones.schema.json"

# SPEC.md §4.3 v3 bounds (RFC 1035 DNS labels).
STREAM_NAME_MAX_LEN = 35
OFFER_SERVICE_MAX_LEN = 57
REACH_SERVICE_MAX_LEN = 63
DNS_LABEL_MAX_LEN = 63
KUBE_DNS_HOST_PREFIX = "kube-dns-x-kube-system-x-vc-"
OFFER_HOST_PREFIX = "offer-"

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
OFFER_SERVICE_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,55}[a-z0-9])?$")

VALID_LIFECYCLES: frozenset[str] = frozenset({"active", "draining", "sleeping", "detached"})

# Allowed lifecycle transitions per SPEC.md §4.6 (W34).
KERNEL_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "active": frozenset({"active", "draining"}),
    "draining": frozenset({"draining", "active", "sleeping", "detached"}),
    "sleeping": frozenset({"sleeping", "active", "detached"}),
    "detached": frozenset({"detached", "active"}),
}
NON_KERNEL_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "active": frozenset({"active", "draining", "sleeping", "detached"}),
    "draining": frozenset({"draining", "active", "sleeping", "detached"}),
    "sleeping": frozenset({"sleeping", "active", "detached"}),
    "detached": frozenset({"detached", "active"}),
}

# Vorschlag defaults for harness probe metadata (SPEC.md §13; kept outside streams/*.yaml so
# Stream declarations remain strictly valid against schemas/stream.schema.json).
ADMIN_SNAPSHOT_INTERVAL_MINUTES = 5  # Vorschlag: snapshot interval of minutes for admin matrix fixture.
ADMIN_SNAPSHOT_KEEP = 3  # Vorschlag: bounded snapshot retention during PR harness runs.
DEFAULT_STREAM_TOKEN_CAP_VORSCHLAG = 1_000_000  # Vorschlag: upper bound per matrix Stream day cap.
ADMIN_UNRELATED_PUBLIC_CHART = {
    "purpose": "Verify an admin Stream can install an unrelated Helm chart inside its virtual cluster without weakening host boundaries (W5).",
    "namespace": "sample-app",
    "releaseName": "unrelated-demo",
    "chart": "oci-mirrored-public-sample",
}
W9_DUMMY_BINDING_ADAPTER_ROUTE = "/binding-adapters/dummy-harness-adapter"
W9_DUMMY_CREDENTIAL_ROUTE = "/credentials/dummy-harness-secret"

# Kubernetes resource quantity: either binary/decimal suffix OR scientific exponent, never both.
QUANTITY_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:(?:[eE]([+-]?[0-9]+))|(Ki|Mi|Gi|Ti|Pi|Ei|m|k|M|G|T|P|E))?$"
)
BINARY_MULTIPLIERS: dict[str, int] = {
    "Ki": 1024,
    "Mi": 1024**2,
    "Gi": 1024**3,
    "Ti": 1024**4,
    "Pi": 1024**5,
    "Ei": 1024**6,
}
DECIMAL_MULTIPLIERS: dict[str, Decimal] = {
    "m": Decimal("0.001"),
    "k": Decimal("1e3"),
    "M": Decimal("1e6"),
    "G": Decimal("1e9"),
    "T": Decimal("1e12"),
    "P": Decimal("1e15"),
    "E": Decimal("1e18"),
}

OFFER_NAMESPACE = "api"
OFFER_SERVICE = "matrix-api"
OFFER_PORT = 8080


@dataclass(frozen=True)
class MatrixStreamSpec:
    """Declarative blueprint for one Stream slot in the 6-Stream fixture matrix."""

    slug: str
    access: str
    pool: str
    runtime: str
    data_class_tier: str  # "clearance" | "elevated"
    uses_kernel: bool
    offers_service: bool
    reaches_slug: str | None
    role_summary: str
    requirements: tuple[str, ...]


# Six orthogonal Stream specifications covering every required axis of SPEC.md §13:
# - access: gitops (5), admin (1)
# - pool: shared (3), own (3)
# - runtime: default (4), sandboxed (2) — all four (pool, runtime) pairs covered
# - dataClass: clearance (4), elevated strictly above hostedModelClearance (2)
# - usesKernel: true (3), false (3)
# - offers/reaches: edge-reach -> core-offer (equal dataClass, non-kernel -> kernel)
# - admin snapshot + unrelated chart check on admin-ops; W9 checks on all usesKernel=false Streams
MATRIX_BLUEPRINT: tuple[MatrixStreamSpec, ...] = (
    MatrixStreamSpec(
        slug="core-offer",
        access="gitops",
        pool="shared",
        runtime="default",
        data_class_tier="clearance",
        uses_kernel=True,
        offers_service=True,
        reaches_slug=None,
        role_summary="Baseline GitOps shared/default Stream with kernel enabled, offering matrix-api.",
        requirements=("W1", "W4", "W11", "W12", "W20", "W23", "W24", "W26", "W27"),
    ),
    MatrixStreamSpec(
        slug="edge-reach",
        access="gitops",
        pool="shared",
        runtime="default",
        data_class_tier="clearance",
        uses_kernel=False,
        offers_service=False,
        reaches_slug="core-offer",
        role_summary="Non-kernel GitOps shared/default Stream reaching core-offer; verifies W9 refusal and equal-dataClass reach.",
        requirements=("W9", "W11", "W12", "W20", "W26", "W27", "W38"),
    ),
    MatrixStreamSpec(
        slug="high-data",
        access="gitops",
        pool="own",
        runtime="default",
        data_class_tier="elevated",
        uses_kernel=True,
        offers_service=False,
        reaches_slug=None,
        role_summary="Dedicated-pool Stream above hostedModelClearance with kernel enabled; verifies W10 and own NodePool.",
        requirements=("W10", "W11", "W13", "W22", "W33", "W34"),
    ),
    MatrixStreamSpec(
        slug="sandbox-own",
        access="gitops",
        pool="own",
        runtime="sandboxed",
        data_class_tier="elevated",
        uses_kernel=False,
        offers_service=False,
        reaches_slug=None,
        role_summary="Dedicated-pool sandboxed Stream above hostedModelClearance without kernel; verifies sandboxedNodeClass, W9, W10.",
        requirements=("W9", "W10", "W22", "W30"),
    ),
    MatrixStreamSpec(
        slug="sandbox-shr",
        access="gitops",
        pool="shared",
        runtime="sandboxed",
        data_class_tier="clearance",
        uses_kernel=True,
        offers_service=False,
        reaches_slug=None,
        role_summary="Shared-pool sandboxed Stream with kernel enabled; verifies shared+sandboxed placement and runtime enforcement.",
        requirements=("W12", "W17", "W22", "W30"),
    ),
    MatrixStreamSpec(
        slug="admin-ops",
        access="admin",
        pool="own",
        runtime="default",
        data_class_tier="clearance",
        uses_kernel=False,
        offers_service=False,
        reaches_slug=None,
        role_summary="Admin-access dedicated-pool Stream for boundary penetration (W5), unrelated chart install, short snapshots (W39), and W9.",
        requirements=("W5", "W9", "W15", "W25", "W39"),
    ),
)


@dataclass(frozen=True)
class MatrixStreamFixture:
    """One generated PR-scoped Stream declaration and its harness metadata."""

    slug: str
    name: str
    filename: str
    namespace: str
    release_name: str
    declaration: dict[str, Any]
    role_summary: str
    requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "filename": self.filename,
            "namespace": self.namespace,
            "releaseName": self.release_name,
            "declaration": copy.deepcopy(self.declaration),
            "roleSummary": self.role_summary,
            "requirements": list(self.requirements),
        }


@dataclass(frozen=True)
class OffersReachesEdge:
    """Declared cross-Stream offers/reaches edge inside the fixture matrix."""

    reaching_stream: str
    offering_stream: str
    offer_namespace: str
    service: str
    port: int
    data_class: str
    replicated_service_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "reachingStream": self.reaching_stream,
            "offeringStream": self.offering_stream,
            "offerNamespace": self.offer_namespace,
            "service": self.service,
            "port": self.port,
            "dataClass": self.data_class,
            "replicatedServiceName": self.replicated_service_name,
        }


@dataclass(frozen=True)
class AdminSnapshotCheck:
    """Harness-side metadata for the admin Stream snapshot and unrelated-chart checks (SPEC.md §13)."""

    stream_name: str
    snapshot_interval_minutes: int
    snapshot_keep: int
    volume_snapshot_class: str
    unrelated_public_chart: dict[str, str]
    requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "streamName": self.stream_name,
            "snapshotIntervalMinutes": self.snapshot_interval_minutes,
            "snapshotKeep": self.snapshot_keep,
            "volumeSnapshotClass": self.volume_snapshot_class,
            "unrelatedPublicChart": dict(self.unrelated_public_chart),
            "requirements": list(self.requirements),
        }


@dataclass(frozen=True)
class W9GatewayCheck:
    """Harness-side metadata for dummy binding-adapter and credential-route refusal checks (W9)."""

    non_kernel_streams: tuple[str, ...]
    gateway_service: str
    gateway_port: int
    dummy_binding_adapter_route: str
    dummy_credential_route: str
    expected_outcome: str
    requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nonKernelStreams": list(self.non_kernel_streams),
            "gatewayService": self.gateway_service,
            "gatewayPort": self.gateway_port,
            "dummyBindingAdapterRoute": self.dummy_binding_adapter_route,
            "dummyCredentialRoute": self.dummy_credential_route,
            "expectedOutcome": self.expected_outcome,
            "requirements": list(self.requirements),
        }


@dataclass(frozen=True)
class MatrixPlan:
    """Complete 6-Stream fixture matrix and associated harness probe metadata."""

    pr_number: int
    installation_name: str
    label_prefix: str
    lifecycle: str
    clearance_data_class: str
    elevated_data_class: str
    selected_size: str
    streams: tuple[MatrixStreamFixture, ...]
    offers_reaches_pairs: tuple[OffersReachesEdge, ...]
    admin_snapshot_check: AdminSnapshotCheck
    w9_gateway_check: W9GatewayCheck
    axis_coverage: dict[str, list[Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "prNumber": self.pr_number,
            "installationName": self.installation_name,
            "labelPrefix": self.label_prefix,
            "lifecycle": self.lifecycle,
            "clearanceDataClass": self.clearance_data_class,
            "elevatedDataClass": self.elevated_data_class,
            "selectedSize": self.selected_size,
            "streamCount": len(self.streams),
            "streams": [s.to_dict() for s in self.streams],
            "offersReachesPairs": [e.to_dict() for e in self.offers_reaches_pairs],
            "adminSnapshotCheck": self.admin_snapshot_check.to_dict(),
            "w9GatewayCheck": self.w9_gateway_check.to_dict(),
            "axisCoverage": copy.deepcopy(self.axis_coverage),
        }


def _parse_quantity_decimal(raw: str) -> Decimal:
    text = str(raw).strip()
    match = QUANTITY_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid Kubernetes quantity: {raw!r}")
    mantissa, exponent, suffix = match.groups()
    try:
        value = Decimal(mantissa)
        if exponent is not None:
            value *= Decimal(10) ** int(exponent)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"invalid Kubernetes quantity: {raw!r}") from exc
    if suffix is None:
        return value
    if suffix in BINARY_MULTIPLIERS:
        return value * Decimal(BINARY_MULTIPLIERS[suffix])
    return value * DECIMAL_MULTIPLIERS[suffix]


def parse_cpu_millicores(raw: str) -> int:
    val = _parse_quantity_decimal(raw)
    return int((val * Decimal(1000)).to_integral_value())


def parse_byte_quantity(raw: str) -> int:
    val = _parse_quantity_decimal(raw)
    return int(val.to_integral_value())


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def load_installation(path: Path) -> dict[str, Any]:
    """Loads and validates an installation.yaml file against schemas/installation.schema.json."""
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    validate_installation(data)
    return data


def load_tombstones(path: Path) -> frozenset[str]:
    """Loads and validates tombstones.yaml against schemas/tombstones.schema.json."""
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    schema = _load_json(TOMBSTONES_SCHEMA_PATH)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{'.'.join(str(p) for p in e.path) or '$'}: {e.message}" for e in errors)
        raise ValueError(f"invalid tombstones.yaml: {msgs}")
    return frozenset(data["tombstones"])


def validate_installation(doc: Mapping[str, Any]) -> None:
    """Validates an installation declaration against schemas/installation.schema.json."""
    schema = _load_json(INSTALLATION_SCHEMA_PATH)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{'.'.join(str(p) for p in e.path) or '$'}: {e.message}" for e in errors)
        raise ValueError(f"invalid installation declaration: {msgs}")


def validate_stream(doc: Mapping[str, Any]) -> None:
    """Validates a single Stream declaration against schemas/stream.schema.json."""
    schema = _load_json(STREAM_SCHEMA_PATH)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{'.'.join(str(p) for p in e.path) or '$'}: {e.message}" for e in errors)
        raise ValueError(f"invalid stream declaration: {msgs}")


def validate_pr_number(pr_number: int) -> int:
    """Validates that pr_number is a strictly positive integer (not a bool)."""
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError(f"pr_number must be a positive integer, got {pr_number!r}")
    return pr_number


def build_pr_stream_name(pr_number: int, fixture_slug: str) -> str:
    """Builds a PR-scoped Stream name `pr<number>-<fixture>` strictly obeying SPEC.md v3 (<= 35 chars)."""
    validate_pr_number(pr_number)
    slug = fixture_slug.strip()
    if not slug or not re.fullmatch(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$", slug):
        raise ValueError(f"invalid fixture_slug {fixture_slug!r}")
    name = f"pr{pr_number}-{slug}"
    if len(name) > STREAM_NAME_MAX_LEN:
        raise ValueError(
            f"PR-scoped Stream name {name!r} has length {len(name)}, exceeding SPEC.md v3 max {STREAM_NAME_MAX_LEN}"
        )
    if not STREAM_NAME_RE.fullmatch(name):
        raise ValueError(f"PR-scoped Stream name {name!r} is not a valid 1..35-char RFC 1035 label")
    kube_dns_host_svc = f"{KUBE_DNS_HOST_PREFIX}{name}"
    if len(kube_dns_host_svc) > DNS_LABEL_MAX_LEN:
        raise ValueError(
            f"derived host CoreDNS Service name {kube_dns_host_svc!r} exceeds {DNS_LABEL_MAX_LEN} chars"
        )
    return name


def _select_data_classes(inst: Mapping[str, Any]) -> tuple[str, str]:
    data_classes: list[str] = list(inst["dataClasses"])
    clearance = str(inst["hostedModelClearance"])
    if clearance not in data_classes:
        raise ValueError(
            f"installation.hostedModelClearance {clearance!r} not found in installation.dataClasses {data_classes!r}"
        )
    clearance_idx = data_classes.index(clearance)
    if clearance_idx + 1 >= len(data_classes):
        raise ValueError(
            f"installation.dataClasses {data_classes!r} has no class strictly above hostedModelClearance {clearance!r}"
        )
    elevated = data_classes[clearance_idx + 1]
    return clearance, elevated


def _existing_workload_usage(
    inst: Mapping[str, Any],
    existing_streams: Iterable[Mapping[str, Any]],
) -> tuple[int, int]:
    """Sums workload CPU (millicores) and memory (bytes) of already-declared host Streams (SPEC.md §4.2)."""
    sizes: Mapping[str, Any] = inst["sizes"]
    used_cpu = 0
    used_mem = 0
    for doc in existing_streams:
        stream_obj = doc.get("stream", doc)
        if not isinstance(stream_obj, Mapping):
            continue
        size_name = str(stream_obj.get("size", ""))
        if size_name not in sizes:
            raise ValueError(f"existing Stream references unknown size class {size_name!r}")
        wl = sizes[size_name]["workloads"]
        used_cpu += parse_cpu_millicores(str(wl["cpu"]))
        used_mem += parse_byte_quantity(str(wl["memory"]))
    return used_cpu, used_mem


def _select_matrix_size(
    inst: Mapping[str, Any],
    stream_count: int,
    existing_streams: Iterable[Mapping[str, Any]] = (),
) -> str:
    """Selects the smallest size class whose 6-Stream workload quota sum fits remaining capacity (SPEC.md §4.2)."""
    sizes: Mapping[str, Any] = inst["sizes"]
    cap_cpu = parse_cpu_millicores(str(inst["capacity"]["cpu"]))
    cap_mem = parse_byte_quantity(str(inst["capacity"]["memory"]))
    used_cpu, used_mem = _existing_workload_usage(inst, existing_streams)
    avail_cpu = cap_cpu - used_cpu
    avail_mem = cap_mem - used_mem

    ranked: list[tuple[int, int, str]] = []
    for size_name, size_spec in sizes.items():
        wl = size_spec["workloads"]
        wl_cpu = parse_cpu_millicores(str(wl["cpu"]))
        wl_mem = parse_byte_quantity(str(wl["memory"]))
        ranked.append((wl_cpu, wl_mem, str(size_name)))
    ranked.sort()

    for wl_cpu, wl_mem, size_name in ranked:
        if wl_cpu * stream_count <= avail_cpu and wl_mem * stream_count <= avail_mem:
            return size_name

    smallest_cpu, smallest_mem, smallest_name = ranked[0]
    raise ValueError(
        f"remaining installation workload capacity (cpu={avail_cpu}m, mem={avail_mem}B) cannot fit "
        f"{stream_count} Streams even at smallest size {smallest_name!r} "
        f"({smallest_cpu * stream_count}m, {smallest_mem * stream_count}B)"
    )


def _select_rings(inst: Mapping[str, Any]) -> list[int]:
    ring_keys = sorted(int(k) for k in inst["rings"].keys())
    if not ring_keys:
        raise ValueError("installation.rings must declare at least one ring")
    return ring_keys


def _build_fixture_delivery_repo(inst: Mapping[str, Any], stream_name: str) -> dict[str, str]:
    decl_repo = str(inst["git"]["declarationRepo"])
    parsed = urlparse(decl_repo)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"installation.git.declarationRepo must be an https URL, got {decl_repo!r}")
    return {
        "repo": f"https://{parsed.netloc}/fixtures/{stream_name}.git",
        "path": "deploy",
        "revision": "main",
    }


def _compute_stream_token_cap(inst: Mapping[str, Any], stream_count: int) -> int:
    inst_cap = int(inst["modelTokensPerDay"])
    if inst_cap <= 0:
        return 0
    return min(DEFAULT_STREAM_TOKEN_CAP_VORSCHLAG, inst_cap // stream_count)


def generate_matrix(
    installation_doc: Mapping[str, Any],
    pr_number: int,
    *,
    lifecycle: str = "active",
    tombstones: Iterable[str] = (),
    existing_streams: Iterable[Mapping[str, Any]] = (),
) -> MatrixPlan:
    """Generates the schema-valid 6-Stream fixture matrix for an installation and PR number."""
    validate_installation(installation_doc)
    validate_pr_number(pr_number)
    if lifecycle not in VALID_LIFECYCLES:
        raise ValueError(f"invalid lifecycle {lifecycle!r}; expected one of {sorted(VALID_LIFECYCLES)}")

    inst = installation_doc["installation"]
    stream_count = len(MATRIX_BLUEPRINT)
    clearance_class, elevated_class = _select_data_classes(inst)
    selected_size = _select_matrix_size(inst, stream_count, existing_streams=existing_streams)
    rings = _select_rings(inst)
    per_stream_tokens = _compute_stream_token_cap(inst, stream_count)
    tombstone_set = frozenset(tombstones)

    slug_to_name: dict[str, str] = {}
    slug_to_data_class: dict[str, str] = {}
    for spec in MATRIX_BLUEPRINT:
        stream_name = build_pr_stream_name(pr_number, spec.slug)
        if stream_name in tombstone_set:
            raise ValueError(f"generated PR-scoped Stream name {stream_name!r} is tombstoned (W2)")
        slug_to_name[spec.slug] = stream_name
        slug_to_data_class[spec.slug] = (
            clearance_class if spec.data_class_tier == "clearance" else elevated_class
        )

    if not OFFER_SERVICE_RE.fullmatch(OFFER_SERVICE) or len(OFFER_SERVICE) > OFFER_SERVICE_MAX_LEN:
        raise ValueError(f"invalid matrix offer service name {OFFER_SERVICE!r}")
    if len(f"{OFFER_HOST_PREFIX}{OFFER_SERVICE}") > DNS_LABEL_MAX_LEN:
        raise ValueError(f"host offer service name exceeds {DNS_LABEL_MAX_LEN} chars")

    fixtures: list[MatrixStreamFixture] = []
    edges: list[OffersReachesEdge] = []
    admin_stream_name: str | None = None
    non_kernel_streams: list[str] = []

    for idx, spec in enumerate(MATRIX_BLUEPRINT):
        stream_name = slug_to_name[spec.slug]
        data_class = slug_to_data_class[spec.slug]
        ring = rings[idx % len(rings)]

        offers: list[dict[str, Any]] = []
        if spec.offers_service:
            offers.append(
                {
                    "namespace": OFFER_NAMESPACE,
                    "service": OFFER_SERVICE,
                    "port": OFFER_PORT,
                }
            )

        reaches: list[dict[str, Any]] = []
        if spec.reaches_slug is not None:
            target_name = slug_to_name[spec.reaches_slug]
            target_data_class = slug_to_data_class[spec.reaches_slug]
            if target_data_class != data_class:
                raise ValueError(
                    f"cross-Stream reach {stream_name!r} ({data_class}) -> {target_name!r} "
                    f"({target_data_class}) requires equal dataClass without installation.declassifications (SPEC.md §4.3)"
                )
            replicated = f"{target_name}-{OFFER_SERVICE}"
            if len(replicated) > REACH_SERVICE_MAX_LEN:
                raise ValueError(
                    f"replicated reach service {replicated!r} exceeds {REACH_SERVICE_MAX_LEN} chars"
                )
            reaches.append(
                {
                    "stream": target_name,
                    "service": OFFER_SERVICE,
                    "port": OFFER_PORT,
                }
            )
            edges.append(
                OffersReachesEdge(
                    reaching_stream=stream_name,
                    offering_stream=target_name,
                    offer_namespace=OFFER_NAMESPACE,
                    service=OFFER_SERVICE,
                    port=OFFER_PORT,
                    data_class=data_class,
                    replicated_service_name=replicated,
                )
            )

        stream_body: dict[str, Any] = {
            "name": stream_name,
            "lifecycle": lifecycle,
            "size": selected_size,
            "pool": spec.pool,
            "runtime": spec.runtime,
            "access": spec.access,
            "usesKernel": spec.uses_kernel,
            "dataClass": data_class,
            "modelTokensPerDay": per_stream_tokens,
            "offers": offers,
            "reaches": reaches,
            "ring": ring,
            # (Vorschlag) a synthetic board issue number; the offline check reads no board.
            "boardItem": 1,
        }
        if spec.access == "gitops":
            stream_body["delivery"] = _build_fixture_delivery_repo(inst, stream_name)
        else:
            admin_stream_name = stream_name

        if not spec.uses_kernel:
            non_kernel_streams.append(stream_name)

        declaration = {
            "schema": "workspaces/v1",
            "stream": stream_body,
        }
        validate_stream(declaration)

        fixtures.append(
            MatrixStreamFixture(
                slug=spec.slug,
                name=stream_name,
                filename=f"{stream_name}.yaml",
                namespace=f"stream-{stream_name}",
                release_name=f"vc-{stream_name}",
                declaration=declaration,
                role_summary=spec.role_summary,
                requirements=spec.requirements,
            )
        )

    if admin_stream_name is None:
        raise ValueError("matrix blueprint must include an access=admin Stream")

    admin_check = AdminSnapshotCheck(
        stream_name=admin_stream_name,
        snapshot_interval_minutes=ADMIN_SNAPSHOT_INTERVAL_MINUTES,
        snapshot_keep=ADMIN_SNAPSHOT_KEEP,
        volume_snapshot_class=str(inst["storage"]["volumeSnapshotClass"]),
        unrelated_public_chart=dict(ADMIN_UNRELATED_PUBLIC_CHART),
        requirements=("W5", "W39", "U16"),
    )
    w9_check = W9GatewayCheck(
        non_kernel_streams=tuple(non_kernel_streams),
        gateway_service=str(inst["core"]["gateway"]["service"]),
        gateway_port=int(inst["core"]["gateway"]["port"]),
        dummy_binding_adapter_route=W9_DUMMY_BINDING_ADAPTER_ROUTE,
        dummy_credential_route=W9_DUMMY_CREDENTIAL_ROUTE,
        expected_outcome="refused",
        requirements=("W9",),
    )

    axis_coverage: dict[str, list[Any]] = {
        "access": sorted({f.declaration["stream"]["access"] for f in fixtures}),
        "pool": sorted({f.declaration["stream"]["pool"] for f in fixtures}),
        "runtime": sorted({f.declaration["stream"]["runtime"] for f in fixtures}),
        "dataClass": sorted({f.declaration["stream"]["dataClass"] for f in fixtures}),
        "usesKernel": sorted({f.declaration["stream"]["usesKernel"] for f in fixtures}),
        "rings": sorted({f.declaration["stream"]["ring"] for f in fixtures}),
    }

    return MatrixPlan(
        pr_number=pr_number,
        installation_name=str(inst["name"]),
        label_prefix=str(inst["labelPrefix"]),
        lifecycle=lifecycle,
        clearance_data_class=clearance_class,
        elevated_data_class=elevated_class,
        selected_size=selected_size,
        streams=tuple(fixtures),
        offers_reaches_pairs=tuple(edges),
        admin_snapshot_check=admin_check,
        w9_gateway_check=w9_check,
        axis_coverage=axis_coverage,
    )


def transition_matrix_lifecycle(plan: MatrixPlan, target_lifecycle: str) -> MatrixPlan:
    """Returns a new MatrixPlan moved to target_lifecycle, enforcing SPEC.md §4.6 state machine rules."""
    if target_lifecycle not in VALID_LIFECYCLES:
        raise ValueError(
            f"invalid target_lifecycle {target_lifecycle!r}; expected one of {sorted(VALID_LIFECYCLES)}"
        )
    updated: list[MatrixStreamFixture] = []
    for item in plan.streams:
        decl = copy.deepcopy(item.declaration)
        current = str(decl["stream"]["lifecycle"])
        uses_kernel = bool(decl["stream"]["usesKernel"])
        table = KERNEL_ALLOWED_TRANSITIONS if uses_kernel else NON_KERNEL_ALLOWED_TRANSITIONS
        if target_lifecycle not in table[current]:
            raise ValueError(
                f"disallowed lifecycle transition {current!r} -> {target_lifecycle!r} for Stream "
                f"{item.name!r} (usesKernel={uses_kernel}; SPEC.md §4.6 requires draining before "
                "sleeping/detached when usesKernel=true)"
            )
        decl["stream"]["lifecycle"] = target_lifecycle
        validate_stream(decl)
        updated.append(
            MatrixStreamFixture(
                slug=item.slug,
                name=item.name,
                filename=item.filename,
                namespace=item.namespace,
                release_name=item.release_name,
                declaration=decl,
                role_summary=item.role_summary,
                requirements=item.requirements,
            )
        )
    return MatrixPlan(
        pr_number=plan.pr_number,
        installation_name=plan.installation_name,
        label_prefix=plan.label_prefix,
        lifecycle=target_lifecycle,
        clearance_data_class=plan.clearance_data_class,
        elevated_data_class=plan.elevated_data_class,
        selected_size=plan.selected_size,
        streams=tuple(updated),
        offers_reaches_pairs=plan.offers_reaches_pairs,
        admin_snapshot_check=plan.admin_snapshot_check,
        w9_gateway_check=plan.w9_gateway_check,
        axis_coverage=copy.deepcopy(plan.axis_coverage),
    )


def write_matrix_files(plan: MatrixPlan, output_dir: Path) -> list[Path]:
    """Writes streams/<name>.yaml files and matrix-plan.json into output_dir."""
    streams_dir = output_dir / "streams"
    streams_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for fixture in plan.streams:
        out_path = streams_dir / fixture.filename
        out_path.write_text(
            yaml.safe_dump(fixture.declaration, sort_keys=False),
            encoding="utf-8",
        )
        written.append(out_path)
    meta_path = output_dir / "matrix-plan.json"
    meta_path.write_text(json.dumps(plan.to_dict(), indent=2) + "\n", encoding="utf-8")
    written.append(meta_path)
    return written


__all__ = [
    "ADMIN_SNAPSHOT_INTERVAL_MINUTES",
    "ADMIN_SNAPSHOT_KEEP",
    "AdminSnapshotCheck",
    "DEFAULT_STREAM_TOKEN_CAP_VORSCHLAG",
    "DNS_LABEL_MAX_LEN",
    "KERNEL_ALLOWED_TRANSITIONS",
    "MATRIX_BLUEPRINT",
    "MatrixPlan",
    "MatrixStreamFixture",
    "MatrixStreamSpec",
    "NON_KERNEL_ALLOWED_TRANSITIONS",
    "OFFER_SERVICE_MAX_LEN",
    "OffersReachesEdge",
    "REACH_SERVICE_MAX_LEN",
    "STREAM_NAME_MAX_LEN",
    "STREAM_NAME_RE",
    "VALID_LIFECYCLES",
    "W9GatewayCheck",
    "build_pr_stream_name",
    "generate_matrix",
    "load_installation",
    "load_tombstones",
    "parse_byte_quantity",
    "parse_cpu_millicores",
    "transition_matrix_lifecycle",
    "validate_installation",
    "validate_pr_number",
    "validate_stream",
    "write_matrix_files",
]
