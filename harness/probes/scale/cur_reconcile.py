#!/usr/bin/env python3
# Feature: WS10b
"""Sanitized AWS CUR 2.0 / Split Cost Allocation Data readback and K3 usage reconciler (SPEC.md §9; U13, W13, W21).

Parses sanitized AWS CUR 2.0 / Split Cost Allocation Data (SCAD) CSV or JSON exports
for all three host cost-attribution sources of SPEC.md §9:
  1. Pod CPU/memory via `aws:eks:namespace` (`stream-<name>`)
  2. Own-pool EC2 instances via Karpenter `karpenter.sh/nodepool` + `<labelPrefix>/stream`
  3. EBS CSI volumes via PVC namespace (`kubernetes.io/created-for/pvc/namespace`) / `<labelPrefix>/stream`

Security & contract invariants:
  - Fail-closed sanitizer guard strictly rejects any unredacted 12-digit AWS account ID,
    AWS ARN containing an account number, ECR account hostname, or secret key literal.
  - Strict W21 guard rejects any price or currency field inside K3 usage records.
  - Universal W7 parameterization: `factory`, `labelPrefix`, system namespaces, and
    `core.usageKinds` are read exclusively from `installation.yaml`.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict, dataclass
import io
import json
from pathlib import Path
import re
import sys
from typing import Any

import yaml

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
UTC_HOUR_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2})(?::00(?::00)?)?Z$")

# Fail-closed patterns for unredacted AWS account IDs and secrets (built without literal triggers).
AWS_ARN_ACCOUNT_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:", re.IGNORECASE)
AWS_ECR_ACCOUNT_RE = re.compile(r"\b\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com\b", re.IGNORECASE)
STANDALONE_12_DIGIT_RE = re.compile(r"(?<![A-Za-z0-9])\d{12}(?![A-Za-z0-9])")
AWS_SECRET_KEY_RE = re.compile(
    r"\b(?:AK" + "IA|AS" + r"IA)[0-9A-Z]{16}\b|"
    r"-----BEGIN (?:[A-Z0-9 ]+ )?" + "PRIVATE" + r" KEY-----"
)
ACCOUNT_COLUMN_NAMES: frozenset[str] = frozenset(
    {
        "bill_payer_account_id",
        "line_item_usage_account_id",
        "payer_account_id",
        "usage_account_id",
        "account_id",
        "aws_account_id",
    }
)
FORBIDDEN_K3_PRICE_KEY_RE = re.compile(
    r"(?:price|cost|currency|usd|eur|gbp|dollar|cent|bill|spend|rate_per)",
    re.IGNORECASE,
)


class UnsanitizedBillingInputError(ValueError):
    """Raised fail-closed whenever unredacted AWS account IDs, ARNs, or secrets appear in input."""


class K3ContractError(ValueError):
    """Raised when a K3 usage record violates SPEC.md §§8.3, 9, or W21."""


def _sanitize_cur_tag_key(tag_key: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", tag_key).strip("_").lower()


def scan_for_unredacted_aws_identifiers(raw_text: str, *, source: str = "<input>") -> list[str]:
    """Scans raw text line-by-line for unredacted AWS account numbers, ARNs, or secrets."""
    findings: list[str] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        loc = f"{source}:{line_no}"
        if AWS_ARN_ACCOUNT_RE.search(line):
            findings.append(f"UNREDACTED_AWS_ARN {loc}: ARN containing 12-digit AWS account ID is forbidden")
        if AWS_ECR_ACCOUNT_RE.search(line):
            findings.append(f"UNREDACTED_AWS_ECR {loc}: ECR URL containing 12-digit AWS account ID is forbidden")
        if STANDALONE_12_DIGIT_RE.search(line):
            findings.append(f"UNREDACTED_AWS_ACCOUNT_ID {loc}: 12-digit AWS account number is forbidden")
        if AWS_SECRET_KEY_RE.search(line):
            findings.append(f"UNREDACTED_SECRET {loc}: AWS key or private key literal is forbidden")
    return findings


def assert_sanitized_text(raw_text: str, *, source: str = "<input>") -> None:
    findings = scan_for_unredacted_aws_identifiers(raw_text, source=source)
    if findings:
        raise UnsanitizedBillingInputError("; ".join(findings))


def _scan_value_recursive(val: Any, path: str, findings: list[str], *, in_account_col: bool = False) -> None:
    if isinstance(val, dict):
        for k, v in val.items():
            key_str = str(k)
            is_acct = key_str.lower() in ACCOUNT_COLUMN_NAMES
            _scan_value_recursive(v, f"{path}.{key_str}", findings, in_account_col=is_acct)
        return
    if isinstance(val, list):
        for idx, item in enumerate(val):
            _scan_value_recursive(item, f"{path}[{idx}]", findings, in_account_col=in_account_col)
        return
    if val is None or isinstance(val, bool):
        return
    text = str(val).strip()
    if not text:
        return
    if AWS_ARN_ACCOUNT_RE.search(text):
        findings.append(f"UNREDACTED_AWS_ARN {path}: ARN containing 12-digit AWS account ID is forbidden")
    if AWS_ECR_ACCOUNT_RE.search(text):
        findings.append(f"UNREDACTED_AWS_ECR {path}: ECR URL containing 12-digit AWS account ID is forbidden")
    if STANDALONE_12_DIGIT_RE.search(text):
        findings.append(f"UNREDACTED_AWS_ACCOUNT_ID {path}: 12-digit AWS account number is forbidden")
    if in_account_col:
        digits_only = re.sub(r"[^0-9]", "", text)
        if len(digits_only) == 12:
            findings.append(f"UNREDACTED_ACCOUNT_COLUMN {path}: account column holds 12-digit account ID")
    if AWS_SECRET_KEY_RE.search(text):
        findings.append(f"UNREDACTED_SECRET {path}: AWS key or private key literal is forbidden")


def assert_sanitized_records(records: list[dict[str, Any]], *, source: str = "<records>") -> None:
    findings: list[str] = []
    for idx, rec in enumerate(records):
        _scan_value_recursive(rec, f"{source}[{idx}]", findings)
    if findings:
        raise UnsanitizedBillingInputError("; ".join(findings))


@dataclass(frozen=True)
class CurLineItem:
    line_id: str
    product_code: str
    usage_type: str
    usage_amount: float
    unblended_cost: float
    resource_id: str
    tags: dict[str, str]
    resource_scope: str  # "workspace" | "installation" | "auto"


@dataclass(frozen=True)
class K3UsageRecord:
    idempotency_key: str
    factory: str
    stream: str
    task: str
    hour_utc: str
    usage_kind: str
    resource_role: str  # "cpu" | "memory" | "storage" | "ownNode"
    quantity: int


@dataclass(frozen=True)
class StreamReconciliation:
    stream: str
    lifecycle: str
    pool: str
    cur_pod_compute_usage: float
    cur_own_node_usage: float
    cur_storage_usage: float
    cur_attributed_cost: float
    k3_cpu_quantity: int
    k3_memory_quantity: int
    k3_storage_quantity: int
    k3_own_node_quantity: int
    parity_ok: bool
    issues: tuple[str, ...]


@dataclass(frozen=True)
class ReconciliationReport:
    installation_name: str
    factory: str
    label_prefix: str
    total_cur_lines: int
    workspace_cur_lines: int
    tagged_workspace_lines: int
    untagged_workspace_lines: int
    excluded_installation_lines: int
    not_covered_spec_lines: int
    tag_coverage_ratio: float
    tagged_workspace_cost: float
    untagged_workspace_cost: float
    k3_records_processed: int
    per_stream: tuple[StreamReconciliation, ...]
    anomalies: tuple[str, ...]
    passed: bool


def _extract_tags_from_row(row: dict[str, Any]) -> dict[str, str]:
    tags: dict[str, str] = {}

    raw_tags = row.get("resource_tags")
    if isinstance(raw_tags, str) and raw_tags.strip():
        parsed = json.loads(raw_tags)
        if not isinstance(parsed, dict):
            raise ValueError("resource_tags JSON string must decode to an object")
        for k, v in parsed.items():
            if v is not None and str(v).strip() != "":
                tags[str(k)] = str(v).strip()
    elif isinstance(raw_tags, dict):
        for k, v in raw_tags.items():
            if v is not None and str(v).strip() != "":
                tags[str(k)] = str(v).strip()

    for col, val in row.items():
        if val is None or str(val).strip() == "":
            continue
        col_str = str(col)
        if col_str.startswith("resource_tags_aws_"):
            suffix = col_str[len("resource_tags_aws_") :]
            tags[f"aws:{suffix.replace('_', ':')}"] = str(val).strip()
            tags[col_str.lower()] = str(val).strip()
        elif col_str.startswith("resource_tags_user_"):
            tags[col_str.lower()] = str(val).strip()

    return tags


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    return float(val)


def _row_to_cur_line(row: dict[str, Any], idx: int) -> CurLineItem:
    line_id = str(row.get("identity_line_item_id") or row.get("line_id") or f"line-{idx}")
    product_code = str(row.get("line_item_product_code") or row.get("product_code") or "").strip()
    usage_type = str(row.get("line_item_usage_type") or row.get("usage_type") or "").strip()
    split_usage = row.get("split_line_item_split_usage")
    if split_usage not in (None, ""):
        usage_amount = _to_float(split_usage)
    else:
        usage_amount = _to_float(row.get("line_item_usage_amount", row.get("usage_amount", 0.0)))

    split_cost = row.get("split_line_item_split_cost")
    if split_cost not in (None, ""):
        unblended_cost = _to_float(split_cost)
    else:
        unblended_cost = _to_float(row.get("line_item_unblended_cost", row.get("unblended_cost", 0.0)))

    resource_id = str(row.get("line_item_resource_id") or row.get("resource_id") or "").strip()
    scope = str(row.get("resource_scope") or "auto").strip().lower()
    if scope not in {"auto", "workspace", "installation"}:
        raise ValueError(f"invalid resource_scope {scope!r} on line {line_id!r}")
    return CurLineItem(
        line_id=line_id,
        product_code=product_code,
        usage_type=usage_type,
        usage_amount=usage_amount,
        unblended_cost=unblended_cost,
        resource_id=resource_id,
        tags=_extract_tags_from_row(row),
        resource_scope=scope,
    )


def parse_cur_csv_text(raw_csv: str, *, source: str = "<cur.csv>") -> list[CurLineItem]:
    """Parses sanitized AWS CUR 2.0 / SCAD CSV text after running the fail-closed sanitizer guard."""
    assert_sanitized_text(raw_csv, source=source)
    reader = csv.DictReader(io.StringIO(raw_csv))
    raw_rows = [dict(r) for r in reader]
    assert_sanitized_records(raw_rows, source=source)
    return [_row_to_cur_line(row, idx) for idx, row in enumerate(raw_rows)]


def parse_cur_json_text(raw_json: str, *, source: str = "<cur.json>") -> list[CurLineItem]:
    """Parses sanitized AWS CUR 2.0 / SCAD JSON text after running the fail-closed sanitizer guard."""
    assert_sanitized_text(raw_json, source=source)
    data = json.loads(raw_json)
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        raw_rows = data["records"]
    elif isinstance(data, list):
        raw_rows = data
    else:
        raise ValueError(f"{source}: CUR JSON must be a list of records or {{\"records\": [...]}}")
    for idx, row in enumerate(raw_rows):
        if not isinstance(row, dict):
            raise ValueError(f"{source}[{idx}]: CUR record must be a JSON object")
    assert_sanitized_records(raw_rows, source=source)
    return [_row_to_cur_line(row, idx) for idx, row in enumerate(raw_rows)]


def load_cur_file(path: Path) -> list[CurLineItem]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".csv":
        return parse_cur_csv_text(raw, source=path.name)
    return parse_cur_json_text(raw, source=path.name)


def parse_k3_records(
    raw_records: list[dict[str, Any]],
    installation: dict[str, Any],
) -> list[K3UsageRecord]:
    """Validates K3 hourly usage records against SPEC.md §§8.3, 9, and W21 (no prices in kernel)."""
    expected_factory = str(installation["factory"])
    usage_kinds_cfg = installation["core"]["usageKinds"]
    kind_name_to_role: dict[str, str] = {
        str(spec["name"]): role for role, spec in usage_kinds_cfg.items()
    }

    seen_by_key: dict[str, tuple[str, str, str, str, str, int]] = {}
    out: list[K3UsageRecord] = []

    for idx, rec in enumerate(raw_records):
        if not isinstance(rec, dict):
            raise K3ContractError(f"k3[{idx}]: record must be a mapping")

        # Strict W21 guard: zero prices or currency fields in K3 kernel usage records.
        for key in rec.keys():
            if FORBIDDEN_K3_PRICE_KEY_RE.search(str(key)):
                raise K3ContractError(
                    f"W21_PRICE_IN_K3_RECORD k3[{idx}]: price/currency field {key!r} is forbidden in K3 records"
                )

        required = ("idempotency_key", "factory", "stream", "task", "hour_utc", "usage_kind", "quantity")
        for req in required:
            if req not in rec:
                raise K3ContractError(f"k3[{idx}]: missing required field {req!r}")

        idem_key = str(rec["idempotency_key"])
        factory = str(rec["factory"])
        stream = str(rec["stream"])
        task = str(rec["task"])
        hour_raw = str(rec["hour_utc"])
        usage_kind = str(rec["usage_kind"])
        qty = rec["quantity"]

        if factory != expected_factory:
            raise K3ContractError(
                f"k3[{idx}]: factory {factory!r} does not match installation.factory {expected_factory!r}"
            )
        if not STREAM_NAME_RE.match(stream):
            raise K3ContractError(f"k3[{idx}]: invalid Stream name {stream!r}")
        if task != f"betrieb/{stream}":
            raise K3ContractError(
                f"k3[{idx}]: K3 standing task must be 'betrieb/{stream}', found {task!r}"
            )
        hour_match = UTC_HOUR_RE.match(hour_raw)
        if hour_match is None:
            raise K3ContractError(f"k3[{idx}]: hour_utc must be UTC hour ISO format, found {hour_raw!r}")
        hour_key = f"{hour_match.group(1)}Z"

        expected_key_prefix = f"host-usage/{stream}/{hour_key}"
        if idem_key != expected_key_prefix and not idem_key.startswith(f"{expected_key_prefix}/"):
            raise K3ContractError(
                f"k3[{idx}]: idempotency_key {idem_key!r} must start with {expected_key_prefix!r}"
            )

        role = kind_name_to_role.get(usage_kind)
        if role is None:
            raise K3ContractError(
                f"k3[{idx}]: undeclared usage_kind {usage_kind!r} (allowed: {sorted(kind_name_to_role)})"
            )

        if type(qty) is not int or qty < 0:
            raise K3ContractError(
                f"k3[{idx}]: quantity must be a non-negative integer, found {qty!r} ({type(qty).__name__})"
            )

        payload_sig = (factory, stream, task, hour_key, usage_kind, qty)
        if idem_key in seen_by_key:
            if seen_by_key[idem_key] != payload_sig:
                raise K3ContractError(
                    f"K3_IDEMPOTENCY_CONFLICT k3[{idx}]: key {idem_key!r} replayed with different payload"
                )
            # Identical replay is idempotent (SPEC.md §8.3 K3); do not double-count.
            continue
        seen_by_key[idem_key] = payload_sig

        out.append(
            K3UsageRecord(
                idempotency_key=idem_key,
                factory=factory,
                stream=stream,
                task=task,
                hour_utc=hour_key,
                usage_kind=usage_kind,
                resource_role=role,
                quantity=qty,
            )
        )

    return out


def load_k3_file(path: Path, installation: dict[str, Any]) -> list[K3UsageRecord]:
    raw = path.read_text(encoding="utf-8")
    assert_sanitized_text(raw, source=path.name)
    data = json.loads(raw)
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        records = data["records"]
    elif isinstance(data, list):
        records = data
    else:
        raise K3ContractError(f"{path.name}: K3 JSON must be a list or {{\"records\": [...]}}")
    return parse_k3_records(records, installation)


def _installation_system_namespaces(installation: dict[str, Any]) -> set[str]:
    """Derives all non-Stream core/Zentrale/system namespaces dynamically from installation.yaml."""
    ns_set: set[str] = {"kube-system", "kube-public", "kube-node-lease", "karpenter"}
    ns_set.add(str(installation["delivery"]["namespace"]))
    ns_set.add(str(installation["controller"]["namespace"]))
    ns_set.add(str(installation["entry"]["dataPlaneNamespace"]))
    ns_set.add(str(installation["host"]["dns"]["namespace"]))
    for core_key in ("kernel", "gateway", "telemetry"):
        svc = str(installation["core"][core_key]["service"])
        if "/" in svc:
            ns_set.add(svc.split("/", 1)[0])
    tb = str(installation["core"]["spiffeTrustBundleConfigMap"])
    if "/" in tb:
        ns_set.add(tb.split("/", 1)[0])
    id_svc = installation["identity"].get("service")
    if isinstance(id_svc, str) and "/" in id_svc:
        ns_set.add(id_svc.split("/", 1)[0])
    return ns_set


def _lookup_tag(tags: dict[str, str], candidates: tuple[str, ...]) -> str | None:
    lower_map = {k.lower(): v for k, v in tags.items()}
    for cand in candidates:
        val = lower_map.get(cand.lower())
        if val:
            return val
    return None


def _stream_from_namespace(ns: str | None) -> str | None:
    if not ns or not ns.startswith("stream-"):
        return None
    candidate = ns[len("stream-") :]
    if STREAM_NAME_RE.match(candidate):
        return candidate
    return None


def _classify_line_category(item: CurLineItem) -> str:
    ut_lower = item.usage_type.lower()
    prod_lower = item.product_code.lower()
    if "datatransfer" in ut_lower or "natgateway" in ut_lower or "percluster" in ut_lower:
        return "not_covered"
    if "ebs:volume" in ut_lower or "volumeusage" in ut_lower or prod_lower == "amazonebs":
        return "storage"
    if prod_lower == "amazoneks" or "eks-ec2-" in ut_lower or "aws:eks:namespace" in {k.lower() for k in item.tags}:
        return "pod_compute"
    if prod_lower == "amazonec2" or "boxusage" in ut_lower or "spotusage" in ut_lower:
        return "own_node"
    return "other"


def reconcile_cur_with_k3(
    installation: dict[str, Any],
    streams: dict[str, dict[str, Any]],
    cur_items: list[CurLineItem],
    k3_records: list[K3UsageRecord],
    *,
    tombstones: set[str] | None = None,
) -> ReconciliationReport:
    """Reconciles sanitized AWS CUR 2.0 / SCAD items against K3 `betrieb/<stream>` records."""
    label_prefix = str(installation["labelPrefix"])
    stream_tag_key = f"{label_prefix}/stream"
    stream_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(stream_tag_key)}"
    system_namespaces = _installation_system_namespaces(installation)
    tombstone_set = set(tombstones or set())

    shared_pool_values: set[str] = {"shared", "control-plane", "system", "default"}
    for pool_kind in ("controlPlane", "shared"):
        for val in installation["pools"][pool_kind]["nodeSelector"].values():
            shared_pool_values.add(str(val))

    # Per-stream accumulators
    cur_pod_usage: dict[str, float] = {}
    cur_node_usage: dict[str, float] = {}
    cur_storage_usage: dict[str, float] = {}
    cur_cost_by_stream: dict[str, float] = {}

    anomalies: list[str] = []
    workspace_lines = 0
    tagged_workspace_lines = 0
    untagged_workspace_lines = 0
    excluded_installation_lines = 0
    not_covered_spec_lines = 0
    tagged_workspace_cost = 0.0
    untagged_workspace_cost = 0.0

    for item in cur_items:
        cat = _classify_line_category(item)
        if cat == "not_covered":
            not_covered_spec_lines += 1
            continue

        eks_ns = _lookup_tag(item.tags, ("aws:eks:namespace", "resource_tags_aws_eks_namespace"))
        pvc_ns = _lookup_tag(
            item.tags,
            (
                "kubernetes.io/created-for/pvc/namespace",
                "user:kubernetes.io/created-for/pvc/namespace",
                "resource_tags_user_kubernetes_io_created_for_pvc_namespace",
            ),
        )
        nodepool_tag = _lookup_tag(
            item.tags,
            ("karpenter.sh/nodepool", "user:karpenter.sh/nodepool", "resource_tags_user_karpenter_sh_nodepool"),
        )
        stream_tag = _lookup_tag(item.tags, (stream_tag_key, f"user:{stream_tag_key}", stream_tag_flat))

        if item.resource_scope == "installation":
            excluded_installation_lines += 1
            continue

        if cat == "pod_compute":
            if eks_ns in system_namespaces:
                excluded_installation_lines += 1
                continue
            workspace_lines += 1
            ns_stream = _stream_from_namespace(eks_ns)
            if ns_stream is None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"UNTAGGED_STREAM_RESOURCE {item.line_id}: pod compute line missing valid aws:eks:namespace=stream-<name> (got {eks_ns!r})"
                )
                continue
            if stream_tag is not None and stream_tag != ns_stream:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: aws:eks:namespace={eks_ns!r} conflicts with {stream_tag_key}={stream_tag!r}"
                )
                continue
            tagged_workspace_lines += 1
            tagged_workspace_cost += item.unblended_cost
            cur_pod_usage[ns_stream] = cur_pod_usage.get(ns_stream, 0.0) + item.usage_amount
            cur_cost_by_stream[ns_stream] = cur_cost_by_stream.get(ns_stream, 0.0) + item.unblended_cost

        elif cat == "own_node":
            if nodepool_tag in shared_pool_values and stream_tag is None:
                excluded_installation_lines += 1
                continue
            workspace_lines += 1
            np_stream = _stream_from_namespace(nodepool_tag)
            if np_stream is not None and stream_tag is not None:
                if np_stream != stream_tag:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: karpenter.sh/nodepool={nodepool_tag!r} conflicts with {stream_tag_key}={stream_tag!r}"
                    )
                    continue
                tagged_workspace_lines += 1
                tagged_workspace_cost += item.unblended_cost
                cur_node_usage[np_stream] = cur_node_usage.get(np_stream, 0.0) + item.usage_amount
                cur_cost_by_stream[np_stream] = cur_cost_by_stream.get(np_stream, 0.0) + item.unblended_cost
            elif np_stream is not None and stream_tag is None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"PARTIAL_OWN_NODE_TAGS {item.line_id}: own-pool node carries karpenter.sh/nodepool={nodepool_tag!r} but is missing {stream_tag_key}"
                )
            elif stream_tag is not None and np_stream is None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"PARTIAL_OWN_NODE_TAGS {item.line_id}: own-pool node carries {stream_tag_key}={stream_tag!r} but is missing karpenter.sh/nodepool=stream-{stream_tag}"
                )
            else:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"UNTAGGED_STREAM_RESOURCE {item.line_id}: EC2 instance missing karpenter.sh/nodepool and {stream_tag_key} tags"
                )

        elif cat == "storage":
            ns_val = pvc_ns or eks_ns
            if ns_val in system_namespaces and stream_tag is None:
                excluded_installation_lines += 1
                continue
            workspace_lines += 1
            ns_stream = _stream_from_namespace(ns_val)
            if ns_stream is not None and stream_tag is not None and ns_stream != stream_tag:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: volume namespace={ns_val!r} conflicts with {stream_tag_key}={stream_tag!r}"
                )
                continue
            resolved = ns_stream or (stream_tag if stream_tag and STREAM_NAME_RE.match(stream_tag) else None)
            if resolved is None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"UNTAGGED_STREAM_RESOURCE {item.line_id}: EBS volume missing stream-<name> PVC namespace or {stream_tag_key} tag"
                )
                continue
            tagged_workspace_lines += 1
            tagged_workspace_cost += item.unblended_cost
            cur_storage_usage[resolved] = cur_storage_usage.get(resolved, 0.0) + item.usage_amount
            cur_cost_by_stream[resolved] = cur_cost_by_stream.get(resolved, 0.0) + item.unblended_cost
        else:
            not_covered_spec_lines += 1

    # Aggregate K3 usage quantities by Stream and resource role
    k3_by_stream: dict[str, dict[str, int]] = {}
    for rec in k3_records:
        bucket = k3_by_stream.setdefault(rec.stream, {"cpu": 0, "memory": 0, "storage": 0, "ownNode": 0})
        bucket[rec.resource_role] += rec.quantity

    cur_streams = set(cur_pod_usage) | set(cur_node_usage) | set(cur_storage_usage)
    k3_streams = set(k3_by_stream)
    declared_streams = set(streams)

    # Check for orphan or tombstoned Streams appearing in billing or K3
    for s_name in sorted((cur_streams | k3_streams) - declared_streams):
        if s_name in tombstone_set:
            anomalies.append(f"TOMBSTONED_STREAM_ACTIVE {s_name}: tombstoned Stream still appears in CUR/K3")
        else:
            anomalies.append(f"ORPHAN_STREAM_BILLING {s_name}: undeclared Stream appears in CUR/K3")

    per_stream_results: list[StreamReconciliation] = []
    for s_name in sorted(declared_streams):
        s_decl = streams[s_name]
        lifecycle = str(s_decl["lifecycle"])
        pool = str(s_decl["pool"])
        awake = lifecycle in {"active", "draining"}

        pod_u = round(cur_pod_usage.get(s_name, 0.0), 6)
        node_u = round(cur_node_usage.get(s_name, 0.0), 6)
        vol_u = round(cur_storage_usage.get(s_name, 0.0), 6)
        cost_u = round(cur_cost_by_stream.get(s_name, 0.0), 6)

        k3_s = k3_by_stream.get(s_name, {"cpu": 0, "memory": 0, "storage": 0, "ownNode": 0})
        issues: list[str] = []

        # 1. Pod compute parity
        if awake:
            if pod_u <= 0.0:
                issues.append(f"PARITY_MISSING_CUR_POD_COMPUTE: awake Stream {s_name!r} has no CUR aws:eks:namespace usage")
            if k3_s["cpu"] <= 0 or k3_s["memory"] <= 0:
                issues.append(f"PARITY_MISSING_K3_COMPUTE: awake Stream {s_name!r} missing K3 cpu/memory usage under betrieb/{s_name}")
        else:
            if pod_u > 0.0 or k3_s["cpu"] > 0 or k3_s["memory"] > 0:
                issues.append(
                    f"PARITY_STOPPED_STREAM_COMPUTE: {lifecycle} Stream {s_name!r} should have zero pod compute (W33)"
                )

        # 2. Own-pool node parity
        if pool == "own":
            if not awake and (node_u > 0.0 or k3_s["ownNode"] > 0):
                issues.append(
                    f"PARITY_STOPPED_OWN_POOL_NODES: {lifecycle} own-pool Stream {s_name!r} should have zero own-pool node usage (W33)"
                )
            elif (node_u > 0.0) != (k3_s["ownNode"] > 0):
                issues.append(
                    f"PARITY_OWN_NODE_MISMATCH: own-pool Stream {s_name!r} CUR own_node={node_u} vs K3 ownNode={k3_s['ownNode']}"
                )
        else:
            if node_u > 0.0 or k3_s["ownNode"] > 0:
                issues.append(
                    f"PARITY_SHARED_STREAM_OWN_NODE: shared-pool Stream {s_name!r} unexpectedly billed own-pool node usage"
                )

        # 3. Control-plane / PVC storage parity (retained across all four lifecycle states per SPEC.md §4.6)
        if vol_u <= 0.0:
            issues.append(f"PARITY_MISSING_CUR_STORAGE: Stream {s_name!r} has no CUR EBS volume tag attribution")
        if k3_s["storage"] <= 0:
            issues.append(f"PARITY_MISSING_K3_STORAGE: Stream {s_name!r} missing K3 storage usage under betrieb/{s_name}")

        for issue in issues:
            anomalies.append(f"{s_name}: {issue}")

        per_stream_results.append(
            StreamReconciliation(
                stream=s_name,
                lifecycle=lifecycle,
                pool=pool,
                cur_pod_compute_usage=pod_u,
                cur_own_node_usage=node_u,
                cur_storage_usage=vol_u,
                cur_attributed_cost=cost_u,
                k3_cpu_quantity=k3_s["cpu"],
                k3_memory_quantity=k3_s["memory"],
                k3_storage_quantity=k3_s["storage"],
                k3_own_node_quantity=k3_s["ownNode"],
                parity_ok=(len(issues) == 0),
                issues=tuple(issues),
            )
        )

    coverage_ratio = (
        round(tagged_workspace_lines / workspace_lines, 6) if workspace_lines > 0 else 1.0
    )
    sorted_anomalies = tuple(sorted(anomalies))
    passed = len(sorted_anomalies) == 0 and all(s.parity_ok for s in per_stream_results)

    return ReconciliationReport(
        installation_name=str(installation["name"]),
        factory=str(installation["factory"]),
        label_prefix=label_prefix,
        total_cur_lines=len(cur_items),
        workspace_cur_lines=workspace_lines,
        tagged_workspace_lines=tagged_workspace_lines,
        untagged_workspace_lines=untagged_workspace_lines,
        excluded_installation_lines=excluded_installation_lines,
        not_covered_spec_lines=not_covered_spec_lines,
        tag_coverage_ratio=coverage_ratio,
        tagged_workspace_cost=round(tagged_workspace_cost, 6),
        untagged_workspace_cost=round(untagged_workspace_cost, 6),
        k3_records_processed=len(k3_records),
        per_stream=tuple(per_stream_results),
        anomalies=sorted_anomalies,
        passed=passed,
    )


def load_streams_from_dir(streams_dir: Path) -> dict[str, dict[str, Any]]:
    streams: dict[str, dict[str, Any]] = {}
    for p in sorted(streams_dir.glob("*.yaml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("stream"), dict):
            st = doc["stream"]
            streams[str(st["name"])] = st
    return streams


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reconcile sanitized AWS CUR 2.0 / SCAD exports against K3 hourly usage records."
    )
    parser.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml.")
    parser.add_argument("--streams-dir", type=Path, required=True, help="Directory of streams/*.yaml declarations.")
    parser.add_argument("--cur", type=Path, required=True, help="Sanitized CUR 2.0 CSV or JSON export.")
    parser.add_argument("--k3", type=Path, required=True, help="K3 hourly usage JSON export.")
    parser.add_argument("--tombstones", type=Path, default=None, help="Optional tombstones.yaml path.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    args = parser.parse_args(argv)

    inst_doc = yaml.safe_load(args.installation.read_text(encoding="utf-8"))
    if not isinstance(inst_doc, dict) or not isinstance(inst_doc.get("installation"), dict):
        print("error: --installation must contain top-level `installation` mapping", file=sys.stderr)
        return 2
    inst = inst_doc["installation"]

    tombstones: set[str] = set()
    if args.tombstones is not None and args.tombstones.exists():
        tb_doc = yaml.safe_load(args.tombstones.read_text(encoding="utf-8"))
        if isinstance(tb_doc, dict) and isinstance(tb_doc.get("tombstones"), list):
            tombstones = {str(x) for x in tb_doc["tombstones"]}

    streams = load_streams_from_dir(args.streams_dir)
    try:
        cur_items = load_cur_file(args.cur)
        k3_records = load_k3_file(args.k3, inst)
    except (UnsanitizedBillingInputError, K3ContractError) as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 3

    report = reconcile_cur_with_k3(inst, streams, cur_items, k3_records, tombstones=tombstones)
    if args.as_json:
        print(json.dumps(asdict(report), indent=2, sort_keys=True))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"cur-reconcile [{status}]: installation={report.installation_name} "
            f"coverage={report.tag_coverage_ratio:.2%} "
            f"streams={len(report.per_stream)} anomalies={len(report.anomalies)}"
        )
        for anom in report.anomalies:
            print(f"  ANOMALY: {anom}", file=sys.stderr)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
