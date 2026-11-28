#!/usr/bin/env python3
# Feature: WS10b
"""Sanitized AWS CUR 2.0 / Split Cost Allocation Data readback and K3 usage reconciler (SPEC.md §9; U13, W13, W21).

Parses sanitized AWS CUR 2.0 / Split Cost Allocation Data (SCAD) CSV or JSON exports —
both raw/flat resource-tag exports and the 37-column BCM CUR 2.0 projection of
SPEC.md §9.5 B2/B4 (`eks_namespace`, `karpenter_nodepool`, `installation_pvc`, `factory`,
`cell`, `stream`, `eks_cluster`) — for all three host cost-attribution sources of SPEC.md §9:
  1. Pod CPU/memory via `aws:eks:namespace` / `eks_namespace` (`stream-<name>`)
  2. Own-pool EC2 instances via Karpenter `karpenter.sh/nodepool` / `karpenter_nodepool`
     (`workspace-own-<name>`), without requiring `<labelPrefix>/stream` or `<labelPrefix>/pool`
     EC2 tags (still checking conflicts when optional tags are present, and still rejecting
     stream-tagged EC2 instances missing `karpenter.sh/nodepool`)
  3. EBS CSI volumes, snapshots, and Karpenter root volumes via B4 order (`aws:eks:namespace`,
     `karpenter.sh/nodepool` / `karpenter_nodepool`, `installation_pvc` of the form
     `<installation>/<namespace>/<pvc-name>` via `fabrik.example.org/installation-pvc` or
     `<labelPrefix>/installation-pvc`); in raw-CUR mode (when `labelPrefix != fabrik.example.org`),
     legacy `kubernetes.io/created-for/pvc/namespace` and `<labelPrefix>/stream` tags are also
     accepted with cross-tag conflict checks, while `fabrik.example.org/stream` is never read as a
     Stream attribution key (SPEC.md §9.5 B4).

Security & contract invariants:
  - Fail-closed sanitizer guard strictly rejects any unredacted 12-digit AWS account ID,
    AWS ARN containing an account number, ECR account hostname, unredacted account/invoice/
    billing-entity names, email addresses, or secret literals (without false-positiving on
    12-decimal-place fractional usage floats).
  - Strict W21 allowlist on K3 records admits ONLY exact schema keys and rejects any extra,
    price, or currency field (in any language) and any nested objects.
  - Per-(stream, hour_utc, resource_role) quantity parity check normalizes CUR usage units
    against `installation.core.usageKinds` within a stated tolerance (Vorschlag: 15%).
  - SCAD parent-EC2 / child-pod deduplication avoids double-counting own-pool costs when
    `split_line_item_parent_resource_id` references an own-pool EC2 instance (AWS parent/child
    sum identity verified on standing CUR 2.0 Parquet in docs/probe-results/scale-and-cost.md §3.3;
    own-pool dedup branch pending live own-pool CUR readback), and runs a 5% parent-sum residual
    check on own-pool parent EC2 instances whenever child SCAD lines report `split_line_item_unused_cost`.
"""

from __future__ import annotations

import argparse
import calendar
import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import io
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

import yaml

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
K8S_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
# Strict K3 UTC hour format per SPEC.md §9.4 (`YYYY-MM-DDTHHZ`, allowing `:00` / `:00:00` before `Z`).
UTC_HOUR_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2})(?::00(?::00)?)?Z$")
# CUR 2.0 Parquet-to-CSV/JSON export UTC timestamps (explicit UTC `Z`/`+00:00`/`-00:00`/`+0000`,
# or naive UTC timestamps as AWS CUR 2.0 documents `line_item_usage_start_date` in UTC — exact
# Parquet timezone serialization on the fresh 37-column delivery is *(unverified)* until PR 2).
CUR_UTC_HOUR_RE = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2})(?:T([0-9]{2})(?::00(?::00(?:\.0+)?)?)?| ([0-9]{2}):00(?::00(?:\.0+)?)?)(?:Z|[+-]00:?00)?$"
)
OWN_NODEPOOL_PREFIX = "workspace-own-"  # Matches WS3b charts/boundary/templates/nodepool.yaml
# shortcut: Installation base cost-allocation tag prefix (SPEC.md §9.5 B2/B4) is a fixed constant
# matching the installation base's CUR export (`kosten.tf`); parameterize via installation.yaml
# once a second installation base adopts a different base tag prefix.
BASE_TAG_PREFIX = "fabrik.example.org"
PROJECTED_TAG_COLUMNS: frozenset[str] = frozenset(
    {
        "factory",
        "cell",
        "stream",
        "task",
        "agent",
        "eks_cluster",
        "eks_namespace",
        "karpenter_nodepool",
        "installation_pvc",
    }
)
DEFAULT_QUANTITY_TOLERANCE_RATIO: float = 0.15  # Vorschlag: 15% tolerance between CUR and K3
SCAD_PARENT_RESIDUAL_TOLERANCE_RATIO: float = 0.05  # SPEC.md §9.2 scad_parent 5% acceptance gate
# Matches installation base ledger `cur_integrity.sql` (`unsupported_commitment_allocation`, SPEC.md §9.7):
# Savings Plan and RI amortisation lines fail closed until verified against real commitment data.
UNSUPPORTED_COMMITMENT_LINE_TYPES: frozenset[str] = frozenset(
    {
        "discountedusage",
        "rifee",
        "savingsplancoveredusage",
        "savingsplannegation",
        "savingsplanrecurringfee",
        "savingsplanupfrontfee",
    }
)

# Exact K3 record allowlist (H7 / W21).
ALLOWED_K3_KEYS: frozenset[str] = frozenset(
    {"idempotency_key", "factory", "stream", "task", "hour_utc", "usage_kind", "quantity"}
)
PRICE_HINT_RE = re.compile(
    r"(?:price|preis|cost|kosten|tarif|currency|waehrung|usd|eur|gbp|dollar|cent|bill|spend|amount|betrag)",
    re.IGNORECASE,
)
CURRENCY_SYMBOL_RE = re.compile(r"[$€£¥]")

# Fail-closed patterns for unredacted AWS account IDs, PII, and secrets (built without literal triggers).
AWS_ARN_ACCOUNT_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:", re.IGNORECASE)
AWS_ECR_ACCOUNT_RE = re.compile(r"\b\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com\b", re.IGNORECASE)
# EKS SCAD pod ARN UID segment (`arn:aws:eks:<region>:<redacted>:pod/<cluster>/<ns>/<pod>/<uuid>`)
# whose final 12 hex characters may legitimately consist solely of decimal digits; masked ONLY
# inside matching EKS pod ARNs and never in account or billing-identity columns.
EKS_POD_ARN_UID_RE = re.compile(
    r"(arn:aws[a-z-]*:eks:[a-z0-9-]+:[^:\s,\"']+:pod/(?:[A-Za-z0-9._-]+/){2,3})"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}"
    r"(?![0-9a-fA-F])",
    re.IGNORECASE,
)
# Negative lookaround on `.` prevents false positives on 12-digit decimal fractions (M4).
STANDALONE_12_DIGIT_RE = re.compile(r"(?<![A-Za-z0-9.])\d{12}(?![A-Za-z0-9.])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SECRET_LITERAL_RE = re.compile(
    r"\b(?:AK" + "IA|AS" + r"IA)[0-9A-Z]{16}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}|"
    r"-----BEGIN (?:[A-Z0-9 ]+ )?" + "PRIVATE" + r" KEY-----",
    re.IGNORECASE,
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
SENSITIVE_IDENTITY_COLUMNS: frozenset[str] = frozenset(
    {
        "bill_payer_account_name",
        "line_item_usage_account_name",
        "payer_account_name",
        "usage_account_name",
        "bill_invoice_id",
        "bill_billing_entity",
    }
)

# Exact canonical K3 units emitted by workspace-controller (SPEC.md §9, WS-INST-2)
# and their conversion factors from AWS CUR base units (vCPU-hour, GB-hour, instance-hour).
CANONICAL_USAGE_KIND_UNITS: dict[str, str] = {
    "cpu": "mcpu-s",
    "memory": "mib-s",
    "storage": "gib-h",
    "ownNode": "node-s",
}

_UNIT_FACTORS: dict[str, dict[str, float]] = {
    "cpu": {"mcpu-s": 3_600_000.0},
    "memory": {"mib-s": 1024.0 * 3600.0},
    "storage": {"gib-h": 1.0},
    "ownNode": {"node-s": 3600.0},
}


class UnsanitizedBillingInputError(ValueError):
    """Raised fail-closed whenever unredacted AWS account IDs, ARNs, PII, or secrets appear in input."""


class K3ContractError(ValueError):
    """Raised when a K3 usage record violates SPEC.md §§8.3, 9, or W21."""


def _sanitize_cur_tag_key(tag_key: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", tag_key).strip("_").lower()


def parse_valid_utc_hour(raw: str) -> str:
    """Validates a strict K3 calendar UTC hour (`YYYY-MM-DDTHH[:00[:00]]Z`, SPEC.md §9.4)."""
    m = UTC_HOUR_RE.match(raw.strip())
    if m is None:
        raise ValueError(f"invalid UTC hour timestamp {raw!r}")
    prefix = m.group(1)
    try:
        datetime.strptime(prefix, "%Y-%m-%dT%H")
    except ValueError as exc:
        raise ValueError(f"impossible calendar UTC hour {raw!r}: {exc}") from exc
    return f"{prefix}Z"


def parse_cur_utc_hour(raw: str) -> str:
    """Validates a CUR 2.0 export UTC hour (ISO-8601 UTC or naive UTC Parquet timestamp) -> YYYY-MM-DDTHHZ."""
    text = raw.strip()
    m = CUR_UTC_HOUR_RE.match(text)
    if m is None:
        raise ValueError(f"invalid CUR UTC hour timestamp {raw!r}")
    # Reject bare `YYYY-MM-DDTHH` without `Z` or `:00` minutes to avoid ambiguous shorthand.
    if m.group(2) is not None and len(text) == 13:
        raise ValueError(f"invalid CUR UTC hour timestamp {raw!r}")
    date_part = m.group(1)
    hour_part = m.group(2) or m.group(3)
    prefix = f"{date_part}T{hour_part}"
    try:
        datetime.strptime(prefix, "%Y-%m-%dT%H")
    except ValueError as exc:
        raise ValueError(f"impossible calendar CUR UTC hour {raw!r}: {exc}") from exc
    return f"{prefix}Z"


def scan_for_unredacted_aws_identifiers(raw_text: str, *, source: str = "<input>") -> list[str]:
    """Scans raw text line-by-line for unredacted AWS account numbers, ARNs, emails, or secrets."""
    findings: list[str] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        loc = f"{source}:{line_no}"
        if AWS_ARN_ACCOUNT_RE.search(line):
            findings.append(f"UNREDACTED_AWS_ARN {loc}: ARN containing 12-digit AWS account ID is forbidden")
        if AWS_ECR_ACCOUNT_RE.search(line):
            findings.append(f"UNREDACTED_AWS_ECR {loc}: ECR URL containing 12-digit AWS account ID is forbidden")
        if STANDALONE_12_DIGIT_RE.search(EKS_POD_ARN_UID_RE.sub(r"\1<pod-uid>", line)):
            findings.append(f"UNREDACTED_AWS_ACCOUNT_ID {loc}: 12-digit AWS account number is forbidden")
        if EMAIL_RE.search(line):
            findings.append(f"UNREDACTED_EMAIL {loc}: email address is forbidden in sanitized billing data")
        if SECRET_LITERAL_RE.search(line):
            findings.append(f"UNREDACTED_SECRET {loc}: secret token or private key literal is forbidden")
    return findings


def assert_sanitized_text(raw_text: str, *, source: str = "<input>") -> None:
    findings = scan_for_unredacted_aws_identifiers(raw_text, source=source)
    if findings:
        raise UnsanitizedBillingInputError("; ".join(findings))


def _scan_value_recursive(
    val: Any,
    path: str,
    findings: list[str],
    *,
    in_account_col: bool = False,
    in_sensitive_identity_col: bool = False,
) -> None:
    if isinstance(val, dict):
        for k, v in val.items():
            key_str = str(k)
            low = key_str.lower()
            _scan_value_recursive(
                v,
                f"{path}.{key_str}",
                findings,
                in_account_col=(low in ACCOUNT_COLUMN_NAMES),
                in_sensitive_identity_col=(low in SENSITIVE_IDENTITY_COLUMNS),
            )
        return
    if isinstance(val, list):
        for idx, item in enumerate(val):
            _scan_value_recursive(
                item,
                f"{path}[{idx}]",
                findings,
                in_account_col=in_account_col,
                in_sensitive_identity_col=in_sensitive_identity_col,
            )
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
    text_for_standalone = (
        text
        if (in_account_col or in_sensitive_identity_col)
        else EKS_POD_ARN_UID_RE.sub(r"\1<pod-uid>", text)
    )
    if STANDALONE_12_DIGIT_RE.search(text_for_standalone):
        findings.append(f"UNREDACTED_AWS_ACCOUNT_ID {path}: 12-digit AWS account number is forbidden")
    if EMAIL_RE.search(text):
        findings.append(f"UNREDACTED_EMAIL {path}: email address is forbidden in sanitized billing data")
    if in_account_col:
        digits_only = re.sub(r"[^0-9]", "", text)
        if len(digits_only) == 12:
            findings.append(f"UNREDACTED_ACCOUNT_COLUMN {path}: account column holds 12-digit account ID")
    if in_sensitive_identity_col and not text.upper().startswith("REDACTED"):
        findings.append(
            f"UNREDACTED_BILLING_IDENTITY {path}: sensitive billing identity column must be omitted or REDACTED*"
        )
    if SECRET_LITERAL_RE.search(text):
        findings.append(f"UNREDACTED_SECRET {path}: secret token or private key literal is forbidden")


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
    parent_resource_id: str | None
    hour_utc: str | None
    tags: dict[str, str]
    resource_scope: str  # "workspace" | "installation" | "auto"
    unused_cost: float | None = None
    line_item_type: str = ""
    pricing_unit: str = ""
    billing_period_hours: float | None = None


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
    cur_pod_cpu_usage: float
    cur_pod_memory_usage: float
    cur_own_node_usage: float
    cur_storage_usage: float
    cur_pod_compute_cost: float
    cur_own_node_cost: float
    cur_storage_cost: float
    cur_net_attributed_cost: float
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
    quantity_tolerance_ratio: float
    total_cur_lines: int
    workspace_cur_lines: int
    tagged_workspace_lines: int
    untagged_workspace_lines: int
    excluded_installation_lines: int
    not_covered_spec_lines: int
    scad_deduplicated_child_lines: int
    tag_coverage_ratio: float
    tagged_workspace_cost: float
    untagged_workspace_cost: float
    k3_records_processed: int
    per_stream: tuple[StreamReconciliation, ...]
    anomalies: tuple[str, ...]
    passed: bool
    system_namespaces: tuple[str, ...] = ()
    extra_system_namespaces: tuple[str, ...] = ()


def _is_nan_or_inf(val: Any) -> bool:
    return isinstance(val, float) and (math.isnan(val) or math.isinf(val))


def _nonempty_field(val: Any) -> bool:
    if val is None or _is_nan_or_inf(val):
        return False
    if isinstance(val, str):
        return bool(val.strip())
    return True


def _extract_tags_from_row(row: dict[str, Any]) -> dict[str, str]:
    tags: dict[str, str] = {}

    raw_tags = row.get("resource_tags")
    if isinstance(raw_tags, str) and raw_tags.strip():
        parsed = json.loads(raw_tags)
        if not isinstance(parsed, dict):
            raise ValueError("resource_tags JSON string must decode to an object")
        for k, v in parsed.items():
            if _nonempty_field(v):
                tags[str(k)] = str(v).strip()
    elif isinstance(raw_tags, dict):
        for k, v in raw_tags.items():
            if _nonempty_field(v):
                tags[str(k)] = str(v).strip()

    for col, val in row.items():
        if not _nonempty_field(val):
            continue
        col_str = str(col)
        col_low = col_str.lower()
        sval = str(val).strip()
        if col_str.startswith("resource_tags_aws_"):
            suffix = col_str[len("resource_tags_aws_") :]
            tags.setdefault(f"aws:{suffix.replace('_', ':')}", sval)
            tags[col_low] = sval
        elif col_str.startswith("resource_tags_user_"):
            tags[col_low] = sval
        elif col_low in PROJECTED_TAG_COLUMNS:
            tags[col_low] = sval

    return tags


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None:
        return default
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return default
        parsed = float(stripped)
    else:
        parsed = float(val)
    if math.isnan(parsed) or math.isinf(parsed):
        raise ValueError(f"non-finite numeric value {val!r} in CUR row")
    return parsed


CUR_TIMESTAMP_RE = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2})(?:[T ]([0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)?(?:Z|[+-]00:?00)?)?$"
)


def _parse_cur_utc_datetime(raw: str) -> datetime:
    text = raw.strip()
    m = CUR_TIMESTAMP_RE.match(text)
    if m is None:
        raise ValueError(f"invalid CUR UTC timestamp {raw!r}")
    time_part = m.group(2) or "00:00:00"
    return datetime.strptime(f"{m.group(1)}T{time_part}", "%Y-%m-%dT%H:%M:%S").replace(
        tzinfo=timezone.utc
    )


def _compute_billing_period_hours(row: dict[str, Any], hour_utc: str | None) -> float | None:
    start_raw = row.get("bill_billing_period_start_date")
    end_raw = row.get("bill_billing_period_end_date")
    has_start = _nonempty_field(start_raw)
    has_end = _nonempty_field(end_raw)
    if has_start != has_end:
        raise ValueError(
            "incomplete bill_billing_period_{start,end}_date pair: both start and end dates must be set together"
        )
    if has_start and has_end:
        start_dt = _parse_cur_utc_datetime(str(start_raw))
        end_dt = _parse_cur_utc_datetime(str(end_raw))
        delta_secs = (end_dt - start_dt).total_seconds()
        if delta_secs <= 0:
            raise ValueError(
                f"bill_billing_period_end_date ({end_raw!r}) must be later than start date ({start_raw!r})"
            )
        if round(delta_secs) % 3600 == 3599:
            delta_secs = float(round(delta_secs) + 1)
        return delta_secs / 3600.0
    if hour_utc is not None:
        year = int(hour_utc[0:4])
        month = int(hour_utc[5:7])
        return float(calendar.monthrange(year, month)[1] * 24)
    return None


def _row_to_cur_line(row: dict[str, Any], idx: int) -> CurLineItem:
    raw_line_id = row.get("identity_line_item_id")
    if not _nonempty_field(raw_line_id):
        raw_line_id = row.get("line_id")
    line_id = str(raw_line_id).strip() if _nonempty_field(raw_line_id) else f"line-{idx}"
    raw_prod = row.get("line_item_product_code")
    if not _nonempty_field(raw_prod):
        raw_prod = row.get("product_code")
    product_code = str(raw_prod).strip() if _nonempty_field(raw_prod) else ""
    raw_ut = row.get("line_item_usage_type")
    if not _nonempty_field(raw_ut):
        raw_ut = row.get("usage_type")
    usage_type = str(raw_ut).strip() if _nonempty_field(raw_ut) else ""
    raw_lt = row.get("line_item_line_item_type")
    if not _nonempty_field(raw_lt):
        raw_lt = row.get("line_type")
    line_item_type = str(raw_lt).strip() if _nonempty_field(raw_lt) else ""
    raw_pu = row.get("pricing_unit")
    pricing_unit = str(raw_pu).strip() if _nonempty_field(raw_pu) else ""

    raw_res_id = row.get("line_item_resource_id")
    if not _nonempty_field(raw_res_id):
        raw_res_id = row.get("resource_id")
    resource_id = str(raw_res_id).strip() if _nonempty_field(raw_res_id) else ""
    parent_raw = row.get("split_line_item_parent_resource_id")
    parent_resource_id = str(parent_raw).strip() if _nonempty_field(parent_raw) else None

    # AWS 37-column CUR 2.0 Parquet emits 0.0 (not NULL) in split_line_item_split_{usage,cost}
    # on non-SCAD AmazonEC2 (EBS / EC2 instance) and non-SCAD AmazonEKS (perCluster) rows where
    # split_line_item_parent_resource_id is NULL; only consume split_* fields on genuine SCAD pod rows.
    is_scad_split_row = (
        parent_resource_id is not None
        or "eks-ec2-" in usage_type.lower()
    )

    split_usage = row.get("split_line_item_split_usage")
    if is_scad_split_row and _nonempty_field(split_usage):
        usage_amount = _to_float(split_usage)
    else:
        raw_usage = row.get("line_item_usage_amount")
        if not _nonempty_field(raw_usage):
            raw_usage = row.get("usage_amount")
        usage_amount = _to_float(raw_usage) if _nonempty_field(raw_usage) else 0.0

    split_cost = row.get("split_line_item_split_cost")
    if is_scad_split_row and _nonempty_field(split_cost):
        unblended_cost = _to_float(split_cost)
    else:
        raw_cost = row.get("line_item_unblended_cost")
        if not _nonempty_field(raw_cost):
            raw_cost = row.get("unblended_cost")
        unblended_cost = _to_float(raw_cost) if _nonempty_field(raw_cost) else 0.0

    split_unused = row.get("split_line_item_unused_cost")
    unused_cost = _to_float(split_unused) if (is_scad_split_row and _nonempty_field(split_unused)) else None

    start_raw = row.get("line_item_usage_start_date")
    if not _nonempty_field(start_raw):
        start_raw = row.get("hour_utc")
    hour_utc = parse_cur_utc_hour(str(start_raw)) if _nonempty_field(start_raw) else None
    billing_period_hours = _compute_billing_period_hours(row, hour_utc)

    raw_scope = row.get("resource_scope")
    scope = str(raw_scope).strip().lower() if _nonempty_field(raw_scope) else "auto"
    if scope not in {"auto", "workspace", "installation"}:
        raise ValueError(f"invalid resource_scope {scope!r} on line {line_id!r}")
    return CurLineItem(
        line_id=line_id,
        product_code=product_code,
        usage_type=usage_type,
        usage_amount=usage_amount,
        unblended_cost=unblended_cost,
        resource_id=resource_id,
        parent_resource_id=parent_resource_id,
        hour_utc=hour_utc,
        tags=_extract_tags_from_row(row),
        resource_scope=scope,
        unused_cost=unused_cost,
        line_item_type=line_item_type,
        pricing_unit=pricing_unit,
        billing_period_hours=billing_period_hours,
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
    """Validates K3 hourly usage records via exact key allowlist (H7/W21) and SPEC.md §§8.3, 9."""
    expected_factory = str(installation["factory"])
    usage_kinds_cfg = installation["core"]["usageKinds"]
    kind_name_to_role: dict[str, str] = {
        str(spec["name"]): role for role, spec in usage_kinds_cfg.items()
    }

    seen_by_key: dict[tuple[str, str, str, str], tuple[str, str, int]] = {}
    out: list[K3UsageRecord] = []

    for idx, rec in enumerate(raw_records):
        if not isinstance(rec, dict):
            raise K3ContractError(f"k3[{idx}]: record must be a mapping")

        # Strict W21 exact key allowlist (H7): reject ANY extra key (English, German, or nested).
        extra_keys = sorted(set(rec.keys()) - ALLOWED_K3_KEYS)
        if extra_keys:
            if any(PRICE_HINT_RE.search(str(k)) for k in extra_keys):
                raise K3ContractError(
                    f"W21_PRICE_IN_K3_RECORD k3[{idx}]: forbidden price/currency field(s) {extra_keys}"
                )
            raise K3ContractError(
                f"W21_UNEXPECTED_K3_FIELD k3[{idx}]: undeclared K3 field(s) {extra_keys} "
                f"(allowed: {sorted(ALLOWED_K3_KEYS)})"
            )

        missing_keys = sorted(ALLOWED_K3_KEYS - set(rec.keys()))
        if missing_keys:
            raise K3ContractError(f"k3[{idx}]: missing required field(s) {missing_keys}")

        for str_key in ("idempotency_key", "factory", "stream", "task", "hour_utc", "usage_kind"):
            val = rec[str_key]
            if not isinstance(val, str) or not val.strip():
                raise K3ContractError(f"k3[{idx}]: field {str_key!r} must be a non-empty string")
            if CURRENCY_SYMBOL_RE.search(val):
                raise K3ContractError(
                    f"W21_PRICE_IN_K3_RECORD k3[{idx}]: currency symbol forbidden in {str_key!r}"
                )

        idem_key = rec["idempotency_key"]
        factory = rec["factory"]
        stream = rec["stream"]
        task = rec["task"]
        hour_raw = rec["hour_utc"]
        usage_kind = rec["usage_kind"]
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
        try:
            hour_key = parse_valid_utc_hour(hour_raw)
        except ValueError as exc:
            raise K3ContractError(f"k3[{idx}]: {exc}") from exc

        role = kind_name_to_role.get(usage_kind)
        if role is None:
            raise K3ContractError(
                f"k3[{idx}]: undeclared usage_kind {usage_kind!r} (allowed: {sorted(kind_name_to_role)})"
            )

        # M5: idempotency_key must be single-segment (no `/`, matching `nexus_v2` `kernel-core`
        # segment rules): either batch form `host-usage.<factory>.<stream>.<hour>` or per-kind
        # flattened form `host-usage.<factory>.<stream>.<hour>.<exact usage_kind>`.
        expected_batch_key = f"host-usage.{factory}.{stream}.{hour_key}"
        expected_kind_key = f"{expected_batch_key}.{usage_kind}"
        if idem_key not in {expected_batch_key, expected_kind_key}:
            raise K3ContractError(
                f"k3[{idx}]: idempotency_key {idem_key!r} must equal {expected_batch_key!r} "
                f"or {expected_kind_key!r}"
            )

        if type(qty) is not int or qty < 0:
            raise K3ContractError(
                f"k3[{idx}]: quantity must be a non-negative integer, found {qty!r} ({type(qty).__name__})"
            )

        dedup_key = (factory, stream, hour_key, usage_kind)
        payload_sig = (idem_key, task, qty)
        if dedup_key in seen_by_key:
            if seen_by_key[dedup_key] != payload_sig:
                raise K3ContractError(
                    f"K3_IDEMPOTENCY_CONFLICT k3[{idx}]: key {idem_key!r} replayed with different payload"
                )
            continue
        seen_by_key[dedup_key] = payload_sig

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


def _installation_system_namespaces(
    installation: dict[str, Any],
    *,
    extra_system_namespaces: set[str] | None = None,
) -> set[str]:
    """Derives all non-Stream core/Zentrale/host-addon system namespaces dynamically from installation.yaml."""
    ns_set: set[str] = {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "karpenter",
        "cert-manager",
        "external-secrets",
        "kata-system",
        "kosten",
    }
    ns_set.add(str(installation["delivery"]["namespace"]))
    ns_set.add(str(installation["controller"]["namespace"]))
    entry_cfg = installation["entry"]
    ns_set.add(str(entry_cfg["dataPlaneNamespace"]))
    entry_gw = entry_cfg.get("gateway")
    if isinstance(entry_gw, str) and "/" in entry_gw:
        gw_ns = entry_gw.split("/", 1)[0].strip()
        if gw_ns:
            ns_set.add(gw_ns)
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
    budgets_cfg = installation.get("budgets")
    if isinstance(budgets_cfg, dict):
        spend_cm = budgets_cfg.get("spendConfigMap")
        if isinstance(spend_cm, dict):
            scm_ns = spend_cm.get("namespace")
            if isinstance(scm_ns, str) and scm_ns.strip():
                ns_set.add(scm_ns.strip())
    core = installation.get("core")
    if isinstance(core, dict):
        adapters_cfg = core.get("adapters")
        if isinstance(adapters_cfg, dict):
            cred_gw = adapters_cfg.get("credentialGateway")
            if isinstance(cred_gw, dict):
                cred_gw_svc = cred_gw.get("service")
                if isinstance(cred_gw_svc, str) and "/" in cred_gw_svc:
                    cred_gw_ns = cred_gw_svc.split("/", 1)[0].strip()
                    if cred_gw_ns:
                        ns_set.add(cred_gw_ns)
            for adapter in adapters_cfg.get("declared") or ():
                if isinstance(adapter, dict) and isinstance(adapter.get("name"), str) and adapter["name"].strip():
                    ns_set.add(f"adapter-{adapter['name'].strip()}")
        for sched in core.get("schedulers") or ():
            if isinstance(sched, dict) and isinstance(sched.get("name"), str) and sched["name"].strip():
                ns_set.add(f"scheduler-{sched['name'].strip()}")
    if extra_system_namespaces:
        for raw_ns in extra_system_namespaces:
            ns = raw_ns.strip()
            if not ns:
                continue
            if ns.startswith("stream-") or not DNS_LABEL_RE.match(ns):
                raise ValueError(
                    f"invalid extra system namespace {raw_ns!r}: must be a non-stream DNS label"
                )
            ns_set.add(ns)
    for ns in sorted(ns_set):
        if ns.startswith("stream-"):
            raise ValueError(
                f"invalid system namespace {ns!r}: system namespaces must not use reserved stream-* prefix"
            )
    return ns_set


def _lookup_tag(tags: dict[str, str], candidates: tuple[str, ...]) -> str | None:
    lower_map = {k.lower(): v for k, v in tags.items()}
    for cand in candidates:
        val = lower_map.get(cand.lower())
        if val:
            return val
    return None


def _lookup_unique_tag(
    tags: dict[str, str],
    candidates: tuple[str, ...],
) -> tuple[str | None, tuple[tuple[str, str], ...]]:
    """Looks up a tag across candidate forms, returning conflicts fail-closed if distinct values disagree."""
    lower_map = {k.lower(): v for k, v in tags.items()}
    seen_keys: set[str] = set()
    found: list[tuple[str, str]] = []
    for cand in candidates:
        low = cand.lower()
        if low in seen_keys:
            continue
        seen_keys.add(low)
        val = lower_map.get(low)
        if val:
            found.append((cand, val))
    if not found:
        return None, ()
    distinct_vals = {v for _, v in found}
    if len(distinct_vals) > 1:
        return None, tuple(found)
    return found[0][1], ()


def _parse_installation_pvc(raw: str) -> tuple[str, str, str] | None:
    """Parses `<installation>/<namespace>/<pvc-name>` per SPEC.md §9.5 B2/B4."""
    parts = raw.split("/")
    if len(parts) != 3:
        return None
    inst_part, ns_part, pvc_part = parts
    if not (
        DNS_LABEL_RE.match(inst_part)
        and DNS_LABEL_RE.match(ns_part)
        and K8S_NAME_RE.match(pvc_part)
    ):
        return None
    return inst_part, ns_part, pvc_part


def _stream_from_namespace(ns: str | None) -> str | None:
    if not ns or not ns.startswith("stream-"):
        return None
    candidate = ns[len("stream-") :]
    if STREAM_NAME_RE.match(candidate):
        return candidate
    return None


def _stream_from_own_nodepool(np_name: str | None) -> str | None:
    if not np_name or not np_name.startswith(OWN_NODEPOOL_PREFIX):
        return None
    candidate = np_name[len(OWN_NODEPOOL_PREFIX) :]
    if STREAM_NAME_RE.match(candidate):
        return candidate
    return None


def _is_system_namespace(ns: str | None, system_namespaces: set[str]) -> bool:
    """Checks declared system namespaces plus retired `adapter-*` / `scheduler-*` namespaces (SPEC.md §9.1/§9.7)."""
    if not ns:
        return False
    if ns in system_namespaces:
        return True
    if (ns.startswith("adapter-") or ns.startswith("scheduler-")) and DNS_LABEL_RE.match(ns):
        return True
    return False


def _classify_line_category(item: CurLineItem) -> str:
    # Commitment line types are refused fail-closed earlier (`UNSUPPORTED_COMMITMENT_ALLOCATION`);
    # non-usage billing adjustments (Tax, Credit, Refund, Fee, EdpDiscount, BundledDiscount,
    # PrivateRateDiscount) stay `not_covered` while empty (legacy fixtures) or `Usage` enter attribution.
    lt_lower = item.line_item_type.lower()
    if lt_lower not in {"", "usage"}:
        return "not_covered"
    ut_lower = item.usage_type.lower()
    prod_lower = item.product_code.lower()
    if (
        "datatransfer" in ut_lower
        or "natgateway" in ut_lower
        or "percluster" in ut_lower
        or "-aws-out-bytes" in ut_lower
        or "-aws-in-bytes" in ut_lower
        or prod_lower == "awsdatatransfer"
    ):
        return "not_covered"
    # M3: EBS volumes AND EBS snapshots both belong to storage (never own_node).
    if (
        "ebs:volume" in ut_lower
        or "ebs:snapshot" in ut_lower
        or "volumeusage" in ut_lower
        or "snapshotusage" in ut_lower
        or prod_lower == "amazonebs"
    ):
        return "storage"
    tag_keys_lower = {k.lower() for k in item.tags}
    if (
        prod_lower == "amazoneks"
        or "eks-ec2-" in ut_lower
        or item.parent_resource_id is not None
        or "aws:eks:namespace" in tag_keys_lower
        or "eks_namespace" in tag_keys_lower
    ):
        return "pod_compute"
    if prod_lower == "amazonec2" or "boxusage" in ut_lower or "spotusage" in ut_lower:
        return "own_node"
    return "other"


def _pod_compute_subrole(usage_type: str) -> str:
    ut = usage_type.lower()
    if "gb-hour" in ut or "mem" in ut or "ram" in ut:
        return "memory"
    return "cpu"


def _convert_cur_usage_to_k3_units(role: str, cur_amount: float, declared_unit: str) -> float | None:
    unit_map = _UNIT_FACTORS.get(role, {})
    factor = unit_map.get(declared_unit)
    if factor is None:
        return None
    return cur_amount * factor


def _normalize_storage_usage_gib_h(item: CurLineItem) -> tuple[float | None, str | None]:
    """Converts EBS CUR volume usage into GiB-hours for K3 `gib-h` PVC capacity parity.

    Returns `(gib_h, anomaly_or_none)`:
      - EBS snapshot lines (`EBS:SnapshotUsage`, `SnapshotUsage`) -> `(None, None)` so snapshot
        cost is attributed to the Stream while K3 PVC capacity (`gib-h`, SPEC.md §9.4) stays
        unpolluted by backup snapshots (matching own-pool root volumes).
      - `pricing_unit` empty or `GB-Hr`/`GiB-Hr`/`gib-h` -> `item.usage_amount` (already GiB-hours).
      - `pricing_unit` `GB-Mo`/`GiB-Mo` (standard AWS `EUC1-EBS:VolumeUsage.gp3`; calendar-month
        hour proration & EBS GB=GiB assumption pending live U13 storage readback) -> multiplies by
        billing-period hours (`bill_billing_period_{start,end}_date` or calendar month hours).
      - Non-capacity EBS charge units (`IOPS-Mo`, `GiBps-mo`, `MBps-mo`, `Requests`, `IOs`;
        exact live unit strings beyond `GB-Mo` pending U13 readback) -> `(None, None)` so cost is
        attributed to the Stream without distorting `gib-h` capacity parity.
      - Any other unrecognized pricing unit -> fail-closed anomaly.
    """
    ut = item.usage_type.strip().lower()
    if "ebs:snapshot" in ut or "snapshotusage" in ut:
        return None, None
    pu = item.pricing_unit.strip().lower()
    if pu in {"", "gb-hr", "gib-hr", "gb-hour", "gib-hour", "gib-h", "gb-h"}:
        return item.usage_amount, None
    if pu in {"gb-mo", "gib-mo"}:
        if item.billing_period_hours is None or item.billing_period_hours <= 0.0:
            return None, (
                f"MISSING_BILLING_PERIOD_HOURS {item.line_id}: pricing_unit={item.pricing_unit!r} "
                "requires bill_billing_period_{start,end}_date or line_item_usage_start_date to convert to gib-h"
            )
        return item.usage_amount * item.billing_period_hours, None
    if pu in {"iops-mo", "gibps-mo", "mbps-mo", "requests", "ios"}:
        return None, None
    return None, (
        f"UNSUPPORTED_STORAGE_PRICING_UNIT {item.line_id}: unrecognized storage pricing_unit={item.pricing_unit!r}"
    )


def _normalize_own_node_instance_hours(item: CurLineItem) -> tuple[float | None, str | None]:
    """Extracts EC2 instance-hours for K3 `ownNode` (`node-s`) parity on own-pool rows.

    Returns `(instance_hours, anomaly_or_none)`:
      - Burstable T-family CPU credit charges (`CPUCredits`, e.g. `EUC1-CPUCredits:t3a`,
        `pricing_unit="vCPU-Hours"`) -> `(None, None)` so burst credit cost is attributed to the
        Stream's own-pool node cost without inflating K3 `node-s` instance-hour parity or the
        SCAD parent instance-hour residual sum (unverified pending live U13 parity writeup).
      - Standard EC2 instance-hour units (`""`, `Hrs`, `Hours`, `Hour`) -> `item.usage_amount`.
      - Any other unrecognized pricing unit -> fail-closed anomaly.
    """
    ut = item.usage_type.strip().lower()
    if "cpucredit" in ut:
        return None, None
    pu = item.pricing_unit.strip().lower()
    if pu in {"", "hrs", "hours", "hour"}:
        return item.usage_amount, None
    return None, (
        f"UNSUPPORTED_OWN_NODE_PRICING_UNIT {item.line_id}: unrecognized own-node pricing_unit={item.pricing_unit!r}"
    )


def reconcile_cur_with_k3(
    installation: dict[str, Any],
    streams: dict[str, dict[str, Any]],
    cur_items: list[CurLineItem],
    k3_records: list[K3UsageRecord],
    *,
    tombstones: set[str] | None = None,
    quantity_tolerance_ratio: float = DEFAULT_QUANTITY_TOLERANCE_RATIO,
    extra_system_namespaces: set[str] | None = None,
) -> ReconciliationReport:
    """Reconciles sanitized AWS CUR 2.0 / SCAD items against K3 `betrieb/<stream>` records."""
    if not (0.0 <= quantity_tolerance_ratio <= 1.0):
        raise ValueError(f"quantity_tolerance_ratio must be in [0.0, 1.0], got {quantity_tolerance_ratio!r}")

    expected_inst_name = str(installation["name"])
    expected_factory = str(installation["factory"])
    label_prefix = str(installation["labelPrefix"])
    stream_tag_key = f"{label_prefix}/stream"
    pool_tag_key = f"{label_prefix}/pool"
    pvc_tag_key = f"{label_prefix}/installation-pvc"
    inst_tag_key = f"{label_prefix}/installation"
    factory_tag_key = f"{label_prefix}/factory"
    stream_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(stream_tag_key)}"
    pool_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(pool_tag_key)}"
    pvc_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(pvc_tag_key)}"
    inst_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(inst_tag_key)}"
    factory_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(factory_tag_key)}"

    base_pvc_tag_key = f"{BASE_TAG_PREFIX}/installation-pvc"
    base_pvc_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(base_pvc_tag_key)}"
    base_inst_tag_key = f"{BASE_TAG_PREFIX}/installation"
    base_inst_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(base_inst_tag_key)}"
    base_factory_tag_key = f"{BASE_TAG_PREFIX}/factory"
    base_factory_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(base_factory_tag_key)}"
    base_stream_tag_key = f"{BASE_TAG_PREFIX}/stream"
    base_stream_tag_flat = f"resource_tags_user_{_sanitize_cur_tag_key(base_stream_tag_key)}"

    installation_pvc_candidates = (
        "installation_pvc",
        base_pvc_tag_key,
        f"user:{base_pvc_tag_key}",
        base_pvc_tag_flat,
        pvc_tag_key,
        f"user:{pvc_tag_key}",
        pvc_tag_flat,
    )
    cell_tag_candidates = (
        "cell",
        base_inst_tag_key,
        f"user:{base_inst_tag_key}",
        base_inst_tag_flat,
        inst_tag_key,
        f"user:{inst_tag_key}",
        inst_tag_flat,
    )
    factory_tag_candidates = (
        "factory",
        base_factory_tag_key,
        f"user:{base_factory_tag_key}",
        base_factory_tag_flat,
        factory_tag_key,
        f"user:{factory_tag_key}",
        factory_tag_flat,
    )
    system_namespaces = _installation_system_namespaces(
        installation, extra_system_namespaces=extra_system_namespaces
    )
    tombstone_set = set(tombstones or set())
    usage_kinds_cfg = installation["core"]["usageKinds"]

    # Accumulators per stream and per (stream, hour, role)
    cur_cpu_by_stream: dict[str, float] = {}
    cur_mem_by_stream: dict[str, float] = {}
    cur_node_by_stream: dict[str, float] = {}
    cur_storage_by_stream: dict[str, float] = {}

    cur_pod_cost_by_stream: dict[str, float] = {}
    cur_node_cost_by_stream: dict[str, float] = {}
    cur_storage_cost_by_stream: dict[str, float] = {}
    own_node_instance_ids_by_stream: dict[str, set[str]] = {}
    own_node_parent_cost_by_id_hour: dict[tuple[str, str | None], float] = {}
    scad_child_total_by_parent_hour: dict[tuple[str, str | None], float] = {}
    scad_has_unused_by_parent_hour: set[tuple[str, str | None]] = set()
    pod_cost_items: list[tuple[str, str | None, float]] = []  # (stream, parent_resource_id, cost)

    cur_by_hour_role: dict[tuple[str, str, str], float] = {}

    anomalies: list[str] = []
    workspace_lines = 0
    tagged_workspace_lines = 0
    untagged_workspace_lines = 0
    excluded_installation_lines = 0
    not_covered_spec_lines = 0
    tagged_workspace_cost = 0.0
    untagged_workspace_cost = 0.0

    for item in cur_items:
        cell_tag, cell_conflicts = _lookup_unique_tag(item.tags, cell_tag_candidates)
        if cell_conflicts:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(f"TAG_CONFLICT {item.line_id}: conflicting installation/cell tags {cell_conflicts!r}")
            continue
        if cell_tag is not None and cell_tag != expected_inst_name:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(
                f"FOREIGN_INSTALLATION_ROW {item.line_id}: installation/cell tag {cell_tag!r} != {expected_inst_name!r}"
            )
            continue

        # Matches ledger `cur_zeilen.sql:60` / `cur_integrity.sql:12`: installation cluster name equals installation.name (`cell`).
        eks_cluster_tag, eks_cluster_conflicts = _lookup_unique_tag(
            item.tags,
            ("eks_cluster", "aws:eks:cluster-name", "resource_tags_aws_eks_cluster_name"),
        )
        if eks_cluster_conflicts:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(f"TAG_CONFLICT {item.line_id}: conflicting eks_cluster tags {eks_cluster_conflicts!r}")
            continue
        if eks_cluster_tag is not None and eks_cluster_tag != expected_inst_name:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(
                f"FOREIGN_INSTALLATION_ROW {item.line_id}: eks_cluster tag {eks_cluster_tag!r} != {expected_inst_name!r}"
            )
            continue

        # Enforced across all rows including pod lines per SPEC.md D10 (one Factory per installation).
        factory_tag, factory_conflicts = _lookup_unique_tag(item.tags, factory_tag_candidates)
        if factory_conflicts:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(f"TAG_CONFLICT {item.line_id}: conflicting factory tags {factory_conflicts!r}")
            continue
        if factory_tag is not None and factory_tag != expected_factory:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(
                f"FOREIGN_FACTORY_ROW {item.line_id}: factory tag {factory_tag!r} != {expected_factory!r}"
            )
            continue

        if item.line_item_type.lower() in UNSUPPORTED_COMMITMENT_LINE_TYPES:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(
                f"UNSUPPORTED_COMMITMENT_ALLOCATION {item.line_id}: line_item_line_item_type={item.line_item_type!r} "
                "is refused fail-closed until Savings Plan / RI amortisation is verified (SPEC.md §9.7)"
            )
            continue

        cat = _classify_line_category(item)
        if cat == "not_covered":
            not_covered_spec_lines += 1
            continue

        eks_ns, eks_ns_conflicts = _lookup_unique_tag(
            item.tags,
            ("aws:eks:namespace", "resource_tags_aws_eks_namespace", "eks_namespace"),
        )
        pvc_ns, pvc_ns_conflicts = _lookup_unique_tag(
            item.tags,
            (
                "kubernetes.io/created-for/pvc/namespace",
                "user:kubernetes.io/created-for/pvc/namespace",
                "resource_tags_user_kubernetes_io_created_for_pvc_namespace",
            ),
        )
        installation_pvc_tag, installation_pvc_conflicts = _lookup_unique_tag(
            item.tags,
            installation_pvc_candidates,
        )
        nodepool_tag, nodepool_conflicts = _lookup_unique_tag(
            item.tags,
            (
                "karpenter.sh/nodepool",
                "user:karpenter.sh/nodepool",
                "resource_tags_user_karpenter_sh_nodepool",
                "karpenter_nodepool",
            ),
        )
        nodegroup_tag, nodegroup_conflicts = _lookup_unique_tag(
            item.tags,
            ("eks:nodegroup-name", "aws:eks:nodegroup-name", "resource_tags_aws_eks_nodegroup_name"),
        )
        base_stream_tag, base_stream_conflicts = _lookup_unique_tag(
            item.tags,
            ("stream", base_stream_tag_key, f"user:{base_stream_tag_key}", base_stream_tag_flat),
        )
        if nodegroup_conflicts or base_stream_conflicts:
            workspace_lines += 1
            untagged_workspace_lines += 1
            untagged_workspace_cost += item.unblended_cost
            anomalies.append(
                f"TAG_CONFLICT {item.line_id}: conflicting base tags "
                f"(nodegroup={nodegroup_conflicts!r}, base_stream={base_stream_conflicts!r})"
            )
            continue
        # SPEC.md §9.2 / W55: installation base tags its own infrastructure fabrik.example.org/stream=plattform.
        is_base_platform_resource = base_stream_tag == "plattform" and "plattform" not in streams

        # SPEC.md §9.5 B4: fabrik.example.org/stream is NEVER read as a Stream attribution key.
        if label_prefix == BASE_TAG_PREFIX:
            stream_tag, stream_conflicts = None, ()
        else:
            stream_tag, stream_conflicts = _lookup_unique_tag(
                item.tags,
                (stream_tag_key, f"user:{stream_tag_key}", stream_tag_flat),
            )

        pool_tag, pool_conflicts = _lookup_unique_tag(
            item.tags,
            (pool_tag_key, f"user:{pool_tag_key}", pool_tag_flat),
        )
        # Disregard pool_tag values that are clearly installation shared/control-plane pool labels.
        pool_stream_tag = (
            pool_tag
            if (pool_tag and STREAM_NAME_RE.match(pool_tag) and pool_tag not in {"shared", "control-plane", "shared-workloads"})
            else None
        )

        if item.resource_scope == "installation":
            excluded_installation_lines += 1
            continue

        if cat == "pod_compute":
            if eks_ns_conflicts or stream_conflicts:
                workspace_lines += 1
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: conflicting pod compute tags "
                    f"(eks_ns={eks_ns_conflicts!r}, stream={stream_conflicts!r})"
                )
                continue
            if item.parent_resource_id is not None:
                p_hr_key = (item.parent_resource_id, item.hour_utc)
                scad_child_total_by_parent_hour[p_hr_key] = (
                    scad_child_total_by_parent_hour.get(p_hr_key, 0.0)
                    + item.unblended_cost
                    + (item.unused_cost or 0.0)
                )
                if item.unused_cost is not None:
                    scad_has_unused_by_parent_hour.add(p_hr_key)
            if _is_system_namespace(eks_ns, system_namespaces):
                if stream_tag is not None:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: system namespace aws:eks:namespace={eks_ns!r} "
                        f"conflicts with {stream_tag_key}={stream_tag!r}"
                    )
                    continue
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
            subrole = _pod_compute_subrole(item.usage_type)
            if subrole == "memory":
                cur_mem_by_stream[ns_stream] = cur_mem_by_stream.get(ns_stream, 0.0) + item.usage_amount
            else:
                cur_cpu_by_stream[ns_stream] = cur_cpu_by_stream.get(ns_stream, 0.0) + item.usage_amount
            if item.hour_utc is not None:
                key = (ns_stream, item.hour_utc, subrole)
                cur_by_hour_role[key] = cur_by_hour_role.get(key, 0.0) + item.usage_amount
            cur_pod_cost_by_stream[ns_stream] = cur_pod_cost_by_stream.get(ns_stream, 0.0) + item.unblended_cost
            pod_cost_items.append((ns_stream, item.parent_resource_id, item.unblended_cost))

        elif cat == "own_node":
            if nodepool_conflicts or stream_conflicts or pool_conflicts:
                workspace_lines += 1
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: conflicting own-pool EC2 tags "
                    f"(nodepool={nodepool_conflicts!r}, stream={stream_conflicts!r}, pool={pool_conflicts!r})"
                )
                continue
            np_stream = _stream_from_own_nodepool(nodepool_tag)
            has_own_prefix = bool(nodepool_tag and nodepool_tag.startswith(OWN_NODEPOOL_PREFIX))
            has_own_marker = (
                np_stream is not None
                or has_own_prefix
                or stream_tag is not None
                or pool_stream_tag is not None
                or item.resource_scope == "workspace"
            )
            # M3 & B4: Managed node groups, non-own Karpenter pools (shared/control-plane/core),
            # EKS cluster base nodes (eks_cluster == installation.name in 37-column export), and
            # installation-base plattform resources are installation-level overhead, NOT untagged Stream leaks.
            if not has_own_marker:
                if (
                    nodegroup_tag is not None
                    or nodepool_tag is not None
                    or is_base_platform_resource
                    or eks_cluster_tag == expected_inst_name
                ):
                    excluded_installation_lines += 1
                    continue
                # Completely unlabelled EC2 instance with neither nodegroup nor nodepool nor stream tag ->
                # only exclude when explicitly marked installation; otherwise flag as untagged EC2 anomaly.
                workspace_lines += 1
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"UNTAGGED_STREAM_RESOURCE {item.line_id}: EC2 instance carries no nodegroup, karpenter.sh/nodepool, or {stream_tag_key} tag"
                )
                continue

            workspace_lines += 1
            if has_own_prefix and np_stream is None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"INVALID_OWN_NODEPOOL {item.line_id}: malformed own-pool nodepool tag {nodepool_tag!r} "
                    f"(expected {OWN_NODEPOOL_PREFIX}<valid-stream>)"
                )
                continue
            # B4 (SPEC.md §9.5): Karpenter EC2 instances carry karpenter.sh/nodepool=workspace-own-<stream>
            # (projected as karpenter_nodepool) without requiring <labelPrefix>/stream or <labelPrefix>/pool.
            # If optional Stream/pool tags are also present, check all pairs for TAG_CONFLICT.
            label_candidates = {x for x in (stream_tag, pool_stream_tag) if x is not None}
            if len(label_candidates) > 1:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: {stream_tag_key}={stream_tag!r} conflicts with {pool_tag_key}={pool_stream_tag!r}"
                )
                continue
            label_stream = next(iter(label_candidates), None)

            if np_stream is not None:
                if label_stream is not None and np_stream != label_stream:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: karpenter.sh/nodepool={nodepool_tag!r} conflicts with Stream tag {label_stream!r}"
                    )
                    continue
                node_hours, node_unit_anomaly = _normalize_own_node_instance_hours(item)
                if node_unit_anomaly is not None:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(node_unit_anomaly)
                    continue
                tagged_workspace_lines += 1
                tagged_workspace_cost += item.unblended_cost
                if node_hours is not None:
                    cur_node_by_stream[np_stream] = cur_node_by_stream.get(np_stream, 0.0) + node_hours
                    if item.hour_utc is not None:
                        key = (np_stream, item.hour_utc, "ownNode")
                        cur_by_hour_role[key] = cur_by_hour_role.get(key, 0.0) + node_hours
                cur_node_cost_by_stream[np_stream] = cur_node_cost_by_stream.get(np_stream, 0.0) + item.unblended_cost
                if item.resource_id:
                    own_node_instance_ids_by_stream.setdefault(np_stream, set()).add(item.resource_id)
                    if node_hours is not None:
                        p_hr_key = (item.resource_id, item.hour_utc)
                        own_node_parent_cost_by_id_hour[p_hr_key] = (
                            own_node_parent_cost_by_id_hour.get(p_hr_key, 0.0) + item.unblended_cost
                        )
            elif label_stream is not None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"PARTIAL_OWN_NODE_TAGS {item.line_id}: own-pool node carries Stream tag {label_stream!r} "
                    f"but is missing karpenter.sh/nodepool={OWN_NODEPOOL_PREFIX}{label_stream}"
                )
            else:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"UNTAGGED_STREAM_RESOURCE {item.line_id}: workspace EC2 instance missing karpenter.sh/nodepool and {stream_tag_key} tags"
                )

        elif cat == "storage":
            if (
                installation_pvc_conflicts
                or pvc_ns_conflicts
                or eks_ns_conflicts
                or nodepool_conflicts
                or stream_conflicts
            ):
                workspace_lines += 1
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"TAG_CONFLICT {item.line_id}: conflicting storage tags "
                    f"(installation_pvc={installation_pvc_conflicts!r}, pvc_ns={pvc_ns_conflicts!r}, "
                    f"eks_ns={eks_ns_conflicts!r}, nodepool={nodepool_conflicts!r}, stream={stream_conflicts!r})"
                )
                continue

            np_stream = _stream_from_own_nodepool(nodepool_tag)
            has_own_np_prefix = bool(nodepool_tag and nodepool_tag.startswith(OWN_NODEPOOL_PREFIX))
            if has_own_np_prefix and np_stream is None:
                workspace_lines += 1
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(
                    f"INVALID_OWN_NODEPOOL {item.line_id}: malformed own-pool nodepool tag {nodepool_tag!r} "
                    f"on storage volume (expected {OWN_NODEPOOL_PREFIX}<valid-stream>)"
                )
                continue

            if installation_pvc_tag is not None:
                parsed_pvc = _parse_installation_pvc(installation_pvc_tag)
                if parsed_pvc is None:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"INVALID_INSTALLATION_PVC {item.line_id}: malformed installation-pvc tag "
                        f"{installation_pvc_tag!r} (expected <installation>/<namespace>/<pvc-name>)"
                    )
                    continue
                pvc_inst, pvc_tag_ns, _pvc_name = parsed_pvc
                if pvc_inst != expected_inst_name:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"FOREIGN_INSTALLATION_PVC {item.line_id}: installation-pvc={installation_pvc_tag!r} "
                        f"names foreign installation {pvc_inst!r} (expected {expected_inst_name!r})"
                    )
                    continue
                if pvc_ns is not None and pvc_ns != pvc_tag_ns:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: installation-pvc namespace={pvc_tag_ns!r} "
                        f"conflicts with kubernetes.io/created-for/pvc/namespace={pvc_ns!r}"
                    )
                    continue
                if eks_ns is not None and eks_ns != pvc_tag_ns:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: installation-pvc namespace={pvc_tag_ns!r} "
                        f"conflicts with aws:eks:namespace={eks_ns!r}"
                    )
                    continue
                if _is_system_namespace(pvc_tag_ns, system_namespaces):
                    if stream_tag is not None or np_stream is not None:
                        workspace_lines += 1
                        untagged_workspace_lines += 1
                        untagged_workspace_cost += item.unblended_cost
                        anomalies.append(
                            f"TAG_CONFLICT {item.line_id}: installation-pvc system namespace={pvc_tag_ns!r} "
                            f"conflicts with Stream/own-pool tag ({stream_tag!r}, {nodepool_tag!r})"
                        )
                        continue
                    excluded_installation_lines += 1
                    continue
                workspace_lines += 1
                ns_stream = _stream_from_namespace(pvc_tag_ns)
                if ns_stream is None:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    if stream_tag is not None or np_stream is not None:
                        anomalies.append(
                            f"TAG_CONFLICT {item.line_id}: installation-pvc namespace={pvc_tag_ns!r} "
                            f"is not a Stream namespace but conflicts with Stream/own-pool tag ({stream_tag!r}, {nodepool_tag!r})"
                        )
                    else:
                        anomalies.append(
                            f"UNTAGGED_STREAM_RESOURCE {item.line_id}: installation-pvc={installation_pvc_tag!r} "
                            f"namespace {pvc_tag_ns!r} is neither a system namespace nor stream-<name>"
                        )
                    continue
                if stream_tag is not None and stream_tag != ns_stream:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: installation-pvc={installation_pvc_tag!r} "
                        f"(stream {ns_stream!r}) conflicts with {stream_tag_key}={stream_tag!r}"
                    )
                    continue
                if np_stream is not None and np_stream != ns_stream:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: installation-pvc={installation_pvc_tag!r} "
                        f"(stream {ns_stream!r}) conflicts with karpenter.sh/nodepool={nodepool_tag!r}"
                    )
                    continue
                resolved = ns_stream
            else:
                if pvc_ns is not None and eks_ns is not None and pvc_ns != eks_ns:
                    workspace_lines += 1
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: kubernetes.io/created-for/pvc/namespace={pvc_ns!r} "
                        f"conflicts with aws:eks:namespace={eks_ns!r}"
                    )
                    continue
                ns_val = pvc_ns or eks_ns
                if _is_system_namespace(ns_val, system_namespaces):
                    if stream_tag is not None or np_stream is not None:
                        workspace_lines += 1
                        untagged_workspace_lines += 1
                        untagged_workspace_cost += item.unblended_cost
                        anomalies.append(
                            f"TAG_CONFLICT {item.line_id}: system volume namespace={ns_val!r} "
                            f"conflicts with Stream/own-pool tag ({stream_tag!r}, {nodepool_tag!r})"
                        )
                        continue
                    excluded_installation_lines += 1
                    continue
                # B4 Karpenter node root volumes (no installation_pvc, no PVC/EKS namespace):
                # - workspace-own-<x> root volume -> cost attributed to Stream <x>, kept out of K3 PVC quantity parity
                #   (SPEC.md §9.4 counts persistent volumes only).
                # - any other Karpenter nodepool (shared/control-plane) -> excluded installation overhead.
                if ns_val is None and nodepool_tag is not None:
                    if np_stream is not None:
                        workspace_lines += 1
                        if stream_tag is not None and stream_tag != np_stream:
                            untagged_workspace_lines += 1
                            untagged_workspace_cost += item.unblended_cost
                            anomalies.append(
                                f"TAG_CONFLICT {item.line_id}: karpenter.sh/nodepool={nodepool_tag!r} "
                                f"conflicts with {stream_tag_key}={stream_tag!r}"
                            )
                            continue
                        tagged_workspace_lines += 1
                        tagged_workspace_cost += item.unblended_cost
                        cur_storage_cost_by_stream[np_stream] = (
                            cur_storage_cost_by_stream.get(np_stream, 0.0) + item.unblended_cost
                        )
                        continue
                    if stream_tag is not None:
                        workspace_lines += 1
                        untagged_workspace_lines += 1
                        untagged_workspace_cost += item.unblended_cost
                        anomalies.append(
                            f"TAG_CONFLICT {item.line_id}: shared karpenter.sh/nodepool={nodepool_tag!r} "
                            f"conflicts with {stream_tag_key}={stream_tag!r}"
                        )
                        continue
                    excluded_installation_lines += 1
                    continue
                if ns_val is None and stream_tag is None and is_base_platform_resource:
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
                if resolved is not None and np_stream is not None and np_stream != resolved:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"TAG_CONFLICT {item.line_id}: volume stream {resolved!r} conflicts with karpenter.sh/nodepool={nodepool_tag!r}"
                    )
                    continue
                if resolved is None:
                    untagged_workspace_lines += 1
                    untagged_workspace_cost += item.unblended_cost
                    anomalies.append(
                        f"UNTAGGED_STREAM_RESOURCE {item.line_id}: EBS volume/snapshot missing installation-pvc, "
                        f"karpenter.sh/nodepool, stream-<name> PVC namespace, or {stream_tag_key} tag"
                    )
                    continue
            storage_gib_h, storage_unit_anomaly = _normalize_storage_usage_gib_h(item)
            if storage_unit_anomaly is not None:
                untagged_workspace_lines += 1
                untagged_workspace_cost += item.unblended_cost
                anomalies.append(storage_unit_anomaly)
                continue
            tagged_workspace_lines += 1
            tagged_workspace_cost += item.unblended_cost
            if storage_gib_h is not None:
                cur_storage_by_stream[resolved] = cur_storage_by_stream.get(resolved, 0.0) + storage_gib_h
                if item.hour_utc is not None:
                    key = (resolved, item.hour_utc, "storage")
                    cur_by_hour_role[key] = cur_by_hour_role.get(key, 0.0) + storage_gib_h
            cur_storage_cost_by_stream[resolved] = cur_storage_cost_by_stream.get(resolved, 0.0) + item.unblended_cost
        else:
            not_covered_spec_lines += 1

    # M2: SCAD parent-EC2 / child-pod deduplication so own-pool costs are never double-counted.
    # shortcut: SCAD 5% parent-sum residual gate below covers own-pool parent EC2 instances whose child
    # SCAD rows report split_line_item_unused_cost (skipping legacy fixtures without unused_cost);
    # extend to every parent instance-hour and fail closed on missing parent/unused_cost (matching
    # cur_integrity.sql) before PR 2 claims full SPEC.md §9.2 parity.
    scad_dedup_count = 0
    dedup_pod_cost_by_stream: dict[str, float] = {}
    own_node_owner_by_instance_id: dict[str, str] = {}
    for owner_stream, inst_ids in own_node_instance_ids_by_stream.items():
        for iid in sorted(inst_ids):
            if iid in own_node_owner_by_instance_id and own_node_owner_by_instance_id[iid] != owner_stream:
                anomalies.append(
                    f"OWN_POOL_INSTANCE_CONFLICT {iid}: instance ID attributed to multiple own-pool Streams "
                    f"({own_node_owner_by_instance_id[iid]!r}, {owner_stream!r})"
                )
            else:
                own_node_owner_by_instance_id[iid] = owner_stream

    for p_hr_key in sorted(scad_has_unused_by_parent_hour, key=lambda k: (k[0], k[1] or "")):
        if p_hr_key in own_node_parent_cost_by_id_hour:
            parent_cost = own_node_parent_cost_by_id_hour[p_hr_key]
            child_total = scad_child_total_by_parent_hour[p_hr_key]
            if parent_cost > 0.0:
                residual_ratio = abs(child_total - parent_cost) / parent_cost
                if residual_ratio > SCAD_PARENT_RESIDUAL_TOLERANCE_RATIO and not math.isclose(
                    residual_ratio, SCAD_PARENT_RESIDUAL_TOLERANCE_RATIO, abs_tol=1e-9
                ):
                    anomalies.append(
                        f"SCAD_PARENT_RESIDUAL_EXCEEDED {p_hr_key[0]}@{p_hr_key[1]}: "
                        f"child SCAD (split+unused)={child_total:.6f} vs parent EC2={parent_cost:.6f} "
                        f"(residual={residual_ratio:.1%} > {SCAD_PARENT_RESIDUAL_TOLERANCE_RATIO:.0%})"
                    )

    for s_name, parent_id, cost in pod_cost_items:
        own_ids = own_node_instance_ids_by_stream.get(s_name, set())
        if parent_id and parent_id in own_ids:
            scad_dedup_count += 1
            continue
        if parent_id and parent_id in own_node_owner_by_instance_id:
            owner = own_node_owner_by_instance_id[parent_id]
            anomalies.append(
                f"OWN_POOL_CROSS_STREAM_PARENT {parent_id}: pod of Stream {s_name!r} "
                f"ran on own-pool node belonging to Stream {owner!r} (W22)"
            )
            continue
        dedup_pod_cost_by_stream[s_name] = dedup_pod_cost_by_stream.get(s_name, 0.0) + cost

    # Aggregate K3 usage quantities by Stream and by (stream, hour_utc, role)
    k3_by_stream: dict[str, dict[str, int]] = {}
    k3_by_hour_role: dict[tuple[str, str, str], int] = {}
    for rec in k3_records:
        bucket = k3_by_stream.setdefault(rec.stream, {"cpu": 0, "memory": 0, "storage": 0, "ownNode": 0})
        bucket[rec.resource_role] += rec.quantity
        hkey = (rec.stream, rec.hour_utc, rec.resource_role)
        k3_by_hour_role[hkey] = k3_by_hour_role.get(hkey, 0) + rec.quantity

    cur_streams = (
        set(cur_cpu_by_stream)
        | set(cur_mem_by_stream)
        | set(cur_node_by_stream)
        | set(cur_node_cost_by_stream)
        | set(cur_storage_by_stream)
        | set(cur_storage_cost_by_stream)
    )
    k3_streams = set(k3_by_stream)
    declared_streams = set(streams)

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

        cpu_u = round(cur_cpu_by_stream.get(s_name, 0.0), 6)
        mem_u = round(cur_mem_by_stream.get(s_name, 0.0), 6)
        node_u = round(cur_node_by_stream.get(s_name, 0.0), 6)
        vol_u = round(cur_storage_by_stream.get(s_name, 0.0), 6)

        pod_cost = round(cur_pod_cost_by_stream.get(s_name, 0.0), 6)
        node_cost = round(cur_node_cost_by_stream.get(s_name, 0.0), 6)
        vol_cost = round(cur_storage_cost_by_stream.get(s_name, 0.0), 6)
        net_cost = round(dedup_pod_cost_by_stream.get(s_name, 0.0) + node_cost + vol_cost, 6)

        k3_s = k3_by_stream.get(s_name, {"cpu": 0, "memory": 0, "storage": 0, "ownNode": 0})
        issues: list[str] = []

        # 1. Pod compute presence parity
        if awake:
            if cpu_u <= 0.0 or mem_u <= 0.0:
                issues.append(
                    f"PARITY_MISSING_CUR_POD_COMPUTE: awake Stream {s_name!r} missing CUR CPU/memory SCAD usage (cpu={cpu_u}, mem={mem_u})"
                )
            if k3_s["cpu"] <= 0 or k3_s["memory"] <= 0:
                issues.append(f"PARITY_MISSING_K3_COMPUTE: awake Stream {s_name!r} missing K3 cpu/memory usage under betrieb/{s_name}")
        else:
            if cpu_u > 0.0 or mem_u > 0.0 or k3_s["cpu"] > 0 or k3_s["memory"] > 0:
                issues.append(
                    f"PARITY_STOPPED_STREAM_COMPUTE: {lifecycle} Stream {s_name!r} should have zero pod compute (W33)"
                )

        # 2. Own-pool node presence parity
        if pool == "own":
            if not awake and (node_u > 0.0 or node_cost > 0.0 or k3_s["ownNode"] > 0):
                issues.append(
                    f"PARITY_STOPPED_OWN_POOL_NODES: {lifecycle} own-pool Stream {s_name!r} should have zero own-pool node usage (W33)"
                )
            elif (node_u > 0.0) != (k3_s["ownNode"] > 0):
                issues.append(
                    f"PARITY_OWN_NODE_MISMATCH: own-pool Stream {s_name!r} CUR own_node={node_u} vs K3 ownNode={k3_s['ownNode']}"
                )
        else:
            if node_u > 0.0 or node_cost > 0.0 or k3_s["ownNode"] > 0:
                issues.append(
                    f"PARITY_SHARED_STREAM_OWN_NODE: shared-pool Stream {s_name!r} unexpectedly billed own-pool node usage"
                )

        # 3. Control-plane / PVC storage presence parity (retained across all 4 lifecycles, SPEC.md §4.6)
        if vol_u <= 0.0:
            issues.append(f"PARITY_MISSING_CUR_STORAGE: Stream {s_name!r} has no CUR EBS volume tag attribution")
        if k3_s["storage"] <= 0:
            issues.append(f"PARITY_MISSING_K3_STORAGE: Stream {s_name!r} missing K3 storage usage under betrieb/{s_name}")

        # 4. M1: Per-hour, per-role quantity & unit parity check against declared installation.core.usageKinds
        stream_hours_cur = {hr for (st, hr, _r) in cur_by_hour_role if st == s_name}
        stream_hours_k3 = {hr for (st, hr, _r) in k3_by_hour_role if st == s_name}
        if stream_hours_cur and stream_hours_k3:
            for hour in sorted(stream_hours_cur | stream_hours_k3):
                for role in ("cpu", "memory", "storage", "ownNode"):
                    cur_val = cur_by_hour_role.get((s_name, hour, role), 0.0)
                    k3_val = k3_by_hour_role.get((s_name, hour, role), 0)
                    if cur_val == 0.0 and k3_val == 0:
                        continue
                    if (cur_val > 0.0) != (k3_val > 0):
                        issues.append(
                            f"PARITY_HOUR_MISMATCH: {s_name} @ {hour} role={role} CUR={cur_val} vs K3={k3_val}"
                        )
                        continue
                    declared_unit = str(usage_kinds_cfg[role]["unit"])
                    expected_k3 = _convert_cur_usage_to_k3_units(role, cur_val, declared_unit)
                    if expected_k3 is None:
                        issues.append(
                            f"PARITY_NON_CANONICAL_UNIT: {s_name} @ {hour} role={role} declared unit "
                            f"{declared_unit!r} != canonical {CANONICAL_USAGE_KIND_UNITS[role]!r} (SPEC.md §9)"
                        )
                    elif expected_k3 > 0.0:
                        rel_diff = abs(k3_val - expected_k3) / expected_k3
                        if rel_diff > quantity_tolerance_ratio and not math.isclose(rel_diff, quantity_tolerance_ratio, abs_tol=1e-9):
                            issues.append(
                                f"PARITY_QUANTITY_DRIFT: {s_name} @ {hour} role={role} ({declared_unit}) "
                                f"CUR_normalized={expected_k3:.2f} vs K3={k3_val} (drift={rel_diff:.1%} > {quantity_tolerance_ratio:.0%})"
                            )

        for issue in issues:
            anomalies.append(f"{s_name}: {issue}")

        per_stream_results.append(
            StreamReconciliation(
                stream=s_name,
                lifecycle=lifecycle,
                pool=pool,
                cur_pod_cpu_usage=cpu_u,
                cur_pod_memory_usage=mem_u,
                cur_own_node_usage=node_u,
                cur_storage_usage=vol_u,
                cur_pod_compute_cost=pod_cost,
                cur_own_node_cost=node_cost,
                cur_storage_cost=vol_cost,
                cur_net_attributed_cost=net_cost,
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
        quantity_tolerance_ratio=quantity_tolerance_ratio,
        total_cur_lines=len(cur_items),
        workspace_cur_lines=workspace_lines,
        tagged_workspace_lines=tagged_workspace_lines,
        untagged_workspace_lines=untagged_workspace_lines,
        excluded_installation_lines=excluded_installation_lines,
        not_covered_spec_lines=not_covered_spec_lines,
        scad_deduplicated_child_lines=scad_dedup_count,
        tag_coverage_ratio=coverage_ratio,
        tagged_workspace_cost=round(tagged_workspace_cost, 6),
        untagged_workspace_cost=round(untagged_workspace_cost, 6),
        k3_records_processed=len(k3_records),
        per_stream=tuple(per_stream_results),
        anomalies=sorted_anomalies,
        passed=passed,
        system_namespaces=tuple(sorted(system_namespaces)),
        extra_system_namespaces=tuple(
            sorted(ns.strip() for ns in (extra_system_namespaces or ()) if ns and ns.strip())
        ),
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
    parser.add_argument(
        "--tolerance",
        type=float,
        default=DEFAULT_QUANTITY_TOLERANCE_RATIO,
        help="Maximum relative quantity drift between normalized CUR and K3 (default: 0.15).",
    )
    parser.add_argument(
        "--system-namespace",
        action="append",
        default=[],
        help="Optional extra host-addon system namespace to exclude as installation overhead (repeatable).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")
    args = parser.parse_args(argv)

    inst_doc = yaml.safe_load(args.installation.read_text(encoding="utf-8"))
    if not isinstance(inst_doc, dict) or not isinstance(inst_doc.get("installation"), dict):
        print("error: --installation must contain top-level `installation` mapping", file=sys.stderr)
        return 2
    inst = inst_doc["installation"]

    tombstones: set[str] = set()
    if args.tombstones is not None:
        if not args.tombstones.is_file():
            print(f"error: --tombstones path does not exist: {args.tombstones}", file=sys.stderr)
            return 2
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
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        report = reconcile_cur_with_k3(
            inst,
            streams,
            cur_items,
            k3_records,
            tombstones=tombstones,
            quantity_tolerance_ratio=args.tolerance,
            extra_system_namespaces=set(args.system_namespace),
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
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
