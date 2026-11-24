# Feature: WS2a
"""Deterministic JSON evidence and timing report builder and Draft 2020-12 validator (SPEC.md §13)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator

from harness.matrix.generator import MatrixPlan
from harness.runner.classifier import DiffClassification, ThrowawayDispatchPlan
from harness.runner.lease import LeaseAcquisitionRecord
from harness.runner.teardown import TeardownAuditResult

REPORT_SCHEMA_VERSION = "workspaces/harness-report/v1"
REPORT_SCHEMA_PATH = Path(__file__).resolve().parent / "report.schema.json"

VALID_EVIDENCE_STATUSES: frozenset[str] = frozenset({"PASS", "FAIL", "SKIPPED", "NOT_RUN"})
REQ_ID_RE = re.compile(r"^W[1-9][0-9]*$")
FACT_ID_RE = re.compile(r"^U[1-9][0-9]*$")


@dataclass(frozen=True)
class EvidenceEntry:
    """Single requirement (W*) or fact (U*) assertion record with elapsed timing."""

    id: str
    status: str
    elapsed_ms: int
    stream_names: tuple[str, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in VALID_EVIDENCE_STATUSES:
            raise ValueError(
                f"invalid evidence status {self.status!r}; expected one of {sorted(VALID_EVIDENCE_STATUSES)}"
            )
        if self.elapsed_ms < 0:
            raise ValueError(f"elapsed_ms must be >= 0, got {self.elapsed_ms}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "elapsedMs": int(self.elapsed_ms),
            "streamNames": list(self.stream_names),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PreflightSummary:
    """Summary of WS0c preflight verification executed before harness probes."""

    status: str  # PASS | FAIL
    profile: str
    mode: str  # dry-run | live
    elapsed_ms: int
    total: int
    applicable: int
    passed: int
    failed: int
    skipped: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "profile": self.profile,
            "mode": self.mode,
            "elapsedMs": int(self.elapsed_ms),
            "summary": {
                "total": int(self.total),
                "applicable": int(self.applicable),
                "passed": int(self.passed),
                "failed": int(self.failed),
                "skipped": int(self.skipped),
            },
            "detail": self.detail,
        }


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _id_sort_key(entry: EvidenceEntry) -> tuple[str, int]:
    return (entry.id[0], int(entry.id[1:]))


def _matrix_summary(plan: MatrixPlan | None) -> dict[str, Any]:
    if plan is None:
        return {
            "streamCount": 0,
            "selectedSize": "",
            "clearanceDataClass": "",
            "elevatedDataClass": "",
            "streams": [],
            "offersReachesPairs": [],
            "adminSnapshotStream": None,
            "w9NonKernelStreams": [],
        }
    return {
        "streamCount": len(plan.streams),
        "selectedSize": plan.selected_size,
        "clearanceDataClass": plan.clearance_data_class,
        "elevatedDataClass": plan.elevated_data_class,
        "streams": [
            {
                "name": f.name,
                "slug": f.slug,
                "namespace": f.namespace,
                "access": f.declaration["stream"]["access"],
                "pool": f.declaration["stream"]["pool"],
                "runtime": f.declaration["stream"]["runtime"],
                "dataClass": f.declaration["stream"]["dataClass"],
                "usesKernel": f.declaration["stream"]["usesKernel"],
                "size": f.declaration["stream"]["size"],
                "ring": f.declaration["stream"]["ring"],
            }
            for f in plan.streams
        ],
        "offersReachesPairs": [
            {
                "reachingStream": e.reaching_stream,
                "offeringStream": e.offering_stream,
                "service": e.service,
                "port": e.port,
                "dataClass": e.data_class,
            }
            for e in plan.offers_reaches_pairs
        ],
        "adminSnapshotStream": plan.admin_snapshot_check.stream_name,
        "w9NonKernelStreams": list(plan.w9_gateway_check.non_kernel_streams),
    }


def _teardown_summary(teardown: TeardownAuditResult | None) -> dict[str, Any]:
    if teardown is None:
        return {
            "executed": False,
            "ok": True,
            "elapsedMs": 0,
            "stagesCompleted": [],
            "leakedCount": 0,
            "leakedObjects": [],
            "scanErrors": [],
        }
    return {
        "executed": True,
        "ok": teardown.ok,
        "elapsedMs": int(teardown.elapsed_ms),
        "stagesCompleted": list(teardown.stages_completed),
        "leakedCount": len(teardown.leaked_objects),
        "leakedObjects": [obj.to_dict() for obj in teardown.leaked_objects],
        "scanErrors": list(teardown.scan_errors),
    }


def build_harness_report(
    *,
    run_id: str,
    pr_number: int,
    installation_name: str,
    dry_run: bool,
    started_at: datetime,
    finished_at: datetime,
    total_elapsed_ms: int,
    preflight: PreflightSummary,
    classification: DiffClassification,
    matrix: MatrixPlan | None = None,
    lease: LeaseAcquisitionRecord | None = None,
    throwaway_dispatch: ThrowawayDispatchPlan | None = None,
    requirements: Sequence[EvidenceEntry] = (),
    facts: Sequence[EvidenceEntry] = (),
    teardown: TeardownAuditResult | None = None,
) -> dict[str, Any]:
    """Builds and validates a deterministic JSON report dictionary."""
    for req in requirements:
        if not REQ_ID_RE.fullmatch(req.id):
            raise ValueError(f"invalid requirement ID {req.id!r} (expected W<n>)")
    for fact in facts:
        if not FACT_ID_RE.fullmatch(fact.id):
            raise ValueError(f"invalid fact ID {fact.id!r} (expected U<n>)")

    sorted_reqs = sorted(requirements, key=_id_sort_key)
    sorted_facts = sorted(facts, key=_id_sort_key)

    failed = (
        preflight.status != "PASS"
        or any(r.status == "FAIL" for r in sorted_reqs)
        or any(f.status == "FAIL" for f in sorted_facts)
        or (
            teardown is not None
            and (not teardown.ok or len(teardown.leaked_objects) > 0 or len(teardown.scan_errors) > 0)
        )
    )
    overall_status = "FAIL" if failed else "PASS"

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA_VERSION,
        "runId": run_id,
        "prNumber": int(pr_number),
        "installationName": installation_name,
        "executionMode": classification.mode.value,
        "dryRun": bool(dry_run),
        "startedAt": _iso_utc(started_at),
        "finishedAt": _iso_utc(finished_at),
        "totalElapsedMs": max(0, int(total_elapsed_ms)),
        "overallStatus": overall_status,
        "preflight": preflight.to_dict(),
        "classification": {
            "mode": classification.mode.value,
            "requiresLease": classification.requires_lease,
            "requiresThrowaway": classification.requires_throwaway,
            "preflightProfile": classification.preflight_profile,
            "changedPaths": list(classification.changed_paths),
            "reasons": list(classification.reasons),
        },
        "lease": lease.to_dict() if lease is not None else None,
        "throwawayDispatch": (
            throwaway_dispatch.to_dict() if throwaway_dispatch is not None else None
        ),
        "matrix": _matrix_summary(matrix),
        "requirements": [r.to_dict() for r in sorted_reqs],
        "facts": [f.to_dict() for f in sorted_facts],
        "teardown": _teardown_summary(teardown),
    }

    errors = validate_report(report)
    if errors:
        raise ValueError(f"generated harness report failed schema validation: {'; '.join(errors)}")
    return report


def load_report_schema(path: Path = REPORT_SCHEMA_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must load as a JSON object")
    return data


def validate_report(report: Mapping[str, Any], schema_path: Path = REPORT_SCHEMA_PATH) -> list[str]:
    schema = load_report_schema(schema_path)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    return [
        f"{'.'.join(str(p) for p in err.path) or '$'}: {err.message}"
        for err in sorted(validator.iter_errors(report), key=lambda e: list(e.path))
    ]


def serialize_report(report: Mapping[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"


__all__ = [
    "EvidenceEntry",
    "PreflightSummary",
    "REPORT_SCHEMA_PATH",
    "REPORT_SCHEMA_VERSION",
    "build_harness_report",
    "load_report_schema",
    "serialize_report",
    "validate_report",
]
