# Feature: WS2a
"""Offline-safe CLI for the nexus-workspaces cloud development harness (SPEC.md §13)."""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import (  # noqa: E402
    VALID_LIFECYCLES,
    generate_matrix,
    load_installation,
    load_tombstones,
    validate_pr_number,
    write_matrix_files,
)
from harness.runner.classifier import (  # noqa: E402
    DiffClassification,
    ExecutionMode,
    ThrowawayDispatchPlan,
    build_throwaway_dispatch_plan,
    classify_diff,
    dispatch_throwaway_dry_run,
)
from harness.runner.lease import (  # noqa: E402
    DEFAULT_LEASE_NAME,
    DEFAULT_LEASE_NAMESPACE,
    ExclusiveHostLease,
    InMemoryLeaseBackend,
    KubectlLeaseBackend,
    LeaseAcquisitionRecord,
    LeaseAcquisitionTimeoutError,
    utc_now,
)
from harness.runner.report import (  # noqa: E402
    EvidenceEntry,
    PreflightSummary,
    build_harness_report,
    serialize_report,
)
from harness.runner.teardown import (  # noqa: E402
    InMemoryTeardownBackend,
    KubectlTeardownBackend,
    run_teardown,
    verify_teardown,
)

PREFLIGHT_SCRIPT_PATH = REPO_ROOT / "harness" / "preflight.py"


def _load_preflight_module() -> Any:
    mod_name = "nexus_ws0c_preflight"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PREFLIGHT_SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load preflight module at {PREFLIGHT_SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def run_ws0c_preflight(
    *,
    profile: str,
    dry_run: bool = True,
    namespace: str | None = None,
    checks_path: Path | None = None,
    schema_path: Path | None = None,
    no_doc_parity: bool = False,
    command_runner: Any | None = None,
) -> PreflightSummary:
    """Invokes WS0c's harness/preflight.py and returns a fail-closed PreflightSummary."""
    start_ns = time.monotonic_ns()
    preflight_mod = _load_preflight_module()

    argv: list[str] = ["--json"]
    if dry_run:
        argv.append("--dry-run")
    argv.extend(["--profile", profile])
    if namespace is not None:
        argv.extend(["--namespace", namespace])
    if checks_path is not None:
        argv.extend(["--checks", str(checks_path)])
    if schema_path is not None:
        argv.extend(["--schema", str(schema_path)])
    if no_doc_parity:
        argv.append("--no-doc-parity")

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            if command_runner is not None:
                rc = preflight_mod.main(argv, runner=command_runner)
            else:
                rc = preflight_mod.main(argv)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else 1

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    stdout_text = out_buf.getvalue().strip()
    stderr_text = err_buf.getvalue().strip()
    mode_str = "dry-run" if dry_run else "live"

    if rc != 0:
        detail = stderr_text or stdout_text or f"preflight exited with code {rc}"
        return PreflightSummary(
            status="FAIL",
            profile=profile,
            mode=mode_str,
            elapsed_ms=elapsed_ms,
            total=0,
            applicable=0,
            passed=0,
            failed=1,
            skipped=0,
            detail=detail,
        )

    try:
        payload = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        return PreflightSummary(
            status="FAIL",
            profile=profile,
            mode=mode_str,
            elapsed_ms=elapsed_ms,
            total=0,
            applicable=0,
            passed=0,
            failed=1,
            skipped=0,
            detail=f"unparseable preflight JSON output: {exc}",
        )

    if dry_run:
        total = int(payload.get("totalChecks", 0))
        applicable = int(payload.get("applicableCount", 0))
        skipped = int(payload.get("skippedCount", 0))
        ok = payload.get("status") == "OK"
        return PreflightSummary(
            status="PASS" if ok else "FAIL",
            profile=profile,
            mode=mode_str,
            elapsed_ms=elapsed_ms,
            total=total,
            applicable=applicable,
            passed=applicable if ok else 0,
            failed=0 if ok else 1,
            skipped=skipped,
            detail=f"WS0c preflight --dry-run profile={profile} status={payload.get('status')}",
        )

    summary = payload.get("summary", {})
    passed = int(summary.get("pass", 0))
    failed = int(summary.get("fail", 0))
    skipped = int(summary.get("skipped", 0))
    total = passed + failed + skipped
    applicable = passed + failed
    ok = failed == 0
    return PreflightSummary(
        status="PASS" if ok else "FAIL",
        profile=profile,
        mode=mode_str,
        elapsed_ms=elapsed_ms,
        total=total,
        applicable=applicable,
        passed=passed,
        failed=failed,
        skipped=skipped,
        detail=(
            f"WS0c preflight live profile={profile} namespace={payload.get('namespace')} "
            f"pass={passed} fail={failed} skipped={skipped}"
        ),
    )


def _collect_paths(args: argparse.Namespace) -> list[str]:
    paths: list[str] = []
    if getattr(args, "paths", None):
        paths.extend(args.paths)
    paths_file: Path | None = getattr(args, "paths_file", None)
    if paths_file is not None:
        for line in paths_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                paths.append(stripped)
    git_base: str | None = getattr(args, "git_base", None)
    git_head: str | None = getattr(args, "git_head", None)
    if git_base is not None or git_head is not None:
        if not git_base or not git_head:
            raise ValueError("--git-base and --git-head must be provided together")
        proc = subprocess.run(
            ["git", "diff", "--name-only", f"{git_base}..{git_head}"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff failed: {proc.stderr.strip() or proc.stdout.strip()}")
        for line in proc.stdout.splitlines():
            if line.strip():
                paths.append(line.strip())
    return paths


def _load_rendered_manifests(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    return [d for d in docs if isinstance(d, dict)]


def run_live_sandbox_lease_smoke(
    namespace: str,
    lease_name: str,
    pr_number: int,
) -> LeaseAcquisitionRecord:
    """Exercises real coordination.k8s.io/v1 Lease serialization in an explicit sandbox namespace."""
    backend = KubectlLeaseBackend()
    holder_a = f"ws2a-pr{pr_number}-contender-a"
    holder_b = f"ws2a-pr{pr_number}-contender-b"

    lease_a = ExclusiveHostLease(
        backend,
        holder_a,
        name=lease_name,
        namespace=namespace,
        lease_duration_seconds=30,
        timeout_seconds=5.0,
        poll_interval_seconds=0.2,
        wait_for_pr_drain=False,
    )
    lease_b = ExclusiveHostLease(
        backend,
        holder_b,
        name=lease_name,
        namespace=namespace,
        lease_duration_seconds=30,
        timeout_seconds=0.0,
        poll_interval_seconds=0.1,
        wait_for_pr_drain=False,
    )

    try:
        backend.delete_lease(namespace, lease_name)
        record_a = lease_a.acquire()

        # Contender B must be cleanly refused while A holds the active Lease.
        try:
            lease_b.acquire()
        except LeaseAcquisitionTimeoutError:
            pass
        else:
            raise RuntimeError(
                f"Lease serialization failure: {holder_b} acquired {namespace}/{lease_name} while held by {holder_a}"
            )

        lease_a.release()

        # After A releases, B must be able to acquire and release cleanly.
        record_b = lease_b.acquire()
        lease_b.release()
        if record_b.lease_transitions < 1:
            raise RuntimeError(
                f"expected leaseTransitions >= 1 after handoff, got {record_b.lease_transitions}"
            )
        return record_a
    finally:
        backend.delete_lease(namespace, lease_name)


def _cmd_generate_matrix(args: argparse.Namespace) -> int:
    inst = load_installation(args.installation)
    tombstones = load_tombstones(args.tombstones) if args.tombstones else ()
    plan = generate_matrix(
        inst,
        args.pr,
        lifecycle=args.lifecycle,
        tombstones=tombstones,
    )
    written: list[Path] = []
    if args.output_dir is not None:
        written = write_matrix_files(plan, args.output_dir)

    if args.json:
        payload = plan.to_dict()
        if written:
            payload["writtenFiles"] = [str(p) for p in written]
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"matrix: installation={plan.installation_name} pr={plan.pr_number} "
            f"streams={len(plan.streams)} size={plan.selected_size} "
            f"dataClasses=({plan.clearance_data_class}, {plan.elevated_data_class})"
        )
        for item in plan.streams:
            s = item.declaration["stream"]
            print(
                f"  - {item.name} (len={len(item.name)}): access={s['access']} pool={s['pool']} "
                f"runtime={s['runtime']} dataClass={s['dataClass']} usesKernel={s['usesKernel']}"
            )
        if written:
            print(f"wrote {len(written)} files under {args.output_dir}")
    return 0


def _cmd_classify_diff(args: argparse.Namespace) -> int:
    paths = _collect_paths(args)
    manifests = _load_rendered_manifests(args.manifests)
    inst = load_installation(args.installation) if args.installation else None
    result: DiffClassification = classify_diff(
        paths,
        rendered_manifests=manifests,
        pr_number=args.pr,
        installation_doc=inst,
        outage_drill=args.outage_drill,
        load_measurement=args.load_measurement,
    )
    dispatch_payload: dict[str, Any] | None = None
    if result.requires_throwaway and args.pr is not None:
        plan = build_throwaway_dispatch_plan(result, args.pr)
        dispatch_payload = dispatch_throwaway_dry_run(plan)

    if args.json:
        out = result.to_dict()
        if dispatch_payload is not None:
            out["throwawayDispatch"] = dispatch_payload
        print(json.dumps(out, indent=2))
    else:
        print(
            f"classify-diff: mode={result.mode.value} requiresLease={result.requires_lease} "
            f"requiresThrowaway={result.requires_throwaway} profile={result.preflight_profile}"
        )
        for reason in result.reasons:
            print(f"  - {reason}")
    return 0


def _cmd_verify_teardown(args: argparse.Namespace) -> int:
    if not args.snapshot_json and not args.live_kubectl:
        print(
            "verify-teardown error: specify --snapshot-json <file> for offline audit "
            "or --live-kubectl for live read-only cluster scan",
            file=sys.stderr,
        )
        return 1
    if args.snapshot_json and args.live_kubectl:
        print(
            "verify-teardown error: --snapshot-json and --live-kubectl are mutually exclusive",
            file=sys.stderr,
        )
        return 1

    inst = load_installation(args.installation)
    validate_pr_number(args.pr)
    label_prefix = str(inst["installation"]["labelPrefix"])
    delivery_ns = str(inst["installation"]["delivery"]["namespace"])

    if args.snapshot_json:
        snapshot = json.loads(args.snapshot_json.read_text(encoding="utf-8"))
        backend: Any = InMemoryTeardownBackend.from_snapshot(snapshot)
    else:
        backend = KubectlTeardownBackend()

    audit = verify_teardown(
        backend,
        args.pr,
        label_prefix=label_prefix,
        delivery_namespace=delivery_ns,
    )

    if args.json:
        print(json.dumps(audit.to_dict(), indent=2))
    else:
        status = "PASS" if audit.ok else "FAIL"
        print(
            f"verify-teardown: [{status}] pr={audit.pr_number} "
            f"leaks={len(audit.leaked_objects)} scanErrors={len(audit.scan_errors)} "
            f"elapsedMs={audit.elapsed_ms}"
        )
        for leak in audit.leaked_objects:
            print(f"  LEAK {leak.ref} ({leak.scope}): {leak.reason}")
        for err in audit.scan_errors:
            print(f"  SCAN_ERROR: {err}", file=sys.stderr)
    return 0 if audit.ok else 1


def execute_dry_run(
    *,
    installation_doc: Mapping[str, Any],
    pr_number: int,
    changed_paths: Sequence[str],
    rendered_manifests: Sequence[Mapping[str, Any]] = (),
    outage_drill: bool = False,
    load_measurement: bool = False,
    preflight_profile: str | None = None,
    preflight_checks_path: Path | None = None,
    preflight_live_sandbox_ns: str | None = None,
    preflight_command_runner: Any | None = None,
    live_sandbox_lease_ns: str | None = None,
    live_sandbox_lease_name: str = "ws2a-smoke-lease",
    throwaway_hook: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Executes the full WS2a offline dry-run pipeline (fail-closed on preflight failure)."""
    started_at = utc_now()
    run_start_ns = time.monotonic_ns()
    inst_name = str(installation_doc["installation"]["name"])
    run_id = f"pr{pr_number}-{started_at.strftime('%Y%m%dT%H%M%SZ')}"

    classification = classify_diff(
        changed_paths,
        rendered_manifests=rendered_manifests,
        pr_number=pr_number,
        installation_doc=installation_doc,
        outage_drill=outage_drill,
        load_measurement=load_measurement,
    )

    effective_profile = preflight_profile or (
        "namespace-sandbox" if preflight_live_sandbox_ns else classification.preflight_profile
    )
    preflight_summary = run_ws0c_preflight(
        profile=effective_profile,
        dry_run=(preflight_live_sandbox_ns is None),
        namespace=preflight_live_sandbox_ns,
        checks_path=preflight_checks_path,
        no_doc_parity=(preflight_checks_path is not None),
        command_runner=preflight_command_runner,
    )

    if preflight_summary.status != "PASS":
        finished_at = utc_now()
        total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)
        report = build_harness_report(
            run_id=run_id,
            pr_number=pr_number,
            installation_name=inst_name,
            dry_run=True,
            started_at=started_at,
            finished_at=finished_at,
            total_elapsed_ms=total_ms,
            preflight=preflight_summary,
            classification=classification,
            requirements=(
                EvidenceEntry(
                    id="W36",
                    status="NOT_RUN",
                    elapsed_ms=0,
                    detail="aborted before rollout because WS0c preflight failed (fail-closed)",
                ),
            ),
            facts=(
                EvidenceEntry(
                    id="U18",
                    status="FAIL",
                    elapsed_ms=preflight_summary.elapsed_ms,
                    detail=f"preflight failed: {preflight_summary.detail}",
                ),
            ),
        )
        return 1, report

    mat_start_ns = time.monotonic_ns()
    plan = generate_matrix(installation_doc, pr_number)
    mat_elapsed_ms = int((time.monotonic_ns() - mat_start_ns) // 1_000_000)
    stream_names = tuple(s.name for s in plan.streams)

    lease_record: LeaseAcquisitionRecord | None = None
    throwaway_plan: ThrowawayDispatchPlan | None = None

    if live_sandbox_lease_ns is not None:
        lease_record = run_live_sandbox_lease_smoke(
            live_sandbox_lease_ns, live_sandbox_lease_name, pr_number
        )
    elif classification.requires_lease:
        mock_backend = InMemoryLeaseBackend()
        lease_mgr = ExclusiveHostLease(
            mock_backend,
            f"dry-run-pr{pr_number}",
            name=DEFAULT_LEASE_NAME,
            namespace=DEFAULT_LEASE_NAMESPACE,
            lease_duration_seconds=30,
            timeout_seconds=5.0,
            poll_interval_seconds=0.01,
            wait_for_pr_drain=True,
            exclude_pr_prefix=f"stream-pr{pr_number}-",
        )
        with lease_mgr as rec:
            lease_record = rec

    if classification.requires_throwaway:
        throwaway_plan = build_throwaway_dispatch_plan(classification, pr_number)
        dispatch_throwaway_dry_run(throwaway_plan, hook=throwaway_hook)

    # Offline simulated lifecycle teardown + leak audit.
    teardown_backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
    teardown_backend.seed_matrix_resources(plan, installation_doc)
    teardown_audit = run_teardown(
        plan,
        installation_doc,
        teardown_backend,
        prune_timeout_seconds=2.0,
        poll_interval_seconds=0.01,
    )

    requirements = (
        EvidenceEntry(
            id="W1",
            status="PASS",
            elapsed_ms=mat_elapsed_ms,
            stream_names=stream_names,
            detail="6-Stream matrix generated with unique 1..35-char RFC 1035 PR-scoped names",
        ),
        EvidenceEntry(
            id="W7",
            status="PASS",
            elapsed_ms=mat_elapsed_ms,
            stream_names=stream_names,
            detail=f"matrix parameters derived dynamically from installation {inst_name!r}",
        ),
        EvidenceEntry(
            id="W9",
            status="NOT_RUN",
            elapsed_ms=0,
            stream_names=plan.w9_gateway_check.non_kernel_streams,
            detail="offline dry-run prepared W9 dummy binding-adapter/credential route metadata (live check runs in WS2b/WS3b)",
        ),
        EvidenceEntry(
            id="W36",
            status="PASS" if teardown_audit.ok else "FAIL",
            elapsed_ms=teardown_audit.elapsed_ms,
            stream_names=stream_names,
            detail=(
                "offline teardown pipeline verified detached prune, deletion-approved label, and zero leaks"
                if teardown_audit.ok
                else f"teardown audit detected {len(teardown_audit.leaked_objects)} leaked object(s)"
            ),
        ),
    )
    facts = (
        EvidenceEntry(
            id="U1",
            status="NOT_RUN",
            elapsed_ms=0,
            stream_names=stream_names,
            detail="live early-probe execution belongs to WS2b once dev host is approved",
        ),
        EvidenceEntry(
            id="U18",
            status="PASS",
            elapsed_ms=preflight_summary.elapsed_ms,
            stream_names=stream_names,
            detail=preflight_summary.detail,
        ),
    )

    finished_at = utc_now()
    total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)
    report = build_harness_report(
        run_id=run_id,
        pr_number=pr_number,
        installation_name=inst_name,
        dry_run=True,
        started_at=started_at,
        finished_at=finished_at,
        total_elapsed_ms=total_ms,
        preflight=preflight_summary,
        classification=classification,
        matrix=plan,
        lease=lease_record,
        throwaway_dispatch=throwaway_plan,
        requirements=requirements,
        facts=facts,
        teardown=teardown_audit,
    )
    rc = 0 if report["overallStatus"] == "PASS" else 1
    return rc, report


def _cmd_dry_run(args: argparse.Namespace) -> int:
    inst = load_installation(args.installation)
    paths = _collect_paths(args)
    if not paths and not args.manifests and not args.outage_drill and not args.load_measurement:
        paths = ["charts/boundary/templates/namespace.yaml"]
    manifests = _load_rendered_manifests(args.manifests)

    rc, report = execute_dry_run(
        installation_doc=inst,
        pr_number=args.pr,
        changed_paths=paths,
        rendered_manifests=manifests,
        outage_drill=args.outage_drill,
        load_measurement=args.load_measurement,
        preflight_profile=args.preflight_profile,
        preflight_checks_path=args.preflight_checks,
        preflight_live_sandbox_ns=args.preflight_live_sandbox_ns,
        live_sandbox_lease_ns=args.live_sandbox_lease_ns,
        live_sandbox_lease_name=args.live_sandbox_lease_name,
    )

    serialized = serialize_report(report)
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(serialized, encoding="utf-8")

    if args.json:
        print(serialized, end="")
    else:
        print(
            f"harness dry-run: [{report['overallStatus']}] pr={report['prNumber']} "
            f"mode={report['executionMode']} streams={report['matrix']['streamCount']} "
            f"preflight={report['preflight']['status']} teardownOk={report['teardown']['ok']} "
            f"elapsedMs={report['totalElapsedMs']}"
        )
    return rc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cloud development harness CLI for nexus-workspaces (WS2a, offline-safe by default)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_mat = sub.add_parser(
        "generate-matrix",
        help="Generate the schema-valid 6-Stream PR fixture matrix from installation.yaml.",
    )
    p_mat.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml.")
    p_mat.add_argument("--pr", type=int, required=True, help="Positive integer PR number.")
    p_mat.add_argument(
        "--lifecycle",
        choices=sorted(VALID_LIFECYCLES),
        default="active",
        help="Initial Stream lifecycle state (default: active).",
    )
    p_mat.add_argument("--tombstones", type=Path, default=None, help="Optional tombstones.yaml path.")
    p_mat.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional directory to write streams/<name>.yaml and matrix-plan.json.",
    )
    p_mat.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_mat.set_defaults(func=_cmd_generate_matrix)

    p_cls = sub.add_parser(
        "classify-diff",
        help="Classify changed file paths and/or rendered manifests into harness execution mode.",
    )
    p_cls.add_argument("--paths", nargs="+", default=None, help="Changed repository-relative paths.")
    p_cls.add_argument(
        "--paths-file", type=Path, default=None, help="File listing changed paths (one per line)."
    )
    p_cls.add_argument("--git-base", default=None, help="Git base ref for diff path extraction.")
    p_cls.add_argument("--git-head", default=None, help="Git head ref for diff path extraction.")
    p_cls.add_argument(
        "--manifests", type=Path, default=None, help="Optional rendered multi-doc YAML manifests."
    )
    p_cls.add_argument(
        "--installation", type=Path, default=None, help="Optional installation.yaml for namespace mapping."
    )
    p_cls.add_argument("--pr", type=int, default=None, help="Optional PR number.")
    p_cls.add_argument("--outage-drill", action="store_true", help="Mark run as W41 outage drill.")
    p_cls.add_argument(
        "--load-measurement", action="store_true", help="Mark run as U14 load measurement."
    )
    p_cls.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_cls.set_defaults(func=_cmd_classify_diff)

    p_td = sub.add_parser(
        "verify-teardown",
        help="Audit post-teardown cluster state for any leaked pr<number>-* resources.",
    )
    p_td.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml.")
    p_td.add_argument("--pr", type=int, required=True, help="Positive integer PR number.")
    p_td.add_argument(
        "--snapshot-json",
        type=Path,
        default=None,
        help="Offline JSON resource snapshot to audit for leaks.",
    )
    p_td.add_argument(
        "--live-kubectl",
        action="store_true",
        help="Explicit opt-in read-only live kubectl leak scan.",
    )
    p_td.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_td.set_defaults(func=_cmd_verify_teardown)

    p_dry = sub.add_parser(
        "dry-run",
        help="Run WS0c preflight, diff classification, matrix generation, simulated teardown, and JSON report.",
    )
    p_dry.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml.")
    p_dry.add_argument("--pr", type=int, required=True, help="Positive integer PR number.")
    p_dry.add_argument("--paths", nargs="+", default=None, help="Changed repository-relative paths.")
    p_dry.add_argument("--paths-file", type=Path, default=None, help="File listing changed paths.")
    p_dry.add_argument("--git-base", default=None, help="Git base ref.")
    p_dry.add_argument("--git-head", default=None, help="Git head ref.")
    p_dry.add_argument(
        "--manifests", type=Path, default=None, help="Optional rendered multi-doc YAML manifests."
    )
    p_dry.add_argument("--outage-drill", action="store_true", help="Mark run as W41 outage drill.")
    p_dry.add_argument(
        "--load-measurement", action="store_true", help="Mark run as U14 load measurement."
    )
    p_dry.add_argument(
        "--preflight-profile",
        default=None,
        help="Optional WS0c preflight profile override.",
    )
    p_dry.add_argument(
        "--preflight-checks",
        type=Path,
        default=None,
        help="Optional override path for preflight-checks.yaml.",
    )
    p_dry.add_argument(
        "--preflight-live-sandbox-ns",
        default=None,
        help="Explicit opt-in namespace for live WS0c namespace-sandbox preflight.",
    )
    p_dry.add_argument(
        "--live-sandbox-lease-ns",
        default=None,
        help="Explicit opt-in sandbox namespace for live k3s coordination.k8s.io/v1 Lease smoke test.",
    )
    p_dry.add_argument(
        "--live-sandbox-lease-name",
        default="ws2a-smoke-lease",
        help="Lease object name for --live-sandbox-lease-ns (default: ws2a-smoke-lease).",
    )
    p_dry.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write the deterministic JSON report.",
    )
    p_dry.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_dry.set_defaults(func=_cmd_dry_run)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001
        print(f"harness error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
