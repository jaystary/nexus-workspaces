# Feature: WS2b
"""CLI for the WS2b early-probe automation suite (SPEC.md §§13, 14.1)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence
import uuid

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import load_installation, validate_pr_number  # noqa: E402
from harness.probes.early.probes import (  # noqa: E402
    CommandRunner,
    DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    DevHostExecutor,
    EARLY_PROBE_SPECS,
    EARLY_PROBE_SPEC_BY_ID,
    HostClass,
    HttpRequester,
    NamespaceSandboxExecutor,
    ProbeProfile,
    ProbeResult,
    ProbeScope,
    build_dry_run_results,
    default_command_runner,
    default_http_requester,
    evaluate_observations_mapping,
    load_ring_defaults,
    validate_sandbox_namespace,
)
from harness.runner.classifier import DiffClassification, ExecutionMode  # noqa: E402
from harness.runner.cli import run_ws0c_preflight  # noqa: E402
from harness.runner.lease import (  # noqa: E402
    DEFAULT_LEASE_NAME,
    DEFAULT_LEASE_NAMESPACE,
    ExclusiveHostLease,
    KubectlLeaseBackend,
    LeaseAcquisitionRecord,
    LeaseBackend,
    generate_holder_identity,
    utc_now,
)
from harness.runner.report import (  # noqa: E402
    PreflightSummary,
    build_harness_report,
    serialize_report,
)
from harness.runner.teardown import TeardownAuditResult  # noqa: E402


class DevHostConfirmationError(RuntimeError):
    """Raised when --profile dev-host is invoked without explicit --confirm-dev-host."""


def _load_observations_file(path: Path) -> tuple[dict[str, Any], str]:
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()[:12]
    data = yaml.safe_load(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"observations file {path} must parse as a JSON/YAML object")
    return data, f"observations:{path.name} sha256={digest}"


def _build_classification(
    *,
    profile: ProbeProfile,
    dry_run: bool,
    is_observations_replay: bool,
    host_class: HostClass = HostClass.EKS_DEV_HOST,
) -> DiffClassification:
    if is_observations_replay:
        return DiffClassification(
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            requires_lease=False,
            requires_throwaway=False,
            preflight_profile="standing-dev-host",
            changed_paths=(),
            matches=(),
            reasons=(
                "WS2b offline observations replay (non-live evaluation; provenance hashed in fact details)",
            ),
        )
    if profile == ProbeProfile.DEV_HOST and host_class == HostClass.NAMESPACE_SLOT:
        return DiffClassification(
            mode=ExecutionMode.ISOLATED_DEV_HOST,
            requires_lease=False,
            requires_throwaway=False,
            preflight_profile="dev-slot-non-product",
            changed_paths=(),
            matches=(),
            reasons=(
                "WS2b live collector run in isolated namespace-scoped slot (no cluster-wide workspace-ci Lease)",
            ),
        )
    if profile == ProbeProfile.DEV_HOST:
        return DiffClassification(
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            requires_lease=not dry_run,
            requires_throwaway=False,
            preflight_profile="standing-dev-host",
            changed_paths=(),
            matches=(),
            reasons=(
                "WS2b early probe targets standing development host assumptions (U1-U11, U19-U24) under exclusive Lease",
            ),
        )
    return DiffClassification(
        mode=ExecutionMode.ISOLATED_DEV_HOST,
        requires_lease=False,
        requires_throwaway=False,
        preflight_profile="dev-slot-non-product",
        changed_paths=(),
        matches=(),
        reasons=(
            "WS2b early probe executes dev-slot feasible subset (U1-U4, U6, U7) in an isolated namespace (not a product host profile)",
        ),
    )


def _preflight_failed_results(
    *,
    profile: ProbeProfile,
    selected_facts: Sequence[str] | None,
    include_u21: bool,
    preflight_detail: str,
) -> list[ProbeResult]:
    fact_filter = set(selected_facts) if selected_facts is not None else None
    results: list[ProbeResult] = []
    for spec in EARLY_PROBE_SPECS:
        fid = spec.fact_id
        if fact_filter is not None and fid not in fact_filter:
            continue
        if fid == "U21" and not include_u21:
            continue
        if profile == ProbeProfile.NAMESPACE_SANDBOX and spec.scope == ProbeScope.DEV_HOST:
            results.append(
                ProbeResult(
                    fact_id=fid,
                    status="SKIPPED",
                    elapsed_ms=0,
                    stream_names=(),
                    detail=f"namespace-sandbox scope: {spec.skip_reason_sandbox}",
                )
            )
        else:
            results.append(
                ProbeResult(
                    fact_id=fid,
                    status="FAIL",
                    elapsed_ms=0,
                    stream_names=(),
                    failure_code=f"{fid}_PREFLIGHT_FAILED",
                    detail=f"aborted before live cluster operations because WS0c preflight failed: {preflight_detail}",
                )
            )
    return results


def execute_early_probes(
    *,
    profile: ProbeProfile,
    dry_run: bool = False,
    namespace: str | None = None,
    confirm_dev_host: bool = False,
    installation_path: Path | None = None,
    observations_path: Path | None = None,
    observations: Mapping[str, Any] | None = None,
    pr_number: int = 10,
    selected_facts: Sequence[str] | None = None,
    include_u21: bool = True,
    test_rewrite_hosts: bool = False,
    kube_context: str | None = None,
    timeout_seconds: int = DEFAULT_SANDBOX_TIMEOUT_SECONDS,
    command_runner: CommandRunner = default_command_runner,
    http_requester: HttpRequester = default_http_requester,
    preflight_override: PreflightSummary | None = None,
    sandbox_executor: NamespaceSandboxExecutor | None = None,
    lease_backend: LeaseBackend | None = None,
    dev_host_stream_name: str | None = None,
    stream_path: Path | None = None,
    foreign_stream_name: str | None = None,
    oidc_token: str = "",
    u24_commit_sha: str = "",
    host_class: HostClass | str = HostClass.EKS_DEV_HOST,
) -> tuple[int, dict[str, Any]]:
    """Executes early probes and returns (exit_code, schema-validated harness report)."""
    validate_pr_number(pr_number)
    resolved_host_class = host_class if isinstance(host_class, HostClass) else HostClass(str(host_class))

    if selected_facts is not None:
        unknown = sorted(set(selected_facts) - set(EARLY_PROBE_SPEC_BY_ID.keys()))
        if unknown:
            raise ValueError(
                f"unknown early-probe fact ID(s) {unknown}; valid IDs: {sorted(EARLY_PROBE_SPEC_BY_ID.keys())}"
            )

    # Fail closed on --profile dev-host unless --confirm-dev-host is explicitly passed (AGENTS.md).
    if profile == ProbeProfile.DEV_HOST and not dry_run and not confirm_dev_host:
        raise DevHostConfirmationError(
            "refusing --profile dev-host without explicit --confirm-dev-host "
            "(AGENTS.md requires owner approval before touching a cloud/dev host cluster)"
        )

    is_observations_replay = (not dry_run) and (observations is not None or observations_path is not None)

    if profile == ProbeProfile.NAMESPACE_SANDBOX and not dry_run and not is_observations_replay:
        if not namespace:
            raise ValueError(
                "--profile namespace-sandbox requires a valid --namespace <dns-label> for live execution"
            )
        namespace = validate_sandbox_namespace(namespace)

    is_live_dev_host = profile == ProbeProfile.DEV_HOST and not dry_run and not is_observations_replay
    if is_live_dev_host:
        if installation_path is None:
            raise ValueError(
                "--profile dev-host --confirm-dev-host requires --installation <installation.yaml> "
                "or --observations-json <observations.json>"
            )
        if not kube_context:
            raise ValueError(
                "--profile dev-host --confirm-dev-host requires explicit --kube-context <context> for live execution"
            )
        if resolved_host_class == HostClass.NAMESPACE_SLOT:
            if not namespace:
                raise ValueError(
                    "--profile dev-host --host-class namespace-slot requires a valid --namespace <dns-label>"
                )
            namespace = validate_sandbox_namespace(namespace)

    installation_doc: dict[str, Any] | None = None
    if installation_path is not None:
        installation_doc = load_installation(installation_path)
    stream_doc: dict[str, Any] | None = None
    if stream_path is not None:
        raw_stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
        if not isinstance(raw_stream_doc, dict):
            raise ValueError(f"stream file {stream_path} must parse as a YAML mapping")
        stream_doc = raw_stream_doc
    inst_name = (
        str(installation_doc["installation"]["name"])
        if installation_doc is not None
        else (f"sandbox-{namespace}" if namespace else f"early-probe-{profile.value}")
    )[:63]

    started_at = utc_now()
    run_start_ns = time.monotonic_ns()
    run_prefix = "ws2b-observations" if is_observations_replay else f"ws2b-{profile.value}"
    run_id = f"{run_prefix}-pr{pr_number}-{uuid.uuid4().hex[:8]}"
    classification = _build_classification(
        profile=profile,
        dry_run=dry_run,
        is_observations_replay=is_observations_replay,
        host_class=resolved_host_class,
    )
    ring_defaults = load_ring_defaults()

    # Run WS0c preflight catalog dry-run validation (without mislabeling dev-slot as a product host profile).
    if preflight_override is not None:
        preflight_summary = preflight_override
    elif classification.preflight_profile == "dev-slot-non-product":
        preflight_summary = run_ws0c_preflight(
            profile=None,
            report_profile="dev-slot-non-product",
        )
    else:
        preflight_summary = run_ws0c_preflight(
            profile=classification.preflight_profile,
        )

    probe_results: list[ProbeResult]
    teardown_audit: TeardownAuditResult | None = None
    lease_record: LeaseAcquisitionRecord | None = None

    if dry_run:
        probe_results = build_dry_run_results(
            profile=profile,
            selected_facts=selected_facts,
            include_u21=include_u21,
            ring_defaults=ring_defaults,
            runner=command_runner,
        )
    elif is_observations_replay:
        if observations is not None:
            loaded_obs = dict(observations)
            prov_digest = hashlib.sha256(json.dumps(sorted(loaded_obs.keys())).encode("utf-8")).hexdigest()[:12]
            prov_tag = f"observations:in-memory sha256={prov_digest}"
        else:
            assert observations_path is not None
            loaded_obs, prov_tag = _load_observations_file(observations_path)
        probe_results = evaluate_observations_mapping(
            loaded_obs,
            selected_facts=selected_facts,
            include_u21=include_u21,
            ring_defaults=ring_defaults,
            provenance_tag=prov_tag,
        )
    elif preflight_summary.status != "PASS":
        # H2: Stop before the first cluster mutation when WS0c preflight fails.
        probe_results = _preflight_failed_results(
            profile=profile,
            selected_facts=selected_facts,
            include_u21=include_u21,
            preflight_detail=preflight_summary.detail,
        )
    elif profile == ProbeProfile.NAMESPACE_SANDBOX:
        assert namespace is not None
        executor = sandbox_executor or NamespaceSandboxExecutor(
            namespace=namespace,
            kube_context=kube_context,
            runner=command_runner,
            timeout_seconds=timeout_seconds,
            test_rewrite_hosts=test_rewrite_hosts,
            ring_defaults=ring_defaults,
        )
        probe_results, teardown_audit, _ = executor.execute(
            selected_facts=selected_facts,
            include_u21=include_u21,
            pr_number=pr_number,
        )
    else:
        assert installation_doc is not None
        stream_name = dev_host_stream_name or (
            str((stream_doc.get("stream") or {}).get("name", "")).strip()
            if isinstance(stream_doc, Mapping) and isinstance(stream_doc.get("stream"), Mapping)
            else ""
        ) or f"pr{pr_number}-early"
        dev_exec = DevHostExecutor(
            installation_doc=installation_doc,
            stream_name=stream_name,
            kube_context=kube_context,
            namespace=namespace,
            host_class=resolved_host_class,
            stream_doc=stream_doc,
            foreign_stream_name=foreign_stream_name,
            runner=command_runner,
            http_requester=http_requester,
            timeout_seconds=timeout_seconds,
            test_rewrite_hosts=test_rewrite_hosts,
            ring_defaults=ring_defaults,
        )
        if resolved_host_class == HostClass.NAMESPACE_SLOT:
            # Namespace-scoped slots do not hold cluster-wide workspace-ci Lease RBAC (H7).
            probe_results = dev_exec.execute_live(
                selected_facts=selected_facts,
                include_u21=include_u21,
                valid_oidc_token=oidc_token,
                u24_commit_sha=u24_commit_sha,
            )
        else:
            # H2: Acquire workspace-dev-host Lease in workspace-ci before touching standing dev host (SPEC.md §13).
            backend = lease_backend or KubectlLeaseBackend(kube_context=kube_context)
            holder = generate_holder_identity(pr_number=pr_number, run_id=run_id)
            host_lease = ExclusiveHostLease(
                backend=backend,
                holder_identity=holder,
                name=DEFAULT_LEASE_NAME,
                namespace=DEFAULT_LEASE_NAMESPACE,
            )
            with host_lease as acquired_rec:
                lease_record = acquired_rec
                probe_results = dev_exec.execute_live(
                    selected_facts=selected_facts,
                    include_u21=include_u21,
                    valid_oidc_token=oidc_token,
                    u24_commit_sha=u24_commit_sha,
                )

    # B1: Belt-and-suspenders guard — in any non-dry run, unmeasured NOT_RUN facts (other than optional U21) fail closed.
    if not dry_run:
        normalized: list[ProbeResult] = []
        for res in probe_results:
            if res.status == "NOT_RUN" and res.fact_id != "U21":
                normalized.append(
                    ProbeResult(
                        fact_id=res.fact_id,
                        status="FAIL",
                        elapsed_ms=res.elapsed_ms,
                        stream_names=res.stream_names,
                        failure_code=f"{res.fact_id}_NOT_MEASURED",
                        detail=res.detail or f"{res.fact_id} was not measured during non-dry run",
                    )
                )
            else:
                normalized.append(res)
        probe_results = normalized

    evidence_facts = tuple(res.to_evidence_entry() for res in probe_results)
    finished_at = utc_now()
    total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)

    report = build_harness_report(
        run_id=run_id,
        pr_number=pr_number,
        installation_name=inst_name,
        dry_run=dry_run or is_observations_replay,
        started_at=started_at,
        finished_at=finished_at,
        total_elapsed_ms=total_ms,
        preflight=preflight_summary,
        classification=classification,
        matrix=None,
        lease=lease_record,
        throwaway_dispatch=None,
        requirements=(),
        facts=evidence_facts,
        teardown=teardown_audit,
    )
    rc = 0 if report["overallStatus"] == "PASS" else 1
    return rc, report


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="WS2b early-probe automation suite CLI (SPEC.md §§13, 14.1)."
    )
    parser.add_argument(
        "--profile",
        choices=[p.value for p in ProbeProfile],
        default=None,
        help="Execution profile: 'namespace-sandbox' (U1-U4, U6, U7 live) or 'dev-host' (requires --confirm-dev-host).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run offline validation and emit a schema-valid dry-run report without touching any cluster.",
    )
    parser.add_argument(
        "--namespace",
        default=None,
        help="Target sandbox namespace for --profile namespace-sandbox (required for live sandbox execution).",
    )
    parser.add_argument(
        "--confirm-dev-host",
        action="store_true",
        help="Explicit opt-in required for --profile dev-host after owner approval (AGENTS.md).",
    )
    parser.add_argument(
        "--installation",
        type=Path,
        default=None,
        help="Optional path to installation.yaml (required for live --profile dev-host).",
    )
    parser.add_argument(
        "--observations-json",
        type=Path,
        default=None,
        help="Optional path to structured JSON/YAML observations for offline deterministic replay.",
    )
    parser.add_argument(
        "--pr",
        type=int,
        default=10,
        help="Positive integer PR/issue reference number recorded in the report (default: 10).",
    )
    parser.add_argument(
        "--stream-name",
        default=None,
        help="Optional PR-scoped Stream name for live dev-host probes (default: stream.name from --stream-file or pr<pr>-early).",
    )
    parser.add_argument(
        "--stream-file",
        type=Path,
        default=None,
        help="Optional path to a Stream declaration YAML file (passes pool, runtime, usesKernel, ring, reaches to DevHostExecutor).",
    )
    parser.add_argument(
        "--foreign-stream-name",
        default=None,
        help="Optional registered second Stream name used to verify cross-Stream RFC 7523 denial in U5.",
    )
    parser.add_argument(
        "--u24-commit-sha",
        default="",
        help="Explicit non-default probe commit SHA for live U24 Git commit-status POST/readback.",
    )
    parser.add_argument(
        "--oidc-token-env",
        default=None,
        help="Optional environment variable name holding a short-lived OIDC bearer token for live U22 verification.",
    )
    parser.add_argument(
        "--facts",
        nargs="+",
        default=None,
        help="Optional subset of fact IDs to run (e.g., U1 U2 U3 U4 U6 U7).",
    )
    parser.add_argument(
        "--no-u21",
        action="store_true",
        help="Omit optional U21 delegation hook from the report.",
    )
    parser.add_argument(
        "--test-rewrite-hosts",
        action="store_true",
        help="Enable sync.toHost.pods.rewriteHosts during namespace-sandbox U7 inspection.",
    )
    parser.add_argument(
        "--kube-context",
        default=None,
        help="Explicit kubectl/vcluster context name (required for live --profile dev-host).",
    )
    parser.add_argument(
        "--host-class",
        choices=[hc.value for hc in HostClass],
        default=HostClass.EKS_DEV_HOST.value,
        help="Target host capability class for --profile dev-host (default: eks-dev-host).",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_SANDBOX_TIMEOUT_SECONDS,
        help=f"Per-stage timeout in seconds for live vCluster operations (default: {DEFAULT_SANDBOX_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write the schema-validated JSON report.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout (default format).",
    )
    parser.add_argument(
        "--text",
        action="store_true",
        help="Emit concise human-readable summary to stdout instead of raw JSON.",
    )
    return parser


def _format_text_summary(report: Mapping[str, Any]) -> str:
    lines = [
        f"early-probes: [{report['overallStatus']}] runId={report['runId']} "
        f"dryRun={report['dryRun']} preflight={report['preflight']['status']} "
        f"teardownOk={report['teardown']['ok']} elapsedMs={report['totalElapsedMs']}"
    ]
    for fact in report.get("facts") or []:
        lines.append(
            f"  [{fact['status']:<7}] {fact['id']:<3} ({fact['elapsedMs']}ms): {fact['detail']}"
        )
    return "\n".join(lines) + "\n"


def main(
    argv: Sequence[str] | None = None,
    *,
    command_runner: CommandRunner = default_command_runner,
    http_requester: HttpRequester = default_http_requester,
    preflight_override: PreflightSummary | None = None,
    sandbox_executor: NamespaceSandboxExecutor | None = None,
    lease_backend: LeaseBackend | None = None,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.profile is None:
        if args.dry_run:
            profile = ProbeProfile.NAMESPACE_SANDBOX
        else:
            print(
                "early-probes error: specify --dry-run and/or --profile {namespace-sandbox,dev-host}",
                file=sys.stderr,
            )
            return 2
    else:
        profile = ProbeProfile(args.profile)

    oidc_token = os.environ.get(args.oidc_token_env, "").strip() if args.oidc_token_env else ""

    try:
        rc, report = execute_early_probes(
            profile=profile,
            dry_run=bool(args.dry_run),
            namespace=args.namespace,
            confirm_dev_host=bool(args.confirm_dev_host),
            installation_path=args.installation,
            observations_path=args.observations_json,
            pr_number=args.pr,
            selected_facts=args.facts,
            include_u21=not bool(args.no_u21),
            test_rewrite_hosts=bool(args.test_rewrite_hosts),
            kube_context=args.kube_context,
            timeout_seconds=args.timeout_seconds,
            command_runner=command_runner,
            http_requester=http_requester,
            preflight_override=preflight_override,
            sandbox_executor=sandbox_executor,
            lease_backend=lease_backend,
            dev_host_stream_name=args.stream_name,
            stream_path=args.stream_file,
            foreign_stream_name=args.foreign_stream_name,
            oidc_token=oidc_token,
            u24_commit_sha=args.u24_commit_sha,
            host_class=HostClass(args.host_class),
        )
    except DevHostConfirmationError as exc:
        print(f"early-probes refused: {exc}", file=sys.stderr)
        return 2
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(f"early-probes error: {exc}", file=sys.stderr)
        return 2

    serialized = serialize_report(report)
    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(serialized, encoding="utf-8")

    if args.text and not args.json:
        print(_format_text_summary(report), end="")
    else:
        print(serialized, end="")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
