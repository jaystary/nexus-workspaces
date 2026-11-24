# Feature: WS2b
"""CLI for the WS2b early-probe automation suite (SPEC.md §§13, 14.1)."""

from __future__ import annotations

import argparse
import json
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
    DNS_LABEL_RE,
    DevHostExecutor,
    EARLY_PROBE_SPEC_BY_ID,
    HttpRequester,
    NamespaceSandboxExecutor,
    ProbeProfile,
    ProbeResult,
    build_dry_run_results,
    default_command_runner,
    default_http_requester,
    evaluate_observations_mapping,
    load_ring_defaults,
)
from harness.runner.classifier import DiffClassification, ExecutionMode  # noqa: E402
from harness.runner.cli import run_ws0c_preflight  # noqa: E402
from harness.runner.lease import utc_now  # noqa: E402
from harness.runner.report import (  # noqa: E402
    PreflightSummary,
    build_harness_report,
    serialize_report,
)
from harness.runner.teardown import TeardownAuditResult  # noqa: E402


class DevHostConfirmationError(RuntimeError):
    """Raised when --profile dev-host is invoked without explicit --confirm-dev-host."""


def _load_observations_file(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"observations file {path} must parse as a JSON/YAML object")
    return data


def _build_early_probe_classification(
    *,
    profile: ProbeProfile,
    dry_run: bool,
) -> DiffClassification:
    if profile == ProbeProfile.DEV_HOST:
        return DiffClassification(
            mode=ExecutionMode.EXCLUSIVE_DEV_HOST,
            requires_lease=not dry_run,
            requires_throwaway=False,
            preflight_profile="standing-dev-host",
            changed_paths=("harness/probes/early/probes.py",),
            matches=(),
            reasons=(
                "WS2b early probe targets standing development host assumptions (U1-U11, U19-U24)",
            ),
        )
    return DiffClassification(
        mode=ExecutionMode.ISOLATED_DEV_HOST,
        requires_lease=False,
        requires_throwaway=False,
        preflight_profile="namespace-sandbox",
        changed_paths=("harness/probes/early/probes.py",),
        matches=(),
        reasons=(
            "WS2b early probe executes sandbox-feasible subset (U1-U4, U6, U7) in an isolated namespace",
        ),
    )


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
    timeout_seconds: int = 240,
    command_runner: CommandRunner = default_command_runner,
    http_requester: HttpRequester = default_http_requester,
    preflight_override: PreflightSummary | None = None,
    sandbox_executor: NamespaceSandboxExecutor | None = None,
    dev_host_stream_name: str = "early-probe",
) -> tuple[int, dict[str, Any]]:
    """Executes early probes and returns (exit_code, schema-validated harness report)."""
    validate_pr_number(pr_number)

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

    if profile == ProbeProfile.NAMESPACE_SANDBOX and not dry_run:
        if not namespace or not DNS_LABEL_RE.fullmatch(namespace.strip()):
            raise ValueError(
                "--profile namespace-sandbox requires a valid --namespace <dns-label> for live execution"
            )
        namespace = namespace.strip()

    installation_doc: dict[str, Any] | None = None
    if installation_path is not None:
        installation_doc = load_installation(installation_path)
    inst_name = (
        str(installation_doc["installation"]["name"])
        if installation_doc is not None
        else (f"sandbox-{namespace}" if namespace else f"early-probe-{profile.value}")
    )[:63]

    started_at = utc_now()
    run_start_ns = time.monotonic_ns()
    run_id = f"ws2b-{profile.value}-pr{pr_number}-{uuid.uuid4().hex[:8]}"
    classification = _build_early_probe_classification(profile=profile, dry_run=dry_run)
    ring_defaults = load_ring_defaults()

    # Run WS0c preflight (live for live namespace-sandbox, dry-run otherwise).
    if preflight_override is not None:
        preflight_summary = preflight_override
    elif profile == ProbeProfile.NAMESPACE_SANDBOX and not dry_run:
        preflight_summary = run_ws0c_preflight(
            profile="namespace-sandbox",
            dry_run=False,
            namespace=namespace,
        )
    else:
        preflight_summary = run_ws0c_preflight(
            profile=classification.preflight_profile,
            dry_run=True,
        )

    probe_results: list[ProbeResult]
    teardown_audit: TeardownAuditResult | None = None

    if dry_run:
        probe_results = build_dry_run_results(
            profile=profile,
            selected_facts=selected_facts,
            include_u21=include_u21,
            ring_defaults=ring_defaults,
        )
    elif observations is not None or observations_path is not None:
        loaded_obs = dict(observations) if observations is not None else _load_observations_file(observations_path)  # type: ignore[arg-type]
        probe_results = evaluate_observations_mapping(
            loaded_obs,
            selected_facts=selected_facts,
            include_u21=include_u21,
            ring_defaults=ring_defaults,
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
        # Live --profile dev-host --confirm-dev-host without pre-captured observations requires installation.yaml.
        if installation_doc is None:
            raise ValueError(
                "--profile dev-host --confirm-dev-host requires --installation <installation.yaml> "
                "or --observations-json <observations.json>"
            )
        dev_exec = DevHostExecutor(
            installation_doc=installation_doc,
            stream_name=dev_host_stream_name,
            kube_context=kube_context,
            runner=command_runner,
            http_requester=http_requester,
            ring_defaults=ring_defaults,
        )
        probe_results = dev_exec.execute_live(
            selected_facts=selected_facts,
            include_u21=include_u21,
        )

    evidence_facts = tuple(res.to_evidence_entry() for res in probe_results)
    finished_at = utc_now()
    total_ms = int((time.monotonic_ns() - run_start_ns) // 1_000_000)

    report = build_harness_report(
        run_id=run_id,
        pr_number=pr_number,
        installation_name=inst_name,
        dry_run=dry_run,
        started_at=started_at,
        finished_at=finished_at,
        total_elapsed_ms=total_ms,
        preflight=preflight_summary,
        classification=classification,
        matrix=None,
        lease=None,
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
        help="Optional path to structured JSON/YAML observations to evaluate deterministically.",
    )
    parser.add_argument(
        "--pr",
        type=int,
        default=10,
        help="Positive integer PR/issue reference number recorded in the report (default: 10).",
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
        help="Optional explicit kubectl/vcluster context name.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=240,
        help="Per-stage timeout in seconds for live vCluster boot/wake operations (default: 240).",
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
    preflight_override: PreflightSummary | None = None,
    sandbox_executor: NamespaceSandboxExecutor | None = None,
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
            preflight_override=preflight_override,
            sandbox_executor=sandbox_executor,
        )
    except DevHostConfirmationError as exc:
        print(f"early-probes refused: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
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
