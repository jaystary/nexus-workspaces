#!/usr/bin/env python3
# Feature: WS10a
"""CLI for the WS10a full throwaway-host probe, W41 outage drill, and zero-leak teardown audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix.generator import (  # noqa: E402
    load_installation,
    load_tombstones,
    validate_pr_number,
)
from harness.probes.full.outage_drill import (  # noqa: E402
    LiveOutageDrillBackend,
    OutageDrillBackend,
)
from harness.probes.full.probes import (  # noqa: E402
    LiveProbeBackend,
    ProbeBackend,
    VCLUSTER_RING_DEFAULTS_PATH,
    run_full_throwaway_probe,
)
from harness.probes.full.teardown_audit import (  # noqa: E402
    AwsCliCloudTeardownBackend,
    CloudTeardownBackend,
    DEFAULT_CLUSTER_TAG_KEY,
    detect_unredacted_aws_account_ids,
    is_throwaway_cluster_name,
    validate_throwaway_cluster_name,
)
from harness.runner.report import serialize_report, validate_report  # noqa: E402


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "WS10a full throwaway-host probe runner: 6-Stream matrix, U12/U15-U18 fact probes, "
            "W41 four-service Zentrale outage drill, and zero-leak teardown auditor."
        )
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Run full offline mock probe, W41 outage drill, and zero-leak teardown audit (no cluster/AWS calls).",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help=(
            "Run against an owner-approved throwaway host cluster "
            "(requires --confirm-throwaway-host and throwaway-tagged --cluster-name)."
        ),
    )
    parser.add_argument(
        "--confirm-throwaway-host",
        action="store_true",
        help="Explicit owner-approval acknowledgement required for --live execution (AGENTS.md cloud gate).",
    )
    parser.add_argument(
        "--installation",
        type=Path,
        required=True,
        help="Path to installation.yaml.",
    )
    parser.add_argument(
        "--tombstones",
        type=Path,
        default=None,
        help="Optional path to tombstones.yaml.",
    )
    parser.add_argument(
        "--pr",
        type=int,
        default=1,
        help="Positive integer PR number scoping the 6-Stream matrix (default: 1).",
    )
    parser.add_argument(
        "--cluster-name",
        default=None,
        help=(
            "Throwaway cluster name carrying an explicit 'throwaway' marker token "
            "(required for --live; defaults to ws-throwaway-pr<pr> in --dry-run)."
        ),
    )
    parser.add_argument(
        "--cluster-tag-key",
        default=DEFAULT_CLUSTER_TAG_KEY,
        help=f"Cluster scoping tag key (default: {DEFAULT_CLUSTER_TAG_KEY}).",
    )
    parser.add_argument(
        "--kube-context",
        default=None,
        help="Optional kubectl context for --live execution.",
    )
    parser.add_argument(
        "--aws-region",
        default=None,
        help="Optional AWS region for --live cloud teardown audit.",
    )
    parser.add_argument(
        "--pins",
        type=Path,
        default=VCLUSTER_RING_DEFAULTS_PATH,
        help="Path to vcluster-ring-defaults.yaml for U18 compatibility matrix.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Write schema-validated harness report JSON (harness/runner/report.schema.json) to path.",
    )
    parser.add_argument(
        "--transcript-json",
        type=Path,
        default=None,
        help="Optional path to write the timestamped W41 OutageDrillTranscript JSON.",
    )
    parser.add_argument(
        "--teardown-audit-json",
        type=Path,
        default=None,
        help="Optional path to write the CloudTeardownAuditResult JSON.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the validated harness report JSON to stdout.",
    )
    return parser


def _write_sanitized_json(path: Path, serialized: str, label: str) -> None:
    violations = detect_unredacted_aws_account_ids(serialized)
    if violations:
        raise ValueError(f"refusing to write {label}: {'; '.join(violations)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialized, encoding="utf-8")


def main(
    argv: Sequence[str] | None = None,
    *,
    probe_backend: ProbeBackend | None = None,
    outage_backend: OutageDrillBackend | None = None,
    cloud_teardown_backend: CloudTeardownBackend | None = None,
) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        validate_pr_number(args.pr)
    except ValueError as exc:
        print(f"full-probe error: {exc}", file=sys.stderr)
        return 2

    if args.live:
        if not args.confirm_throwaway_host:
            print(
                "full-probe error: refusing --live execution without --confirm-throwaway-host "
                "(AGENTS.md requires explicit owner approval for cloud/throwaway-host resources)",
                file=sys.stderr,
            )
            return 2
        if not args.cluster_name:
            print(
                "full-probe error: --live requires --cluster-name carrying an explicit "
                "'throwaway' marker token",
                file=sys.stderr,
            )
            return 2

    cluster_name = args.cluster_name or f"ws-throwaway-pr{args.pr}"
    if not is_throwaway_cluster_name(cluster_name):
        print(
            f"full-probe error: refusing target cluster {cluster_name!r}; cluster name must be a "
            "valid DNS label containing a 'throwaway' marker token and no production/standing token",
            file=sys.stderr,
        )
        return 2
    cluster_name = validate_throwaway_cluster_name(cluster_name)

    try:
        inst_doc = load_installation(args.installation)
        tombstones = load_tombstones(args.tombstones) if args.tombstones else ()
    except Exception as exc:  # noqa: BLE001
        print(f"full-probe error: failed loading declaration inputs: {exc}", file=sys.stderr)
        return 2

    effective_probe_backend = probe_backend
    effective_outage_backend = outage_backend
    effective_cloud_backend = cloud_teardown_backend

    if args.live:
        if effective_probe_backend is None:
            effective_probe_backend = LiveProbeBackend(kube_context=args.kube_context)
        if effective_outage_backend is None:
            effective_outage_backend = LiveOutageDrillBackend(kube_context=args.kube_context)
        if effective_cloud_backend is None:
            effective_cloud_backend = AwsCliCloudTeardownBackend(
                region=args.aws_region,
                kube_context=args.kube_context,
            )

    try:
        result = run_full_throwaway_probe(
            installation_doc=inst_doc,
            pr_number=args.pr,
            cluster_name=cluster_name,
            dry_run=bool(args.dry_run),
            confirm_throwaway_host=bool(args.confirm_throwaway_host),
            cluster_tag_key=args.cluster_tag_key,
            tombstones=tombstones,
            probe_backend=effective_probe_backend,
            outage_backend=effective_outage_backend,
            cloud_teardown_backend=effective_cloud_backend,
            pins_path=args.pins,
        )
    except PermissionError as exc:
        print(f"full-probe refused (fail-closed): {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"full-probe error: {exc}", file=sys.stderr)
        return 1

    schema_errors = validate_report(result.report)
    if schema_errors:
        print(
            f"full-probe error: emitted report failed report.schema.json validation: "
            f"{'; '.join(schema_errors)}",
            file=sys.stderr,
        )
        return 1

    serialized_report = serialize_report(result.report)
    if args.output_json is not None:
        try:
            _write_sanitized_json(args.output_json, serialized_report, "report JSON")
        except ValueError as exc:
            print(f"full-probe error: {exc}", file=sys.stderr)
            return 1

    if args.transcript_json is not None and result.outage_transcript is not None:
        transcript_text = json.dumps(result.outage_transcript.to_dict(), indent=2) + "\n"
        try:
            _write_sanitized_json(args.transcript_json, transcript_text, "outage transcript JSON")
        except ValueError as exc:
            print(f"full-probe error: {exc}", file=sys.stderr)
            return 1

    if args.teardown_audit_json is not None and result.cloud_teardown_audit is not None:
        audit_text = json.dumps(result.cloud_teardown_audit.to_dict(), indent=2) + "\n"
        try:
            _write_sanitized_json(args.teardown_audit_json, audit_text, "teardown audit JSON")
        except ValueError as exc:
            print(f"full-probe error: {exc}", file=sys.stderr)
            return 1

    if args.json:
        print(serialized_report, end="")
    else:
        rep = result.report
        facts_pass = sum(1 for f in rep["facts"] if f["status"] == "PASS")
        reqs_pass = sum(1 for r in rep["requirements"] if r["status"] == "PASS")
        print(
            f"full-probe: [{rep['overallStatus']}] mode={'dry-run' if rep['dryRun'] else 'live'} "
            f"installation={rep['installationName']} cluster={cluster_name} "
            f"streams={rep['matrix']['streamCount']} reqs={reqs_pass}/{len(rep['requirements'])} "
            f"facts={facts_pass}/{len(rep['facts'])} teardownOk={rep['teardown']['ok']} "
            f"elapsedMs={rep['totalElapsedMs']}"
        )

    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
