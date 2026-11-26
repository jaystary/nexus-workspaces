# Feature: WS10a, WS8a, WS8b, WS8c
"""CLI entrypoint for `python3 -m harness.probes.e2e_kernel` and `make e2e-sandbox`."""

from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys
from typing import Any

from harness.probes.e2e_kernel.models import E2eConfig, VALID_MODES
from harness.probes.e2e_kernel.runner import DualPlaneE2eRunner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="e2e-kernel",
        description="Run dual-plane live E2E verification (Standalone + Kernel-Integrated nexus_v2@84a131fe).",
    )
    parser.add_argument(
        "--mode",
        choices=sorted(VALID_MODES),
        default="dual",
        help="Execution track: dual (both), standalone, or kernel.",
    )
    parser.add_argument(
        "--namespace",
        default="",
        help="Namespace-scoped k3s sandbox namespace (required unless --dry-run).",
    )
    parser.add_argument(
        "--kube-context",
        default=None,
        help="Optional kubectl/vcluster context override.",
    )
    parser.add_argument(
        "--controller-bin",
        type=Path,
        default=None,
        help="Path to compiled workspace-controller binary.",
    )
    parser.add_argument(
        "--kernel-handover-dir",
        type=Path,
        default=None,
        help="Path to handed-over kernel build directory (defaults to /opt/nexus-kernel/<pinned_commit> when present).",
    )
    parser.add_argument(
        "--kernel-node-bin",
        type=Path,
        default=None,
        help="Path to compiled nexus_v2 kernel-node binary.",
    )
    parser.add_argument(
        "--kernel-worker-bin",
        type=Path,
        default=None,
        help="Optional path to compiled nexus_v2 kernel-worker binary verified against kernel-pin.json.",
    )
    parser.add_argument(
        "--key-stand-in-bin",
        type=Path,
        default=None,
        help="Path to compiled nexus_v2 key-stand-in binary.",
    )
    parser.add_argument(
        "--openapi-json",
        type=Path,
        default=None,
        help="Optional path to upstream nexus_v2 openapi.json verified against kernel-pin.json.",
    )
    parser.add_argument(
        "--kernel-pin",
        type=Path,
        default=None,
        help="Optional override path to kernel-pin.json (defaults to fixtures/kernel-contract/kernel-pin.json).",
    )
    parser.add_argument(
        "--require-e2e-namespace-prefix",
        action="store_true",
        help="Require --namespace to match ^e2e-[a-z0-9]([-a-z0-9]{0,57}[a-z0-9])?$ (enforced in CI).",
    )
    parser.add_argument(
        "--require-container-runtime",
        action="store_true",
        help="Fail Phase F (real Forgejo) instead of skipping it when no container runtime answers (make e2e-sandbox and CI).",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON E2E report.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=240,
        help="Per-vCluster readiness timeout in seconds.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate plan and configuration offline without touching any cluster or binary.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout instead of console summary.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = E2eConfig(
        mode=args.mode,
        namespace=args.namespace,
        kube_context=args.kube_context,
        controller_bin=args.controller_bin,
        kernel_handover_dir=args.kernel_handover_dir,
        kernel_node_bin=args.kernel_node_bin,
        kernel_worker_bin=args.kernel_worker_bin,
        key_stand_in_bin=args.key_stand_in_bin,
        openapi_json=args.openapi_json,
        kernel_pin_path=args.kernel_pin,
        report_out=args.report_out,
        dry_run=args.dry_run,
        require_e2e_namespace_prefix=args.require_e2e_namespace_prefix,
        require_container_runtime=args.require_container_runtime,
        timeout_seconds=args.timeout_seconds,
    )

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        raise SystemExit(143)

    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        runner = DualPlaneE2eRunner(cfg)
        report = runner.run()
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)

    if args.json:
        print(report.to_json(), end="")
    else:
        print(report.format_summary())
    # A skip is not a pass: exit 3 tells it apart from a failure (1).
    return {"PASS": 0, "DRY_RUN": 0, "SKIPPED": 3}.get(report.status, 1)


if __name__ == "__main__":
    raise SystemExit(main())
