# Feature: WS8a, WS8b, WS8c
"""One command for the live proofs of WS8a (#19), WS8b (#20) and WS8c (#21) on a throwaway host:

    python3 -m harness.probes.live_host --host harness/probes/live_host/throwaway-host.yaml

against the cluster of `KUBECONFIG`, with `NEXUS_KERNEL_REPO` a clone of the kernel repository that
holds the pinned commit and the handover of the pin on disk. `--plant` plants one fault per proof
(`webhook-secret` for WS8a, `row-quiesce` for WS8b, `metrics-url` for WS8c), each of which makes
its proof fail. The probe removes all it made, also on SIGTERM, and exits 0 only when every check
passed and every teardown step succeeded."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import signal
import sys
import tempfile
import time

from harness.probes.e2e_kernel.models import CheckRecord
from harness.probes.live_host.proofs import prove_ws8a, prove_ws8b, prove_ws8c
from harness.probes.live_host.stack import Host, Stack, kubectl, leftovers

PLANTS = ("webhook-secret", "row-quiesce", "metrics-url")
# The controller's metering pass: settle delay and poll *(Vorschlag)*, as stack.py sets them.
SETTLE_SECS, POLL_SECS = 120, 30


def _guarded(name: str, step, *args, **kwargs) -> list[CheckRecord]:  # type: ignore[no-untyped-def]
    t0 = time.monotonic()
    # The step appends its checks here, so an exception late in a proof keeps the checks before it.
    checks: list[CheckRecord] = []
    try:
        step(*args, checks=checks, **kwargs)
    except Exception as exc:  # noqa: BLE001 - a failed step is a failed check, the next proof still runs
        checks.append(CheckRecord(name, False, f"{type(exc).__name__}: {exc}"[:900]))
    ms = int((time.monotonic() - t0) * 1000)
    for c in checks:
        print(f"[live-host] {'PASS' if c.passed else 'FAIL'} {c.name}: {c.detail[:600]}", flush=True)
    return [CheckRecord(c.name, c.passed, c.detail, ms) for c in checks]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m harness.probes.live_host")
    ap.add_argument("--host", type=Path, required=True, help="host file (see throwaway-host.yaml)")
    ap.add_argument("--plant", default="", help=f"comma-separated planted faults: {', '.join(PLANTS)}")
    ap.add_argument("--report-out", type=Path, help="write the JSON report here")
    args = ap.parse_args(argv)
    plants = frozenset(p for p in args.plant.split(",") if p)
    if plants - set(PLANTS):
        ap.error(f"unknown plant {sorted(plants - set(PLANTS))}")
    host = Host.load(args.host)
    started = time.time()
    checks: list[CheckRecord] = []
    interrupted = False

    def _terminate(signum: int, _frame: object) -> None:
        raise SystemExit(128 + signum)

    # SIGTERM unwinds like an error, so that the teardown below and the removal of the keys run.
    signal.signal(signal.SIGTERM, _terminate)
    with tempfile.TemporaryDirectory(prefix="live-host-") as tmp:
        stack = Stack(host, Path(tmp), plants=plants)
        try:
            # WS8a first: the controller's forge token is at most 900 s old while it runs.
            checks += _guarded("live_host_core_up", lambda checks: stack.up_core())
            if all(c.passed for c in checks):
                checks += _guarded("ws8a_step_ran", prove_ws8a, stack)
                checks += _guarded("live_host_stream_up", lambda checks: stack.up_stream())
            if stack.vc is not None and stack.task_started:
                checks += _guarded("ws8b_step_ran", prove_ws8b, stack)
                checks += _guarded("ws8c_step_ran", prove_ws8c, stack, settle_secs=SETTLE_SECS, poll_secs=POLL_SECS)
        except SystemExit as exc:
            interrupted = True
            checks.append(CheckRecord("live_host_not_interrupted", False, f"signal, exit {exc.code}; the teardown runs"))
        finally:
            # A second SIGTERM must not cut the teardown short.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            problems = stack.down()
            try:
                left = leftovers(host)
                names = kubectl("get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}").split()
            except Exception as exc:  # noqa: BLE001 - an unreadable host is not a host left as found
                left, names = [f"listing failed: {str(exc)[:200]}"], []
            checks.append(
                CheckRecord(
                    "host_left_as_found",
                    not problems and not left,
                    f"removed={not problems} {problems[:3]} left={left} namespaces={names}"
                    + (f" forgejo_last_admin_kept={stack.forge_admin_kept}" if stack.forge_admin_kept else ""),
                )
            )
            print(f"[live-host] {'PASS' if checks[-1].passed else 'FAIL'} host_left_as_found: {checks[-1].detail}", flush=True)
    passed = all(c.passed for c in checks)
    report = {
        "schema": "nexus-workspaces/live-host-report/v1",
        "host": str(args.host),
        "plants": sorted(plants),
        "kernel": stack.pin["commit"],
        "images": stack.images,
        "started": int(started),
        "elapsed_s": int(time.time() - started),
        "passed": passed,
        "checks": [asdict(c) for c in checks],
        "log": stack.log,
    }
    if args.report_out:
        args.report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[live-host] {'PASS' if passed else 'FAIL'}: {sum(c.passed for c in checks)}/{len(checks)} checks, plants={sorted(plants)}", flush=True)
    return 143 if interrupted else 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
