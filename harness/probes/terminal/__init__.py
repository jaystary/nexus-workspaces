# Feature: WS-UX-3c, WS-UX-4e
"""Real-cluster multi-user acceptance probe for Nexus interactive terminal & hybrid desktop workbenches (SPEC.md §§5.8, 5.10)."""

from typing import Any

from .probe import (
    ProbeCheckResult,
    ProbeReport,
    TerminalProbeConfig,
    UserCredentialSpec,
    load_probe_config,
    run_terminal_probe,
    validate_probe_config,
)


def __getattr__(name: str) -> Any:
    # Lazy-import desktop_probe so importing harness.probes.terminal does not eagerly load POSIX-only pty/fcntl modules.
    if name == "run_desktop_probe":
        from .desktop_probe import run_desktop_probe

        return run_desktop_probe
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ProbeCheckResult",
    "ProbeReport",
    "TerminalProbeConfig",
    "UserCredentialSpec",
    "load_probe_config",
    "run_desktop_probe",
    "run_terminal_probe",
    "validate_probe_config",
]
