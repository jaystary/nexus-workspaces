# Feature: WS-UX-3c
"""Real-cluster multi-user acceptance probe for Nexus interactive terminal workbenches (SPEC.md §5.10)."""

from .probe import (
    ProbeCheckResult,
    ProbeReport,
    TerminalProbeConfig,
    UserCredentialSpec,
    load_probe_config,
    run_terminal_probe,
    validate_probe_config,
)

__all__ = [
    "ProbeCheckResult",
    "ProbeReport",
    "TerminalProbeConfig",
    "UserCredentialSpec",
    "load_probe_config",
    "run_terminal_probe",
    "validate_probe_config",
]
