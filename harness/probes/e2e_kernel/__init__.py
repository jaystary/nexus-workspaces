# Feature: WS10a, WS8a, WS8b, WS8c
"""Dual-plane live end-to-end verification suite for Standalone and Kernel-Integrated Workspaces."""

from __future__ import annotations

from harness.probes.e2e_kernel.models import (
    CheckRecord,
    DualPlaneE2eReport,
    E2eConfig,
    PhaseResult,
    ProcessEntry,
    TeardownDiff,
    TrackReport,
)
from harness.probes.e2e_kernel.runner import DualPlaneE2eRunner

__all__ = [
    "CheckRecord",
    "DualPlaneE2eReport",
    "DualPlaneE2eRunner",
    "E2eConfig",
    "PhaseResult",
    "ProcessEntry",
    "TeardownDiff",
    "TrackReport",
]
