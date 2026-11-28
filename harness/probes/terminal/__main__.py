#!/usr/bin/env python3
# Feature: WS-UX-3c
"""CLI entry point for `python3 -m harness.probes.terminal`."""

from __future__ import annotations

from .probe import main

if __name__ == "__main__":
    raise SystemExit(main())
