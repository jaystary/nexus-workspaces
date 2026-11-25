#!/usr/bin/env bash
# Feature: WS-INST-4, WS9, WS2c, WS-ENT-2
# Reverse-order idempotent teardown for the throwaway-host acceptance stack:
#   1. throwaway-gateway (if THROWAWAY_WITH_GATEWAY != 0; runs while ws-core still holds its Helm
#      release Secret so cluster-scoped GatewayClass, ClusterRole, and ClusterSPIFFEIDs uninstall
#      cleanly while preserving ws-core for core-down.sh)
#   2. throwaway-core (Application/kernel, workspace-controller, temporary stream-* / adapter-* namespaces)
#   3. throwaway-snapshots (if THROWAWAY_WITH_SNAPSHOTS != 0; runs after stream-* PVCs/PVs/snapshots are gone)
#   4. throwaway-host-base (if THROWAWAY_TEARDOWN_BASE=1; default 1 for full clean wipe, set 0 to preserve base)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

WITH_SNAPSHOTS="${THROWAWAY_WITH_SNAPSHOTS:-1}"
WITH_GATEWAY="${THROWAWAY_WITH_GATEWAY:-1}"
TEARDOWN_BASE="${THROWAWAY_TEARDOWN_BASE:-1}"

if [ "$WITH_GATEWAY" = "1" ] || [ "$WITH_GATEWAY" = "true" ]; then
  printf '==> [acceptance-down 1/4] Tearing down throwaway-gateway add-on\n'
  bash "${REPO_ROOT}/deploy/throwaway-gateway/scripts/down.sh"
else
  printf '==> [acceptance-down 1/4] Skipping throwaway-gateway (THROWAWAY_WITH_GATEWAY=%s)\n' "$WITH_GATEWAY"
fi

printf '==> [acceptance-down 2/4] Tearing down throwaway-core and workspace-controller\n'
bash "${SCRIPT_DIR}/core-down.sh"

if [ "$WITH_SNAPSHOTS" = "1" ] || [ "$WITH_SNAPSHOTS" = "true" ]; then
  printf '==> [acceptance-down 3/4] Tearing down throwaway-snapshots CSI add-on\n'
  bash "${REPO_ROOT}/deploy/throwaway-snapshots/scripts/down.sh"
else
  printf '==> [acceptance-down 3/4] Skipping throwaway-snapshots (THROWAWAY_WITH_SNAPSHOTS=%s)\n' "$WITH_SNAPSHOTS"
fi

if [ "$TEARDOWN_BASE" = "1" ] || [ "$TEARDOWN_BASE" = "true" ]; then
  printf '==> [acceptance-down 4/4] Tearing down throwaway-host-base\n'
  bash "${SCRIPT_DIR}/down.sh"
else
  printf '==> [acceptance-down 4/4] Preserving throwaway-host-base (THROWAWAY_TEARDOWN_BASE=%s)\n' "$TEARDOWN_BASE"
fi

printf '==> Throwaway acceptance teardown complete.\n'
