#!/usr/bin/env bash
# Feature: WS-INST-4, WS9, WS2c, WS-ENT-2
# One-command, idempotent acceptance bring-up on the single-node throwaway host in exact E2E order:
#   1. throwaway-host-base (OCI registry, PostgreSQL TLS, SPIRE, Forgejo, Keycloak, Argo CD, Prometheus)
#   2. throwaway-snapshots (snapshot-capable CSI hostpath + VolumeSnapshotClass for E2E Property 14)
#   3. throwaway-gateway (agentgateway v1.7.0 + ratelimit + Valkey + mock LLM echo)
#   4. throwaway-core (declarative W2 multi-source Argo CD Application/kernel + key-stand-in + 2x workspace-controller)
#
# All Factory/trust-domain/operator/snapshot coordinates flow from environment variables so both
# default `throwaway` and E2E `harbor` acceptance runs execute identically without manual side steps,
# while preserving the standalone (`usesKernel: false`) `make throwaway-base-up` path untouched.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

WITH_SNAPSHOTS="${THROWAWAY_WITH_SNAPSHOTS:-1}"
WITH_GATEWAY="${THROWAWAY_WITH_GATEWAY:-1}"
TRUST_DOMAIN="${THROWAWAY_TRUST_DOMAIN:-throwaway.example.invalid}"
KERNEL_PATH="${THROWAWAY_KERNEL_PATH:-core/kernel}"
export THROWAWAY_TRUST_DOMAIN="$TRUST_DOMAIN"
export THROWAWAY_KERNEL_PATH="$KERNEL_PATH"

# Fail fast on required commands, KUBECONFIG, and core image/chart pins before touching the cluster.
for cmd in kubectl helm openssl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done
if [ -z "${KUBECONFIG:-}" ] && [ ! -f "${HOME}/.kube/config" ]; then
  printf 'error: set KUBECONFIG to target the throwaway host cluster\n' >&2
  exit 1
fi
for var_name in CONTROLLER_IMAGE_DIGEST KEY_STAND_IN_DIGEST; do
  val="${!var_name:-}"
  if ! printf '%s' "$val" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    printf 'error: %s must be a lowercase sha256:<64-hex> digest (got %q)\n' "$var_name" "$val" >&2
    exit 1
  fi
done
if [ -n "${KERNEL_CHART_DIGEST:-}" ]; then
  if ! printf '%s' "$KERNEL_CHART_DIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    printf 'error: KERNEL_CHART_DIGEST must be a lowercase sha256:<64-hex> digest (got %q)\n' "$KERNEL_CHART_DIGEST" >&2
    exit 1
  fi
fi
if [ -z "${KERNEL_CHART_DIR:-}" ] && [ -z "${KERNEL_CHART_DIGEST:-}" ]; then
  printf 'error: set KERNEL_CHART_DIR (checkout of nexus_v2 kernel/deploy/) or pre-pushed KERNEL_CHART_DIGEST\n' >&2
  exit 1
fi
if [ -n "${KERNEL_CHART_DIR:-}" ] && [ ! -f "${KERNEL_CHART_DIR}/Chart.yaml" ]; then
  printf 'error: KERNEL_CHART_DIR=%q does not contain Chart.yaml\n' "$KERNEL_CHART_DIR" >&2
  exit 1
fi
if [ -n "${THROWAWAY_GATE_RULES_FILE:-}" ] && [ ! -s "${THROWAWAY_GATE_RULES_FILE}" ]; then
  printf 'error: THROWAWAY_GATE_RULES_FILE=%q is missing or empty\n' "$THROWAWAY_GATE_RULES_FILE" >&2
  exit 1
fi
if [ -n "${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE:-}" ] && [ ! -s "${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE}" ]; then
  printf 'error: THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE=%q is missing or empty\n' "$THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE" >&2
  exit 1
fi

if [ "$WITH_SNAPSHOTS" = "1" ] || [ "$WITH_SNAPSHOTS" = "true" ]; then
  export THROWAWAY_STORAGE_CLASS="${THROWAWAY_STORAGE_CLASS:-csi-hostpath-retain}"
  export THROWAWAY_SNAPSHOT_CLASS="${THROWAWAY_SNAPSHOT_CLASS:-csi-hostpath-snapclass}"
fi
if [ -n "${THROWAWAY_MODULES_DIR:-}" ] && { [ -L "${THROWAWAY_MODULES_DIR}" ] || [ ! -d "${THROWAWAY_MODULES_DIR}" ]; }; then
  printf 'error: THROWAWAY_MODULES_DIR=%q must be a real non-symlink directory\n' "${THROWAWAY_MODULES_DIR}" >&2
  exit 1
fi

printf '==> [acceptance 1/4] Bringing up throwaway-host-base (trustDomain=%s)\n' "$TRUST_DOMAIN"
bash "${SCRIPT_DIR}/up.sh"

if [ "$WITH_SNAPSHOTS" = "1" ] || [ "$WITH_SNAPSHOTS" = "true" ]; then
  printf '==> [acceptance 2/4] Bringing up throwaway-snapshots CSI add-on (E2E Property 14)\n'
  bash "${REPO_ROOT}/deploy/throwaway-snapshots/scripts/up.sh"
else
  printf '==> [acceptance 2/4] Skipping throwaway-snapshots (THROWAWAY_WITH_SNAPSHOTS=%s)\n' "$WITH_SNAPSHOTS"
fi

if [ "$WITH_GATEWAY" = "1" ] || [ "$WITH_GATEWAY" = "true" ]; then
  printf '==> [acceptance 3/4] Bringing up throwaway-gateway add-on (trustDomain=%s)\n' "$TRUST_DOMAIN"
  bash "${REPO_ROOT}/deploy/throwaway-gateway/scripts/up.sh"
else
  printf '==> [acceptance 3/4] Skipping throwaway-gateway (THROWAWAY_WITH_GATEWAY=%s)\n' "$WITH_GATEWAY"
fi

printf '==> [acceptance 4/4] Bringing up throwaway-core (Argo CD Application/kernel + workspace-controller)\n'
THROWAWAY_WITH_SNAPSHOTS=0 bash "${SCRIPT_DIR}/core-up.sh"

printf '==> Throwaway acceptance stack is Ready (base + snapshots + gateway + W2 Application/kernel + controller).\n'
