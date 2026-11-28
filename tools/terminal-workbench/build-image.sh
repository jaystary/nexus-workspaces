#!/bin/sh
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
#
# Builds the multi-arch (linux/amd64, linux/arm64) non-root Terminal Workbench OCI image
# from `tools/terminal-workbench/Containerfile` using Docker BuildKit (`--no-cache`,
# `SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`).
set -eu

export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "$REPO_ROOT"

PLATFORMS="${TERMINAL_WORKBENCH_PLATFORMS:-linux/amd64,linux/arm64}"
OUT_PATH="${TERMINAL_WORKBENCH_IMAGE_OUT:-tools/terminal-workbench/terminal-workbench.oci.tar}"
PUSH_TAG="${TERMINAL_WORKBENCH_IMAGE_TAG:-}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || printf '0')}"

command -v docker >/dev/null 2>&1 || {
    printf 'error: docker is required to build terminal-workbench image\n' >&2
    exit 1
}

if [ -n "$PUSH_TAG" ]; then
    docker buildx build \
        --no-cache \
        --platform "$PLATFORMS" \
        --provenance=false \
        --sbom=false \
        --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
        --tag "$PUSH_TAG" \
        --push \
        -f "${SCRIPT_DIR}/Containerfile" \
        "$SCRIPT_DIR"
    printf 'pushed multi-arch terminal-workbench image %s (%s)\n' "$PUSH_TAG" "$PLATFORMS"
else
    mkdir -p "$(dirname "$OUT_PATH")"
    docker buildx build \
        --no-cache \
        --platform "$PLATFORMS" \
        --provenance=false \
        --sbom=false \
        --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
        --output "type=oci,dest=${OUT_PATH},rewrite-timestamp=true" \
        -f "${SCRIPT_DIR}/Containerfile" \
        "$SCRIPT_DIR"
    printf 'built multi-arch terminal-workbench OCI archive %s (%s)\n' "$OUT_PATH" "$PLATFORMS"
fi
