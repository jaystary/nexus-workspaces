#!/bin/sh
# Feature: WS-UX-3 — Terminal Workbench & Hybrid Desktop Runtime (WS-UX-3b #173, WS-UX-4c #184)
#
# Builds the multi-arch (linux/amd64, linux/arm64) non-root OCI image from
# `tools/terminal-workbench/Containerfile` (default) or `Containerfile.desktop`
# (`--desktop` or `TERMINAL_WORKBENCH_FLAVOR=desktop`) using Docker BuildKit
# (`--no-cache`, `SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`).
#
# Supports strictly offline SHA-256 verification of pre-baked desktop asset bundles via
# `DESKTOP_ASSET_BUNDLE_DIR` and `--verify-bundle-only` (zero internet fetches).
set -eu

export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "$REPO_ROOT"

FLAVOR="${TERMINAL_WORKBENCH_FLAVOR:-terminal}"
BUNDLE_DIR="${DESKTOP_ASSET_BUNDLE_DIR:-}"
VERIFY_ONLY=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --desktop)
            FLAVOR="desktop"
            shift
            ;;
        --bundle-dir)
            [ "$#" -ge 2 ] || { printf 'error: --bundle-dir requires a path\n' >&2; exit 2; }
            BUNDLE_DIR="$2"
            shift 2
            ;;
        --verify-bundle-only)
            VERIFY_ONLY=1
            shift
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

verify_desktop_bundle() {
    bundle_path="$1"
    python3 - "$bundle_path" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
sums_path = root / "sha256sums.json"
if not sums_path.is_file() or sums_path.is_symlink():
    sys.exit(f"error: desktop asset bundle missing sha256sums.json in {root}")
data = json.loads(sums_path.read_text(encoding="utf-8"))
files = data.get("files") if isinstance(data, dict) else None
if not isinstance(files, dict) or not files:
    sys.exit(f"error: desktop asset bundle sha256sums.json has empty files map in {root}")
expected_set = set()
for rel, expected in sorted(files.items()):
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in rel.split("/"):
        sys.exit(f"error: unsafe relative path in sha256sums.json: {rel!r}")
    if not isinstance(expected, str) or len(expected) != 64:
        sys.exit(f"error: invalid sha256 hex digest for {rel!r}")
    expected_set.add(rel)

actual_set = set()
for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    cur = Path(dirpath)
    for dname in dirnames:
        dpath = cur / dname
        if dpath.is_symlink():
            sys.exit(f"error: symlink directory forbidden in desktop bundle: {dpath.relative_to(root)}")
    for fname in filenames:
        fpath = cur / fname
        if fpath.is_symlink():
            sys.exit(f"error: symlink file forbidden in desktop bundle: {fpath.relative_to(root)}")
        if cur == root and fname == "sha256sums.json":
            continue
        actual_set.add(fpath.relative_to(root).as_posix())

extra = sorted(actual_set - expected_set)
missing = sorted(expected_set - actual_set)
if extra or missing:
    sys.exit(f"error: desktop bundle file set mismatch (extra={extra}, missing={missing})")

for rel, expected in sorted(files.items()):
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        sys.exit(f"error: asset path escapes bundle directory: {rel!r}")
    if not target.is_file() or target.is_symlink():
        sys.exit(f"error: missing or symlinked asset file: {rel!r}")
    actual = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual != expected.lower():
        sys.exit(f"error: sha256 mismatch for {rel}: expected {expected.lower()}, got {actual}")
print(f"verified {len(files)} desktop static asset(s) via sha256sums.json")
PY
}

if [ "$FLAVOR" = "desktop" ]; then
    CONTAINERFILE="${SCRIPT_DIR}/Containerfile.desktop"
    DEFAULT_OUT="target/desktop-workbench.oci.tar"
    EFFECTIVE_BUNDLE="${BUNDLE_DIR:-${SCRIPT_DIR}/desktop/static}"
    verify_desktop_bundle "$EFFECTIVE_BUNDLE"
else
    CONTAINERFILE="${SCRIPT_DIR}/Containerfile"
    DEFAULT_OUT="target/terminal-workbench.oci.tar"
    EFFECTIVE_BUNDLE=""
fi

if [ "$VERIFY_ONLY" -eq 1 ]; then
    exit 0
fi

PLATFORMS="${TERMINAL_WORKBENCH_PLATFORMS:-linux/amd64,linux/arm64}"
OUT_PATH="${TERMINAL_WORKBENCH_IMAGE_OUT:-${DEFAULT_OUT}}"
PUSH_TAG="${TERMINAL_WORKBENCH_IMAGE_TAG:-}"
METADATA_FILE="${TERMINAL_WORKBENCH_METADATA_FILE:-}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || printf '0')}"

command -v docker >/dev/null 2>&1 || {
    printf 'error: docker is required to build terminal-workbench image\n' >&2
    exit 1
}

BUILD_CONTEXT="$SCRIPT_DIR"
TMP_CTX=""
cleanup() {
    if [ -n "$TMP_CTX" ] && [ -d "$TMP_CTX" ]; then
        rm -rf "$TMP_CTX"
    fi
}
trap cleanup EXIT

if [ "$FLAVOR" = "desktop" ] && [ -n "$BUNDLE_DIR" ]; then
    # Stage external verified bundle into a clean temporary build context without mutating tracked files.
    TMP_CTX="$(mktemp -d)"
    cp -R "${SCRIPT_DIR}/." "$TMP_CTX/"
    rm -rf "${TMP_CTX}/desktop/static"
    mkdir -p "${TMP_CTX}/desktop/static"
    cp -R "${BUNDLE_DIR}/." "${TMP_CTX}/desktop/static/"
    verify_desktop_bundle "${TMP_CTX}/desktop/static"
    BUILD_CONTEXT="$TMP_CTX"
fi

set -- \
    --no-cache \
    --platform "$PLATFORMS" \
    --provenance=false \
    --sbom=false \
    --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"

if [ -n "$METADATA_FILE" ]; then
    mkdir -p "$(dirname "$METADATA_FILE")"
    set -- "$@" --metadata-file "$METADATA_FILE"
fi

if [ -n "$PUSH_TAG" ]; then
    docker buildx build "$@" \
        --tag "$PUSH_TAG" \
        --push \
        -f "$CONTAINERFILE" \
        "$BUILD_CONTEXT"
    printf 'pushed multi-arch %s image %s (%s)\n' "$FLAVOR" "$PUSH_TAG" "$PLATFORMS"
else
    mkdir -p "$(dirname "$OUT_PATH")"
    docker buildx build "$@" \
        --output "type=oci,dest=${OUT_PATH},rewrite-timestamp=true" \
        -f "$CONTAINERFILE" \
        "$BUILD_CONTEXT"
    printf 'built multi-arch %s OCI archive %s (%s)\n' "$FLAVOR" "$OUT_PATH" "$PLATFORMS"
fi
