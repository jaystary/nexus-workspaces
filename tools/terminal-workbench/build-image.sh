#!/bin/sh
# Feature: WS-UX-3 — Terminal Workbench & Hybrid Desktop Runtime (WS-UX-3b #173, WS-UX-4c #184)
#
# Builds the multi-arch (linux/amd64, linux/arm64) non-root OCI image from
# `tools/terminal-workbench/Containerfile` (default), `Containerfile.desktop`
# (`--desktop` or `TERMINAL_WORKBENCH_FLAVOR=desktop`), or `Containerfile.harness`
# (`--harness` or `TERMINAL_WORKBENCH_FLAVOR=harness`) using Docker BuildKit
# (`--no-cache`, `SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`).
#
# For `--harness`, loads `tools/terminal-workbench/codex-agent.env` by default
# (fail-closed validated via `install_extra_agent.py`) unless `--agent-env <path>`,
# `HARNESS_AGENT_ENV_FILE`, explicit ambient `EXTRA_AGENT_*` variables, or
# `--no-extra-agent` / `HARNESS_NO_EXTRA_AGENT=1` are supplied.
#
# Supports strictly offline SHA-256 verification of pre-baked desktop asset bundles
# and extra-agent pins via `DESKTOP_ASSET_BUNDLE_DIR` and `--verify-bundle-only`
# (zero internet fetches).
set -eu

export LC_ALL=C

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "$REPO_ROOT"

resolve_caller_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$CALLER_PWD" "$1" ;;
    esac
}

ENV_FLAVOR_SET=0
if [ -n "${TERMINAL_WORKBENCH_FLAVOR:-}" ]; then
    ENV_FLAVOR_SET=1
fi
FLAVOR="${TERMINAL_WORKBENCH_FLAVOR:-terminal}"
FLAVOR_FLAG=""
BUNDLE_DIR="${DESKTOP_ASSET_BUNDLE_DIR:-}"
AGENT_ENV_FILE="${HARNESS_AGENT_ENV_FILE:-}"
AGENT_ENV_FROM_ENV=0
if [ -n "$AGENT_ENV_FILE" ]; then
    AGENT_ENV_FROM_ENV=1
fi
AGENT_ENV_FLAG=0
NO_EXTRA_AGENT_ENV="${HARNESS_NO_EXTRA_AGENT:-}"
NO_EXTRA_AGENT_FLAG=0
WITH_CODEX=0
VERIFY_ONLY=0
OUT_OVERRIDE="${TERMINAL_WORKBENCH_IMAGE_OUT:-}"
METADATA_FILE="${TERMINAL_WORKBENCH_METADATA_FILE:-}"

if [ -n "$BUNDLE_DIR" ]; then
    BUNDLE_DIR="$(resolve_caller_path "$BUNDLE_DIR")"
fi
if [ -n "$AGENT_ENV_FILE" ]; then
    AGENT_ENV_FILE="$(resolve_caller_path "$AGENT_ENV_FILE")"
fi
if [ -n "$OUT_OVERRIDE" ]; then
    OUT_OVERRIDE="$(resolve_caller_path "$OUT_OVERRIDE")"
fi
if [ -n "$METADATA_FILE" ]; then
    METADATA_FILE="$(resolve_caller_path "$METADATA_FILE")"
fi

while [ "$#" -gt 0 ]; do
    case "$1" in
        --desktop)
            FLAVOR="desktop"
            FLAVOR_FLAG="desktop"
            shift
            ;;
        --harness)
            FLAVOR="harness"
            FLAVOR_FLAG="harness"
            shift
            ;;
        --bundle-dir)
            [ "$#" -ge 2 ] || { printf 'error: --bundle-dir requires a path\n' >&2; exit 2; }
            BUNDLE_DIR="$(resolve_caller_path "$2")"
            shift 2
            ;;
        --agent-env)
            [ "$#" -ge 2 ] || { printf 'error: --agent-env requires a path\n' >&2; exit 2; }
            AGENT_ENV_FILE="$(resolve_caller_path "$2")"
            AGENT_ENV_FLAG=1
            shift 2
            ;;
        --with-codex)
            WITH_CODEX=1
            shift
            ;;
        --no-extra-agent)
            NO_EXTRA_AGENT_FLAG=1
            shift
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

# Ambient HARNESS_* env vars apply only to the harness flavor (ignored on terminal/desktop);
# explicit CLI flags (--with-codex, --agent-env, --no-extra-agent) always fail closed if mismatched.
if [ "$WITH_CODEX" -eq 1 ]; then
    if [ "$FLAVOR_FLAG" = "desktop" ] || { [ "$ENV_FLAVOR_SET" -eq 1 ] && [ "$FLAVOR" != "harness" ]; }; then
        printf 'error: --with-codex is only supported with --harness flavor\n' >&2
        exit 2
    fi
    FLAVOR="harness"
fi

if [ "$AGENT_ENV_FLAG" -eq 1 ] && [ "$FLAVOR" != "harness" ]; then
    printf 'error: --agent-env is only supported with --harness flavor\n' >&2
    exit 2
fi

if [ "$NO_EXTRA_AGENT_FLAG" -eq 1 ] && [ "$FLAVOR" != "harness" ]; then
    printf 'error: --no-extra-agent is only supported with --harness flavor\n' >&2
    exit 2
fi

NO_EXTRA_AGENT=0
AGENT_ENV_EXPLICIT=0
if [ "$FLAVOR" = "harness" ]; then
    if [ -n "$NO_EXTRA_AGENT_ENV" ]; then
        case "$NO_EXTRA_AGENT_ENV" in
            0|1) NO_EXTRA_AGENT="$NO_EXTRA_AGENT_ENV" ;;
            *)
                printf 'error: HARNESS_NO_EXTRA_AGENT must be 0 or 1, got: %s\n' "$NO_EXTRA_AGENT_ENV" >&2
                exit 2
                ;;
        esac
    fi
    if [ "$NO_EXTRA_AGENT_FLAG" -eq 1 ]; then
        NO_EXTRA_AGENT=1
    fi
    if [ "$AGENT_ENV_FLAG" -eq 1 ] || [ "$AGENT_ENV_FROM_ENV" -eq 1 ]; then
        AGENT_ENV_EXPLICIT=1
    fi
    if [ "$WITH_CODEX" -eq 1 ]; then
        if [ "$NO_EXTRA_AGENT" -eq 1 ]; then
            printf 'error: --with-codex cannot be combined with --no-extra-agent or HARNESS_NO_EXTRA_AGENT=1\n' >&2
            exit 2
        fi
        if [ "$AGENT_ENV_EXPLICIT" -eq 1 ]; then
            printf 'error: --with-codex cannot be combined with --agent-env or HARNESS_AGENT_ENV_FILE\n' >&2
            exit 2
        fi
        AGENT_ENV_FILE="${SCRIPT_DIR}/codex-agent.env"
        AGENT_ENV_EXPLICIT=1
    fi
    if [ "$AGENT_ENV_EXPLICIT" -eq 1 ] && [ "$NO_EXTRA_AGENT" -eq 1 ]; then
        printf 'error: --agent-env / HARNESS_AGENT_ENV_FILE cannot be combined with --no-extra-agent or HARNESS_NO_EXTRA_AGENT=1\n' >&2
        exit 2
    fi
fi

PLATFORMS="${TERMINAL_WORKBENCH_PLATFORMS:-linux/amd64,linux/arm64}"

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

clear_extra_agent_vars() {
    EXTRA_AGENT_BIN=""
    EXTRA_AGENT_TARBALL_URL=""
    EXTRA_AGENT_TARBALL_URL_AMD64=""
    EXTRA_AGENT_TARBALL_URL_ARM64=""
    EXTRA_AGENT_TARBALL_SHA256=""
    EXTRA_AGENT_TARBALL_SHA256_AMD64=""
    EXTRA_AGENT_TARBALL_SHA256_ARM64=""
}

load_validated_agent_env() {
    env_file="$1"
    emitted="$(python3 "${SCRIPT_DIR}/install_extra_agent.py" \
        --validate-env-file "$env_file" \
        --platforms "$PLATFORMS" \
        --emit-env)"
    clear_extra_agent_vars
    old_ifs="$IFS"
    case "$-" in
        *f*) had_noglob=1 ;;
        *) had_noglob=0; set -f ;;
    esac
    IFS='
'
    for line in $emitted; do
        [ -n "$line" ] || continue
        key="${line%%=*}"
        val="${line#*=}"
        case "$key" in
            EXTRA_AGENT_BIN) EXTRA_AGENT_BIN="$val" ;;
            EXTRA_AGENT_TARBALL_URL) EXTRA_AGENT_TARBALL_URL="$val" ;;
            EXTRA_AGENT_TARBALL_URL_AMD64) EXTRA_AGENT_TARBALL_URL_AMD64="$val" ;;
            EXTRA_AGENT_TARBALL_URL_ARM64) EXTRA_AGENT_TARBALL_URL_ARM64="$val" ;;
            EXTRA_AGENT_TARBALL_SHA256) EXTRA_AGENT_TARBALL_SHA256="$val" ;;
            EXTRA_AGENT_TARBALL_SHA256_AMD64) EXTRA_AGENT_TARBALL_SHA256_AMD64="$val" ;;
            EXTRA_AGENT_TARBALL_SHA256_ARM64) EXTRA_AGENT_TARBALL_SHA256_ARM64="$val" ;;
            *)
                IFS="$old_ifs"
                [ "$had_noglob" -eq 0 ] && set +f
                printf 'error: unexpected key emitted by install_extra_agent.py: %s\n' "$key" >&2
                exit 1
                ;;
        esac
    done
    IFS="$old_ifs"
    [ "$had_noglob" -eq 0 ] && set +f
    printf 'verified extra agent pin %s (%s)\n' "$EXTRA_AGENT_BIN" "$env_file"
}

resolve_harness_extra_agent() {
    if [ "$NO_EXTRA_AGENT" -eq 1 ]; then
        clear_extra_agent_vars
        return 0
    fi
    if [ "$AGENT_ENV_EXPLICIT" -eq 1 ]; then
        load_validated_agent_env "$AGENT_ENV_FILE"
        return 0
    fi
    if [ -n "${EXTRA_AGENT_BIN:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_URL:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_URL_AMD64:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_URL_ARM64:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_SHA256:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_SHA256_AMD64:-}" ] \
        || [ -n "${EXTRA_AGENT_TARBALL_SHA256_ARM64:-}" ]; then
        python3 "${SCRIPT_DIR}/install_extra_agent.py" \
            --validate-ambient-env \
            --platforms "$PLATFORMS"
        return 0
    fi
    load_validated_agent_env "${SCRIPT_DIR}/codex-agent.env"
}

if [ "$FLAVOR" = "desktop" ]; then
    CONTAINERFILE="${SCRIPT_DIR}/Containerfile.desktop"
    DEFAULT_OUT="target/desktop-workbench.oci.tar"
    EFFECTIVE_BUNDLE="${BUNDLE_DIR:-${SCRIPT_DIR}/desktop/static}"
    verify_desktop_bundle "$EFFECTIVE_BUNDLE"
elif [ "$FLAVOR" = "harness" ]; then
    CONTAINERFILE="${SCRIPT_DIR}/Containerfile.harness"
    DEFAULT_OUT="target/harness-workbench.oci.tar"
    EFFECTIVE_BUNDLE="${BUNDLE_DIR:-${SCRIPT_DIR}/desktop/static}"
    verify_desktop_bundle "$EFFECTIVE_BUNDLE"
    resolve_harness_extra_agent
elif [ "$FLAVOR" = "terminal" ]; then
    CONTAINERFILE="${SCRIPT_DIR}/Containerfile"
    DEFAULT_OUT="target/terminal-workbench.oci.tar"
    EFFECTIVE_BUNDLE=""
else
    printf 'error: unsupported TERMINAL_WORKBENCH_FLAVOR: %s (expected terminal, desktop, or harness)\n' "$FLAVOR" >&2
    exit 2
fi

if [ "$VERIFY_ONLY" -eq 1 ]; then
    exit 0
fi

OUT_PATH="${OUT_OVERRIDE:-${DEFAULT_OUT}}"
PUSH_TAG="${TERMINAL_WORKBENCH_IMAGE_TAG:-}"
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

if [ "$FLAVOR" = "desktop" ] || [ "$FLAVOR" = "harness" ]; then
    if [ -n "$BUNDLE_DIR" ]; then
        # Stage external verified bundle into a clean temporary build context without mutating tracked files.
        TMP_CTX="$(mktemp -d)"
        cp -R "${SCRIPT_DIR}/." "$TMP_CTX/"
        rm -rf "${TMP_CTX}/desktop/static"
        mkdir -p "${TMP_CTX}/desktop/static"
        cp -R "${BUNDLE_DIR}/." "${TMP_CTX}/desktop/static/"
        verify_desktop_bundle "${TMP_CTX}/desktop/static"
        BUILD_CONTEXT="$TMP_CTX"
    fi
fi

set -- \
    --no-cache \
    --platform "$PLATFORMS" \
    --provenance=false \
    --sbom=false \
    --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"

if [ "$FLAVOR" = "harness" ]; then
    [ -n "${EXTRA_AGENT_TARBALL_URL:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_URL=${EXTRA_AGENT_TARBALL_URL}"
    [ -n "${EXTRA_AGENT_TARBALL_URL_AMD64:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_URL_AMD64=${EXTRA_AGENT_TARBALL_URL_AMD64}"
    [ -n "${EXTRA_AGENT_TARBALL_URL_ARM64:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_URL_ARM64=${EXTRA_AGENT_TARBALL_URL_ARM64}"
    [ -n "${EXTRA_AGENT_TARBALL_SHA256:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_SHA256=${EXTRA_AGENT_TARBALL_SHA256}"
    [ -n "${EXTRA_AGENT_TARBALL_SHA256_AMD64:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_SHA256_AMD64=${EXTRA_AGENT_TARBALL_SHA256_AMD64}"
    [ -n "${EXTRA_AGENT_TARBALL_SHA256_ARM64:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_TARBALL_SHA256_ARM64=${EXTRA_AGENT_TARBALL_SHA256_ARM64}"
    [ -n "${EXTRA_AGENT_BIN:-}" ] && set -- "$@" --build-arg "EXTRA_AGENT_BIN=${EXTRA_AGENT_BIN}"
fi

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
