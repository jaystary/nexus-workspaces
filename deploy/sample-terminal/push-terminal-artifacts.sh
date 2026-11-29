#!/usr/bin/env bash
# Feature: WS-UX-3c, WS-UX-4e
# Multi-arch OCI build & push helper for `tools/terminal-workbench` (`linux/amd64,linux/arm64`;
# `terminal`, `desktop`, and `harness` flavors) and `charts/terminal-workbench` targeting any installation
# OCI registry mirror (`installation.registry.url`).
# Hardcodes zero cloud accounts, regions, or installation names (W7).
set -euo pipefail

export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"

REGISTRY="${REGISTRY_URL:-}"
FLAVOR="${TERMINAL_WORKBENCH_FLAVOR:-terminal}"
IMAGE_REPO="${TERMINAL_WORKBENCH_IMAGE_REPO:-}"
IMAGE_TAG="${TERMINAL_WORKBENCH_IMAGE_TAG_NAME:-}"
CHART_REPO="${TERMINAL_WORKBENCH_CHART_REPO:-spiegel/nexus-workspaces/charts}"
PLATFORMS="${TERMINAL_WORKBENCH_PLATFORMS:-linux/amd64,linux/arm64}"
BUNDLE_DIR="${DESKTOP_ASSET_BUNDLE_DIR:-}"
BUNDLE_DIR_EXPLICIT=0
SKIP_IMAGE=0
SKIP_CHART=0
FORCE_CHART=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: push-terminal-artifacts.sh --registry <registry-host[:port][/prefix]> [options]

Builds and pushes the multi-arch Terminal or Hybrid Desktop Workbench OCI image
(`linux/amd64,linux/arm64`) via `tools/terminal-workbench/build-image.sh` (reading
`containerimage.digest` atomically from `--metadata-file`) and packages/pushes
`charts/terminal-workbench` to any OCI Distribution v2 registry (e.g. ECR mirror,
Harbor, GHCR, or in-cluster registry).

Options:
  --registry <url>        Target OCI registry host (or set REGISTRY_URL; strips https://, http://, oci://)
  --flavor <name>         Image flavor: `terminal` (default, Containerfile), `desktop` (Containerfile.desktop), or `harness` (Containerfile.harness)
  --bundle-dir <path>     Optional verified same-origin desktop static asset bundle (`--flavor desktop` or `harness`)
  --image-repo <path>     Image repository path (default: spiegel/nexus-workspaces/{terminal,desktop,harness}-workbench)
  --image-tag <tag>       Unique immutable image tag (default: 3.14.10-alpine3.24-<git-short-12-sha>; `latest` forbidden)
  --chart-repo <path>     OCI chart repository prefix (default: spiegel/nexus-workspaces/charts)
  --platforms <list>      Comma-separated BuildKit platforms (default: linux/amd64,linux/arm64)
  --skip-image            Package and push only the Helm chart
  --skip-chart            Build and push only the multi-arch container image
  --force-chart           Allow overwriting an existing OCI chart version in the target registry
  --dry-run               Validate inputs and print exact commands without calling docker/helm push
  -h, --help              Show this help message
EOF
}

die() {
    printf 'error: %s\n' "$1" >&2
    exit 2
}

validate_segment() {
    local label="$1"
    local val="$2"
    if [ -z "$val" ]; then
        die "${label} must not be empty"
    fi
    case "$val" in
        *..* | *[[:space:]]* | *\"* | *\'* | *\$* | *\`* | *\;* | *\|* | *\&* | *\<* | *\>* | *\\*)
            die "${label} contains forbidden characters or path traversal: ${val}"
            ;;
    esac
    if ! printf '%s' "$val" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._:/,-]*$'; then
        die "${label} has invalid format: ${val}"
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --registry)
            [ $# -ge 2 ] || die "--registry requires a value"
            REGISTRY="$2"
            shift 2
            ;;
        --flavor)
            [ $# -ge 2 ] || die "--flavor requires a value (terminal, desktop, or harness)"
            FLAVOR="$2"
            shift 2
            ;;
        --bundle-dir)
            [ $# -ge 2 ] || die "--bundle-dir requires a directory path"
            BUNDLE_DIR="$2"
            BUNDLE_DIR_EXPLICIT=1
            shift 2
            ;;
        --image-repo)
            [ $# -ge 2 ] || die "--image-repo requires a value"
            IMAGE_REPO="$2"
            shift 2
            ;;
        --image-tag)
            [ $# -ge 2 ] || die "--image-tag requires a value"
            IMAGE_TAG="$2"
            shift 2
            ;;
        --chart-repo)
            [ $# -ge 2 ] || die "--chart-repo requires a value"
            CHART_REPO="$2"
            shift 2
            ;;
        --platforms)
            [ $# -ge 2 ] || die "--platforms requires a value"
            PLATFORMS="$2"
            shift 2
            ;;
        --skip-image)
            SKIP_IMAGE=1
            shift
            ;;
        --skip-chart)
            SKIP_CHART=1
            shift
            ;;
        --force-chart)
            FORCE_CHART=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (use --help)"
            ;;
    esac
done

case "$FLAVOR" in
    terminal|desktop|harness) ;;
    *)
        die "--flavor must be 'terminal', 'desktop', or 'harness', got: ${FLAVOR}"
        ;;
esac

if [ "$FLAVOR" = "terminal" ] && [ "$BUNDLE_DIR_EXPLICIT" -eq 0 ]; then
    # Ignore ambient DESKTOP_ASSET_BUNDLE_DIR when building the terminal-only flavor.
    BUNDLE_DIR=""
fi

if [ -n "$BUNDLE_DIR" ]; then
    if [ "$FLAVOR" = "terminal" ]; then
        die "--bundle-dir is only permitted with --flavor desktop or --flavor harness"
    fi
    case "$BUNDLE_DIR" in
        *..* | *[[:space:]]* | *\"* | *\'* | *\$* | *\`* | *\;* | *\|* | *\&* | *\<* | *\>* | *\\*)
            die "bundle-dir contains forbidden characters or path traversal: ${BUNDLE_DIR}"
            ;;
    esac
    [ -d "$BUNDLE_DIR" ] || die "bundle-dir does not exist or is not a directory: ${BUNDLE_DIR}"
    # Canonicalize to an absolute path before build-image.sh changes working directory to REPO_ROOT.
    BUNDLE_DIR="$(CDPATH= cd -- "$BUNDLE_DIR" && pwd)"
fi

if [ -z "$IMAGE_REPO" ]; then
    if [ "$FLAVOR" = "desktop" ]; then
        IMAGE_REPO="spiegel/nexus-workspaces/desktop-workbench"
    elif [ "$FLAVOR" = "harness" ]; then
        IMAGE_REPO="spiegel/nexus-workspaces/harness-workbench"
    else
        IMAGE_REPO="spiegel/nexus-workspaces/terminal-workbench"
    fi
fi

if [ -z "$REGISTRY" ]; then
    die "--registry (or REGISTRY_URL) is required"
fi
if [ "$SKIP_IMAGE" -eq 1 ] && [ "$SKIP_CHART" -eq 1 ]; then
    die "cannot specify both --skip-image and --skip-chart"
fi

# Default to a commit-unique tag (`3.14.10-alpine3.24-<12-char-git-sha>`) so pushes never
# untag prior images still pinned by digest in running Streams.
if [ -z "$IMAGE_TAG" ]; then
    GIT_SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD 2>/dev/null || true)"
    if [ -z "$GIT_SHORT_SHA" ]; then
        die "--image-tag is required outside a Git checkout"
    fi
    IMAGE_TAG="3.14.10-alpine3.24-${GIT_SHORT_SHA}"
fi

# Strip optional URL scheme and trailing slashes cleanly.
REGISTRY="${REGISTRY#https://}"
REGISTRY="${REGISTRY#http://}"
REGISTRY="${REGISTRY#oci://}"
while [ "${REGISTRY%/}" != "$REGISTRY" ]; do
    REGISTRY="${REGISTRY%/}"
done
IMAGE_REPO="${IMAGE_REPO#/}"
IMAGE_REPO="${IMAGE_REPO%/}"
CHART_REPO="${CHART_REPO#/}"
CHART_REPO="${CHART_REPO%/}"

validate_segment "registry" "$REGISTRY"
validate_segment "image-repo" "$IMAGE_REPO"
validate_segment "image-tag" "$IMAGE_TAG"
validate_segment "chart-repo" "$CHART_REPO"
validate_segment "platforms" "$PLATFORMS"

# Enforce stricter per-field syntax (no commas/credentials in registry; no mutable `latest` or separators in tag).
case "$REGISTRY" in
    *@* | *\?* | *\#* | *,*)
        die "registry must not contain credentials, commas, query strings, or fragments: ${REGISTRY}"
        ;;
esac
case "$IMAGE_TAG" in
    latest | LATEST | */* | *,* | *:*)
        die "image-tag must be a unique non-latest OCI tag without slashes, commas, or colons: ${IMAGE_TAG}"
        ;;
esac

IMAGE_REF="${REGISTRY}/${IMAGE_REPO}:${IMAGE_TAG}"
CHART_OCI_PREFIX="oci://${REGISTRY}/${CHART_REPO}"
CHART_DIR="${REPO_ROOT}/charts/terminal-workbench"
BUILD_IMAGE_SCRIPT="${REPO_ROOT}/tools/terminal-workbench/build-image.sh"

[ -d "$CHART_DIR" ] || die "missing chart directory: ${CHART_DIR}"
[ -f "$BUILD_IMAGE_SCRIPT" ] || die "missing image build script: ${BUILD_IMAGE_SCRIPT}"

CHART_VERSION="$(awk '/^version:[[:space:]]*/ { gsub(/["'\''[:space:]]/, "", $2); print $2; exit }' "${CHART_DIR}/Chart.yaml")"
[ -n "$CHART_VERSION" ] || die "unable to read chart version from ${CHART_DIR}/Chart.yaml"

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'dry-run: registry=%s\n' "$REGISTRY"
    printf 'dry-run: flavor=%s\n' "$FLAVOR"
    printf 'dry-run: image_tag=%s\n' "$IMAGE_TAG"
    if [ "$SKIP_CHART" -eq 0 ] && [ "$FORCE_CHART" -eq 0 ]; then
        printf 'dry-run: chart_exists_guard=helm show chart %s/terminal-workbench --version %s\n' "$CHART_OCI_PREFIX" "$CHART_VERSION"
    fi
    if [ "$SKIP_IMAGE" -eq 0 ]; then
        if [ "$FLAVOR" = "desktop" ] || [ "$FLAVOR" = "harness" ]; then
            BUNDLE_PREFIX=""
            if [ -n "$BUNDLE_DIR" ]; then
                BUNDLE_PREFIX="DESKTOP_ASSET_BUNDLE_DIR=${BUNDLE_DIR} "
            fi
            printf 'dry-run: image_cmd=TERMINAL_WORKBENCH_FLAVOR=%s %sTERMINAL_WORKBENCH_PLATFORMS=%s TERMINAL_WORKBENCH_IMAGE_TAG=%s TERMINAL_WORKBENCH_METADATA_FILE=<tmp-dir>/image-metadata.json sh tools/terminal-workbench/build-image.sh\n' \
                "$FLAVOR" "$BUNDLE_PREFIX" "$PLATFORMS" "$IMAGE_REF"
        else
            printf 'dry-run: image_cmd=TERMINAL_WORKBENCH_PLATFORMS=%s TERMINAL_WORKBENCH_IMAGE_TAG=%s TERMINAL_WORKBENCH_METADATA_FILE=<tmp-dir>/image-metadata.json sh tools/terminal-workbench/build-image.sh\n' \
                "$PLATFORMS" "$IMAGE_REF"
        fi
    fi
    if [ "$SKIP_CHART" -eq 0 ]; then
        printf 'dry-run: chart_lint=helm lint charts/terminal-workbench -f charts/terminal-workbench/ci/default-values.yaml\n'
        if [ "$FLAVOR" = "desktop" ] || [ "$FLAVOR" = "harness" ]; then
            printf 'dry-run: chart_lint_desktop_basic=helm lint charts/terminal-workbench -f charts/terminal-workbench/ci/desktop-values.yaml\n'
            printf 'dry-run: chart_lint_desktop_full=helm lint charts/terminal-workbench -f charts/terminal-workbench/ci/desktop-gateway-pvc-values.yaml\n'
        fi
        printf 'dry-run: chart_package=helm package charts/terminal-workbench --destination <tmp-dir>\n'
        printf 'dry-run: chart_push=helm push <tmp-dir>/terminal-workbench-%s.tgz %s\n' "$CHART_VERSION" "$CHART_OCI_PREFIX"
    fi
    exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

IMAGE_DIGEST=""
CHART_DIGEST=""

if [ "$SKIP_CHART" -eq 0 ]; then
    command -v helm >/dev/null 2>&1 || die "helm CLI is required to package and push charts/terminal-workbench"
    if [ "$FORCE_CHART" -eq 0 ]; then
        if helm show chart "${CHART_OCI_PREFIX}/terminal-workbench" --version "$CHART_VERSION" >/dev/null 2>&1; then
            die "chart version ${CHART_VERSION} already exists at ${CHART_OCI_PREFIX}/terminal-workbench; bump charts/terminal-workbench/Chart.yaml version or pass --force-chart to overwrite"
        fi
    fi
fi

if [ "$SKIP_IMAGE" -eq 0 ]; then
    command -v docker >/dev/null 2>&1 || die "docker CLI with buildx is required to build and push the multi-arch image"
    command -v python3 >/dev/null 2>&1 || die "python3 is required to parse BuildKit metadata JSON"
    META_FILE="${TMP_DIR}/image-metadata.json"
    printf '==> Building and pushing multi-arch %s image %s (%s)\n' "$FLAVOR" "$IMAGE_REF" "$PLATFORMS"
    TERMINAL_WORKBENCH_FLAVOR="$FLAVOR" \
    DESKTOP_ASSET_BUNDLE_DIR="$BUNDLE_DIR" \
    TERMINAL_WORKBENCH_PLATFORMS="$PLATFORMS" \
    TERMINAL_WORKBENCH_IMAGE_TAG="$IMAGE_REF" \
    TERMINAL_WORKBENCH_METADATA_FILE="$META_FILE" \
        sh "$BUILD_IMAGE_SCRIPT"
    [ -f "$META_FILE" ] || die "BuildKit did not write metadata file ${META_FILE}"
    RAW_DIGEST="$(python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); print(str(d.get("containerimage.digest", "")).strip())' "$META_FILE")"
    if ! printf '%s' "$RAW_DIGEST" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
        die "failed to read valid multi-arch manifest digest from ${META_FILE} (got: ${RAW_DIGEST:-<empty>})"
    fi
    IMAGE_DIGEST="$RAW_DIGEST"
    printf '==> Pushed image: %s@%s\n' "$IMAGE_REF" "$IMAGE_DIGEST"
fi

if [ "$SKIP_CHART" -eq 0 ]; then
    printf '==> Linting and packaging charts/terminal-workbench (%s)\n' "$CHART_VERSION"
    helm lint "$CHART_DIR" -f "${CHART_DIR}/ci/default-values.yaml"
    if [ "$FLAVOR" = "desktop" ] || [ "$FLAVOR" = "harness" ]; then
        helm lint "$CHART_DIR" -f "${CHART_DIR}/ci/desktop-values.yaml"
        helm lint "$CHART_DIR" -f "${CHART_DIR}/ci/desktop-gateway-pvc-values.yaml"
    fi
    helm package "$CHART_DIR" --destination "$TMP_DIR"
    CHART_TGZ="${TMP_DIR}/terminal-workbench-${CHART_VERSION}.tgz"
    [ -f "$CHART_TGZ" ] || die "expected packaged chart archive not found: ${CHART_TGZ}"
    printf '==> Pushing Helm chart to %s\n' "$CHART_OCI_PREFIX"
    if ! PUSH_OUT="$(helm push "$CHART_TGZ" "$CHART_OCI_PREFIX" 2>&1)"; then
        printf '%s\n' "$PUSH_OUT" >&2
        die "helm push failed for ${CHART_TGZ} -> ${CHART_OCI_PREFIX}"
    fi
    printf '%s\n' "$PUSH_OUT"
    CHART_DIGEST="$(printf '%s\n' "$PUSH_OUT" | grep -E '^Digest:[[:space:]]*sha256:[0-9a-f]{64}$' | grep -Eo 'sha256:[0-9a-f]{64}' | head -n 1 || true)"
    if [ -z "$CHART_DIGEST" ]; then
        die "failed to parse OCI chart digest from helm push output"
    fi
    printf '==> Pushed chart: %s/terminal-workbench:%s@%s\n' "$CHART_OCI_PREFIX" "$CHART_VERSION" "$CHART_DIGEST"
fi

VALUES_HINT="deploy/sample-terminal/terminal-workbench-values.yaml"
EXTRA_DESKTOP_SETS=""
if [ "$FLAVOR" = "desktop" ] || [ "$FLAVOR" = "harness" ]; then
    VALUES_HINT="deploy/sample-terminal/desktop-workbench-values.yaml"
    EXTRA_DESKTOP_SETS=" \\
    --set desktop.workVolume.storageClassName=<encrypted-rwo-delete-storage-class> \\
    --set desktop.gateway.url=https://gateway.workspace.svc.cluster.local:<installation.core.gateway.port> \\
    --set desktop.gateway.trustDomain=<installation.core.trustDomain> \\
    --set desktop.git.allowedHost=<declared-git-host>"
fi

cat <<EOF

Published Terminal Workbench (${FLAVOR}) artifacts:
  flavor:        ${FLAVOR}
  image_ref:     ${IMAGE_REF}${IMAGE_DIGEST:+@${IMAGE_DIGEST}}
  image_digest:  ${IMAGE_DIGEST:-<skipped>}
  chart_ref:     ${CHART_OCI_PREFIX}/terminal-workbench:${CHART_VERSION}${CHART_DIGEST:+@${CHART_DIGEST}}

Deploy inside your Stream's virtual cluster (\`terminal.namespace: workbench\`):
  helm upgrade --install terminal-workbench \\
    ${CHART_OCI_PREFIX}/terminal-workbench --version ${CHART_VERSION} \\
    --namespace workbench --create-namespace \\
    -f ${VALUES_HINT} \\
    --set registry=${REGISTRY} \\
    --set image.repository=${IMAGE_REPO} \\
    --set image.tag=${IMAGE_TAG} \\
    --set image.digest=${IMAGE_DIGEST:-sha256:<image-digest>} \\
    --set labelPrefix=<installation.labelPrefix> \\
    --set factoryName=<installation.factory> \\
    --set streamName=<stream.name> \\
    --set sessionPod.runtimeClassName=<installation.runtimes.sandboxed>${EXTRA_DESKTOP_SETS}
EOF
