#!/bin/sh
# Feature: WS-INST-1
#
# Builds the non-root distroless `workspace-controller` OCI archive twice with Docker BuildKit
# (`--no-cache`, `--provenance=false`, `--sbom=false`, `SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`)
# from the committed files (`git archive HEAD controller`) in an isolated per-run BuildKit container,
# and compares every OCI index, manifest, config, and layer digest fail-closed via `oci_digests.py`.
#
# Pass `--plant-nondeterministic` (or `CONTROLLER_IMAGE_PLANT_NONDETERMINISTIC=1`) to inject a
# per-build non-deterministic file layer into build 2 inside the temporary build context and prove
# that the comparison fails closed without writing `$CONTROLLER_IMAGE_OUT`.
set -eu

export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
cd "$REPO_ROOT"

PLANT_NONDETERMINISTIC="${CONTROLLER_IMAGE_PLANT_NONDETERMINISTIC:-0}"
for arg in "$@"; do
    case "$arg" in
        --plant-nondeterministic)
            PLANT_NONDETERMINISTIC=1
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$arg" >&2
            exit 2
            ;;
    esac
done

: "${BUILDX_VERSION:?run through make, which holds the pin}"
: "${BUILDX_DIR:?run through make, which sets BUILDX_DIR}"
OUT_PATH="${CONTROLLER_IMAGE_OUT:-controller/target/workspace-controller.oci.tar}"
case "$OUT_PATH" in
    /*) ;;
    *) OUT_PATH="${REPO_ROOT}/${OUT_PATH}" ;;
esac

export DOCKER_CONFIG="$BUILDX_DIR"
command -v docker >/dev/null 2>&1 || {
    printf 'error: docker is required for controller-image\n' >&2
    exit 1
}
case "$(docker buildx version 2>/dev/null || true)" in
    *" v${BUILDX_VERSION} "*) ;;
    *)
        printf 'error: pinned docker buildx v%s is missing (run make controller-image-install)\n' "$BUILDX_VERSION" >&2
        exit 1
        ;;
esac

# moby/buildkit v0.35.0, pushed 2026-11-11 (moby/buildkit, 10,443 stars, Apache-2.0, pinned in deps.txt).
BUILDKIT_IMAGE="docker.io/moby/buildkit:v0.35.0@sha256:aa632b921ef07411d2cb77292cd34213d4f7b384001d6fceef1e1f25bf9752bb"

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || printf '0')}"
export SOURCE_DATE_EPOCH

tmp_dir="$(mktemp -d)"
builder="ws-controller-image-$$"
cleanup() {
    docker buildx rm -f "$builder" >/dev/null 2>&1 || true
    docker rm -f "buildx_buildkit_${builder}0" >/dev/null 2>&1 || true
    rm -rf "$tmp_dir"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

mkdir -p "$tmp_dir/context" "$tmp_dir/out"
# Build strictly from committed files (with git-recorded modes) so untracked worktree files never leak in.
git archive --format=tar HEAD controller | tar -x -p -C "$tmp_dir/context"

docker buildx create \
    --name "$builder" \
    --driver docker-container \
    --driver-opt "image=${BUILDKIT_IMAGE}" \
    --bootstrap >/dev/null

build_one() {
    n="$1"
    ctx="${tmp_dir}/context/controller"
    cfile="${ctx}/Containerfile"
    if [ "$PLANT_NONDETERMINISTIC" = "1" ]; then
        cfile="${tmp_dir}/Containerfile.planted"
        cp "${ctx}/Containerfile" "$cfile"
        printf 'COPY .planted-nondeterministic-layer /tmp/.planted-nondeterministic-layer\n' >> "$cfile"
        printf 'planted-build-%s-%s\n' "$n" "$(date +%s%N 2>/dev/null || printf '%s' "$$-$n")" > "${ctx}/.planted-nondeterministic-layer"
    fi
    docker buildx build \
        --builder "$builder" \
        --no-cache \
        --provenance=false \
        --sbom=false \
        --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
        --output "type=oci,dest=${tmp_dir}/out/workspace-controller-${n}.oci.tar,rewrite-timestamp=true" \
        -f "$cfile" \
        "$ctx"
}

build_one 1
build_one 2

if ! python3 "${SCRIPT_DIR}/oci_digests.py" \
    "${tmp_dir}/out/workspace-controller-1.oci.tar" \
    "${tmp_dir}/out/workspace-controller-2.oci.tar"; then
    rm -f "$OUT_PATH"
    exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"
mv -f "${tmp_dir}/out/workspace-controller-1.oci.tar" "$OUT_PATH"
printf 'built reproducible %s (SOURCE_DATE_EPOCH=%s)\n' "$OUT_PATH" "$SOURCE_DATE_EPOCH"
