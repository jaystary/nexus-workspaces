#!/bin/sh
# Feature: WS-INST-1
#
# Builds the non-root distroless `workspace-controller` OCI archive twice with Docker BuildKit
# (`--no-cache`, `--provenance=false`, `--sbom=false`, `SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`)
# from the committed files (`git archive HEAD controller`), using a fresh isolated BuildKit
# container and state volume per build (tearing down build 1 before creating build 2 so no cache
# or state is shared), and compares every OCI layout, index, manifest, config, and layer digest
# fail-closed via `oci_digests.py`.
#
# Pass `--plant-nondeterministic` (or `CONTROLLER_IMAGE_PLANT_NONDETERMINISTIC=1`) to inject a
# per-build non-deterministic file layer into build 2 inside the temporary build context and prove
# that the comparison fails closed without writing or overwriting `$CONTROLLER_IMAGE_OUT`.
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
: "${BUILDKIT_IMAGE:?run through make, which holds the pin}"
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
if [ ! -x "${BUILDX_DIR}/cli-plugins/docker-buildx" ]; then
    printf 'error: pinned docker-buildx plugin is missing at %s/cli-plugins/docker-buildx (run make controller-image-install)\n' "$BUILDX_DIR" >&2
    exit 1
fi
case "$(docker buildx version 2>/dev/null || true)" in
    *" v${BUILDX_VERSION} "*) ;;
    *)
        printf 'error: pinned docker buildx v%s is missing (run make controller-image-install)\n' "$BUILDX_VERSION" >&2
        exit 1
        ;;
esac

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || printf '0')}"
export SOURCE_DATE_EPOCH

tmp_dir="$(mktemp -d)"
tmp_dir="$(CDPATH= cd -- "$tmp_dir" && pwd)"
rand_hex="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
run_id="ws-controller-image-$$-$(date +%s 2>/dev/null || printf '0')-${rand_hex}"
builder_1="${run_id}-1"
builder_2="${run_id}-2"
created_1=0
created_2=0

remove_builder() {
    b="$1"
    cname="buildx_buildkit_${b}0"
    vname="${cname}_state"
    rm_err=0
    if ! err="$(docker buildx rm -f "$b" 2>&1)"; then
        case "$err" in
            *"no builder"*|*"not found"*|*"No such"*) ;;
            *) printf 'warning: docker buildx rm -f %s failed: %s\n' "$b" "$err" >&2; rm_err=1 ;;
        esac
    fi
    if ! err="$(docker rm -fv "$cname" 2>&1)"; then
        case "$err" in
            *"No such container"*|*"not found"*) ;;
            *) printf 'warning: docker rm -fv %s failed: %s\n' "$cname" "$err" >&2; rm_err=1 ;;
        esac
    fi
    if ! err="$(docker volume rm -f "$vname" 2>&1)"; then
        case "$err" in
            *"No such volume"*|*"not found"*) ;;
            *) printf 'warning: docker volume rm -f %s failed: %s\n' "$vname" "$err" >&2; rm_err=1 ;;
        esac
    fi
    return "$rm_err"
}

cleanup() {
    rc=$?
    if [ "$created_1" = "1" ]; then
        remove_builder "$builder_1" || true
    fi
    if [ "$created_2" = "1" ]; then
        remove_builder "$builder_2" || true
    fi
    rm -rf "$tmp_dir" || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

mkdir -p "$tmp_dir/context" "$tmp_dir/out"
# Build strictly from committed files (with git-recorded modes) so untracked worktree files never leak in.
git archive --format=tar -o "${tmp_dir}/controller.tar" HEAD controller
tar -x -p -f "${tmp_dir}/controller.tar" -C "$tmp_dir/context"
rm -f "${tmp_dir}/controller.tar"

build_one() {
    n="$1"
    if [ "$n" = "1" ]; then
        b="$builder_1"
    else
        b="$builder_2"
    fi
    ctx="${tmp_dir}/context/controller"
    cfile="${ctx}/Containerfile"
    if [ "$PLANT_NONDETERMINISTIC" = "1" ]; then
        cfile="${tmp_dir}/Containerfile.planted"
        cp "${ctx}/Containerfile" "$cfile"
        printf 'COPY .planted-nondeterministic-layer /tmp/.planted-nondeterministic-layer\n' >> "$cfile"
        printf 'planted-build-%s-%s\n' "$n" "$(date +%s%N 2>/dev/null || printf '%s' "$$-$n")" > "${ctx}/.planted-nondeterministic-layer"
    fi
    docker buildx create \
        --name "$b" \
        --driver docker-container \
        --driver-opt "image=${BUILDKIT_IMAGE}" >/dev/null
    if [ "$n" = "1" ]; then
        created_1=1
    else
        created_2=1
    fi
    docker buildx inspect --bootstrap "$b" >/dev/null
    (
        cd "${tmp_dir}/out"
        docker buildx build \
            --builder "$b" \
            --no-cache \
            --provenance=false \
            --sbom=false \
            --build-arg "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}" \
            --output "type=oci,dest=workspace-controller-${n}.oci.tar,rewrite-timestamp=true" \
            -f "$cfile" \
            "$ctx"
    )
    remove_builder "$b"
    if [ "$n" = "1" ]; then
        created_1=0
    else
        created_2=0
    fi
}

build_one 1
build_one 2

if ! python3 "${SCRIPT_DIR}/oci_digests.py" \
    "${tmp_dir}/out/workspace-controller-1.oci.tar" \
    "${tmp_dir}/out/workspace-controller-2.oci.tar"; then
    exit 1
fi

mkdir -p "$(dirname "$OUT_PATH")"
mv -f "${tmp_dir}/out/workspace-controller-1.oci.tar" "$OUT_PATH"
printf 'built reproducible %s (SOURCE_DATE_EPOCH=%s)\n' "$OUT_PATH" "$SOURCE_DATE_EPOCH"
