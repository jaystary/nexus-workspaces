#!/bin/sh
# Feature: WS-INST-1
#
# Installs docker-buildx at the pinned version from Makefile (`BUILDX_VERSION`) outside the
# repository under `$BUILDX_DIR/cli-plugins/docker-buildx`, verified against its SHA-256 digest
# before an atomic rename so concurrent jobs sharing `$HOME` never observe a partial binary.
set -eu

: "${BUILDX_VERSION:?run through make, which holds the pin}"
: "${BUILDX_DIR:?run through make, which sets BUILDX_DIR}"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        asset="buildx-v${BUILDX_VERSION}.linux-amd64"
        sum="5fb31a097304fbf6dd4038649a0decf32c2b9510e4047acd7d68b9d700c46194"
        ;;
    Linux-aarch64)
        asset="buildx-v${BUILDX_VERSION}.linux-arm64"
        sum="722cdcdfdd6f3fb943fa1ba75102d057feb18ba72aab93b1b0a8cf2b2b48a25f"
        ;;
    *)
        printf 'error: controller-image-install supports Linux x86_64/aarch64 only (found %s %s)\n' \
            "$(uname -s)" "$(uname -m)" >&2
        exit 1
        ;;
esac

plugin="${BUILDX_DIR}/cli-plugins/docker-buildx"
if [ -f "$plugin" ] && printf '%s  %s\n' "$sum" "$plugin" | sha256sum -c - >/dev/null 2>&1; then
    DOCKER_CONFIG="$BUILDX_DIR" docker buildx version
    exit 0
fi

mkdir -p "${BUILDX_DIR}/cli-plugins"
tmp="$(mktemp "${BUILDX_DIR}/cli-plugins/.docker-buildx.XXXXXX")"
cleanup_tmp() {
    rm -f "$tmp" || true
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 130' HUP INT TERM
curl -fsSL -o "$tmp" "https://github.com/docker/buildx/releases/download/v${BUILDX_VERSION}/${asset}"
printf '%s  %s\n' "$sum" "$tmp" | sha256sum -c -
chmod 0755 "$tmp"
mv -f "$tmp" "$plugin"
DOCKER_CONFIG="$BUILDX_DIR" docker buildx version
