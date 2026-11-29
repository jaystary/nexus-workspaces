#!/bin/sh
# Feature: WS-UX-3 — Hybrid Desktop Runtime (WS-UX-4c #184)
#
# Reproducibly builds a self-contained, 100% same-origin Unkernel static bundle
# from pinned upstream sources + `unkernel-nexus.patch`, verifies SHA-256 digests
# of the pinned Linux-in-WebAssembly kernel and Alpine rootfs image, generates
# `manifest.json` + `sha256sums.json`, and validates the output via
# `build-image.sh --desktop --bundle-dir <out> --verify-bundle-only`.
#
# Multi-MB `.wasm` / `.erofs` binaries MUST NOT be committed to Git; pass an
# output directory outside the repository (e.g. `/tmp/nexus-unkernel-bundle`)
# and feed it to `build-image.sh --desktop --bundle-dir <out>`.
set -eu

export LC_ALL=C

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
WORKBENCH_DIR="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${WORKBENCH_DIR}/../.." && pwd)"
PATCH_FILE="${SCRIPT_DIR}/unkernel-nexus.patch"
STUB_LOADER="${SCRIPT_DIR}/static/loader.js"

UNKERNEL_REPO="${UNKERNEL_REPO:-https://github.com/pithings/unkernel.git}"
UNKERNEL_COMMIT="bc6e5ba6a06f6fd729a240d8774ec84c8e8dca66"
KERNEL_RELEASE="v0.2.0-261127-3b71fa5"
KERNEL_URL="https://github.com/pithings/unkernel/releases/download/${KERNEL_RELEASE}/unkernel.wasm"
KERNEL_SHA256="a392c07118118e1ba608197a76be87281f9e8ca3e4d5c9a691c787787b02147d"
DERIVED_UP_WASM_SHA256="4ead0694038670fb1530feb3a2f462dc84e4077e875296d72d8d79211f53e098"
DERIVED_SMP_WASM_SHA256="311be402b1d3ab31ebff2a5bac8dc460a89a11da5643a7247b7413ccc4c5ba34"
ALPINE_URL="https://github.com/pithings/unkernel/releases/download/${KERNEL_RELEASE}/alpine.erofs"
ALPINE_SHA256="2b4d5ce3a4eaec57d772bce26d15647b1fd9fd48d52eeb2563b3a1bd66735115"
DISTROS_JSON_URL="https://github.com/pithings/unkernel/releases/download/${KERNEL_RELEASE}/distros.json"
DISTROS_JSON_SHA256="c58ad52080fb5a546f49a25179f874e459459bb0941ba74e8936d1a9044dc7e5"
PNPM_VERSION="12.14.0"

OUT_DIR=""
CACHE_DIR=""
ASSETS_DIR=""
SRC_DIR=""

usage() {
    cat <<'EOF'
Usage: build-unkernel-bundle.sh --out <dir> [--cache-dir <dir>] [--assets-dir <dir>] [--src-dir <dir>]

Options:
  --out <dir>         Destination directory for the same-origin static bundle (must be outside repo)
  --cache-dir <dir>   Optional cache directory for downloaded kernel/rootfs assets
  --assets-dir <dir>  Optional pre-downloaded assets directory (unkernel.wasm + distros/{alpine.erofs,distros.json})
  --src-dir <dir>     Optional local git checkout/mirror of pithings/unkernel containing pinned commit
  -h, --help          Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out)
            [ "$#" -ge 2 ] || { printf 'error: --out requires a directory path\n' >&2; exit 2; }
            OUT_DIR="$2"
            shift 2
            ;;
        --cache-dir)
            [ "$#" -ge 2 ] || { printf 'error: --cache-dir requires a directory path\n' >&2; exit 2; }
            CACHE_DIR="$2"
            shift 2
            ;;
        --assets-dir)
            [ "$#" -ge 2 ] || { printf 'error: --assets-dir requires a directory path\n' >&2; exit 2; }
            ASSETS_DIR="$2"
            shift 2
            ;;
        --src-dir)
            [ "$#" -ge 2 ] || { printf 'error: --src-dir requires a directory path\n' >&2; exit 2; }
            SRC_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[ -n "$OUT_DIR" ] || { printf 'error: --out <dir> is required\n' >&2; usage >&2; exit 2; }
[ -f "$PATCH_FILE" ] || { printf 'error: missing patch file %s\n' "$PATCH_FILE" >&2; exit 1; }

for req_bin in git curl node python3; do
    command -v "$req_bin" >/dev/null 2>&1 || {
        printf 'error: required tool %s not found in PATH\n' "$req_bin" >&2
        exit 1
    }
done

# Fail-closed output path guard (R1-H1):
# Refuses symlinks, repo descendants AND ancestors (e.g. `..`, `/`, `$HOME`), system roots,
# any git worktree, and non-empty directories that are not an existing Nexus Unkernel bundle.
validate_out_dir() {
    python3 - "$1" "$REPO_ROOT" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

raw_arg = sys.argv[1]
raw_out = Path(raw_arg).expanduser()
if os.path.lexists(raw_out) and raw_out.is_symlink():
    sys.exit(f"error: --out ({raw_out}) must not be a symlink")

out = raw_out.resolve()
repo = Path(sys.argv[2]).resolve()
home = Path.home().resolve()

forbidden_raw = (
    Path("/"),
    home,
    Path("/tmp"),
    Path("/var"),
    Path("/usr"),
    Path("/etc"),
    Path("/opt"),
    Path("/bin"),
    Path("/sbin"),
    Path("/System"),
    Path("/Users"),
    Path("/root"),
)
forbidden = set()
for entry in forbidden_raw:
    forbidden.add(entry)
    try:
        forbidden.add(entry.resolve())
    except OSError:
        pass
if out in forbidden:
    sys.exit(f"error: --out ({out}) must not target a system, root, temp-root, or home directory")

if out == repo or out.is_relative_to(repo) or repo.is_relative_to(out):
    sys.exit(
        f"error: --out ({out}) must be strictly outside and not an ancestor of the git repository ({repo})"
    )

# Refuse any git worktree (not only REPO_ROOT).
probe = out
while not probe.exists() and probe != probe.parent:
    probe = probe.parent
if probe.is_dir():
    res = subprocess.run(
        ["git", "-C", str(probe), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip() == "true":
        sys.exit(f"error: --out ({out}) must not reside inside any git worktree")

# If the destination already exists, allow replacement ONLY if empty or an existing Nexus Unkernel bundle.
if os.path.lexists(out):
    if out.is_symlink() or not out.is_dir():
        sys.exit(f"error: --out ({out}) exists and is not a regular directory")
    is_empty = next(out.iterdir(), None) is None
    if not is_empty:
        manifest_path = out / "manifest.json"
        sums_path = out / "sha256sums.json"
        if (
            not manifest_path.is_file()
            or manifest_path.is_symlink()
            or not sums_path.is_file()
            or sums_path.is_symlink()
        ):
            sys.exit(
                f"error: --out ({out}) is non-empty and not an existing Nexus Unkernel bundle; refusing to overwrite"
            )
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            sums = json.loads(sums_path.read_text(encoding="utf-8"))
        except Exception as exc:
            sys.exit(f"error: --out ({out}) has unreadable bundle metadata ({exc}); refusing to overwrite")
        if (
            not isinstance(manifest, dict)
            or manifest.get("runtime") != "unkernel"
            or not isinstance(sums, dict)
            or not isinstance(sums.get("files"), dict)
        ):
            sys.exit(
                f"error: --out ({out}) does not look like an existing Nexus Unkernel bundle; refusing to overwrite"
            )

print(out)
PY
}

OUT_DIR_ABS="$(validate_out_dir "$OUT_DIR")"

verify_sha256() {
    file_path="$1"
    expected="$2"
    python3 - "$file_path" "$expected" <<'PY'
import hashlib
from pathlib import Path
import sys

p = Path(sys.argv[1])
expected = sys.argv[2].lower()
if not p.is_file() or p.is_symlink():
    sys.exit(f"error: missing file for sha256 verification: {p}")
h = hashlib.sha256()
with p.open("rb") as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
        h.update(chunk)
actual = h.hexdigest()
if actual != expected:
    sys.exit(f"error: sha256 mismatch for {p}: expected {expected}, got {actual}")
PY
}

fetch_verified_asset() {
    url="$1"
    dest="$2"
    expected="$3"
    mkdir -p "$(dirname "$dest")"
    if [ -f "$dest" ] && verify_sha256 "$dest" "$expected" 2>/dev/null; then
        printf '[bundle] using verified cached asset: %s\n' "$(basename "$dest")"
        return 0
    fi
    tmp_dl="${dest}.tmp.$$"
    printf '[bundle] downloading %s\n' "$url"
    curl -fsSL --retry 3 --retry-delay 2 -o "$tmp_dl" "$url"
    verify_sha256 "$tmp_dl" "$expected"
    mv -f "$tmp_dl" "$dest"
}

run_pnpm() {
    if [ -n "${PNPM_BIN:-}" ]; then
        "$PNPM_BIN" "$@"
    elif command -v npx >/dev/null 2>&1; then
        npx --yes "pnpm@${PNPM_VERSION}" --config.manage-package-manager-versions=false "$@"
    elif command -v pnpm >/dev/null 2>&1; then
        pnpm --config.manage-package-manager-versions=false "$@"
    else
        printf 'error: neither npx nor pnpm is available in PATH\n' >&2
        exit 1
    fi
}

WORK_DIR="$(mktemp -d)"
cleanup() {
    if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT

# 1. Stage & SHA-256 verify pinned kernel + Alpine rootfs assets.
if [ -n "$ASSETS_DIR" ]; then
    EFFECTIVE_ASSETS="$(CDPATH= cd -- "$ASSETS_DIR" && pwd)"
else
    if [ -n "$CACHE_DIR" ]; then
        mkdir -p "$CACHE_DIR"
        EFFECTIVE_ASSETS="$(CDPATH= cd -- "$CACHE_DIR" && pwd)"
    else
        EFFECTIVE_ASSETS="${WORK_DIR}/assets"
    fi
    mkdir -p "${EFFECTIVE_ASSETS}/distros"
    fetch_verified_asset "$KERNEL_URL" "${EFFECTIVE_ASSETS}/unkernel.wasm" "$KERNEL_SHA256"
    fetch_verified_asset "$ALPINE_URL" "${EFFECTIVE_ASSETS}/distros/alpine.erofs" "$ALPINE_SHA256"
    fetch_verified_asset "$DISTROS_JSON_URL" "${EFFECTIVE_ASSETS}/distros/distros.json" "$DISTROS_JSON_SHA256"
fi

verify_sha256 "${EFFECTIVE_ASSETS}/unkernel.wasm" "$KERNEL_SHA256"
verify_sha256 "${EFFECTIVE_ASSETS}/distros/alpine.erofs" "$ALPINE_SHA256"
verify_sha256 "${EFFECTIVE_ASSETS}/distros/distros.json" "$DISTROS_JSON_SHA256"
printf '[bundle] verified pinned release %s (kernel + alpine.erofs + distros.json)\n' "$KERNEL_RELEASE"

# 2. Clone pinned pithings/unkernel commit cleanly into temporary workspace.
BUILD_SRC="${WORK_DIR}/unkernel"
mkdir -p "$BUILD_SRC"
if [ -n "$SRC_DIR" ]; then
    SRC_ABS="$(CDPATH= cd -- "$SRC_DIR" && pwd)"
    git -C "$BUILD_SRC" init -q
    git -C "$BUILD_SRC" fetch -q --depth 1 "file://${SRC_ABS}" "$UNKERNEL_COMMIT"
    git -C "$BUILD_SRC" checkout -q --detach "$UNKERNEL_COMMIT"
else
    git -C "$BUILD_SRC" init -q
    git -C "$BUILD_SRC" remote add origin "$UNKERNEL_REPO"
    git -C "$BUILD_SRC" fetch -q --depth 1 origin "$UNKERNEL_COMMIT"
    git -C "$BUILD_SRC" checkout -q --detach "$UNKERNEL_COMMIT"
fi

ACTUAL_COMMIT="$(git -C "$BUILD_SRC" rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$UNKERNEL_COMMIT" ]; then
    printf 'error: unkernel commit mismatch: expected %s, got %s\n' "$UNKERNEL_COMMIT" "$ACTUAL_COMMIT" >&2
    exit 1
fi
printf '[bundle] checked out pinned pithings/unkernel @ %s\n' "$ACTUAL_COMMIT"

# 3. Apply Nexus same-origin + locked Wisp bridge patch cleanly.
git -C "$BUILD_SRC" apply --check "$PATCH_FILE"
git -C "$BUILD_SRC" apply "$PATCH_FILE"
printf '[bundle] applied %s cleanly\n' "$(basename "$PATCH_FILE")"

# 4. Install locked dependencies & build static output.
printf '[bundle] installing locked dependencies via pnpm@%s\n' "$PNPM_VERSION"
(
    cd "$BUILD_SRC"
    run_pnpm install --frozen-lockfile --ignore-scripts
    run_pnpm -C web typecheck
    KW_LOCAL=1 \
        KW_KERNEL="${EFFECTIVE_ASSETS}/unkernel.wasm" \
        KW_DISTROS="${EFFECTIVE_ASSETS}/distros" \
        KW_GL=0 \
        KW_VK=0 \
        run_pnpm -C web build
)

PUBLIC_DIR="${BUILD_SRC}/web/.output/public"
[ -f "${PUBLIC_DIR}/index.html" ] || {
    printf 'error: expected built static entry %s/index.html was not produced\n' "$PUBLIC_DIR" >&2
    exit 1
}

# 5. Stage clean, symlink-free, same-origin static bundle into OUT_DIR_ABS.
STAGE_DIR="${WORK_DIR}/stage"
mkdir -p "${STAGE_DIR}/unkernel"
cp -R "${PUBLIC_DIR}/." "${STAGE_DIR}/unkernel/"
if [ -f "$STUB_LOADER" ]; then
    cp "$STUB_LOADER" "${STAGE_DIR}/loader.js"
fi

# Strip unused non-runtime files, precompressed duplicates, and any symlinks, then audit & manifest.
python3 - "$STAGE_DIR" "$KERNEL_RELEASE" "$UNKERNEL_COMMIT" "$DERIVED_UP_WASM_SHA256" "$DERIVED_SMP_WASM_SHA256" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import sys

stage = Path(sys.argv[1]).resolve()
kernel_release = sys.argv[2]
unkernel_commit = sys.argv[3]
expected_up_wasm_sha = sys.argv[4].lower()
expected_smp_wasm_sha = sys.argv[5].lower()
unkernel_dir = stage / "unkernel"

# Remove unused upstream demo/probe pages and service-worker shims not served under subpath.
for unused in (
    "profile.html",
    "smp-probe.html",
    "reset.html",
    "og.png",
    "llms.txt",
    "vm-sw.js",
    "vm-ws.js",
):
    target = unkernel_dir / unused
    if target.exists() or target.is_symlink():
        target.unlink()

# Strip any symlinks and precompressed duplicate assets (.br / .gz / .zst).
for dirpath, dirnames, filenames in os.walk(stage, topdown=False, followlinks=False):
    cur = Path(dirpath)
    for fname in filenames:
        fpath = cur / fname
        if fpath.is_symlink():
            fpath.unlink()
        elif fpath.suffix.lower() in (".br", ".gz", ".zst"):
            fpath.unlink()
    for dname in dirnames:
        dpath = cur / dname
        if dpath.is_symlink():
            dpath.unlink()

# Security audit: ensure zero inline scripts/styles in index.html and zero unexpected external URLs.
index_html = (unkernel_dir / "index.html").read_text(encoding="utf-8")
if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", index_html, re.IGNORECASE):
    sys.exit("error: inline <script> detected in built unkernel/index.html")
if re.search(r"<style\b", index_html, re.IGNORECASE):
    sys.exit("error: inline <style> detected in built unkernel/index.html")
if re.search(r"\bon[a-z]+\s*=", index_html, re.IGNORECASE):
    sys.exit("error: inline event handler detected in built unkernel/index.html")

# Verify deterministic post-baseSplit UP and SMP kernel wasm digests derived from pinned unkernel.wasm.
assets_dir = unkernel_dir / "assets"
up_wasms = [p for p in sorted(assets_dir.glob("unkernel-*.wasm")) if not p.name.startswith("unkernel-smp-")]
smp_wasms = sorted(assets_dir.glob("unkernel-smp-*.wasm"))
if len(up_wasms) != 1 or len(smp_wasms) != 1:
    sys.exit(f"error: expected exactly one UP and one SMP kernel wasm, found up={up_wasms}, smp={smp_wasms}")

def _file_sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

actual_up_sha = _file_sha256(up_wasms[0])
actual_smp_sha = _file_sha256(smp_wasms[0])
if actual_up_sha != expected_up_wasm_sha:
    sys.exit(f"error: derived UP wasm sha256 mismatch for {up_wasms[0].name}: expected {expected_up_wasm_sha}, got {actual_up_sha}")
if actual_smp_sha != expected_smp_wasm_sha:
    sys.exit(f"error: derived SMP wasm sha256 mismatch for {smp_wasms[0].name}: expected {expected_smp_wasm_sha}, got {actual_smp_sha}")

# Strict (https?|wss?):// allowlist scan across all text assets (blocks unkernel.dev, picsum, CDNs, and any unlisted host).
forbidden_re = re.compile(r"wisp\.unkernel\.dev|mirror\.unkernel\.dev|picsum\.photos|docs\.unkernel\.dev")
url_re = re.compile(r"(?:https?|wss?)://([^\s\"'`<>\\):/]+)")
allowed_non_runtime_hosts = {
    "www.w3.org",
    "tailwindcss.com",
    "react.dev",
    "localhost",
    "wisp.example.com",
    "alpinelinux.org",
    "emscripten.org",
    "github.com",
    "gitlab.freedesktop.org",
    "kernel.org",
    "mesa3d.org",
    "unsplash.com",
    "vercel.com",
    "wterm.dev",
    "www.debian.org",
    "x.com",
}
zero_external_files = {"unkernel/index.html", "unkernel/early.js", "unkernel/manifest.webmanifest"}

for text_file in sorted(unkernel_dir.rglob("*")):
    if not text_file.is_file():
        continue
    if text_file.suffix.lower() not in (".html", ".js", ".mjs", ".css", ".webmanifest"):
        continue
    rel_name = text_file.relative_to(stage).as_posix()
    content = text_file.read_text(encoding="utf-8", errors="replace")
    m = forbidden_re.search(content)
    if m:
        sys.exit(f"error: forbidden external runtime endpoint {m.group(0)!r} found in {rel_name}")
    if text_file.suffix.lower() in (".js", ".mjs") and '"/licenses.md"' in content:
        sys.exit(f"error: root-relative /licenses.md reference found in {rel_name} (expected ./licenses.md)")
    for match in url_re.finditer(content):
        host = match.group(1)
        if host.startswith("${"):
            continue
        if rel_name in zero_external_files:
            sys.exit(f"error: unexpected URL host {host!r} in zero-external entry file {rel_name}")
        if host.lower() not in allowed_non_runtime_hosts:
            sys.exit(f"error: unlisted URL host {host!r} found in {rel_name}")

# Build manifest.json listing core boot/runtime assets (probed by desktop_probe.py).
core_assets = []
for rel in ("unkernel/index.html", "unkernel/early.js"):
    if (stage / rel).is_file():
        core_assets.append(rel)

if assets_dir.is_dir():
    for f in sorted(assets_dir.iterdir()):
        if f.is_file() and f.suffix.lower() in (".wasm", ".css") or (
            f.is_file() and f.suffix.lower() == ".js" and (
                f.name.startswith("index-")
                or f.name.startswith("boot-")
                or f.name.startswith("web-worker-entry-")
                or f.name.startswith("web-cpu-entry-")
            )
        ):
            core_assets.append(f.relative_to(stage).as_posix())

distros_dir = unkernel_dir / "distros"
if distros_dir.is_dir():
    for f in sorted(distros_dir.iterdir()):
        if f.is_file() and f.suffix.lower() in (".erofs", ".ext4"):
            core_assets.append(f.relative_to(stage).as_posix())

if (stage / "loader.js").is_file():
    core_assets.append("loader.js")

manifest = {
    "runtime": "unkernel",
    "version": kernel_release,
    "unkernel_commit": unkernel_commit,
    "origin_policy": "same-origin-only",
    "entry": "unkernel/index.html",
    "default_distro": "alpine",
    "assets": sorted(dict.fromkeys(core_assets)),
}
(stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

# Generate deterministic sha256sums.json covering EVERY file in the bundle.
sums = {}
for dirpath, _dirnames, filenames in os.walk(stage, followlinks=False):
    cur = Path(dirpath)
    for fname in sorted(filenames):
        fpath = cur / fname
        if cur == stage and fname == "sha256sums.json":
            continue
        rel = fpath.relative_to(stage).as_posix()
        sums[rel] = _file_sha256(fpath)

sha_doc = {
    "version": 1,
    "files": dict(sorted(sums.items())),
}
(stage / "sha256sums.json").write_text(json.dumps(sha_doc, indent=2) + "\n", encoding="utf-8")
print(f"[bundle] generated manifest.json ({len(core_assets)} core assets) and sha256sums.json ({len(sums)} total files)")
PY

OUT_DIR_ABS="$(validate_out_dir "$OUT_DIR")"
mkdir -p "$(dirname "$OUT_DIR_ABS")"
rm -rf "$OUT_DIR_ABS"
mkdir "$OUT_DIR_ABS"
cp -R "${STAGE_DIR}/." "${OUT_DIR_ABS}/"

# 6. Validate bundle strictly via build-image.sh offline verification gate.
sh "${WORKBENCH_DIR}/build-image.sh" --desktop --bundle-dir "$OUT_DIR_ABS" --verify-bundle-only
printf '[bundle] READY: %s\n' "$OUT_DIR_ABS"
