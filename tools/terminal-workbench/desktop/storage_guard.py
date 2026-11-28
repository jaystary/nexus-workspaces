# Feature: WS-UX-4 — Confidential RAM-Only Browser Storage Guard (WS-UX-4d, #185)
"""Fail-closed browser storage guard enforcing RAM-only (`ephemeral`) Unkernel boot on elevated Streams.

Security invariants (SPEC.md §§5.10, 6, W10, WS-UX-4d):
  - Refuses `storageMode: "browser-cache"` fail-closed whenever `stream.dataClass` exceeds
    `installation.hostedModelClearance` (or in standalone configurations without
    `hostedModelClearance`, whenever `stream.dataClass` is outside `{"public", "normal"}`).
  - Produces exact Unkernel cross-origin-isolated boot HTTP headers (`COOP`/`COEP`/`CORP`, plus
    `Cache-Control: no-store` and `Clear-Site-Data: "storage", "cache"` when RAM-only) and runtime
    config JSON ensuring zero user bytes ever persist to browser OPFS or IndexedDB on elevated
    (`confidential`+) Streams.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Sequence

VALID_STORAGE_MODES: frozenset[str] = frozenset({"ephemeral", "browser-cache"})
STANDALONE_BROWSER_CACHE_ALLOWLIST: frozenset[str] = frozenset({"public", "normal"})


class StoragePolicyError(ValueError):
    """Fail-closed refusal raised when desktop browser storage policy is violated or misconfigured."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class DesktopStoragePolicy:
    """Resolved desktop browser storage policy, HTTP boot headers, and runtime Unkernel config JSON."""

    effective_mode: str  # "ephemeral" | "browser-cache"
    ram_only: bool
    allow_opfs: bool
    allow_indexeddb: bool
    clear_storage_on_boot: bool
    stream_data_class: str
    hosted_model_clearance: str | None
    is_elevated_data_class: bool

    def boot_headers(self) -> dict[str, str]:
        """Returns exact HTTP response headers for `/desktop/` Unkernel boot."""
        headers: dict[str, str] = {
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "X-Nexus-Desktop-Storage-Mode": self.effective_mode,
            "X-Nexus-Desktop-Ram-Only": "true" if self.ram_only else "false",
        }
        if self.ram_only:
            headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            headers["Pragma"] = "no-cache"
            headers["Clear-Site-Data"] = '"storage", "cache"'
        else:
            headers["Cache-Control"] = "private, no-cache"
        return headers

    def runtime_config_dict(self) -> dict[str, Any]:
        """Returns runtime JSON configuration consumed by the Unkernel browser boot harness."""
        return {
            "storageMode": self.effective_mode,
            "ramOnly": self.ram_only,
            "dataClass": self.stream_data_class,
            "hostedModelClearance": self.hosted_model_clearance,
            "clearBrowserStorageOnBoot": self.clear_storage_on_boot,
            "workMount": "9p-remote-only",
            "persistence": {
                "opfs": self.allow_opfs,
                "indexedDb": self.allow_indexeddb,
                "localStorage": False,
                "cacheApi": False,
            },
        }

    def runtime_config_json(self) -> str:
        return json.dumps(self.runtime_config_dict(), separators=(",", ":"), sort_keys=True)


def _normalize_data_classes(data_classes: Sequence[str]) -> tuple[str, ...]:
    if not isinstance(data_classes, Sequence) or isinstance(data_classes, (str, bytes)) or len(data_classes) == 0:
        raise StoragePolicyError(400, "invalid_data_classes", "data_classes must be a non-empty ordered sequence")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in data_classes:
        if not isinstance(raw, str) or not raw.strip():
            raise StoragePolicyError(400, "invalid_data_classes", "data_classes entries must be non-empty strings")
        val = raw.strip()
        if val in seen:
            raise StoragePolicyError(400, "duplicate_data_class", f"duplicate dataClass {val!r} in data_classes")
        seen.add(val)
        normalized.append(val)
    return tuple(normalized)


def enforce_desktop_storage_policy(
    stream_data_class: str,
    hosted_model_clearance: str | None,
    data_classes: Sequence[str],
    storage_mode: str,
) -> DesktopStoragePolicy:
    """Fail-closed guard refusing `browser-cache` on elevated/`confidential` Streams.

    Args:
        stream_data_class: The Stream's declared `stream.dataClass`.
        hosted_model_clearance: The installation's declared `installation.hostedModelClearance`
            (or `None` in standalone mode without an explicit clearance threshold).
        data_classes: Ordered list of installation `dataClasses` from lowest to highest sensitivity
            (e.g. `["public", "normal", "confidential"]`).
        storage_mode: Requested `stream.terminal.desktop.storageMode` (`"ephemeral"` | `"browser-cache"`).

    Raises:
        StoragePolicyError: Fail-closed whenever `storage_mode`, `data_classes`, `stream_data_class`,
            or `hosted_model_clearance` is invalid, or whenever `storage_mode == "browser-cache"` is
            requested for an elevated/`confidential` Stream.
    """
    ordered = _normalize_data_classes(data_classes)

    if not isinstance(storage_mode, str) or storage_mode.strip() not in VALID_STORAGE_MODES:
        raise StoragePolicyError(
            400,
            "invalid_storage_mode",
            f"desktop storageMode must be one of {sorted(VALID_STORAGE_MODES)}, got {storage_mode!r}",
        )
    mode = storage_mode.strip()

    if not isinstance(stream_data_class, str) or not stream_data_class.strip():
        raise StoragePolicyError(400, "invalid_data_class", "stream_data_class must be a non-empty string")
    s_class = stream_data_class.strip()
    if s_class not in ordered:
        raise StoragePolicyError(
            400,
            "unknown_stream_data_class",
            f"stream_data_class {s_class!r} is not declared in installation dataClasses",
        )
    stream_idx = ordered.index(s_class)

    clearance: str | None = None
    if hosted_model_clearance is not None and str(hosted_model_clearance).strip():
        clearance = str(hosted_model_clearance).strip()
        if clearance not in ordered:
            raise StoragePolicyError(
                400,
                "unknown_hosted_model_clearance",
                f"hosted_model_clearance {clearance!r} is not declared in installation dataClasses",
            )
        clearance_idx = ordered.index(clearance)
        is_elevated = stream_idx > clearance_idx
    else:
        is_elevated = s_class not in STANDALONE_BROWSER_CACHE_ALLOWLIST

    if mode == "browser-cache" and is_elevated:
        raise StoragePolicyError(
            403,
            "desktop_browser_cache_forbidden",
            f"storageMode='browser-cache' is refused fail-closed for elevated dataClass {s_class!r} "
            f"(hostedModelClearance={clearance!r}); RAM-only 'ephemeral' mode is mandatory",
        )

    ram_only = mode == "ephemeral"
    return DesktopStoragePolicy(
        effective_mode=mode,
        ram_only=ram_only,
        allow_opfs=not ram_only,
        allow_indexeddb=False,
        clear_storage_on_boot=ram_only,
        stream_data_class=s_class,
        hosted_model_clearance=clearance,
        is_elevated_data_class=is_elevated,
    )


def enforce_boot_ram_only_fallback(
    stream_data_class: str,
    hosted_model_clearance: str | None,
    data_classes: Sequence[str],
    storage_mode: str,
) -> DesktopStoragePolicy:
    """Defense-in-depth runtime helper forcing RAM-only `ephemeral` policy if an elevated Stream
    ever requests `browser-cache` at boot time (never permitting OPFS/IndexedDB persistence).
    """
    try:
        return enforce_desktop_storage_policy(
            stream_data_class=stream_data_class,
            hosted_model_clearance=hosted_model_clearance,
            data_classes=data_classes,
            storage_mode=storage_mode,
        )
    except StoragePolicyError as exc:
        if exc.code == "desktop_browser_cache_forbidden":
            return enforce_desktop_storage_policy(
                stream_data_class=stream_data_class,
                hosted_model_clearance=hosted_model_clearance,
                data_classes=data_classes,
                storage_mode="ephemeral",
            )
        raise
