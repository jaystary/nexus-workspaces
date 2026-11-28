# Feature: WS-UX-4 — Per-User Persistent /work PVC Manager (WS-UX-4d, #185)
"""Per-person deterministic RWO `/work` PVC lifecycle manager strictly confined to `terminal.namespace`.

Security invariants (SPEC.md §§5.10, W37, WS-UX-4d):
  - Deterministic per-person PVC name `work-<owner-sub-hash>` (`owner-sub-hash = sha256(sub)[:12]`),
    strictly `ReadWriteOnce`, bounded `1Gi..100Gi`, labelled `<labelPrefix>/owner-sub-hash` and
    `component: terminal-work-volume` (never `<labelPrefix>/component`, reserved by A8).
  - Strictly confined to `terminal.namespace` (never `kube-system`, never cross-namespace).
  - Verifies owner label, `component: terminal-work-volume`, RWO access mode, and non-terminating
    state before EVERY bind, read, or delete — returning uniform `404` (`PvcNotFoundError`) on
    foreign access or ownership mismatch (preventing cross-user volume hijack and existence leakage).
  - Cleanly separates **Reset VM** (recycles Kata session pod while preserving `work-<owner-sub-hash>`)
    from explicit human-confirmed **Wipe `/work`** (`WIPE work-<owner-sub-hash>`, deleting the PVC).
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import re
from typing import Any, Callable, Protocol
from urllib.parse import quote

try:
    from desktop.delegated_actor import OWNER_SUB_HASH_RE
except ImportError:
    from .delegated_actor import OWNER_SUB_HASH_RE

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DNS_SUBDOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
K8S_QUANTITY_RE = re.compile(r"^([1-9][0-9]*)(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$")

MIN_WORK_PVC_BYTES = 1 * (1024**3)  # 1Gi
MAX_WORK_PVC_BYTES = 100 * (1024**3)  # 100Gi
WORK_PVC_COMPONENT = "terminal-work-volume"
DEFAULT_WORK_MOUNT_PATH = "/work"

_QUANTITY_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "Ki": 1024,
    "Mi": 1024**2,
    "Gi": 1024**3,
    "Ti": 1024**4,
    "Pi": 1024**5,
    "Ei": 1024**6,
    "k": 1000,
    "M": 1000**2,
    "G": 1000**3,
    "T": 1000**4,
    "P": 1000**5,
    "E": 1000**6,
}


class K8sPvcTransport(Protocol):
    """Matches `k8s_backend.K8sTransport` HTTP/JSON interface for seamless wiring."""

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]: ...


class PvcError(RuntimeError):
    """Base error with HTTP status code for per-user `/work` PVC operations."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class PvcNotFoundError(PvcError):
    """Uniform `404 Not Found` returned for absent, foreign, or ownership-mismatched PVCs."""

    def __init__(self, message: str = "work volume not found") -> None:
        super().__init__(404, "work_volume_not_found", message)


@dataclass(frozen=True)
class WorkPvcHandle:
    pvc_name: str
    namespace: str
    owner_sub_hash: str
    size: str
    storage_class_name: str | None
    created: bool
    phase: str


@dataclass(frozen=True)
class WorkVolumeActionResult:
    action: str  # "reset_vm" | "wipe_work"
    pvc_name: str
    namespace: str
    owner_sub_hash: str
    pvc_preserved: bool
    pvc_deleted: bool
    pod_recycled: bool


def work_pvc_name_for_owner(owner_sub_hash: str) -> str:
    """Returns canonical per-person PVC name `work-<owner-sub-hash>`."""
    cleaned = owner_sub_hash.strip()
    if not OWNER_SUB_HASH_RE.fullmatch(cleaned):
        raise PvcError(400, "invalid_owner_sub_hash", "owner_sub_hash must be 12 lowercase hex chars")
    return f"work-{cleaned}"


def expected_wipe_confirmation(owner_sub_hash: str) -> str:
    """Returns the exact human confirmation phrase required for irreversible Wipe `/work`."""
    return f"WIPE {work_pvc_name_for_owner(owner_sub_hash)}"


def parse_work_volume_size_bytes(size: str) -> int:
    """Parses a Kubernetes storage quantity and enforces strict `1Gi..100Gi` bounds."""
    if not isinstance(size, str):
        raise PvcError(400, "invalid_pvc_size", "work volume size must be a string")
    cleaned = size.strip()
    match = K8S_QUANTITY_RE.fullmatch(cleaned)
    if not match:
        raise PvcError(400, "invalid_pvc_size", f"invalid Kubernetes storage quantity {size!r}")
    num = int(match.group(1))
    unit = match.group(2) or ""
    total_bytes = num * _QUANTITY_MULTIPLIERS[unit]
    if total_bytes < MIN_WORK_PVC_BYTES or total_bytes > MAX_WORK_PVC_BYTES:
        raise PvcError(
            400,
            "pvc_size_out_of_bounds",
            f"work volume size {cleaned!r} must be bounded within 1Gi..100Gi",
        )
    return total_bytes


ALLOWED_WORK_PVC_ACCESS_MODES: frozenset[str] = frozenset({"ReadWriteOnce", "ReadWriteOncePod"})


def build_user_work_pvc_manifest(
    *,
    owner_sub_hash: str,
    namespace: str,
    size: str,
    label_prefix: str = "nexus.workspace",
    storage_class_name: str | None = None,
    access_mode: str = "ReadWriteOnce",
) -> dict[str, Any]:
    """Builds a deterministic per-person RWO/RWOP PersistentVolumeClaim manifest inside `terminal.namespace`."""
    if not DNS_LABEL_RE.fullmatch(namespace) or namespace == "kube-system":
        raise PvcError(400, "invalid_namespace", f"invalid terminal.namespace {namespace!r}")
    if access_mode not in ALLOWED_WORK_PVC_ACCESS_MODES:
        raise PvcError(400, "invalid_access_mode", f"unsupported PVC accessMode {access_mode!r}")
    pvc_name = work_pvc_name_for_owner(owner_sub_hash)
    parse_work_volume_size_bytes(size)
    clean_prefix = label_prefix.strip().rstrip("/")
    if not clean_prefix or not DNS_SUBDOMAIN_RE.fullmatch(clean_prefix):
        raise PvcError(400, "invalid_label_prefix", f"invalid labelPrefix {label_prefix!r}")

    spec: dict[str, Any] = {
        "accessModes": [access_mode],
        "resources": {
            "requests": {
                "storage": size.strip(),
            }
        },
    }
    if storage_class_name is not None and storage_class_name.strip():
        sc = storage_class_name.strip()
        if len(sc) > 253 or not DNS_SUBDOMAIN_RE.fullmatch(sc):
            raise PvcError(400, "invalid_storage_class", f"invalid storageClassName {storage_class_name!r}")
        spec["storageClassName"] = sc

    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": pvc_name,
            "namespace": namespace,
            "labels": {
                "component": WORK_PVC_COMPONENT,
                "app.kubernetes.io/part-of": "terminal-workbench",
                f"{clean_prefix}/owner-sub-hash": owner_sub_hash.strip(),
            },
        },
        "spec": spec,
    }


def build_work_volume_pod_patch(
    pvc_name: str,
    *,
    mount_path: str = DEFAULT_WORK_MOUNT_PATH,
    volume_name: str = "user-work-pvc",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Returns `(volume_spec, volume_mount_spec)` to bind a verified per-user PVC at `/work`."""
    if not re.fullmatch(r"^work-[0-9a-f]{12}$", pvc_name):
        raise PvcError(400, "invalid_pvc_name", f"unexpected work PVC name {pvc_name!r}")
    if not mount_path.startswith("/") or ".." in mount_path.split("/"):
        raise PvcError(400, "invalid_mount_path", f"invalid mount_path {mount_path!r}")
    volume_spec = {
        "name": volume_name,
        "persistentVolumeClaim": {
            "claimName": pvc_name,
            "readOnly": False,
        },
    }
    volume_mount_spec = {
        "name": volume_name,
        "mountPath": mount_path,
    }
    return volume_spec, volume_mount_spec


class UserWorkPvcManager:
    """Manages per-user `work-<owner-sub-hash>` RWO PVCs strictly inside `terminal.namespace`."""

    def __init__(
        self,
        *,
        namespace: str,
        transport: K8sPvcTransport,
        label_prefix: str = "nexus.workspace",
        default_size: str = "10Gi",
        storage_class_name: str | None = None,
    ) -> None:
        if not DNS_LABEL_RE.fullmatch(namespace) or namespace == "kube-system":
            raise PvcError(400, "invalid_namespace", f"invalid terminal.namespace {namespace!r}")
        parse_work_volume_size_bytes(default_size)
        clean_prefix = label_prefix.strip().rstrip("/")
        if not clean_prefix or not DNS_SUBDOMAIN_RE.fullmatch(clean_prefix):
            raise PvcError(400, "invalid_label_prefix", f"invalid labelPrefix {label_prefix!r}")
        if storage_class_name is not None and storage_class_name.strip():
            sc = storage_class_name.strip()
            if len(sc) > 253 or not DNS_SUBDOMAIN_RE.fullmatch(sc):
                raise PvcError(400, "invalid_storage_class", f"invalid storageClassName {storage_class_name!r}")
            self.storage_class_name: str | None = sc
        else:
            self.storage_class_name = None

        self.namespace = namespace
        self.label_prefix = clean_prefix
        self.default_size = default_size.strip()
        self._transport = transport

    def _pvc_collection_path(self) -> str:
        return f"/api/v1/namespaces/{quote(self.namespace)}/persistentvolumeclaims"

    def _pvc_item_path(self, pvc_name: str) -> str:
        return f"{self._pvc_collection_path()}/{quote(pvc_name)}"

    def _verify_pvc_ownership(self, pvc: dict[str, Any], expected_owner_sub_hash: str, expected_name: str) -> None:
        """Fail-closed owner & namespace check raising uniform `404` on any mismatch or foreign PVC."""
        meta = pvc.get("metadata") if isinstance(pvc.get("metadata"), dict) else {}
        labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
        spec = pvc.get("spec") if isinstance(pvc.get("spec"), dict) else {}

        if meta.get("name") != expected_name:
            raise PvcNotFoundError()
        if meta.get("namespace") != self.namespace:
            raise PvcNotFoundError()
        if meta.get("deletionTimestamp"):
            raise PvcNotFoundError()
        if f"{self.label_prefix}/component" in labels:
            # A8 forbids `<labelPrefix>/component` on tenant resources.
            raise PvcNotFoundError()
        if labels.get("component") != WORK_PVC_COMPONENT:
            raise PvcNotFoundError()

        actual_owner = labels.get(f"{self.label_prefix}/owner-sub-hash")
        if not isinstance(actual_owner, str) or not hmac.compare_digest(
            actual_owner.encode("utf-8"), expected_owner_sub_hash.encode("utf-8")
        ):
            raise PvcNotFoundError()

        access_modes = spec.get("accessModes")
        if (
            not isinstance(access_modes, list)
            or len(access_modes) != 1
            or access_modes[0] not in ALLOWED_WORK_PVC_ACCESS_MODES
        ):
            raise PvcNotFoundError()

    def _to_handle(self, pvc: dict[str, Any], owner_sub_hash: str, *, created: bool) -> WorkPvcHandle:
        meta = pvc.get("metadata") or {}
        spec = pvc.get("spec") or {}
        status = pvc.get("status") or {}
        req_storage = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or self.default_size)
        sc_raw = spec.get("storageClassName")
        return WorkPvcHandle(
            pvc_name=str(meta.get("name") or work_pvc_name_for_owner(owner_sub_hash)),
            namespace=self.namespace,
            owner_sub_hash=owner_sub_hash,
            size=req_storage,
            storage_class_name=str(sc_raw) if isinstance(sc_raw, str) and sc_raw else None,
            created=created,
            phase=str(status.get("phase") or "Pending"),
        )

    def get_user_work_pvc(
        self,
        owner_sub_hash: str,
        *,
        requested_pvc_name: str | None = None,
    ) -> WorkPvcHandle:
        """Inspects a user's PVC, returning uniform `404` if absent, foreign, or ownership-mismatched."""
        expected_name = work_pvc_name_for_owner(owner_sub_hash)
        if requested_pvc_name is not None and not hmac.compare_digest(
            requested_pvc_name.strip().encode("utf-8"), expected_name.encode("utf-8")
        ):
            # Foreign PVC name attempt -> uniform 404 without issuing a K8s GET.
            raise PvcNotFoundError()

        status, data = self._transport.request("GET", self._pvc_item_path(expected_name))
        if status == 404:
            raise PvcNotFoundError()
        if status != 200:
            raise PvcError(status, "k8s_pvc_get_failed", str(data.get("message", "failed to inspect PVC")))
        self._verify_pvc_ownership(data, owner_sub_hash.strip(), expected_name)
        return self._to_handle(data, owner_sub_hash.strip(), created=False)

    def ensure_user_work_pvc(
        self,
        owner_sub_hash: str,
        *,
        size: str | None = None,
        storage_class_name: str | None = None,
        requested_pvc_name: str | None = None,
    ) -> WorkPvcHandle:
        """Verifies and returns an existing owned PVC or creates `work-<owner-sub-hash>` cleanly."""
        clean_owner = owner_sub_hash.strip()
        expected_name = work_pvc_name_for_owner(clean_owner)
        if requested_pvc_name is not None and not hmac.compare_digest(
            requested_pvc_name.strip().encode("utf-8"), expected_name.encode("utf-8")
        ):
            raise PvcNotFoundError()

        eff_size = (size or self.default_size).strip()
        parse_work_volume_size_bytes(eff_size)
        eff_sc = storage_class_name if storage_class_name is not None else self.storage_class_name

        status, existing = self._transport.request("GET", self._pvc_item_path(expected_name))
        if status == 200:
            self._verify_pvc_ownership(existing, clean_owner, expected_name)
            return self._to_handle(existing, clean_owner, created=False)
        if status != 404:
            raise PvcError(status, "k8s_pvc_get_failed", str(existing.get("message", "failed to inspect PVC")))

        manifest = build_user_work_pvc_manifest(
            owner_sub_hash=clean_owner,
            namespace=self.namespace,
            size=eff_size,
            label_prefix=self.label_prefix,
            storage_class_name=eff_sc,
        )
        c_status, created = self._transport.request("POST", self._pvc_collection_path(), body=manifest)
        if c_status == 409:
            # Concurrent creation race: re-fetch and strictly verify ownership before binding!
            r_status, raced = self._transport.request("GET", self._pvc_item_path(expected_name))
            if r_status != 200:
                raise PvcNotFoundError()
            self._verify_pvc_ownership(raced, clean_owner, expected_name)
            return self._to_handle(raced, clean_owner, created=False)
        if c_status not in (200, 201):
            raise PvcError(c_status, "k8s_pvc_create_failed", str(created.get("message", "failed to create PVC")))

        self._verify_pvc_ownership(created, clean_owner, expected_name)
        return self._to_handle(created, clean_owner, created=True)

    def reset_vm_preserving_work(
        self,
        owner_sub_hash: str,
        *,
        recycle_pod_fn: Callable[[], Any] | None = None,
        requested_pvc_name: str | None = None,
    ) -> WorkVolumeActionResult:
        """Executes **Reset VM**: recycles the Kata session pod while strictly preserving `work-<owner-sub-hash>`."""
        clean_owner = owner_sub_hash.strip()
        handle = self.get_user_work_pvc(clean_owner, requested_pvc_name=requested_pvc_name)
        pod_recycled = False
        if recycle_pod_fn is not None:
            recycle_pod_fn()
            pod_recycled = True
        return WorkVolumeActionResult(
            action="reset_vm",
            pvc_name=handle.pvc_name,
            namespace=self.namespace,
            owner_sub_hash=clean_owner,
            pvc_preserved=True,
            pvc_deleted=False,
            pod_recycled=pod_recycled,
        )

    def wipe_user_work_pvc(
        self,
        owner_sub_hash: str,
        *,
        confirm_phrase: str,
        requested_pvc_name: str | None = None,
        teardown_pod_fn: Callable[[], Any] | None = None,
    ) -> WorkVolumeActionResult:
        """Executes explicit confirmed **Wipe `/work`**: verifies ownership & confirmation, then deletes PVC."""
        clean_owner = owner_sub_hash.strip()
        expected_name = work_pvc_name_for_owner(clean_owner)

        # Foreign PVC target attempt -> uniform 404 BEFORE checking confirmation phrasing.
        if requested_pvc_name is not None and not hmac.compare_digest(
            requested_pvc_name.strip().encode("utf-8"), expected_name.encode("utf-8")
        ):
            raise PvcNotFoundError()

        required_phrase = expected_wipe_confirmation(clean_owner)
        if not isinstance(confirm_phrase, str) or not hmac.compare_digest(
            confirm_phrase.strip().encode("utf-8"), required_phrase.encode("utf-8")
        ):
            raise PvcError(
                400,
                "wipe_confirmation_required",
                f"explicit confirmation phrase {required_phrase!r} is required to wipe /work",
            )

        # Re-verify ownership fail-closed before tearing down pod or deleting PVC.
        handle = self.get_user_work_pvc(clean_owner, requested_pvc_name=expected_name)

        pod_recycled = False
        if teardown_pod_fn is not None:
            teardown_pod_fn()
            pod_recycled = True

        del_status, del_resp = self._transport.request("DELETE", self._pvc_item_path(handle.pvc_name))
        if del_status == 404:
            raise PvcNotFoundError()
        if del_status not in (200, 202):
            raise PvcError(del_status, "k8s_pvc_delete_failed", str(del_resp.get("message", "failed to delete PVC")))

        return WorkVolumeActionResult(
            action="wipe_work",
            pvc_name=handle.pvc_name,
            namespace=self.namespace,
            owner_sub_hash=clean_owner,
            pvc_preserved=False,
            pvc_deleted=True,
            pod_recycled=pod_recycled,
        )
