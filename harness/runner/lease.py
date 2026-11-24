# Feature: WS2a
"""coordination.k8s.io/v1 Lease serialization for exclusive dev-host harness runs (SPEC.md §13)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import json
import re
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence
import uuid

DEFAULT_LEASE_NAME = "workspace-dev-host"
DEFAULT_LEASE_NAMESPACE = "workspace-ci"
DEFAULT_LEASE_DURATION_SECONDS = 300
DEFAULT_POLL_INTERVAL_SECONDS = 1.0

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PR_NAMESPACE_RE = re.compile(r"^stream-pr[1-9][0-9]*-[a-z0-9][a-z0-9-]*$")


class LeaseError(RuntimeError):
    """Base error for workspace dev-host Lease operations."""


class LeaseConflictError(LeaseError):
    """Raised on optimistic concurrency conflict (HTTP 409 / AlreadyExists)."""


class LeaseAcquisitionTimeoutError(LeaseError):
    """Raised when a Lease cannot be acquired before the configured timeout."""


class LeaseDrainTimeoutError(LeaseError):
    """Raised when active PR streams do not drain before the configured timeout."""


class LeaseLostError(LeaseError):
    """Raised when a held Lease is lost or taken over by another holder."""


class LeaseBackendError(LeaseError):
    """Raised when the underlying Lease backend fails unexpectedly."""


def _validate_dns_label(value: str, field: str) -> str:
    cleaned = value.strip()
    if not DNS_LABEL_RE.fullmatch(cleaned):
        raise ValueError(f"{field} must be a valid Kubernetes DNS label, got {value!r}")
    return cleaned


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_holder_identity(pr_number: int, run_id: str | None = None) -> str:
    """Generates a globally unique Lease holderIdentity per harness invocation."""
    nonce = uuid.uuid4().hex[:8]
    if run_id:
        safe_run = re.sub(r"[^a-zA-Z0-9._-]", "-", run_id.strip())[:48]
        return f"pr{pr_number}-{safe_run}-{nonce}"
    return f"pr{pr_number}-{nonce}"


def format_micro_time(dt: datetime) -> str:
    """Formats a datetime in Kubernetes MicroTime RFC3339 microsecond UTC format."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_micro_time(raw: str | None) -> datetime | None:
    """Parses Kubernetes MicroTime / RFC3339 timestamps into UTC datetimes."""
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class LeaseObject:
    """Representation of a Kubernetes coordination.k8s.io/v1 Lease."""

    name: str
    namespace: str
    holder_identity: str = ""
    lease_duration_seconds: int = DEFAULT_LEASE_DURATION_SECONDS
    acquire_time: datetime | None = None
    renew_time: datetime | None = None
    lease_transitions: int = 0
    resource_version: str | None = None

    def is_free(self) -> bool:
        return not self.holder_identity.strip()

    def observation_signature(self) -> tuple[str, str | None, datetime | None]:
        """Identity/version tuple used for clock-skew-safe local expiry tracking (client-go style)."""
        return (self.holder_identity, self.resource_version, self.renew_time)

    def is_expired_relative_to_observation(self, observed_at: datetime, now: datetime) -> bool:
        """Evaluates expiry strictly using the local clock since last observed resourceVersion change."""
        if self.is_free() or self.lease_duration_seconds <= 0:
            return True
        return observed_at.astimezone(timezone.utc) + timedelta(
            seconds=self.lease_duration_seconds
        ) <= now.astimezone(timezone.utc)

    def to_k8s_dict(self) -> dict[str, Any]:
        metadata: dict[str, Any] = {
            "name": self.name,
            "namespace": self.namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "workspace-harness",
            },
        }
        if self.resource_version is not None:
            metadata["resourceVersion"] = self.resource_version

        spec: dict[str, Any] = {
            "leaseDurationSeconds": int(self.lease_duration_seconds),
            "leaseTransitions": int(self.lease_transitions),
        }
        if self.holder_identity:
            spec["holderIdentity"] = self.holder_identity
        if self.acquire_time is not None:
            spec["acquireTime"] = format_micro_time(self.acquire_time)
        if self.renew_time is not None:
            spec["renewTime"] = format_micro_time(self.renew_time)

        return {
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": metadata,
            "spec": spec,
        }

    @classmethod
    def from_k8s_dict(cls, payload: Mapping[str, Any]) -> LeaseObject:
        meta = payload.get("metadata") if isinstance(payload.get("metadata"), Mapping) else {}
        spec = payload.get("spec") if isinstance(payload.get("spec"), Mapping) else {}
        name = str(meta.get("name", ""))
        namespace = str(meta.get("namespace", ""))
        rv = meta.get("resourceVersion")
        holder = str(spec.get("holderIdentity") or "")
        raw_dur = spec.get("leaseDurationSeconds")
        duration = DEFAULT_LEASE_DURATION_SECONDS if raw_dur is None else int(raw_dur)
        raw_trans = spec.get("leaseTransitions")
        transitions = 0 if raw_trans is None else int(raw_trans)
        try:
            acq = parse_micro_time(spec.get("acquireTime"))
            ren = parse_micro_time(spec.get("renewTime"))
        except ValueError as exc:
            raise LeaseBackendError(f"malformed Lease timestamp: {exc}") from exc
        return cls(
            name=name,
            namespace=namespace,
            holder_identity=holder,
            lease_duration_seconds=duration,
            acquire_time=acq,
            renew_time=ren,
            lease_transitions=transitions,
            resource_version=str(rv) if rv is not None else None,
        )


@dataclass(frozen=True)
class LeaseAcquisitionRecord:
    """Audit record returned after acquiring the exclusive dev-host Lease."""

    acquired: bool
    lease_name: str
    namespace: str
    holder_identity: str
    took_over_expired: bool
    previous_holder: str | None
    lease_transitions: int
    drained_wait_ms: int
    elapsed_ms: int
    resource_version: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "acquired": self.acquired,
            "leaseName": self.lease_name,
            "namespace": self.namespace,
            "holderIdentity": self.holder_identity,
            "tookOverExpired": self.took_over_expired,
            "previousHolder": self.previous_holder,
            "leaseTransitions": self.lease_transitions,
            "drainedWaitMs": self.drained_wait_ms,
            "elapsedMs": self.elapsed_ms,
            "resourceVersion": self.resource_version,
        }


class LeaseBackend(Protocol):
    """Pluggable Kubernetes Lease storage backend."""

    def get_lease(self, namespace: str, name: str) -> LeaseObject | None: ...

    def create_lease(self, lease: LeaseObject) -> LeaseObject: ...

    def replace_lease(self, lease: LeaseObject) -> LeaseObject: ...

    def delete_lease(self, namespace: str, name: str) -> None: ...

    def list_active_pr_namespaces(self, exclude_pr_prefix: str | None = None) -> list[str]: ...


class InMemoryLeaseBackend:
    """Thread-safe in-memory Lease backend with strict resourceVersion CAS checks."""

    def __init__(self, active_pr_namespaces: Sequence[str] = ()) -> None:
        self._lock = threading.Lock()
        self._leases: dict[tuple[str, str], LeaseObject] = {}
        self._version_seq = 0
        self._active_namespaces: set[str] = set(active_pr_namespaces)

    def _next_rv(self) -> str:
        self._version_seq += 1
        return str(self._version_seq)

    def get_lease(self, namespace: str, name: str) -> LeaseObject | None:
        _validate_dns_label(namespace, "namespace")
        _validate_dns_label(name, "name")
        with self._lock:
            return self._leases.get((namespace, name))

    def create_lease(self, lease: LeaseObject) -> LeaseObject:
        _validate_dns_label(lease.namespace, "namespace")
        _validate_dns_label(lease.name, "name")
        key = (lease.namespace, lease.name)
        with self._lock:
            if key in self._leases:
                raise LeaseConflictError(f"lease {lease.namespace}/{lease.name} already exists")
            stored = replace(lease, resource_version=self._next_rv())
            self._leases[key] = stored
            return stored

    def replace_lease(self, lease: LeaseObject) -> LeaseObject:
        _validate_dns_label(lease.namespace, "namespace")
        _validate_dns_label(lease.name, "name")
        key = (lease.namespace, lease.name)
        with self._lock:
            existing = self._leases.get(key)
            if existing is None:
                raise LeaseConflictError(f"lease {lease.namespace}/{lease.name} not found")
            if lease.resource_version != existing.resource_version:
                raise LeaseConflictError(
                    f"optimistic lock conflict on {lease.namespace}/{lease.name}: "
                    f"expected rv={existing.resource_version}, got rv={lease.resource_version}"
                )
            stored = replace(lease, resource_version=self._next_rv())
            self._leases[key] = stored
            return stored

    def delete_lease(self, namespace: str, name: str) -> None:
        _validate_dns_label(namespace, "namespace")
        _validate_dns_label(name, "name")
        with self._lock:
            self._leases.pop((namespace, name), None)

    def add_pr_namespace(self, namespace: str) -> None:
        with self._lock:
            self._active_namespaces.add(namespace)

    def remove_pr_namespace(self, namespace: str) -> None:
        with self._lock:
            self._active_namespaces.discard(namespace)

    def list_active_pr_namespaces(self, exclude_pr_prefix: str | None = None) -> list[str]:
        with self._lock:
            active = sorted(
                ns
                for ns in self._active_namespaces
                if PR_NAMESPACE_RE.fullmatch(ns)
                and (exclude_pr_prefix is None or not ns.startswith(exclude_pr_prefix))
            )
            return active


@dataclass(frozen=True)
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str


KubectlRunner = Callable[[Sequence[str], str | None], SubprocessResult]


def _default_kubectl_runner(argv: Sequence[str], stdin_data: str | None = None) -> SubprocessResult:
    try:
        proc = subprocess.run(
            list(argv),
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return SubprocessResult(proc.returncode, proc.stdout, proc.stderr)
    except FileNotFoundError:
        return SubprocessResult(127, "", f"executable not found: {argv[0]}")
    except subprocess.TimeoutExpired:
        return SubprocessResult(124, "", f"command timed out: {' '.join(argv)}")


def _is_k8s_not_found(res: SubprocessResult) -> bool:
    if res.returncode == 127:
        return False
    low = res.stderr.lower()
    if "executable not found" in low:
        return False
    return "(notfound)" in low or (
        "leases" in low and "not found" in low
    ) or ("error from server" in low and "not found" in low)


class KubectlLeaseBackend:
    """Real coordination.k8s.io/v1 Lease backend backed by kubectl optimistic concurrency."""

    def __init__(
        self,
        *,
        kubectl_bin: str = "kubectl",
        context: str | None = None,
        kubeconfig: str | None = None,
        runner: KubectlRunner = _default_kubectl_runner,
    ) -> None:
        self._kubectl = kubectl_bin
        self._context = context
        self._kubeconfig = kubeconfig
        self._runner = runner

    def _base_cmd(self) -> list[str]:
        cmd = [self._kubectl]
        if self._kubeconfig:
            cmd.extend(["--kubeconfig", self._kubeconfig])
        if self._context:
            cmd.extend(["--context", self._context])
        return cmd

    def get_lease(self, namespace: str, name: str) -> LeaseObject | None:
        ns = _validate_dns_label(namespace, "namespace")
        lease_name = _validate_dns_label(name, "name")
        cmd = self._base_cmd() + [
            "get",
            "lease.coordination.k8s.io",
            lease_name,
            "-n",
            ns,
            "-o",
            "json",
        ]
        res = self._runner(cmd, None)
        if res.returncode != 0:
            if _is_k8s_not_found(res):
                return None
            raise LeaseBackendError(
                f"kubectl get lease failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise LeaseBackendError(f"invalid Lease JSON from kubectl get: {exc}") from exc
        return LeaseObject.from_k8s_dict(payload)

    def create_lease(self, lease: LeaseObject) -> LeaseObject:
        _validate_dns_label(lease.namespace, "namespace")
        _validate_dns_label(lease.name, "name")
        body = json.dumps(lease.to_k8s_dict())
        cmd = self._base_cmd() + ["create", "-f", "-", "-o", "json"]
        res = self._runner(cmd, body)
        if res.returncode != 0:
            low = res.stderr.lower()
            if res.returncode != 127 and ("alreadyexists" in low or "already exists" in low):
                raise LeaseConflictError(res.stderr.strip())
            raise LeaseBackendError(
                f"kubectl create lease failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise LeaseBackendError(f"invalid Lease JSON from kubectl create: {exc}") from exc
        return LeaseObject.from_k8s_dict(payload)

    def replace_lease(self, lease: LeaseObject) -> LeaseObject:
        _validate_dns_label(lease.namespace, "namespace")
        _validate_dns_label(lease.name, "name")
        if not lease.resource_version:
            raise LeaseConflictError(
                "replace_lease requires metadata.resourceVersion for optimistic concurrency"
            )
        body = json.dumps(lease.to_k8s_dict())
        cmd = self._base_cmd() + ["replace", "-f", "-", "-o", "json"]
        res = self._runner(cmd, body)
        if res.returncode != 0:
            low = res.stderr.lower()
            if res.returncode != 127 and (
                "conflict" in low
                or "has been modified" in low
                or _is_k8s_not_found(res)
            ):
                raise LeaseConflictError(res.stderr.strip())
            raise LeaseBackendError(
                f"kubectl replace lease failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise LeaseBackendError(f"invalid Lease JSON from kubectl replace: {exc}") from exc
        return LeaseObject.from_k8s_dict(payload)

    def delete_lease(self, namespace: str, name: str) -> None:
        ns = _validate_dns_label(namespace, "namespace")
        lease_name = _validate_dns_label(name, "name")
        cmd = self._base_cmd() + [
            "delete",
            "lease.coordination.k8s.io",
            lease_name,
            "-n",
            ns,
            "--ignore-not-found=true",
        ]
        res = self._runner(cmd, None)
        if res.returncode != 0:
            raise LeaseBackendError(
                f"kubectl delete lease failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )

    def list_active_pr_namespaces(self, exclude_pr_prefix: str | None = None) -> list[str]:
        cmd = self._base_cmd() + ["get", "namespaces", "-o", "json"]
        res = self._runner(cmd, None)
        if res.returncode != 0:
            raise LeaseBackendError(
                f"kubectl get namespaces failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise LeaseBackendError(f"invalid NamespaceList JSON: {exc}") from exc
        items = payload.get("items")
        if not isinstance(items, list):
            raise LeaseBackendError("malformed NamespaceList JSON from kubectl")
        active: list[str] = []
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = str((item.get("metadata") or {}).get("name", ""))
            if not PR_NAMESPACE_RE.fullmatch(name):
                continue
            if exclude_pr_prefix is not None and name.startswith(exclude_pr_prefix):
                continue
            active.append(name)
        return sorted(active)


def wait_until_lease_free(
    backend: LeaseBackend,
    *,
    name: str = DEFAULT_LEASE_NAME,
    namespace: str = DEFAULT_LEASE_NAMESPACE,
    timeout_seconds: float = 0.0,
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
    clock: Callable[[], datetime] = utc_now,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Gate for isolated runs: waits or refuses while an exclusive dev-host Lease is actively held."""
    _validate_dns_label(namespace, "namespace")
    _validate_dns_label(name, "name")
    deadline = clock() + timedelta(seconds=max(0.0, timeout_seconds))
    observed_sig: tuple[str, str | None, datetime | None] | None = None
    observed_at: datetime | None = None

    while True:
        now = clock()
        existing = backend.get_lease(namespace, name)
        if existing is None or existing.is_free():
            return
        sig = existing.observation_signature()
        if sig != observed_sig or observed_at is None:
            observed_sig = sig
            observed_at = now
        if existing.is_expired_relative_to_observation(observed_at, now):
            return
        if now >= deadline:
            raise LeaseAcquisitionTimeoutError(
                f"isolated run blocked: exclusive Lease {namespace}/{name} is actively held by "
                f"{existing.holder_identity!r}"
            )
        remaining = max(0.0, (deadline - now).total_seconds())
        sleep(min(poll_interval_seconds, remaining))


class ExclusiveHostLease:
    """Acquires, auto-renews via background heartbeat, waits for PR drain, and releases the exclusive Lease."""

    def __init__(
        self,
        backend: LeaseBackend,
        holder_identity: str,
        *,
        name: str = DEFAULT_LEASE_NAME,
        namespace: str = DEFAULT_LEASE_NAMESPACE,
        lease_duration_seconds: int = DEFAULT_LEASE_DURATION_SECONDS,
        timeout_seconds: float = 60.0,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        wait_for_pr_drain: bool = True,
        exclude_pr_prefix: str | None = None,
        auto_renew: bool = True,
        renew_interval_seconds: float | None = None,
        clock: Callable[[], datetime] = utc_now,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not holder_identity or not holder_identity.strip():
            raise ValueError("holder_identity must be non-empty")
        if lease_duration_seconds < 1:
            raise ValueError("lease_duration_seconds must be >= 1")
        if timeout_seconds < 0:
            raise ValueError("timeout_seconds must be >= 0")
        if poll_interval_seconds < 0:
            raise ValueError("poll_interval_seconds must be >= 0")

        self.backend = backend
        self.holder_identity = holder_identity.strip()
        self.name = _validate_dns_label(name, "name")
        self.namespace = _validate_dns_label(namespace, "namespace")
        self.lease_duration_seconds = lease_duration_seconds
        self.timeout_seconds = timeout_seconds
        self.poll_interval_seconds = poll_interval_seconds
        self.wait_for_pr_drain = wait_for_pr_drain
        self.exclude_pr_prefix = exclude_pr_prefix
        self.auto_renew = auto_renew
        self.renew_interval_seconds = (
            max(0.02, float(renew_interval_seconds))
            if renew_interval_seconds is not None
            else max(0.05, lease_duration_seconds / 3.0)
        )
        self._clock = clock
        self._sleep = sleep

        self._lock = threading.RLock()
        self._held_lease: LeaseObject | None = None
        self._observed_sig: tuple[str, str | None, datetime | None] | None = None
        self._observed_at: datetime | None = None
        self._stop_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None
        self.lease_lost_event = threading.Event()
        self.lease_lost_error: LeaseError | None = None
        self.renew_count: int = 0

    @property
    def held_lease(self) -> LeaseObject | None:
        with self._lock:
            return self._held_lease

    @property
    def is_lost(self) -> bool:
        return self.lease_lost_event.is_set()

    def check_still_held(self) -> None:
        """Raises LeaseLostError if the background heartbeat detected Lease loss."""
        if self.lease_lost_event.is_set():
            if isinstance(self.lease_lost_error, LeaseLostError):
                raise self.lease_lost_error
            raise LeaseLostError(
                f"Lease {self.namespace}/{self.name} lost by {self.holder_identity!r}: "
                f"{self.lease_lost_error}"
            )

    def _is_observed_expired(self, existing: LeaseObject, now: datetime) -> bool:
        if existing.is_free() or existing.lease_duration_seconds <= 0:
            return True
        sig = existing.observation_signature()
        if sig != self._observed_sig or self._observed_at is None:
            self._observed_sig = sig
            self._observed_at = now
        return existing.is_expired_relative_to_observation(self._observed_at, now)

    def _start_heartbeat(self) -> None:
        if not self.auto_renew:
            return
        self._stop_event.clear()
        self.lease_lost_event.clear()
        self.lease_lost_error = None

        def _loop() -> None:
            while not self._stop_event.wait(self.renew_interval_seconds):
                with self._lock:
                    if self._held_lease is None or self._stop_event.is_set():
                        return
                    try:
                        self.renew()
                    except LeaseError as exc:
                        self.lease_lost_error = exc
                        self.lease_lost_event.set()
                        return

        self._heartbeat_thread = threading.Thread(
            target=_loop,
            name=f"lease-heartbeat-{self.name}",
            daemon=True,
        )
        self._heartbeat_thread.start()

    def _stop_heartbeat(self) -> None:
        self._stop_event.set()
        thread = self._heartbeat_thread
        self._heartbeat_thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(1.0, self.renew_interval_seconds * 2.0))

    def acquire(self) -> LeaseAcquisitionRecord:
        start_ns = time.monotonic_ns()
        start_time = self._clock()
        deadline = start_time + timedelta(seconds=self.timeout_seconds)

        took_over_expired = False
        previous_holder: str | None = None
        acquired_lease: LeaseObject | None = None

        while True:
            now = self._clock()
            existing = self.backend.get_lease(self.namespace, self.name)

            if existing is None:
                self._observed_sig = None
                self._observed_at = None
                candidate = LeaseObject(
                    name=self.name,
                    namespace=self.namespace,
                    holder_identity=self.holder_identity,
                    lease_duration_seconds=self.lease_duration_seconds,
                    acquire_time=now,
                    renew_time=now,
                    lease_transitions=0,
                )
                try:
                    acquired_lease = self.backend.create_lease(candidate)
                    break
                except LeaseConflictError:
                    pass
            elif existing.holder_identity == self.holder_identity:
                renewed = replace(
                    existing,
                    lease_duration_seconds=self.lease_duration_seconds,
                    renew_time=now,
                )
                try:
                    acquired_lease = self.backend.replace_lease(renewed)
                    break
                except LeaseConflictError:
                    pass
            elif existing.is_free() or self._is_observed_expired(existing, now):
                was_expired_takeover = not existing.is_free()
                prev = existing.holder_identity or None
                candidate = LeaseObject(
                    name=self.name,
                    namespace=self.namespace,
                    holder_identity=self.holder_identity,
                    lease_duration_seconds=self.lease_duration_seconds,
                    acquire_time=now,
                    renew_time=now,
                    lease_transitions=existing.lease_transitions + 1,
                    resource_version=existing.resource_version,
                )
                try:
                    acquired_lease = self.backend.replace_lease(candidate)
                    took_over_expired = was_expired_takeover
                    previous_holder = prev
                    self._observed_sig = None
                    self._observed_at = None
                    break
                except LeaseConflictError:
                    pass

            if self._clock() >= deadline:
                holder_desc = existing.holder_identity if existing else "<contended>"
                raise LeaseAcquisitionTimeoutError(
                    f"timed out acquiring Lease {self.namespace}/{self.name} "
                    f"for {self.holder_identity!r} (held by {holder_desc!r})"
                )
            remaining = max(0.0, (deadline - self._clock()).total_seconds())
            self._sleep(min(self.poll_interval_seconds, remaining))

        with self._lock:
            self._held_lease = acquired_lease
        self._start_heartbeat()

        drain_start_ns = time.monotonic_ns()
        if self.wait_for_pr_drain:
            last_renew = self._clock()
            renew_threshold = max(1.0, self.lease_duration_seconds / 2.0)
            while True:
                self.check_still_held()
                active = self.backend.list_active_pr_namespaces(
                    exclude_pr_prefix=self.exclude_pr_prefix
                )
                if not active:
                    break
                now = self._clock()
                if not self.auto_renew and (now - last_renew).total_seconds() >= renew_threshold:
                    self.renew()
                    last_renew = now
                if now >= deadline:
                    try:
                        self.release()
                    except LeaseError:
                        pass
                    raise LeaseDrainTimeoutError(
                        f"timed out waiting for active PR Stream namespaces to drain "
                        f"under Lease {self.namespace}/{self.name}: {active}"
                    )
                remaining = max(0.0, (deadline - now).total_seconds())
                self._sleep(min(self.poll_interval_seconds, remaining))

        drain_ms = int((time.monotonic_ns() - drain_start_ns) // 1_000_000)
        total_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
        with self._lock:
            held = self._held_lease
        assert held is not None
        return LeaseAcquisitionRecord(
            acquired=True,
            lease_name=self.name,
            namespace=self.namespace,
            holder_identity=self.holder_identity,
            took_over_expired=took_over_expired,
            previous_holder=previous_holder,
            lease_transitions=held.lease_transitions,
            drained_wait_ms=drain_ms,
            elapsed_ms=total_ms,
            resource_version=held.resource_version,
        )

    def renew(self) -> LeaseObject:
        with self._lock:
            current = self.backend.get_lease(self.namespace, self.name)
            if current is None or current.holder_identity != self.holder_identity:
                self._held_lease = None
                actual = current.holder_identity if current else "<missing>"
                err = LeaseLostError(
                    f"Lease {self.namespace}/{self.name} lost by {self.holder_identity!r} "
                    f"(current holder: {actual!r})"
                )
                self.lease_lost_error = err
                self.lease_lost_event.set()
                raise err
            now = self._clock()
            updated = replace(
                current,
                lease_duration_seconds=self.lease_duration_seconds,
                renew_time=now,
            )
            try:
                self._held_lease = self.backend.replace_lease(updated)
                self.renew_count += 1
            except LeaseConflictError as exc:
                self._held_lease = None
                err = LeaseLostError(
                    f"Lease {self.namespace}/{self.name} conflict during renew for {self.holder_identity!r}"
                )
                self.lease_lost_error = err
                self.lease_lost_event.set()
                raise err from exc
            return self._held_lease

    def release(self) -> None:
        self._stop_heartbeat()
        with self._lock:
            current = self.backend.get_lease(self.namespace, self.name)
            if current is None or current.is_free():
                self._held_lease = None
                return
            if current.holder_identity != self.holder_identity:
                self._held_lease = None
                raise LeaseLostError(
                    f"refusing to release Lease {self.namespace}/{self.name} held by "
                    f"{current.holder_identity!r} (expected {self.holder_identity!r})"
                )
            cleared = replace(
                current,
                holder_identity="",
                renew_time=self._clock(),
            )
            try:
                self.backend.replace_lease(cleared)
            except LeaseConflictError as exc:
                raise LeaseLostError(
                    f"Lease {self.namespace}/{self.name} modified concurrently during release"
                ) from exc
            finally:
                self._held_lease = None

    def delete(self) -> None:
        self._stop_heartbeat()
        with self._lock:
            self.backend.delete_lease(self.namespace, self.name)
            self._held_lease = None

    def __enter__(self) -> LeaseAcquisitionRecord:
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.held_lease is not None or self._heartbeat_thread is not None:
            try:
                self.release()
            except LeaseLostError:
                if exc_type is None:
                    raise


__all__ = [
    "DEFAULT_LEASE_DURATION_SECONDS",
    "DEFAULT_LEASE_NAME",
    "DEFAULT_LEASE_NAMESPACE",
    "DEFAULT_POLL_INTERVAL_SECONDS",
    "ExclusiveHostLease",
    "InMemoryLeaseBackend",
    "KubectlLeaseBackend",
    "LeaseAcquisitionRecord",
    "LeaseAcquisitionTimeoutError",
    "LeaseBackend",
    "LeaseBackendError",
    "LeaseConflictError",
    "LeaseDrainTimeoutError",
    "LeaseError",
    "LeaseLostError",
    "LeaseObject",
    "SubprocessResult",
    "format_micro_time",
    "generate_holder_identity",
    "parse_micro_time",
    "utc_now",
    "wait_until_lease_free",
]
