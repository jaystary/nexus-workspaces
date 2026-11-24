# Feature: WS10a
"""Zero-leak cloud and host-Kubernetes teardown auditor for throwaway probe hosts (SPEC.md §13)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
import subprocess
import time
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from harness.matrix.generator import validate_pr_number
from harness.runner.teardown import LeakedObject, TeardownAuditResult

DEFAULT_CLUSTER_TAG_KEY = "workspace.throwaway.cluster"

# Only retained IaC remote state and KMS keys may survive throwaway-host destruction (SPEC.md §13).
ALLOWED_RETAINED_KINDS: frozenset[str] = frozenset(
    {
        "iac_state_bucket",
        "iac_state_lock_table",
        "kms_key",
    }
)

# Cloud resource kinds that MUST be completely absent (count == 0) after throwaway teardown.
AUDITED_CLOUD_KINDS: tuple[str, ...] = (
    "ec2_instance",
    "ebs_volume",
    "eni",
    "load_balancer",
    "nat_gateway",
    "secret",
)

# Host Kubernetes resources that MUST be absent if the API server is still reachable pre-destroy.
AUDITED_K8S_KINDS: tuple[str, ...] = (
    "PersistentVolumeClaim",
    "Namespace",
)

# Terminal cloud states that indicate an object is already destroyed and not leaked.
_TERMINAL_STATES_BY_KIND: Mapping[str, frozenset[str]] = {
    "ec2_instance": frozenset({"terminated"}),
    "nat_gateway": frozenset({"deleted"}),
}

# Throwaway cluster name validator: valid DNS label containing 'throwaway' as a token,
# never matching production or standing dev-host identifiers.
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_THROWAWAY_TOKEN_RE = re.compile(r"(?:^|-)throwaway(?:$|-)")
_FORBIDDEN_CLUSTER_TOKENS_RE = re.compile(r"(?:^|-)(?:prod|production|standing|dev-host)(?:$|-)")

# AWS account ID detectors (fail-closed sanitizer patterns).
_AWS_ARN_ACCOUNT_RE = re.compile(r"(arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:)")
_AWS_ECR_ACCOUNT_RE = re.compile(r"\b(\d{12})(\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_STANDALONE_12DIGIT_RE = re.compile(r"(?<![0-9a-fA-F])(\d{12})(?![0-9a-fA-F])")

REDACTED_ACCOUNT_PLACEHOLDER = "<REDACTED_ACCOUNT>"


@dataclass(frozen=True)
class SubprocessOutput:
    returncode: int
    stdout: str
    stderr: str


CommandExecutor = Callable[[Sequence[str]], SubprocessOutput]


def _default_executor(argv: Sequence[str]) -> SubprocessOutput:
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return SubprocessOutput(proc.returncode, proc.stdout, proc.stderr)
    except FileNotFoundError:
        return SubprocessOutput(127, "", f"executable not found: {argv[0]}")
    except subprocess.TimeoutExpired:
        return SubprocessOutput(124, "", f"command timed out: {' '.join(argv)}")


def is_throwaway_cluster_name(cluster_name: str) -> bool:
    """Returns True only when cluster_name is a valid DNS label with an explicit throwaway marker."""
    cleaned = cluster_name.strip().lower()
    if not cleaned or not _DNS_LABEL_RE.fullmatch(cleaned):
        return False
    if _FORBIDDEN_CLUSTER_TOKENS_RE.search(cleaned):
        return False
    return _THROWAWAY_TOKEN_RE.search(cleaned) is not None


def validate_throwaway_cluster_name(cluster_name: str) -> str:
    """Validates and normalizes a throwaway cluster name, failing closed otherwise."""
    cleaned = cluster_name.strip().lower()
    if not is_throwaway_cluster_name(cleaned):
        raise ValueError(
            f"refusing to target cluster {cluster_name!r}: cluster name must be a valid DNS label "
            "carrying an explicit 'throwaway' marker token and no production/standing marker"
        )
    return cleaned


def detect_unredacted_aws_account_ids(text: str) -> list[str]:
    """Detects any unredacted 12-digit AWS account number in ARNs, ECR URLs, or standalone tokens."""
    findings: list[str] = []
    if _AWS_ARN_ACCOUNT_RE.search(text):
        findings.append("unredacted 12-digit AWS account ID detected in ARN")
    if _AWS_ECR_ACCOUNT_RE.search(text):
        findings.append("unredacted 12-digit AWS account ID detected in ECR registry hostname")
    # Mask canonical 8-4-4-4-12 UUIDs (e.g. KMS key IDs) so all-digit UUID tails do not false-positive.
    without_uuids = _UUID_RE.sub("<UUID>", text)
    if _STANDALONE_12DIGIT_RE.search(without_uuids):
        findings.append("unredacted 12-digit AWS account number token detected")
    return findings


def redact_aws_account_ids(text: str) -> str:
    """Replaces all 12-digit AWS account identifiers with a neutral redaction placeholder."""
    redacted = _AWS_ARN_ACCOUNT_RE.sub(rf"\1{REDACTED_ACCOUNT_PLACEHOLDER}\3", text)
    redacted = _AWS_ECR_ACCOUNT_RE.sub(rf"{REDACTED_ACCOUNT_PLACEHOLDER}\2", redacted)
    # Preserve canonical 8-4-4-4-12 UUIDs (such as KMS key IDs) while redacting standalone 12-digit tokens.
    preserved_uuids: list[str] = []

    def _stash_uuid(match: re.Match[str]) -> str:
        idx = len(preserved_uuids)
        preserved_uuids.append(match.group(0))
        return f"__WS10A_UUID_{idx}__"

    stashed = _UUID_RE.sub(_stash_uuid, redacted)
    stashed = _STANDALONE_12DIGIT_RE.sub(REDACTED_ACCOUNT_PLACEHOLDER, stashed)
    for idx, original_uuid in enumerate(preserved_uuids):
        stashed = stashed.replace(f"__WS10A_UUID_{idx}__", original_uuid)
    return stashed


def validate_sanitized_output(payload: Any) -> list[str]:
    """Fail-closed validator ensuring serialized output contains zero 12-digit AWS account IDs."""
    if isinstance(payload, str):
        serialized = payload
    else:
        serialized = json.dumps(payload, sort_keys=True)
    return detect_unredacted_aws_account_ids(serialized)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class CloudResource:
    """Normalized cloud or host-Kubernetes inventory record inspected during teardown audit."""

    kind: str
    resource_id: str
    name: str = ""
    namespace: str | None = None
    region: str | None = None
    state: str | None = None
    arn: str | None = None
    tags: Mapping[str, str] = ()  # type: ignore[assignment]
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "tags", dict(self.tags) if self.tags else {})

    def _raw_strings(self) -> tuple[str, ...]:
        parts: list[str] = [self.kind, self.resource_id, self.name, self.detail]
        if self.namespace:
            parts.append(self.namespace)
        if self.region:
            parts.append(self.region)
        if self.state:
            parts.append(self.state)
        if self.arn:
            parts.append(self.arn)
        for k, v in self.tags.items():
            parts.append(str(k))
            parts.append(str(v))
        return tuple(parts)

    def detect_account_id_violations(self) -> list[str]:
        violations: list[str] = []
        for field_val in self._raw_strings():
            for finding in detect_unredacted_aws_account_ids(field_val):
                msg = f"{self.kind}/{redact_aws_account_ids(self.resource_id)}: {finding}"
                if msg not in violations:
                    violations.append(msg)
        return violations

    def sanitized(self) -> CloudResource:
        return CloudResource(
            kind=self.kind,
            resource_id=redact_aws_account_ids(self.resource_id),
            name=redact_aws_account_ids(self.name),
            namespace=redact_aws_account_ids(self.namespace) if self.namespace is not None else None,
            region=redact_aws_account_ids(self.region) if self.region is not None else None,
            state=redact_aws_account_ids(self.state) if self.state is not None else None,
            arn=redact_aws_account_ids(self.arn) if self.arn is not None else None,
            tags={
                redact_aws_account_ids(str(k)): redact_aws_account_ids(str(v))
                for k, v in self.tags.items()
            },
            detail=redact_aws_account_ids(self.detail),
        )

    def to_dict(self) -> dict[str, Any]:
        safe = self.sanitized()
        return {
            "kind": safe.kind,
            "resourceId": safe.resource_id,
            "name": safe.name,
            "namespace": safe.namespace,
            "region": safe.region,
            "state": safe.state,
            "arn": safe.arn,
            "tags": dict(safe.tags),
            "detail": safe.detail,
        }


@dataclass(frozen=True)
class CloudTeardownAuditResult:
    """Structured fail-closed result of a post-teardown throwaway host cloud + Kubernetes audit."""

    ok: bool
    cluster_name: str
    cluster_tag_key: str
    audited_at: str
    elapsed_ms: int
    stages_completed: tuple[str, ...]
    leaked_resources: tuple[CloudResource, ...]
    retained_resources: tuple[CloudResource, ...]
    sanitization_violations: tuple[str, ...]
    scan_errors: tuple[str, ...]

    @property
    def leaked_count(self) -> int:
        return len(self.leaked_resources)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "clusterName": redact_aws_account_ids(self.cluster_name),
            "clusterTagKey": redact_aws_account_ids(self.cluster_tag_key),
            "auditedAt": self.audited_at,
            "elapsedMs": int(self.elapsed_ms),
            "stagesCompleted": list(self.stages_completed),
            "leakedCount": len(self.leaked_resources),
            "leakedResources": [res.to_dict() for res in self.leaked_resources],
            "retainedCount": len(self.retained_resources),
            "retainedResources": [res.to_dict() for res in self.retained_resources],
            "sanitizationViolations": [redact_aws_account_ids(v) for v in self.sanitization_violations],
            "scanErrors": [redact_aws_account_ids(e) for e in self.scan_errors],
        }

    def to_runner_teardown_result(
        self,
        *,
        pr_number: int,
        streams: Sequence[str] = (),
        extra_stages: Sequence[str] = (),
        extra_leaks: Sequence[LeakedObject] = (),
        extra_errors: Sequence[str] = (),
    ) -> TeardownAuditResult:
        """Converts cloud + k8s teardown audit into report.schema.json-conformant TeardownAuditResult."""
        validate_pr_number(pr_number)
        leaked_objs: list[LeakedObject] = list(extra_leaks)
        seen_refs: set[str] = {obj.ref for obj in leaked_objs}

        for res in self.leaked_resources:
            safe = res.sanitized()
            if safe.kind in AUDITED_K8S_KINDS:
                scope = "namespaced" if safe.namespace else "cluster"
                kind = safe.kind
                name = safe.name or safe.resource_id
                namespace = safe.namespace
            else:
                scope = "cluster"
                kind = f"Cloud/{safe.kind}"
                name = safe.resource_id or safe.name
                namespace = None
            reason = (
                f"throwaway cluster {self.cluster_name!r} leaked {safe.kind} "
                f"{name!r} (state={safe.state or 'present'})"
            )
            obj = LeakedObject(
                kind=kind,
                name=name,
                namespace=namespace,
                scope=scope,
                reason=reason,
            )
            if obj.ref not in seen_refs:
                seen_refs.add(obj.ref)
                leaked_objs.append(obj)

        leaked_objs.sort(key=lambda o: (o.scope, o.kind, o.namespace or "", o.name))
        all_errors = tuple(
            redact_aws_account_ids(e)
            for e in (*extra_errors, *self.scan_errors, *self.sanitization_violations)
        )
        stages = tuple(dict.fromkeys((*extra_stages, *self.stages_completed)))
        ok = self.ok and len(leaked_objs) == 0 and len(all_errors) == 0
        return TeardownAuditResult(
            ok=ok,
            pr_number=pr_number,
            streams=tuple(streams),
            stages_completed=stages,
            leaked_objects=tuple(leaked_objs),
            scan_errors=all_errors,
            elapsed_ms=int(self.elapsed_ms),
        )


class CloudTeardownBackend(Protocol):
    """Pluggable backend scanning post-teardown throwaway host cloud & Kubernetes resources."""

    def list_ec2_instances(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_ebs_volumes(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_enis(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_load_balancers(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_nat_gateways(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_secrets(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_retained_policy_resources(
        self, cluster_tag_key: str, cluster_name: str
    ) -> list[CloudResource]: ...

    def list_k8s_pvcs(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...

    def list_k8s_namespaces(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]: ...


def _matches_cluster_tag(
    resource: CloudResource,
    cluster_tag_key: str,
    cluster_name: str,
) -> bool:
    """Checks whether a cloud/k8s resource belongs to the targeted throwaway cluster."""
    tags = resource.tags
    if tags.get(cluster_tag_key) == cluster_name:
        return True
    if f"kubernetes.io/cluster/{cluster_name}" in tags:
        return True
    if tags.get("eks:cluster-name") == cluster_name:
        return True
    if tags.get("Cluster") == cluster_name:
        return True
    return False


def _is_terminal_non_leak(resource: CloudResource) -> bool:
    terminal_states = _TERMINAL_STATES_BY_KIND.get(resource.kind)
    if terminal_states is None or resource.state is None:
        return False
    return resource.state.strip().lower() in terminal_states


def audit_throwaway_teardown(
    backend: CloudTeardownBackend,
    *,
    cluster_name: str,
    cluster_tag_key: str = DEFAULT_CLUSTER_TAG_KEY,
    pr_number: int | None = None,
    include_k8s_inventory: bool = True,
) -> CloudTeardownAuditResult:
    """Audits throwaway host teardown fail-closed: 0 leaked resources and 0 raw AWS account IDs."""
    validated_cluster = validate_throwaway_cluster_name(cluster_name)
    if not cluster_tag_key or not cluster_tag_key.strip():
        raise ValueError("cluster_tag_key must be non-empty")
    tag_key = cluster_tag_key.strip()
    if pr_number is not None:
        validate_pr_number(pr_number)

    start_ns = time.monotonic_ns()
    audited_at = _utc_iso(datetime.now(timezone.utc))

    leaked: list[CloudResource] = []
    retained: list[CloudResource] = []
    sanitization_violations: list[str] = []
    scan_errors: list[str] = []
    stages: list[str] = []

    scanners: tuple[tuple[str, Callable[[str, str], list[CloudResource]]], ...] = (
        ("ec2_instance", backend.list_ec2_instances),
        ("ebs_volume", backend.list_ebs_volumes),
        ("eni", backend.list_enis),
        ("load_balancer", backend.list_load_balancers),
        ("nat_gateway", backend.list_nat_gateways),
        ("secret", backend.list_secrets),
    )

    for expected_kind, scanner in scanners:
        try:
            items = scanner(tag_key, validated_cluster)
        except Exception as exc:  # noqa: BLE001
            scan_errors.append(
                f"cloud scan failed for {expected_kind}: {redact_aws_account_ids(str(exc))}"
            )
            continue

        for item in items:
            if not _matches_cluster_tag(item, tag_key, validated_cluster):
                continue
            sanitization_violations.extend(item.detect_account_id_violations())
            if _is_terminal_non_leak(item):
                continue
            # Even if a backend mislabels an audited cloud resource as retained, fail closed.
            if item.kind in ALLOWED_RETAINED_KINDS:
                scan_errors.append(
                    f"unexpected retained resource {item.kind}/{redact_aws_account_ids(item.resource_id)} "
                    f"returned by {expected_kind} scanner"
                )
                continue
            leaked.append(item.sanitized())
    stages.append("audit_cloud_ec2_ebs_eni_lb_nat_secrets")

    # Retained-by-policy audit: strictly permit ONLY IaC state bucket/lock table and KMS keys.
    try:
        retained_items = backend.list_retained_policy_resources(tag_key, validated_cluster)
    except Exception as exc:  # noqa: BLE001
        scan_errors.append(
            f"retained-policy inventory scan failed: {redact_aws_account_ids(str(exc))}"
        )
    else:
        for item in retained_items:
            if not _matches_cluster_tag(item, tag_key, validated_cluster):
                continue
            sanitization_violations.extend(item.detect_account_id_violations())
            if item.kind in ALLOWED_RETAINED_KINDS:
                retained.append(item.sanitized())
            else:
                leaked.append(item.sanitized())
    stages.append("audit_retained_policy_exceptions")

    if include_k8s_inventory:
        k8s_scanners: tuple[tuple[str, Callable[[str, str], list[CloudResource]]], ...] = (
            ("PersistentVolumeClaim", backend.list_k8s_pvcs),
            ("Namespace", backend.list_k8s_namespaces),
        )
        pr_ns_prefix = f"stream-pr{pr_number}-" if pr_number is not None else "stream-"
        for expected_kind, k8s_scanner in k8s_scanners:
            try:
                k8s_items = k8s_scanner(tag_key, validated_cluster)
            except Exception as exc:  # noqa: BLE001
                scan_errors.append(
                    f"host k8s scan failed for {expected_kind}: {redact_aws_account_ids(str(exc))}"
                )
                continue
            for item in k8s_items:
                is_tagged = _matches_cluster_tag(item, tag_key, validated_cluster)
                ns_target = item.name if item.kind == "Namespace" else (item.namespace or "")
                is_stream_ns = ns_target.startswith(pr_ns_prefix)
                if not (is_tagged or is_stream_ns):
                    continue
                sanitization_violations.extend(item.detect_account_id_violations())
                leaked.append(item.sanitized())
        stages.append("audit_host_k8s_pvc_namespaces")

    leaked.sort(key=lambda r: (r.kind, r.namespace or "", r.resource_id, r.name))
    retained.sort(key=lambda r: (r.kind, r.resource_id, r.name))
    dedup_sanitization = tuple(dict.fromkeys(sanitization_violations))

    elapsed_ms = int((time.monotonic_ns() - start_ns) // 1_000_000)
    stages.append("validate_sanitized_output")

    provisional = CloudTeardownAuditResult(
        ok=(
            len(leaked) == 0
            and len(scan_errors) == 0
            and len(dedup_sanitization) == 0
        ),
        cluster_name=validated_cluster,
        cluster_tag_key=tag_key,
        audited_at=audited_at,
        elapsed_ms=elapsed_ms,
        stages_completed=tuple(stages),
        leaked_resources=tuple(leaked),
        retained_resources=tuple(retained),
        sanitization_violations=dedup_sanitization,
        scan_errors=tuple(scan_errors),
    )

    # Final fail-closed defense-in-depth check over the serialized JSON output.
    post_violations = validate_sanitized_output(provisional.to_dict())
    if post_violations:
        combined = tuple(dict.fromkeys((*provisional.sanitization_violations, *post_violations)))
        return CloudTeardownAuditResult(
            ok=False,
            cluster_name=provisional.cluster_name,
            cluster_tag_key=provisional.cluster_tag_key,
            audited_at=provisional.audited_at,
            elapsed_ms=provisional.elapsed_ms,
            stages_completed=provisional.stages_completed,
            leaked_resources=provisional.leaked_resources,
            retained_resources=provisional.retained_resources,
            sanitization_violations=combined,
            scan_errors=provisional.scan_errors,
        )

    return provisional


class MockCloudTeardownBackend:
    """Deterministic offline teardown audit backend supporting clean and planted-fault scenarios."""

    def __init__(
        self,
        *,
        cluster_name: str = "ws-throwaway-pr1",
        cluster_tag_key: str = DEFAULT_CLUSTER_TAG_KEY,
        include_default_retained: bool = True,
    ) -> None:
        self.cluster_name = validate_throwaway_cluster_name(cluster_name)
        self.cluster_tag_key = cluster_tag_key
        self._resources: dict[str, list[CloudResource]] = {
            kind: [] for kind in (*AUDITED_CLOUD_KINDS, "retained", *AUDITED_K8S_KINDS)
        }
        self._errors: dict[str, str] = {}
        if include_default_retained:
            tags = {self.cluster_tag_key: self.cluster_name}
            self.plant_retained(
                CloudResource(
                    kind="iac_state_bucket",
                    resource_id=f"s3://state-{self.cluster_name}",
                    name=f"state-{self.cluster_name}",
                    tags=tags,
                    detail="retained IaC state bucket per policy",
                )
            )
            self.plant_retained(
                CloudResource(
                    kind="kms_key",
                    resource_id=f"key-{self.cluster_name}",
                    name=f"alias/{self.cluster_name}-state",
                    arn=f"arn:aws:kms:eu-central-1:{REDACTED_ACCOUNT_PLACEHOLDER}:key/00000000-0000-0000-0000-000000000001",
                    tags=tags,
                    detail="retained KMS key per policy",
                )
            )

    def plant_cloud_resource(self, resource: CloudResource) -> None:
        if resource.kind in AUDITED_CLOUD_KINDS:
            self._resources[resource.kind].append(resource)
        elif resource.kind in AUDITED_K8S_KINDS:
            self._resources[resource.kind].append(resource)
        else:
            self._resources["retained"].append(resource)

    def plant_retained(self, resource: CloudResource) -> None:
        self._resources["retained"].append(resource)

    def plant_scan_error(self, category: str, message: str) -> None:
        self._errors[category] = message

    def _get(self, category: str) -> list[CloudResource]:
        if category in self._errors:
            raise RuntimeError(self._errors[category])
        return list(self._resources.get(category, ()))

    def list_ec2_instances(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("ec2_instance")

    def list_ebs_volumes(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("ebs_volume")

    def list_enis(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("eni")

    def list_load_balancers(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("load_balancer")

    def list_nat_gateways(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("nat_gateway")

    def list_secrets(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("secret")

    def list_retained_policy_resources(
        self, cluster_tag_key: str, cluster_name: str
    ) -> list[CloudResource]:
        return self._get("retained")

    def list_k8s_pvcs(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("PersistentVolumeClaim")

    def list_k8s_namespaces(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        return self._get("Namespace")


class AwsCliCloudTeardownBackend:
    """Read-only live AWS CLI + kubectl backend with fail-closed ingress account-ID redaction."""

    def __init__(
        self,
        *,
        region: str | None = None,
        kube_context: str | None = None,
        executor: CommandExecutor = _default_executor,
    ) -> None:
        self._region = region
        self._kube_context = kube_context
        self._executor = executor

    def _aws_json(self, args: Sequence[str]) -> dict[str, Any]:
        cmd = ["aws"]
        if self._region:
            cmd.extend(["--region", self._region])
        cmd.extend(args)
        cmd.extend(["--output", "json"])
        res = self._executor(cmd)
        if res.returncode != 0:
            err = redact_aws_account_ids(res.stderr.strip() or res.stdout.strip())
            raise RuntimeError(f"aws command failed (rc={res.returncode}): {err}")
        try:
            payload = json.loads(res.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid JSON from aws CLI: {exc}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("aws CLI returned non-object JSON payload")
        return payload

    def _kubectl_json(self, args: Sequence[str]) -> dict[str, Any]:
        cmd = ["kubectl"]
        if self._kube_context:
            cmd.extend(["--context", self._kube_context])
        cmd.extend(args)
        cmd.extend(["-o", "json"])
        res = self._executor(cmd)
        if res.returncode != 0:
            err = redact_aws_account_ids(res.stderr.strip() or res.stdout.strip())
            raise RuntimeError(f"kubectl command failed (rc={res.returncode}): {err}")
        try:
            payload = json.loads(res.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid JSON from kubectl: {exc}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("kubectl returned non-object JSON payload")
        return payload

    @staticmethod
    def _aws_tags(raw_tags: Iterable[Mapping[str, Any]] | None) -> dict[str, str]:
        out: dict[str, str] = {}
        if not raw_tags:
            return out
        for entry in raw_tags:
            key = entry.get("Key")
            val = entry.get("Value")
            if isinstance(key, str) and isinstance(val, str):
                out[redact_aws_account_ids(key)] = redact_aws_account_ids(val)
        return out

    def list_ec2_instances(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._aws_json(
            [
                "ec2",
                "describe-instances",
                "--filters",
                f"Name=tag:{cluster_tag_key},Values={cluster_name}",
            ]
        )
        found: list[CloudResource] = []
        for reservation in data.get("Reservations", []):
            for inst in reservation.get("Instances", []):
                tags = self._aws_tags(inst.get("Tags"))
                state = str((inst.get("State") or {}).get("Name") or "")
                found.append(
                    CloudResource(
                        kind="ec2_instance",
                        resource_id=str(inst.get("InstanceId", "")),
                        name=tags.get("Name", str(inst.get("InstanceId", ""))),
                        region=self._region,
                        state=state,
                        tags=tags,
                    ).sanitized()
                )
        return found

    def list_ebs_volumes(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._aws_json(
            [
                "ec2",
                "describe-volumes",
                "--filters",
                f"Name=tag:{cluster_tag_key},Values={cluster_name}",
            ]
        )
        found: list[CloudResource] = []
        for vol in data.get("Volumes", []):
            tags = self._aws_tags(vol.get("Tags"))
            found.append(
                CloudResource(
                    kind="ebs_volume",
                    resource_id=str(vol.get("VolumeId", "")),
                    name=tags.get("Name", str(vol.get("VolumeId", ""))),
                    region=self._region,
                    state=str(vol.get("State", "")),
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_enis(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._aws_json(
            [
                "ec2",
                "describe-network-interfaces",
                "--filters",
                f"Name=tag:{cluster_tag_key},Values={cluster_name}",
            ]
        )
        found: list[CloudResource] = []
        for eni in data.get("NetworkInterfaces", []):
            tags = self._aws_tags(eni.get("TagSet"))
            found.append(
                CloudResource(
                    kind="eni",
                    resource_id=str(eni.get("NetworkInterfaceId", "")),
                    name=str(eni.get("Description") or eni.get("NetworkInterfaceId", "")),
                    region=self._region,
                    state=str(eni.get("Status", "")),
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_load_balancers(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._aws_json(["elbv2", "describe-load-balancers"])
        lbs = data.get("LoadBalancers", [])
        if not lbs:
            return []
        arns = [str(lb.get("LoadBalancerArn", "")) for lb in lbs if lb.get("LoadBalancerArn")]
        tags_by_arn: dict[str, dict[str, str]] = {}
        # AWS elbv2 describe-tags allows at most 20 ARNs per call.
        for offset in range(0, len(arns), 20):
            batch = arns[offset : offset + 20]
            tag_resp = self._aws_json(["elbv2", "describe-tags", "--resource-arns", *batch])
            for desc in tag_resp.get("TagDescriptions", []):
                arn = str(desc.get("ResourceArn", ""))
                tags_by_arn[arn] = self._aws_tags(desc.get("Tags"))
        found: list[CloudResource] = []
        for lb in lbs:
            raw_arn = str(lb.get("LoadBalancerArn", ""))
            tags = tags_by_arn.get(raw_arn, {})
            if tags.get(cluster_tag_key) != cluster_name and f"kubernetes.io/cluster/{cluster_name}" not in tags:
                continue
            found.append(
                CloudResource(
                    kind="load_balancer",
                    resource_id=str(lb.get("LoadBalancerName", "")),
                    name=str(lb.get("LoadBalancerName", "")),
                    region=self._region,
                    state=str((lb.get("State") or {}).get("Code") or ""),
                    arn=redact_aws_account_ids(raw_arn),
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_nat_gateways(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._aws_json(
            [
                "ec2",
                "describe-nat-gateways",
                "--filter",
                f"Name=tag:{cluster_tag_key},Values={cluster_name}",
            ]
        )
        found: list[CloudResource] = []
        for nat in data.get("NatGateways", []):
            tags = self._aws_tags(nat.get("Tags"))
            found.append(
                CloudResource(
                    kind="nat_gateway",
                    resource_id=str(nat.get("NatGatewayId", "")),
                    name=tags.get("Name", str(nat.get("NatGatewayId", ""))),
                    region=self._region,
                    state=str(nat.get("State", "")),
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_secrets(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        # Strictly list metadata only; NEVER call get-secret-value.
        data = self._aws_json(
            [
                "secretsmanager",
                "list-secrets",
                "--filters",
                f"Key=tag-key,Values={cluster_tag_key}",
                f"Key=tag-value,Values={cluster_name}",
            ]
        )
        found: list[CloudResource] = []
        for sec in data.get("SecretList", []):
            tags = self._aws_tags(sec.get("Tags"))
            found.append(
                CloudResource(
                    kind="secret",
                    resource_id=str(sec.get("Name", "")),
                    name=str(sec.get("Name", "")),
                    region=self._region,
                    state="active",
                    arn=redact_aws_account_ids(str(sec.get("ARN", ""))),
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_retained_policy_resources(
        self, cluster_tag_key: str, cluster_name: str
    ) -> list[CloudResource]:
        data = self._aws_json(
            [
                "resourcegroupstaggingapi",
                "get-resources",
                "--tag-filters",
                f"Key={cluster_tag_key},Values={cluster_name}",
                "--resource-type-filters",
                "s3:bucket",
                "dynamodb:table",
                "kms:key",
            ]
        )
        found: list[CloudResource] = []
        for mapping in data.get("ResourceTagMappingList", []):
            raw_arn = str(mapping.get("ResourceARN", ""))
            tags = self._aws_tags(mapping.get("Tags"))
            if raw_arn.startswith("arn:aws") and ":kms:" in raw_arn:
                kind = "kms_key"
            elif raw_arn.startswith("arn:aws") and ":s3:" in raw_arn:
                kind = "iac_state_bucket"
            elif raw_arn.startswith("arn:aws") and ":dynamodb:" in raw_arn:
                kind = "iac_state_lock_table"
            else:
                kind = "unknown_retained"
            redacted_arn = redact_aws_account_ids(raw_arn)
            found.append(
                CloudResource(
                    kind=kind,
                    resource_id=redacted_arn,
                    name=redacted_arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1],
                    region=self._region,
                    arn=redacted_arn,
                    tags=tags,
                ).sanitized()
            )
        return found

    def list_k8s_pvcs(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._kubectl_json(["get", "persistentvolumeclaims", "--all-namespaces"])
        found: list[CloudResource] = []
        for item in data.get("items", []):
            meta = item.get("metadata") or {}
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            found.append(
                CloudResource(
                    kind="PersistentVolumeClaim",
                    resource_id=f"{meta.get('namespace', '')}/{meta.get('name', '')}",
                    name=str(meta.get("name", "")),
                    namespace=str(meta.get("namespace", "")),
                    state=str((item.get("status") or {}).get("phase") or ""),
                    tags=labels,
                ).sanitized()
            )
        return found

    def list_k8s_namespaces(self, cluster_tag_key: str, cluster_name: str) -> list[CloudResource]:
        data = self._kubectl_json(["get", "namespaces"])
        found: list[CloudResource] = []
        for item in data.get("items", []):
            meta = item.get("metadata") or {}
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            found.append(
                CloudResource(
                    kind="Namespace",
                    resource_id=str(meta.get("name", "")),
                    name=str(meta.get("name", "")),
                    namespace=None,
                    state=str((item.get("status") or {}).get("phase") or ""),
                    tags=labels,
                ).sanitized()
            )
        return found


__all__ = [
    "ALLOWED_RETAINED_KINDS",
    "AUDITED_CLOUD_KINDS",
    "AUDITED_K8S_KINDS",
    "AwsCliCloudTeardownBackend",
    "CloudResource",
    "CloudTeardownAuditResult",
    "CloudTeardownBackend",
    "DEFAULT_CLUSTER_TAG_KEY",
    "MockCloudTeardownBackend",
    "REDACTED_ACCOUNT_PLACEHOLDER",
    "SubprocessOutput",
    "audit_throwaway_teardown",
    "detect_unredacted_aws_account_ids",
    "is_throwaway_cluster_name",
    "redact_aws_account_ids",
    "validate_sanitized_output",
    "validate_throwaway_cluster_name",
]
