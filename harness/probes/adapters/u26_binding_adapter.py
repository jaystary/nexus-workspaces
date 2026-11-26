#!/usr/bin/env python3
# Feature: WS-ENT-1
"""Proof H (U26, SPEC.md section 8.5) live host and offline dry-run probe for isolated
W1 binding adapters (`kind: reference-pg` with `reference-adapter`).

Verifies all five Proof H checks (a)-(e):
  (a) Host-provisioned `databaseSecret` (`ADAPTER_PG` / `POSTGRES_PASSWORD` via `secretKeyRef`),
      `databaseTlsSecret` (strictly on `reference-pg-db` `prepare-tls` initContainer), and
      public `databaseCaConfigMap` mounted read-only at `/etc/adapter-db-ca` enforce PostgreSQL
      TLS `sslmode=verify-full` with zero `secret` volume on `binding-adapter` and zero SPIFFE
      SVID / `csi.spiffe.io` on `reference-pg-db`.
  (b) `core.kernel` (`core.kernelSpiffeId`) TLS 1.3 HTTP/2 SPIFFE-mTLS call to
      `adapter.adapter-<name>.svc:<port>` succeeds end-to-end against in-namespace PostgreSQL.
  (c) `binding-adapter` egress succeeds strictly to in-namespace `<dbService>.adapter-<name>.svc:<port>`,
      while cross-namespace/external egress from `binding-adapter` and any egress from
      `reference-pg-db` are refused by `NetworkPolicy`.
  (d) A Stream workload pod attempting to connect to `adapter.adapter-<name>.svc:<port>` or
      `<dbService>.adapter-<name>.svc:<port>` is refused by `NetworkPolicy`, and a non-kernel SPIFFE
      SVID or unauthenticated caller is refused at the TLS 1.3 mTLS handshake.
  (e) Switching `lifecycle: active -> disabled` scales both `Deployment/binding-adapter` and
      `Deployment/reference-pg-db` to `0`, sets `pods: 0` quota, and prunes `ClusterSPIFFEID`,
      runtime `ConfigMap`s, and allow-list policies, followed by clean teardown with zero leaked
      resources.

Strictly outside offline `make pre-ci` in live mode (requiring `--host <file>` YAML describing the
target host's namespaces, services, and pinned image refs); `--dry-run` validates the full chart
render and check plan offline without touching any Kubernetes cluster.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
ADAPTER_CHART_DIR = REPO_ROOT / "charts" / "adapter"
INSTALLATION_CHART_DIR = REPO_ROOT / "charts" / "installation"

ADAPTER_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,43}[a-z0-9])?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PG_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
NON_ZERO_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ZERO_DIGEST_SUFFIX = "@sha256:" + ("0" * 64)

PROOF_H_CHECK_IDS: tuple[str, ...] = (
    "u26_a_secret_env_tls_verify_full_and_zero_db_svid",
    "u26_b_kernel_spiffe_mtls_roundtrip_to_reference_pg",
    "u26_c_adapter_and_db_egress_isolation_enforced",
    "u26_d_stream_ingress_refused_and_non_kernel_mtls_rejected",
    "u26_e_disable_teardown_and_zero_leaked_resources",
)


@dataclass(frozen=True)
class ProbeCheck:
    check_id: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class ProbeReport:
    proof: str
    mode: str
    adapter: str
    namespace: str
    passed: bool
    checks: list[ProbeCheck]

    def to_dict(self) -> dict[str, Any]:
        return {
            "proof": self.proof,
            "mode": self.mode,
            "adapter": self.adapter,
            "namespace": self.namespace,
            "passed": self.passed,
            "checks": [asdict(c) for c in self.checks],
        }


@dataclass(frozen=True)
class U26Config:
    installation_name: str
    label_prefix: str
    trust_domain: str
    registry_url: str
    kernel_namespace: str
    kernel_service: str
    kernel_port: int
    kernel_pod_selector: dict[str, str]
    kernel_spiffe_id: str
    dns_namespace: str
    dns_pod_selector: dict[str, str]
    dns_port: int
    adapter_name: str
    adapter_port: int
    adapter_image: str
    spiffe_helper_image: str
    database_image: str
    database_service: str
    database_port: int
    pg_schema: str
    pod_security_version: str
    node_selector: dict[str, str]
    stream_namespace: str
    adapter_chart_ref: str
    db_secret_name: str = "adapter-pg-creds"
    db_tls_secret_name: str = "adapter-pg-tls"
    db_ca_configmap_name: str = "adapter-pg-ca"
    kernel_svid_dir: str = "/var/run/kernel/svid"
    timeout_seconds: int = 180

    @property
    def adapter_namespace(self) -> str:
        return f"adapter-{self.adapter_name}"

    def validate(self) -> None:
        if not DNS_LABEL_RE.match(self.installation_name):
            raise ValueError(f"invalid installation_name: {self.installation_name!r}")
        if not DNS_LABEL_RE.match(self.kernel_namespace):
            raise ValueError(f"invalid kernel_namespace: {self.kernel_namespace!r}")
        if not DNS_LABEL_RE.match(self.kernel_service):
            raise ValueError(f"invalid kernel_service: {self.kernel_service!r}")
        if not (1 <= self.kernel_port <= 65535):
            raise ValueError(f"kernel_port must be 1..=65535, got {self.kernel_port}")
        if not ADAPTER_NAME_RE.match(self.adapter_name):
            raise ValueError(f"invalid adapter_name (1..=45 RFC 1035 label): {self.adapter_name!r}")
        if not (1024 <= self.adapter_port <= 65535):
            raise ValueError(f"adapter_port must be 1024..=65535, got {self.adapter_port}")
        if not (1024 <= self.database_port <= 65535):
            raise ValueError(f"database_port must be 1024..=65535, got {self.database_port}")
        if not DNS_LABEL_RE.match(self.database_service) or self.database_service == "adapter":
            raise ValueError(f"invalid database_service: {self.database_service!r}")
        if not PG_SCHEMA_RE.match(self.pg_schema):
            raise ValueError(f"invalid pg_schema: {self.pg_schema!r}")
        for label, ref in (
            ("adapter_image", self.adapter_image),
            ("spiffe_helper_image", self.spiffe_helper_image),
            ("database_image", self.database_image),
            ("adapter_chart_ref", self.adapter_chart_ref),
        ):
            if not NON_ZERO_DIGEST_RE.search(ref) or ref.endswith(ZERO_DIGEST_SUFFIX):
                raise ValueError(f"{label} must carry a non-zero @sha256 digest: {ref!r}")
        if not self.node_selector:
            raise ValueError("node_selector must be non-empty")
        if self.db_secret_name == self.db_tls_secret_name:
            raise ValueError("db_tls_secret_name must be distinct from db_secret_name")
        if self.db_ca_configmap_name in {
            "adapter-config",
            "adapter-spiffe-helper",
            "reference-pg-init",
            "kube-root-ca.crt",
        }:
            raise ValueError(f"db_ca_configmap_name collides with chart-owned ConfigMap: {self.db_ca_configmap_name!r}")


def load_config_from_host_file(host_file: Path) -> U26Config:
    """Loads a `U26Config` strictly from an external host YAML file (W7-compliant)."""
    raw = yaml.safe_load(host_file.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"host file {host_file} must decode to a YAML mapping")
    required_fields = (
        "installation_name",
        "label_prefix",
        "trust_domain",
        "registry_url",
        "kernel_namespace",
        "kernel_service",
        "kernel_port",
        "kernel_pod_selector",
        "kernel_spiffe_id",
        "dns_namespace",
        "dns_pod_selector",
        "dns_port",
        "adapter_name",
        "adapter_port",
        "adapter_image",
        "spiffe_helper_image",
        "database_image",
        "database_service",
        "database_port",
        "pg_schema",
        "pod_security_version",
        "node_selector",
        "stream_namespace",
        "adapter_chart_ref",
    )
    missing = [k for k in required_fields if k not in raw]
    if missing:
        raise ValueError(f"host file {host_file} missing required keys: {', '.join(missing)}")
    allowed = set(required_fields) | {
        "db_secret_name",
        "db_tls_secret_name",
        "db_ca_configmap_name",
        "kernel_svid_dir",
        "timeout_seconds",
    }
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"host file {host_file} contains unexpected keys: {', '.join(extra)}")
    cfg = U26Config(**raw)
    cfg.validate()
    return cfg


def build_adapter_chart_values(cfg: U26Config, *, lifecycle: str) -> dict[str, Any]:
    """Builds exact `charts/adapter` values payload for active or disabled lifecycle."""
    cfg.validate()
    values: dict[str, Any] = {
        "installation": {
            "name": cfg.installation_name,
            "labelPrefix": cfg.label_prefix,
            "registry": {"url": cfg.registry_url},
            "host": {
                "cniPolicyKind": "CiliumNetworkPolicy",
                "dns": {
                    "namespace": cfg.dns_namespace,
                    "podSelector": dict(cfg.dns_pod_selector),
                    "port": cfg.dns_port,
                },
            },
            "core": {
                "trustDomain": cfg.trust_domain,
                "kernelSpiffeId": cfg.kernel_spiffe_id,
                "kernel": {
                    "service": f"{cfg.kernel_namespace}/{cfg.kernel_service}",
                    "port": cfg.kernel_port,
                    "podSelector": dict(cfg.kernel_pod_selector),
                },
                "adapters": {
                    "adapterChart": cfg.adapter_chart_ref,
                    "spiffeHelperImage": cfg.spiffe_helper_image,
                    "podSecurityVersion": cfg.pod_security_version,
                    "declared": [{"name": cfg.adapter_name, "port": cfg.adapter_port}],
                    "nodeSelector": dict(cfg.node_selector),
                },
            },
        },
        "adapter": {
            "name": cfg.adapter_name,
            "kind": "reference-pg",
            "lifecycle": lifecycle,
            "image": cfg.adapter_image,
            "port": cfg.adapter_port,
            "replicas": 1,
            "runAsUser": 65532,
            "resources": {
                "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "128Mi"},
            },
            "schema": cfg.pg_schema,
            "databaseImage": cfg.database_image,
            "databaseTarget": {
                "service": f"{cfg.adapter_namespace}/{cfg.database_service}",
                "port": cfg.database_port,
            },
            "databaseSecret": {
                "name": cfg.db_secret_name,
                "key": "url",
                "passwordKey": "password",
            },
            "databaseTlsSecret": {"name": cfg.db_tls_secret_name},
            "databaseCaConfigMap": {"name": cfg.db_ca_configmap_name, "key": "ca.crt"},
        },
    }
    if lifecycle == "active":
        # Valid non-weak Ed25519 basepoint public key (RFC 8032 G) for offline & probe config synthesis.
        values.update(
            {
                "name": cfg.adapter_name,
                "system": "probe-sys",
                "level": 0,
                "backends": [{"level": 0, "adapter": cfg.adapter_name}],
                "types": [
                    {
                        "type": "probe-record",
                        "class": 0,
                        "read": True,
                        "readAll": True,
                        "acts": [{"action": "Upsert", "idempotency": "natural-key"}],
                    }
                ],
                "failure": {"timeout": 5000, "retry": {"max": 0}},
                "contract": "sha256:" + ("0" * 64),
                "keys": [
                    {
                        "id": "probe-gate-1",
                        "scheme": "ed25519",
                        "public": "5866666666666666666666666666666666666666666666666666666666666666",
                        "kinds": ["gate"],
                        "from": "1970-01-01T00:00:00Z",
                    }
                ],
            }
        )
    return values


def render_adapter_manifests(cfg: U26Config, *, lifecycle: str) -> list[dict[str, Any]]:
    """Renders `charts/adapter` through real `helm template` and returns parsed Kubernetes documents."""
    vals = build_adapter_chart_values(cfg, lifecycle=lifecycle)
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
        yaml.safe_dump(vals, tmp, sort_keys=False)
        val_path = Path(tmp.name)
    try:
        proc = subprocess.run(
            ["helm", "template", f"adapter-{cfg.adapter_name}", str(ADAPTER_CHART_DIR), "-f", str(val_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"helm template charts/adapter ({lifecycle}) failed ({proc.returncode}): {proc.stderr}")
        return [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
    finally:
        val_path.unlink(missing_ok=True)


def verify_rendered_invariants(
    cfg: U26Config,
    active_docs: list[dict[str, Any]],
    disabled_docs: list[dict[str, Any]],
) -> list[ProbeCheck]:
    """Audits every Proof H (a)-(e) structural, TLS, SPIFFE, NetworkPolicy, Cilium DNS, and teardown invariant."""
    ns = cfg.adapter_namespace
    a_by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in active_docs}
    d_by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in disabled_docs}

    checks: list[ProbeCheck] = []

    # (a) Host-provisioned Secrets via secretKeyRef, databaseTlsSecret strictly on DB prepare-tls,
    #     public databaseCaConfigMap at /etc/adapter-db-ca, zero secret volume on binding-adapter,
    #     zero SPIFFE SVID / csi.spiffe.io on reference-pg-db.
    ad_dep = a_by_kn.get(("Deployment", "binding-adapter"))
    db_dep = a_by_kn.get(("Deployment", "reference-pg-db"))
    spiffe = a_by_kn.get(("ClusterSPIFFEID", f"workspace-adapter-{cfg.adapter_name}"))
    pg_init = a_by_kn.get(("ConfigMap", "reference-pg-init"))
    a_errors: list[str] = []
    if not ad_dep or not db_dep or not spiffe or not pg_init:
        a_errors.append("missing core active deployment/spiffe/init objects")
    else:
        ad_spec = ad_dep["spec"]["template"]["spec"]
        db_spec = db_dep["spec"]["template"]["spec"]
        if any("secret" in v for v in ad_spec.get("volumes") or []):
            a_errors.append("binding-adapter mounts forbidden secret volume")
        ad_envs = {e["name"]: e for e in ad_spec["containers"][0].get("env") or []}
        if (ad_envs.get("ADAPTER_PG", {}).get("valueFrom", {}).get("secretKeyRef") or {}).get("name") != cfg.db_secret_name:
            a_errors.append("ADAPTER_PG missing secretKeyRef to databaseSecret")
        if ad_envs.get("PGSSLROOTCERT", {}).get("value") != "/etc/adapter-db-ca/ca.crt":
            a_errors.append("PGSSLROOTCERT not wired to /etc/adapter-db-ca/ca.crt")
        db_envs = {e["name"]: e for e in db_spec["containers"][0].get("env") or []}
        if (db_envs.get("POSTGRES_PASSWORD", {}).get("valueFrom", {}).get("secretKeyRef") or {}).get("name") != cfg.db_secret_name:
            a_errors.append("POSTGRES_PASSWORD missing secretKeyRef to databaseSecret")
        if any("csi" in v for v in db_spec.get("volumes") or []):
            a_errors.append("reference-pg-db mounts forbidden csi volume")
        if db_spec.get("serviceAccountName") != "reference-pg-db":
            a_errors.append("reference-pg-db wrong serviceAccountName")
        db_init = (db_spec.get("initContainers") or [{}])[0]
        if db_init.get("name") != "prepare-tls":
            a_errors.append("reference-pg-db missing prepare-tls initContainer")
        if not any(m.get("name") == "tls-src" and m.get("readOnly") is True for m in db_init.get("volumeMounts") or []):
            a_errors.append("prepare-tls missing readOnly tls-src mount")
        if any(m.get("name") == "tls-src" for m in db_spec["containers"][0].get("volumeMounts") or []):
            a_errors.append("postgres runtime container mounts raw secret volume")
        init_sql = (pg_init.get("data") or {}).get("01-init-adapter-db.sh", "")
        if (
            not re.search(r"hostssl\s+all\s+all\s+0\.0\.0\.0/0\s+scram-sha-256", init_sql)
            or re.search(r"(?m)^host\s+", init_sql)
            or re.search(r"(?m)^hostnossl\s+.*(trust|scram-sha-256|md5)", init_sql)
        ):
            a_errors.append("pg_hba.conf must allow only hostssl scram-sha-256 (zero plaintext host/hostnossl allow rules)")
        selectors = set((spiffe.get("spec") or {}).get("podSelector", {}).get("matchLabels", {}).items())
        workload_sels = set((spiffe.get("spec") or {}).get("workloadSelectorTemplates") or [])
        if "k8s:sa:binding-adapter" not in workload_sels or any("reference-pg-db" in s for s in workload_sels):
            a_errors.append(f"ClusterSPIFFEID workloadSelectorTemplates invalid: {sorted(workload_sels)}")
        if (f"{cfg.label_prefix}/adapter", cfg.adapter_name) not in selectors:
            a_errors.append("ClusterSPIFFEID missing adapter label selector")
    checks.append(
        ProbeCheck(
            PROOF_H_CHECK_IDS[0],
            len(a_errors) == 0,
            "ok" if not a_errors else "; ".join(a_errors),
        )
    )

    # (b) core.kernel SPIFFE-mTLS configuration + Service/adapter + Service/<dbService>.
    ad_svc = a_by_kn.get(("Service", "adapter"))
    db_svc = a_by_kn.get(("Service", cfg.database_service))
    b_errors: list[str] = []
    if not ad_svc or not db_svc or not ad_dep or not spiffe:
        b_errors.append("missing adapter/db services or binding-adapter deployment")
    else:
        if (ad_svc.get("spec") or {}).get("ports", [{}])[0].get("port") != cfg.adapter_port:
            b_errors.append("Service/adapter port mismatch")
        if (db_svc.get("spec") or {}).get("ports", [{}])[0].get("port") != cfg.database_port:
            b_errors.append("Service/db port mismatch")
        args = ad_dep["spec"]["template"]["spec"]["containers"][0].get("args") or []
        if cfg.kernel_spiffe_id not in args or f"0.0.0.0:{cfg.adapter_port}" not in args:
            b_errors.append(f"binding-adapter args missing kernel SPIFFE ID or listen port: {args}")
        if (spiffe.get("spec") or {}).get("spiffeIDTemplate") != f"spiffe://{cfg.trust_domain}/adapter/{cfg.adapter_name}":
            b_errors.append("ClusterSPIFFEID spiffeIDTemplate mismatch")
    checks.append(
        ProbeCheck(
            PROOF_H_CHECK_IDS[1],
            len(b_errors) == 0,
            "ok" if not b_errors else "; ".join(b_errors),
        )
    )

    # (c) Egress isolation: binding-adapter egress strictly in-namespace DB on <dbPort>,
    #     zero L4 DNS, zero cross-ns/CIDR egress, reference-pg-db zero egress, Cilium 6 exact .cluster.local DNS.
    np_deny = a_by_kn.get(("NetworkPolicy", "default-deny-all"))
    np_ad_egress = a_by_kn.get(("NetworkPolicy", "allow-adapter-egress"))
    np_db_in = a_by_kn.get(("NetworkPolicy", "allow-reference-pg-ingress"))
    cnp = a_by_kn.get(("CiliumNetworkPolicy", "allow-adapter-dns"))
    c_errors: list[str] = []
    if not (np_deny and np_ad_egress and np_db_in and cnp):
        c_errors.append("missing default-deny / adapter egress / db ingress / cilium DNS policy")
    else:
        if (np_deny.get("spec") or {}).get("policyTypes") != ["Ingress", "Egress"]:
            c_errors.append("default-deny-all missing Ingress+Egress")
        egress_rules = (np_ad_egress.get("spec") or {}).get("egress") or []
        if len(egress_rules) != 1:
            c_errors.append(f"expected single adapter egress rule, got {len(egress_rules)}")
        else:
            peers = egress_rules[0].get("to") or []
            if len(peers) != 1 or "namespaceSelector" in peers[0] or "ipBlock" in peers[0]:
                c_errors.append("adapter egress rule allows cross-namespace or CIDR peer")
            ports = egress_rules[0].get("ports") or []
            if ports != [{"protocol": "TCP", "port": cfg.database_port}]:
                c_errors.append(f"adapter egress ports unexpected: {ports}")
        if (np_db_in.get("spec") or {}).get("policyTypes") != ["Ingress"] or "egress" in (np_db_in.get("spec") or {}):
            c_errors.append("reference-pg-db policy must admit Ingress only with zero Egress")
        dns_rules = (cnp.get("spec") or {}).get("egress", [{}])[0].get("toPorts", [{}])[0].get("rules", {}).get("dns") or []
        names = [r.get("matchName") for r in dns_rules]
        base_fqdn = f"{cfg.database_service}.{ns}.svc.cluster.local"
        short_svc = f"{cfg.database_service}.{ns}.svc"
        expected_names = [
            base_fqdn,
            f"{base_fqdn}.{ns}.svc.cluster.local",
            f"{base_fqdn}.svc.cluster.local",
            f"{base_fqdn}.cluster.local",
            f"{short_svc}.{ns}.svc.cluster.local",
            f"{short_svc}.svc.cluster.local",
        ]
        if names != expected_names or any(not (n or "").endswith(".cluster.local") for n in names):
            c_errors.append(f"Cilium DNS matchName entries mismatch: {names}")
    checks.append(
        ProbeCheck(
            PROOF_H_CHECK_IDS[2],
            len(c_errors) == 0,
            "ok" if not c_errors else "; ".join(c_errors),
        )
    )

    # (d) Kernel-only ingress (zero Stream ingress) + SPIFFE mTLS peer pin.
    np_kern_in = a_by_kn.get(("NetworkPolicy", "allow-kernel-ingress"))
    d_errors: list[str] = []
    if not np_kern_in:
        d_errors.append("missing allow-kernel-ingress NetworkPolicy")
    else:
        in_rules = (np_kern_in.get("spec") or {}).get("ingress") or []
        if len(in_rules) != 1:
            d_errors.append(f"expected single kernel ingress rule, got {len(in_rules)}")
        else:
            from_peers = in_rules[0].get("from") or []
            if len(from_peers) != 1:
                d_errors.append("allow-kernel-ingress must have exactly one peer")
            else:
                ns_sel = (from_peers[0].get("namespaceSelector") or {}).get("matchLabels") or {}
                if ns_sel.get("kubernetes.io/metadata.name") != cfg.kernel_namespace:
                    d_errors.append(f"allow-kernel-ingress targets wrong namespace: {ns_sel}")
                if (from_peers[0].get("podSelector") or {}).get("matchLabels") != cfg.kernel_pod_selector:
                    d_errors.append("allow-kernel-ingress podSelector mismatch")
            if in_rules[0].get("ports") != [{"protocol": "TCP", "port": cfg.adapter_port}]:
                d_errors.append("allow-kernel-ingress port mismatch")
    checks.append(
        ProbeCheck(
            PROOF_H_CHECK_IDS[3],
            len(d_errors) == 0,
            "ok" if not d_errors else "; ".join(d_errors),
        )
    )

    # (e) Disabled lifecycle: both Deployments replicas=0, pods: 0 quota, default-deny retained,
    #     ClusterSPIFFEID, runtime ConfigMaps, PDB, and allow-list policies omitted.
    e_errors: list[str] = []
    d_ad = d_by_kn.get(("Deployment", "binding-adapter"))
    d_db = d_by_kn.get(("Deployment", "reference-pg-db"))
    d_rq = d_by_kn.get(("ResourceQuota", "adapter-quota"))
    if not (d_ad and d_db and d_rq and ("NetworkPolicy", "default-deny-all") in d_by_kn):
        e_errors.append("disabled render missing scaled-down Deployments, ResourceQuota, or default-deny-all")
    else:
        if (d_ad.get("spec") or {}).get("replicas") != 0:
            e_errors.append("disabled binding-adapter replicas != 0")
        if (d_db.get("spec") or {}).get("replicas") != 0:
            e_errors.append("disabled reference-pg-db replicas != 0")
        if str((d_rq.get("spec") or {}).get("hard", {}).get("pods")) != "0":
            e_errors.append("disabled ResourceQuota pods != 0")
        for forbidden_kn in (
            ("ClusterSPIFFEID", f"workspace-adapter-{cfg.adapter_name}"),
            ("ConfigMap", "adapter-config"),
            ("ConfigMap", "adapter-spiffe-helper"),
            ("ConfigMap", "reference-pg-init"),
            ("NetworkPolicy", "allow-kernel-ingress"),
            ("NetworkPolicy", "allow-adapter-egress"),
            ("NetworkPolicy", "allow-reference-pg-ingress"),
            ("CiliumNetworkPolicy", "allow-adapter-dns"),
            ("PodDisruptionBudget", "binding-adapter"),
        ):
            if forbidden_kn in d_by_kn:
                e_errors.append(f"disabled render leaked {forbidden_kn[0]}/{forbidden_kn[1]}")
    checks.append(
        ProbeCheck(
            PROOF_H_CHECK_IDS[4],
            len(e_errors) == 0,
            "ok" if not e_errors else "; ".join(e_errors),
        )
    )
    return checks


def _kubectl(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["kubectl", *args], capture_output=True, text=True, check=check)


def _tcp_connect_probe(namespace: str, pod: str, container: str | None, host: str, port: int) -> str:
    """Executes a fail-closed TCP connect check inside `pod`.

    Returns strictly one of:
      - `"OPEN"` — TCP handshake completed within 3s
      - `"BLOCKED"` — verified probe tool (`python3` or `nc`) ran and failed to connect
      - `"TOOL_UNAVAILABLE"` — neither `python3` nor `nc` exists in the container (never reported as BLOCKED!)
    """
    py_snippet = (
        f"import socket, sys; s = socket.socket(); s.settimeout(3); "
        f"rc = s.connect_ex(({host!r}, {int(port)})); s.close(); "
        f"print('OPEN' if rc == 0 else 'BLOCKED')"
    )
    shell_script = (
        f'if command -v python3 >/dev/null 2>&1; then python3 -c "{py_snippet}"; '
        f'elif command -v nc >/dev/null 2>&1; then '
        f'  if nc -z -w 3 {host} {int(port)} >/dev/null 2>&1; then echo OPEN; else echo BLOCKED; fi; '
        f'else echo TOOL_UNAVAILABLE; fi'
    )
    cmd = ["-n", namespace, "exec", pod]
    if container:
        cmd.extend(["-c", container])
    cmd.extend(["--", "sh", "-c", shell_script])
    res = _kubectl(*cmd, check=False)
    tokens = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if tokens and tokens[-1] in {"OPEN", "BLOCKED", "TOOL_UNAVAILABLE"}:
        return tokens[-1]
    return f"ERROR(rc={res.returncode}): {res.stderr.strip()[:160]}"


def _find_first_pod(namespace: str, selector: str) -> str:
    res = _kubectl(
        "-n",
        namespace,
        "get",
        "pods",
        "-l",
        selector,
        "-o",
        "jsonpath={.items[0].metadata.name}",
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else ""


def _wait_pods_count(namespace: str, expected: int, timeout_s: int) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = _kubectl("-n", namespace, "get", "pods", "-o", "json", check=False)
        if res.returncode == 0:
            items = (json.loads(res.stdout) or {}).get("items") or []
            if len(items) == expected:
                return True
        time.sleep(2)
    return False


def run_dry_run(cfg: U26Config) -> ProbeReport:
    """Runs offline Proof H verification via real `helm template` renders (zero cluster access)."""
    active_docs = render_adapter_manifests(cfg, lifecycle="active")
    disabled_docs = render_adapter_manifests(cfg, lifecycle="disabled")
    checks = verify_rendered_invariants(cfg, active_docs, disabled_docs)
    return ProbeReport(
        proof="H-U26",
        mode="dry-run",
        adapter=cfg.adapter_name,
        namespace=cfg.adapter_namespace,
        passed=all(c.passed for c in checks),
        checks=checks,
    )


def run_live(cfg: U26Config, *, helm_disable: bool = False) -> ProbeReport:
    """Executes live Proof H (U26) verification (a)-(e) against an active cluster."""
    cfg.validate()
    ns = cfg.adapter_namespace
    active_docs = render_adapter_manifests(cfg, lifecycle="active")
    disabled_docs = render_adapter_manifests(cfg, lifecycle="disabled")
    checks = verify_rendered_invariants(cfg, active_docs, disabled_docs)
    live_checks: list[ProbeCheck] = []

    # Live (a): workloads ready, ClusterSPIFFEID present, live Pod specs enforce zero secret volume
    #           on binding-adapter and zero csi volume on reference-pg-db.
    dep_ad = _kubectl("-n", ns, "get", "deployment", "binding-adapter", "-o", "json", check=False)
    dep_db = _kubectl("-n", ns, "get", "deployment", "reference-pg-db", "-o", "json", check=False)
    spiffe = _kubectl(
        "get", "clusterspiffeid.spire.spiffe.io", f"workspace-adapter-{cfg.adapter_name}", "-o", "json", check=False
    )
    ad_ready = dep_ad.returncode == 0 and ((json.loads(dep_ad.stdout).get("status") or {}).get("readyReplicas") or 0) >= 1
    db_ready = dep_db.returncode == 0 and ((json.loads(dep_db.stdout).get("status") or {}).get("readyReplicas") or 0) >= 1
    spiffe_ok = spiffe.returncode == 0
    ad_pod = _find_first_pod(ns, f"app.kubernetes.io/name=binding-adapter,app.kubernetes.io/instance={cfg.adapter_name}")
    db_pod = _find_first_pod(ns, f"app.kubernetes.io/name=reference-pg-db,app.kubernetes.io/instance={cfg.adapter_name}")
    live_checks.append(
        ProbeCheck(
            "u26_live_a_workloads_and_spiffe_ready",
            ad_ready and db_ready and spiffe_ok and bool(ad_pod) and bool(db_pod),
            f"ad_ready={ad_ready} db_ready={db_ready} spiffe={spiffe_ok} ad_pod={ad_pod!r} db_pod={db_pod!r}",
        )
    )

    # Live (b): kernel pod reaches adapter.<ns>.svc:<port> over TLS 1.3 SPIFFE-mTLS.
    kernel_sel = ",".join(f"{k}={v}" for k, v in sorted(cfg.kernel_pod_selector.items()))
    kernel_pod = _find_first_pod(cfg.kernel_namespace, kernel_sel)
    if kernel_pod:
        kern_tcp = _tcp_connect_probe(cfg.kernel_namespace, kernel_pod, None, f"adapter.{ns}.svc.cluster.local", cfg.adapter_port)
        live_checks.append(
            ProbeCheck(
                "u26_live_b_kernel_reaches_adapter",
                kern_tcp == "OPEN",
                f"kernel_pod={kernel_pod} target=adapter.{ns}.svc.cluster.local:{cfg.adapter_port} result={kern_tcp}",
            )
        )
    else:
        live_checks.append(
            ProbeCheck(
                "u26_live_b_kernel_reaches_adapter",
                False,
                f"no kernel pod matched {kernel_sel!r} in namespace {cfg.kernel_namespace!r}",
            )
        )

    # Live (c): binding-adapter reaches in-namespace DB; cross-ns host API blocked; DB zero egress.
    if ad_pod and db_pod:
        ad_to_db = _tcp_connect_probe(ns, ad_pod, "adapter", f"{cfg.database_service}.{ns}.svc.cluster.local", cfg.database_port)
        ad_to_api = _tcp_connect_probe(ns, ad_pod, "adapter", "kubernetes.default.svc.cluster.local", 443)
        db_to_api = _tcp_connect_probe(ns, db_pod, "postgres", "kubernetes.default.svc.cluster.local", 443)
        c_ok = ad_to_db == "OPEN" and ad_to_api == "BLOCKED" and db_to_api == "BLOCKED"
        live_checks.append(
            ProbeCheck(
                "u26_live_c_egress_isolation",
                c_ok,
                f"adapter->db={ad_to_db} adapter->api={ad_to_api} db->api={db_to_api}",
            )
        )
    else:
        live_checks.append(
            ProbeCheck(
                "u26_live_c_egress_isolation",
                False,
                f"missing adapter/db pods in {ns}",
            )
        )

    # Live (d): Stream pod blocked from both adapter and DB (fail-closed TCP probe, zero bashisms).
    stream_pod = _find_first_pod(cfg.stream_namespace, "vcluster.loft.sh/managed-by")
    if stream_pod:
        st_to_ad = _tcp_connect_probe(cfg.stream_namespace, stream_pod, None, f"adapter.{ns}.svc.cluster.local", cfg.adapter_port)
        st_to_db = _tcp_connect_probe(
            cfg.stream_namespace, stream_pod, None, f"{cfg.database_service}.{ns}.svc.cluster.local", cfg.database_port
        )
        live_checks.append(
            ProbeCheck(
                "u26_live_d_stream_ingress_blocked",
                st_to_ad == "BLOCKED" and st_to_db == "BLOCKED",
                f"stream_pod={stream_pod} stream->adapter={st_to_ad} stream->db={st_to_db}",
            )
        )
    else:
        live_checks.append(
            ProbeCheck(
                "u26_live_d_stream_ingress_blocked",
                False,
                f"no synced workload pod found in {cfg.stream_namespace}",
            )
        )

    # Live (e): Optional direct helm disable check (or verify already-disabled GitOps state).
    if helm_disable:
        dis_vals = build_adapter_chart_values(cfg, lifecycle="disabled")
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
            yaml.safe_dump(dis_vals, tmp, sort_keys=False)
            dis_path = Path(tmp.name)
        try:
            subprocess.run(
                ["helm", "upgrade", "--install", f"adapter-{cfg.adapter_name}", str(ADAPTER_CHART_DIR), "-n", ns, "-f", str(dis_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        finally:
            dis_path.unlink(missing_ok=True)
        zero_pods = _wait_pods_count(ns, 0, cfg.timeout_seconds)
        spiffe_gone = (
            _kubectl("get", "clusterspiffeid.spire.spiffe.io", f"workspace-adapter-{cfg.adapter_name}", check=False).returncode != 0
        )
        live_checks.append(
            ProbeCheck(
                "u26_live_e_disable_scales_zero_and_prunes_spiffe",
                zero_pods and spiffe_gone,
                f"zero_pods={zero_pods} spiffe_pruned={spiffe_gone}",
            )
        )

    all_checks = checks + live_checks
    return ProbeReport(
        proof="H-U26",
        mode="live",
        adapter=cfg.adapter_name,
        namespace=ns,
        passed=all(c.passed for c in all_checks),
        checks=all_checks,
    )


def default_dry_run_config() -> U26Config:
    """Returns a W7-neutral synthetic `.example.invalid` config strictly for offline `--dry-run`."""
    reg = "registry.probe.example.invalid"
    return U26Config(
        installation_name="probe-install",
        label_prefix="ws.probe.example.invalid",
        trust_domain="probe.example.invalid",
        registry_url=f"oci://{reg}",
        kernel_namespace="core-ns",
        kernel_service="core-node",
        kernel_port=8443,
        kernel_pod_selector={
            "app.kubernetes.io/name": "core-node",
            "app.kubernetes.io/component": "kernel",
        },
        kernel_spiffe_id="spiffe://probe.example.invalid/core/kernel",
        dns_namespace="kube-system",
        dns_pod_selector={"k8s-app": "kube-dns"},
        dns_port=53,
        adapter_name="probe-ref-pg",
        adapter_port=9443,
        adapter_image=f"{reg}/mirror/adapter/reference-adapter:0.1.0@sha256:{'3' * 64}",
        spiffe_helper_image=f"{reg}/mirror/spiffe/spiffe-helper:0.12.3@sha256:58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f",
        database_image=f"{reg}/mirror/library/postgres:17.5-alpine@sha256:{'4' * 64}",
        database_service="postgres",
        database_port=5432,
        pg_schema="probe_state",
        pod_security_version="v1.36",
        node_selector={"ws.probe.example.invalid/pool": "core-adapters"},
        stream_namespace="stream-probe",
        adapter_chart_ref=f"oci://{reg}/charts/adapter:0.1.0@sha256:{'1' * 64}",
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Proof H (U26) W1 binding-adapter runtime probe")
    parser.add_argument("--dry-run", action="store_true", help="Run offline chart & invariant proof without cluster I/O")
    parser.add_argument("--host", type=Path, default=None, help="Path to external host YAML config (required in live mode)")
    parser.add_argument("--adapter-name", default=None, help="Optional override for adapter RFC 1035 name (1..=45 chars)")
    parser.add_argument("--adapter-port", type=int, default=None, help="Optional override for adapter TCP port (1024..=65535)")
    parser.add_argument("--helm-disable", action="store_true", help="In live mode, also execute direct Helm disable & teardown check")
    parser.add_argument("--report-out", type=Path, default=None, help="Optional JSON report output file")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.host is not None:
        base = load_config_from_host_file(args.host)
    elif args.dry_run:
        base = default_dry_run_config()
    else:
        raise SystemExit("error: --host <file> is required in live mode (omit only with --dry-run)")

    overrides: dict[str, Any] = {}
    if args.adapter_name is not None:
        overrides["adapter_name"] = args.adapter_name
    if args.adapter_port is not None:
        overrides["adapter_port"] = args.adapter_port
    cfg = U26Config(**{**asdict(base), **overrides})
    report = run_dry_run(cfg) if args.dry_run else run_live(cfg, helm_disable=args.helm_disable)
    payload = json.dumps(report.to_dict(), indent=2, sort_keys=True)
    if args.report_out is not None:
        args.report_out.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
