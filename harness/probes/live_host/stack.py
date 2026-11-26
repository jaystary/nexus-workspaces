# Feature: WS8a, WS8b, WS8c
"""The probe's own installation on the host of a host file: a registry the host's kubelet pulls from,
the PostgreSQL of `deploy/throwaway-host` rendered into the probe's namespace with its own credentials
and CA, the key service and the kernel by its chart, the controller, and one vCluster Stream; in the
base's Forgejo an admin, users, an organisation and a repository of its own. `Stack.down` removes all
of it again."""

from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence

import yaml

from harness.preflight import _load_deps_pins
from harness.probes.e2e_kernel.forgejo import RealForgejo
from harness.probes.e2e_kernel.kernel_client import NativeKernelStack, build_native_kernel_node_input
from harness.probes.e2e_kernel.pki import EphemeralE2ePki
from harness.probes.e2e_kernel.runner import _apply_boundary_coredns_service_for_sandbox
from harness.probes.e2e_kernel.sandbox import (
    LiveVClusterHandle,
    build_synthetic_installation_doc,
    build_synthetic_stream_doc,
    render_vcluster_and_boundary_charts,
)
from harness.probes.early.probes import load_ring_defaults

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_CHART = REPO_ROOT / "deploy" / "throwaway-host"
KERNEL_PIN = REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json"
# The repository's OCI Distribution push of an OCI archive, which keeps the archive's index digest.
OCI_PUSH = REPO_ROOT / "deploy" / "throwaway-host" / "scripts" / "oci-push.py"
DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
PREFIX = re.compile(r"[a-z0-9][-a-z0-9]*-")
FORGEJO_KEYS = ("namespace", "service", "port", "targetPort", "podLabel", "pod", "container", "caConfigMap")
# Where the kernel chart mounts the SVID of the node (kernel/deploy/templates/_input.tpl).
KERNEL_SVID_DIR = "/var/run/nexus/svid"
USAGE_KINDS = {
    "cpu": {"name": "host_cpu", "unit": "mcpu-s"},
    "memory": {"name": "host_mem", "unit": "mib-s"},
    "storage": {"name": "host_storage", "unit": "gib-h"},
    "ownNode": {"name": "host_own_node", "unit": "node-s"},
}


@dataclass(frozen=True)
class Host:
    """The host file: the probe's names and the base services it uses."""

    namespace: str
    # Of every object the probe makes outside its namespace: in Forgejo, and cluster-scoped.
    prefix: str
    stream: str
    installation: str
    factory: str
    label_prefix: str
    trust_domain: str
    issuer: str
    registry_node_port: int
    storage_class: str
    metrics_query_url: str
    prometheus: Mapping[str, Any]
    forgejo: Mapping[str, Any]

    @property
    def stream_namespace(self) -> str:
        return f"stream-{self.stream}"

    @classmethod
    def load(cls, path: Path) -> Host:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        host = cls(
            namespace=str(doc["namespace"]),
            prefix=str(doc["prefix"]),
            stream=str(doc["stream"]),
            installation=str(doc["installation"]),
            factory=str(doc["factory"]),
            label_prefix=str(doc["labelPrefix"]),
            trust_domain=str(doc["trustDomain"]),
            issuer=str(doc["issuer"]),
            registry_node_port=int(doc["registryNodePort"]),
            storage_class=str(doc["storageClass"]),
            metrics_query_url=str(doc["metricsQueryUrl"]),
            prometheus=dict(doc["prometheus"]),
            forgejo=dict(doc["forgejo"]),
        )
        # The prefix is what keeps the probe's names apart from everyone else's; an empty one would match all.
        if not PREFIX.fullmatch(host.prefix):
            raise ValueError(f"host file: prefix {host.prefix!r} is not a DNS label start ending in '-'")
        missing = [k for k in FORGEJO_KEYS if k not in host.forgejo]
        if missing:
            raise ValueError(f"host file: forgejo lacks {missing}")
        for value in (host.namespace, host.stream, host.installation, host.factory, host.stream_namespace):
            if not DNS_LABEL.fullmatch(value):
                raise ValueError(f"host file: {value!r} is not a DNS label")
            if not value.startswith(host.prefix) and value != host.stream_namespace:
                raise ValueError(f"host file: {value!r} does not start with the prefix {host.prefix!r}")
        # The probe deletes its namespaces at the end; never one of the system or of the base it uses.
        base = {"default", str(host.forgejo["namespace"]), str(host.prometheus["namespace"])}
        for ns in (host.namespace, host.stream_namespace):
            if ns in base or ns.startswith("kube-"):
                raise ValueError(f"host file: {ns!r} is a system or base namespace")
        return host

    @property
    def forge_host(self) -> str:
        return f"{self.forgejo['service']}.{self.forgejo['namespace']}.svc.cluster.local"

    @property
    def forge_endpoint(self) -> str:
        return f"{self.forge_host}:{int(self.forgejo['port'])}"


def _run(args: Sequence[str], *, stdin: str | bytes | None = None, env: Mapping[str, str] | None = None, timeout: int = 300) -> str:
    data = stdin.encode() if isinstance(stdin, str) else stdin
    res = subprocess.run(list(args), input=data, capture_output=True, env=env, timeout=timeout, check=False)
    if res.returncode != 0:
        # The classic builder opens stderr with a deprecation notice of three lines.
        notice = ("DEPRECATED: The legacy builder", "BuildKit is currently disabled", "environment-variable.")
        err = "\n".join(ln for ln in res.stderr.decode(errors="replace").splitlines() if ln.strip() and not ln.strip().startswith(notice))
        raise RuntimeError(f"`{' '.join(args[:3])}` failed rc={res.returncode}: {err[-600:]}")
    return res.stdout.decode(errors="replace")


def kubectl(*args: str, stdin: str | None = None, timeout: int = 600) -> str:
    return _run(["kubectl", *args], stdin=stdin, timeout=timeout)


def apply(docs: Sequence[Mapping[str, Any]]) -> None:
    kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all([dict(d) for d in docs], sort_keys=False))


def _meta(name: str, ns: str, **labels: str) -> dict[str, Any]:
    return {"name": name, "namespace": ns, "labels": {"app.kubernetes.io/part-of": ns, **labels}}


def create_secret(ns: str, name: str, data: Mapping[str, str | bytes], kind: str = "Opaque") -> None:
    """Creates a Secret from data held in memory: through stdin only, and with `create` (no copy in a
    last-applied annotation)."""
    doc = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": _meta(name, ns),
        "type": kind,
        "data": {k: base64.b64encode(v if isinstance(v, bytes) else v.encode()).decode() for k, v in data.items()},
    }
    kubectl("create", "-f", "-", stdin=json.dumps(doc))


def configmap(ns: str, name: str, data: Mapping[str, str]) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": _meta(name, ns), "data": dict(data)}


def restricted(uid: int = 65532) -> dict[str, Any]:
    return {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "runAsNonRoot": True,
        "runAsUser": uid,
        "runAsGroup": uid,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def deployment(ns: str, name: str, pod_spec: Mapping[str, Any], *, labels: Mapping[str, str] | None = None) -> dict[str, Any]:
    sel = {"app.kubernetes.io/name": name}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": _meta(name, ns, **sel),
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": sel},
            "template": {"metadata": {"labels": {**sel, **(labels or {})}}, "spec": dict(pod_spec)},
        },
    }


def service(ns: str, name: str, ports: Mapping[str, int], *, node_port: int = 0) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "selector": {"app.kubernetes.io/name": name},
        "ports": [{"name": n, "port": p, "targetPort": p, "protocol": "TCP"} for n, p in ports.items()],
    }
    if node_port:
        spec["type"] = "NodePort"
        spec["ports"][0]["nodePort"] = node_port
    return {"apiVersion": "v1", "kind": "Service", "metadata": _meta(name, ns), "spec": spec}


class Forward:
    """`kubectl port-forward` of `target` in `ns` to a free port on 127.0.0.1."""

    def __init__(self, ns: str, target: str, port: int) -> None:
        self.proc = subprocess.Popen(
            ["kubectl", "port-forward", "-n", ns, target, f":{port}", "--address", "127.0.0.1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        match = re.search(r"127\.0\.0\.1:(\d+) ->", line)
        if not match:
            self.close()
            raise RuntimeError(f"port-forward {ns}/{target} did not start: {line.strip()}")
        self.port = int(match.group(1))
        # kubectl writes a line per connection; a full pipe would stall it.
        threading.Thread(target=self.proc.stdout.read, daemon=True).start()

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def _deps_ref(name: str) -> str:
    return f"{name}:{_load_deps_pins()[('image', name)]}"


def server_tls(names: Sequence[str]) -> tuple[bytes, bytes, bytes]:
    """A throwaway ECDSA CA and server pair (CA, certificate, key, PEM) for PostgreSQL and the registry:
    SCRAM channel binding (`tls-server-end-point`, which PostgreSQL's clients ask for) hashes the
    certificate with the hash of its signature, and an Ed25519 signature has none, so the probe's
    Ed25519 CA cannot sign it."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "live-host CA")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])).issuer_name(ca_name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    key_pem = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return ca.public_bytes(pem), leaf.public_bytes(pem), key_pem


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _docker(*args: str, stdin: bytes | None = None, timeout: int = 3600) -> str:
    # The build server has no buildx; the classic builder reads the same Containerfiles.
    return _run(["docker", *args], stdin=stdin, env=dict(os.environ, DOCKER_BUILDKIT="0"), timeout=timeout)


def _push(tag: str) -> str:
    out = _docker("push", tag)
    match = re.search(r"digest: (sha256:[0-9a-f]{64})", out)
    if not match:
        raise RuntimeError(f"docker push {tag} printed no digest")
    return match.group(1)


def _controller_context(dest: Path) -> Path:
    """`controller/` as `Containerfile.dockerignore` admits it (the classic builder does not read that file)."""
    root = REPO_ROOT / "controller"
    dest.mkdir()
    shutil.copy2(root / "Containerfile", dest / "Containerfile")
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(root / name, dest / name)
    shutil.copytree(root / "crates", dest / "crates", ignore=shutil.ignore_patterns("target"))
    return dest


def kernel_node_input(
    host: Host, pki: EphemeralE2ePki, *, repo_slug: str, node_public_hex: str, plants: frozenset[str] = frozenset()
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The kernel's node input and Cell key list for the probe's installation, by the harness's builder of the pin."""
    node_input, key_list = build_native_kernel_node_input(
        factory=host.factory,
        trust_domain=host.trust_domain,
        kernel_svid=pki.kernel_svid_id,
        controller_svid=pki.controller_svid_id,
        gateway_svid=pki.gateway_svid_id,
        stream_svid_pattern=f"spiffe://{host.trust_domain}/stream/{{stream}}",
        spiffe_bundle_path=f"{KERNEL_SVID_DIR}/svid_bundle.pem",
        kernel_cert_path=f"{KERNEL_SVID_DIR}/svid.pem",
        kernel_key_path=f"{KERNEL_SVID_DIR}/svid_key.pem",
        svid_dir_path=KERNEL_SVID_DIR,
        forge_repo_slug=repo_slug,
        forge_endpoint=host.forge_endpoint,
        edge_issuer=pki.oidc_issuer,
        edge_audience=pki.oidc_audience,
        edge_keys=pki.edge_keys_doc,
        key_service_endpoint=f"signer.{host.namespace}.svc.cluster.local:8080",
        node_public_hex=node_public_hex,
    )
    # The base's Forgejo: the name its certificate carries, and its roots where the chart mounts them.
    node_input["forge"].update(name=host.forge_host, bundle="/etc/nexus/forge/ca.pem")
    if "row-quiesce" in plants:
        # Planted: the controller's `stream-quiesce` row is gone from the node input.
        node_input["calls"] = [c for c in node_input["calls"] if c["call"] != "stream-quiesce"]
    return node_input, key_list


class Stack:
    """Brings the probe's installation up on the host and down again; every object carries its names."""

    def __init__(self, host: Host, work: Path, *, plants: frozenset[str] = frozenset()) -> None:
        self.host = host
        self.work = work
        self.plants = plants
        self.pin = json.loads(KERNEL_PIN.read_text(encoding="utf-8"))
        self.handover = Path(os.environ.get("KERNEL_HANDOVER_DIR") or Path(self.pin["binaries"]["handover_root"]) / self.pin["commit"])
        self.image_dir = Path(os.environ.get("KERNEL_IMAGE_DIR") or Path(self.pin["binaries"]["image_handover_root"]) / self.pin["commit"])
        ns, pre = host.namespace, host.prefix
        self.pg_names = [f"postgres.{ns}.svc.cluster.local", f"postgres.{ns}.svc", f"postgres.{ns}", "postgres"]
        self.repo_slug = f"{pre}org/declarations"
        self.users = (f"{pre}author", f"{pre}reviewer", f"{pre}controller", f"{pre}ci")
        # One admin per run: Forgejo keeps its last admin, which a later run then removes (`_forge_down`).
        self.forge_admin = f"{pre}forge-admin-{secrets.token_hex(3)}"
        self.pki = EphemeralE2ePki.generate(
            work,
            trust_domain=host.trust_domain,
            stream_name=host.stream,
            oidc_issuer=host.issuer,
            oidc_audience="nexus-kernel",
        )
        self.forwards: list[Forward] = []
        self.images: dict[str, str] = {}
        self.local_tags: list[str] = []
        self.forge: RealForgejo | None = None
        self.kernel: NativeKernelStack | None = None
        self.vc: LiveVClusterHandle | None = None
        self.hmac = secrets.token_hex(16)
        self.base_decl: dict[str, str] = {}
        # The board issue the probe's Stream names (`boardItem`), made on the forge in `_seed_forge`.
        self.board_item = 0
        self.node_input: dict[str, Any] = {}
        self.forge_token = ""
        self.forge_admin_kept = ""
        # What this run created, as (kind, name) in creation order: all `down` removes.
        self.made: list[tuple[str, str]] = []
        self.stream_created = 0.0
        self.task_started = 0.0
        self.inst_doc: dict[str, Any] = {}
        self.log: list[str] = []

    def _say(self, msg: str) -> None:
        self.log.append(msg)
        print(f"[live-host] {msg}", flush=True)

    def forward(self, ns: str, target: str, port: int) -> Forward:
        fwd = Forward(ns, target, port)
        self.forwards.append(fwd)
        return fwd

    # -- bring-up ---------------------------------------------------------------------------------

    def up_core(self) -> None:
        """The probe's namespace with registry, images, PostgreSQL, Forgejo, key service, kernel and controller."""
        ns = self.host.namespace
        found = leftovers(self.host)
        if found:
            raise RuntimeError(f"the host already holds the probe's names: {found}")
        kubectl("create", "namespace", ns)
        self.made.append(("namespace", ns))
        kubectl("label", "namespace", ns, f"app.kubernetes.io/part-of={ns}")
        self._say(f"namespace {ns} created")
        self._registry_and_images()
        self._postgres()
        self._kernel()
        self._seed_forge()
        self._controller()

    def _registry_and_images(self) -> None:
        h, ns = self.host, self.host.namespace
        registry = _deps_ref("docker.io/library/registry")
        # One storage, two listeners: plain HTTP for the kubelet (node port) and `docker push`, TLS for
        # oci-push.py, which speaks HTTPS only.
        reg_name = f"registry.{ns}.svc.cluster.local"
        reg_ca, reg_cert, reg_key = (b.decode() for b in server_tls([reg_name, f"registry.{ns}.svc", "registry"]))
        create_secret(ns, "registry-tls", {"tls.crt": reg_cert, "tls.key": reg_key}, kind="kubernetes.io/tls")
        (self.work / "registry-ca.pem").write_text(reg_ca, encoding="utf-8")
        data = {"name": "data", "mountPath": "/var/lib/registry"}
        apply(
            [
                deployment(ns, "registry", {
                    "automountServiceAccountToken": False,
                    "containers": [
                        {"name": "registry", "image": registry, "ports": [{"containerPort": 5000}], "volumeMounts": [data]},
                        {
                            "name": "registry-tls",
                            "image": registry,
                            "env": [
                                {"name": "REGISTRY_HTTP_ADDR", "value": ":5443"},
                                # The plain twin holds the image's debug port (5001) in the same pod.
                                {"name": "REGISTRY_HTTP_DEBUG_ADDR", "value": ":5002"},
                                {"name": "REGISTRY_HTTP_TLS_CERTIFICATE", "value": "/tls/tls.crt"},
                                {"name": "REGISTRY_HTTP_TLS_KEY", "value": "/tls/tls.key"},
                            ],
                            "ports": [{"containerPort": 5443}],
                            "volumeMounts": [data, {"name": "tls", "mountPath": "/tls", "readOnly": True}],
                        },
                    ],
                    "volumes": [{"name": "data", "emptyDir": {"sizeLimit": "4Gi"}}, {"name": "tls", "secret": {"secretName": "registry-tls"}}],
                }),
                service(ns, "registry", {"registry": 5000, "registry-tls": 5443}, node_port=h.registry_node_port),
            ]
        )
        kubectl("-n", ns, "rollout", "status", "deployment/registry", "--timeout=180s")
        push = self.forward(ns, "svc/registry", 5000)
        local = f"127.0.0.1:{push.port}/{ns}"
        pull = f"localhost:{h.registry_node_port}/{ns}"

        # The kernel image of the pin under the index digest the handover names (all its platforms).
        expected = self.pin["binaries"]["image_manifest_digest"]
        tls = self.forward(ns, "svc/registry", 5443)
        pushed = _run([
            sys.executable, str(OCI_PUSH), "--connect-port", str(tls.port), "--sni-host", reg_name,
            "--host-header", f"{reg_name}:5443", "--ca-file", str(self.work / "registry-ca.pem"),
            "push-archive", "--archive", str(self.image_dir / "kernel.tar"), "--repo", f"{ns}/kernel-node",
            "--tag", self.pin["short_commit"], "--expected-digest", expected,
        ], timeout=1800).strip()
        tls.close()
        if pushed != expected:
            raise RuntimeError(f"the registry holds the kernel image under {pushed}, the pin names {expected}")
        self.images["kernel"] = f"{pull}/kernel-node@{expected}"

        # The key service stand-in of the handover on the controller's distroless base.
        binary = self.handover / "key-stand-in"
        if _sha256(binary) != self.pin["binaries"]["key_stand_in_sha256"]:
            raise RuntimeError("key-stand-in differs from the pinned SHA-256")
        ctx = self.work / "signer-image"
        ctx.mkdir()
        (ctx / "key-stand-in").write_bytes(binary.read_bytes())
        (ctx / "key-stand-in").chmod(0o755)
        (ctx / "Containerfile").write_text(
            f"FROM {_deps_ref('gcr.io/distroless/cc-debian13')}\n"
            "COPY key-stand-in /usr/local/bin/key-stand-in\nUSER 65532:65532\n"
            'ENTRYPOINT ["/usr/local/bin/key-stand-in"]\n',
            encoding="utf-8",
        )
        tag = f"{local}/key-stand-in:{self.pin['short_commit']}"
        _docker("build", "-q", "-f", str(ctx / "Containerfile"), "-t", tag, str(ctx))
        self.local_tags.append(tag)
        self.images["signer"] = f"{pull}/key-stand-in@{_push(tag)}"

        # The controller of this tree, built by controller/Containerfile.
        epoch = _run(["git", "-C", str(REPO_ROOT), "log", "-1", "--format=%ct"]).strip() or "0"
        tag = f"{local}/workspace-controller:{epoch}"
        ctx = _controller_context(self.work / "controller-image")
        _docker("build", "-q", "--build-arg", f"SOURCE_DATE_EPOCH={epoch}", "-f", str(ctx / "Containerfile"), "-t", tag, str(ctx))
        self.local_tags.append(tag)
        self.images["controller"] = f"{pull}/workspace-controller@{_push(tag)}"
        push.close()
        self._say(f"images in the probe's registry: {self.images}")

    def _postgres(self) -> None:
        h, ns, f = self.host, self.host.namespace, self.host.forgejo
        db_ca, db_cert, db_key = (b.decode() for b in server_tls(self.pg_names))
        # The roots of the base's Forgejo, a ConfigMap of the base, for the controller and the kernel.
        forge_ca = json.loads(kubectl("-n", str(f["namespace"]), "get", "configmap", str(f["caConfigMap"]), "-o", "json"))["data"]["ca.pem"]
        (self.work / "forge-ca.pem").write_text(forge_ca, encoding="utf-8")
        apply([configmap(ns, "forge-ca", {"ca.pem": forge_ca}), configmap(ns, "db-ca", {"ca.pem": db_ca, "ca.crt": db_ca})])
        create_secret(ns, "postgres-tls", {"tls.crt": db_cert, "tls.key": db_key}, kind="kubernetes.io/tls")
        pw = {k: secrets.token_hex(24) for k in ("POSTGRES_PASSWORD", "FORGEJO_DB_PASSWORD", "KEYCLOAK_DB_PASSWORD", "KERN_OWNER_PASSWORD", "KERN_NODE_PASSWORD")}
        create_secret(ns, "postgres-credentials", pw)
        db = f"postgres.{ns}.svc.cluster.local:5432/kern"
        # The node verifies the server against NEXUS_NODE_DATABASE_CA; the URL carries no `ssl` parameter.
        create_secret(ns, "kern-db", {"url": f"postgres://kern_node:{pw['KERN_NODE_PASSWORD']}@{db}"})
        create_secret(ns, "kern-migrate", {"url": f"postgres://kern_owner:{pw['KERN_OWNER_PASSWORD']}@{db}"})
        create_secret(ns, "kern-db-ca", {"ca.pem": db_ca})
        rendered = _run([
            "helm", "template", "base", str(BASE_CHART), "--namespace", ns,
            "--show-only", "templates/postgres.yaml", "--set", f"namespaces.db={ns}",
            "--set", f"storage.retainClassName={h.storage_class}",
        ])
        apply([d for d in yaml.safe_load_all(rendered) if isinstance(d, dict)])
        kubectl("-n", ns, "rollout", "status", "statefulset/postgres", "--timeout=300s")
        self._say("PostgreSQL of deploy/throwaway-host ready in the probe's namespace")

    def _kernel(self) -> None:
        h, ns, pki = self.host, self.host.namespace, self.pki
        apply(
            [
                deployment(ns, "signer", {
                    "automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "key-stand-in",
                        "image": self.images["signer"],
                        "args": ["0.0.0.0:8080", "node-1"],
                        "ports": [{"containerPort": 8080}],
                        "securityContext": restricted(),
                    }],
                }),
                service(ns, "signer", {"sign": 8080}),
            ]
        )
        kubectl("-n", ns, "rollout", "status", "deployment/signer", "--timeout=180s")
        first = ""
        for _ in range(60):
            first = kubectl("-n", ns, "logs", "deployment/signer").strip().splitlines()[:1]
            first = first[0] if first else ""
            if first:
                break
            time.sleep(1)
        public = str(json.loads(first)["keys"][0]["public"])

        node_input, key_list = kernel_node_input(h, pki, repo_slug=self.repo_slug, node_public_hex=public, plants=self.plants)
        self.node_input = node_input
        input_path = self.work / "node-input.json"
        input_path.write_text(json.dumps(node_input), encoding="utf-8")
        self.key_list = key_list
        apply([configmap(ns, "kernel-keys", {"key-list.json": json.dumps(key_list)})])
        ca = pki.ca_cert_path.read_bytes()
        create_secret(ns, "kernel-svid", {"svid.pem": pki.kernel_cert_path.read_bytes(), "svid_key.pem": pki.kernel_key_path.read_bytes(), "svid_bundle.pem": ca})
        create_secret(ns, "controller-svid", {"svid.pem": pki.controller_cert_path.read_bytes(), "svid_key.pem": pki.controller_key_path.read_bytes(), "svid_bundle.pem": ca})

        # The kernel's own chart at the pinned commit of the kernel repository.
        repo = os.environ.get("NEXUS_KERNEL_REPO", "")
        if not repo:
            raise RuntimeError("NEXUS_KERNEL_REPO names no clone of the kernel repository with the pinned commit")
        archive = subprocess.run(["git", "-C", repo, "archive", "--format=tar", self.pin["commit"], "kernel/deploy"], capture_output=True, check=True, timeout=120).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(self.work / "kernel-chart", filter="data")
        chart = self.work / "kernel-chart" / "kernel" / "deploy"
        origin = re.match(r"https://[^/]+", pki.oidc_issuer)
        same_ns = lambda name, port: [{"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": name}}}], "ports": [{"port": port, "protocol": "TCP"}]}]  # noqa: E731
        values = {
            "image": self.images["kernel"],
            "replicas": 1,
            "secrets": {"database": "kern-db", "migration": "kern-migrate", "svid": "kernel-svid", "databaseCa": "kern-db-ca"},
            "migration": {"role": "kern_node"},
            # The edge keys stand in the input; the key-set sidecar finds no identity service and leaves them.
            "edgeKeys": {"url": f"{origin.group(0) if origin else ''}/keys", "roots": "forge-ca"},
            "forge": {"endpoint": h.forge_endpoint, "name": h.forge_host, "repositories": [self.repo_slug], "roots": "forge-ca"},
            "callers": [{"podSelector": {}}],
            "egress": {
                "database": same_ns("postgres", 5432),
                "dns": [{"to": [{"namespaceSelector": {}}], "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}],
                "forge": [{"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": str(h.forgejo["namespace"])}},
                                   "podSelector": {"matchLabels": dict(h.forgejo["podLabel"])}}],
                           "ports": [{"port": int(h.forgejo["targetPort"]), "protocol": "TCP"}]}],
                "keyService": same_ns("signer", 8080),
                # The chart asks for the identity service's egress; the probe runs none (its keys are in the input).
                "issuer": same_ns("identity", 443),
            },
        }
        values_path = self.work / "kernel-values.yaml"
        values_path.write_text(yaml.safe_dump(values, sort_keys=False), encoding="utf-8")
        self.made.append(("helm", "kernel"))
        _run(["helm", "install", "kernel", str(chart), "-n", ns, "-f", str(values_path), "--set-file", f"input={input_path}", "--wait", "--timeout", "420s"], timeout=480)
        fwd = self.forward(ns, "svc/kernel-node", 8443)
        self.kernel = NativeKernelStack(
            work_dir=self.work, kernel_node_bin=Path(), key_stand_in_bin=Path(), pki=pki,
            factory=h.factory, forge_repo_slug=self.repo_slug, forge_endpoint="",
        )
        # Calls of the probe go through the port-forward; the stack itself starts nothing.
        self.kernel.listen_port = fwd.port
        self._say(f"kernel {self.pin['short_commit']} installed by its chart (release kernel)")

    def _seed_forge(self) -> None:
        ns, f = self.host.namespace, self.host.forgejo
        fwd = self.forward(str(f["namespace"]), f"svc/{f['service']}", int(f["port"]))
        forge = RealForgejo(
            work_dir=self.work,
            name=str(f["service"]),
            image="",
            cert_path=Path(),
            key_path=Path(),
            ca_path=self.work / "forge-ca.pem",
            exec_prefix=["kubectl", "-n", str(f["namespace"]), "exec", str(f["pod"]), "-c", str(f["container"]), "--"],
            tls_name=self.host.forge_host,
            admin_user=self.forge_admin,
        )
        forge.port = fwd.port
        self.forge = forge
        _, version = forge.api("GET", "/version")
        # A personal access token for the author's pushes only; the controller signs in (`_controller`).
        forge.seed(repo_slug=self.repo_slug, writers=self.users, token_users=self.users[:1])
        forge.register_signing_key(self.users[0])
        # The board item must exist before main names it (SPEC.md section 4.3).
        self.board_item = forge.create_board_issue(user=self.forge_admin)
        self.inst_doc = build_synthetic_installation_doc(
            installation_name=self.host.installation,
            factory_name=self.host.factory,
            label_prefix=self.host.label_prefix,
            entry_domain=f"streams.{self.host.label_prefix}",
            delivery_namespace=f"{ns}-delivery",
            controller_namespace=ns,
            controller_sa="workspace-controller",
            repo_slug=self.repo_slug,
            with_core=True,
            trust_domain=self.host.trust_domain,
        )
        self.base_decl = {
            "installation.yaml": yaml.safe_dump(self.inst_doc, sort_keys=False),
            "tombstones.yaml": "schema: workspaces/v1\ntombstones: []\n",
            f"streams/{self.host.stream}.yaml": yaml.safe_dump(
                build_synthetic_stream_doc(
                    stream_name=self.host.stream, lifecycle="active", uses_kernel=True, board_item=self.board_item
                ),
                sort_keys=False,
            ),
        }
        forge.push(branch="main", files=self.base_decl, user=self.users[0])
        status, _ = forge.api(
            "POST",
            f"/repos/{self.repo_slug}/branch_protections",
            {"rule_name": "main", "enable_status_check": True, "status_check_contexts": ["workspace/gate"]},
            user=self.forge_admin,
        )
        if status != 201:
            raise RuntimeError(f"branch protection answered {status}")
        self._say(f"base Forgejo {(version or {}).get('version')} seeded: {self.repo_slug}, branch protection requires workspace/gate")

    def _controller(self) -> None:
        h, ns, pki = self.host, self.host.namespace, self.pki
        assert self.forge is not None
        # U24: no static PAT; the controller user's Forgejo-issued OAuth2 access token of at most 900 s.
        # shortcut: one token for the run, minted just before the WS8a step; refresh it once that step can outlast 900 s.
        self.forge_token = self.forge.oauth_access_token(self.users[2])
        # Planted: the controller holds another webhook secret than the one Forgejo signs with.
        hmac = secrets.token_hex(16) if "webhook-secret" in self.plants else self.hmac
        create_secret(ns, "controller-forge", {"token": self.forge_token, "hmac": hmac})
        role = f"{ns}-workspace-controller"
        # Absent when the run began (`leftovers`), so this run is their writer.
        self.made += [("clusterrole", role), ("clusterrolebinding", role)]
        apply(
            [
                {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta("workspace-controller", ns)},
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": _meta("workspace-controller", ns),
                    "rules": [{"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "list", "watch", "create", "update", "patch"]}],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": _meta("workspace-controller", ns),
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "workspace-controller"},
                    "subjects": [{"kind": "ServiceAccount", "name": "workspace-controller", "namespace": ns}],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRole",
                    "metadata": {"name": role, "labels": {"app.kubernetes.io/part-of": ns}},
                    "rules": [
                        # The read-only host rules of charts/installation/templates/controller-rbac.yaml that quiesce and metering use.
                        {"apiGroups": [""], "resources": ["namespaces", "nodes", "persistentvolumes", "persistentvolumeclaims", "pods", "configmaps"], "verbs": ["get", "list", "watch"]},
                    ],
                },
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": role, "labels": {"app.kubernetes.io/part-of": ns}},
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
                    "subjects": [{"kind": "ServiceAccount", "name": "workspace-controller", "namespace": ns}],
                },
            ]
        )
        kernel_url = f"https://kernel-node.{ns}.svc.cluster.local:8443"
        env = {
            "WORKSPACE_CONTROLLER_NAMESPACE": ns,
            "WORKSPACE_CONTROLLER_INSTALLATION_NAME": h.installation,
            "WORKSPACE_CONTROLLER_FACTORY_NAME": h.factory,
            "WORKSPACE_CONTROLLER_LABEL_PREFIX": h.label_prefix,
            "WORKSPACE_CONTROLLER_PROBE_ADDR": "0.0.0.0:8081",
            "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR": "0.0.0.0:8080",
            "WORKSPACE_CONTROLLER_GIT_API_URL": f"https://{h.forge_endpoint}/api/v1",
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO": f"https://{h.forge_endpoint}/{self.repo_slug}.git",
            "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT": "workspace",
            "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE": "/etc/forge-ca/ca.pem",
            "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE": "/var/run/forge/token",
            "WORKSPACE_CONTROLLER_KERNEL_API_URL": kernel_url,
            "WORKSPACE_CONTROLLER_KERNEL_URL": kernel_url,
            "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE": "/etc/kernel-keys/key-list.json",
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE": "/var/run/svid/svid.pem",
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE": "/var/run/svid/svid_key.pem",
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE": "/var/run/svid/svid_bundle.pem",
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID": pki.controller_svid_id,
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID": pki.kernel_svid_id,
            "WORKSPACE_CONTROLLER_QUIESCE_ENABLED": "true",
            "WORKSPACE_CONTROLLER_QUIESCE_RESYNC_SECS": "5",
            "WORKSPACE_CONTROLLER_METERING_ENABLED": "true",
            # Planted: a query URL the base's Prometheus does not serve.
            "WORKSPACE_CONTROLLER_METRICS_QUERY_URL": h.metrics_query_url + ("-planted" if "metrics-url" in self.plants else ""),
            "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON": json.dumps(USAGE_KINDS),
            "WORKSPACE_CONTROLLER_METERING_POLL_SECS": "30",
            # Every scrape of the hour is in after two scrape intervals of the base's Prometheus *(Vorschlag)*.
            "WORKSPACE_CONTROLLER_METERING_SETTLE_DELAY_SECS": "120",
            "WORKSPACE_CONTROLLER_METERING_BACKFILL_HOURS": "0",
            "WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED": "false",
            "WORKSPACE_CONTROLLER_IDENTITY_ENABLED": "false",
        }
        env_list: list[dict[str, Any]] = [{"name": k, "value": v} for k, v in env.items()]
        env_list += [
            {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
            {"name": "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET", "valueFrom": {"secretKeyRef": {"name": "controller-forge", "key": "hmac"}}},
        ]
        mounts = {"/var/run/svid": ("secret", "controller-svid"), "/etc/forge-ca": ("configMap", "forge-ca"),
                  "/var/run/forge": ("secret", "controller-forge"), "/etc/kernel-keys": ("configMap", "kernel-keys")}
        volumes = []
        for i, (path, (kind, name)) in enumerate(mounts.items()):
            volumes.append({"name": f"v{i}", kind: {"secretName" if kind == "secret" else "name": name}})
        apply(
            [
                deployment(ns, "workspace-controller", {
                    "serviceAccountName": "workspace-controller",
                    "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "controller",
                        "image": self.images["controller"],
                        "args": ["serve"],
                        "env": env_list,
                        "ports": [{"containerPort": 8080}, {"containerPort": 8081}],
                        "readinessProbe": {"httpGet": {"path": "/readyz", "port": 8081}, "periodSeconds": 2},
                        "securityContext": restricted(),
                        "volumeMounts": [{"name": f"v{i}", "mountPath": p, "readOnly": True} for i, p in enumerate(mounts)],
                    }],
                    "volumes": volumes,
                }),
                service(ns, "workspace-controller", {"webhook": 8080, "probes": 8081}),
            ]
        )
        kubectl("-n", ns, "rollout", "status", "deployment/workspace-controller", "--timeout=240s")
        status, _ = self.forge.api(
            "POST",
            f"/repos/{self.repo_slug}/hooks",
            {
                "type": "forgejo",
                "active": True,
                "events": ["pull_request", "pull_request_review", "push"],
                "config": {"url": f"http://workspace-controller.{ns}.svc.cluster.local:8080/webhooks/git", "content_type": "json", "secret": self.hmac},
            },
            user=self.forge_admin,
        )
        if status != 201:
            raise RuntimeError(f"webhook registration answered {status}")
        self._say("controller ready; the base's Forgejo delivers its webhooks to the controller's Service")

    def up_stream(self) -> None:
        """The Stream: its host namespace, its vCluster, and one Task-labelled pod inside it."""
        h = self.host
        sns = h.stream_namespace
        labels = {
            f"{h.label_prefix}/stream": h.stream,
            f"{h.label_prefix}/installation": h.installation,
            f"{h.label_prefix}/lifecycle": "active",
            f"{h.label_prefix}/uses-kernel": "true",
            f"{h.label_prefix}/pool": "shared",
            "app.kubernetes.io/part-of": h.namespace,
        }
        # Before the namespace exists: its pods can be in Prometheus from the hour it is created in.
        self.stream_created = time.time()
        kubectl("create", "namespace", sns)
        self.made.append(("namespace", sns))
        kubectl("label", "namespace", sns, *(f"{k}={v}" for k, v in labels.items()))
        ring = load_ring_defaults()
        stream_doc = build_synthetic_stream_doc(stream_name=h.stream, lifecycle="active", uses_kernel=True, board_item=self.board_item)
        _, adapted, boundary = render_vcluster_and_boundary_charts(installation_doc=self.inst_doc, stream_doc=stream_doc, namespace=sns, ring_defaults=ring)
        self.vc = LiveVClusterHandle(
            namespace=sns,
            stream_name=h.stream,
            release_name=f"vc-{h.stream}",
            entry_domain=str(self.inst_doc["installation"]["entry"]["domain"]),
            work_dir=self.work,
            timeout_seconds=300,
        )
        self.made.append(("vcluster", f"vc-{h.stream}"))
        self.vc.create(adapted, chart_version=str(ring["vclusterChart"]["version"]))
        # The vCluster syncs no pod before the host Service of its DNS (charts/boundary) has an address.
        if not _apply_boundary_coredns_service_for_sandbox(self.vc, boundary, namespace=sns, release_name=f"vc-{h.stream}"):
            raise RuntimeError("charts/boundary rendered no DNS Service for the Stream")
        self._say(f"vCluster Stream {h.stream} ready in {sns}")
        # A workload of the Stream that uses CPU, labelled with the Stream's standing Task.
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "task", "namespace": "default", "labels": {f"{h.label_prefix}/task": "betrieb"}},
            "spec": {
                "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "work",
                    "image": str(ring["defaultRing"]["images"]["rewriteHosts"]["ref"]),
                    "command": ["/bin/sh", "-c", "while :; do :; done"],
                    "resources": {"requests": {"cpu": "50m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "32Mi"}},
                    "securityContext": restricted(),
                }],
            },
        }
        res = self.vc.vkubectl("apply", "-f", "-", stdin_text=json.dumps(pod))
        if res.returncode != 0:
            raise RuntimeError(f"Task pod not created in the vCluster: {res.stderr[-300:]}")
        res = self.vc.vkubectl("wait", "--for=condition=Ready", "pod/task", "-n", "default", "--timeout=180s", timeout=200)
        if res.returncode != 0:
            raise RuntimeError(f"Task pod not ready: {res.stderr[-300:]}")
        self.task_started = time.time()
        self._say("Task-labelled pod `task` runs in the vCluster")

    # -- teardown ---------------------------------------------------------------------------------

    def down(self) -> list[str]:
        """Removes what this run made (`made`, and in Forgejo the seed's `made`), newest first, each step
        on its own so that one failure never keeps the next from running; returns every failed step."""
        h = self.host
        problems: list[str] = []

        def step(what: str, fn: Callable[[], Any]) -> None:
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 - every failure is reported, none stops the teardown
                if "not found" not in str(exc):
                    problems.append(f"{what}: {str(exc)[:200]}")

        if self.forge is not None:
            step("Forgejo", lambda: problems.extend(self._forge_down()))
        for fwd in self.forwards:
            step("port-forward", fwd.close)
        if self.vc is not None:
            step("vCluster port-forward", self.vc.stop_port_forward)
        undo: dict[str, Callable[[str], list[str]]] = {
            "vcluster": lambda n: ["vcluster", "delete", n, "-n", h.stream_namespace, "--delete-namespace=false"],
            "helm": lambda n: ["helm", "uninstall", n, "-n", h.namespace, "--wait", "--timeout", "180s"],
            "namespace": lambda n: ["kubectl", "delete", "namespace", n, "--wait=true", "--timeout=420s"],
            "clusterrolebinding": lambda n: ["kubectl", "delete", "clusterrolebinding", n],
            "clusterrole": lambda n: ["kubectl", "delete", "clusterrole", n],
        }
        for kind, name in reversed(self.made):
            step(f"{kind} {name}", lambda kind=kind, name=name: _run(undo[kind](name), timeout=600))
        for tag in self.local_tags:
            step(f"docker tag {tag}", lambda tag=tag: _docker("rmi", tag))
        gnupg = self.work / "gnupg"
        if gnupg.exists():
            # The GPG agent of the signing key lives as long as its home; it goes with the run.
            step("gpg-agent", lambda: _run(["gpgconf", "--kill", "all"], env=dict(os.environ, GNUPGHOME=str(gnupg)), timeout=30))
        return problems

    def _forge_down(self) -> list[str]:
        """Removes from the base's Forgejo what this run's seed created, newest first."""
        forge, problems = self.forge, []
        assert forge is not None
        cli = [*forge.exec_prefix, "forgejo", "admin", "user"]
        for kind, name in reversed(forge.made):
            try:
                if kind in ("repo", "org"):
                    status, _ = forge.api("DELETE", f"/repos/{name}" if kind == "repo" else f"/orgs/{name}", user=forge.admin_user)
                    if status not in (204, 404):
                        problems.append(f"Forgejo {kind} {name}: {status}")
                    continue
                res = subprocess.run([*cli, "delete", "--username", name, "--purge"], capture_output=True, text=True, timeout=120, check=False)
                out = (res.stdout + res.stderr).strip()
                if res.returncode != 0 and kind == "admin" and "last admin" in out:
                    # Forgejo keeps its last admin, and the base has none of its own. It stays with a password
                    # that only this run knew; the next run's admin is no longer the last and goes.
                    self.forge_admin_kept = name
                elif res.returncode != 0 and "does not exist" not in out:
                    problems.append(f"Forgejo {kind} {name}: {out[-200:]}")
            except Exception as exc:  # noqa: BLE001 - the next object is still removed
                problems.append(f"Forgejo {kind} {name}: {str(exc)[:200]}")
        listing = subprocess.run([*cli, "list"], capture_output=True, text=True, timeout=120, check=False)
        names = {ln.split()[1] for ln in listing.stdout.splitlines()[1:] if len(ln.split()) > 1}
        made = {name for kind, name in forge.made if kind in ("user", "admin")} - {self.forge_admin_kept}
        if listing.returncode != 0 or names & made:
            problems.append(f"Forgejo still lists {sorted(names & made) or listing.stderr.strip()[-200:]}")
        return problems


def leftovers(host: Host) -> list[str]:
    """What of the probe's names is still on the host: namespaces, cluster objects, PersistentVolumes."""
    ns = host.namespace
    found: list[str] = []
    names = kubectl("get", "namespaces", "-o", "name").split()
    found += [n for n in names if n in (f"namespace/{ns}", f"namespace/{host.stream_namespace}")]
    for kind in ("clusterroles", "clusterrolebindings"):
        found += [n for n in kubectl("get", kind, "-o", "name").split() if n.endswith(f"/{ns}-workspace-controller")]
    pvs = json.loads(kubectl("get", "pv", "-o", "json"))
    found += [
        f"pv/{pv['metadata']['name']}"
        for pv in pvs.get("items", [])
        if ((pv.get("spec") or {}).get("claimRef") or {}).get("namespace") in (ns, host.stream_namespace)
    ]
    return found

