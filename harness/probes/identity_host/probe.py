# Feature: WS6, WS-UX-2
"""Host proof of the identity adapter (issue #17, U5 on the host; SPEC.md sections 5.7, 7.1).

Against a cluster-admin host that runs the base composition, described by a host file, it sets
up its own realm in the base's Keycloak, two real vCluster Streams and the controller with
its identity loop, then shows registration by the controller, a workload's exchange, the
cross-Stream refusal, a workload's TokenRequest for its own service account, key rotation in
three steps, sleep, detach, the reuse rule in real time and the controller's own admin and Git
exchanges. A person's way in (SPEC.md sections 5.7, 5.8): a synthetic user in the first Stream's
access group gets a kubeconfig from the connect page and lists the Stream's namespaces, one outside
gets 404 for that kubeconfig and 403 at the Stream's API; for this the controller also runs its
RBAC loop and connect page behind oauth2-proxy, and the probe stands in for the installation base
with the Streams' groups and the connect page's client. A Stream's application login client
(SPEC.md section 5.9, U32): created on the namespace's `applications` label, a person's browser
login through it, the chart's login proxy started with the realm's CA declared, removed with the
label. The Keycloak admin password reaches only the admin pod, through its Secret reference.
Everything the probe creates carries its marker label and is removed by `down`, which tries every
step and lists what is left and what failed; a SIGTERM or SIGHUP runs the teardown too.
`--plant-fault reuse-off` builds the controller with assertion reuse switched off, and
`--plant-fault two-step-rotation` publishes the new signing key and signs with it in one step;
each is a fault the run must catch.

    python3 -m harness.probes.identity_host.probe run --host-file <file> [--evidence <file>] [--plant-fault <fault>]
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterator, Mapping
import urllib.request

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.probes.early.probes import (  # noqa: E402
    BOUNDARY_CHART_DIR,
    _build_chart_render_values,
    _rewrite_kubeconfig_for_port_forward,
    load_ring_defaults,
    render_sandbox_boundary_coredns,
    render_sandbox_vcluster_values,
)

HERE = Path(__file__).resolve().parent
DEPS_FILE = REPO_ROOT / "deps.txt"
MARKER_KEY = "app.kubernetes.io/managed-by"
MARKER_VALUE = "identity-host-probe"
WORKLOAD_SA = "workload"
CONTROLLER_SA = "workspace-controller"
CONTROLLER_CLIENT_ID = "workspace-controller"
HOST_IDP_ALIAS = "host-cluster"
TOKEN_SECONDS = 600
ADMIN_SCOPE = "kc-admin-api"
# The controller's poll of lifecycles and access Secrets (DEFAULT_ACCESS_POLL_INTERVAL) plus a pass.
SETTLE_SECONDS = 120
REUSE_ON = '("supportsClientAssertionReuse", "true".to_owned()),'
REUSE_OFF = '("supportsClientAssertionReuse", "false".to_owned()),'
FAULTS = ("reuse-off", "two-step-rotation")
TOKEN_FILE = "/var/run/secrets/tokens/token"
# Keycloak 26.8.2's refusal of an assertion older than `fedClientAssertionMaxExp`.
AGE_REFUSAL = "Token was issued too far in the past to be used now"
# A person's way in: the layer's defaults (SPEC.md sections 4.2, 5.7, 5.8).
GROUP_SCHEME = "/{factory}/{stream}/{role}"
GROUP_CLAIM = "groups"
CONNECT_CLIENT_ID = "workspace-connect"
CONNECT_SECRET = "workspace-connect-oauth2"
CONNECT_PORT = 8082
CONNECT_PROXY_PORT = 4180
LOGIN_REDIRECT = "http://localhost:8000"
PERSON_POD = "person"


class ProbeError(RuntimeError):
    """A step of the probe failed; the message names the step and what was seen."""


# --------------------------------------------------------------------------- host description


class Host:
    """Validated host file: every name the probe uses on the host comes from here."""

    KEYS = {
        "schema",
        "prefix",
        "streams",
        "labelPrefix",
        "entryDomain",
        "realm",
        "keycloak",
        "controllerImage",
        "controllerIdp",
        "resyncSeconds",
        "reuse",
    }

    KEYCLOAK_KEYS = {"namespace", "service", "port", "statefulSet", "adminUser", "adminSecret", "caConfigMap"}

    def __init__(self, path: Path) -> None:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != "identity-host-probe/v2":
            raise ProbeError(f"{path}: expected `schema: identity-host-probe/v2`")
        unknown = set(doc) - self.KEYS
        if unknown:
            raise ProbeError(f"{path}: unknown keys {sorted(unknown)}")
        try:
            self._read(doc, path)
        except (KeyError, TypeError, ValueError) as err:
            raise ProbeError(f"{path}: missing or malformed {err!s}") from err

    def _read(self, doc: dict[str, Any], path: Path) -> None:
        label = re.compile(r"^[a-z](?:[-a-z0-9]{0,18}[a-z0-9])?$")
        self.prefix = str(doc["prefix"])
        self.streams = [str(s) for s in doc["streams"]]
        if not label.match(self.prefix) or len(self.streams) != 2:
            raise ProbeError(f"{path}: `prefix` must be a short DNS label and `streams` two names")
        for s in self.streams:
            if not s.startswith(f"{self.prefix}-") or not label.match(s):
                raise ProbeError(f"{path}: Stream {s!r} must start with `{self.prefix}-`")
        self.label_prefix = str(doc["labelPrefix"])
        self.entry_domain = str(doc["entryDomain"])
        self.realm = str(doc["realm"])
        kc = doc["keycloak"]
        if set(kc) != self.KEYCLOAK_KEYS:
            raise ProbeError(f"{path}: `keycloak` needs exactly {sorted(self.KEYCLOAK_KEYS)}")
        self.ns_kc = str(kc["namespace"])
        self.kc_service = str(kc["service"])
        self.kc_port = int(kc["port"])
        self.kc_statefulset = str(kc["statefulSet"])
        self.kc_admin_user = str(kc["adminUser"])
        self.kc_admin_secret = (str(kc["adminSecret"]["name"]), str(kc["adminSecret"]["key"]))
        self.kc_ca = (str(kc["caConfigMap"]["name"]), str(kc["caConfigMap"]["key"]))
        self.controller_image = str(doc["controllerImage"])
        self.controller_idp = str(doc.get("controllerIdp", "kubernetes"))
        if self.controller_idp not in ("kubernetes", "oidc-static"):
            raise ProbeError(f"{path}: `controllerIdp` must be `kubernetes` or `oidc-static`")
        self.resync_seconds = int(doc["resyncSeconds"])
        self.repeat_after = int(doc["reuse"]["repeatAfterSeconds"])

    @property
    def admin_pod(self) -> str:
        return f"{self.prefix}-kc-admin"

    @property
    def ns_ctrl(self) -> str:
        return f"{self.prefix}-ctrl"

    @property
    def kc_host(self) -> str:
        return f"{self.kc_service}.{self.ns_kc}.svc.cluster.local"

    @property
    def kc_url(self) -> str:
        return f"https://{self.kc_host}:{self.kc_port}"

    @property
    def issuer(self) -> str:
        return f"{self.kc_url}/realms/{self.realm}"

    @property
    def token_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/token"

    @property
    def app_domain(self) -> str:
        """`installation.entry.appDomain` of the probe (SPEC.md section 5.9), derived from `entryDomain`."""
        return f"apps.{self.entry_domain}"

    def stream_issuer(self, stream: str) -> str:
        return f"https://sa.{stream}.{self.entry_domain}"

    @property
    def installation(self) -> str:
        # Installation and Factory share the name: an installation holds one Factory (SPEC.md section 8.2).
        return f"{self.prefix}-probe"

    def access(self, stream: str) -> str:
        """The first Stream is `admin`, the second `gitops`."""
        return "admin" if stream == self.streams[0] else "gitops"

    @property
    def connect_url(self) -> str:
        return f"http://workspace-connect.{self.ns_ctrl}.svc.cluster.local:{CONNECT_PROXY_PORT}"

    @staticmethod
    def stream_ns(stream: str) -> str:
        return f"stream-{stream}"

    @staticmethod
    def client_id(stream: str) -> str:
        return f"stream-{stream}"


# --------------------------------------------------------------------------- commands


def run(argv: list[str], *, stdin: str | bytes | None = None, timeout: int = 300, pass_fds: tuple[int, ...] = (), check: bool = True, env: Mapping[str, str] | None = None) -> str:
    try:
        res = subprocess.run(
            argv,
            input=stdin.encode() if isinstance(stdin, str) else stdin,
            capture_output=True,
            timeout=timeout,
            pass_fds=pass_fds,
            env={**os.environ, **(env or {})},
        )
    except subprocess.TimeoutExpired as err:
        raise ProbeError(f"`{' '.join(argv[:4])} ...` timed out after {timeout} s") from err
    if check and res.returncode != 0:
        raise ProbeError(f"`{' '.join(argv[:4])} ...` exited {res.returncode}: {res.stderr.decode(errors='replace').strip()[-600:]}")
    return res.stdout.decode(errors="replace")


def stop(proc: subprocess.Popen[Any]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def kubectl(*args: str, stdin: str | None = None, check: bool = True, timeout: int = 300) -> str:
    return run(["kubectl", *args], stdin=stdin, check=check, timeout=timeout)


def kubectl_json(*args: str) -> Any:
    return json.loads(kubectl(*args, "-o", "json"))


def apply(docs: list[dict[str, Any]]) -> None:
    kubectl("apply", "-f", "-", stdin=yaml.safe_dump_all(docs, sort_keys=False))


def create_secret(namespace: str, name: str, data: Mapping[str, bytes], kind: str = "Opaque") -> None:
    """Creates a Secret from stdin, so its values are never printed, logged or written to disk."""
    doc = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": kind,
        "metadata": {"name": name, "namespace": namespace, "labels": {MARKER_KEY: MARKER_VALUE}},
        "data": {k: base64.b64encode(v).decode() for k, v in data.items()},
    }
    kubectl("create", "-f", "-", stdin=json.dumps(doc))


def with_pipes(argv: list[str], inputs: Mapping[str, bytes], **kw: Any) -> str:
    """Runs argv with `{name}` replaced by a /dev/fd pipe carrying that input (never a file)."""
    fds: dict[str, int] = {}
    try:
        for name, data in inputs.items():
            r, w = os.pipe()
            os.write(w, data)
            os.close(w)
            fds[name] = r
        paths = {k: f"/dev/fd/{v}" for k, v in fds.items()}
        return run([a.format(**paths) if "{" in a else a for a in argv], pass_fds=tuple(fds.values()), **kw)
    finally:
        for fd in fds.values():
            os.close(fd)


def pem_blocks(text: str) -> dict[str, bytes]:
    return {m.group(1): m.group(0).encode() + b"\n" for m in re.finditer(r"-----BEGIN ([A-Z ]+)-----.+?-----END \1-----", text, re.S)}


def deps_image(name: str) -> str:
    """The digest-pinned reference of `name` as recorded in deps.txt."""
    for line in DEPS_FILE.read_text(encoding="utf-8").splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) > 2 and cols[0] == "image" and cols[1] == name:
            return f"{name}:{cols[2]}"
    raise ProbeError(f"deps.txt pins no image {name}")


def wait_for(what: str, check: Callable[[], Any], timeout: int, every: float = 5.0) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            last = check()
        except ProbeError as err:
            last = str(err)
        else:
            if last:
                return last
        time.sleep(every)
    raise ProbeError(f"timed out after {timeout} s waiting for {what}; last seen: {str(last)[:600]}")


# --------------------------------------------------------------------------- probe


class Probe:
    def __init__(self, host: Host, fault: str | None = None) -> None:
        self.h = host
        self.fault = fault
        self.controller_logs: list[str] = []
        self.python_image = deps_image("docker.io/library/python")
        self.evidence: list[dict[str, Any]] = []
        self.ca_pem = b""
        self._tmp = tempfile.TemporaryDirectory(prefix="identity-host-probe-")
        self.tmp = Path(self._tmp.name)

    # ---- evidence

    def record(self, step: str, ok: bool, **facts: Any) -> None:
        entry = {"step": step, "ok": ok, **facts}
        if not ok:
            entry["keycloakWarnings"] = self.keycloak_warnings()
        self.evidence.append(entry)
        print(json.dumps(entry, sort_keys=True), flush=True)
        if not ok:
            raise ProbeError(f"step failed: {step}")

    def keycloak_warnings(self) -> list[str]:
        """Keycloak's last warnings and errors (its log holds no password or token)."""
        out = kubectl("logs", f"statefulset/{self.h.kc_statefulset}", "-n", self.h.ns_kc, "--since=15m", check=False)
        return [line[:400] for line in out.splitlines() if " WARN " in line or " ERROR " in line][-15:]

    # ---- names and labels

    def marker(self, **extra: str) -> dict[str, str]:
        return {MARKER_KEY: MARKER_VALUE, **extra}

    def namespace_doc(self, name: str, stream: str | None = None, lifecycle: str = "active") -> dict[str, Any]:
        labels = self.marker()
        if stream:
            labels[f"{self.h.label_prefix}/stream"] = stream
            labels[f"{self.h.label_prefix}/lifecycle"] = lifecycle
            labels[f"{self.h.label_prefix}/installation"] = self.h.installation
            labels[f"{self.h.label_prefix}/access"] = self.h.access(stream)
        return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}

    # ---- keys, generated in memory (openssl through pipes)

    @staticmethod
    def make_sa_key() -> tuple[bytes, bytes]:
        key = run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]).encode()
        pub = with_pipes(["openssl", "pkey", "-in", "{key}", "-pubout"], {"key": key}).encode()
        return key, pub

    # ---- the base's Keycloak, administered from a pod that holds the password only by reference

    def read_keycloak(self) -> None:
        """The base Keycloak's CA and Service address, named by the host file."""
        h = self.h
        name, key = h.kc_ca
        self.ca_pem = kubectl("get", "configmap", name, "-n", h.ns_kc, "-o", "jsonpath={.data." + key.replace(".", "\\.") + "}").encode()
        self.kc_ip = kubectl("get", "svc", h.kc_service, "-n", h.ns_kc, "-o", "jsonpath={.spec.clusterIP}").strip()

    def up_admin(self) -> None:
        self.read_keycloak()
        apply([self.admin_pod()])
        kubectl("wait", "--for=condition=Ready", f"pod/{self.h.admin_pod}", "-n", self.h.ns_kc, "--timeout=180s", timeout=200)

    def admin_pod(self) -> dict[str, Any]:
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": self.h.admin_pod, "namespace": self.h.ns_kc, "labels": self.marker()},
            "spec": {
                "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "admin",
                    "image": self.python_image,
                    "command": ["python3", "-c", "import time\nwhile True: time.sleep(3600)"],
                    "env": [
                        {"name": "KC_URL", "value": self.h.kc_url},
                        {"name": "KC_ADMIN_USER", "value": self.h.kc_admin_user},
                        {"name": "KC_ADMIN_PASSWORD", "valueFrom": {"secretKeyRef": {"name": self.h.kc_admin_secret[0], "key": self.h.kc_admin_secret[1]}}},
                        {"name": "CA_PEM", "valueFrom": {"configMapKeyRef": {"name": self.h.kc_ca[0], "key": self.h.kc_ca[1]}}},
                    ],
                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                    "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
                }],
            },
        }

    def admin(self, op: str, cfg: Mapping[str, Any], *, secret: bool = False) -> dict[str, Any]:
        """`secret` passes `cfg` through stdin instead of the command line."""
        script = (HERE / "kc_admin.py").read_text(encoding="utf-8")
        arg, stdin = ("-", json.dumps(cfg).encode()) if secret else (json.dumps(cfg), None)
        try:
            res = subprocess.run(
                ["kubectl", "exec", *(["-i"] if secret else []), "-n", self.h.ns_kc, self.h.admin_pod, "--", "python3", "-c", script, op, arg],
                input=stdin, capture_output=True, timeout=180,
            )
        except subprocess.TimeoutExpired as err:
            raise ProbeError(f"admin {op}: timed out after 180 s") from err
        if res.returncode != 0:
            raise ProbeError(f"admin {op}: {res.stderr.decode(errors='replace').strip()[-600:]}")
        return json.loads(res.stdout.decode().strip().splitlines()[-1])

    def host_idp(self) -> dict[str, Any]:
        host_issuer = json.loads(kubectl("get", "--raw", "/.well-known/openid-configuration"))["issuer"]
        if self.h.controller_idp == "kubernetes":
            config = {"issuer": host_issuer}
            provider = "kubernetes"
        else:
            config = {
                "issuer": host_issuer,
                "useJwksUrl": "false",
                "validateSignature": "true",
                "publicKeySignatureVerifier": kubectl("get", "--raw", "/openid/v1/jwks"),
                "supportsClientAssertions": "true",
                "supportsClientAssertionReuse": "true",
                "fedClientAssertionMaxExp": str(TOKEN_SECONDS),
            }
            provider = "oidc"
        return {"alias": HOST_IDP_ALIAS, "providerId": provider, "enabled": True, "hideOnLogin": True, "config": config}

    def setup_realm(self) -> dict[str, Any]:
        return self.admin("setup", {
            "realm": self.h.realm,
            "hostIdp": self.host_idp(),
            "controller": {"clientId": CONTROLLER_CLIENT_ID, "subject": f"system:serviceaccount:{self.h.ns_ctrl}:{CONTROLLER_SA}"},
        })

    # ---- vCluster Streams, from the layer's own charts/vcluster-values

    def vcluster_chart(self) -> Path:
        pin = load_ring_defaults()["vclusterChart"]
        dest = self.tmp / f"vcluster-{pin['version']}.tgz"
        if not dest.exists():
            with urllib.request.urlopen(pin["upstreamArchiveUrl"], timeout=60) as resp:
                data = resp.read()
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            if digest != pin["archiveSha256"]:
                raise ProbeError(f"vCluster chart digest {digest} != pinned {pin['archiveSha256']}")
            dest.write_bytes(data)
        return dest

    def vcluster_values(self, stream: str, lifecycle: str, extra: Callable[[dict[str, Any]], None] | None = None) -> Path:
        raw, values = render_sandbox_vcluster_values(stream_name=stream, namespace=Host.stream_ns(stream), lifecycle=lifecycle, entry_domain=self.h.entry_domain)
        # People log in: keep the chart's authentication configuration, which the sandbox drops, over oidc_auth_doc's ConfigMap.
        raw_p, p = raw["controlPlane"]["statefulSet"]["persistence"], values["controlPlane"]["statefulSet"]["persistence"]
        for key in ("addVolumes", "addVolumeMounts"):
            p.setdefault(key, []).extend(v for v in raw_p.get(key) or [] if v.get("name") == "oidc-auth")
        api = values["controlPlane"]["distro"]["k8s"]["apiServer"]
        api["extraArgs"] += [a for a in raw["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"] if a.startswith("--authentication-config=")]
        if extra:
            extra(values)
        path = self.tmp / f"values-{stream}-{lifecycle}-{secrets.token_hex(3)}.yaml"
        path.write_text(yaml.safe_dump(values, sort_keys=False), encoding="utf-8")
        return path

    def oidc_auth_doc(self, stream: str) -> dict[str, Any]:
        """The boundary chart's authentication configuration of the Stream, trusting the probe's realm."""
        vals = _build_chart_render_values(stream_name=stream, lifecycle="active", ring_defaults=load_ring_defaults(), enable_rewrite_hosts=False, entry_domain=self.h.entry_domain)
        vals["installation"]["identity"].update(issuer=self.h.issuer, groupClaim=GROUP_CLAIM, certificateAuthority=self.ca_pem.decode())
        path = self.tmp / f"boundary-{stream}.yaml"
        path.write_text(yaml.safe_dump(vals, sort_keys=False), encoding="utf-8")
        out = run(["helm", "template", f"vc-{stream}", str(BOUNDARY_CHART_DIR), "-s", "templates/oidc-auth.yaml", "-f", str(path)], timeout=60)
        doc = next(d for d in yaml.safe_load_all(out) if isinstance(d, dict) and d.get("kind") == "ConfigMap")
        doc["metadata"].setdefault("labels", {}).update(self.marker())
        return doc

    def apps_login_docs(self, stream: str) -> list[dict[str, Any]]:
        """The boundary chart's login proxy of the Stream with the realm's CA declared, as an installation
        renders it (SPEC.md section 5.9); the sandbox drops its priority class and pool placement."""
        h = self.h
        vals = _build_chart_render_values(stream_name=stream, lifecycle="active", ring_defaults=load_ring_defaults(), enable_rewrite_hosts=False, entry_domain=h.entry_domain)
        inst = vals["installation"]
        inst["factory"] = h.installation
        inst["entry"]["appDomain"] = h.app_domain
        inst["identity"].update(issuer=h.issuer, groupClaim=GROUP_CLAIM, groupScheme=GROUP_SCHEME, certificateAuthority=self.ca_pem.decode())
        vals["stream"].update(applications=[{"namespace": "default", "service": "probe-app", "port": 8080, "path": "/"}], applicationRoles=[h.access(stream)])
        vals["loginProxyImage"] = deps_image("quay.io/oauth2-proxy/oauth2-proxy")
        path = self.tmp / f"apps-{stream}.yaml"
        path.write_text(yaml.safe_dump(vals, sort_keys=False), encoding="utf-8")
        out = run(["helm", "template", f"vc-{stream}", str(BOUNDARY_CHART_DIR), "-s", "templates/applications.yaml", "-f", str(path)], timeout=60)
        docs = [d for d in yaml.safe_load_all(out) if isinstance(d, dict) and d.get("kind") in ("ConfigMap", "Deployment")]
        for d in docs:
            d["metadata"].setdefault("labels", {}).update(self.marker())
            if d["kind"] == "Deployment":
                for key in ("priorityClassName", "nodeSelector", "tolerations"):
                    d["spec"]["template"]["spec"].pop(key, None)
        return docs

    def helm_vcluster(self, stream: str, values: Path) -> None:
        run(["helm", "upgrade", "--install", f"vc-{stream}", str(self.vcluster_chart()), "-n", Host.stream_ns(stream), "-f", str(values)], timeout=300)

    def wait_control_plane(self, stream: str) -> None:
        ns = Host.stream_ns(stream)
        wait_for(f"vc-{stream}-0 Ready", lambda: kubectl("get", "pod", f"vc-{stream}-0", "-n", ns, "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}", check=False).strip() == "True", 420)
        wait_for(f"vc-{stream}-access", lambda: kubectl("get", "secret", f"vc-{stream}-access", "-n", ns, "-o", "name", check=False).strip(), 120)

    @contextlib.contextmanager
    def virtual(self, stream: str) -> Iterator[Callable[..., str]]:
        """kubectl against the Stream's virtual API server through a port-forward; the access
        kubeconfig travels through a pipe, never a file."""
        ns = Host.stream_ns(stream)
        raw = base64.b64decode(kubectl("get", "secret", f"vc-{stream}-access", "-n", ns, "-o", "jsonpath={.data.config}")).decode()
        proc = subprocess.Popen(["kubectl", "port-forward", "-n", ns, f"svc/vc-{stream}", ":443"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            line = proc.stdout.readline() if proc.stdout else ""
            m = re.search(r"127\.0\.0\.1:(\d+)", line)
            if not m:
                raise ProbeError(f"port-forward to vc-{stream}: {line.strip()} {proc.stderr.read() if proc.stderr else ''}")
            cfg = _rewrite_kubeconfig_for_port_forward(raw, local_port=int(m.group(1)), tls_server_name=f"vc-{stream}.{ns}.svc").encode()

            def vk(*args: str, stdin: str | None = None, check: bool = True) -> str:
                return with_pipes(["kubectl", "--kubeconfig", "{kc}", *args], {"kc": cfg}, stdin=stdin, check=check)

            yield vk
        finally:
            stop(proc)

    def virtual_kids(self, stream: str) -> list[str]:
        with self.virtual(stream) as vk:
            return sorted(k["kid"] for k in json.loads(vk("get", "--raw", "/openid/v1/jwks"))["keys"])

    def mint(self, stream: str) -> str:
        """A token of the workload's service account from the virtual TokenRequest API."""
        with self.virtual(stream) as vk:
            return vk("create", "token", WORKLOAD_SA, "-n", "default", "--audience", self.h.issuer, "--duration", f"{TOKEN_SECONDS}s").strip()

    @staticmethod
    def token_request_role() -> list[dict[str, Any]]:
        """The namespaced Role, inside the virtual cluster, that lets the workload request a token
        for its own service account and no other (SPEC.md section 5.7)."""
        rbac = "rbac.authorization.k8s.io/v1"
        meta = {"name": "workload-token-request", "namespace": "default"}
        return [
            {"apiVersion": rbac, "kind": "Role", "metadata": meta, "rules": [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "resourceNames": [WORKLOAD_SA], "verbs": ["create"]}]},
            {"apiVersion": rbac, "kind": "RoleBinding", "metadata": meta, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": meta["name"]}, "subjects": [{"kind": "ServiceAccount", "name": WORKLOAD_SA, "namespace": "default"}]},
        ]

    def workload_docs(self, name: str, mode: str, cfg: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        args = ["python3", "-c", (HERE / "workload.py").read_text(encoding="utf-8"), mode]
        if cfg is not None:
            args.append(json.dumps(cfg))
        return [
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": WORKLOAD_SA, "namespace": "default"}, "automountServiceAccountToken": False},
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name, "namespace": "default"},
                "spec": {
                    "serviceAccountName": WORKLOAD_SA,
                    # The standard in-cluster credential, with which the workload asks its own
                    # Stream API for a fresh token.
                    "automountServiceAccountToken": True,
                    "restartPolicy": "Never",
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "main",
                        "image": self.python_image,
                        "command": args,
                        "env": [{"name": "CA_PEM", "value": self.ca_pem.decode()}, {"name": "CONNECT_IP", "value": self.kc_ip}],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                        "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
                        "volumeMounts": [{"name": "token", "mountPath": "/var/run/secrets/tokens", "readOnly": True}],
                    }],
                    "volumes": [{"name": "token", "projected": {"sources": [{"serviceAccountToken": {"audience": self.h.issuer, "expirationSeconds": TOKEN_SECONDS, "path": "token"}}]}}],
                },
            },
        ]

    @staticmethod
    def host_pod(stream: str, name: str) -> str:
        return f"{name}-x-default-x-vc-{stream}"

    def exchange_in(self, stream: str, pod: str, client_id: str, token: str | None = None, **cfg: Any) -> dict[str, Any]:
        """Runs one exchange inside the Stream's synced pod; a minted token goes in on stdin."""
        conf = {"tokenUrl": self.h.token_url, "clientId": client_id, **cfg}
        if token is None:
            conf["tokenFile"] = TOKEN_FILE
        return self.workload_run(stream, pod, "exchange", conf, stdin=token or "")

    def token_request_in(self, stream: str, pod: str) -> dict[str, Any]:
        """The workload's TokenRequest for its own service account, from its own Stream API."""
        return self.workload_run(stream, pod, "tokenrequest", {"audience": self.h.issuer, "expirationSeconds": TOKEN_SECONDS})

    def workload_run(self, stream: str, pod: str, mode: str, conf: Mapping[str, Any], stdin: str = "") -> dict[str, Any]:
        script = (HERE / "workload.py").read_text(encoding="utf-8")
        out = run(["kubectl", "exec", "-i", "-n", Host.stream_ns(stream), self.host_pod(stream, pod), "-c", "main", "--", "python3", "-c", script, mode, json.dumps(conf)], stdin=stdin, timeout=120)
        return json.loads(out.strip().splitlines()[-1])

    # ---- controller

    def controller_image_ref(self) -> str:
        if self.h.controller_image != "build":
            return self.h.controller_image
        tag = f"{self.h.prefix}-probe/workspace-controller:{secrets.token_hex(4)}"
        ctl = REPO_ROOT / "controller"
        if self.fault == "reuse-off":
            ctl = self.tmp / "controller"
            shutil.copytree(REPO_ROOT / "controller", ctl, ignore=shutil.ignore_patterns("target"))
            src = ctl / "crates/workspace-controller/src/identity/keycloak.rs"
            text = src.read_text(encoding="utf-8")
            if text.count(REUSE_ON) != 1:
                raise ProbeError("planted fault: the reuse switch is not where the probe expects it")
            src.write_text(text.replace(REUSE_ON, REUSE_OFF), encoding="utf-8")
        tar = subprocess.Popen(["tar", "--exclude=./crates/*/target", "-C", str(ctl), "-cf", "-", "Containerfile", "Cargo.toml", "Cargo.lock", "crates"], stdout=subprocess.PIPE)
        assert tar.stdout is not None
        buildkit = "1" if subprocess.run(["docker", "buildx", "version"], capture_output=True).returncode == 0 else "0"
        try:
            res = subprocess.run(["docker", "build", "-q", "-f", "Containerfile", "-t", tag, "-"], stdin=tar.stdout, capture_output=True, timeout=3600, env={**os.environ, "DOCKER_BUILDKIT": buildkit})
        except subprocess.TimeoutExpired as err:
            raise ProbeError("controller image build timed out after 3600 s") from err
        finally:
            tar.stdout.close()
            stop(tar)
        if res.returncode != 0:
            raise ProbeError(f"controller image build failed: {res.stderr.decode(errors='replace')[-800:]}")
        self.built_tag = tag
        ns = self.h.ns_ctrl
        apply(self.registry_docs())
        kubectl("rollout", "status", "deployment/registry", "-n", ns, "--timeout=180s", timeout=200)
        node_port = kubectl("get", "svc", "registry", "-n", ns, "-o", "jsonpath={.spec.ports[0].nodePort}").strip()
        proc = subprocess.Popen(["kubectl", "port-forward", "-n", ns, "svc/registry", ":5000"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        push = ""
        try:
            m = re.search(r"127\.0\.0\.1:(\d+)", proc.stdout.readline() if proc.stdout else "")
            if not m:
                raise ProbeError("port-forward to the probe registry failed")
            push = f"127.0.0.1:{m.group(1)}/{self.h.prefix}/workspace-controller:probe"
            run(["docker", "tag", tag, push])
            run(["docker", "push", push], timeout=600)
            digest = json.loads(run(["docker", "image", "inspect", push, "--format", "{{json .RepoDigests}}"]))
        finally:
            if push:
                run(["docker", "rmi", push], check=False)
            stop(proc)
        sha = next(d.split("@", 1)[1] for d in digest if d.startswith("127.0.0.1:"))
        return f"localhost:{node_port}/{self.h.prefix}/workspace-controller@{sha}"

    def registry_docs(self) -> list[dict[str, Any]]:
        ns = self.h.ns_ctrl
        sel = {"app.kubernetes.io/name": "registry"}
        return [
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "registry", "namespace": ns, "labels": self.marker()},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": sel},
                    "template": {
                        "metadata": {"labels": {**sel, **self.marker()}},
                        "spec": {
                            "automountServiceAccountToken": False,
                            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}},
                            "containers": [{
                                "name": "registry",
                                "image": deps_image("docker.io/library/registry"),
                                "env": [{"name": "REGISTRY_HTTP_ADDR", "value": ":5000"}],
                                "ports": [{"containerPort": 5000}],
                                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                                "volumeMounts": [{"name": "data", "mountPath": "/var/lib/registry"}],
                            }],
                            "volumes": [{"name": "data", "emptyDir": {}}],
                        },
                    },
                },
            },
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "registry", "namespace": ns, "labels": self.marker()}, "spec": {"type": "NodePort", "selector": sel, "ports": [{"port": 5000, "targetPort": 5000}]}},
        ]

    def controller_docs(self, image: str) -> list[dict[str, Any]]:
        h = self.h
        ns = h.ns_ctrl
        name = f"{h.prefix}-identity-controller"
        error_html = (REPO_ROOT / "charts" / "installation" / "files" / "oauth2-proxy-error.html").read_text(encoding="utf-8")
        docs: list[dict[str, Any]] = [
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": CONTROLLER_SA, "namespace": ns, "labels": self.marker()}},
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "identity-ca", "namespace": ns, "labels": self.marker()}, "data": {"ca.crt": self.ca_pem.decode()}},
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "workspace-connect-oauth2-templates", "namespace": ns, "labels": self.marker()}, "data": {"error.html": error_html}},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": name, "labels": self.marker()}, "rules": [{"apiGroups": [""], "resources": ["namespaces", "pods"], "verbs": ["get", "list", "watch"]}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name, "labels": self.marker()}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name}, "subjects": [{"kind": "ServiceAccount", "name": CONTROLLER_SA, "namespace": ns}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "identity-controller-lease", "namespace": ns, "labels": self.marker()}, "rules": [{"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "list", "watch", "create", "update", "patch"]}]},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "identity-controller-lease", "namespace": ns, "labels": self.marker()}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "identity-controller-lease"}, "subjects": [{"kind": "ServiceAccount", "name": CONTROLLER_SA, "namespace": ns}]},
        ]
        for s in h.streams:
            sns = Host.stream_ns(s)
            docs += [
                {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "identity-controller-access", "namespace": sns, "labels": self.marker()}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": [f"vc-{s}-access"], "verbs": ["get", "watch"]}]},
                {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "identity-controller-access", "namespace": sns, "labels": self.marker()}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "identity-controller-access"}, "subjects": [{"kind": "ServiceAccount", "name": CONTROLLER_SA, "namespace": ns}]},
            ]
        sel = {"app.kubernetes.io/name": "workspace-controller"}
        env = {
            "WORKSPACE_CONTROLLER_INSTALLATION_NAME": h.installation,
            "WORKSPACE_CONTROLLER_FACTORY_NAME": h.installation,
            "WORKSPACE_CONTROLLER_GROUP_SCHEME": GROUP_SCHEME,
            "WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR": f"127.0.0.1:{CONNECT_PORT}",
            "WORKSPACE_CONTROLLER_CONNECT_HOSTNAME": f"connect.{h.entry_domain}",
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO": f"https://git.{h.entry_domain}/probe/declarations.git",
            "WORKSPACE_CONTROLLER_LABEL_PREFIX": h.label_prefix,
            "WORKSPACE_CONTROLLER_PROBE_ADDR": "0.0.0.0:8081",
            "WORKSPACE_CONTROLLER_LOG_LEVEL": "info",
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN": h.entry_domain,
            "WORKSPACE_CONTROLLER_APP_DOMAIN": h.app_domain,
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL": f"{h.kc_url}/admin/realms/{h.realm}",
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER": h.issuer,
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID": CONTROLLER_CLIENT_ID,
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE": "/var/run/secrets/tokens/controller-jwt",
            "WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE": "/var/run/nexus/ca/identity/ca.crt",
            "WORKSPACE_CONTROLLER_IDENTITY_RESYNC_SECS": str(h.resync_seconds),
        }
        docs.append({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "workspace-controller", "namespace": ns, "labels": self.marker()},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": sel},
                "template": {
                    "metadata": {"labels": {**sel, **self.marker()}},
                    "spec": {
                        "serviceAccountName": CONTROLLER_SA,
                        "automountServiceAccountToken": True,
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [{
                            "name": "workspace-controller",
                            "image": image,
                            "args": ["serve"],
                            "env": [
                                {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                                {"name": "POD_NAMESPACE", "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}}},
                            ] + [{"name": k, "value": v} for k, v in env.items()],
                            "ports": [{"name": "probes", "containerPort": 8081}],
                            "readinessProbe": {"httpGet": {"path": "/readyz", "port": "probes"}},
                            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                            "resources": {"requests": {"cpu": "20m", "memory": "64Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}},
                            "volumeMounts": [
                                {"name": "oidc-sa-token", "mountPath": "/var/run/secrets/tokens", "readOnly": True},
                                {"name": "identity-ca", "mountPath": "/var/run/nexus/ca/identity", "readOnly": True},
                            ],
                        }, self.connect_proxy()],
                        "volumes": [
                            {"name": "oidc-sa-token", "projected": {"sources": [{"serviceAccountToken": {"audience": h.issuer, "expirationSeconds": TOKEN_SECONDS, "path": "controller-jwt"}}]}},
                            {"name": "identity-ca", "configMap": {"name": "identity-ca"}},
                            {"name": "oauth2-secrets", "secret": {"secretName": CONNECT_SECRET, "defaultMode": 288}},
                            {"name": "oauth2-templates", "configMap": {"name": "workspace-connect-oauth2-templates", "defaultMode": 292}},
                        ],
                    },
                },
            },
        })
        docs.append({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "workspace-connect", "namespace": ns, "labels": self.marker()},
            "spec": {"selector": sel, "ports": [{"name": "connect-proxy", "port": CONNECT_PROXY_PORT, "targetPort": CONNECT_PROXY_PORT}]},
        })
        docs.append(self.git_path_pod())
        docs.append(self.person_pod())
        return docs

    def connect_proxy(self) -> dict[str, Any]:
        """The chart's oauth2-proxy sidecar of the connect page (charts/installation, controller-deployment.yaml)."""
        h = self.h
        args = [
            "--provider=oidc", f"--oidc-issuer-url={h.issuer}", f"--client-id={CONNECT_CLIENT_ID}",
            "--client-secret-file=/var/run/oauth2-proxy/secrets/client-secret", "--cookie-secret-file=/var/run/oauth2-proxy/secrets/cookie-secret",
            f"--redirect-url=https://connect.{h.entry_domain}/oauth2/callback", "--oidc-email-claim=sub", f"--oidc-groups-claim={GROUP_CLAIM}",
            "--scope=openid profile email", "--email-domain=*", "--code-challenge-method=S256", "--insecure-oidc-skip-nonce=false",
            "--pass-user-headers=true", "--skip-auth-strip-headers=true", "--pass-basic-auth=false", "--pass-access-token=false",
            "--pass-authorization-header=false", "--set-xauthrequest=false", "--session-cookie-minimal=true", "--proxy-websockets=false",
            "--disable-keep-alives=true", "--reverse-proxy=true", "--skip-provider-button=true", "--approval-prompt=auto", "--custom-templates-dir=/etc/oauth2-proxy/templates", "--cookie-name=__Host-ws_connect",
            "--cookie-path=/", "--cookie-secure=true", "--cookie-httponly=true", "--cookie-samesite=lax", "--cookie-csrf-per-request=true",
            "--cookie-csrf-per-request-limit=5", "--cookie-csrf-expire=15m", "--cookie-expire=15m", f"--http-address=0.0.0.0:{CONNECT_PROXY_PORT}",
            "--ping-path=/ping", "--ready-path=/ready", f"--upstream=http://127.0.0.1:{CONNECT_PORT}",
            "--provider-ca-file=/var/run/oauth2-proxy/ca/identity/ca.crt", "--use-system-trust-store=false",
        ]
        return {
            "name": "oauth2-proxy",
            "image": deps_image("quay.io/oauth2-proxy/oauth2-proxy"),
            "args": args,
            "ports": [{"name": "connect-proxy", "containerPort": CONNECT_PROXY_PORT}],
            "readinessProbe": {"httpGet": {"path": "/ready", "port": "connect-proxy"}},
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
            "volumeMounts": [
                {"name": "oauth2-secrets", "mountPath": "/var/run/oauth2-proxy/secrets", "readOnly": True},
                {"name": "oauth2-templates", "mountPath": "/etc/oauth2-proxy/templates", "readOnly": True},
                {"name": "identity-ca", "mountPath": "/var/run/oauth2-proxy/ca/identity", "readOnly": True},
            ],
        }

    def person_pod(self) -> dict[str, Any]:
        """Where the probe's synthetic people sign in from: no service-account token, only the realm's CA."""
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": PERSON_POD, "namespace": self.h.ns_ctrl, "labels": self.marker()},
            "spec": {
                "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "main",
                    "image": self.python_image,
                    "command": ["python3", "-c", "import time\nwhile True: time.sleep(3600)"],
                    "env": [{"name": "CA_PEM", "value": self.ca_pem.decode()}],
                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                    "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
                }],
            },
        }

    def git_path_pod(self) -> dict[str, Any]:
        """A pod of the controller's service account: the Git side of the controller's identity."""
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "controller-identity-check", "namespace": self.h.ns_ctrl, "labels": self.marker()},
            "spec": {
                "serviceAccountName": CONTROLLER_SA,
                "automountServiceAccountToken": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "main",
                    "image": self.python_image,
                    "command": ["python3", "-c", "import time\nwhile True: time.sleep(3600)"],
                    "env": [{"name": "CA_PEM", "value": self.ca_pem.decode()}],
                    "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                    "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
                    "volumeMounts": [{"name": "token", "mountPath": "/var/run/secrets/tokens", "readOnly": True}],
                }],
                "volumes": [{"name": "token", "projected": {"sources": [{"serviceAccountToken": {"audience": self.h.issuer, "expirationSeconds": TOKEN_SECONDS, "path": "token"}}]}}],
            },
        }

    def controller_exchange(self, scope: str | None) -> dict[str, Any]:
        conf = {"tokenUrl": self.h.token_url, "clientId": CONTROLLER_CLIENT_ID, "tokenFile": TOKEN_FILE, "adminProbeUrl": f"{self.h.kc_url}/admin/realms/{self.h.realm}/clients?max=1"}
        if scope:
            conf["scope"] = scope
        script = (HERE / "workload.py").read_text(encoding="utf-8")
        out = run(["kubectl", "exec", "-n", self.h.ns_ctrl, "controller-identity-check", "-c", "main", "--", "python3", "-c", script, "exchange", json.dumps(conf)], timeout=120)
        return json.loads(out.strip().splitlines()[-1])

    # ---- phases

    def up(self, streams: bool = True) -> None:
        h = self.h
        apply([self.namespace_doc(h.ns_ctrl)] + ([self.namespace_doc(Host.stream_ns(s), s) for s in h.streams] if streams else []))
        self.up_admin()
        setup = self.setup_realm()
        self.record("realm and controller client set up (SPEC.md 7.1)", setup.pop("ok"), **setup)
        if not streams:
            apply([
                {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": CONTROLLER_SA, "namespace": h.ns_ctrl, "labels": self.marker()}},
                self.git_path_pod(),
            ])
            kubectl("wait", "--for=condition=Ready", "pod/controller-identity-check", "-n", h.ns_ctrl, "--timeout=180s", timeout=200)
            return
        for s in h.streams:
            apply([self.oidc_auth_doc(s)])
            self.helm_vcluster(s, self.vcluster_values(s, "active"))
            # The boundary chart's host DNS Service, whose address the syncer gives synced pods.
            _, dns = render_sandbox_boundary_coredns(stream_name=s, namespace=Host.stream_ns(s))
            dns["metadata"].setdefault("labels", {}).update(self.marker())
            apply([dns])
        for s in h.streams:
            self.wait_control_plane(s)
        image = self.controller_image_ref()
        # The connect page's client secret and oauth2-proxy's 32-byte cookie secret, never shown.
        create_secret(h.ns_ctrl, CONNECT_SECRET, {"client-secret": secrets.token_urlsafe(32).encode(), "cookie-secret": secrets.token_hex(16).encode()})
        apply(self.controller_docs(image))
        kubectl("rollout", "status", "deployment/workspace-controller", "-n", h.ns_ctrl, "--timeout=240s", timeout=260)
        kubectl("wait", "--for=condition=Ready", "pod/controller-identity-check", f"pod/{PERSON_POD}", "-n", h.ns_ctrl, "--timeout=180s", timeout=200)
        self.record("controller running with its identity and RBAC loops and its connect page", True, image=image, plantedFault=self.fault)

    def down(self) -> dict[str, Any]:
        """Tries every teardown step, whatever failed before, and reports what is left and every
        step that failed."""
        h = self.h
        names = [h.ns_ctrl] + [Host.stream_ns(s) for s in h.streams]
        sel = f"{MARKER_KEY}={MARKER_VALUE}"
        errors: list[str] = []

        def attempt(what: str, step: Callable[[], Any], default: Any = None) -> Any:
            try:
                return step()
            except (ProbeError, subprocess.TimeoutExpired, OSError, ValueError, KeyError) as err:
                errors.append(f"{what}: {str(err)[:400]}")
                return default

        def drop_realm() -> bool:
            self.up_admin()
            return bool(self.admin("drop", {"realm": h.realm})["realmGone"])

        def drop_namespace(ns: str) -> None:
            labels = kubectl("get", "ns", ns, "-o", "jsonpath={.metadata.labels}", check=False).strip()
            if labels and MARKER_VALUE in labels:
                kubectl("delete", "ns", ns, "--wait=false")

        def claimed_pvs() -> list[str]:
            return [pv["metadata"]["name"] for pv in kubectl_json("get", "pv")["items"] if (pv["spec"].get("claimRef") or {}).get("namespace") in names]

        realm_gone = attempt("realm removal", drop_realm, False)
        attempt("admin pod removal", lambda: kubectl("delete", "pod", h.admin_pod, "-n", h.ns_kc, "--ignore-not-found", "--wait=true", timeout=120))
        for ns in names:
            attempt(f"namespace {ns} removal", lambda ns=ns: drop_namespace(ns))
        attempt("cluster-scoped removal", lambda: kubectl("delete", "clusterrole,clusterrolebinding", "-l", sel, "--ignore-not-found", "--wait=false"))
        attempt("namespaces gone", lambda: wait_for("probe namespaces gone", lambda: not kubectl("get", "ns", "-l", sel, "-o", "name").strip(), 600, 10))
        left = {
            "namespaces": attempt("list namespaces", lambda: kubectl("get", "ns", "-l", sel, "-o", "name").split(), ["unknown"]),
            "clusterScoped": attempt("list cluster-scoped", lambda: kubectl("get", "clusterrole,clusterrolebinding", "-l", sel, "-o", "name").split(), ["unknown"]),
            "persistentVolumes": attempt("list volumes", claimed_pvs, ["unknown"]),
            "realm": [] if realm_gone else [h.realm],
            "identityNamespace": attempt("list identity namespace", lambda: kubectl("get", "all,configmap,secret", "-n", h.ns_kc, "-l", sel, "-o", "name").split(), ["unknown"]),
        }
        if getattr(self, "built_tag", None):
            attempt("built image removal", lambda: run(["docker", "rmi", self.built_tag]))
        left["failedSteps"] = errors
        print(json.dumps({"step": "teardown", "left": left}, sort_keys=True), flush=True)
        return left

    def prove_controller_identity(self) -> None:
        """The controller's own identity: Git exchange without, admin exchange with the scope."""
        h = self.h
        git = self.controller_exchange(None)
        adm = self.controller_exchange(ADMIN_SCOPE)
        self.record(
            "controller identity: token without the admin scope carries no admin rights, the scoped one does",
            git["assertionSha"] == adm["assertionSha"]
            and git["status"] == 200 and ADMIN_SCOPE not in (git["access"]["scope"] or "").split() and not git["access"]["realmManagementRoles"] and git["adminApiStatus"] == 401
            and adm["status"] == 200 and adm["adminApiStatus"] == 200 and set(adm["access"]["realmManagementRoles"]) >= {"manage-clients", "manage-identity-providers"},
            git=git, admin=adm, provider=h.controller_idp,
        )

    def prove_people(self) -> None:
        """A person's way in (SPEC.md sections 5.7, 5.8). The probe stands in for the installation
        base: it takes the Streams from the namespaces of this installation and makes their groups,
        the connect page's client and two synthetic users, one in the first Stream's access group."""
        h = self.h
        a, lp = h.streams[0], h.label_prefix
        streams = sorted(ns["metadata"]["labels"][f"{lp}/stream"] for ns in kubectl_json("get", "ns", "-l", f"{lp}/installation={h.installation},{lp}/stream")["items"])
        member, outsider = f"{h.prefix}-member", f"{h.prefix}-outsider"
        passwords = {p: secrets.token_urlsafe(24) for p in (member, outsider)}
        group = f"/{h.installation}/{a}/{h.access(a)}"
        made = self.admin("people", {
            "realm": h.realm, "factory": h.installation, "streams": streams, "groupClaim": GROUP_CLAIM,
            "connect": {
                "clientId": CONNECT_CLIENT_ID,
                "secret": base64.b64decode(kubectl("get", "secret", CONNECT_SECRET, "-n", h.ns_ctrl, "-o", "jsonpath={.data.client-secret}")).decode(),
                "baseUrl": f"https://connect.{h.entry_domain}/",
                "redirectUri": f"https://connect.{h.entry_domain}/oauth2/callback",
            },
            "people": [{"name": member, "password": passwords[member], "groups": [group]}, {"name": outsider, "password": passwords[outsider], "groups": []}],
        }, secret=True)
        access = yaml.safe_load(base64.b64decode(kubectl("get", "secret", f"vc-{a}-access", "-n", Host.stream_ns(a), "-o", "jsonpath={.data.config}")))
        cfg = {
            "connectUrl": h.connect_url, "issuer": h.issuer, "stream": a, "loginRedirect": LOGIN_REDIRECT,
            "apiUrl": f"https://vc-{a}.{Host.stream_ns(a)}.svc:443",
            "streamCa": base64.b64decode(access["clusters"][0]["cluster"]["certificate-authority-data"]).decode(),
        }
        script = (HERE / "person.py").read_text(encoding="utf-8")

        def person(name: str) -> dict[str, Any]:
            out = run(["kubectl", "exec", "-i", "-n", h.ns_ctrl, PERSON_POD, "--", "python3", "-c", script, json.dumps({**cfg, "user": name})], stdin=passwords[name], timeout=120)
            return json.loads(out.strip().splitlines()[-1])

        def audience(r: Mapping[str, Any]) -> list[str]:
            aud = r["token"]["aud"]
            return aud if isinstance(aud, list) else [aud]

        # The controller binds the group `access` names once the Stream is ready; before that the member gets 403 too.
        inside = wait_for(f"{member} lists namespaces in {a}", lambda: (r := person(member))["namespaces"]["status"] == 200 and r, SETTLE_SECONDS, 10)
        c = inside["connect"]
        self.record(
            "a person in the Stream's access group gets a kubeconfig from the connect page and lists the Stream's namespaces",
            c["page"] == 200 and c["pageNamesStream"] and c["kubeconfig"] == 200 and c["attachment"]
            and c["kubeconfigLoginClient"] and c["kubeconfigIssuer"] and c["kubeconfigNoToken"]
            and c["errorPageStatus"] == 403 and c["errorPageCustom"]
            and group in (inside["token"]["groups"] or []) and f"stream-{a}" in audience(inside) and "default" in inside["namespaces"]["names"],
            groupsMade=made["groups"], members=made["members"], result=inside,
        )
        outside = person(outsider)
        self.record(
            "a person outside the group gets 404 for the Stream's kubeconfig at the connect page and 403 at the Stream's API",
            outside["connect"]["callback"] == 302 and outside["connect"]["page"] == 200 and outside["connect"]["kubeconfig"] == 404 and not outside["token"]["groups"]
            and f"stream-{a}" in audience(outside) and outside["namespaces"]["status"] == 403,
            result=outside,
        )

    def registered_kids(self, stream: str, kids: list[str]) -> dict[str, Any] | None:
        """Keycloak's entry for the Stream once it holds exactly `kids`."""
        e = self.admin("state", {"realm": self.h.realm, "aliases": [Host.client_id(stream)]})["streams"][Host.client_id(stream)]
        return e if e["idp"] and e["idp"]["kids"] == kids else None

    def removed(self, stream: str) -> dict[str, Any] | None:
        e = self.admin("state", {"realm": self.h.realm, "aliases": [Host.client_id(stream)]})["streams"][Host.client_id(stream)]
        return e if not e["idp"] and not e["client"] else None

    @staticmethod
    def age(result: Mapping[str, Any]) -> int:
        """Age of the presented assertion at the exchange, in seconds."""
        return int(result.get("at", 0)) - int((result.get("assertion") or {}).get("iat") or 0)

    @contextlib.contextmanager
    def controller_held(self) -> Iterator[None]:
        """Stops the controller for the duration, so nothing is registered in between; its log so
        far is kept for the run's summary."""
        ns = self.h.ns_ctrl
        self.controller_logs.append(kubectl("logs", "deployment/workspace-controller", "-n", ns, "--tail=-1", check=False))
        kubectl("scale", "deployment/workspace-controller", "-n", ns, "--replicas=0")
        wait_for("controller stopped", lambda: not kubectl("get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=workspace-controller", "-o", "name", check=False).strip(), 180, 2)
        try:
            yield
        finally:
            kubectl("scale", "deployment/workspace-controller", "-n", ns, "--replicas=1")
            kubectl("rollout", "status", "deployment/workspace-controller", "-n", ns, "--timeout=240s", timeout=260)

    def prove(self, streams: bool = True) -> None:
        h = self.h
        if not self.ca_pem:
            self.read_keycloak()
        if not streams:
            self.prove_controller_identity()
            return
        a, b = h.streams
        aliases = [Host.client_id(s) for s in h.streams]
        settle = SETTLE_SECONDS

        # 1. Registration by the controller from each virtual API server's key set.
        kids = {s: self.virtual_kids(s) for s in h.streams}

        def registered() -> dict[str, Any] | None:
            st = self.admin("state", {"realm": h.realm, "aliases": aliases})["streams"]
            for s in h.streams:
                e = st[Host.client_id(s)]
                if not e["idp"] or not e["client"] or e["idp"]["issuer"] != h.stream_issuer(s) or e["idp"]["kids"] != kids[s]:
                    return None
            return st

        st = wait_for("the controller's registration of both Streams", registered, settle)
        ok = all(st[Host.client_id(s)]["client"] == {"authenticator": "federated-jwt", "issuerAlias": Host.client_id(s), "subject": "system:serviceaccount:default:workload"} for s in h.streams)
        self.record("controller registered each Stream's issuer and key set", ok, virtualKids=kids, keycloak=st)

        # 1a. A person's way in, through the login client the controller just registered.
        self.prove_people()

        # 1b. Applications (SPEC.md section 5.9, U32): the namespace label makes the controller
        # create `stream-<b>-apps`; a person logs in through it and its removal removes the client.
        self.prove_applications(b)

        # 2. Workloads inside the virtual clusters. The second Stream holds the Role that lets its
        # workload request a token for its own service account; its reuse pod starts now.
        for s in h.streams:
            with self.virtual(s) as vk:
                vk("apply", "-f", "-", stdin=yaml.safe_dump_all(self.workload_docs("workload", "idle")))
        with self.virtual(b) as vk:
            reuse_cfg = {
                "tokenUrl": h.token_url, "clientId": Host.client_id(b), "tokenFile": TOKEN_FILE,
                "repeatAfterSeconds": h.repeat_after, "maxAgeSeconds": TOKEN_SECONDS,
                "audience": h.issuer, "expirationSeconds": TOKEN_SECONDS,
            }
            vk("apply", "-f", "-", stdin=yaml.safe_dump_all(self.token_request_role() + self.workload_docs("reuse", "reuse", reuse_cfg)[-1:]))
        for s, pod in ((a, "workload"), (b, "workload"), (b, "reuse")):
            wait_for(f"{pod} in {s} running", lambda s=s, pod=pod: kubectl("get", "pod", self.host_pod(s, pod), "-n", Host.stream_ns(s), "-o", "jsonpath={.status.phase}", check=False).strip() == "Running", 300)
        own = self.exchange_in(a, "workload", Host.client_id(a))
        self.record(
            "workload exchanges its projected token for a realm token",
            own["status"] == 200 and own["assertion"]["iss"] == h.stream_issuer(a) and own["access"]["azp"] == Host.client_id(a) and own["access"]["iss"] == h.issuer,
            result=own,
        )
        cross = self.exchange_in(b, "workload", Host.client_id(a))
        self.record("second Stream's workload refused as the first Stream's client", cross["status"] in (400, 401) and "access" not in cross, result=cross)
        own_b = self.exchange_in(b, "workload", Host.client_id(b))
        self.record("second Stream's workload accepted as its own client", own_b["status"] == 200, result=own_b)

        # 2a. TokenRequest for the own service account: the namespaced Role allows it, nothing else.
        tr_a, tr_b = self.token_request_in(a, "workload"), self.token_request_in(b, "workload")
        fresh_claims = tr_b.get("token") or {}
        self.record(
            "TokenRequest for the own service account: refused without the Role (403), issued with it for the issuer and 600 s",
            tr_a["status"] == 403 and tr_b["status"] == 201 and fresh_claims.get("aud") == [h.issuer]
            and fresh_claims.get("iss") == h.stream_issuer(b) and fresh_claims.get("sub") == f"system:serviceaccount:default:{WORKLOAD_SA}"
            and fresh_claims.get("exp", 0) - fresh_claims.get("iat", 0) == TOKEN_SECONDS,
            withoutRole=tr_a, withRole=tr_b,
        )

        # 2b. The reuse rule inside the token's age: the long-running pod presents its mounted token twice.
        def reuse_log(until: str) -> list[dict[str, Any]] | None:
            out = kubectl("logs", self.host_pod(b, "reuse"), "-n", Host.stream_ns(b), "-c", "main", check=False)
            lines = [json.loads(x) for x in out.splitlines() if x.startswith("{")]
            return lines if any(x["event"] == until or x.get("step") == until for x in lines) else None

        log = wait_for("the reuse pod's second exchange", lambda: reuse_log("mounted again"), h.repeat_after + 300, 10)
        ex = {x["step"]: x for x in log if x["event"] == "exchange"}
        m1, m2 = ex.get("mounted", {}), ex.get("mounted again", {})
        self.record(
            "reuse: the same mounted token accepted twice within its age",
            m1.get("status") == 200 and m2.get("status") == 200 and m1.get("assertionSha") == m2.get("assertionSha") and self.age(m2) < TOKEN_SECONDS,
            log=log,
        )

        # 3. The controller's own identity: Git exchange without, admin exchange with the scope.
        self.prove_controller_identity()

        # 4. Rotation of the first Stream's signing key (SPEC.md section 7.1).
        one = self.rotation(a, kids[a])

        # 5. Sleep keeps the registration; 6. detach removes both objects.
        fresh = self.mint(a)
        self.set_lifecycle(a, "sleeping")
        wait_for(f"vc-{a} asleep", lambda: kubectl("get", "pod", f"vc-{a}-0", "-n", Host.stream_ns(a), "-o", "name", check=False).strip() == "", 300)
        time.sleep(SETTLE_SECONDS)
        st = self.admin("state", {"realm": h.realm, "aliases": [Host.client_id(a)]})["streams"][Host.client_id(a)]
        r = self.exchange_in(a, "workload", Host.client_id(a), fresh)
        self.record("sleeping: registration kept, token accepted while the control plane is down", bool(st["idp"] and st["client"] and st["idp"]["kids"] == one) and r["status"] == 200, keycloak=st, result=r)
        self.set_lifecycle(a, "detached")
        st = wait_for("detach removed both objects", lambda: self.removed(a), settle)
        r = self.exchange_in(a, "workload", Host.client_id(a), fresh)
        self.record("detached: provider and client removed, a token within its age refused (401)", r["status"] == 401 and self.age(r) < TOKEN_SECONDS - 5, keycloak=st, result=r)

        # 7. Past Keycloak's age the mounted token is refused; a fresh token from TokenRequest is
        # accepted, accepted again within its age and refused past it.
        log = wait_for("the reuse pod's run", lambda: reuse_log("done"), 2 * (TOKEN_SECONDS + h.repeat_after) + 300, 15)
        ex = {x["step"]: x for x in log if x["event"] == "exchange"}
        mounted, past = ex.get("mounted", {}), ex.get("mounted past the age", {})
        self.record(
            "reuse: the mounted token, issued for ten years by vCluster 0.37.7 and never refreshed, is refused past the age of 600 s",
            past.get("status") == 400 and past.get("reason") == AGE_REFUSAL and past.get("assertionSha") == mounted.get("assertionSha") and self.age(past) > TOKEN_SECONDS,
            mountedLifetimeSeconds=(mounted.get("assertion") or {}).get("exp", 0) - (mounted.get("assertion") or {}).get("iat", 0), result=past,
        )
        tr = next((x for x in log if x["event"] == "token request"), {})
        f1, f2, f3 = (ex.get(k, {}) for k in ("fresh", "fresh again", "fresh past the age"))
        self.record(
            "reuse: a fresh token from TokenRequest is accepted, accepted again within its age and refused past it",
            tr.get("status") == 201 and f1.get("status") == 200 and f2.get("status") == 200
            and f1.get("assertionSha") == f2.get("assertionSha") == f3.get("assertionSha") and f1.get("assertionSha") != mounted.get("assertionSha")
            and self.age(f2) < TOKEN_SECONDS and f3.get("status") == 400 and bool(f3.get("reason")) and self.age(f3) > TOKEN_SECONDS,
            tokenRequest=tr, fresh=f1, freshAgain=f2, freshPastTheAge=f3,
        )

        # 8. The controller's log over the whole run, and its last word on the second Stream.
        self.set_lifecycle(b, "detached")
        wait_for("second Stream detached", lambda: self.removed(b), settle)
        logs = "\n".join(self.controller_logs + [kubectl("logs", "deployment/workspace-controller", "-n", h.ns_ctrl, "--tail=-1")])
        events: dict[str, int] = {}
        errors = []
        for line in logs.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            ev = str(rec.get("fields", rec).get("event", rec.get("event", "")))
            events[ev] = events.get(ev, 0) + 1
            if str(rec.get("level", "")).upper() in ("ERROR", "WARN"):
                errors.append({k: rec.get("fields", rec).get(k) for k in ("event", "error_code", "detail", "stream")})
        self.record("controller log over the run", True, events=events, warningsAndErrors=errors[:20])

    def prove_applications(self, stream: str) -> None:
        h = self.h
        client_id = f"{Host.client_id(stream)}-apps"
        redirect = f"https://{stream}.{h.app_domain}/oauth2/callback"
        # The group `prove_people` made for this Stream's access mode, the application's one role.
        group = f"/{h.installation}/{stream}/{h.access(stream)}"

        def apps_client() -> dict[str, Any] | None:
            return self.admin("apps_state", {"realm": h.realm, "clientId": client_id})["client"]

        kubectl("label", "ns", Host.stream_ns(stream), f"{h.label_prefix}/applications=true", "--overwrite")
        client = wait_for(f"the controller's {client_id}", apps_client, SETTLE_SECONDS)
        self.record(
            "applications: the controller created the public PKCE client with only the Stream's callback",
            client == {
                "publicClient": True, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                "redirectUris": [redirect], "role": "app-login", "pkceMethod": "S256",
                "mappers": ["app-groups", "app-human", "app-preferred-username"],
            },
            client=client,
        )
        person_username = f"{h.prefix}-person-{secrets.token_hex(3)}"
        login = self.admin("person_login", {
            "realm": h.realm, "clientId": client_id, "redirectUri": redirect, "group": group,
            "groupClaim": GROUP_CLAIM, "username": person_username,
        })
        claims = login.get("claims") or {}
        self.record(
            "applications: a person logs in through the client with the proxy's fixed non-secret value; the ID token names the person's group, both tokens carry preferred_username, the access token no group, human, 900 s, and no Stream audience",
            login.get("ok") is True and login.get("tokenStatus") == 200 and claims.get("azp") == client_id
            and group in (claims.get("idTokenGroups") or []) and claims.get("groups") is None
            and claims.get("preferredUsername") == person_username
            and claims.get("idTokenPreferredUsername") == person_username
            and claims.get("human") is True and claims.get("lifetime") == 900
            and Host.client_id(stream) not in claims.get("aud", []),
            result=login,
        )
        # The chart's proxy itself, with the identity CA declared as in every installation of the base (#132).
        ns = Host.stream_ns(stream)
        apply(self.apps_login_docs(stream))
        started = kubectl("rollout", "status", "deployment/apps-login", "-n", ns, "--timeout=180s", check=False, timeout=200)
        available = kubectl("get", "deployment/apps-login", "-n", ns, "-o", "jsonpath={.status.availableReplicas}", check=False).strip()
        why: dict[str, Any] = {}
        if available != "1":
            # The reason, kept in the evidence before teardown deletes the namespace.
            pods = json.loads(kubectl("get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=apps-login", "-o", "json", check=False) or "{}")
            why["containers"] = [
                {"pod": p["metadata"]["name"], "container": s["name"], "state": {k: {f: v.get(f) for f in ("reason", "message", "exitCode")} for k, v in (s.get("state") or {}).items() if k != "running"}}
                for p in pods.get("items", [])
                for s in (p.get("status", {}).get("initContainerStatuses") or []) + (p.get("status", {}).get("containerStatuses") or [])
            ]
            events = json.loads(kubectl("get", "events", "-n", ns, "--sort-by=.lastTimestamp", "-o", "json", check=False) or "{}")
            why["events"] = [f"{e.get('type')} {e.get('reason')} {e['involvedObject'].get('name')}: {e.get('message')}" for e in events.get("items", [])[-20:]]
        self.record("applications: the chart's login proxy starts with the declared identity CA and is available", available == "1", rollout=started.strip()[-400:], **why)
        kubectl("delete", "deployment/apps-login", "configmap/apps-login-ca", "-n", ns, "--ignore-not-found", "--wait=true")
        kubectl("label", "ns", ns, f"{h.label_prefix}/applications-")
        wait_for(f"{client_id} removed with the declaration", lambda: apps_client() is None, SETTLE_SECONDS)
        self.record("applications: removing the declaration removed the client", apps_client() is None)

    def rotation(self, stream: str, before: list[str]) -> list[str]:
        """Rotates the Stream's signing key and returns the key ids left. Right after each step a
        token is minted and exchanged, before any registration: none may be refused. 1, publish:
        the new key is verified beside the old one, signing stays with the old; the controller's
        re-read puts both into Keycloak. 2, switch: signing moves to the new key, with the
        controller stopped. 3, retire: the new key is the only one. The planted fault publishes
        and switches in one step, so its token is refused."""
        h = self.h
        cid = Host.client_id(stream)
        settle = SETTLE_SECONDS
        if self.fault == "two-step-rotation":
            old_token = self.mint(stream)
            with self.controller_held():
                self.rotate(stream, "publish-and-switch")
                r = self.exchange_in(stream, "workload", cid, self.mint(stream))
            two = self.virtual_kids(stream)
            self.record("rotation in two steps: publish and switch at once, a token signed right after is accepted", r["status"] == 200, kids=two, result=r)
        else:
            self.rotate(stream, "publish")
            old_token = self.mint(stream)
            r = self.exchange_in(stream, "workload", cid, old_token)
            two = self.virtual_kids(stream)
            self.record(
                "rotation 1, publish: the new key verified beside the old one, a token signed right after with the old key is accepted",
                len(two) == 2 and set(before) < set(two) and r["kid"] == before[0] and r["status"] == 200,
                kids=two, result=r,
            )
            st = wait_for("both keys registered", lambda: self.registered_kids(stream, two), settle)
            self.record("rotation 1: the identity service holds both keys, by the controller's re-read", True, keycloak=st)
            with self.controller_held():
                self.rotate(stream, "switch")
                r = self.exchange_in(stream, "workload", cid, self.mint(stream))
            new_kid = next(k for k in two if k not in before)
            self.record(
                "rotation 2, switch: signing moves to the new key, a token signed right after is accepted with the controller stopped",
                self.virtual_kids(stream) == two and r["kid"] == new_kid and r["status"] == 200,
                result=r,
            )
        new_kid = next(k for k in two if k not in before)
        self.rotate(stream, "retire")
        r = self.exchange_in(stream, "workload", cid, self.mint(stream))
        one = self.virtual_kids(stream)
        self.record("rotation 3, retire: the new key is the only one, a token signed right after is accepted", one == [new_kid] and r["kid"] == new_kid and r["status"] == 200, kids=one, result=r)
        st = wait_for("retired key removed", lambda: self.registered_kids(stream, one), settle)
        r = self.exchange_in(stream, "workload", cid, old_token)
        self.record(
            "retired: the old key is gone from the identity service, a token it signed is refused within its age (401)",
            r["kid"] == before[0] and r["status"] == 401 and self.age(r) < TOKEN_SECONDS - 5,
            keycloak=st, result=r,
        )
        return one

    def rotate(self, stream: str, step: str) -> None:
        """One step of a signing-key rotation; each restarts the control plane, and the private
        keys travel only through stdin. `publish`: a mounted Secret holds the new key, and the API
        server verifies the old and the new public key while it signs with the old one;
        `switch`: it signs with the new key; `publish-and-switch`: both at once (the planted
        fault); `retire`: the new key becomes the only key in `vc-<name>-certs`."""
        ns = Host.stream_ns(stream)
        if step in ("publish", "publish-and-switch"):
            old_pub = base64.b64decode(kubectl("get", "secret", f"vc-{stream}-certs", "-n", ns, "-o", "jsonpath={.data.sa\\.pub}"))
            self.next_key = self.make_sa_key()
            key, pub = self.next_key
            create_secret(ns, self.sa_next_secret, {"sa.key": key, "verify.pub": old_pub + pub})
        if step == "retire":
            key, pub = self.next_key
            patch = {"data": {"sa.key": base64.b64encode(key).decode(), "sa.pub": base64.b64encode(pub).decode()}}
            kubectl("patch", "secret", f"vc-{stream}-certs", "-n", ns, "--type=merge", "--patch-file=/dev/stdin", stdin=json.dumps(patch))
            self.helm_vcluster(stream, self.vcluster_values(stream, "active"))
        else:
            sign_new = step != "publish"
            self.helm_vcluster(stream, self.vcluster_values(stream, "active", lambda v: self.sa_next_values(v, sign_new)))
        kubectl("rollout", "status", f"statefulset/vc-{stream}", "-n", ns, "--timeout=420s", timeout=440)
        self.wait_control_plane(stream)
        if step == "retire":
            kubectl("delete", "secret", self.sa_next_secret, "-n", ns)

    @property
    def sa_next_secret(self) -> str:
        return f"{self.h.prefix}-sa-next"

    def sa_next_values(self, values: dict[str, Any], sign_new: bool) -> None:
        """vCluster 0.37.7 replaces its own flag of the same name with each of these."""
        cp = values.setdefault("controlPlane", {})
        persistence = cp.setdefault("statefulSet", {}).setdefault("persistence", {})
        persistence.setdefault("addVolumes", []).append({"name": "sa-next", "secret": {"secretName": self.sa_next_secret}})
        persistence.setdefault("addVolumeMounts", []).append({"name": "sa-next", "mountPath": "/etc/sa-next", "readOnly": True})
        api = cp.setdefault("distro", {}).setdefault("k8s", {}).setdefault("apiServer", {})
        api.setdefault("extraArgs", []).append("--service-account-key-file=/etc/sa-next/verify.pub")
        if sign_new:
            api["extraArgs"].append("--service-account-signing-key-file=/etc/sa-next/sa.key")

    def set_lifecycle(self, stream: str, lifecycle: str) -> None:
        self.helm_vcluster(stream, self.vcluster_values(stream, lifecycle))
        kubectl("label", "ns", Host.stream_ns(stream), f"{self.h.label_prefix}/lifecycle={lifecycle}", "--overwrite")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("phase", choices=["up", "prove", "down", "run"])
    parser.add_argument("--host-file", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--no-streams", action="store_true", help="only the realm and the controller's identity, no Stream namespaces")
    parser.add_argument("--plant-fault", choices=FAULTS, help="a fault the run must catch: the controller with assertion reuse off, or a rotation in two steps")
    args = parser.parse_args(argv)
    probe = Probe(Host(args.host_file), fault=args.plant_fault)
    failed = False

    def terminated(signum: int, _frame: Any) -> None:
        raise ProbeError(f"terminated by signal {signum}")

    stops = (signal.SIGTERM, signal.SIGHUP)
    for sig in stops:
        signal.signal(sig, terminated)
    try:
        if args.phase in ("up", "run"):
            probe.up(streams=not args.no_streams)
        if args.phase in ("prove", "run"):
            probe.prove(streams=not args.no_streams)
    except (ProbeError, subprocess.TimeoutExpired) as err:
        failed = True
        print(json.dumps({"step": "failure", "ok": False, "error": str(err)}), flush=True)
    finally:
        # The teardown runs to its end once it has started.
        for sig in stops:
            signal.signal(sig, signal.SIG_IGN)
        if args.phase in ("down", "run"):
            left = probe.down()
            failed = failed or any(left.values())
        if args.evidence:
            args.evidence.write_text(json.dumps(probe.evidence, indent=2, sort_keys=True), encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
