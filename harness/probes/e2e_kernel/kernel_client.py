# Feature: WS10a, WS8a, WS8b, WS8c
"""Native pinned nexus_v2 (c81cb026) kernel-node + key-stand-in launcher and TLS 1.3 SPIFFE mTLS client."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import time
from typing import Any, Mapping, Sequence

from harness.probes.e2e_kernel.pki import (
    EphemeralE2ePki,
    canonical_sha256_ref,
    extract_x509_uri_sans,
)


CAPABILITY_NAME = "kestrel.approve"
CAPABILITY_RUN_SUBJECT = "run.kestrel.approve"
STARTER_SUBJECT = "e2e-starter"
REVIEWER_SUBJECT = "e2e-reviewer"
OPERATOR_SUBJECT = "e2e-operator"
NO_READS_SUBJECT = "e2e-no-reads"
CONSENT_ROLE = "reviewer"
TOOL_PROBE_ACTION = "tool-probe"
ACT_ACTION = "CommitRecord"
OBJECT_TYPE = "kestrel:Record"
CONSENT_WINDOW_MS = 1_000_000_000_000


def build_e2e_capability_declaration() -> dict[str, Any]:
    """Minimal capability declaration entering consent-held `review` state on begin."""
    return {
        "states": {
            "review": {"kind": "act", "actions": [ACT_ACTION]},
            "done": {"kind": "end"},
            "declined": {"kind": "end"},
        },
        "transitions": [
            ["start", "started", "", "review"],
            ["review", "act-done", "", "done"],
            ["review", "refused", "", "declined"],
        ],
        "objects": [],
        "stock": [],
        "rule_tables": [],
        "calls_per_run": 10,
        "run_data_bytes": 65536,
    }


def build_e2e_capability_table() -> dict[str, Any]:
    """Dispatch/1 table matching `build_e2e_capability_declaration()`."""
    end_node = {"instruction": {"kind": "done", "result": {}}, "next": []}
    return {
        "start": [{"event": "started", "to": "review"}],
        "states": {
            "review": {
                "instruction": {
                    "kind": "act",
                    "action": ACT_ACTION,
                    "input": {},
                    "deadline": "1970-01-01T00:00:01Z",
                },
                "next": [
                    {"event": "act-done", "to": "done"},
                    {"event": "refused", "to": "declined"},
                ],
            },
            "done": end_node,
            "declined": end_node,
        },
    }


def capability_version_digest() -> str:
    """Computes the exact `sha256:<64-hex>` version reference pinned by `POST /v1/begin`."""
    return canonical_sha256_ref(build_e2e_capability_declaration())


def build_native_kernel_node_input(
    *,
    factory: str,
    trust_domain: str,
    kernel_svid: str,
    controller_svid: str,
    gateway_svid: str,
    stream_svid_pattern: str,
    spiffe_bundle_path: str,
    kernel_cert_path: str,
    kernel_key_path: str,
    svid_dir_path: str,
    forge_repo_slug: str,
    forge_endpoint: str,
    edge_issuer: str,
    edge_audience: str,
    edge_keys: Mapping[str, Any],
    key_service_endpoint: str,
    node_public_hex: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Builds 100% native pinned `nexus_v2` (`c81cb026`) `node-input.json` and `CellKeyList` (zero bridge shim)."""
    gate_rules = {
        "classes": {
            "docs/readme.md": 0,
            "installation.yaml": 3,
            "tombstones.yaml": 3,
        },
        "names": {
            "evidenz.code.approved": "int",
            "evidenz.code.unsigned": "int",
            "evidenz.code.checks.ci": "text",
        },
        "required": {
            "code": ["workspace-code", "workspace-reviewed"],
        },
        "rules": [
            {
                "gilt": 'art == "code"',
                "meldung": "commits must be signed and ci check status must succeed",
                "name": "workspace-code",
                "regel": 'evidenz.code.unsigned == 0 && evidenz.code.checks.ci == "success"',
            },
            {
                "gilt": 'art == "code"',
                "meldung": "at least one peer approval is required",
                "name": "workspace-reviewed",
                "regel": "klasse < 2 || evidenz.code.approved >= 1",
            },
            {
                "gilt": 'art == "code" && klasse >= 3',
                "meldung": "risk class 3 changes require at least two peer approvals",
                "name": "workspace-class3-two-approvals",
                "regel": "evidenz.code.approved >= 2",
            },
        ],
    }

    keys_list = {
        "keys": [
            {
                "from": "1970-01-01T00:00:00Z",
                "id": "node-1",
                "kinds": ["gate", "checkpoint", "report"],
                "public": node_public_hex,
                "scheme": "ed25519",
            }
        ]
    }

    authority_rows: list[dict[str, Any]] = []
    for subj in (CAPABILITY_RUN_SUBJECT, STARTER_SUBJECT):
        authority_rows.append(
            {
                "subject": subj,
                "capability": CAPABILITY_NAME,
                "state": "review",
                "action": ACT_ACTION,
                "object_type": "",
                "row_rule": "",
                "way": "direkt",
                "class": 2,
            }
        )
        authority_rows.append(
            {
                "subject": subj,
                "capability": CAPABILITY_NAME,
                "state": "review",
                "action": TOOL_PROBE_ACTION,
                "object_type": "",
                "row_rule": "",
                "way": "direkt",
                "class": 2,
            }
        )
        authority_rows.append(
            {
                "subject": subj,
                "capability": CAPABILITY_NAME,
                "state": "done",
                "action": "unused-probe",
                "object_type": "",
                "row_rule": "",
                "way": "direkt",
                "class": 2,
            }
        )
    authority_rows.append(
        {
            "subject": STARTER_SUBJECT,
            "capability": CAPABILITY_NAME,
            "state": "review",
            "action": "Begin",
            "object_type": "",
            "row_rule": "",
            "way": "direkt",
            "class": 1,
            "kind": "start",
        }
    )

    calls: list[dict[str, Any]] = [
        # Least-privilege controller SPIFFE subject: ONLY the 5 controller calls (NO `budgets`).
        {"call": "gate", "capability": "", "object_type": "code", "subject": controller_svid},
        {
            "call": "usage-append",
            "capability": "",
            "object_type": factory,
            "subject": controller_svid,
            "tasks": ["betrieb/{stream}"],
        },
        {"call": "stream-open", "capability": "", "object_type": factory, "subject": controller_svid},
        {"call": "stream-quiesce", "capability": "", "object_type": factory, "subject": controller_svid},
        {"call": "stream-resume", "capability": "", "object_type": factory, "subject": controller_svid},
        # Separate audit/operator subject owns `budgets` readback and `checkpoint`.
        {
            "call": "budgets",
            "capability": "",
            "object_type": factory,
            "subject": OPERATOR_SUBJECT,
            "tasks": ["betrieb/{stream}"],
        },
        {"call": "checkpoint", "capability": "", "object_type": "", "subject": OPERATOR_SUBJECT},
        # Stream-bound SPIFFE pattern (`#137`, `N55d`): allowed ONLY Stream-scoped reads
        # (`project`, `fold`, `records`, matching `streams.reads` in the kernel chart), NEVER `gate` or `mode`.
        {"call": "project", "capability": CAPABILITY_NAME, "object_type": "", "subject": stream_svid_pattern},
        {"call": "fold", "capability": CAPABILITY_NAME, "object_type": "", "subject": stream_svid_pattern},
        {"call": "records", "capability": CAPABILITY_NAME, "object_type": "", "subject": stream_svid_pattern},
        # Phase 5 capability run & gateway rights (including explicit read rights required by kernel #173 / N55d).
        {"call": "authorize", "capability": CAPABILITY_NAME, "object_type": "", "subject": gateway_svid},
        {"call": "holds", "capability": "", "object_type": factory, "subject": REVIEWER_SUBJECT},
        {"call": "holds", "capability": "", "object_type": factory, "subject": STARTER_SUBJECT},
        {"call": "unused", "capability": CAPABILITY_NAME, "object_type": "", "subject": STARTER_SUBJECT},
        {"call": "stop", "capability": CAPABILITY_NAME, "object_type": "", "subject": STARTER_SUBJECT},
        {"call": "project", "capability": CAPABILITY_NAME, "object_type": "", "subject": STARTER_SUBJECT},
        {"call": "fold", "capability": CAPABILITY_NAME, "object_type": "", "subject": STARTER_SUBJECT},
        {"call": "records", "capability": CAPABILITY_NAME, "object_type": "", "subject": STARTER_SUBJECT},
        {"call": "mode", "capability": "", "object_type": factory, "subject": STARTER_SUBJECT},
        {"call": "project", "capability": CAPABILITY_NAME, "object_type": "", "subject": REVIEWER_SUBJECT},
        {"call": "fold", "capability": CAPABILITY_NAME, "object_type": "", "subject": REVIEWER_SUBJECT},
        {"call": "records", "capability": CAPABILITY_NAME, "object_type": "", "subject": REVIEWER_SUBJECT},
        {"call": "mode", "capability": "", "object_type": factory, "subject": REVIEWER_SUBJECT},
        {"call": "project", "capability": CAPABILITY_NAME, "object_type": "", "subject": OPERATOR_SUBJECT},
        {"call": "fold", "capability": CAPABILITY_NAME, "object_type": "", "subject": OPERATOR_SUBJECT},
        {"call": "records", "capability": CAPABILITY_NAME, "object_type": "", "subject": OPERATOR_SUBJECT},
        {"call": "mode", "capability": "", "object_type": factory, "subject": OPERATOR_SUBJECT},
    ]

    zero_sha = "sha256:" + ("0" * 64)
    node_input = {
        "authority": {
            "capabilities": [
                {
                    "id": CAPABILITY_NAME,
                    "run": CAPABILITY_RUN_SUBJECT,
                    "class": 2,
                    "class_bound": 3,
                }
            ],
            "rows": authority_rows,
        },
        "capabilities": [
            {
                "name": CAPABILITY_NAME,
                "version": "1.0.0",
                "attempts": 3,
                "consent": {"roles": [CONSENT_ROLE], "window": CONSENT_WINDOW_MS},
                "ceilings": {},
                "carrier": "dispatch/1",
                "declaration": build_e2e_capability_declaration(),
                "table": build_e2e_capability_table(),
            }
        ],
        "bindings": [
            {
                "name": "kestrel-binding",
                "system": "system:kestrel",
                "level": 0,
                "backends": [{"level": 0, "adapter": "kestrel-mock"}],
                "types": [
                    {
                        "type": OBJECT_TYPE,
                        "class": 2,
                        "read": True,
                        "acts": [
                            {
                                "action": ACT_ACTION,
                                "idempotency": "natural-key",
                                "reconcile": True,
                            }
                        ],
                    }
                ],
                "failure": {"timeout": 1000, "retry": {"max": 1}},
                "contract": zero_sha,
            }
        ],
        "adapters": {
            "kestrel-mock": {
                "at": "127.0.0.1:9",
                "id": f"spiffe://{trust_domain}/adapter/mock",
            }
        },
        "svid": svid_dir_path,
        "flow": {
            "classes": ["normal", "vertraulich"],
            "types": {OBJECT_TYPE: {"class": "normal", "person": False}},
            "model": "normal",
            "bindings": {"kestrel-binding": "normal"},
        },
        "calls": calls,
        "chains": {
            "budget": "budget/{task}",
            "evidence": "evidenz/{factory}",
            "hold": "hold/{factory}/{id}",
            "install": "installation",
            "lease": "lease/{factory}/{id}",
            "mode": "modus/{factory}",
            "pointer": "zeiger/{factory}/{stream}/{capability}/{major}",
            "reservation": "reservierung/{factory}/{task}",
            "run": "ausfuehrung/{factory}/{stream}/{capability}/{run}",
            "scope": "bereich/{factory}",
            "stream": "stream/{factory}/{stream}",
            "task": "c-{capability}",
            "usage": "verbrauch/{factory}/{task}",
        },
        "usage_kinds": {
            "host_cpu": "mcpu-s",
            "host_mem": "mib-s",
            "host_storage": "gib-h",
            "host_own_node": "node-s",
        },
        "reservation_deadline": 60000,
        "edge": {
            "audience": edge_audience,
            "digest": canonical_sha256_ref(edge_keys),
            "issuer": edge_issuer,
            "keys": dict(edge_keys),
        },
        "forge": {
            "repositories": [forge_repo_slug],
            "endpoint": forge_endpoint,
            "name": "forge.test",
            "bundle": spiffe_bundle_path,
        },
        "workloads": {
            "trust_domain": trust_domain,
            "bundle": spiffe_bundle_path,
            "certificate": kernel_cert_path,
            "key": kernel_key_path,
        },
        "spiffe_id": kernel_svid,
        "gate": {
            "digest": canonical_sha256_ref(gate_rules),
            "rules": gate_rules,
        },
        "key_service": {
            "endpoint": key_service_endpoint,
            "key": "node-1",
        },
        "keys": {
            "digest": canonical_sha256_ref(keys_list),
            "list": keys_list,
        },
        "latch": {"failures": 3, "window": 90000},
        "origin": f"{trust_domain}/journal",
        "watch": {"baseline": 500, "runs": 3},
    }
    return node_input, keys_list


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(port: int, timeout_secs: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


class _SpiffeTls13Connection(http.client.HTTPSConnection):
    """TLS 1.3 HTTPS connection validating the kernel server's exact SPIFFE URI SAN."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        context: ssl.SSLContext,
        expected_server_spiffe_id: str,
        timeout: float = 15.0,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._expected_spiffe_id = expected_server_spiffe_id
        self.peer_uri_sans: tuple[str, ...] = ()

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout)
        tls_sock = self._context.wrap_socket(raw_sock, server_hostname="kernel.spiffe.invalid")
        peer_der = tls_sock.getpeercert(binary_form=True)
        if not peer_der:
            tls_sock.close()
            raise ssl.SSLError("kernel-node presented no peer X.509 certificate")
        sans = extract_x509_uri_sans(peer_der)
        self.peer_uri_sans = sans
        if self._expected_spiffe_id not in sans:
            tls_sock.close()
            raise ssl.SSLError(
                f"kernel-node server SVID SAN mismatch: expected {self._expected_spiffe_id!r}, got {sans!r}"
            )
        self.sock = tls_sock


@dataclass(frozen=True)
class KernelHttpResponse:
    """Raw HTTP response returned by live `nexus_v2` `kernel-node`."""

    status: int
    body_text: str
    body_json: Any
    peer_uri_sans: tuple[str, ...] = ()


class NativeKernelStack:
    """Manages real compiled `nexus_v2@c81cb026` `key-stand-in` + `kernel-node` over SPIFFE mTLS."""

    def __init__(
        self,
        *,
        work_dir: Path,
        kernel_node_bin: Path,
        key_stand_in_bin: Path,
        pki: EphemeralE2ePki,
        factory: str,
        forge_repo_slug: str,
        forge_endpoint: str,
    ) -> None:
        self.work_dir = work_dir
        self.kernel_node_bin = kernel_node_bin
        self.key_stand_in_bin = key_stand_in_bin
        self.pki = pki
        self.factory = factory
        self.forge_repo_slug = forge_repo_slug
        self.forge_endpoint = forge_endpoint

        self._stand_in: subprocess.Popen[str] | None = None
        self._kernel_node: subprocess.Popen[bytes] | None = None
        self._stderr_file: Any = None
        self.stderr_path = work_dir / "kernel-node.stderr"
        self.key_list_path = work_dir / "cell-key-list.json"
        self.node_input_path = work_dir / "node-input.json"
        self.listen_port: int = 0
        self.node_public_hex: str = ""
        self.key_service_endpoint: str = ""

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.listen_port}"

    def start(self) -> None:
        try:
            # 1. Start real `key-stand-in 127.0.0.1:0 node-1` and read JSON startup line.
            self._stand_in = subprocess.Popen(
                [str(self.key_stand_in_bin), "127.0.0.1:0", "node-1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            assert self._stand_in.stdout is not None
            try:
                first_line = self._stand_in.stdout.readline().strip()
            finally:
                self._stand_in.stdout.close()
            if not first_line:
                raise RuntimeError("key-stand-in exited without emitting startup JSON")
            info = json.loads(first_line)
            self.key_service_endpoint = str(info["endpoint"])
            self.node_public_hex = str(info["keys"][0]["public"])

            # 2. Prepare adapter SVID dir expected by `node_input["svid"]`.
            svid_dir = self.work_dir / "kernel-adapter-svid"
            svid_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.pki.kernel_cert_path, svid_dir / "svid.pem")
            shutil.copyfile(self.pki.kernel_key_path, svid_dir / "svid_key.pem")
            shutil.copyfile(self.pki.ca_cert_path, svid_dir / "svid_bundle.pem")

            # 3. Build native `node-input.json` + `CellKeyList`.
            stream_pattern = f"spiffe://{self.pki.trust_domain}/stream/{{stream}}"
            node_input, keys_list = build_native_kernel_node_input(
                factory=self.factory,
                trust_domain=self.pki.trust_domain,
                kernel_svid=self.pki.kernel_svid_id,
                controller_svid=self.pki.controller_svid_id,
                gateway_svid=self.pki.gateway_svid_id,
                stream_svid_pattern=stream_pattern,
                spiffe_bundle_path=str(self.pki.ca_cert_path),
                kernel_cert_path=str(self.pki.kernel_cert_path),
                kernel_key_path=str(self.pki.kernel_key_path),
                svid_dir_path=str(svid_dir),
                forge_repo_slug=self.forge_repo_slug,
                forge_endpoint=self.forge_endpoint,
                edge_issuer=self.pki.oidc_issuer,
                edge_audience=self.pki.oidc_audience,
                edge_keys=self.pki.edge_keys_doc,
                key_service_endpoint=self.key_service_endpoint,
                node_public_hex=self.node_public_hex,
            )
            self.node_input_path.write_text(json.dumps(node_input, indent=2), encoding="utf-8")
            self.key_list_path.write_text(json.dumps(keys_list, indent=2), encoding="utf-8")

            # 4. Spawn real `kernel-node` (`MemoryJournal`, TLS 1.3 `workloads` SPIFFE mTLS).
            self.listen_port = _find_free_port()
            env = dict(os.environ)
            env.pop("NEXUS_NODE_DATABASE", None)
            env.pop("NEXUS_NODE_BLOBS_S3_BUCKET", None)
            env["NEXUS_NODE_LISTEN"] = f"127.0.0.1:{self.listen_port}"
            env["NEXUS_NODE_INPUT"] = str(self.node_input_path)
            env["NEXUS_NODE_SHUTDOWN_MS"] = "3000"

            self._stderr_file = self.stderr_path.open("wb")
            self._kernel_node = subprocess.Popen(
                [str(self.kernel_node_bin)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=self._stderr_file,
            )
            if not _wait_tcp(self.listen_port, timeout_secs=15.0):
                stderr_text = self.stderr_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(f"kernel-node failed to listen on 127.0.0.1:{self.listen_port}: {stderr_text}")
        except BaseException:
            self.stop_all()
            raise

    def stop_key_stand_in(self) -> None:
        """Stops `key-stand-in` cleanly (used to prove signer-free idempotent replay)."""
        if self._stand_in is not None:
            if self._stand_in.stdout is not None and not self._stand_in.stdout.closed:
                self._stand_in.stdout.close()
            if self._stand_in.poll() is None:
                self._stand_in.terminate()
                try:
                    self._stand_in.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._stand_in.kill()
                    self._stand_in.wait(timeout=5)
        self._stand_in = None

    def stop_kernel_node(self) -> int | None:
        """Stops `kernel-node` via SIGTERM and returns its exit code."""
        rc: int | None = None
        if self._kernel_node is not None:
            if self._kernel_node.poll() is None:
                self._kernel_node.send_signal(signal.SIGTERM)
                try:
                    rc = self._kernel_node.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    self._kernel_node.kill()
                    rc = self._kernel_node.wait(timeout=5)
            else:
                rc = self._kernel_node.returncode
            self._kernel_node = None
        if self._stderr_file is not None:
            self._stderr_file.close()
            self._stderr_file = None
        return rc

    def stop_all(self) -> None:
        self.stop_kernel_node()
        self.stop_key_stand_in()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        client_cert: Path | None = None,
        client_key: Path | None = None,
        bearer_token: str | None = None,
        timeout: float = 15.0,
    ) -> KernelHttpResponse:
        """Sends a real TLS 1.3 HTTP/1.1 request to `kernel-node` verifying server SPIFFE URI SAN."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        # Hostname matching is replaced by strict SPIFFE X.509 URI SAN check in `_SpiffeTls13Connection`.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.pki.ca_cert_path))
        if client_cert is not None and client_key is not None:
            ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))

        headers: dict[str, str] = {"Accept": "application/json", "Connection": "close"}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw_body))
        if bearer_token is not None:
            headers["Authorization"] = f"Bearer {bearer_token}"

        conn = _SpiffeTls13Connection(
            "127.0.0.1",
            self.listen_port,
            context=ctx,
            expected_server_spiffe_id=self.pki.kernel_svid_id,
            timeout=timeout,
        )
        try:
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text.strip() else None
            except json.JSONDecodeError:
                parsed = None
            return KernelHttpResponse(
                status=resp.status,
                body_text=text,
                body_json=parsed,
                peer_uri_sans=conn.peer_uri_sans,
            )
        finally:
            conn.close()


def subject_answer_digest(subject: str) -> str:
    """Computes `hmac-sha256:<64-hex>` subject digest expected by `POST /v1/answer`."""
    return "hmac-sha256:" + hashlib.sha256(subject.encode("utf-8")).hexdigest()
