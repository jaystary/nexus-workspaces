#!/usr/bin/env python3
# Feature: WS-UX-4 — Offline E2E Verification of Gateway Bridge, PVC Isolation, Storage Guard & Delegated Identity (WS-UX-4d, #185)
"""Comprehensive strictly offline E2E verification suite for WS-UX-4d (`#185`):

  1. Signed non-`human: true` `X-Nexus-Delegated-Actor` assertions (HS256 + EdDSA, D19/W5
     `human === false` invariant, D26 zero-PII enforcement, TTL <= 300s, expiry/future/tamper).
  2. Real local TLS 1.3 SPIFFE X.509-SVID mTLS mock `core.gateway` (`/v1/hosted/responses`,
     `/v1/self-hosted/responses`, `/v1/hosted/chat/completions`, `/v1/hosted/systemone`) paired
     with `SpiffeGatewayForwarder`:
       - both `codexMode: pod` (default) and `codexMode: tab` (opt-in `nexus-gateway-token` +
         `nexus-exec`), proving zero provider keys in pod or tab;
       - unconditional stripping of client-supplied `Authorization`, `X-Api-Key`, `Cookie`, and
         forged identity headers;
       - live SPIFFE X.509-SVID hot-reload on cert/key file mtime/inode swap;
       - streaming SSE & JSON Responses API relay;
       - fail-safe `gateway-systemone` routing judge (`0.7`/`0.3` decision table + unconditional
         degradation to `'pod'` without caching on disabled/404/502/503/timeout/unreachable).
  3. In-workspace Git / Forgejo identity:
       - `build_git_identity_env` sanitization & override refusal;
       - real `git-credential-nexus` CLI stdio protocol (`get`/`store`/`erase`) against an
         HMAC-authenticated `LoopbackGitCredentialServer` + `GitPushGrantManager` (single-host
         pinning, repo confinement, human confirmation, <=300s expiry, zero `human: true` JWTs,
         and zero credential files written to disk).
  4. Per-user persistent `/work` PVC manager (`UserWorkPvcManager`):
       - deterministic `work-<owner-sub-hash>` RWO PVC bounded `1Gi..100Gi` in `terminal.namespace`;
       - cross-user uniform `404` ownership isolation & tamper refusal;
       - clean separation of Reset VM (preserves PVC) vs confirmed Wipe `/work` (deletes PVC).
  5. `confidential` RAM-only browser storage guard (`enforce_desktop_storage_policy`):
       - refuses `browser-cache` fail-closed on elevated/`confidential` Streams (including custom
         W7-universal dataClasses) and emits RAM-only Unkernel boot headers + runtime config JSON.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
if str(WORKBENCH_DIR) not in sys.path:
    sys.path.insert(0, str(WORKBENCH_DIR))

from auth import Authenticator, VerifiedIdentity, compute_owner_sub_hash  # noqa: E402
from backends import LocalPtyBackend  # noqa: E402
from broker import TerminalBroker  # noqa: E402
from k8s_backend import KubernetesWarmPoolBackend, SessionPodConfig  # noqa: E402
from session_agent import SessionAgentServer, compute_agent_signature  # noqa: E402
from desktop.delegated_actor import (  # noqa: E402
    DELEGATED_ACTOR_HEADER,
    CachedDelegatedActorHolder,
    DelegatedActorError,
    DelegatedActorProvider,
    DelegatedActorSigner,
    DelegatedActorVerifier,
    load_delegated_actor_signer_from_file,
    mint_delegated_actor,
    verify_delegated_actor,
)
from desktop.exec_9p import EXEC_EXIT, EXEC_START, EXEC_STDOUT, ExecFrameDecoder, encode_exec_frame  # noqa: E402
from desktop.gateway_bridge import (  # noqa: E402
    DEFAULT_AGENT_CONFIG_DIR_NAME,
    GatewayControlServer,
    RoutingVerdictCache,
    SpiffeGatewayForwarder,
    TabGatewayTokenError,
    TabGatewayTokenManager,
    compute_gateway_control_signature,
    generate_agent_configs,
    query_systemone_judge,
    resolve_spiffe_bundle_path,
    write_agent_configs,
)
from desktop.git_credential import (  # noqa: E402
    GitIdentityError,
    GitPushGrantError,
    GitPushGrantManager,
    LoopbackGitCredentialServer,
    build_git_credential_config,
    build_git_identity_env,
    normalize_declared_git_host,
)
from desktop.pvc_manager import (  # noqa: E402
    PvcError,
    PvcNotFoundError,
    UserWorkPvcManager,
    build_user_work_pvc_manifest,
    build_work_volume_pod_patch,
    expected_wipe_confirmation,
    parse_work_volume_size_bytes,
    work_pvc_name_for_owner,
)
from desktop.storage_guard import (  # noqa: E402
    StoragePolicyError,
    enforce_boot_ram_only_fallback,
    enforce_desktop_storage_policy,
)
from desktop.wisp_mux import (  # noqa: E402
    WISP_CLOSE_BLOCKED,
    WISP_PKT_CLOSE,
    WISP_PKT_CONTINUE,
    WISP_PKT_DATA,
    decode_wisp_packet,
    encode_wisp_connect,
    encode_wisp_data,
)
from ws_protocol import OP_BINARY, OP_TEXT, SyncWebSocketClient  # noqa: E402

GIT_CREDENTIAL_HELPER = WORKBENCH_DIR / "desktop" / "git-credential-nexus"
TAB_TOKEN_HELPER = WORKBENCH_DIR / "desktop" / "nexus-gateway-token"
ALICE_HASH = compute_owner_sub_hash("oidc-sub-alice-001")
BOB_HASH = compute_owner_sub_hash("oidc-sub-bob-002")
STREAM_NAME = "alpha-stream"
TRUST_DOMAIN = "trust.example.invalid"
ALICE_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/stream/{STREAM_NAME}"
GATEWAY_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/gateway/core"
SPIFFE_HELPER_TEST_IMAGE = (
    "registry.example.invalid/spiegel/spiffe/spiffe-helper:0.12.3@sha256:"
    "58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f"
)


def _find_openssl() -> str:
    # L6: Prefer PATH openssl before macOS Homebrew fallbacks for cross-platform portability.
    for candidate in (shutil.which("openssl"), "/opt/homebrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl"):
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("openssl binary is required for offline TLS 1.3 SPIFFE mTLS tests")


def _generate_spiffe_pki(tmp_dir: Path, *, serial_hex: str = "1001") -> dict[str, Path]:
    """Generates an ephemeral test CA, TLS 1.3 mock gateway server cert, and SPIFFE X.509-SVID."""
    openssl = _find_openssl()
    ca_key = tmp_dir / "ca.key"
    ca_cert = tmp_dir / "bundle.pem"
    srv_key = tmp_dir / "gateway.key"
    srv_csr = tmp_dir / "gateway.csr"
    srv_cert = tmp_dir / "gateway.pem"
    srv_ext = tmp_dir / "gateway.ext"

    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "1",
            "-subj",
            "/CN=nexus-test-spiffe-ca",
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            openssl,
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=gateway.example.invalid",
        ],
        check=True,
        capture_output=True,
    )
    srv_ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:gateway.example.invalid,IP:127.0.0.1,URI:{GATEWAY_SPIFFE_ID}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-set_serial",
            "0x1000",
            "-out",
            str(srv_cert),
            "-days",
            "1",
            "-extfile",
            str(srv_ext),
        ],
        check=True,
        capture_output=True,
    )

    svid_cert, svid_key = _issue_spiffe_svid(
        tmp_dir,
        ca_cert=ca_cert,
        ca_key=ca_key,
        spiffe_uri=ALICE_SPIFFE_ID,
        prefix="svid_v1",
        serial_hex=serial_hex,
    )
    return {
        "ca_key": ca_key,
        "ca_cert": ca_cert,
        "srv_key": srv_key,
        "srv_cert": srv_cert,
        "svid_cert": svid_cert,
        "svid_key": svid_key,
    }


def _issue_spiffe_svid(
    tmp_dir: Path,
    *,
    ca_cert: Path,
    ca_key: Path,
    spiffe_uri: str,
    prefix: str,
    serial_hex: str,
) -> tuple[Path, Path]:
    openssl = _find_openssl()
    key_path = tmp_dir / f"{prefix}.key"
    csr_path = tmp_dir / f"{prefix}.csr"
    cert_path = tmp_dir / f"{prefix}.pem"
    ext_path = tmp_dir / f"{prefix}.ext"
    subprocess.run(
        [
            openssl,
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(csr_path),
            "-subj",
            "/CN=stream-svid",
        ],
        check=True,
        capture_output=True,
    )
    ext_path.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        f"subjectAltName=URI:{spiffe_uri}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl,
            "x509",
            "-req",
            "-in",
            str(csr_path),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-set_serial",
            f"0x{serial_hex}",
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-extfile",
            str(ext_path),
        ],
        check=True,
        capture_output=True,
    )
    return cert_path, key_path


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _forge_hs256_jws(hmac_key: bytes, header: dict[str, Any], payload: dict[str, Any]) -> str:
    h_b64 = _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(hmac_key, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def _http_post(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    raw = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = Request(url, data=raw, headers=hdrs, method="POST")
    try:
        with urlopen(req, timeout=5.0) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as err:
        try:
            return int(err.code), {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


class _MockCoreGatewayTlsServer:
    """Real local TLS 1.3 SPIFFE mTLS mock `core.gateway` recording every request & client SVID."""

    def __init__(self, *, server_cert: Path, server_key: Path, trust_bundle: Path) -> None:
        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        self._ssl_ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
        self._ssl_ctx.load_verify_locations(cafile=str(trust_bundle))
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = 0
        self.records: list[dict[str, Any]] = []
        self.systemone_mode: str = "score"  # "score" | "404" | "502" | "503" | "timeout" | "malformed"
        self.systemone_payload: dict[str, Any] = {"scores": {"tab": 0.85, "pod": 0.15}}

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle,
            "127.0.0.1",
            0,
            ssl=self._ssl_ctx,
        )
        sockets = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            method, path, _proto = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length", "0"))
            body = await asyncio.wait_for(reader.readexactly(cl), timeout=5.0) if cl > 0 else b""

            ssl_obj = writer.get_extra_info("ssl_object")
            peercert = ssl_obj.getpeercert() if ssl_obj is not None else {}
            tls_version = ssl_obj.version() if ssl_obj is not None else ""
            sans = [v for k, v in (peercert.get("subjectAltName") or ()) if k == "URI"]
            serial = str(peercert.get("serialNumber") or "")

            self.records.append(
                {
                    "method": method,
                    "path": path,
                    "headers": headers,
                    "body": body.decode("utf-8", errors="replace"),
                    "spiffe_uris": sans,
                    "serial": serial,
                    "tls_version": tls_version,
                }
            )

            if path == "/v1/hosted/systemone":
                if self.systemone_mode == "timeout":
                    await asyncio.sleep(2.5)
                    return
                if self.systemone_mode in {"404", "502", "503"}:
                    code = int(self.systemone_mode)
                    err_body = json.dumps({"error": f"simulated_{code}"}).encode("utf-8")
                    writer.write(
                        (
                            f"HTTP/1.1 {code} Error\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(err_body)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("ascii")
                        + err_body
                    )
                    await writer.drain()
                    return
                if self.systemone_mode == "malformed":
                    bad = b"{not-valid-json"
                    writer.write(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            f"Content-Length: {len(bad)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("ascii")
                        + bad
                    )
                    await writer.drain()
                    return
                resp_body = json.dumps(self.systemone_payload).encode("utf-8")
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(resp_body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + resp_body
                )
                await writer.drain()
                return

            parsed = json.loads(body.decode("utf-8")) if body else {}
            if parsed.get("simulate_midstream_abort") is True:
                # R1-M5: Emit headers + one SSE chunk, then abruptly drop connection with truncated chunk.
                chunk1 = b'event: response.output_text.delta\ndata: {"delta":"partial"}\n\n'
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Content-Length: 99999\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + f"{len(chunk1):x}\r\n".encode("ascii")
                    + chunk1
                    + b"\r\n"
                    + b"ff\r\ntruncated"
                )
                await writer.drain()
                return
            if parsed.get("stream") is True and path.endswith("/responses"):
                # Chunked SSE response stream matching Responses API SSE format (also includes bogus CL to verify stripping).
                chunks = [
                    b'event: response.output_text.delta\ndata: {"delta":"hello "}\n\n',
                    b'event: response.completed\ndata: {"status":"completed","spiffe":"'
                    + (sans[0] if sans else "").encode("ascii")
                    + b'"}\n\n',
                ]
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Transfer-Encoding: chunked\r\n"
                        "Content-Length: 12345\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                )
                for chunk in chunks:
                    writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                writer.write(b"0\r\n\r\n")
                await writer.drain()
                return

            resp_obj = {
                "id": "resp_mock_01",
                "object": "response",
                "path": path,
                "observed_spiffe": sans[0] if sans else "",
                "observed_serial": serial,
                "observed_tls": tls_version,
                "had_authorization": "authorization" in headers,
                "had_x_api_key": "x-api-key" in headers,
                "delegated_actor": headers.get(DELEGATED_ACTOR_HEADER.lower(), ""),
            }
            resp_bytes = json.dumps(resp_obj).encode("utf-8")
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(resp_bytes)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + resp_bytes
            )
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class _AsyncLoopThread:
    """Runs an asyncio event loop on a background daemon thread for synchronous unittest clients."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run(self, coro: Any, timeout: float = 10.0) -> Any:
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        return fut.result(timeout=timeout)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5.0)
        self.loop.close()


class _MockK8sPvcTransport:
    """In-memory Kubernetes API mock storing PVCs per namespace and logging all API requests."""

    def __init__(self) -> None:
        self.pvcs: dict[tuple[str, str], dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]:
        del content_type
        self.calls.append((method, path))
        m_item = re.fullmatch(r"/api/v1/namespaces/([^/]+)/persistentvolumeclaims/([^/]+)", path)
        m_coll = re.fullmatch(r"/api/v1/namespaces/([^/]+)/persistentvolumeclaims", path)

        if method == "GET" and m_item:
            ns, name = m_item.group(1), m_item.group(2)
            pvc = self.pvcs.get((ns, name))
            if pvc is None:
                return 404, {"message": "not found"}
            return 200, copy.deepcopy(pvc)

        if method == "POST" and m_coll and body is not None:
            ns = m_coll.group(1)
            name = str((body.get("metadata") or {}).get("name") or "")
            if (ns, name) in self.pvcs:
                return 409, {"message": "already exists"}
            stored = copy.deepcopy(body)
            stored.setdefault("status", {"phase": "Bound"})
            self.pvcs[(ns, name)] = stored
            return 201, copy.deepcopy(stored)

        if method == "DELETE" and m_item:
            ns, name = m_item.group(1), m_item.group(2)
            removed = self.pvcs.pop((ns, name), None)
            if removed is None:
                return 404, {"message": "not found"}
            return 200, {"status": "Success"}

        return 400, {"message": f"unsupported mock request {method} {path}"}


# ---------------------------------------------------------------------------
# 1. Delegated Actor Assertion Tests (D19, D26, W5)
# ---------------------------------------------------------------------------


class TestDelegatedActorAssertions(unittest.TestCase):
    def setUp(self) -> None:
        self.hmac_key = secrets.token_bytes(32)
        self.now = 1_760_000_000

    def test_hs256_mint_and_verify_exact_payload(self) -> None:
        token = mint_delegated_actor(
            hmac_key=self.hmac_key,
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            session_id="sess-alice-01",
            trust_domain=TRUST_DOMAIN,
            ttl_seconds=180,
            now=self.now,
        )
        claims = verify_delegated_actor(
            token,
            hmac_key=self.hmac_key,
            expected_stream=STREAM_NAME,
            expected_sub_hash=ALICE_HASH,
            expected_session_id="sess-alice-01",
            expected_trust_domain=TRUST_DOMAIN,
            now=self.now + 30,
        )
        self.assertEqual(claims.iss, "terminal-broker")
        self.assertEqual(claims.stream, STREAM_NAME)
        self.assertEqual(claims.sub_hash, ALICE_HASH)
        self.assertEqual(claims.session_id, "sess-alice-01")
        self.assertEqual(claims.act_sub, ALICE_SPIFFE_ID)
        self.assertIs(claims.human, False)
        self.assertEqual(claims.exp - claims.iat, 180)

    def test_eddsa_pluggable_signer_and_verifier_and_alg_pinning(self) -> None:
        ed_secret = secrets.token_bytes(32)

        def _fake_ed_sign(data: bytes) -> bytes:
            return hmac.new(ed_secret, data, hashlib.sha512).digest()

        def _fake_ed_verify(sig: bytes, data: bytes) -> bool:
            return hmac.compare_digest(sig, hmac.new(ed_secret, data, hashlib.sha512).digest())

        signer = DelegatedActorSigner(algorithm="EdDSA", ed25519_private_key=_fake_ed_sign, key_id="k1")
        verifier = DelegatedActorVerifier(
            algorithm="EdDSA",
            ed25519_public_key=_fake_ed_verify,
            expected_trust_domain=TRUST_DOMAIN,
        )
        tok = signer.mint(
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            session_id="sess-ed-01",
            trust_domain=TRUST_DOMAIN,
            ttl_seconds=120,
            now=self.now,
        )
        verified = verifier.verify(tok, now=self.now + 10)
        self.assertIs(verified.human, False)
        self.assertEqual(verified.stream, STREAM_NAME)

        # Algorithm confusion: HS256 verifier MUST refuse EdDSA token.
        with self.assertRaises(DelegatedActorError) as ctx:
            verify_delegated_actor(tok, hmac_key=self.hmac_key, now=self.now + 10)
        self.assertEqual(ctx.exception.code, "algorithm_mismatch")

    def test_fail_closed_rejects_human_true_and_non_false_variants(self) -> None:
        header = {"alg": "HS256", "typ": "nexus-actor+jwt"}
        base_payload: dict[str, Any] = {
            "iss": "terminal-broker",
            "stream": STREAM_NAME,
            "sub_hash": ALICE_HASH,
            "session_id": "sess-alice-01",
            "act": {"sub": ALICE_SPIFFE_ID},
            "iat": self.now,
            "exp": self.now + 60,
        }
        for bad_human in (True, 0, 1, "false", "False", None, "__OMIT__"):
            payload = dict(base_payload)
            if bad_human != "__OMIT__":
                payload["human"] = bad_human
            forged = _forge_hs256_jws(self.hmac_key, header, payload)
            with self.subTest(human=bad_human):
                with self.assertRaises(DelegatedActorError) as ctx:
                    verify_delegated_actor(forged, hmac_key=self.hmac_key, now=self.now + 5)
                self.assertEqual(ctx.exception.code, "human_claim_violation")

        # Duplicate JSON key attack ({"human":true,"human":false}) MUST be rejected fail-closed.
        h_b64 = _b64url(b'{"alg":"HS256","typ":"nexus-actor+jwt"}')
        dup_payload_bytes = (
            f'{{"iss":"terminal-broker","stream":"{STREAM_NAME}","sub_hash":"{ALICE_HASH}",'
            f'"session_id":"sess-alice-01","act":{{"sub":"{ALICE_SPIFFE_ID}"}},'
            f'"human":true,"human":false,"iat":{self.now},"exp":{self.now + 60}}}'
        ).encode("utf-8")
        p_b64 = _b64url(dup_payload_bytes)
        sig_b64 = _b64url(hmac.new(self.hmac_key, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest())
        with self.assertRaises(DelegatedActorError) as ctx_dup:
            verify_delegated_actor(f"{h_b64}.{p_b64}.{sig_b64}", hmac_key=self.hmac_key, now=self.now + 5)
        self.assertEqual(ctx_dup.exception.code, "duplicate_json_key")

    def test_fail_closed_rejects_pii_claims_and_emails(self) -> None:
        header = {"alg": "HS256", "typ": "nexus-actor+jwt"}
        base_payload: dict[str, Any] = {
            "iss": "terminal-broker",
            "stream": STREAM_NAME,
            "sub_hash": ALICE_HASH,
            "session_id": "sess-alice-01",
            "act": {"sub": ALICE_SPIFFE_ID},
            "human": False,
            "iat": self.now,
            "exp": self.now + 60,
        }
        for pii_key, pii_val in (
            ("email", "alice@example.invalid"),
            ("username", "alice"),
            ("preferred_username", "alice"),
            ("name", "Alice Example"),
            ("sub", "oidc-sub-alice-001"),
            ("groups", ["/sample/alpha/admin"]),
        ):
            payload = dict(base_payload)
            payload[pii_key] = pii_val
            forged = _forge_hs256_jws(self.hmac_key, header, payload)
            with self.subTest(pii_key=pii_key):
                with self.assertRaises(DelegatedActorError) as ctx:
                    verify_delegated_actor(forged, hmac_key=self.hmac_key, now=self.now + 5)
                self.assertEqual(ctx.exception.code, "pii_forbidden")

    def test_fail_closed_rejects_expired_future_long_ttl_tampered_and_mismatched(self) -> None:
        tok = mint_delegated_actor(
            hmac_key=self.hmac_key,
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            session_id="sess-alice-01",
            trust_domain=TRUST_DOMAIN,
            ttl_seconds=60,
            now=self.now,
        )
        # Expired
        with self.assertRaises(DelegatedActorError) as ctx_exp:
            verify_delegated_actor(tok, hmac_key=self.hmac_key, now=self.now + 60)
        self.assertEqual(ctx_exp.exception.code, "expired")

        # Future iat
        with self.assertRaises(DelegatedActorError) as ctx_fut:
            verify_delegated_actor(tok, hmac_key=self.hmac_key, now=self.now - 5)
        self.assertEqual(ctx_fut.exception.code, "not_yet_valid")

        # Tampered signature
        h, p, s = tok.split(".")
        bad_sig = ("A" if s[0] != "A" else "B") + s[1:]
        with self.assertRaises(DelegatedActorError) as ctx_sig:
            verify_delegated_actor(f"{h}.{p}.{bad_sig}", hmac_key=self.hmac_key, now=self.now + 1)
        self.assertEqual(ctx_sig.exception.code, "invalid_signature")

        # TTL > 300s refused both on mint and verify
        with self.assertRaises(DelegatedActorError):
            mint_delegated_actor(
                hmac_key=self.hmac_key,
                stream=STREAM_NAME,
                sub_hash=ALICE_HASH,
                session_id="sess-alice-01",
                trust_domain=TRUST_DOMAIN,
                ttl_seconds=301,
                now=self.now,
            )
        long_tok = _forge_hs256_jws(
            self.hmac_key,
            {"alg": "HS256", "typ": "nexus-actor+jwt"},
            {
                "iss": "terminal-broker",
                "stream": STREAM_NAME,
                "sub_hash": ALICE_HASH,
                "session_id": "sess-alice-01",
                "act": {"sub": ALICE_SPIFFE_ID},
                "human": False,
                "iat": self.now,
                "exp": self.now + 600,
            },
        )
        with self.assertRaises(DelegatedActorError) as ctx_ttl:
            verify_delegated_actor(long_tok, hmac_key=self.hmac_key, now=self.now + 10)
        self.assertEqual(ctx_ttl.exception.code, "ttl_exceeded")

        # act.sub Stream mismatch refused
        cross_stream = _forge_hs256_jws(
            self.hmac_key,
            {"alg": "HS256", "typ": "nexus-actor+jwt"},
            {
                "iss": "terminal-broker",
                "stream": STREAM_NAME,
                "sub_hash": ALICE_HASH,
                "session_id": "sess-alice-01",
                "act": {"sub": f"spiffe://{TRUST_DOMAIN}/stream/other-stream"},
                "human": False,
                "iat": self.now,
                "exp": self.now + 60,
            },
        )
        with self.assertRaises(DelegatedActorError) as ctx_act:
            verify_delegated_actor(cross_stream, hmac_key=self.hmac_key, now=self.now + 10)
        self.assertEqual(ctx_act.exception.code, "act_stream_mismatch")

    def test_provider_caches_and_refreshes_before_expiry(self) -> None:
        clock_now = [float(self.now)]
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=self.hmac_key)
        provider = DelegatedActorProvider(
            signer=signer,
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            session_id="sess-alice-01",
            trust_domain=TRUST_DOMAIN,
            ttl_seconds=100,
            refresh_margin_seconds=20,
            clock=lambda: clock_now[0],
        )
        t1 = provider.get_assertion()
        clock_now[0] += 50.0
        self.assertEqual(provider.get_assertion(), t1)
        clock_now[0] += 35.0  # within 20s refresh margin
        t2 = provider.get_assertion()
        self.assertNotEqual(t1, t2)
        claims = verify_delegated_actor(t2, hmac_key=self.hmac_key, now=clock_now[0])
        self.assertIs(claims.human, False)

        # L3: Closed JWS header enforcement & strict bool rejection in DelegatedActorProvider
        with self.assertRaises(DelegatedActorError) as ctx_bool:
            DelegatedActorProvider(
                signer=signer,
                stream=STREAM_NAME,
                sub_hash=ALICE_HASH,
                session_id="sess-alice-01",
                trust_domain=TRUST_DOMAIN,
                ttl_seconds=True,  # type: ignore[arg-type]
            )
        self.assertEqual(ctx_bool.exception.code, "invalid_ttl")

        good_payload = {
            "iss": "terminal-broker",
            "stream": STREAM_NAME,
            "sub_hash": ALICE_HASH,
            "session_id": "sess-alice-01",
            "act": {"sub": ALICE_SPIFFE_ID},
            "human": False,
            "iat": self.now,
            "exp": self.now + 60,
        }
        bad_hdr_tok = _forge_hs256_jws(
            self.hmac_key,
            {"alg": "HS256", "typ": "nexus-actor+jwt", "extra": "smuggled"},
            good_payload,
        )
        with self.assertRaises(DelegatedActorError) as ctx_hdr:
            verify_delegated_actor(bad_hdr_tok, hmac_key=self.hmac_key, now=self.now + 5)
        self.assertEqual(ctx_hdr.exception.code, "unknown_header_claim")

        pii_hdr_tok = _forge_hs256_jws(
            self.hmac_key,
            {"alg": "HS256", "typ": "nexus-actor+jwt", "email": "alice@example.invalid"},
            good_payload,
        )
        with self.assertRaises(DelegatedActorError) as ctx_phdr:
            verify_delegated_actor(pii_hdr_tok, hmac_key=self.hmac_key, now=self.now + 5)
        self.assertEqual(ctx_phdr.exception.code, "pii_forbidden")

        # R1-H1: Load broker HS256 signing key from Secret file (hex: + raw) and reject weak/missing keys.
        with tempfile.TemporaryDirectory(prefix="test-actor-key-") as td:
            kpath = Path(td) / "key"
            kpath.write_text("hex:" + self.hmac_key.hex(), encoding="utf-8")
            loaded = load_delegated_actor_signer_from_file(kpath, algorithm="HS256")
            signed_tok = loaded.mint(
                stream=STREAM_NAME,
                sub_hash=ALICE_HASH,
                session_id="sess-keyfile-01",
                trust_domain=TRUST_DOMAIN,
                now=self.now,
            )
            self.assertIs(verify_delegated_actor(signed_tok, hmac_key=self.hmac_key, now=self.now + 1).human, False)
            weak_path = Path(td) / "weak"
            weak_path.write_bytes(b"short-key")
            with self.assertRaises(DelegatedActorError):
                load_delegated_actor_signer_from_file(weak_path)


# ---------------------------------------------------------------------------
# 2. SPIFFE mTLS Loopback Forwarder, Pod/Tab Modes & SystemOne Judge E2E
# ---------------------------------------------------------------------------


class TestSpiffeGatewayBridgeAndSystemOneE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test-ws-ux4d-gw-"))
        self.pki = _generate_spiffe_pki(self.tmp_dir, serial_hex="1001")
        self.hmac_key = secrets.token_bytes(32)
        self.tab_key = secrets.token_bytes(32)
        self.bg = _AsyncLoopThread()
        self.mock_gw = _MockCoreGatewayTlsServer(
            server_cert=self.pki["srv_cert"],
            server_key=self.pki["srv_key"],
            trust_bundle=self.pki["ca_cert"],
        )
        self.bg.run(self.mock_gw.start())
        self.forwarders: list[SpiffeGatewayForwarder] = []

    def tearDown(self) -> None:
        for fwd in reversed(self.forwarders):
            self.bg.run(fwd.shutdown())
        self.bg.run(self.mock_gw.shutdown())
        self.bg.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _start_forwarder(self, *, tab_mgr: TabGatewayTokenManager | None = None) -> SpiffeGatewayForwarder:
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=self.hmac_key)
        provider = DelegatedActorProvider(
            signer=signer,
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            session_id="sess-alice-01",
            trust_domain=TRUST_DOMAIN,
            ttl_seconds=300,
        )
        fwd = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{self.mock_gw.bound_port}",
            server_hostname="gateway.example.invalid",
            svid_cert_path=self.pki["svid_cert"],
            svid_key_path=self.pki["svid_key"],
            trust_bundle_path=self.pki["ca_cert"],
            delegated_actor_fn=provider.get_assertion,
            bind_host="127.0.0.1",
            bind_port=0,
            tab_token_manager=tab_mgr,
            expected_owner_sub_hash=ALICE_HASH if tab_mgr else None,
            expected_session_id="sess-alice-01" if tab_mgr else None,
        )
        self.bg.run(fwd.start())
        self.forwarders.append(fwd)
        return fwd

    def test_refuses_non_loopback_bind_and_non_https_gateway(self) -> None:
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=self.hmac_key)
        actor_fn = lambda: signer.mint(  # noqa: E731
            stream=STREAM_NAME, sub_hash=ALICE_HASH, session_id="sess-alice-01", trust_domain=TRUST_DOMAIN
        )
        for bad_host in ("0.0.0.0", "::", "192.0.2.10", "localhost", "gateway.example.invalid"):
            with self.assertRaises(ValueError):
                SpiffeGatewayForwarder(
                    gateway_url="https://127.0.0.1:8443",
                    svid_cert_path=self.pki["svid_cert"],
                    svid_key_path=self.pki["svid_key"],
                    trust_bundle_path=self.pki["ca_cert"],
                    delegated_actor_fn=actor_fn,
                    bind_host=bad_host,
                )
        with self.assertRaises(ValueError):
            SpiffeGatewayForwarder(
                gateway_url="http://127.0.0.1:8080",
                svid_cert_path=self.pki["svid_cert"],
                svid_key_path=self.pki["svid_key"],
                trust_bundle_path=self.pki["ca_cert"],
                delegated_actor_fn=actor_fn,
            )

    def test_pod_and_tab_agent_config_generation_and_zero_keys(self) -> None:
        # Mode 1: pod (default — vendor-neutral .nexus-agent & configurable model/dir, R1-M7)
        pod_cfg = generate_agent_configs(codex_mode="pod", route_tier="hosted", loopback_port=18080)
        self.assertEqual(pod_cfg.config_dir_name, DEFAULT_AGENT_CONFIG_DIR_NAME)
        self.assertEqual(pod_cfg.config_rel_path, f"{DEFAULT_AGENT_CONFIG_DIR_NAME}/config.toml")
        self.assertEqual(pod_cfg.environments_rel_path, f"{DEFAULT_AGENT_CONFIG_DIR_NAME}/environments.toml")
        parsed_pod = tomllib.loads(pod_cfg.config_toml)
        self.assertIs(parsed_pod["check_for_update_on_startup"], False)
        self.assertIs(parsed_pod["features"]["daemon_auto_start"], False)
        self.assertIs(parsed_pod["features"]["plugins"], False)
        self.assertEqual(parsed_pod["model_provider"], "nexus_gateway")
        self.assertEqual(parsed_pod["model"], "default")
        prov_pod = parsed_pod["model_providers"]["nexus_gateway"]
        self.assertEqual(prov_pod["base_url"], "http://127.0.0.1:18080/v1/hosted")
        self.assertEqual(prov_pod["wire_api"], "responses")
        self.assertIs(prov_pod["requires_openai_auth"], False)
        self.assertNotIn("api_key", prov_pod)
        self.assertNotIn("env_key", prov_pod)
        self.assertNotIn("auth", prov_pod)
        parsed_pod_env = tomllib.loads(pod_cfg.environments_toml)
        self.assertEqual(parsed_pod_env["default"]["mode"], "pod")
        self.assertEqual(parsed_pod_env["default"]["workdir"], "/work")

        # Mode 2: tab (opt-in) with custom model, dir, whitespace-trimmed URL (L2)
        tab_cfg = generate_agent_configs(
            codex_mode="tab",
            route_tier="hosted",
            model="sample-model-v1",
            config_dir_name=".custom-agent",
            tab_gateway_base_url="  http://gateway:8443/v1/hosted/  ",
        )
        self.assertEqual(tab_cfg.config_rel_path, ".custom-agent/config.toml")
        self.assertEqual(tab_cfg.base_url, "http://gateway:8443/v1/hosted")
        parsed_tab = tomllib.loads(tab_cfg.config_toml)
        self.assertIs(parsed_tab["check_for_update_on_startup"], False)
        self.assertIs(parsed_tab["features"]["daemon_auto_start"], False)
        self.assertIs(parsed_tab["features"]["plugins"], False)
        self.assertEqual(parsed_tab["model"], "sample-model-v1")
        prov_tab = parsed_tab["model_providers"]["nexus_gateway"]
        self.assertEqual(prov_tab["wire_api"], "responses")
        self.assertIs(prov_tab["requires_openai_auth"], False)
        self.assertEqual(prov_tab["auth"], {"command": "nexus-gateway-token"})
        self.assertNotIn("api_key", prov_tab)
        parsed_tab_env = tomllib.loads(tab_cfg.environments_toml)
        self.assertEqual(parsed_tab_env["pod"]["program"], "nexus-exec")
        self.assertEqual(
            parsed_tab_env["pod"]["args"],
            ["--stdio", "nexus-agent", "exec-server", "--listen", "stdio"],
        )

        # Refuse external internet tab gateway URL & traversal paths (L2)
        for bad_tab_url in (
            "https://api.external.invalid/v1",
            "http://gateway:8443/v1/../admin",
            "http://@gateway:8443/v1/hosted",
        ):
            with self.assertRaises(ValueError):
                generate_agent_configs(codex_mode="tab", tab_gateway_base_url=bad_tab_url)

        # Safe file writer (0700 / 0600, symlink refusal, and optional ~/.codex + CODEX_HOME mirroring)
        home = self.tmp_dir / "sandbox-home"
        home.mkdir(mode=0o700)
        alt_codex_home = self.tmp_dir / "pod-codex-home"
        cfg_file, env_file = write_agent_configs(home, pod_cfg, codex_home_dir=alt_codex_home, seed_codex_config=True)
        self.assertEqual(cfg_file.parent.name, DEFAULT_AGENT_CONFIG_DIR_NAME)
        self.assertEqual(cfg_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(env_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(cfg_file.parent.stat().st_mode & 0o777, 0o700)
        for mirrored in (home / ".codex" / "config.toml", alt_codex_home / "config.toml"):
            self.assertTrue(mirrored.is_file(), f"missing mirrored codex config at {mirrored}")
            self.assertEqual(mirrored.stat().st_mode & 0o777, 0o600)
            self.assertEqual(mirrored.parent.stat().st_mode & 0o777, 0o700)
            mirrored_parsed = tomllib.loads(mirrored.read_text(encoding="utf-8"))
            self.assertEqual(mirrored_parsed["model_providers"]["nexus_gateway"]["base_url"], "http://127.0.0.1:18080/v1/hosted")
            self.assertIs(mirrored_parsed["check_for_update_on_startup"], False)

        sym_home = self.tmp_dir / "symlink-home"
        sym_home.mkdir()
        (sym_home / DEFAULT_AGENT_CONFIG_DIR_NAME).symlink_to(self.tmp_dir)
        with self.assertRaises(ValueError):
            write_agent_configs(sym_home, pod_cfg)

        sym_codex_home = self.tmp_dir / "symlink-codex-home"
        sym_codex_home.mkdir()
        (sym_codex_home / ".codex").symlink_to(self.tmp_dir)
        with self.assertRaises(ValueError):
            write_agent_configs(sym_codex_home, pod_cfg, seed_codex_config=True)

    def test_pod_mode_mtls_header_stripping_sse_and_svid_hot_reload(self) -> None:
        fwd = self._start_forwarder()

        # 1. Poisoned client headers MUST be stripped; SPIFFE TLS 1.3 mTLS + delegated actor attached.
        status, _hdrs, raw = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"model": "sample-model", "input": "ping"},
            headers={
                "Authorization": "Bearer sk-client-injected-should-be-stripped",
                "X-Api-Key": "client-key-should-be-stripped",
                "Cookie": "session=poisoned",
                "X-Agw-Verified-Stream": "victim-stream",
                DELEGATED_ACTOR_HEADER: "forged-human-true",
            },
        )
        self.assertEqual(status, 200)
        resp = json.loads(raw.decode("utf-8"))
        self.assertEqual(resp["observed_tls"], "TLSv1.3")
        self.assertEqual(resp["observed_spiffe"], ALICE_SPIFFE_ID)
        self.assertFalse(resp["had_authorization"])
        self.assertFalse(resp["had_x_api_key"])
        self.assertEqual(resp["observed_serial"].upper(), "1001")

        # Verify attached X-Nexus-Delegated-Actor at mock core.gateway
        verified = verify_delegated_actor(
            resp["delegated_actor"],
            hmac_key=self.hmac_key,
            expected_stream=STREAM_NAME,
            expected_sub_hash=ALICE_HASH,
            expected_session_id="sess-alice-01",
            expected_trust_domain=TRUST_DOMAIN,
        )
        self.assertIs(verified.human, False)
        self.assertNotIn("cookie", self.mock_gw.records[-1]["headers"])
        self.assertNotIn("x-agw-verified-stream", self.mock_gw.records[-1]["headers"])

        # 2. All 4 model endpoints allowlisted; arbitrary/traversal paths refused fail-closed.
        for allowed_path in (
            "/v1/self-hosted/responses",
            "/v1/hosted/chat/completions",
            "/v1/self-hosted/chat/completions",
        ):
            st, _, _ = _http_post(f"{fwd.base_url}{allowed_path}", {"model": "sample-model"})
            self.assertEqual(st, 200, f"expected 200 for allowlisted path {allowed_path}")

        before_count = len(self.mock_gw.records)
        for bad_path in ("/v1/admin", "/oidc/token", "/v1/hosted/responses?x=1", "/v1/hosted/../secret"):
            st, _, _ = _http_post(f"{fwd.base_url}{bad_path}", {"x": 1})
            self.assertIn(st, (403, 404), f"expected 403/404 for {bad_path}, got {st}")
        self.assertEqual(len(self.mock_gw.records), before_count)

        # 3. Streaming SSE Responses API relay strips conflicting Content-Length on chunked upstream (R1-M5).
        st_sse, hdrs_sse, body_sse = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"model": "sample-model", "stream": True},
        )
        self.assertEqual(st_sse, 200)
        self.assertIn("text/event-stream", hdrs_sse.get("content-type", ""))
        self.assertNotIn("content-length", hdrs_sse)
        self.assertIn(b"response.output_text.delta", body_sse)
        self.assertIn(ALICE_SPIFFE_ID.encode("ascii"), body_sse)

        # 3b. R1-M5: Mid-stream abort after headers MUST NOT append a second `HTTP/1.1 502` into the stream body!
        with socket.create_connection(("127.0.0.1", fwd.bound_port), timeout=5.0) as raw_sock:
            req_b = json.dumps({"simulate_midstream_abort": True}).encode("utf-8")
            raw_sock.sendall(
                (
                    "POST /v1/hosted/responses HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{fwd.bound_port}\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(req_b)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + req_b
            )
            chunks_raw = bytearray()
            while True:
                piece = raw_sock.recv(4096)
                if not piece:
                    break
                chunks_raw.extend(piece)
            self.assertTrue(chunks_raw.startswith(b"HTTP/1.1 200 OK"))
            self.assertNotIn(b"HTTP/1.1 502", chunks_raw)

        # 3c. R1-M5: Non-ASCII client header returns clean 400 JSON (no UnicodeEncodeError crash).
        with socket.create_connection(("127.0.0.1", fwd.bound_port), timeout=5.0) as raw_sock2:
            raw_sock2.sendall(
                b"POST /v1/hosted/responses HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"X-Request-Id: bad-\xff-val\r\n"
                b"Content-Length: 2\r\n\r\n{}"
            )
            resp_raw2 = raw_sock2.recv(4096)
            self.assertIn(b"HTTP/1.1 400", resp_raw2)

        # 4. Live SPIFFE X.509-SVID hot-reload on file mtime/inode swap!
        self.assertEqual(fwd.svid_reload_count, 1)
        new_cert, new_key = _issue_spiffe_svid(
            self.tmp_dir,
            ca_cert=self.pki["ca_cert"],
            ca_key=self.pki["ca_key"],
            spiffe_uri=ALICE_SPIFFE_ID,
            prefix="svid_v2",
            serial_hex="2002",
        )
        os.replace(new_cert, self.pki["svid_cert"])
        os.replace(new_key, self.pki["svid_key"])

        st_rot, _, raw_rot = _http_post(f"{fwd.base_url}/v1/hosted/responses", {"model": "sample-model"})
        self.assertEqual(st_rot, 200)
        resp_rot = json.loads(raw_rot.decode("utf-8"))
        self.assertEqual(resp_rot["observed_serial"].upper(), "2002")
        self.assertGreaterEqual(fwd.svid_reload_count, 2)

    def test_sidecar_control_plane_fails_closed_without_assertion_and_verifies_gateway_spiffe_san(self) -> None:
        # R1-C1 + R1-H1 + R1-M5: Sidecar uses canonical svid_bundle.pem, verifies gateway SPIFFE SAN,
        # fails closed 503 before broker pushes X-Nexus-Delegated-Actor, and enforces single-owner latch!
        spiffe_dir = self.tmp_dir / "sidecar-spiffe"
        spiffe_dir.mkdir()
        shutil.copyfile(self.pki["svid_cert"], spiffe_dir / "svid.pem")
        shutil.copyfile(self.pki["svid_key"], spiffe_dir / "svid_key.pem")
        shutil.copyfile(self.pki["ca_cert"], spiffe_dir / "svid_bundle.pem")
        self.assertEqual(resolve_spiffe_bundle_path(spiffe_dir).name, "svid_bundle.pem")

        holder = CachedDelegatedActorHolder()
        fwd_bad_san = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{self.mock_gw.bound_port}",
            server_hostname="gateway.example.invalid",
            expected_gateway_spiffe_id=f"spiffe://{TRUST_DOMAIN}/gateway/wrong",
            svid_cert_path=spiffe_dir / "svid.pem",
            svid_key_path=spiffe_dir / "svid_key.pem",
            trust_bundle_path=resolve_spiffe_bundle_path(spiffe_dir),
            delegated_actor_fn=holder.get_assertion,
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(fwd_bad_san.start())
        self.forwarders.append(fwd_bad_san)

        # 1. No assertion pushed yet -> 503 fail-closed (zero upstream requests)!
        before = len(self.mock_gw.records)
        st_503, _, _ = _http_post(f"{fwd_bad_san.base_url}/v1/hosted/responses", {"input": "unprimed"})
        self.assertEqual(st_503, 503)
        self.assertEqual(len(self.mock_gw.records), before)

        # 2. Start GatewayControlServer on matched-SAN forwarder & push broker-signed assertion.
        fwd_ok = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{self.mock_gw.bound_port}",
            server_hostname="gateway.example.invalid",
            expected_gateway_spiffe_id=GATEWAY_SPIFFE_ID,
            svid_cert_path=spiffe_dir / "svid.pem",
            svid_key_path=spiffe_dir / "svid_key.pem",
            trust_bundle_path=resolve_spiffe_bundle_path(spiffe_dir),
            delegated_actor_fn=holder.get_assertion,
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(fwd_ok.start())
        self.forwarders.append(fwd_ok)

        ctrl_secret = secrets.token_hex(32)
        ctrl = GatewayControlServer(
            forwarder=fwd_ok,
            actor_holder=holder,
            control_secret=ctrl_secret,
            codex_mode="pod",
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(ctrl.start())
        try:
            assertion = mint_delegated_actor(
                hmac_key=self.hmac_key,
                stream=STREAM_NAME,
                sub_hash=ALICE_HASH,
                session_id="sess-ctrl-01",
                trust_domain=TRUST_DOMAIN,
                ttl_seconds=180,
            )
            body = json.dumps({"assertion": assertion}).encode("utf-8")
            ts = str(int(time.time()))
            nonce_bad = secrets.token_hex(16)
            # Tampered signature is rejected with 401
            st_bad_sig, _, _ = _http_post(
                f"http://127.0.0.1:{ctrl.bound_port}/_control/delegated-actor",
                {"assertion": assertion},
                headers={
                    "X-Nexus-Gw-Timestamp": ts,
                    "X-Nexus-Gw-Nonce": nonce_bad,
                    "X-Nexus-Gw-Signature": "0" * 64,
                    "X-Nexus-Session-Id": "sess-ctrl-01",
                    "X-Nexus-Owner-Hash": ALICE_HASH,
                },
            )
            self.assertEqual(st_bad_sig, 401)

            # Valid signed push succeeds with 200
            nonce = secrets.token_hex(16)
            sig = compute_gateway_control_signature(
                ctrl_secret, ts, nonce, "sess-ctrl-01", ALICE_HASH, "/_control/delegated-actor", body
            )
            signed_hdrs = {
                "X-Nexus-Gw-Timestamp": ts,
                "X-Nexus-Gw-Nonce": nonce,
                "X-Nexus-Gw-Signature": sig,
                "X-Nexus-Session-Id": "sess-ctrl-01",
                "X-Nexus-Owner-Hash": ALICE_HASH,
            }
            st_push, _, _ = _http_post(
                f"http://127.0.0.1:{ctrl.bound_port}/_control/delegated-actor",
                {"assertion": assertion},
                headers=signed_hdrs,
            )
            self.assertEqual(st_push, 200)

            # Replaying the exact same single-use nonce is rejected with 401
            st_replay, _, _ = _http_post(
                f"http://127.0.0.1:{ctrl.bound_port}/_control/delegated-actor",
                {"assertion": assertion},
                headers=signed_hdrs,
            )
            self.assertEqual(st_replay, 401)

            # Now matched-SAN forwarder succeeds, while mismatched-SAN forwarder fails closed 502!
            st_san_ok, _, raw_san_ok = _http_post(f"{fwd_ok.base_url}/v1/hosted/responses", {"input": "ok"})
            self.assertEqual(st_san_ok, 200)
            self.assertEqual(json.loads(raw_san_ok.decode("utf-8"))["observed_spiffe"], ALICE_SPIFFE_ID)

            st_san_bad, _, _ = _http_post(f"{fwd_bad_san.base_url}/v1/hosted/responses", {"input": "bad-san"})
            self.assertEqual(st_san_bad, 502)

            # Cross-owner push to latched control server is refused with 403!
            n3 = secrets.token_hex(16)
            req_bob = Request(
                f"http://127.0.0.1:{ctrl.bound_port}/_control/delegated-actor",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Nexus-Gw-Timestamp": ts,
                    "X-Nexus-Gw-Nonce": n3,
                    "X-Nexus-Gw-Signature": compute_gateway_control_signature(
                        ctrl_secret, ts, n3, "sess-ctrl-01", BOB_HASH, "/_control/delegated-actor", body
                    ),
                    "X-Nexus-Session-Id": "sess-ctrl-01",
                    "X-Nexus-Owner-Hash": BOB_HASH,
                },
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx_bob:
                urlopen(req_bob, timeout=5.0)
            self.assertEqual(ctx_bob.exception.code, 403)
            ctx_bob.exception.close()
        finally:
            self.bg.run(ctrl.shutdown())

    def test_tab_mode_short_lived_token_verified_and_stripped_before_spiffe_mtls(self) -> None:
        tab_mgr = TabGatewayTokenManager(signing_key=self.tab_key, stream=STREAM_NAME)
        fwd = self._start_forwarder(tab_mgr=tab_mgr)

        # Missing token -> 401 (zero upstream calls)
        st_missing, _, _ = _http_post(f"{fwd.base_url}/v1/hosted/responses", {"input": "hi"})
        self.assertEqual(st_missing, 401)
        self.assertEqual(len(self.mock_gw.records), 0)

        # Expired token -> 401
        expired_tok, _ = tab_mgr.mint_token(
            owner_sub_hash=ALICE_HASH, session_id="sess-alice-01", ttl_seconds=60, now=time.time() - 120
        )
        st_exp, _, _ = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"input": "hi"},
            headers={"Authorization": f"Bearer {expired_tok}"},
        )
        self.assertEqual(st_exp, 401)

        # Foreign owner token -> 401
        bob_tok, _ = tab_mgr.mint_token(owner_sub_hash=BOB_HASH, session_id="sess-alice-01", ttl_seconds=120)
        st_bob, _, _ = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"input": "hi"},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )
        self.assertEqual(st_bob, 401)

        # TTL > 300s refused on mint
        with self.assertRaises(ValueError):
            tab_mgr.mint_token(owner_sub_hash=ALICE_HASH, session_id="sess-alice-01", ttl_seconds=301)

        # Valid short-lived token succeeds AND Authorization is stripped before SPIFFE mTLS egress!
        valid_tok, ttl = tab_mgr.mint_token(owner_sub_hash=ALICE_HASH, session_id="sess-alice-01", ttl_seconds=180)
        self.assertEqual(ttl, 180)
        claims = tab_mgr.verify_token(valid_tok, expected_owner_sub_hash=ALICE_HASH, expected_session_id="sess-alice-01")
        self.assertIs(claims.human, False)

        st_ok, _, raw_ok = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"input": "hello from tab"},
            headers={"Authorization": f"Bearer {valid_tok}"},
        )
        self.assertEqual(st_ok, 200)
        resp_ok = json.loads(raw_ok.decode("utf-8"))
        self.assertFalse(resp_ok["had_authorization"])
        self.assertEqual(resp_ok["observed_spiffe"], ALICE_SPIFFE_ID)
        verified = verify_delegated_actor(resp_ok["delegated_actor"], hmac_key=self.hmac_key)
        self.assertIs(verified.human, False)

        # R1-M1: Generation bump (Reset VM) invalidates old token while allowing fresh token minting for same session!
        tab_mgr.bump_session_generation("sess-alice-01")
        with self.assertRaises(TabGatewayTokenError) as ctx_sup:
            tab_mgr.verify_token(valid_tok)
        self.assertEqual(ctx_sup.exception.code, "token_superseded")
        post_reset_tok, _ = tab_mgr.mint_token(owner_sub_hash=ALICE_HASH, session_id="sess-alice-01", ttl_seconds=120)
        self.assertEqual(tab_mgr.verify_token(post_reset_tok).generation, 1)

        # Permanent revoke_session (session DELETE) immediately invalidates AND blocks further minting!
        tab_mgr.revoke_session("sess-alice-01")
        with self.assertRaises(TabGatewayTokenError):
            tab_mgr.verify_token(post_reset_tok)
        st_rev, _, _ = _http_post(
            f"{fwd.base_url}/v1/hosted/responses",
            {"input": "after revoke"},
            headers={"Authorization": f"Bearer {post_reset_tok}"},
        )
        self.assertEqual(st_rev, 401)

    def test_systemone_judge_decision_table_and_failsafe_degradation_to_pod(self) -> None:
        fwd = self._start_forwarder()
        endpoint = f"{fwd.base_url}/v1/hosted/systemone"
        audits: list[dict[str, Any]] = []
        cache = RoutingVerdictCache()

        # 1. p_tab >= 0.7 -> "tab" (cacheable), ZERO raw args/secrets sent upstream OR logged (R1-H6/R2-M6)!
        self.mock_gw.systemone_mode = "score"
        self.mock_gw.systemone_payload = {"scores": {"tab": 0.85, "pod": 0.15}}
        d_tab = query_systemone_judge(
            "API_KEY=SUPER_SECRET ls -la /work --secret=NEVER_LOG_ME",
            endpoint_url=endpoint,
            stream=STREAM_NAME,
            sub_hash=ALICE_HASH,
            stream_data_class="normal",
            hosted_model_clearance="normal",
            audit_sink=lambda rec: audits.append(rec.to_dict()),
            cache=cache,
        )
        self.assertEqual(d_tab.target, "tab")
        self.assertFalse(d_tab.degraded)
        self.assertTrue(d_tab.cacheable)
        self.assertEqual(cache.get(d_tab.cache_key), "tab")
        # Audit record AND upstream SystemOne request body contain ZERO secret arguments or env values!
        self.assertEqual(audits[-1]["command_head"], "ls")
        self.assertNotIn("NEVER_LOG_ME", json.dumps(audits[-1]))
        self.assertNotIn("SUPER_SECRET", json.dumps(audits[-1]))
        self.assertNotIn("NEVER_LOG_ME", self.mock_gw.records[-1]["body"])
        self.assertNotIn("SUPER_SECRET", self.mock_gw.records[-1]["body"])
        self.assertNotIn("x-api-key", self.mock_gw.records[-1]["headers"])
        self.assertNotIn("authorization", self.mock_gw.records[-1]["headers"])

        # R2-M6: Non-subcommand CLI (`echo hunter2 | ...`) NEVER leaks first arg as `subcommand`!
        d_echo = query_systemone_judge(
            "echo hunter2 | wc -c",
            endpoint_url=endpoint,
            stream_data_class="normal",
            hosted_model_clearance="normal",
            cache=cache,
        )
        self.assertEqual(d_echo.target, "tab")
        echo_sent = json.loads(self.mock_gw.records[-1]["body"])
        self.assertEqual(echo_sent["command_head"], "echo")
        self.assertIsNone(echo_sent["subcommand"])
        self.assertNotIn("hunter2", self.mock_gw.records[-1]["body"])

        # 1b. R1-H6: Verdict cache distinguishes `git status` from `git push` (never bare command_head collision)!
        d_git_status = query_systemone_judge(
            "git status", endpoint_url=endpoint, stream_data_class="normal", hosted_model_clearance="normal", cache=cache
        )
        self.assertEqual(d_git_status.cache_key, "git:status")
        self.assertEqual(cache.get("git:status"), "tab")
        self.mock_gw.systemone_payload = {"scores": {"tab": 0.1, "pod": 0.9}}
        d_git_push = query_systemone_judge(
            "git push", endpoint_url=endpoint, stream_data_class="normal", hosted_model_clearance="normal", cache=cache
        )
        self.assertEqual(d_git_push.cache_key, "git:push")
        self.assertEqual(d_git_push.target, "pod")
        self.assertEqual(cache.get("git:status"), "tab")
        self.assertEqual(cache.get("git:push"), "pod")

        # 1c. R1-H6 + R2-M6 (W10): Elevated/confidential OR omitted dataClass NEVER calls /v1/hosted/systemone!
        recs_before = len(self.mock_gw.records)
        for dc_arg in ("confidential", None):
            d_conf = query_systemone_judge(
                "git status",
                endpoint_url=endpoint,
                stream_data_class=dc_arg,
                hosted_model_clearance="normal",
                data_classes=("public", "normal", "confidential"),
                cache=cache,
            )
            self.assertEqual(d_conf.target, "pod")
            self.assertTrue(d_conf.degraded)
            self.assertEqual(d_conf.reason, "hosted_clearance_exceeded_fallback_pod")
        self.assertEqual(len(self.mock_gw.records), recs_before)

        # 2. Ambiguous band 0.3 < p_tab < 0.7 -> fail-safe "pod" (NOT cached)
        self.mock_gw.systemone_payload = {"scores": {"tab": 0.55, "pod": 0.45}}
        d_mid = query_systemone_judge(
            "python3 script.py",
            endpoint_url=endpoint,
            stream_data_class="normal",
            hosted_model_clearance="normal",
            cache=cache,
        )
        self.assertEqual(d_mid.target, "pod")
        self.assertFalse(d_mid.degraded)
        self.assertFalse(d_mid.cacheable)
        self.assertIsNone(cache.get(d_mid.cache_key))

        # 3. p_tab <= 0.3 -> "pod" (cacheable)
        self.mock_gw.systemone_payload = {"decision": "pod", "confidence": 0.85}
        d_pod = query_systemone_judge(
            "cargo test",
            endpoint_url=endpoint,
            stream_data_class="normal",
            hosted_model_clearance="normal",
            cache=cache,
        )
        self.assertEqual(d_pod.target, "pod")
        self.assertFalse(d_pod.degraded)
        self.assertTrue(d_pod.cacheable)
        self.assertEqual(cache.get("cargo:test"), "pod")

        # 4. Disabled (`table-only`) -> fail-safe "pod", degraded=True, NEVER cached
        d_off = query_systemone_judge(
            "rg pattern",
            endpoint_url=endpoint,
            routing_judge_mode="table-only",
            stream_data_class="normal",
            hosted_model_clearance="normal",
            cache=cache,
        )
        self.assertEqual(d_off.target, "pod")
        self.assertTrue(d_off.degraded)
        self.assertFalse(d_off.cacheable)
        self.assertIsNone(cache.get(d_off.cache_key))

        # 5. Absent (404), upstream error (502, 503), malformed JSON, timeout, unreachable -> ALL degrade fail-safe to "pod" and NEVER cache!
        for mode, cmd in (
            ("404", "grep foo"),
            ("502", "awk bar"),
            ("503", "sed baz"),
            ("malformed", "find ."),
            ("timeout", "tar -cf a.tar ."),
        ):
            self.mock_gw.systemone_mode = mode
            dec = query_systemone_judge(
                cmd,
                endpoint_url=endpoint,
                stream_data_class="normal",
                hosted_model_clearance="normal",
                timeout_seconds=0.3,
                cache=cache,
            )
            with self.subTest(mode=mode):
                self.assertEqual(dec.target, "pod")
                self.assertTrue(dec.degraded)
                self.assertFalse(dec.cacheable)
                self.assertIsNone(cache.get(dec.cache_key))

        # Unreachable loopback port -> fail-safe "pod", never cached
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        d_down = query_systemone_judge(
            "make build",
            endpoint_url=f"http://127.0.0.1:{unused_port}/v1/hosted/systemone",
            stream_data_class="normal",
            hosted_model_clearance="normal",
            cache=cache,
        )
        self.assertEqual(d_down.target, "pod")
        self.assertTrue(d_down.degraded)
        self.assertFalse(d_down.cacheable)
        self.assertIsNone(cache.get(d_down.cache_key))

        # Non-loopback external URL refused fail-safe to "pod"
        d_ext = query_systemone_judge("jq .", endpoint_url="https://typesafe.external.invalid/v1/systemone", cache=cache)
        self.assertEqual(d_ext.target, "pod")
        self.assertTrue(d_ext.degraded)
        self.assertEqual(d_ext.reason, "non_loopback_endpoint_refused")


# ---------------------------------------------------------------------------
# 3. Git / Forgejo Identity & Memory-Only `git-credential-nexus` Tests
# ---------------------------------------------------------------------------


class TestGitIdentityAndCredentialNexus(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test-ws-ux4d-git-"))
        self.bg = _AsyncLoopThread()
        self.active_sessions: set[tuple[str, str]] = {("sess-alice-01", ALICE_HASH)}
        self.clock_now = [1_760_000_000.0]
        self.channel_secret = secrets.token_hex(32)
        self.grant_mgr = GitPushGrantManager(
            allowed_git_host="https://git.example.invalid/sample-org/repo.git",
            active_session_checker=lambda sid, owner: (sid, owner) in self.active_sessions,
        )
        self.cred_server = LoopbackGitCredentialServer(
            grant_manager=self.grant_mgr,
            channel_secret=self.channel_secret,
            expected_session_id="sess-alice-01",
            expected_owner_sub_hash=ALICE_HASH,
            bind_host="127.0.0.1",
            bind_port=0,
            clock=lambda: self.clock_now[0],
        )
        self.bg.run(self.cred_server.start())

    def tearDown(self) -> None:
        self.bg.run(self.cred_server.shutdown())
        self.bg.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _run_helper(
        self,
        op: str,
        stdin_text: str,
        *,
        endpoint: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        home = self.tmp_dir / "clean-home"
        home.mkdir(exist_ok=True)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "NEXUS_GIT_CREDENTIAL_URL": endpoint if endpoint is not None else self.cred_server.endpoint_url,
            "NEXUS_GIT_CREDENTIAL_TOKEN": self.channel_secret,
            "NEXUS_SESSION_ID": "sess-alice-01",
            "NEXUS_OWNER_SUB_HASH": ALICE_HASH,
            **(extra_env or {}),
        }
        return subprocess.run(
            [sys.executable, str(GIT_CREDENTIAL_HELPER), op],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=10.0,
            check=False,
        )

    def test_build_git_identity_env_sanitization_and_override_refusal(self) -> None:
        ident = VerifiedIdentity(
            sub="oidc-sub-alice-001",
            username="alice",
            groups=("/factory/alpha-stream/developer",),
            owner_sub_hash=ALICE_HASH,
            auth_source="apps-login",
        )
        env = build_git_identity_env(
            ident,
            verified_headers={
                "X-Forwarded-Preferred-Username": "  Alice \x1b[31m\x85\u202eDev\r\n<script>  ",
                "X-Forwarded-Email": "alice.dev@example.invalid\r\n",
            },
        )
        self.assertEqual(env["GIT_AUTHOR_NAME"], "Alice [31mDevscript")
        self.assertEqual(env["GIT_COMMITTER_NAME"], env["GIT_AUTHOR_NAME"])
        self.assertEqual(env["GIT_AUTHOR_EMAIL"], "alice.dev@example.invalid")
        self.assertEqual(env["GIT_COMMITTER_EMAIL"], "alice.dev@example.invalid")

        # R1-M2: Reject hyphenated override header too
        with self.assertRaises(GitIdentityError):
            build_git_identity_env(
                ident,
                verified_headers={
                    "X-Forwarded-Preferred-Username": "alice",
                    "X-Forwarded-Email": "alice@example.invalid",
                    "X-Git-Author-Name": "Spoofed",
                },
            )

        # Fallback noreply domain when email header is absent
        env_fb = build_git_identity_env(ident, fallback_email_domain="users.noreply.git.example.invalid")
        self.assertEqual(env_fb["GIT_AUTHOR_EMAIL"], "alice@users.noreply.git.example.invalid")

        # Refuses missing email without fallback, control-only username, malformed email, or client overrides
        with self.assertRaises(GitIdentityError):
            build_git_identity_env(ident)
        with self.assertRaises(GitIdentityError):
            build_git_identity_env(
                {"X-Forwarded-Preferred-Username": "\r\n\x00<>", "X-Forwarded-Email": "alice@example.invalid"}
            )
        with self.assertRaises(GitIdentityError):
            build_git_identity_env(
                {
                    "X-Forwarded-Preferred-Username": "alice",
                    "X-Forwarded-Email": "alice@example.invalid\nEvil: injected",
                }
            )
        with self.assertRaises(GitIdentityError):
            build_git_identity_env(
                {
                    "X-Forwarded-Preferred-Username": "alice",
                    "X-Forwarded-Email": "alice@example.invalid",
                    "GIT_AUTHOR_NAME": "Spoofed Admin",
                }
            )

    def test_declared_host_validation_and_gitconfig_rendering(self) -> None:
        self.assertEqual(normalize_declared_git_host("https://git.example.invalid/org/repo.git"), "git.example.invalid")
        self.assertEqual(normalize_declared_git_host("git.example.invalid:443"), "git.example.invalid")
        self.assertEqual(normalize_declared_git_host("git.example.invalid:3000"), "git.example.invalid:3000")
        for bad in (
            "127.0.0.1",
            "192.0.2.10",
            "[::1]",
            "::1",
            "localhost",
            "git.localhost",
            "http://git.example.invalid",
            "https://@git.example.invalid/org/repo",
            "https://git.example.invalid/org/repo?x=1",
            "*.example.invalid",
        ):
            with self.assertRaises(ValueError):
                normalize_declared_git_host(bad)
        # R1-H3: allow_url=False refuses full https:// URLs during credential resolution.
        with self.assertRaises(ValueError):
            normalize_declared_git_host("https://git.example.invalid/org/repo", allow_url=False)
        cfg = build_git_credential_config(allowed_git_host="git.example.invalid")
        self.assertIn("\thelper =\n", cfg)
        self.assertIn('[credential "https://git.example.invalid"]', cfg)
        self.assertIn("useHttpPath = true", cfg)

    def test_push_grant_invariants_and_git_credential_nexus_stdio_protocol(self) -> None:
        # 1. Refuses unconfirmed grant, TTL > 300s, and human:true kernel JWT!
        with self.assertRaises(GitPushGrantError) as c_unconf:
            self.grant_mgr.issue_push_grant(
                owner_sub_hash=ALICE_HASH,
                session_id="sess-alice-01",
                repository="team/service-a",
                credential_secret="short-lived-scoped-token-01",
                human_confirmed=False,
                now=self.clock_now[0],
            )
        self.assertEqual(c_unconf.exception.code, "human_confirmation_required")

        with self.assertRaises(GitPushGrantError) as c_ttl:
            self.grant_mgr.issue_push_grant(
                owner_sub_hash=ALICE_HASH,
                session_id="sess-alice-01",
                repository="team/service-a",
                credential_secret="short-lived-scoped-token-01",
                human_confirmed=True,
                ttl_seconds=301,
                now=self.clock_now[0],
            )
        self.assertEqual(c_ttl.exception.code, "invalid_ttl")

        for truthy_human in (True, 1, "true", "yes"):
            human_jwt = _forge_hs256_jws(
                secrets.token_bytes(32),
                {"alg": "HS256", "typ": "JWT"},
                {"sub": "alice", "aud": "sample-kernel-api", "human": truthy_human},
            )
            with self.assertRaises(GitPushGrantError) as c_human:
                self.grant_mgr.issue_push_grant(
                    owner_sub_hash=ALICE_HASH,
                    session_id="sess-alice-01",
                    repository="team/service-a",
                    credential_secret=human_jwt,
                    human_confirmed=True,
                    now=self.clock_now[0],
                )
            self.assertEqual(c_human.exception.code, "human_token_forbidden")

        # 2. Issue valid human-confirmed short-lived push grant (<=300s) for team/service-a.
        self.clock_now[0] = time.time()
        grant = self.grant_mgr.issue_push_grant(
            owner_sub_hash=ALICE_HASH,
            session_id="sess-alice-01",
            repository="team/service-a.git",
            credential_secret="scoped-forgejo-push-tok-abc",
            human_confirmed=True,
            ttl_seconds=120,
            now=self.clock_now[0],
        )
        self.assertNotIn("credential_secret", grant.to_public_dict())

        # 3. `git-credential-nexus get` succeeds for declared host + granted repo
        res_ok = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        out_map = dict(line.split("=", 1) for line in res_ok.stdout.strip().splitlines())
        self.assertEqual(out_map["protocol"], "https")
        self.assertEqual(out_map["host"], "git.example.invalid")
        self.assertEqual(out_map["username"], "oauth2")
        self.assertEqual(out_map["password"], "scoped-forgejo-push-tok-abc")
        self.assertIn("password_expiry_utc", out_map)

        # 3b. `url=` shorthand and explicit `:443` host (R1-H3) succeed cleanly; wrong channel secret refused!
        res_url = self._run_helper("get", "url=https://git.example.invalid/team/service-a.git\n\n")
        self.assertEqual(res_url.returncode, 0, res_url.stderr)
        res_443 = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid:443\npath=team/service-a.git\n\n",
            extra_env={"HTTP_PROXY": "http://127.0.0.1:1"},  # R1-H6: proxy env MUST be ignored!
        )
        self.assertEqual(res_443.returncode, 0, res_443.stderr)
        res_bad_chan = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
            extra_env={"NEXUS_GIT_CREDENTIAL_TOKEN": "wrong-channel-secret-" + ("0" * 32)},
        )
        self.assertNotEqual(res_bad_chan.returncode, 0)
        self.assertEqual(res_bad_chan.stdout, "")

        # 4. Non-declared host (github.com), subdomain, raw IP (incl. unbracketed IPv6 L1), non-HTTPS, and other repo MUST be refused!
        for bad_stdin in (
            "protocol=https\nhost=github.com\npath=team/service-a.git\n\n",
            "protocol=https\nhost=evil.git.example.invalid\npath=team/service-a.git\n\n",
            "protocol=https\nhost=192.0.2.50\npath=team/service-a.git\n\n",
            "protocol=https\nhost=::1\npath=team/service-a.git\n\n",
            "protocol=http\nhost=git.example.invalid\npath=team/service-a.git\n\n",
            "protocol=https\nhost=git.example.invalid\npath=team/other-repo.git\n\n",
            "protocol=https\nhost=git.example.invalid\n\n",
        ):
            res_bad = self._run_helper("get", bad_stdin)
            with self.subTest(bad_stdin=bad_stdin):
                self.assertNotEqual(res_bad.returncode, 0)
                self.assertEqual(res_bad.stdout, "")

        # 5. Non-loopback endpoint URL refused fail-closed
        res_ext = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
            endpoint="http://attacker.example.invalid:8080",
        )
        self.assertNotEqual(res_ext.returncode, 0)
        self.assertEqual(res_ext.stdout, "")

        # 6. `store` is a strict no-op: ZERO files created in HOME or work dir!
        home = self.tmp_dir / "clean-home"
        before_files = sorted(p.name for p in home.rglob("*"))
        res_store = self._run_helper(
            "store",
            "protocol=https\nhost=git.example.invalid\nusername=oauth2\npassword=NEVER_WRITE_THIS\n\n",
        )
        self.assertEqual(res_store.returncode, 0)
        self.assertEqual(res_store.stdout, "")
        after_files = sorted(p.name for p in home.rglob("*"))
        self.assertEqual(before_files, after_files)
        self.assertFalse((home / ".git-credentials").exists())

        # 7. Inactive browser session -> refused fail-closed!
        self.active_sessions.clear()
        res_inactive = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
        )
        self.assertNotEqual(res_inactive.returncode, 0)
        self.assertEqual(res_inactive.stdout, "")

        # 8. Re-activate session, then advance past expiry -> refused fail-closed!
        self.active_sessions.add(("sess-alice-01", ALICE_HASH))
        # Direct expiry check on manager
        with self.assertRaises(GitPushGrantError) as c_exp:
            self.grant_mgr.resolve_credential(
                owner_sub_hash=ALICE_HASH,
                session_id="sess-alice-01",
                protocol="https",
                host="git.example.invalid",
                path="team/service-a.git",
                now=self.clock_now[0] + 121.0,
            )
        self.assertEqual(c_exp.exception.code, "no_active_grant")

        # 9. `erase` revokes active grant in memory so subsequent `get` fails closed!
        res_erase = self._run_helper(
            "erase",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
        )
        self.assertEqual(res_erase.returncode, 0)
        res_after_erase = self._run_helper(
            "get",
            "protocol=https\nhost=git.example.invalid\npath=team/service-a.git\n\n",
        )
        self.assertNotEqual(res_after_erase.returncode, 0)
        self.assertEqual(res_after_erase.stdout, "")


# ---------------------------------------------------------------------------
# 4. Per-User Persistent `/work` PVC Manager Tests
# ---------------------------------------------------------------------------


class TestUserWorkPvcManager(unittest.TestCase):
    def setUp(self) -> None:
        self.transport = _MockK8sPvcTransport()
        self.mgr = UserWorkPvcManager(
            namespace="workbench",
            transport=self.transport,
            label_prefix="workspace.example.invalid",
            default_size="10Gi",
            storage_class_name="gp3-retain",
        )

    def test_size_bounds_and_manifest_invariants(self) -> None:
        self.assertEqual(parse_work_volume_size_bytes("1Gi"), 1024**3)
        self.assertEqual(parse_work_volume_size_bytes("100Gi"), 100 * 1024**3)
        self.assertEqual(parse_work_volume_size_bytes("1024Mi"), 1024**3)
        for bad_size in ("512Mi", "0Gi", "101Gi", "1Ti", "-1Gi", "1.5Gi", "abc", ""):
            with self.assertRaises(PvcError):
                parse_work_volume_size_bytes(bad_size)

        with self.assertRaises(PvcError):
            UserWorkPvcManager(namespace="kube-system", transport=self.transport)

        manifest = build_user_work_pvc_manifest(
            owner_sub_hash=ALICE_HASH,
            namespace="workbench",
            size="20Gi",
            label_prefix="workspace.example.invalid",
            storage_class_name="gp3-retain",
        )
        self.assertEqual(manifest["metadata"]["name"], f"work-{ALICE_HASH}")
        self.assertEqual(manifest["metadata"]["namespace"], "workbench")
        labels = manifest["metadata"]["labels"]
        self.assertEqual(labels["component"], "terminal-work-volume")
        self.assertEqual(labels["workspace.example.invalid/owner-sub-hash"], ALICE_HASH)
        self.assertNotIn("workspace.example.invalid/component", labels)
        self.assertEqual(manifest["spec"]["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(manifest["spec"]["storageClassName"], "gp3-retain")

        vol, mount = build_work_volume_pod_patch(f"work-{ALICE_HASH}")
        self.assertEqual(vol["persistentVolumeClaim"]["claimName"], f"work-{ALICE_HASH}")
        self.assertEqual(mount["mountPath"], "/work")

    def test_ownership_isolation_uniform_404_and_tamper_refusal(self) -> None:
        alice_pvc = self.mgr.ensure_user_work_pvc(ALICE_HASH, size="15Gi")
        self.assertTrue(alice_pvc.created)
        self.assertEqual(alice_pvc.pvc_name, f"work-{ALICE_HASH}")

        # Idempotent re-ensure returns existing PVC
        alice_again = self.mgr.ensure_user_work_pvc(ALICE_HASH, size="15Gi")
        self.assertFalse(alice_again.created)

        # Cross-user access by Bob targeting Alice's PVC -> uniform 404 everywhere!
        for fn in (
            lambda: self.mgr.get_user_work_pvc(BOB_HASH, requested_pvc_name=alice_pvc.pvc_name),
            lambda: self.mgr.ensure_user_work_pvc(BOB_HASH, requested_pvc_name=alice_pvc.pvc_name),
            lambda: self.mgr.reset_vm_preserving_work(BOB_HASH, requested_pvc_name=alice_pvc.pvc_name),
            lambda: self.mgr.wipe_user_work_pvc(
                BOB_HASH,
                confirm_phrase=f"WIPE {alice_pvc.pvc_name}",
                requested_pvc_name=alice_pvc.pvc_name,
            ),
        ):
            with self.assertRaises(PvcNotFoundError) as ctx:
                fn()
            self.assertEqual(ctx.exception.status, 404)

        # Tampered PVC (mismatched owner label / RWX / A8 label / deletionTimestamp) -> uniform 404!
        stored = self.transport.pvcs[("workbench", alice_pvc.pvc_name)]
        stored["metadata"]["labels"]["workspace.example.invalid/owner-sub-hash"] = BOB_HASH
        with self.assertRaises(PvcNotFoundError):
            self.mgr.ensure_user_work_pvc(ALICE_HASH)
        stored["metadata"]["labels"]["workspace.example.invalid/owner-sub-hash"] = ALICE_HASH
        stored["spec"]["accessModes"] = ["ReadWriteMany"]
        with self.assertRaises(PvcNotFoundError):
            self.mgr.get_user_work_pvc(ALICE_HASH)
        stored["spec"]["accessModes"] = ["ReadWriteOnce"]
        stored["metadata"]["deletionTimestamp"] = "2026-11-28T16:00:00Z"
        with self.assertRaises(PvcNotFoundError):
            self.mgr.get_user_work_pvc(ALICE_HASH)

    def test_reset_vm_preserves_pvc_and_confirmed_wipe_deletes_pvc(self) -> None:
        self.mgr.ensure_user_work_pvc(ALICE_HASH, size="10Gi")
        recycled = []

        # Reset VM recycles Kata pod while preserving work-<owner-sub-hash> (ZERO PVC DELETE calls).
        reset_res = self.mgr.reset_vm_preserving_work(ALICE_HASH, recycle_pod_fn=lambda: recycled.append("pod-1"))
        self.assertEqual(reset_res.action, "reset_vm")
        self.assertTrue(reset_res.pvc_preserved)
        self.assertFalse(reset_res.pvc_deleted)
        self.assertTrue(reset_res.pod_recycled)
        self.assertEqual(recycled, ["pod-1"])
        self.assertIn(("workbench", work_pvc_name_for_owner(ALICE_HASH)), self.transport.pvcs)
        self.assertFalse(any(m == "DELETE" for m, _ in self.transport.calls))

        # Unconfirmed Wipe /work MUST fail closed and preserve PVC!
        for bad_confirm in ("", "yes", "WIPE", f"WIPE work-{BOB_HASH}"):
            with self.assertRaises(PvcError) as ctx:
                self.mgr.wipe_user_work_pvc(ALICE_HASH, confirm_phrase=bad_confirm)
            self.assertEqual(ctx.exception.status, 400)
        self.assertIn(("workbench", work_pvc_name_for_owner(ALICE_HASH)), self.transport.pvcs)

        # Confirmed Wipe /work tears down pod and deletes PVC cleanly.
        torn_down = []
        wipe_res = self.mgr.wipe_user_work_pvc(
            ALICE_HASH,
            confirm_phrase=expected_wipe_confirmation(ALICE_HASH),
            teardown_pod_fn=lambda: torn_down.append("pod-2"),
        )
        self.assertEqual(wipe_res.action, "wipe_work")
        self.assertFalse(wipe_res.pvc_preserved)
        self.assertTrue(wipe_res.pvc_deleted)
        self.assertEqual(torn_down, ["pod-2"])
        self.assertNotIn(("workbench", work_pvc_name_for_owner(ALICE_HASH)), self.transport.pvcs)
        with self.assertRaises(PvcNotFoundError):
            self.mgr.get_user_work_pvc(ALICE_HASH)


# ---------------------------------------------------------------------------
# 5. Confidential RAM-Only Browser Storage Guard Tests
# ---------------------------------------------------------------------------


class TestConfidentialRamOnlyStorageGuard(unittest.TestCase):
    def test_confidential_refuses_browser_cache_and_enforces_ram_only_ephemeral(self) -> None:
        classes = ["public", "normal", "confidential"]

        # Confidential + browser-cache -> fail-closed refusal!
        with self.assertRaises(StoragePolicyError) as ctx:
            enforce_desktop_storage_policy("confidential", "normal", classes, "browser-cache")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "desktop_browser_cache_forbidden")

        # Confidential + ephemeral -> RAM-only boot headers & zero browser persistence JSON!
        pol = enforce_desktop_storage_policy("confidential", "normal", classes, "ephemeral")
        self.assertEqual(pol.effective_mode, "ephemeral")
        self.assertTrue(pol.ram_only)
        self.assertTrue(pol.is_elevated_data_class)
        self.assertFalse(pol.allow_opfs)
        self.assertFalse(pol.allow_indexeddb)
        self.assertTrue(pol.clear_storage_on_boot)

        hdrs = pol.boot_headers()
        self.assertEqual(hdrs["Cross-Origin-Opener-Policy"], "same-origin")
        self.assertEqual(hdrs["Cross-Origin-Embedder-Policy"], "require-corp")
        self.assertEqual(hdrs["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertIn("no-store", hdrs["Cache-Control"])
        self.assertEqual(hdrs["Clear-Site-Data"], '"storage", "cache"')
        self.assertEqual(hdrs["X-Nexus-Desktop-Ram-Only"], "true")

        cfg = json.loads(pol.runtime_config_json())
        self.assertEqual(cfg["storageMode"], "ephemeral")
        self.assertTrue(cfg["ramOnly"])
        self.assertEqual(cfg["workMount"], "9p-remote-only")
        self.assertEqual(
            cfg["persistence"],
            {"opfs": False, "indexedDb": False, "localStorage": False, "cacheApi": False},
        )

    def test_cleared_classes_custom_classes_standalone_and_boot_fallback(self) -> None:
        classes = ["public", "normal", "confidential"]
        for cleared in ("public", "normal"):
            pol = enforce_desktop_storage_policy(cleared, "normal", classes, "browser-cache")
            self.assertEqual(pol.effective_mode, "browser-cache")
            self.assertFalse(pol.ram_only)
            self.assertTrue(pol.allow_opfs)
            self.assertFalse(pol.allow_indexeddb)
            self.assertEqual(pol.boot_headers()["X-Nexus-Desktop-Ram-Only"], "false")
            self.assertNotIn("Clear-Site-Data", pol.boot_headers())

        # W7-universal custom German/enterprise classes
        custom = ["oeffentlich", "intern", "vertraulich", "geheim"]
        with self.assertRaises(StoragePolicyError):
            enforce_desktop_storage_policy("vertraulich", "intern", custom, "browser-cache")
        with self.assertRaises(StoragePolicyError):
            enforce_desktop_storage_policy("geheim", "intern", custom, "browser-cache")
        pol_intern = enforce_desktop_storage_policy("intern", "intern", custom, "browser-cache")
        self.assertEqual(pol_intern.effective_mode, "browser-cache")

        # Standalone mode (hosted_model_clearance=None)
        self.assertEqual(
            enforce_desktop_storage_policy("normal", None, classes, "browser-cache").effective_mode,
            "browser-cache",
        )
        with self.assertRaises(StoragePolicyError):
            enforce_desktop_storage_policy("confidential", None, classes, "browser-cache")

        # Boot defense-in-depth fallback downgrades elevated browser-cache to RAM-only ephemeral
        downgraded = enforce_boot_ram_only_fallback("confidential", "normal", classes, "browser-cache")
        self.assertEqual(downgraded.effective_mode, "ephemeral")
        self.assertTrue(downgraded.ram_only)
        self.assertFalse(downgraded.allow_opfs)

        # Invalid/unknown classes or storage mode still fail closed!
        for bad_call in (
            lambda: enforce_desktop_storage_policy("unknown", "normal", classes, "ephemeral"),
            lambda: enforce_desktop_storage_policy("normal", "unknown", classes, "ephemeral"),
            lambda: enforce_desktop_storage_policy("normal", "normal", [], "ephemeral"),
            lambda: enforce_desktop_storage_policy("normal", "normal", classes, "disk-persist"),
        ):
            with self.assertRaises(StoragePolicyError):
                bad_call()


# ---------------------------------------------------------------------------
# 6. Wired Stack E2E (`TerminalBroker` + `SessionAgentServer` + `KubernetesWarmPoolBackend`)
# ---------------------------------------------------------------------------


class _MockK8sPodAndPvcTransport(_MockK8sPvcTransport):
    """Extends mock K8s transport with realistic Pending->Running/Ready Pod + Secret lifecycle (R1-H2)."""

    def __init__(self, *, pod_ip: str = "10.42.0.10", agent_port: int | None = None, gw_ctrl_port: int | None = None) -> None:
        super().__init__()
        self.pods: dict[tuple[str, str], dict[str, Any]] = {}
        self.secrets: dict[tuple[str, str], dict[str, Any]] = {}
        self._poll_counts: dict[tuple[str, str], int] = {}
        self.pod_ip = pod_ip
        self.agent_port = agent_port
        self.gw_ctrl_port = gw_ctrl_port
        self.fail_pod_delete = False

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> tuple[int, dict[str, Any]]:
        clean_path = path.split("?", 1)[0]
        if "/persistentvolumeclaims" in clean_path:
            return super().request(method, clean_path, body=body, content_type=content_type)
        self.calls.append((method, path))
        m_pods = re.fullmatch(r"/api/v1/namespaces/([^/]+)/pods", clean_path)
        m_pod = re.fullmatch(r"/api/v1/namespaces/([^/]+)/pods/([^/]+)", clean_path)
        m_secs = re.fullmatch(r"/api/v1/namespaces/([^/]+)/secrets", clean_path)
        m_sec = re.fullmatch(r"/api/v1/namespaces/([^/]+)/secrets/([^/]+)", clean_path)
        if method == "GET" and m_pods:
            ns = m_pods.group(1)
            return 200, {"items": [copy.deepcopy(v) for (pns, _), v in self.pods.items() if pns == ns]}
        if method == "POST" and m_pods and body is not None:
            ns = m_pods.group(1)
            name = str((body.get("metadata") or {}).get("name") or "")
            stored = copy.deepcopy(body)
            stored["metadata"]["uid"] = f"uid-{secrets.token_hex(6)}"
            stored["metadata"]["resourceVersion"] = "1"
            if self.agent_port is not None or self.gw_ctrl_port is not None:
                anns = stored["metadata"].setdefault("annotations", {})
                if self.agent_port is not None:
                    anns["workspace.example.invalid/agent-port"] = str(self.agent_port)
                if self.gw_ctrl_port is not None:
                    anns["workspace.example.invalid/gateway-control-port"] = str(self.gw_ctrl_port)
            # R1-H2: Real Kubernetes API always returns Pending with no podIP on POST!
            stored["status"] = {"phase": "Pending", "conditions": []}
            self.pods[(ns, name)] = stored
            self._poll_counts[(ns, name)] = 0
            return 201, copy.deepcopy(stored)
        if method == "GET" and m_pod:
            key = (m_pod.group(1), m_pod.group(2))
            item = self.pods.get(key)
            if item is None:
                return 404, {"message": "not found"}
            self._poll_counts[key] = self._poll_counts.get(key, 0) + 1
            if self._poll_counts[key] >= 2 and item["status"].get("phase") == "Pending":
                item["status"] = {
                    "phase": "Running",
                    "podIP": self.pod_ip,
                    "conditions": [{"type": "Ready", "status": "True"}],
                }
            return 200, copy.deepcopy(item)
        if method == "DELETE" and m_pod:
            if self.fail_pod_delete:
                return 500, {"message": "simulated pod delete failure"}
            removed = self.pods.pop((m_pod.group(1), m_pod.group(2)), None)
            return (200, {"status": "Success"}) if removed else (404, {"message": "not found"})
        if method == "POST" and m_secs and body is not None:
            ns = m_secs.group(1)
            name = str((body.get("metadata") or {}).get("name") or "")
            self.secrets[(ns, name)] = copy.deepcopy(body)
            return 201, copy.deepcopy(body)
        if method == "DELETE" and m_sec:
            self.secrets.pop((m_sec.group(1), m_sec.group(2)), None)
            return 200, {"status": "Success"}
        return 400, {"message": f"unsupported mock k8s path {method} {path}"}


def _http_call(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    raw = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    if raw is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = Request(url, data=raw, headers=hdrs, method=method)
    try:
        with urlopen(req, timeout=5.0) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as err:
        try:
            return int(err.code), {k.lower(): v for k, v in err.headers.items()}, err.read()
        finally:
            err.close()


class TestWiredBrokerSessionAgentAndK8sE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="test-ws-ux4d-wired-"))
        self.bg = _AsyncLoopThread()
        self.brokers: list[TerminalBroker] = []
        self.agents: list[SessionAgentServer] = []
        self.gateways: list[_MockCoreGatewayTlsServer] = []

    def tearDown(self) -> None:
        for b in reversed(self.brokers):
            self.bg.run(b.shutdown())
        for a in reversed(self.agents):
            self.bg.run(a.shutdown())
        for g in reversed(self.gateways):
            self.bg.run(g.shutdown())
        self.bg.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_wired_broker_enforces_storage_guard_identity_tokens_grants_and_pvc_reset_vs_wipe(self) -> None:
        auth = Authenticator(dev_login=False, allowed_roles=("developer",))
        transport = _MockK8sPodAndPvcTransport()
        pod_cfg = SessionPodConfig(
            image="registry.example.invalid/spiegel/nexus-workspaces/desktop-workbench:3.15.2-alpine3.24@sha256:"
            + ("4" * 64),
            work_dir="/work",
            codex_mode="tab",
            gateway_url="https://model-gateway.edge-gw.svc.cluster.local:8443",
            spiffe_helper_image=SPIFFE_HELPER_TEST_IMAGE,
            spiffe_trust_domain=TRUST_DOMAIN,
            work_volume_mode="persistent-per-user",
            work_volume_size="10Gi",
            work_volume_storage_class="gp3-delete",
            allowed_git_host="git.example.invalid",
        )
        backend = KubernetesWarmPoolBackend(
            namespace="workbench",
            pod_config=pod_cfg,
            label_prefix="workspace.example.invalid",
            warm_pool_size=2,  # R1-M3: forced to 0 when pvc_manager active!
            persistent_pod_poll_interval_seconds=0.01,
            transport=transport,
        )
        self.assertEqual(backend.warm_pool_size, 0)

        # 1. Confidential + browser-cache AND missing dataClass + browser-cache fail closed at TerminalBroker init (R1-M4)!
        with self.assertRaises(StoragePolicyError):
            TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                max_sessions_per_user=1,
                stream_name=STREAM_NAME,
                desktop_enabled=True,
                desktop_storage_mode="browser-cache",
                desktop_data_class="confidential",
                desktop_hosted_model_clearance="normal",
            )
        with self.assertRaises(StoragePolicyError):
            TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                max_sessions_per_user=1,
                stream_name=STREAM_NAME,
                desktop_enabled=True,
                desktop_storage_mode="browser-cache",
                desktop_data_class="",
            )
        # R1-M3: persistent-per-user with max_sessions_per_user > 1 fails closed!
        with self.assertRaises(ValueError):
            TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=backend,
                authenticator=auth,
                max_sessions_per_user=2,
                stream_name=STREAM_NAME,
                desktop_enabled=True,
                desktop_work_volume_mode="persistent-per-user",
            )

        actor_key = secrets.token_bytes(32)
        broker = TerminalBroker(
            host="127.0.0.1",
            port=0,
            backend=backend,
            authenticator=auth,
            max_sessions_per_user=1,
            label_prefix="workspace.example.invalid",
            stream_name=STREAM_NAME,
            base_path="/terminal",
            desktop_enabled=True,
            desktop_path="/desktop/",
            desktop_storage_mode="ephemeral",
            desktop_data_class="confidential",
            desktop_hosted_model_clearance="normal",
            desktop_codex_mode="tab",
            desktop_work_volume_mode="persistent-per-user",
            spiffe_trust_domain=TRUST_DOMAIN,
            allowed_git_host="git.example.invalid",
            delegated_actor_key=actor_key,
            enable_pod_control_push=False,
        )
        self.bg.run(broker.start())
        self.brokers.append(broker)
        base = f"http://127.0.0.1:{broker.bound_port}"
        origin = base
        alice_hdrs = {
            "X-Forwarded-User": "oidc-sub-alice-001",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Email": "alice@example.invalid",
            "X-Forwarded-Groups": "developer",
            "Origin": origin,
        }
        bob_hdrs = {
            "X-Forwarded-User": "oidc-sub-bob-002",
            "X-Forwarded-Preferred-Username": "bob",
            "X-Forwarded-Email": "bob@example.invalid",
            "X-Forwarded-Groups": "developer",
            "Origin": origin,
        }

        # 2. Boot HTML & `/desktop/api/desktop/config` enforce confidential RAM-only headers & tab configs (L5: /terminal/ returns 404).
        st_boot, h_boot, _ = _http_call(f"{base}/desktop/", headers=alice_hdrs)
        self.assertEqual(st_boot, 200)
        self.assertEqual(h_boot.get("x-nexus-desktop-ram-only"), "true")
        self.assertEqual(h_boot.get("clear-site-data"), '"storage", "cache"')
        st_term_cfg, _, _ = _http_call(f"{base}/terminal/api/desktop/config", headers=alice_hdrs)
        self.assertEqual(st_term_cfg, 404)
        st_cfg, h_cfg, b_cfg = _http_call(f"{base}/desktop/api/desktop/config", headers=alice_hdrs)
        self.assertEqual(st_cfg, 200)
        self.assertEqual(h_cfg.get("x-nexus-desktop-ram-only"), "true")
        cfg_json = json.loads(b_cfg.decode("utf-8"))
        self.assertIs(cfg_json["ramOnly"], True)
        self.assertEqual(cfg_json["persistence"]["opfs"], False)
        self.assertEqual(cfg_json["codexMode"], "tab")
        self.assertEqual(cfg_json["workVolumeMode"], "persistent-per-user")
        self.assertIn("agentConfigs", cfg_json)
        self.assertIn("nexus-gateway-token", cfg_json["agentConfigs"]["configToml"])

        # 3. Client GIT_AUTHOR_NAME body OR header spoof refused; valid session polls Pending->Running and populates _pod_endpoints (R1-H2)!
        st_spoof, _, _ = _http_call(
            f"{base}/desktop/api/sessions",
            method="POST",
            headers=alice_hdrs,
            payload={"title": "Desk", "GIT_AUTHOR_NAME": "Evil Admin"},
        )
        self.assertEqual(st_spoof, 400)
        st_hspoof, _, _ = _http_call(
            f"{base}/desktop/api/sessions",
            method="POST",
            headers={**alice_hdrs, "X-Git-Author-Name": "Evil Admin"},
            payload={"title": "Desk"},
        )
        self.assertEqual(st_hspoof, 400)

        st_sess, _, b_sess = _http_call(
            f"{base}/desktop/api/sessions",
            method="POST",
            headers=alice_hdrs,
            payload={"title": "Desk"},
        )
        self.assertEqual(st_sess, 201)
        sess_data = json.loads(b_sess.decode("utf-8"))
        sid = sess_data["session_id"]
        pod_name = sess_data["slot_id"]
        alice_pvc = f"work-{ALICE_HASH}"
        self.assertIn(("workbench", alice_pvc), transport.pvcs)
        # R1-H2: Verify persistent pod was polled to Running/Ready and endpoint registered!
        self.assertIn(pod_name, backend._pod_endpoints)
        self.assertIn(pod_name, backend._pod_gw_endpoints)
        self.assertIn(("workbench", f"{pod_name}-gw-secret"), transport.secrets)

        # 4. Delegated actor assertion & short-lived tab gateway token minted cleanly (incl. nexus-gateway-token CLI, R1-H4).
        st_act, _, b_act = _http_call(
            f"{base}/desktop/api/sessions/{sid}/delegated-actor", method="POST", headers=alice_hdrs
        )
        self.assertEqual(st_act, 200)
        act_data = json.loads(b_act.decode("utf-8"))
        self.assertIs(act_data["human"], False)
        verified_act = verify_delegated_actor(
            act_data["assertion"],
            hmac_key=actor_key,
            expected_stream=STREAM_NAME,
            expected_sub_hash=ALICE_HASH,
            expected_session_id=sid,
            expected_trust_domain=TRUST_DOMAIN,
        )
        self.assertIs(verified_act.human, False)

        # Mint pre-reset tab gateway token over authenticated broker endpoint + verify nexus-gateway-token CLI
        # refuses non-loopback http:// and ignores NEXUS_FORWARDED_* env vars (R2-C1)!
        st_gt_pre, _, b_gt_pre = _http_call(
            f"{base}/desktop/api/sessions/{sid}/gateway-token", method="POST", headers=alice_hdrs
        )
        self.assertEqual(st_gt_pre, 200)
        pre_reset_tok = json.loads(b_gt_pre.decode("utf-8"))["token"]
        self.assertTrue(pre_reset_tok.startswith("ngt1."))

        tok_bad_http = subprocess.run(
            [
                sys.executable,
                str(TAB_TOKEN_HELPER),
                "--broker-url",
                "http://broker.example.invalid/desktop",
                "--session-id",
                sid,
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        self.assertNotEqual(tok_bad_http.returncode, 0)
        self.assertIn("loopback", tok_bad_http.stderr.lower())

        tok_no_forged_hdr = subprocess.run(
            [sys.executable, str(TAB_TOKEN_HELPER), "--broker-url", f"{base}/desktop", "--session-id", sid],
            capture_output=True,
            text=True,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "NEXUS_FORWARDED_USER": "oidc-sub-alice-001",
                "NEXUS_FORWARDED_USERNAME": "alice",
                "NEXUS_FORWARDED_GROUPS": "developer",
            },
            timeout=10.0,
            check=False,
        )
        self.assertNotEqual(tok_no_forged_hdr.returncode, 0)
        self.assertIn("401", tok_no_forged_hdr.stderr)

        # 5. Short-lived human-confirmed Git push grant issued & revoked; unconfirmed refused!
        st_gu, _, _ = _http_call(
            f"{base}/desktop/api/sessions/{sid}/git-push-grant",
            method="POST",
            headers=alice_hdrs,
            payload={"repository": "team/app", "credential_secret": "tok-1", "human_confirmed": False},
        )
        self.assertEqual(st_gu, 403)
        st_gc, _, b_gc = _http_call(
            f"{base}/desktop/api/sessions/{sid}/git-push-grant",
            method="POST",
            headers=alice_hdrs,
            payload={"repository": "team/app", "credential_secret": "tok-1", "human_confirmed": True, "ttl_seconds": 120},
        )
        self.assertEqual(st_gc, 201)
        grant_id = json.loads(b_gc.decode("utf-8"))["grant_id"]
        st_gd, _, _ = _http_call(
            f"{base}/desktop/api/sessions/{sid}/git-push-grant/{grant_id}", method="DELETE", headers=alice_hdrs
        )
        self.assertEqual(st_gd, 200)

        # 6. Reset VM recycles pod while strictly preserving Alice's PVC AND allows minting a NEW tab token (R1-M1)!
        st_rst, _, _ = _http_call(f"{base}/desktop/api/sessions/{sid}/reset", method="POST", headers=alice_hdrs)
        self.assertEqual(st_rst, 200)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)
        # Old pre-reset token is invalidated, while NEW token mint succeeds!
        assert broker._tab_token_mgr is not None
        with self.assertRaises(TabGatewayTokenError):
            broker._tab_token_mgr.verify_token(pre_reset_tok)
        st_gt_after, _, b_gt_after = _http_call(
            f"{base}/desktop/api/sessions/{sid}/gateway-token", method="POST", headers=alice_hdrs
        )
        self.assertEqual(st_gt_after, 200)
        self.assertTrue(json.loads(b_gt_after.decode("utf-8"))["token"].startswith("ngt1."))

        # 7. Bob attempting Wipe /work on Alice's PVC receives uniform 404; non-string pvc_name returns 400 (R1-M6);
        # failed pod teardown aborts PVC delete with 503 (R1-M6); confirmed wipe deletes!
        st_bob_wipe, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=bob_hdrs,
            payload={"pvc_name": alice_pvc, "confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_bob_wipe, 404)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)

        st_non_str, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"pvc_name": 12345, "confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_non_str, 400)

        st_bad_wipe, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": "yes"},
        )
        self.assertEqual(st_bad_wipe, 400)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)

        # R1-M6: Simulate pod delete failure during wipe -> aborts PVC DELETE with 503 and preserves PVC!
        transport.fail_pod_delete = True
        st_fail_td, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_fail_td, 503)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)
        transport.fail_pod_delete = False

        st_ok_wipe, _, b_wipe = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_ok_wipe, 200)
        self.assertIs(json.loads(b_wipe.decode("utf-8"))["pvc_deleted"], True)
        self.assertNotIn(("workbench", alice_pvc), transport.pvcs)

        # R2-M5: If wipe fails teardown a second time after popping the session, retry MUST STILL fail 503
        # while the lingering pod exists, and only delete the PVC once the lingering pod is gone (404)!
        st_s2, _, _ = _http_call(f"{base}/desktop/api/sessions", method="POST", headers=alice_hdrs, payload={})
        self.assertEqual(st_s2, 201)
        transport.fail_pod_delete = True
        st_w1, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_w1, 503)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)
        # Session was popped, yet retrying wipe while pod delete STILL fails MUST still abort with 503!
        st_w2, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_w2, 503)
        self.assertIn(("workbench", alice_pvc), transport.pvcs)
        transport.fail_pod_delete = False
        st_w3, _, _ = _http_call(
            f"{base}/desktop/api/work-volume/wipe",
            method="POST",
            headers=alice_hdrs,
            payload={"confirm_phrase": f"WIPE {alice_pvc}"},
        )
        self.assertEqual(st_w3, 200)
        self.assertNotIn(("workbench", alice_pvc), transport.pvcs)

    def test_wired_tab_mode_wisp_gateway_proxy_and_git_exec_e2e(self) -> None:
        # R1-H3 + R1-H4: End-to-end `codexMode: tab` Wisp `gateway:8443` locked proxy + `exec` Git env & credential flow!
        pki = _generate_spiffe_pki(self.tmp_dir, serial_hex="4004")
        mock_gw = _MockCoreGatewayTlsServer(
            server_cert=pki["srv_cert"], server_key=pki["srv_key"], trust_bundle=pki["ca_cert"]
        )
        self.bg.run(mock_gw.start())
        self.gateways.append(mock_gw)

        actor_key = secrets.token_bytes(32)
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=actor_key)
        fwd = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{mock_gw.bound_port}",
            server_hostname="gateway.example.invalid",
            expected_gateway_spiffe_id=GATEWAY_SPIFFE_ID,
            svid_cert_path=pki["svid_cert"],
            svid_key_path=pki["svid_key"],
            trust_bundle_path=pki["ca_cert"],
            delegated_actor_fn=lambda: signer.mint(
                stream=STREAM_NAME, sub_hash=ALICE_HASH, session_id="sess-tab-01", trust_domain=TRUST_DOMAIN
            ),
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(fwd.start())
        try:
            auth = Authenticator(dev_login=False, allowed_roles=("developer",))
            local_backend = LocalPtyBackend(warm_pool_size=0, state_dir=self.tmp_dir / "local-state")
            broker = TerminalBroker(
                host="127.0.0.1",
                port=0,
                backend=local_backend,
                authenticator=auth,
                stream_name=STREAM_NAME,
                base_path="/terminal",
                desktop_enabled=True,
                desktop_path="/desktop/",
                desktop_storage_mode="ephemeral",
                desktop_data_class="normal",
                desktop_hosted_model_clearance="normal",
                desktop_codex_mode="tab",
                spiffe_trust_domain=TRUST_DOMAIN,
                allowed_git_host="git.example.invalid",
                delegated_actor_key=actor_key,
                tab_gateway_forwarder_url=fwd.base_url,
            )
            self.bg.run(broker.start())
            self.brokers.append(broker)
            base = f"http://127.0.0.1:{broker.bound_port}"
            alice_hdrs = {
                "X-Forwarded-User": "oidc-sub-alice-001",
                "X-Forwarded-Preferred-Username": "alice",
                "X-Forwarded-Email": "alice@example.invalid",
                "X-Forwarded-Groups": "developer",
                "Origin": base,
            }

            # Create session + issue short-lived tab gateway token & Git push grant
            st_s, _, b_s = _http_call(f"{base}/desktop/api/sessions", method="POST", headers=alice_hdrs, payload={})
            self.assertEqual(st_s, 201)
            sid = json.loads(b_s.decode("utf-8"))["session_id"]

            st_tok, _, b_tok = _http_call(
                f"{base}/desktop/api/sessions/{sid}/gateway-token", method="POST", headers=alice_hdrs
            )
            self.assertEqual(st_tok, 200)
            tab_tok = json.loads(b_tok.decode("utf-8"))["token"]

            st_grant, _, _ = _http_call(
                f"{base}/desktop/api/sessions/{sid}/git-push-grant",
                method="POST",
                headers=alice_hdrs,
                payload={
                    "repository": "team/demo",
                    "credential_secret": "scoped-push-token-99",
                    "human_confirmed": True,
                    "ttl_seconds": 120,
                },
            )
            self.assertEqual(st_grant, 201)

            # Connect over Wisp WS and test BOTH:
            # (a) gateway:8443 locked proxy (401 without token; 200 with valid ngt1 token stripped before SPIFFE mTLS!)
            # (b) pod:7682 exec sees GIT_AUTHOR_* + runs git-credential-nexus get resolving broker push grant!
            ws = SyncWebSocketClient.connect(
                "127.0.0.1",
                broker.bound_port,
                f"/desktop/ws/wisp/{sid}?epoch=1",
                headers=alice_hdrs,
            )
            try:
                ready_msg = ws.recv(timeout=5.0)
                self.assertEqual(ready_msg.opcode, OP_TEXT)
                cont_msg = ws.recv(timeout=5.0)
                self.assertEqual(cont_msg.opcode, OP_BINARY)

                # (a1) gateway:8443 without Authorization -> 401 (zero upstream calls!)
                ws.send_binary(encode_wisp_connect(1, "gateway", 8443))
                self.assertEqual(decode_wisp_packet(ws.recv(timeout=5.0).payload)[0], WISP_PKT_CONTINUE)
                raw_noauth = (
                    b"POST /v1/hosted/responses HTTP/1.1\r\nHost: gateway:8443\r\n"
                    b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                )
                ws.send_binary(encode_wisp_data(1, raw_noauth))
                resp_buf1 = bytearray()
                while True:
                    ptype, rsid, rpay = decode_wisp_packet(ws.recv(timeout=5.0).payload)
                    if rsid != 1:
                        continue
                    if ptype == WISP_PKT_DATA:
                        resp_buf1.extend(rpay)
                    elif ptype == WISP_PKT_CLOSE:
                        break
                self.assertIn(b"HTTP/1.1 401", resp_buf1)
                self.assertEqual(len(mock_gw.records), 0)

                # (a2) gateway:8443 WITH valid ngt1 token -> verified, stripped, relayed over SPIFFE TLS 1.3 mTLS!
                ws.send_binary(encode_wisp_connect(2, "gateway", 8443))
                self.assertEqual(decode_wisp_packet(ws.recv(timeout=5.0).payload)[0], WISP_PKT_CONTINUE)
                body2 = b'{"input":"tab-e2e"}'
                raw_auth = (
                    f"POST /v1/hosted/responses HTTP/1.1\r\nHost: gateway:8443\r\n"
                    f"Authorization: Bearer {tab_tok}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {len(body2)}\r\n\r\n"
                ).encode("ascii") + body2
                ws.send_binary(encode_wisp_data(2, raw_auth))
                resp_buf2 = bytearray()
                while True:
                    ptype, rsid, rpay = decode_wisp_packet(ws.recv(timeout=5.0).payload)
                    if rsid != 2:
                        continue
                    if ptype == WISP_PKT_DATA:
                        resp_buf2.extend(rpay)
                    elif ptype == WISP_PKT_CLOSE:
                        break
                self.assertIn(b"HTTP/1.1 200 OK", resp_buf2)
                gw_json = json.loads(resp_buf2.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
                self.assertEqual(gw_json["observed_spiffe"], ALICE_SPIFFE_ID)
                self.assertFalse(gw_json["had_authorization"])

                # (b) pod:7682 exec sees verified GIT_AUTHOR_* AND resolves git-credential-nexus end-to-end!
                ws.send_binary(encode_wisp_connect(3, "pod", 7682))
                self.assertEqual(decode_wisp_packet(ws.recv(timeout=5.0).payload)[0], WISP_PKT_CONTINUE)
                check_script = (
                    "import os, subprocess, sys; "
                    "p = subprocess.run([sys.executable, "
                    + repr(str(GIT_CREDENTIAL_HELPER))
                    + ", 'get'], input='protocol=https\\nhost=git.example.invalid\\npath=team/demo.git\\n\\n', "
                    "capture_output=True, text=True, check=True); "
                    "print(os.environ['GIT_AUTHOR_NAME'] + '|' + os.environ['GIT_AUTHOR_EMAIL']); "
                    "print(p.stdout.strip())"
                )
                start_payload = json.dumps({"argv": [sys.executable, "-c", check_script]}).encode("utf-8")
                ws.send_binary(encode_wisp_data(3, encode_exec_frame(EXEC_START, start_payload)))
                dec = ExecFrameDecoder()
                out_chunks = bytearray()
                exit_code: int | None = None
                while exit_code is None:
                    ptype, rsid, rpay = decode_wisp_packet(ws.recv(timeout=10.0).payload)
                    if rsid != 3:
                        continue
                    if ptype == WISP_PKT_DATA:
                        for ftype, fpay in dec.feed(rpay):
                            if ftype == EXEC_STDOUT:
                                out_chunks.extend(fpay)
                            elif ftype == EXEC_EXIT:
                                exit_code = int.from_bytes(fpay, "big", signed=True)
                    elif ptype == WISP_PKT_CLOSE:
                        break
                self.assertEqual(exit_code, 0)
                out_text = out_chunks.decode("utf-8")
                self.assertIn("alice|alice@example.invalid", out_text)
                self.assertIn("password=scoped-push-token-99", out_text)
            finally:
                ws.close()
        finally:
            self.bg.run(fwd.shutdown())

    def test_wired_session_agent_runs_spiffe_forwarder_and_provisions_zero_key_configs(self) -> None:
        pki = _generate_spiffe_pki(self.tmp_dir, serial_hex="3003")
        spiffe_dir = self.tmp_dir / "spiffe"
        spiffe_dir.mkdir()
        shutil.copyfile(pki["svid_cert"], spiffe_dir / "svid.pem")
        shutil.copyfile(pki["svid_key"], spiffe_dir / "svid_key.pem")
        shutil.copyfile(pki["ca_cert"], spiffe_dir / "svid_bundle.pem")

        mock_gw = _MockCoreGatewayTlsServer(
            server_cert=pki["srv_cert"], server_key=pki["srv_key"], trust_bundle=pki["ca_cert"]
        )
        self.bg.run(mock_gw.start())
        self.gateways.append(mock_gw)

        hmac_key = secrets.token_bytes(32)
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=hmac_key)
        grant_mgr = GitPushGrantManager(
            allowed_git_host="git.example.invalid",
            active_session_checker=lambda sid, owner: sid == "sess-agent-01" and owner == ALICE_HASH,
        )
        grant_mgr.issue_push_grant(
            owner_sub_hash=ALICE_HASH,
            session_id="sess-agent-01",
            repository="team/app",
            credential_secret="agent-wired-push-tok",
            human_confirmed=True,
        )

        async def _resolve_cred(owner: str, sid: str, proto: str, host: str, path: str) -> Any:
            return grant_mgr.resolve_credential(
                owner_sub_hash=owner, session_id=sid, protocol=proto, host=host, path=path
            )

        agent = SessionAgentServer(
            host="127.0.0.1",
            port=0,
            secret=secrets.token_hex(32),
            scratch_dir=self.tmp_dir / "scratch",
            work_dir=self.tmp_dir / "work",
            backend_mode="local-pty",
            codex_mode="pod",
            gateway_url=f"https://127.0.0.1:{mock_gw.bound_port}",
            gateway_loopback_port=0,
            gateway_server_hostname="gateway.example.invalid",
            spiffe_dir=spiffe_dir,
            delegated_actor_fn=lambda: signer.mint(
                stream=STREAM_NAME, sub_hash=ALICE_HASH, session_id="sess-agent-01", trust_domain=TRUST_DOMAIN
            ),
            allowed_git_host="git.example.invalid",
            git_credential_resolver=_resolve_cred,
        )
        self.bg.run(agent.start())
        self.agents.append(agent)
        assert agent.gateway_forwarder is not None

        # Latch slot -> writes zero-key TOML configs + host-pinned .gitconfig (ONLY because loopback git server is live!)
        slot = self.bg.run(agent._ensure_slot(ALICE_HASH, "sess-agent-01"))
        assert agent.git_credential_server is not None
        # R1-H3: Loopback git credential secret MUST be distinct from pod agent secret!
        self.assertNotEqual(agent._git_loopback_secret, agent._secret)
        cfg_toml = tomllib.loads((slot.home_dir / DEFAULT_AGENT_CONFIG_DIR_NAME / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            cfg_toml["model_providers"]["nexus_gateway"]["base_url"],
            f"http://127.0.0.1:{agent.gateway_forwarder.bound_port}/v1/hosted",
        )
        codex_toml = tomllib.loads((slot.home_dir / ".codex" / "config.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            codex_toml["model_providers"]["nexus_gateway"]["base_url"],
            f"http://127.0.0.1:{agent.gateway_forwarder.bound_port}/v1/hosted",
        )
        self.assertEqual(codex_toml["model_providers"]["nexus_gateway"]["wire_api"], "responses")
        self.assertIs(codex_toml["model_providers"]["nexus_gateway"]["requires_openai_auth"], False)
        self.assertIs(codex_toml["check_for_update_on_startup"], False)
        self.assertIs(codex_toml["features"]["daemon_auto_start"], False)
        self.assertNotIn("api_key", codex_toml["model_providers"]["nexus_gateway"])
        gitconfig = (slot.home_dir / ".gitconfig").read_text(encoding="utf-8")
        self.assertIn('[credential "https://git.example.invalid"]', gitconfig)
        self.assertIn("git-credential-nexus", gitconfig)

        # Call the agent's live loopback forwarder -> reaches mock core.gateway over TLS 1.3 SPIFFE mTLS!
        st, _, raw = _http_post(
            f"{agent.gateway_forwarder.base_url}/v1/hosted/responses",
            {"model": "sample-model", "input": "wired"},
            headers={"Authorization": "Bearer should-strip"},
        )
        self.assertEqual(st, 200)
        body = json.loads(raw.decode("utf-8"))
        self.assertEqual(body["observed_spiffe"], ALICE_SPIFFE_ID)
        self.assertFalse(body["had_authorization"])

        # R1-H1 & R1-H3 & R1-H4: An agent in `tab` mode (no pod loopback forwarder) with no Git host MUST NOT
        # write dead config.toml or .gitconfig!
        unwired_agent = SessionAgentServer(
            host="127.0.0.1",
            port=0,
            secret=secrets.token_hex(32),
            scratch_dir=self.tmp_dir / "scratch-unwired",
            work_dir=self.tmp_dir / "work-unwired",
            backend_mode="local-pty",
            codex_mode="tab",
            gateway_url="https://model-gateway.edge-gw.svc.cluster.local:8443",
            gateway_loopback_port=1,
            allowed_git_host="",
        )
        self.bg.run(unwired_agent.start())
        self.agents.append(unwired_agent)
        slot2 = self.bg.run(unwired_agent._ensure_slot(ALICE_HASH, "sess-agent-02"))
        self.assertFalse((slot2.home_dir / DEFAULT_AGENT_CONFIG_DIR_NAME / "config.toml").exists())
        self.assertFalse((slot2.home_dir / ".gitconfig").exists())
        # Air-gapped default ~/.codex/config.toml IS seeded without any dead gateway URL or API keys!
        tab_codex_toml = tomllib.loads((slot2.home_dir / ".codex" / "config.toml").read_text(encoding="utf-8"))
        self.assertIs(tab_codex_toml["check_for_update_on_startup"], False)
        self.assertIs(tab_codex_toml["features"]["daemon_auto_start"], False)
        self.assertIs(tab_codex_toml["features"]["plugins"], False)
        self.assertNotIn("model_providers", tab_codex_toml)

    def test_round1_regressions_git_gating_dev_login_scoped_revoke_wipe_lock_and_pod_relay(self) -> None:
        # 1. R1-M2: Default WS-UX-3 broker (`allowed_git_host=""`) admits non-ASCII / internal X-Forwarded-Email cleanly!
        auth_prod = Authenticator(dev_login=False, allowed_roles=("developer",))
        b_no_git = TerminalBroker(
            host="127.0.0.1",
            port=0,
            backend=LocalPtyBackend(warm_pool_size=0, state_dir=self.tmp_dir / "st-no-git"),
            authenticator=auth_prod,
            stream_name=STREAM_NAME,
            base_path="/terminal",
        )
        self.bg.run(b_no_git.start())
        self.brokers.append(b_no_git)
        base_no_git = f"http://127.0.0.1:{b_no_git.bound_port}"
        st_ws3, _, _ = _http_call(
            f"{base_no_git}/terminal/api/sessions",
            method="POST",
            headers={
                "X-Forwarded-User": "oidc-sub-nonascii",
                "X-Forwarded-Preferred-Username": "dev-local",
                "X-Forwarded-Email": "invalid-no-at-sign",
                "X-Forwarded-Groups": "developer",
                "Origin": base_no_git,
            },
            payload={},
        )
        self.assertEqual(st_ws3, 201)

        # 2. R1-M2 + R1-M6: `--dev-login` ignores untrusted X-Forwarded-Email; DELETE grant is session-scoped;
        # `_wiping_owners` blocks concurrent POST /api/sessions with 409!
        auth_dev = Authenticator(dev_login=True, allowed_roles=("developer",))
        b_dev = TerminalBroker(
            host="127.0.0.1",
            port=0,
            backend=LocalPtyBackend(warm_pool_size=0, state_dir=self.tmp_dir / "st-dev"),
            authenticator=auth_dev,
            stream_name=STREAM_NAME,
            base_path="/terminal",
            desktop_enabled=True,
            desktop_path="/desktop/",
            desktop_codex_mode="tab",
            allowed_git_host="git.example.invalid",
            max_sessions_per_user=2,
        )
        self.bg.run(b_dev.start())
        self.brokers.append(b_dev)
        base_dev = f"http://127.0.0.1:{b_dev.bound_port}"
        dev_cookie, _ = auth_dev.issue_dev_cookie_value("alice")
        dev_hdrs = {
            "Cookie": f"nexus_workbench_dev={dev_cookie}",
            "X-Forwarded-Email": "spoofed@evil.invalid",
            "Origin": base_dev,
        }
        st_d1, _, bd1 = _http_call(f"{base_dev}/desktop/api/sessions", method="POST", headers=dev_hdrs, payload={})
        self.assertEqual(st_d1, 201)
        sid1 = json.loads(bd1.decode("utf-8"))["session_id"]
        assert b_dev._sessions[sid1].git_identity is not None
        self.assertEqual(
            b_dev._sessions[sid1].git_identity["GIT_AUTHOR_EMAIL"],
            "alice@users.noreply.git.example.invalid",
        )
        st_d2, _, bd2 = _http_call(f"{base_dev}/desktop/api/sessions", method="POST", headers=dev_hdrs, payload={})
        self.assertEqual(st_d2, 201)
        sid2 = json.loads(bd2.decode("utf-8"))["session_id"]

        st_gr, _, bgr = _http_call(
            f"{base_dev}/desktop/api/sessions/{sid1}/git-push-grant",
            method="POST",
            headers=dev_hdrs,
            payload={"repository": "team/app", "credential_secret": "tok-scoped", "human_confirmed": True},
        )
        self.assertEqual(st_gr, 201)
        gid1 = json.loads(bgr.decode("utf-8"))["grant_id"]
        # Revoking sid1's grant via sid2 MUST fail with 404 and preserve sid1's grant!
        st_wrong_sid, _, _ = _http_call(
            f"{base_dev}/desktop/api/sessions/{sid2}/git-push-grant/{gid1}", method="DELETE", headers=dev_hdrs
        )
        self.assertEqual(st_wrong_sid, 404)
        st_right_sid, _, _ = _http_call(
            f"{base_dev}/desktop/api/sessions/{sid1}/git-push-grant/{gid1}", method="DELETE", headers=dev_hdrs
        )
        self.assertEqual(st_right_sid, 200)

        # Simulated in-flight wipe returns 409 on POST /api/sessions for the wiping owner
        dev_owner_hash = b_dev._sessions[sid1].owner_sub_hash
        b_dev._wiping_owners.add(dev_owner_hash)
        try:
            st_wipe_race, _, _ = _http_call(
                f"{base_dev}/desktop/api/sessions", method="POST", headers=dev_hdrs, payload={}
            )
            self.assertEqual(st_wipe_race, 409)
        finally:
            b_dev._wiping_owners.discard(dev_owner_hash)

        # 3. R2-C1 + L4 + L5 + L3: Unidirectional broker -> session-agent:7682 Git push grant push & revoke
        # (ZERO `/internal/git-credential/*` endpoint on broker:7681!), malformed email fallback (L4),
        # compact 5-segment JWE refusal (L5), and duplicate header refusal (L3)!
        # L4: Malformed X-Forwarded-Email falls back to users.noreply.<allowed_git_host> instead of bricking with 400!
        st_l4_dev, _, bd_l4 = _http_call(
            f"{base_dev}/desktop/api/sessions/{sid1}/gateway-token", method="POST", headers=dev_hdrs
        )
        self.assertEqual(st_l4_dev, 200)
        # Real `nexus-gateway-token` CLI succeeds with valid dev session cookie over loopback!
        tok_cookie_proc = subprocess.run(
            [
                sys.executable,
                str(TAB_TOKEN_HELPER),
                "--broker-url",
                f"{base_dev}/desktop",
                "--session-id",
                sid1,
                "--cookie",
                f"nexus_workbench_dev={dev_cookie}",
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        self.assertEqual(tok_cookie_proc.returncode, 0, tok_cookie_proc.stderr)
        self.assertTrue(tok_cookie_proc.stdout.strip().startswith("ngt1."))

        # L5: Compact 5-segment JWE credential is refused fail-closed with 403!
        jwe_hdr = base64.urlsafe_b64encode(b'{"alg":"dir","enc":"A256GCM"}').decode("ascii").rstrip("=")
        fake_jwe = f"{jwe_hdr}..aW5pdA.Y2lwaGVy.dGFn"
        st_jwe, _, b_jwe = _http_call(
            f"{base_dev}/desktop/api/sessions/{sid1}/git-push-grant",
            method="POST",
            headers=dev_hdrs,
            payload={"repository": "team/app", "credential_secret": fake_jwe, "human_confirmed": True},
        )
        self.assertEqual(st_jwe, 403)
        self.assertIn("encrypted_jwt_forbidden", b_jwe.decode("utf-8"))

        transport = _MockK8sPodAndPvcTransport()
        pod_cfg = SessionPodConfig(
            image="registry.example.invalid/spiegel/nexus-workspaces/desktop-workbench:3.15.2-alpine3.24@sha256:"
            + ("d" * 64),
            work_dir="/work",
            codex_mode="pod",
            gateway_url="https://model-gateway.edge-gw.svc.cluster.local:8443",
            spiffe_helper_image=SPIFFE_HELPER_TEST_IMAGE,
            spiffe_trust_domain=TRUST_DOMAIN,
            work_volume_mode="persistent-per-user",
            work_volume_size="10Gi",
            work_volume_storage_class="gp3-delete",
            allowed_git_host="git.example.invalid",
            route_tier="self-hosted",
        )
        k8s_backend = KubernetesWarmPoolBackend(
            namespace="workbench",
            pod_config=pod_cfg,
            label_prefix="workspace.example.invalid",
            warm_pool_size=0,
            persistent_pod_poll_interval_seconds=0.01,
            transport=transport,
        )
        b_k8s = TerminalBroker(
            host="127.0.0.1",
            port=0,
            backend=k8s_backend,
            authenticator=auth_prod,
            max_sessions_per_user=1,
            label_prefix="workspace.example.invalid",
            stream_name=STREAM_NAME,
            base_path="/terminal",
            desktop_enabled=True,
            desktop_path="/desktop/",
            desktop_work_volume_mode="persistent-per-user",
            allowed_git_host="git.example.invalid",
            enable_pod_control_push=False,
        )
        self.bg.run(b_k8s.start())
        self.brokers.append(b_k8s)
        base_k8s = f"http://127.0.0.1:{b_k8s.bound_port}"
        alice_k8s_hdrs = {
            "X-Forwarded-User": "oidc-sub-alice-001",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Email": "not-a-valid-email",  # L4: must fall back to noreply, not 400!
            "X-Forwarded-Groups": "developer",
            "Origin": base_k8s,
        }
        st_ks, _, bks = _http_call(f"{base_k8s}/desktop/api/sessions", method="POST", headers=alice_k8s_hdrs, payload={})
        self.assertEqual(st_ks, 201)
        ks_data = json.loads(bks.decode("utf-8"))
        ksid = ks_data["session_id"]
        kpod = ks_data["slot_id"]
        kpod_secret = k8s_backend._pod_endpoints[kpod][2]
        assert b_k8s._sessions[ksid].git_identity is not None
        self.assertEqual(
            b_k8s._sessions[ksid].git_identity["GIT_AUTHOR_EMAIL"],
            "alice@users.noreply.git.example.invalid",
        )

        # Start real SessionAgentServer using the pod secret, point backend endpoint at it, and enable unidirectional push!
        agent = SessionAgentServer(
            host="127.0.0.1",
            port=0,
            secret=kpod_secret,
            scratch_dir=self.tmp_dir / "k8s-agent-scratch",
            work_dir=self.tmp_dir / "k8s-agent-work",
            backend_mode="local-pty",
            allowed_git_host="git.example.invalid",
            route_tier="self-hosted",
        )
        self.bg.run(agent.start())
        self.agents.append(agent)
        k8s_backend._pod_endpoints[kpod] = ("127.0.0.1", agent.bound_port, kpod_secret)
        b_k8s._enable_pod_control_push = True

        # Unidirectional broker -> pod `/session-context` & `/git-push-grant` over TCP 7682 (R2-C1)!
        self.bg.run(
            k8s_backend.push_session_context(
                b_k8s._sessions[ksid].slot,
                git_identity=b_k8s._sessions[ksid].git_identity,
            )
        )
        st_kgr, _, bkgr = _http_call(
            f"{base_k8s}/desktop/api/sessions/{ksid}/git-push-grant",
            method="POST",
            headers=alice_k8s_hdrs,
            payload={"repository": "team/k8s", "credential_secret": "k8s-uni-tok-77", "human_confirmed": True},
        )
        self.assertEqual(st_kgr, 201)
        kgid = json.loads(bkgr.decode("utf-8"))["grant_id"]
        assert agent.git_credential_server is not None
        self.assertNotEqual(agent._git_loopback_secret, kpod_secret)
        self.assertEqual(agent._session_extra_env["GIT_AUTHOR_NAME"], "alice")

        # Real `git-credential-nexus get` resolves strictly from pod's in-memory loopback server (ZERO pod->broker call!)
        cred_proc = subprocess.run(
            [sys.executable, str(GIT_CREDENTIAL_HELPER), "get"],
            input="protocol=https\nhost=git.example.invalid\npath=team/k8s.git\n\n",
            capture_output=True,
            text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **agent._session_extra_env},
            timeout=10.0,
            check=False,
        )
        self.assertEqual(cred_proc.returncode, 0, cred_proc.stderr)
        self.assertIn("password=k8s-uni-tok-77", cred_proc.stdout)

        # R3-M1: Control-channel HMAC binds exact route AND sha256(body)! Replaying a valid `/session-context`
        # signature against `/git-push-grant/revoke` OR with a modified body MUST fail closed with 401!
        signed_body = json.dumps({"git_identity": {"GIT_AUTHOR_NAME": "alice"}}, separators=(",", ":")).encode("utf-8")
        ts_ctl = str(int(time.time()))
        n_swap = secrets.token_hex(16)
        sig_ctx = compute_agent_signature(
            kpod_secret, ts_ctl, n_swap, ksid, ALICE_HASH, channel="control", route="/session-context", body=signed_body
        )
        # Route swap (/session-context signature sent to /git-push-grant/revoke) -> 401!
        req_swap = Request(
            f"http://127.0.0.1:{agent.bound_port}/git-push-grant/revoke",
            data=signed_body,
            headers={
                "Content-Type": "application/json",
                "X-Nexus-Agent-Timestamp": ts_ctl,
                "X-Nexus-Agent-Nonce": n_swap,
                "X-Nexus-Agent-Signature": sig_ctx,
                "X-Nexus-Session-Id": ksid,
                "X-Nexus-Owner-Hash": ALICE_HASH,
            },
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx_swap:
            urlopen(req_swap, timeout=5.0)
        self.assertEqual(ctx_swap.exception.code, 401)
        ctx_swap.exception.close()

        # Body tamper (signature over signed_body sent to /session-context with altered body) -> 401!
        req_tamper = Request(
            f"http://127.0.0.1:{agent.bound_port}/session-context",
            data=b'{"git_identity":{"GIT_AUTHOR_NAME":"tampered"}}',
            headers={
                "Content-Type": "application/json",
                "X-Nexus-Agent-Timestamp": ts_ctl,
                "X-Nexus-Agent-Nonce": n_swap,
                "X-Nexus-Agent-Signature": sig_ctx,
                "X-Nexus-Session-Id": ksid,
                "X-Nexus-Owner-Hash": ALICE_HASH,
            },
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx_tamper:
            urlopen(req_tamper, timeout=5.0)
        self.assertEqual(ctx_tamper.exception.code, 401)
        ctx_tamper.exception.close()

        # R3-M2: If pod revocation fails transiently (unreachable pod), broker returns 503 WITHOUT popping
        # broker grant state, so retrying DELETE once pod is reachable succeeds 200 and revokes inside pod!
        with socket.socket() as unused_s:
            unused_s.bind(("127.0.0.1", 0))
            dead_port = unused_s.getsockname()[1]
        k8s_backend._pod_endpoints[kpod] = ("127.0.0.1", dead_port, kpod_secret)
        st_kdel_fail, _, _ = _http_call(
            f"{base_k8s}/desktop/api/sessions/{ksid}/git-push-grant/{kgid}",
            method="DELETE",
            headers=alice_k8s_hdrs,
        )
        self.assertEqual(st_kdel_fail, 503)
        # Restore live pod endpoint -> retry DELETE succeeds 200 and revokes inside pod!
        k8s_backend._pod_endpoints[kpod] = ("127.0.0.1", agent.bound_port, kpod_secret)
        st_kdel, _, _ = _http_call(
            f"{base_k8s}/desktop/api/sessions/{ksid}/git-push-grant/{kgid}",
            method="DELETE",
            headers=alice_k8s_hdrs,
        )
        self.assertEqual(st_kdel, 200)
        cred_after_rev = subprocess.run(
            [sys.executable, str(GIT_CREDENTIAL_HELPER), "get"],
            input="protocol=https\nhost=git.example.invalid\npath=team/k8s.git\n\n",
            capture_output=True,
            text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **agent._session_extra_env},
            timeout=10.0,
            check=False,
        )
        self.assertNotEqual(cred_after_rev.returncode, 0)

        # R4-M1: `revoke_git_push_grant(..., revoke_all=True)` against live SessionAgentServer returns 200
        # without raising TypeError and revokes all session grants inside the pod immediately!
        st_kgr2, _, _ = _http_call(
            f"{base_k8s}/desktop/api/sessions/{ksid}/git-push-grant",
            method="POST",
            headers=alice_k8s_hdrs,
            payload={"repository": "team/k8s", "credential_secret": "k8s-uni-tok-88", "human_confirmed": True},
        )
        self.assertEqual(st_kgr2, 201)
        cred_before_all = subprocess.run(
            [sys.executable, str(GIT_CREDENTIAL_HELPER), "get"],
            input="protocol=https\nhost=git.example.invalid\npath=team/k8s.git\n\n",
            capture_output=True,
            text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **agent._session_extra_env},
            timeout=10.0,
            check=False,
        )
        self.assertEqual(cred_before_all.returncode, 0, cred_before_all.stderr)
        self.assertIn("password=k8s-uni-tok-88", cred_before_all.stdout)
        self.bg.run(k8s_backend.revoke_git_push_grant(b_k8s._sessions[ksid].slot, revoke_all=True))
        cred_after_all = subprocess.run(
            [sys.executable, str(GIT_CREDENTIAL_HELPER), "get"],
            input="protocol=https\nhost=git.example.invalid\npath=team/k8s.git\n\n",
            capture_output=True,
            text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **agent._session_extra_env},
            timeout=10.0,
            check=False,
        )
        self.assertNotEqual(cred_after_all.returncode, 0)

        # R2-C1: `/internal/git-credential/get` is completely removed from broker port 7681!
        st_gone, _, _ = _http_call(
            f"{base_k8s}/internal/git-credential/get",
            method="POST",
            payload={"protocol": "https", "host": "git.example.invalid", "path": "team/k8s.git"},
        )
        self.assertEqual(st_gone, 401)

        # L3: Duplicate Content-Length / X-Nexus-Agent-Nonce header on session_agent is rejected with 400!
        with socket.create_connection(("127.0.0.1", agent.bound_port), timeout=5.0) as raw_sock:
            raw_sock.sendall(
                b"POST /session-context HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
            )
            dup_resp = raw_sock.recv(4096)
        self.assertIn(b"400 Bad Request", dup_resp)

        # R1-M3: If persistent pod deletion fails during Reset VM, broker returns 503 AND terminates the session!
        b_k8s._enable_pod_control_push = False
        transport.fail_pod_delete = True
        st_rst_fail, _, _ = _http_call(
            f"{base_k8s}/desktop/api/sessions/{ksid}/reset", method="POST", headers=alice_k8s_hdrs
        )
        transport.fail_pod_delete = False
        self.assertEqual(st_rst_fail, 503)
        self.assertNotIn(ksid, b_k8s._sessions)

    def test_round2_w10_route_tier_uri_san_only_midstream_ssl_and_control_hardening(self) -> None:
        # 1. R2-M4: Generate a pure SPIFFE URI-SAN-only gateway cert (NO DNS SAN!) and verify TLS 1.3 mTLS
        # succeeds when `expected_gateway_spiffe_id` is pinned (and fails closed 502 on URI SAN mismatch)!
        pki_dir = self.tmp_dir / "uri-san-only"
        pki_dir.mkdir()
        ca_key = pki_dir / "ca.key"
        ca_cert = pki_dir / "ca.pem"
        gw_key = pki_dir / "gw.key"
        gw_csr = pki_dir / "gw.csr"
        gw_cert = pki_dir / "gw.pem"
        svid_key = pki_dir / "svid.key"
        svid_csr = pki_dir / "svid.csr"
        svid_cert = pki_dir / "svid.pem"
        ext_ca = pki_dir / "ca.ext"
        ext_gw = pki_dir / "gw.ext"
        ext_svid = pki_dir / "svid.ext"
        ext_ca.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", encoding="utf-8")
        ext_gw.write_text(
            f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
            f"subjectAltName=URI:{GATEWAY_SPIFFE_ID}\n",
            encoding="utf-8",
        )
        ext_svid.write_text(
            f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n"
            f"subjectAltName=URI:{ALICE_SPIFFE_ID}\n",
            encoding="utf-8",
        )
        for cmd in (
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "2", "-subj", "/CN=spiffe-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
            ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(gw_key), "-out", str(gw_csr), "-subj", "/CN=uri-only-gw"],
            ["openssl", "x509", "-req", "-in", str(gw_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-set_serial", "0x5001", "-out", str(gw_cert), "-days", "2", "-extfile", str(ext_gw)],
            ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", str(svid_key), "-out", str(svid_csr), "-subj", "/CN=stream-svid"],
            ["openssl", "x509", "-req", "-in", str(svid_csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
             "-set_serial", "0x5002", "-out", str(svid_cert), "-days", "2", "-extfile", str(ext_svid)],
        ):
            subprocess.run(cmd, check=True, capture_output=True)

        mock_gw = _MockCoreGatewayTlsServer(server_cert=gw_cert, server_key=gw_key, trust_bundle=ca_cert)
        self.bg.run(mock_gw.start())
        self.gateways.append(mock_gw)

        actor_key = secrets.token_bytes(32)
        signer = DelegatedActorSigner(algorithm="HS256", hmac_key=actor_key)
        # R2-H1 + R2-M4: route_tier="self-hosted" refuses /v1/hosted/* with 403 while forwarding /v1/self-hosted/*
        # over TLS 1.3 mTLS against the URI-SAN-only SPIRE gateway certificate!
        fwd_elev = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{mock_gw.bound_port}",
            svid_cert_path=svid_cert,
            svid_key_path=svid_key,
            trust_bundle_path=ca_cert,
            delegated_actor_fn=lambda: signer.mint(
                stream=STREAM_NAME, sub_hash=ALICE_HASH, session_id="sess-r2-01", trust_domain=TRUST_DOMAIN
            ),
            expected_gateway_spiffe_id=GATEWAY_SPIFFE_ID,
            route_tier="self-hosted",
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(fwd_elev.start())
        try:
            st_hosted, _, _ = _http_post(f"{fwd_elev.base_url}/v1/hosted/responses", {"input": "blocked"})
            self.assertEqual(st_hosted, 403)
            st_self, _, raw_self = _http_post(f"{fwd_elev.base_url}/v1/self-hosted/responses", {"input": "ok"})
            self.assertEqual(st_self, 200)
            self.assertEqual(json.loads(raw_self.decode("utf-8"))["observed_spiffe"], ALICE_SPIFFE_ID)

            # 2. R2-M2: Mid-stream ssl.SSLError after SSE headers MUST NOT inject a second HTTP/1.1 502!
            class _SslFailReader:
                def __init__(self) -> None:
                    self._step = 0

                async def readuntil(self, _sep: bytes) -> bytes:
                    self._step += 1
                    if self._step == 1:
                        return b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
                    if self._step == 2:
                        return b"11\r\n"
                    raise ssl.SSLError("simulated mid-stream TLS record error")

                async def readexactly(self, _n: int) -> bytes:
                    return b"data: chunk-one\n\n\r\n"

            class _FakeWriter:
                def __init__(self) -> None:
                    self.buf = bytearray()

                def write(self, b: bytes) -> None:
                    self.buf.extend(b)

                async def drain(self) -> None:
                    return None

                def get_extra_info(self, _k: str, default: Any = None) -> Any:
                    return default

                def close(self) -> None:
                    return None

                async def wait_closed(self) -> None:
                    return None

            async def _run_ssl_midstream() -> bytes:
                fake_out = _FakeWriter()
                orig_open = asyncio.open_connection
                orig_verify = fwd_elev._verify_gateway_peer_spiffe_san

                async def _fake_open(*_a: Any, **_kw: Any) -> tuple[Any, Any]:
                    return _SslFailReader(), _FakeWriter()

                asyncio.open_connection = _fake_open  # type: ignore[assignment]
                fwd_elev._verify_gateway_peer_spiffe_san = lambda _w: None  # type: ignore[method-assign]
                try:
                    await fwd_elev.forward_validated_request_to_writer(
                        path="/v1/self-hosted/responses",
                        client_headers={"content-type": "application/json"},
                        body=b"{}",
                        writer=fake_out,  # type: ignore[arg-type]
                    )
                finally:
                    asyncio.open_connection = orig_open
                    fwd_elev._verify_gateway_peer_spiffe_san = orig_verify  # type: ignore[method-assign]
                return bytes(fake_out.buf)

            sse_raw = self.bg.run(_run_ssl_midstream())
            self.assertIn(b"HTTP/1.1 200 OK", sse_raw)
            self.assertIn(b"data: chunk-one", sse_raw)
            self.assertNotIn(b"HTTP/1.1 502", sse_raw)
        finally:
            self.bg.run(fwd_elev.shutdown())

        # 3. R2-H3 + R2-M3: `tab` mode forwarder does NOT start loopback server, while GatewayControlServer
        # rejects query strings, duplicate `x-nexus-gw-nonce`, and pre-body unauthenticated requests!
        holder = CachedDelegatedActorHolder()
        fwd_tab = SpiffeGatewayForwarder(
            gateway_url=f"https://127.0.0.1:{mock_gw.bound_port}",
            svid_cert_path=svid_cert,
            svid_key_path=svid_key,
            trust_bundle_path=ca_cert,
            delegated_actor_fn=holder.get_assertion,
            expected_gateway_spiffe_id=GATEWAY_SPIFFE_ID,
            route_tier="self-hosted",
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(fwd_tab.validate_svids())
        self.assertIsNone(fwd_tab._server)
        ctrl_secret = secrets.token_hex(32)
        ctrl = GatewayControlServer(
            forwarder=fwd_tab,
            actor_holder=holder,
            control_secret=ctrl_secret,
            codex_mode="tab",
            bind_host="127.0.0.1",
            bind_port=0,
        )
        self.bg.run(ctrl.start())
        try:
            # Query string refused with 400
            st_qs, _, _ = _http_post(f"http://127.0.0.1:{ctrl.bound_port}/_control/proxy?x=1", {})
            self.assertEqual(st_qs, 400)
            # Duplicate x-nexus-gw-nonce refused with 400
            with socket.create_connection(("127.0.0.1", ctrl.bound_port), timeout=5.0) as s:
                s.sendall(
                    b"POST /_control/delegated-actor HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"X-Nexus-Gw-Nonce: aaaaaaaaaaaaaaaa\r\nX-Nexus-Gw-Nonce: bbbbbbbbbbbbbbbb\r\n"
                    b"Content-Length: 2\r\n\r\n{}"
                )
                r_dup = s.recv(4096)
            self.assertIn(b"400 Bad Request", r_dup)
            # Missing auth headers rejected with 401 BEFORE reading huge body!
            with socket.create_connection(("127.0.0.1", ctrl.bound_port), timeout=5.0) as s:
                s.sendall(
                    b"POST /_control/proxy HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Content-Length: 9999999\r\n\r\n"
                )
                r_unauth = s.recv(4096)
            self.assertIn(b"401 Unauthorized", r_unauth)
        finally:
            self.bg.run(ctrl.shutdown())

        # 4. R2-H1: Confidential `tab` mode broker rejects /v1/hosted/responses over Wisp gateway:8443 with 403!
        auth = Authenticator(dev_login=False, allowed_roles=("developer",))
        b_conf_tab = TerminalBroker(
            host="127.0.0.1",
            port=0,
            backend=LocalPtyBackend(warm_pool_size=0, state_dir=self.tmp_dir / "st-conf-tab"),
            authenticator=auth,
            stream_name=STREAM_NAME,
            base_path="/terminal",
            desktop_enabled=True,
            desktop_path="/desktop/",
            desktop_storage_mode="ephemeral",
            desktop_data_class="confidential",
            desktop_hosted_model_clearance="normal",
            desktop_codex_mode="tab",
            spiffe_trust_domain=TRUST_DOMAIN,
            allowed_git_host="git.example.invalid",
            delegated_actor_key=actor_key,
        )
        self.bg.run(b_conf_tab.start())
        self.brokers.append(b_conf_tab)
        base_ct = f"http://127.0.0.1:{b_conf_tab.bound_port}"
        alice_ct = {
            "X-Forwarded-User": "oidc-sub-alice-001",
            "X-Forwarded-Preferred-Username": "alice",
            "X-Forwarded-Email": "alice@example.invalid",
            "X-Forwarded-Groups": "developer",
            "Origin": base_ct,
        }
        st_cs, _, bcs = _http_call(f"{base_ct}/desktop/api/sessions", method="POST", headers=alice_ct, payload={})
        self.assertEqual(st_cs, 201)
        csid = json.loads(bcs.decode("utf-8"))["session_id"]
        st_ct, _, bct = _http_call(
            f"{base_ct}/desktop/api/sessions/{csid}/gateway-token", method="POST", headers=alice_ct
        )
        self.assertEqual(st_ct, 200)
        ctok = json.loads(bct.decode("utf-8"))["token"]
        ws = SyncWebSocketClient.connect("127.0.0.1", b_conf_tab.bound_port, f"/desktop/ws/wisp/{csid}?epoch=1", headers=alice_ct)
        try:
            ws.recv(timeout=5.0)
            ws.recv(timeout=5.0)
            ws.send_binary(encode_wisp_connect(1, "gateway", 8443))
            self.assertEqual(decode_wisp_packet(ws.recv(timeout=5.0).payload)[0], WISP_PKT_CONTINUE)
            raw_hosted = (
                f"POST /v1/hosted/responses HTTP/1.1\r\nHost: gateway:8443\r\n"
                f"Authorization: Bearer {ctok}\r\nContent-Length: 2\r\n\r\n{{}}"
            ).encode("ascii")
            ws.send_binary(encode_wisp_data(1, raw_hosted))
            buf = bytearray()
            while True:
                ptype, rsid, rpay = decode_wisp_packet(ws.recv(timeout=5.0).payload)
                if rsid != 1:
                    continue
                if ptype == WISP_PKT_DATA:
                    buf.extend(rpay)
                elif ptype == WISP_PKT_CLOSE:
                    break
            self.assertIn(b"HTTP/1.1 403 Forbidden", buf)
        finally:
            ws.close()


if __name__ == "__main__":
    unittest.main()
