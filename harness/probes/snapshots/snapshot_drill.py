#!/usr/bin/env python3
# Feature: WS9
"""Snapshot and restore verification drill for `admin` Streams (SPEC.md §§10.1, 10.3, 10.4, U16, W39).

Modes:
  --dry-run          Offline verification:
                       1. Renders `charts/boundary` across `admin` (`active`, `sleeping`) and `gitops`
                          fixtures and extracts the exact Helm-rendered Python runner script.
                       2. Executes the extracted runner against an in-process TLS mock Kubernetes API +
                          RFC 6455 `v5.channel.k8s.io` WebSocket exec server across positive, edge-case,
                          and planted-fault scenarios (verifying exact `container=syncer` and `/vcluster snapshot`
                          exec invocation, failed snapshot self-cleanup, transient CSI error grace, stale
                          unready cleanup, `PreSync` failure gating, and unchanged `sleeping` skip).
                       3. Runs a local SQLite WAL concurrent-write background sanity check.
  --live-namespace   Live drill in a namespace-scoped sandbox (see live_drill.py).
  --live-host        Live drill on the throwaway host with deploy/throwaway-snapshots and Argo CD (see live_drill.py).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
FIXTURES_DIR = REPO_ROOT / "fixtures"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def render_boundary_docs(inst_path: Path, stream_path: Path, release_name: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["helm", "template", release_name, str(BOUNDARY_CHART), "-f", str(inst_path), "-f", str(stream_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed (rc={proc.returncode}):\n{proc.stderr}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d is not None]


def extract_runner_script(docs: list[dict[str, Any]], kind: str) -> tuple[str, dict[str, str]]:
    """Extracts the embedded Python runner script and env map from rendered CronJob or Job."""
    match = [d for d in docs if d.get("kind") == kind]
    if len(match) != 1:
        raise RuntimeError(f"expected exactly 1 {kind}, found {len(match)}")
    obj = match[0]
    if kind == "CronJob":
        pod_spec = obj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    elif kind == "Job":
        pod_spec = obj["spec"]["template"]["spec"]
    else:
        raise ValueError(f"unsupported kind {kind!r}")
    container = pod_spec["containers"][0]
    script = container["args"][0]
    env = {item["name"]: str(item["value"]) for item in container.get("env", [])}
    return script, env


def run_sqlite_wal_background_sanity(num_writers: int = 2, rows_per_writer: int = 150) -> dict[str, Any]:
    """Local background sanity check for SQLite WAL online backup (does NOT replace live kine/vcluster U16)."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ws9-sqlite-wal-") as tmp:
        tmp_dir = Path(tmp)
        live_db = tmp_dir / "state.db"
        staged_db = tmp_dir / "staged-state.db"
        restored_db = tmp_dir / "restored-state.db"

        init_conn = sqlite3.connect(str(live_db), timeout=30.0)
        init_conn.execute("PRAGMA journal_mode=WAL;")
        init_conn.execute("PRAGMA synchronous=NORMAL;")
        init_conn.execute("PRAGMA busy_timeout=30000;")
        mode = init_conn.execute("PRAGMA journal_mode;").fetchone()[0]
        if str(mode).lower() != "wal":
            raise AssertionError(f"expected WAL mode, got {mode!r}")
        init_conn.execute(
            "CREATE TABLE kine (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, value TEXT NOT NULL, checksum TEXT NOT NULL)"
        )
        baseline_rows = 40
        for idx in range(baseline_rows):
            payload = f"baseline-item-{idx}"
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            init_conn.execute(
                "INSERT INTO kine (name, value, checksum) VALUES (?, ?, ?)",
                (f"/registry/cm/base-{idx}", payload, digest),
            )
        init_conn.commit()
        init_conn.close()

        errors: list[str] = []
        written_counts = [0] * num_writers

        def writer_worker(worker_id: int) -> None:
            conn = sqlite3.connect(str(live_db), timeout=30.0)
            try:
                conn.execute("PRAGMA busy_timeout=30000;")
                for i in range(rows_per_writer):
                    key = f"/registry/configmaps/default/w{worker_id}-{i}"
                    val = f"payload-{worker_id}-{i}-{secrets.token_hex(8)}"
                    chk = hashlib.sha256(val.encode("utf-8")).hexdigest()
                    conn.execute("INSERT INTO kine (name, value, checksum) VALUES (?, ?, ?)", (key, val, chk))
                    conn.commit()
                    written_counts[worker_id] += 1
                    time.sleep(0.001)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"writer-{worker_id}: {exc}")
            finally:
                conn.close()

        threads = [threading.Thread(target=writer_worker, args=(wid,), daemon=True) for wid in range(num_writers)]
        for th in threads:
            th.start()

        while sum(written_counts) < 20 and any(th.is_alive() for th in threads):
            time.sleep(0.005)
        wal_present_during_backup = (tmp_dir / "state.db-wal").exists()

        src_conn = sqlite3.connect(str(live_db), timeout=30.0)
        dst_conn = sqlite3.connect(str(staged_db), timeout=30.0)
        try:
            src_conn.execute("PRAGMA busy_timeout=30000;")
            src_conn.backup(dst_conn, pages=16, sleep=0.001)
        finally:
            dst_conn.close()
            src_conn.close()

        for th in threads:
            th.join(timeout=30.0)
        if errors:
            raise AssertionError(f"concurrent writer errors: {errors}")

        shutil.copy2(staged_db, restored_db)
        for sidecar in (tmp_dir / "restored-state.db-wal", tmp_dir / "restored-state.db-shm"):
            if sidecar.exists():
                sidecar.unlink()

        chk_conn = sqlite3.connect(str(restored_db))
        try:
            integrity = chk_conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if integrity != "ok":
                raise AssertionError(f"restored SQLite integrity_check failed: {integrity!r}")
            rows = chk_conn.execute("SELECT name, value, checksum FROM kine").fetchall()
            if len(rows) < baseline_rows:
                raise AssertionError(f"expected at least {baseline_rows} restored rows, found {len(rows)}")
            for name, val, digest in rows:
                expected = hashlib.sha256(val.encode("utf-8")).hexdigest()
                if digest != expected:
                    raise AssertionError(f"corrupted row checksum for {name}")
        finally:
            chk_conn.close()

        return {
            "status": "pass",
            "scope": "local_background_sanity_only_not_kine_u16",
            "journal_mode": mode,
            "wal_present_during_backup": wal_present_during_backup,
            "baseline_rows": baseline_rows,
            "total_live_writes": sum(written_counts),
            "restored_consistent_rows": len(rows),
            "integrity_check": integrity,
            "duration_seconds": round(time.monotonic() - t0, 3),
        }


def generate_self_signed_tls(tmp_dir: Path) -> tuple[Path, Path]:
    """Generates an ephemeral localhost TLS cert+key with IP SAN 127.0.0.1 via openssl."""
    cert = tmp_dir / "apiserver.crt"
    key = tmp_dir / "apiserver.key"
    cfg = tmp_dir / "openssl.cnf"
    cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=127.0.0.1\n"
        "[v3]\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "basicConstraints=CA:TRUE\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-config",
            str(cfg),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {proc.stderr}")
    return cert, key


def _ws_server_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


@dataclass
class MockClusterState:
    expected_token: str = "test-sa-token"
    statefulset: dict[str, Any] | None = None
    pvc: dict[str, Any] | None = None
    pod: dict[str, Any] | None = None
    leases: dict[str, dict[str, Any]] = field(default_factory=dict)
    lease_ops: list[str] = field(default_factory=list)
    lease_gets: int = 0
    drop_foreign_lease_after_gets: int = 0  # the foreign holder finishes after N reads of its Lease
    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    snapshot_ready_after_polls: int = 1
    snapshot_error: str | None = None
    snapshot_error_polls: int = 0  # If > 0, returns error only on first N polls then recovers.
    snapshot_poll_counts: dict[str, int] = field(default_factory=dict)
    exec_exit_code: int = 0
    exec_stdout: str = "Successfully wrote snapshot to container:///data/snapshot-staging/state-snapshot.tar.gz.tmp\n"
    exec_stderr: str = ""
    exec_stall: bool = False  # upgrade the exec stream, then never send its status
    exec_calls: list[dict[str, Any]] = field(default_factory=list)
    created_snapshots: list[str] = field(default_factory=list)
    deleted_snapshots: list[str] = field(default_factory=list)
    snapshot_seq: int = 0


class MockK8sServer:
    """In-process HTTPS Kubernetes API + RFC 6455 `v5.channel.k8s.io` exec mock server."""

    def __init__(self, state: MockClusterState, cert_path: Path, key_path: Path) -> None:
        self.state = state
        self.cert_path = cert_path
        self.key_path = key_path
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> MockK8sServer:
        state = self.state

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: ARG002
                return

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != f"Bearer {state.expected_token}":
                    self._send_json(401, {"kind": "Status", "status": "Failure", "message": "Unauthorized"})
                    return False
                return True

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _handle_exec_ws(self, parsed: Any) -> None:
                qs = parse_qs(parsed.query)
                state.exec_calls.append(
                    {
                        "path": parsed.path,
                        "container": qs.get("container", [""])[0],
                        "command": qs.get("command", []),
                    }
                )
                ws_key = self.headers.get("Sec-WebSocket-Key", "")
                accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n"
                    "\r\n"
                )
                self.connection.sendall(resp.encode("ascii"))
                if state.exec_stall:
                    time.sleep(3)
                    self.close_connection = True
                    return
                if state.exec_stdout:
                    self.connection.sendall(_ws_server_frame(0x2, b"\x01" + state.exec_stdout.encode("utf-8")))
                if state.exec_stderr:
                    self.connection.sendall(_ws_server_frame(0x2, b"\x02" + state.exec_stderr.encode("utf-8")))
                if state.exec_exit_code == 0:
                    st_obj: dict[str, Any] = {"metadata": {}, "status": "Success"}
                else:
                    st_obj = {
                        "metadata": {},
                        "status": "Failure",
                        "message": f"command terminated with exit code {state.exec_exit_code}",
                        "reason": "NonZeroExitCode",
                        "details": {"causes": [{"reason": "ExitCode", "message": str(state.exec_exit_code)}]},
                    }
                self.connection.sendall(_ws_server_frame(0x2, b"\x03" + json.dumps(st_obj).encode("utf-8")))
                self.connection.sendall(_ws_server_frame(0x8, b""))
                self.close_connection = True

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                p = parsed.path
                if p.endswith("/exec") and self.headers.get("Upgrade", "").lower() == "websocket":
                    self._handle_exec_ws(parsed)
                    return
                if "/statefulsets/" in p:
                    if state.statefulset is None:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    else:
                        self._send_json(200, state.statefulset)
                    return
                if "/persistentvolumeclaims/" in p:
                    if state.pvc is None:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    else:
                        self._send_json(200, state.pvc)
                    return
                if "/pods/" in p:
                    if state.pod is None:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    else:
                        self._send_json(200, state.pod)
                    return
                if "/leases/" in p:
                    name = p.rsplit("/", 1)[-1]
                    state.lease_gets += 1
                    if state.drop_foreign_lease_after_gets and state.lease_gets >= state.drop_foreign_lease_after_gets:
                        state.leases.pop(name, None)
                    lease = state.leases.get(name)
                    self._send_json(200, lease) if lease else self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    return
                if p.endswith("/volumesnapshots"):
                    self._send_json(
                        200,
                        {
                            "apiVersion": "snapshot.storage.k8s.io/v1",
                            "kind": "VolumeSnapshotList",
                            "items": list(state.snapshots.values()),
                        },
                    )
                    return
                if "/volumesnapshots/" in p:
                    snap_name = p.rsplit("/", 1)[-1]
                    snap = state.snapshots.get(snap_name)
                    if snap is None:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                        return
                    polls = state.snapshot_poll_counts.get(snap_name, 0) + 1
                    state.snapshot_poll_counts[snap_name] = polls
                    if state.snapshot_error is not None and (state.snapshot_error_polls == 0 or polls <= state.snapshot_error_polls):
                        snap["status"] = {"readyToUse": False, "error": {"message": state.snapshot_error}}
                    elif polls >= state.snapshot_ready_after_polls:
                        snap["status"] = {"readyToUse": True, "restoreSize": "5Gi"}
                    self._send_json(200, snap)
                    return
                self._send_json(404, {"status": "Failure", "message": f"unhandled GET {p}"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if parsed.path.endswith("/leases"):
                    name = body["metadata"]["name"]
                    if name in state.leases:
                        self._send_json(409, {"status": "Failure", "reason": "AlreadyExists"})
                        return
                    body["metadata"].update(uid=f"uid-{len(state.lease_ops)}", resourceVersion="1")
                    state.leases[name] = body
                    state.lease_ops.append(f"create {body['spec']['holderIdentity'].split('/')[0]}")
                    self._send_json(201, body)
                    return
                if parsed.path.endswith("/volumesnapshots"):
                    state.snapshot_seq += 1
                    name = body["metadata"]["name"]
                    body["metadata"]["creationTimestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    body["status"] = {"readyToUse": False}
                    state.snapshots[name] = body
                    state.created_snapshots.append(name)
                    self._send_json(201, body)
                    return
                self._send_json(404, {"status": "Failure", "message": f"unhandled POST {parsed.path}"})

            def do_PUT(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                name = parsed.path.rsplit("/", 1)[-1]
                current = state.leases.get(name) if "/leases/" in parsed.path else None
                if current is None:
                    self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    return
                if body["metadata"].get("resourceVersion") != current["metadata"]["resourceVersion"]:
                    self._send_json(409, {"status": "Failure", "reason": "Conflict"})
                    return
                body["metadata"]["resourceVersion"] = str(int(current["metadata"]["resourceVersion"]) + 1)
                state.leases[name] = body
                state.lease_ops.append(f"takeover {body['spec']['holderIdentity'].split('/')[0]}")
                self._send_json(200, body)

            def do_DELETE(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if "/leases/" in parsed.path:
                    name = parsed.path.rsplit("/", 1)[-1]
                    current = state.leases.get(name)
                    pre = body.get("preconditions") or {}
                    if current is None:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    elif (pre.get("uid"), pre.get("resourceVersion")) != (current["metadata"]["uid"], current["metadata"]["resourceVersion"]):
                        self._send_json(409, {"status": "Failure", "reason": "Conflict"})
                    else:
                        del state.leases[name]
                        state.lease_ops.append("release")
                        self._send_json(200, {"status": "Success"})
                    return
                if "/volumesnapshots/" in parsed.path:
                    name = parsed.path.rsplit("/", 1)[-1]
                    if name in state.snapshots:
                        del state.snapshots[name]
                        state.deleted_snapshots.append(name)
                        self._send_json(200, {"status": "Success"})
                    else:
                        self._send_json(404, {"status": "Failure", "reason": "NotFound"})
                    return
                self._send_json(404, {"status": "Failure", "message": f"unhandled DELETE {parsed.path}"})

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def execute_rendered_runner(
    script: str,
    env_overrides: dict[str, str],
    state: MockClusterState,
    tmp_dir: Path,
    cert_path: Path,
    key_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    token_path = tmp_dir / "sa.token"
    token_path.write_text(state.expected_token, encoding="utf-8")
    with MockK8sServer(state, cert_path, key_path) as srv:
        env = dict(os.environ)
        env.update(env_overrides)
        env["KUBERNETES_SERVICE_HOST"] = "127.0.0.1"
        env["KUBERNETES_SERVICE_PORT"] = str(srv.port)
        env["K8S_CA_PATH"] = str(cert_path)
        env["K8S_TOKEN_PATH"] = str(token_path)
        env["POLL_INTERVAL_SECONDS"] = "0.02"
        env["WAIT_TIMEOUT_SECONDS"] = "5"
        env["LOCK_WAIT_SECONDS"] = "5"
        env["ERROR_GRACE_SECONDS"] = "0.06"
        env["STALE_UNREADY_SECONDS"] = "60"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


def held_lease(name: str, holder: str, *, age_seconds: float = 0.0, duration: int = 2160) -> dict[str, Any]:
    """A Lease another run holds (or held, when age_seconds exceeds duration)."""
    stamp = (datetime.now(timezone.utc) - timedelta(seconds=age_seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": name, "uid": "uid-foreign", "resourceVersion": "7"},
        "spec": {"holderIdentity": holder, "leaseDurationSeconds": duration, "acquireTime": stamp, "renewTime": stamp},
    }


def _assert_valid_vcluster_exec_call(call: dict[str, Any], release: str) -> None:
    if call.get("container") != "syncer":
        raise AssertionError(f"expected exec container='syncer', got {call.get('container')!r}")
    cmd = call.get("command") or []
    if len(cmd) < 3 or cmd[0] != "sh" or cmd[1] != "-c":
        raise AssertionError(f"unexpected exec command argv: {cmd!r}")
    shell_body = cmd[2]
    for required_tok in (
        "exec 9>/data/snapshot-staging/.lock",
        "flock -n 9",
        "rm -f /data/snapshot-staging/*.tmp",
        f"VCLUSTER_NAME={release}",
        "VCLUSTER_STORAGE_OPTIONS=",
        "timeout ",
        "/vcluster snapshot",
        "gzip -t",
        "mv -f",
        "/data/snapshot-staging/state-snapshot.tar.gz",
        "/data/snapshot-staging/source",
        "sync",
    ):
        if required_tok not in shell_body:
            raise AssertionError(f"exec command missing {required_tok!r}: {shell_body!r}")


def _discover_dry_run_fixture(
    fixture_dir: Path | None = None,
) -> tuple[Path, Path, str, Path, str, Path, str]:
    """Discovers installation, active/sleeping admin Streams, and a gitops Stream from fixtures without hardcoding names."""
    candidates: list[Path]
    if fixture_dir is not None:
        candidates = [fixture_dir]
    else:
        candidates = [
            entry
            for entry in sorted(FIXTURES_DIR.iterdir())
            if entry.is_dir()
            and not entry.is_symlink()
            and entry.name != "invalid"
            and not entry.name.endswith("-invalid")
            and not entry.name.startswith(".")
        ]

    for candidate in candidates:
        inst_path = candidate / "installation.yaml"
        streams_dir = candidate / "streams"
        if not inst_path.is_file() or not streams_dir.is_dir():
            continue
        admin_active: tuple[Path, str] | None = None
        admin_sleep: tuple[Path, str] | None = None
        gitops_stream: tuple[Path, str] | None = None
        for stream_path in sorted(streams_dir.glob("*.yaml")):
            if not stream_path.is_file() or stream_path.is_symlink():
                continue
            doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("stream"), dict):
                continue
            st = doc["stream"]
            name = st.get("name")
            if not isinstance(name, str) or not name:
                continue
            access = st.get("access")
            lifecycle = st.get("lifecycle")
            if access == "admin" and lifecycle == "active" and admin_active is None:
                admin_active = (stream_path, name)
            elif access == "admin" and lifecycle == "sleeping" and admin_sleep is None:
                admin_sleep = (stream_path, name)
            elif access == "gitops" and lifecycle == "active" and gitops_stream is None:
                gitops_stream = (stream_path, name)
        if admin_active is not None and admin_sleep is not None and gitops_stream is not None:
            return (
                inst_path,
                admin_active[0],
                admin_active[1],
                admin_sleep[0],
                admin_sleep[1],
                gitops_stream[0],
                gitops_stream[1],
            )
    raise RuntimeError(
        "no fixture directory found with installation.yaml plus active admin, sleeping admin, and active gitops streams"
    )


def run_dry_run_drill(fixture_dir: Path | None = None) -> dict[str, Any]:
    """Runs offline Helm render, mock TLS/WebSocket PreSync/CronJob drills, and SQLite WAL background check."""
    (
        inst_path,
        admin_active_path,
        active_stream_name,
        admin_sleep_path,
        sleep_stream_name,
        gitops_path,
        gitops_stream_name,
    ) = _discover_dry_run_fixture(fixture_dir)

    active_release = f"vc-{active_stream_name}"
    active_pvc = f"data-{active_release}-0"
    active_pod = f"{active_release}-0"
    sleep_release = f"vc-{sleep_stream_name}"
    sleep_pvc = f"data-{sleep_release}-0"
    gitops_release = f"vc-{gitops_stream_name}"

    active_docs = render_boundary_docs(inst_path, admin_active_path, active_release)
    sleep_docs = render_boundary_docs(inst_path, admin_sleep_path, sleep_release)
    gitops_docs = render_boundary_docs(inst_path, gitops_path, gitops_release)

    if any(d.get("kind") in ("CronJob", "Job") for d in gitops_docs):
        raise AssertionError("gitops Stream must not render snapshot CronJob or Job")

    presync_script, presync_env = extract_runner_script(active_docs, "Job")
    sched_sleep_script, sched_sleep_env = extract_runner_script(sleep_docs, "CronJob")

    sqlite_result = run_sqlite_wal_background_sanity()

    results: dict[str, Any] = {
        "mode": "dry-run",
        "sqlite_wal_background_sanity": sqlite_result,
        "runner_scenarios": {},
    }

    with tempfile.TemporaryDirectory(prefix="ws9-mock-k8s-") as tmp:
        tmp_dir = Path(tmp)
        cert_path, key_path = generate_self_signed_tls(tmp_dir)

        # Scenario 1: PreSync on brand-new Stream (404 StatefulSet -> fast no-op exit 0).
        st1 = MockClusterState(statefulset=None)
        p1 = execute_rendered_runner(presync_script, presync_env, st1, tmp_dir, cert_path, key_path)
        if p1.returncode != 0 or st1.created_snapshots:
            raise AssertionError(f"scenario initial_install failed: rc={p1.returncode} stderr={p1.stderr}")
        results["runner_scenarios"]["presync_initial_install_noop"] = "pass"

        # Scenario 2: PreSync when running images already match target ring -> fast no-op exit 0.
        matching_sts = {
            "metadata": {"name": active_release, "generation": 3},
            "spec": {
                "replicas": 1,
                "template": {
                    "spec": {
                        "initContainers": [{"name": "kubernetes", "image": presync_env["TARGET_KUBERNETES_IMAGE"]}],
                        "containers": [{"name": "syncer", "image": presync_env["TARGET_VCLUSTER_IMAGE"]}],
                    }
                },
            },
            "status": {"observedGeneration": 3, "readyReplicas": 1},
        }
        st2 = MockClusterState(
            statefulset=matching_sts,
            pvc={"metadata": {"name": active_pvc}, "status": {"phase": "Bound"}},
        )
        p2 = execute_rendered_runner(presync_script, presync_env, st2, tmp_dir, cert_path, key_path)
        if p2.returncode != 0 or st2.created_snapshots or st2.exec_calls:
            raise AssertionError(f"scenario unchanged_images failed: rc={p2.returncode} stderr={p2.stderr}")
        results["runner_scenarios"]["presync_unchanged_images_noop"] = "pass"

        # Scenario 3: PreSync on ring upgrade -> waits for the Lease a scheduled run holds, runs online exec,
        # creates snapshot, prunes, releases the Lease.
        old_sts = {
            "metadata": {"name": active_release, "generation": 4},
            "spec": {
                "replicas": 1,
                "template": {
                    "spec": {
                        "initContainers": [{"name": "kubernetes", "image": "old-k8s@sha256:" + "0" * 64}],
                        "containers": [{"name": "syncer", "image": presync_env["TARGET_VCLUSTER_IMAGE"]}],
                    }
                },
            },
            "status": {"observedGeneration": 4, "readyReplicas": 1},
        }
        keep_count = int(presync_env["SNAPSHOT_KEEP"])
        existing_snaps = {
            f"{active_release}-s-2026112000{i // 60:02d}{i % 60:02d}-aaaaaa": {
                "metadata": {
                    "name": f"{active_release}-s-2026112000{i // 60:02d}{i % 60:02d}-aaaaaa",
                    "creationTimestamp": f"2026-11-20T00:{i // 60:02d}:{i % 60:02d}Z",
                },
                "status": {"readyToUse": True},
            }
            for i in range(1, keep_count + 1)
        }
        st3 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": active_pvc}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": active_pod},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            leases={presync_env["LOCK_NAME"]: held_lease(presync_env["LOCK_NAME"], "scheduled/other")},
            drop_foreign_lease_after_gets=2,
            snapshots=existing_snaps,
        )
        p3 = execute_rendered_runner(presync_script, presync_env, st3, tmp_dir, cert_path, key_path)
        if (
            p3.returncode != 0
            or len(st3.exec_calls) != 1
            or len(st3.created_snapshots) != 1
            or len(st3.deleted_snapshots) != 1
            or st3.lease_ops != ["create presync", "release"]
            or st3.leases
        ):
            raise AssertionError(
                f"scenario presync_upgrade failed: rc={p3.returncode} execs={len(st3.exec_calls)} "
                f"created={st3.created_snapshots} deleted={st3.deleted_snapshots} lease_ops={st3.lease_ops} stderr={p3.stderr}"
            )
        _assert_valid_vcluster_exec_call(st3.exec_calls[0], active_release)
        prefix = presync_env["LABEL_PREFIX"]
        labels = st3.snapshots[st3.created_snapshots[0]]["metadata"]["labels"]
        want = {f"{prefix}/stream": presync_env["STREAM_NAME"], f"{prefix}/installation": presync_env["INSTALLATION_NAME"]}
        if {k: labels.get(k) for k in want} != want:
            raise AssertionError(f"snapshot is not bound to its Stream and installation: {labels}")
        if f"{presync_env['INSTALLATION_NAME']}/{presync_env['STREAM_NAME']}" not in st3.exec_calls[0]["command"][2]:
            raise AssertionError("staged archive does not name its Stream and installation")
        results["runner_scenarios"]["presync_upgrade_online_snapshot_and_prune"] = "pass"

        # Scenario 4 (Planted Fault): PreSync exec fails -> non-zero exit blocks Argo CD sync, 0 snapshots created.
        st4 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": active_pvc}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": active_pod},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            exec_exit_code=17,
            exec_stderr="simulated /vcluster snapshot failure\n",
        )
        p4 = execute_rendered_runner(presync_script, presync_env, st4, tmp_dir, cert_path, key_path)
        if p4.returncode == 0 or st4.created_snapshots:
            raise AssertionError(f"planted fault exec failure did not block PreSync: rc={p4.returncode}")
        _assert_valid_vcluster_exec_call(st4.exec_calls[0], active_release)
        results["runner_scenarios"]["planted_fault_presync_exec_blocks_sync"] = "pass"

        # Scenario 5 (Planted Fault + M2 cleanup): Persistent CSI status.error -> deletes failed snapshot,
        # exits non-zero (blocks sync), and leaves existing healthy backups untouched.
        existing_snap_name = f"{active_release}-existing"
        st5 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": active_pvc}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": active_pod},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            snapshots={
                existing_snap_name: {
                    "metadata": {"name": existing_snap_name, "creationTimestamp": "2026-11-20T00:00:00Z"},
                    "status": {"readyToUse": True},
                }
            },
            snapshot_error="simulated persistent CSI CreateSnapshot quota error",
        )
        p5 = execute_rendered_runner(presync_script, presync_env, st5, tmp_dir, cert_path, key_path)
        if (
            p5.returncode == 0
            or len(st5.created_snapshots) != 1
            or st5.deleted_snapshots != st5.created_snapshots
            or existing_snap_name not in st5.snapshots
        ):
            raise AssertionError(
                f"planted fault snapshot error failed: rc={p5.returncode} created={st5.created_snapshots} deleted={st5.deleted_snapshots}"
            )
        results["runner_scenarios"]["planted_fault_presync_snapshot_error_cleans_up_and_blocks"] = "pass"

        # Scenario 6: Sleeping Stream takes 1 stopped-volume snapshot (no exec), then skips redundant ticks (W39).
        sleep_sts = {
            "metadata": {"name": sleep_release, "generation": 9},
            "spec": {"replicas": 0, "template": {"spec": {"containers": [], "initContainers": []}}},
            "status": {"observedGeneration": 9, "readyReplicas": 0},
        }
        st6 = MockClusterState(
            statefulset=sleep_sts,
            pvc={"metadata": {"name": sleep_pvc, "uid": "pvc-before-restore"}, "status": {"phase": "Bound"}},
            pod=None,
        )
        p6a = execute_rendered_runner(sched_sleep_script, sched_sleep_env, st6, tmp_dir, cert_path, key_path)
        if p6a.returncode != 0 or len(st6.created_snapshots) != 1 or st6.exec_calls:
            raise AssertionError(f"sleeping first tick failed: rc={p6a.returncode} stderr={p6a.stderr}")
        p6b = execute_rendered_runner(sched_sleep_script, sched_sleep_env, st6, tmp_dir, cert_path, key_path)
        if p6b.returncode != 0 or len(st6.created_snapshots) != 1 or st6.exec_calls:
            raise AssertionError(f"sleeping second tick was not skipped: created={st6.created_snapshots}")
        results["runner_scenarios"]["sleeping_stream_single_snapshot_then_skip"] = "pass"

        # Scenario 7: a restore replaced the claim at the same StatefulSet generation -> the next tick snapshots again.
        st6.pvc = {"metadata": {"name": sleep_pvc, "uid": "pvc-after-restore"}, "status": {"phase": "Bound"}}
        p7 = execute_rendered_runner(sched_sleep_script, sched_sleep_env, st6, tmp_dir, cert_path, key_path)
        if p7.returncode != 0 or len(st6.created_snapshots) != 2:
            raise AssertionError(f"tick after a restore was skipped: created={st6.created_snapshots} stderr={p7.stderr}")
        results["runner_scenarios"]["sleeping_stream_snapshots_again_after_restore"] = "pass"

        # Scenario 8 (Planted Fault): a restore holds the Lease -> the scheduled run waits within its bound, fails
        # with lock-busy, and neither snapshots nor touches the restore's Lease.
        st8 = MockClusterState(
            statefulset=sleep_sts,
            pvc={"metadata": {"name": sleep_pvc, "uid": "pvc-x"}, "status": {"phase": "Bound"}},
            pod=None,
            leases={sched_sleep_env["LOCK_NAME"]: held_lease(sched_sleep_env["LOCK_NAME"], "restore/operator")},
        )
        p8 = execute_rendered_runner(
            sched_sleep_script, sched_sleep_env, st8, tmp_dir, cert_path, key_path, extra_env={"LOCK_WAIT_SECONDS": "0.1"}
        )
        if (
            p8.returncode == 0
            or "ERROR[lock-busy]" not in p8.stderr
            or st8.created_snapshots
            or st8.lease_ops
            or st8.leases[sched_sleep_env["LOCK_NAME"]]["spec"]["holderIdentity"] != "restore/operator"
        ):
            raise AssertionError(f"held restore Lease did not stop the scheduled run: rc={p8.returncode} stderr={p8.stderr}")
        results["runner_scenarios"]["planted_fault_restore_lease_blocks_scheduled_run"] = "pass"

    results["status"] = "pass"
    return results


def _run_kubectl(args: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(["kubectl", *args], input=input_text, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed (rc={proc.returncode}):\n{proc.stderr}")
    return proc


def verify_live_rbac(namespace: str, release: str, *, presync_hook_present: bool = True) -> dict[str, Any]:
    """Verifies minimal namespace-scoped RBAC for CronJob and PreSync ServiceAccounts via kubectl auth can-i.

    After a sync Argo CD has deleted the PreSync hook's Role (SPEC.md section 10.3): then its ServiceAccount must be
    denied everything, also what the hook may do while it runs.
    """
    pvc_name = f"data-{release}-0"
    pod_name = f"{release}-0"
    checks: list[tuple[str, list[str], bool]] = [
        # CronJob SA positive checks
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["get", f"statefulsets.apps/{release}"], True),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["get", f"persistentvolumeclaims/{pvc_name}"], True),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["get", f"pods/{pod_name}"], True),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["create", f"pods/{pod_name}", "--subresource=exec"], True),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["create", "volumesnapshots.snapshot.storage.k8s.io"], True),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["update", f"leases.coordination.k8s.io/{release}-snapshot-lock"], True),
        # CronJob SA negative checks (W6, zero Secrets, zero workload pods, zero Job list, no other Lease)
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["update", f"statefulsets.apps/{release}"], False),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["get", "secrets"], False),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["create", "pods/other-pod", "--subresource=exec"], False),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["list", "jobs.batch"], False),
        (f"system:serviceaccount:{namespace}:{release}-snapshot", ["update", "leases.coordination.k8s.io/other-lease"], False),
        (f"system:serviceaccount:{namespace}:{release}-presync-snapshot", ["delete", f"leases.coordination.k8s.io/{release}-snapshot-lock"], presync_hook_present),
        (f"system:serviceaccount:{namespace}:{release}-presync-snapshot", ["create", f"pods/{pod_name}", "--subresource=exec"], presync_hook_present),
        (f"system:serviceaccount:{namespace}:{release}-presync-snapshot", ["list", "jobs.batch"], False),
        (f"system:serviceaccount:{namespace}:{release}-presync-snapshot", ["get", "secrets"], False),
    ]
    results: dict[str, str] = {}
    for sa_user, verb_target, expected_allow in checks:
        proc = _run_kubectl(["-n", namespace, "auth", "can-i", "--as", sa_user, *verb_target], check=False)
        allowed = proc.stdout.strip().lower() == "yes"
        key = f"{sa_user.rsplit(':', 1)[-1]}:{' '.join(verb_target)}"
        if allowed != expected_allow:
            raise RuntimeError(f"RBAC check {key} returned allowed={allowed}, expected {expected_allow} ({proc.stderr.strip()})")
        results[key] = "allow" if allowed else "deny"
    return results


# The restore Pod refuses a staged archive of another Stream or installation (SPEC.md section 10.1).
RESTORE_SCRIPT = (
    "set -eu; "
    'found="$(cat /data/snapshot-staging/source 2>/dev/null || true)"; '
    'if [ "$found" != "$EXPECTED_SOURCE" ]; then '
    "echo \"refusing restore: the staged archive belongs to '${found:-unknown}', not '$EXPECTED_SOURCE'\" >&2; exit 3; fi; "
    "exec /vcluster restore"
)


def build_restore_pod_manifest(
    *,
    namespace: str,
    stream: str,
    release: str,
    installation: str,
    label_prefix: str,
    cp_node_selector: dict[str, str],
    vcluster_image: str,
    k8s_image: str,
    target_zone: str | None = None,
    move_from: str | None = None,
    cp_tolerations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Builds the restricted-PSS one-shot /vcluster restore Pod manifest matching docs/runbooks/restore-admin-stream.md.

    move_from names the `<installation>/<stream>` whose archive a cross-installation move replays; only then does the
    Pod accept a foreign archive, and it replays it with --new-vcluster.
    """
    opts_b64 = base64.b64encode(
        json.dumps({"type": "container", "container": {"path": "/data/snapshot-staging/state-snapshot.tar.gz"}}).encode("utf-8")
    ).decode("ascii")
    selector = dict(cp_node_selector)
    if target_zone:
        selector["topology.kubernetes.io/zone"] = target_zone
    script = RESTORE_SCRIPT + (" --new-vcluster" if move_from else "")
    expected_source = move_from or f"{installation}/{stream}"
    pod_spec: dict[str, Any] = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "priorityClassName": "workspace-control-plane",
        "nodeSelector": selector,
    }
    if cp_tolerations:
        pod_spec["tolerations"] = [dict(t) for t in cp_tolerations]
    pod_spec.update(
        {
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 12345,
                "runAsGroup": 12345,
                "fsGroup": 12345,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "initContainers": [
                {
                    "name": "kubernetes",
                    "image": k8s_image,
                    "command": ["cp", "-r", "/kubernetes/.", "/binaries/"],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "resources": {
                        "requests": {"cpu": "40m", "memory": "64Mi", "ephemeral-storage": "256Mi"},
                        "limits": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "512Mi"},
                    },
                    "volumeMounts": [{"name": "binaries", "mountPath": "/binaries"}],
                }
            ],
            "containers": [
                {
                    "name": "restore",
                    "image": vcluster_image,
                    "command": ["sh", "-c", script],
                    "env": [
                        {"name": "VCLUSTER_NAME", "value": release},
                        {"name": "VCLUSTER_STORAGE_OPTIONS", "value": opts_b64},
                        {"name": "EXPECTED_SOURCE", "value": expected_source},
                    ],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 12345,
                        "runAsGroup": 12345,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "128Mi"},
                        "limits": {"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "512Mi"},
                    },
                    "volumeMounts": [
                        {"name": "data", "mountPath": "/data"},
                        {"name": "binaries", "mountPath": "/binaries"},
                        {"name": "vcluster-config", "mountPath": "/var/lib/vcluster", "readOnly": True},
                        {"name": "tmp", "mountPath": "/tmp"},
                    ],
                }
            ],
            "volumes": [
                {"name": "data", "persistentVolumeClaim": {"claimName": f"data-{release}-0"}},
                {"name": "binaries", "emptyDir": {}},
                {"name": "vcluster-config", "secret": {"secretName": f"vc-config-{release}"}},
                {"name": "tmp", "emptyDir": {}},
            ],
        }
    )
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{release}-restore",
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/part-of": "workspace-boundary",
                "app.kubernetes.io/name": "control-plane-snapshot",
                "app.kubernetes.io/instance": release,
                "app.kubernetes.io/component": "manual-restore",
                f"{label_prefix}/stream": stream,
                f"{label_prefix}/task": "betrieb",
            },
        },
        "spec": pod_spec,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WS9 admin Stream snapshot and restore drill.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Offline render, mock API runner scenarios and SQLite WAL check.")
    mode.add_argument("--live-namespace", metavar="NS", help="Live drill in a namespace-scoped sandbox without the snapshot API.")
    mode.add_argument("--live-host", action="store_true", help="Live drill on the throwaway host with the CSI add-on and Argo CD.")
    parser.add_argument("--fixture-dir", type=Path, default=None, help="Optional fixture directory for --dry-run.")
    parser.add_argument("--storage-class", help="Control-plane StorageClass (default: deploy/throwaway-snapshots values).")
    parser.add_argument("--snapshot-class", help="VolumeSnapshotClass (default: deploy/throwaway-snapshots values).")
    parser.add_argument("--argocd-namespace", default="argocd-sys", help="Argo CD namespace of the throwaway host.")
    parser.add_argument("--registry-namespace", default="registry-sys", help="OCI registry namespace of the throwaway host.")
    parser.add_argument("--timeout", type=int, default=600, help="Wait limit in seconds for each live step.")
    args = parser.parse_args(argv)

    if args.dry_run:
        report = run_dry_run_drill(fixture_dir=args.fixture_dir)
    else:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from harness.probes.snapshots import live_drill

        report = live_drill.run_namespace_drill(args.live_namespace, args.timeout) if args.live_namespace else live_drill.run_host_drill(args)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
