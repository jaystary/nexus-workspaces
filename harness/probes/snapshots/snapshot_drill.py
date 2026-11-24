#!/usr/bin/env python3
# Feature: WS9
"""Snapshot and restore verification drill for `admin` Streams (SPEC.md §§10.1, 10.3, 10.4, U16, W39).

Modes:
  --dry-run  Offline verification:
               1. Renders `charts/boundary` across `admin` (`active`, `sleeping`) and `gitops`
                  fixtures and verifies runner script extraction.
               2. Runs a real SQLite WAL concurrent-write + online backup (`sqlite3.Connection.backup`)
                  and restore consistency check (`PRAGMA integrity_check == ok`).
               3. Executes the exact Helm-rendered Python snapshot runner against a local TLS mock
                  Kubernetes API + RFC 6455 `v5.channel.k8s.io` WebSocket exec server, covering:
                    - initial install no-op (`404` StatefulSet),
                    - unchanged ring image no-op,
                    - ring upgrade `PreSync` online snapshot + active CronJob wait + retention prune,
                    - planted failing `PreSync` exec hook (exits non-zero to block Argo CD sync),
                    - planted failing `VolumeSnapshot` `status.error` (exits non-zero, preserves backups),
                    - scheduled `sleeping` Stream single stopped-volume snapshot + subsequent skip (`W39`).
  --live     Dev-host `H` probe for `U16` and `W39` (requires explicit `--namespace`, `--release`,
             `--vsc`, and `--confirm-live` after the owner's go; never touches cloud resources otherwise).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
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


def run_sqlite_wal_online_backup_drill(num_writers: int = 2, rows_per_writer: int = 150) -> dict[str, Any]:
    """Proves online SQLite WAL backup + restore consistency under active concurrent writes."""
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
        # Seed baseline rows committed before concurrent load starts.
        baseline_rows = 40
        for idx in range(baseline_rows):
            payload = f"baseline-secret-or-cm-{idx}"
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            init_conn.execute("INSERT INTO kine (name, value, checksum) VALUES (?, ?, ?)", (f"/registry/cm/base-{idx}", payload, digest))
        init_conn.commit()
        init_conn.close()

        stop_event = threading.Event()
        errors: list[str] = []
        written_counts = [0] * num_writers

        def writer_worker(worker_id: int) -> None:
            conn = sqlite3.connect(str(live_db), timeout=30.0)
            try:
                conn.execute("PRAGMA busy_timeout=30000;")
                for i in range(rows_per_writer):
                    if stop_event.is_set():
                        break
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

        # Wait until concurrent writes are actively creating WAL frames, then take online backup.
        while sum(written_counts) < 20 and any(th.is_alive() for th in threads):
            time.sleep(0.005)
        wal_path = tmp_dir / "state.db-wal"
        wal_present_during_backup = wal_path.exists()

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

        # Simulate restore into a clean volume (removing any stale -wal/-shm files first).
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
            "journal_mode": mode,
            "wal_present_during_backup": wal_present_during_backup,
            "baseline_rows": baseline_rows,
            "total_live_writes": sum(written_counts),
            "restored_consistent_rows": len(rows),
            "integrity_check": integrity,
            "duration_seconds": round(time.monotonic() - t0, 3),
        }


def _generate_self_signed_tls(tmp_dir: Path) -> tuple[Path, Path]:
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
    jobs: list[dict[str, Any]] = field(default_factory=list)
    job_list_polls: int = 0
    clear_active_jobs_after_polls: int = 0
    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    snapshot_ready_after_polls: int = 1
    snapshot_error: str | None = None
    snapshot_poll_counts: dict[str, int] = field(default_factory=dict)
    exec_exit_code: int = 0
    exec_stdout: str = "Successfully wrote snapshot to container:///data/snapshot-staging/state-snapshot.tar.gz.tmp\n"
    exec_stderr: str = ""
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
                        "details": {
                            "causes": [{"reason": "ExitCode", "message": str(state.exec_exit_code)}]
                        },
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
                if p.endswith("/jobs"):
                    state.job_list_polls += 1
                    if state.clear_active_jobs_after_polls and state.job_list_polls > state.clear_active_jobs_after_polls:
                        items = [
                            {
                                "metadata": j["metadata"],
                                "status": {"active": 0, "conditions": [{"type": "Complete", "status": "True"}]},
                            }
                            for j in state.jobs
                        ]
                    else:
                        items = state.jobs
                    self._send_json(200, {"apiVersion": "batch/v1", "kind": "JobList", "items": items})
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
                    state.snapshot_poll_counts[snap_name] = state.snapshot_poll_counts.get(snap_name, 0) + 1
                    if state.snapshot_error is not None:
                        snap["status"] = {"readyToUse": False, "error": {"message": state.snapshot_error}}
                    elif state.snapshot_poll_counts[snap_name] >= state.snapshot_ready_after_polls:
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
                if parsed.path.endswith("/volumesnapshots"):
                    state.snapshot_seq += 1
                    name = body["metadata"]["name"]
                    body["metadata"]["creationTimestamp"] = f"2026-11-24T00:00:{state.snapshot_seq:02d}Z"
                    body["status"] = {"readyToUse": False}
                    state.snapshots[name] = body
                    state.created_snapshots.append(name)
                    self._send_json(201, body)
                    return
                self._send_json(404, {"status": "Failure", "message": f"unhandled POST {parsed.path}"})

            def do_DELETE(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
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
        env["WAIT_TIMEOUT_SECONDS"] = "10"
        return subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


def run_dry_run_drill() -> dict[str, Any]:
    """Runs offline Helm render, SQLite WAL online-backup drill, and simulated PreSync/CronJob drills."""
    inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
    admin_active_path = FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"
    admin_sleep_path = FIXTURES_DIR / "nordwerk" / "streams" / "werkstatt.yaml"
    gitops_path = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"

    active_docs = render_boundary_docs(inst_path, admin_active_path, "vc-versand")
    sleep_docs = render_boundary_docs(inst_path, admin_sleep_path, "vc-werkstatt")
    gitops_docs = render_boundary_docs(inst_path, gitops_path, "vc-lagerplanung")

    if any(d.get("kind") in ("CronJob", "Job") for d in gitops_docs):
        raise AssertionError("gitops Stream must not render snapshot CronJob or Job")

    presync_script, presync_env = extract_runner_script(active_docs, "Job")
    sched_sleep_script, sched_sleep_env = extract_runner_script(sleep_docs, "CronJob")

    sqlite_result = run_sqlite_wal_online_backup_drill()

    results: dict[str, Any] = {
        "mode": "dry-run",
        "sqlite_wal_online_backup": sqlite_result,
        "runner_scenarios": {},
    }

    with tempfile.TemporaryDirectory(prefix="ws9-mock-k8s-") as tmp:
        tmp_dir = Path(tmp)
        cert_path, key_path = _generate_self_signed_tls(tmp_dir)

        # Scenario 1: PreSync on brand-new Stream (404 StatefulSet -> fast no-op exit 0).
        st1 = MockClusterState(statefulset=None)
        p1 = execute_rendered_runner(presync_script, presync_env, st1, tmp_dir, cert_path, key_path)
        if p1.returncode != 0 or st1.created_snapshots:
            raise AssertionError(f"scenario initial_install failed: rc={p1.returncode} stderr={p1.stderr}")
        results["runner_scenarios"]["presync_initial_install_noop"] = "pass"

        # Scenario 2: PreSync when running images already match target ring -> fast no-op exit 0.
        matching_sts = {
            "metadata": {"name": "vc-versand", "generation": 3},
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
            pvc={"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Bound"}},
        )
        p2 = execute_rendered_runner(presync_script, presync_env, st2, tmp_dir, cert_path, key_path)
        if p2.returncode != 0 or st2.created_snapshots or st2.exec_calls:
            raise AssertionError(f"scenario unchanged_images failed: rc={p2.returncode} stderr={p2.stderr}")
        results["runner_scenarios"]["presync_unchanged_images_noop"] = "pass"

        # Scenario 3: PreSync on ring upgrade -> waits for active CronJob, runs online exec, creates snapshot, prunes.
        old_sts = {
            "metadata": {"name": "vc-versand", "generation": 4},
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
        existing_snaps = {
            f"vc-versand-s-2026112000000{i}-aaaaaa": {
                "metadata": {
                    "name": f"vc-versand-s-2026112000000{i}-aaaaaa",
                    "creationTimestamp": f"2026-11-20T00:00:0{i}Z",
                },
                "status": {"readyToUse": True},
            }
            for i in range(1, 8)
        }
        st3 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": "vc-versand-0"},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            jobs=[{"metadata": {"name": "vc-versand-snapshot-12345"}, "status": {"active": 1}}],
            clear_active_jobs_after_polls=1,
            snapshots=existing_snaps,
        )
        p3 = execute_rendered_runner(presync_script, presync_env, st3, tmp_dir, cert_path, key_path)
        if p3.returncode != 0 or len(st3.exec_calls) != 1 or len(st3.created_snapshots) != 1 or len(st3.deleted_snapshots) != 1:
            raise AssertionError(
                f"scenario presync_upgrade failed: rc={p3.returncode} execs={len(st3.exec_calls)} "
                f"created={st3.created_snapshots} deleted={st3.deleted_snapshots} stderr={p3.stderr}"
            )
        results["runner_scenarios"]["presync_upgrade_online_snapshot_and_prune"] = "pass"

        # Scenario 4 (Planted Fault): PreSync exec fails -> non-zero exit blocks Argo CD sync, 0 snapshots created.
        st4 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": "vc-versand-0"},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            exec_exit_code=17,
            exec_stderr="simulated /vcluster snapshot failure\n",
        )
        p4 = execute_rendered_runner(presync_script, presync_env, st4, tmp_dir, cert_path, key_path)
        if p4.returncode == 0 or st4.created_snapshots:
            raise AssertionError(f"planted fault exec failure did not block PreSync: rc={p4.returncode}")
        results["runner_scenarios"]["planted_fault_presync_exec_blocks_sync"] = "pass"

        # Scenario 5 (Planted Fault): VolumeSnapshot status.error -> non-zero exit, existing backups untouched.
        st5 = MockClusterState(
            statefulset=old_sts,
            pvc={"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Bound"}},
            pod={
                "metadata": {"name": "vc-versand-0"},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
            },
            snapshots={
                "vc-versand-existing": {
                    "metadata": {"name": "vc-versand-existing", "creationTimestamp": "2026-11-20T00:00:00Z"},
                    "status": {"readyToUse": True},
                }
            },
            snapshot_error="simulated CSI CreateSnapshot quota error",
        )
        p5 = execute_rendered_runner(presync_script, presync_env, st5, tmp_dir, cert_path, key_path)
        if p5.returncode == 0 or st5.deleted_snapshots:
            raise AssertionError(f"planted fault snapshot error did not block PreSync: rc={p5.returncode}")
        results["runner_scenarios"]["planted_fault_presync_snapshot_error_blocks_sync"] = "pass"

        # Scenario 6: Sleeping Stream takes 1 stopped-volume snapshot (no exec), then skips redundant ticks (W39).
        sleep_sts = {
            "metadata": {"name": "vc-werkstatt", "generation": 9},
            "spec": {"replicas": 0, "template": {"spec": {"containers": [], "initContainers": []}}},
            "status": {"observedGeneration": 9, "readyReplicas": 0},
        }
        st6 = MockClusterState(
            statefulset=sleep_sts,
            pvc={"metadata": {"name": "data-vc-werkstatt-0"}, "status": {"phase": "Bound"}},
            pod=None,
        )
        p6a = execute_rendered_runner(sched_sleep_script, sched_sleep_env, st6, tmp_dir, cert_path, key_path)
        if p6a.returncode != 0 or len(st6.created_snapshots) != 1 or st6.exec_calls:
            raise AssertionError(f"sleeping first tick failed: rc={p6a.returncode} stderr={p6a.stderr}")
        p6b = execute_rendered_runner(sched_sleep_script, sched_sleep_env, st6, tmp_dir, cert_path, key_path)
        if p6b.returncode != 0 or len(st6.created_snapshots) != 1 or st6.exec_calls:
            raise AssertionError(f"sleeping second tick was not skipped: created={st6.created_snapshots}")
        results["runner_scenarios"]["sleeping_stream_single_snapshot_then_skip"] = "pass"

    results["status"] = "pass"
    return results


def _run_kubectl(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(["kubectl", *args], capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed (rc={proc.returncode}):\n{proc.stderr}")
    return proc


def run_live_drill(namespace: str, release: str, vsc: str, timeout_seconds: int) -> dict[str, Any]:
    """Live dev-host H probe orchestrator for U16 and W39 (run only after owner's go)."""
    t0 = time.monotonic()
    cronjob = f"{release}-snapshot"
    job_name = f"{release}-drill-{int(time.time())}"
    steps: dict[str, Any] = {}

    # 1. Verify VolumeSnapshotClass uses deletionPolicy: Delete.
    vsc_json = json.loads(_run_kubectl(["get", "volumesnapshotclass", vsc, "-o", "json"]).stdout)
    if vsc_json.get("deletionPolicy") != "Delete":
        raise RuntimeError(f"VolumeSnapshotClass {vsc} has deletionPolicy={vsc_json.get('deletionPolicy')!r}, expected 'Delete'")
    steps["vsc_deletion_policy_delete"] = "pass"

    # 2. Trigger one scheduled snapshot job via CronJob and wait for Complete.
    _run_kubectl(["-n", namespace, "create", "job", job_name, f"--from=cronjob/{cronjob}"])
    try:
        _run_kubectl(
            ["-n", namespace, "wait", "--for=condition=Complete", f"job/{job_name}", f"--timeout={timeout_seconds}s"]
        )
        steps["scheduled_snapshot_job"] = "pass"
    finally:
        _run_kubectl(["-n", namespace, "delete", "job", job_name, "--ignore-not-found=true"], check=False)

    # 3. Verify at least one readyToUse == true VolumeSnapshot exists.
    snaps = json.loads(
        _run_kubectl(
            [
                "-n",
                namespace,
                "get",
                "volumesnapshots",
                "-l",
                f"app.kubernetes.io/name=control-plane-snapshot,app.kubernetes.io/instance={release}",
                "-o",
                "json",
            ]
        ).stdout
    ).get("items", [])
    ready = [s for s in snaps if (s.get("status") or {}).get("readyToUse") is True]
    if not ready:
        raise RuntimeError(f"no readyToUse=true VolumeSnapshot found in {namespace} for {release}")
    newest = sorted(ready, key=lambda s: s["metadata"]["creationTimestamp"])[-1]
    steps["ready_snapshot"] = {
        "name": newest["metadata"]["name"],
        "restoreSize": newest.get("status", {}).get("restoreSize"),
        "count_ready": len(ready),
    }

    return {
        "mode": "live",
        "namespace": namespace,
        "release": release,
        "vsc": vsc,
        "steps": steps,
        "status": "pass",
        "duration_seconds": round(time.monotonic() - t0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WS9 admin Stream snapshot and restore drill.")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--dry-run", action="store_true", help="Run offline render, SQLite WAL, and mock PreSync/CronJob drills.")
    mode_group.add_argument("--live", action="store_true", help="Run live dev-host snapshot drill (requires --confirm-live).")
    parser.add_argument("--namespace", help="Target host namespace (stream-<name>) for --live.")
    parser.add_argument("--release", help="Target vCluster release name (vc-<name>) for --live.")
    parser.add_argument("--vsc", help="Target VolumeSnapshotClass name for --live.")
    parser.add_argument("--timeout", type=int, default=600, help="Wait timeout in seconds for --live.")
    parser.add_argument("--confirm-live", action="store_true", help="Explicit confirmation that owner's go was granted for --live.")
    args = parser.parse_args(argv)

    if args.dry_run:
        report = run_dry_run_drill()
    else:
        if not args.confirm_live:
            raise SystemExit("error: --live requires --confirm-live after owner's go (AGENTS.md)")
        if not args.namespace or not args.release or not args.vsc:
            raise SystemExit("error: --live requires --namespace, --release, and --vsc")
        report = run_live_drill(args.namespace, args.release, args.vsc, args.timeout)

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
