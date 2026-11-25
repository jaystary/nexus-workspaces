# Feature: WS10a, WS8a, WS8c
"""In-process local HTTPS mock Forgejo (#140 + WS8a) and HTTP mock Prometheus (WS8c) servers."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import http.server
import json
import re
from pathlib import Path
import ssl
import threading
import time
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qs, unquote, urlsplit


FORGEJO_MAX_RESPONSE_ITEMS = 50  # Forgejo `[api] MAX_RESPONSE_ITEMS` default
FORGEJO_DEFAULT_PAGING_NUM = 30  # Forgejo `[api] DEFAULT_PAGING_NUM` default, used when `limit` is absent


def _sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()  # noqa: S324 - Git blob object id format


def _int_arg(qs: Mapping[str, Sequence[str]], name: str) -> int:
    try:
        return int((qs.get(name) or ["0"])[0])
    except ValueError:
        return 0


def forgejo_page(items: Sequence[Any], qs: Mapping[str, Sequence[str]], *, max_items: int) -> list[Any]:
    """One page of `items` as Forgejo 17 cuts it: `page` from 1, `limit` capped at `max_items`."""
    page = max(_int_arg(qs, "page"), 1)
    limit = _int_arg(qs, "limit")
    size = min(limit if limit > 0 else FORGEJO_DEFAULT_PAGING_NUM, max_items)
    start = (page - 1) * size
    return list(items[start : start + size])


@dataclass
class MockPullRequest:
    """Pull request metadata + #140 Git facts stored in MockForgejoServer."""

    number: int
    base_ref: str
    base_sha: str
    head_sha: str
    author: str = "e2e-author"
    reviews: list[dict[str, Any]] = field(default_factory=list)
    commits: list[dict[str, Any]] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    extra_statuses: list[dict[str, str]] = field(default_factory=list)
    merge_base: str | None = None


@dataclass(frozen=True)
class RecordedCommitStatus:
    """Commit status written by workspace-controller serve to MockForgejoServer."""

    sha: str
    context: str
    state: str
    description: str
    id: int = 0


class MockForgejoServer:
    """Local HTTPS mock Forgejo serving BOTH WS8a controller APIs AND nexus_v2 #140 Git facts."""

    def __init__(
        self,
        *,
        repo_slug: str,
        cert_path: Path | None = None,
        key_path: Path | None = None,
        max_page_size: int = FORGEJO_MAX_RESPONSE_ITEMS,
    ) -> None:
        if "/" not in repo_slug:
            raise ValueError(f"repo_slug must be owner/name, got {repo_slug!r}")
        self.repo_slug = repo_slug
        self.max_page_size = max_page_size
        self.owner, self.repo = repo_slug.split("/", 1)
        self._cert_path = cert_path
        self._key_path = key_path
        self._lock = threading.Lock()
        self._trees: dict[str, dict[str, str]] = {}
        self._subtrees: dict[str, tuple[str, dict[str, str]]] = {}
        self._prs: dict[int, MockPullRequest] = {}
        self._statuses: list[RecordedCommitStatus] = []
        self._next_status_id: int = 1
        self._extra_status_ids: dict[tuple[str, str], int] = {}
        self._requests: list[tuple[str, str]] = []
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def _alloc_status_id_locked(self) -> int:
        sid = self._next_status_id
        self._next_status_id += 1
        return sid

    def register_commit_tree(self, commit_sha: str, files: Mapping[str, str]) -> None:
        """Registers a commit snapshot mapping relative paths (`installation.yaml`, `streams/*.yaml`) to UTF-8 text."""
        with self._lock:
            copied = dict(files)
            self._trees[commit_sha] = copied
            streams_files = {
                k[len("streams/") :]: v
                for k, v in sorted(copied.items())
                if k.startswith("streams/") and "/" not in k[len("streams/") :]
            }
            subtree_sha = _sha1_hex(f"streams-tree:{commit_sha}:" + ",".join(sorted(streams_files.keys())))
            self._subtrees[subtree_sha] = (commit_sha, streams_files)

    def register_pr(self, pr: MockPullRequest) -> None:
        with self._lock:
            self._prs[pr.number] = pr
            for st in pr.extra_statuses:
                key = (pr.head_sha, st["context"])
                if key not in self._extra_status_ids:
                    self._extra_status_ids[key] = self._alloc_status_id_locked()

    def recorded_statuses(self, sha: str | None = None) -> list[RecordedCommitStatus]:
        with self._lock:
            if sha is None:
                return list(self._statuses)
            return [s for s in self._statuses if s.sha == sha]

    def wait_for_status(
        self,
        *,
        sha: str,
        context: str,
        states: Sequence[str],
        min_count: int = 1,
        timeout_seconds: float = 20.0,
    ) -> RecordedCommitStatus | None:
        deadline = time.monotonic() + timeout_seconds
        wanted = set(states)
        while time.monotonic() < deadline:
            matches = [
                s
                for s in self.recorded_statuses(sha)
                if s.context == context and s.state in wanted
            ]
            if len(matches) >= min_count:
                return matches[-1]
            time.sleep(0.1)
        return None

    def request_log(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self._requests)

    @property
    def api_url(self) -> str:
        scheme = "https" if self._cert_path is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}/api/v1"

    @property
    def declaration_repo_url(self) -> str:
        scheme = "https" if self._cert_path is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}/{self.repo_slug}.git"

    @property
    def endpoint_addr(self) -> str:
        return f"127.0.0.1:{self.port}"

    def _build_tree_entries(self, tree_ref: str) -> list[dict[str, Any]] | None:
        with self._lock:
            if tree_ref in self._trees:
                files = self._trees[tree_ref]
                entries: list[dict[str, Any]] = []
                streams_files: dict[str, str] = {}
                for path, text in sorted(files.items()):
                    if path.startswith("streams/") and "/" not in path[len("streams/") :]:
                        streams_files[path[len("streams/") :]] = text
                    elif "/" not in path:
                        raw = text.encode("utf-8")
                        entries.append(
                            {
                                "path": path,
                                "mode": "100644",
                                "type": "blob",
                                "size": len(raw),
                                "sha": _sha1_hex(f"{tree_ref}:{path}:{text}"),
                            }
                        )
                if streams_files:
                    sub_sha = _sha1_hex(
                        f"streams-tree:{tree_ref}:" + ",".join(sorted(streams_files.keys()))
                    )
                    entries.append(
                        {
                            "path": "streams",
                            "mode": "040000",
                            "type": "tree",
                            "size": 0,
                            "sha": sub_sha,
                        }
                    )
                return entries
            if tree_ref in self._subtrees:
                commit_sha, streams_files = self._subtrees[tree_ref]
                entries = []
                for name, text in sorted(streams_files.items()):
                    raw = text.encode("utf-8")
                    entries.append(
                        {
                            "path": name,
                            "mode": "100644",
                            "type": "blob",
                            "size": len(raw),
                            "sha": _sha1_hex(f"{commit_sha}:streams/{name}:{text}"),
                        }
                    )
                return entries
            return None

    def _paged_list(self, items: Sequence[Any], qs: Mapping[str, Sequence[str]], *, empty: bytes = b"[]") -> tuple[int, str, bytes, dict[str, str]]:
        page = forgejo_page(items, qs, max_items=self.max_page_size)
        body = json.dumps(page).encode("utf-8") if page else empty
        return 200, "application/json", body, {"X-Total-Count": str(len(items))}

    def _handle_request(
        self,
        method: str,
        raw_target: str,
        body: bytes,
    ) -> tuple[int, str, bytes, dict[str, str]]:
        parsed = urlsplit(raw_target)
        path = parsed.path
        qs = parse_qs(parsed.query)
        with self._lock:
            self._requests.append((method, raw_target))

        # Board rule (SPEC.md section 4.3): every board item is an open task, whichever repository
        # `installation.board.repo` (default: `git.declarationRepo`'s owner/name) names.
        if method == "GET" and re.fullmatch(r"/api/v1/repos/[^/]+/[^/]+/issues/[0-9]+", path):
            issue = {"state": "open", "labels": [{"name": "kind/task"}], "pull_request": None}
            return 200, "application/json", json.dumps(issue).encode("utf-8"), {}

        repo_prefix = f"/api/v1/repos/{self.repo_slug}"
        if not path.startswith(repo_prefix):
            return 404, "application/json", json.dumps({"error": "not-found"}).encode("utf-8"), {}
        sub = path[len(repo_prefix) :]

        if method == "GET" and sub.startswith("/pulls/"):
            rest = sub[len("/pulls/") :]
            parts = rest.split("/")
            try:
                pr_num = int(parts[0])
            except ValueError:
                return 404, "application/json", b"{}", {}
            with self._lock:
                pr = self._prs.get(pr_num)
            if pr is None:
                return 404, "application/json", json.dumps({"error": "pr-not-found"}).encode("utf-8"), {}
            if len(parts) == 1:
                payload: dict[str, Any] = {
                    "number": pr.number,
                    "user": {"login": pr.author},
                    "base": {"ref": pr.base_ref, "sha": pr.base_sha},
                    "head": {"sha": pr.head_sha},
                }
                if pr.merge_base is not None:
                    payload["merge_base"] = pr.merge_base
                return 200, "application/json", json.dumps(payload).encode("utf-8"), {}
            if len(parts) == 2 and parts[1] == "reviews":
                return self._paged_list(pr.reviews, qs)
            if len(parts) == 2 and parts[1] == "commits":
                return self._paged_list(pr.commits, qs)
            if len(parts) == 2 and parts[1] == "files":
                # Forgejo 17 answers an empty page of changed files with `null`, not `[]`.
                return self._paged_list(pr.files, qs, empty=b"null")

        if method == "GET" and sub == "/pulls":
            state = (qs.get("state") or ["open"])[0]
            with self._lock:
                items = [
                    {"number": p.number, "base": {"ref": p.base_ref, "sha": p.base_sha}}
                    for p in self._prs.values()
                ]
            return self._paged_list(items if state == "open" else [], qs)

        if method == "GET" and sub.startswith("/git/trees/"):
            tree_ref = sub[len("/git/trees/") :]
            entries = self._build_tree_entries(tree_ref)
            if entries is None:
                return 404, "application/json", json.dumps({"error": "tree-not-found"}).encode("utf-8"), {}
            return (
                200,
                "application/json",
                json.dumps({"sha": tree_ref, "tree": entries, "truncated": False}).encode("utf-8"),
                {},
            )

        if method == "GET" and sub.startswith("/raw/"):
            rel_path = unquote(sub[len("/raw/") :])
            ref_sha = (qs.get("ref") or [""])[0]
            with self._lock:
                files = self._trees.get(ref_sha, {})
                content = files.get(rel_path)
            if content is None:
                return 404, "text/plain", b"not found", {}
            return 200, "text/plain; charset=utf-8", content.encode("utf-8"), {}

        if method == "GET" and sub.startswith("/commits/") and sub.endswith("/status"):
            commit_sha = sub[len("/commits/") : -len("/status")]
            by_context: dict[str, tuple[int, str]] = {}
            with self._lock:
                for pr in self._prs.values():
                    if pr.head_sha == commit_sha:
                        for st in pr.extra_statuses:
                            ctx = st["context"]
                            sid = self._extra_status_ids.setdefault(
                                (commit_sha, ctx), self._alloc_status_id_locked()
                            )
                            by_context[ctx] = (sid, st["status"])
                for rec in self._statuses:
                    if rec.sha == commit_sha:
                        by_context[rec.context] = (rec.id, rec.state)
            ordered = sorted(by_context.items(), key=lambda kv: (kv[1][0], kv[0]))
            statuses = [{"id": sid, "context": ctx, "status": st} for ctx, (sid, st) in ordered]
            page = forgejo_page(statuses, qs, max_items=self.max_page_size)
            all_states = {st for _, (_, st) in ordered}
            if not page:
                combined_state = ""
            elif "error" in all_states:
                combined_state = "error"
            elif "failure" in all_states:
                combined_state = "failure"
            elif "pending" in all_states:
                combined_state = "pending"
            else:
                combined_state = "success"
            # Forgejo 17 pages the combined status too: `total_count` counts this page only, the
            # total is in `X-Total-Count`, and an empty page has no total and `statuses: null`.
            combined = {"state": combined_state, "total_count": len(page), "statuses": page or None}
            headers = {"X-Total-Count": str(len(statuses))} if page else {}
            return 200, "application/json", json.dumps(combined).encode("utf-8"), headers

        if method == "POST" and sub.startswith("/statuses/"):
            commit_sha = sub[len("/statuses/") :]
            try:
                doc = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return 400, "application/json", b"{}", {}
            with self._lock:
                sid = self._alloc_status_id_locked()
                rec = RecordedCommitStatus(
                    sha=commit_sha,
                    context=str(doc.get("context", "")),
                    state=str(doc.get("state", "")),
                    description=str(doc.get("description", "")),
                    id=sid,
                )
                self._statuses.append(rec)
            return 201, "application/json", json.dumps({"id": sid, "status": rec.state}).encode("utf-8"), {}

        return 404, "application/json", json.dumps({"error": f"unhandled {method} {sub}"}).encode("utf-8"), {}

    def start(self) -> None:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                status, ctype, resp, extra_headers = parent._handle_request(method, self.path, body)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                for name, value in extra_headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self) -> None:  # noqa: N802
                self._dispatch("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._dispatch("POST")

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        if self._cert_path is not None and self._key_path is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(self._cert_path), keyfile=str(self._key_path))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


@dataclass(frozen=True)
class MockPodUsageSample:
    """Synthetic host pod metrics returned by MockPrometheusServer for WS8c."""

    namespace: str
    pod_name: str
    cpu_seconds: str  # Prometheus decimal string, e.g. "12.5" -> 12500 millicore-seconds
    memory_byte_seconds: str  # Prometheus decimal string, e.g. "104857600" -> 100 MiB-seconds
    labels: Mapping[str, str] = field(default_factory=dict)
    only_eval_time: int | None = None  # When set, return sample ONLY for this exact UTC bucket end timestamp.


class MockPrometheusServer:
    """Local HTTP Prometheus `/api/v1/query` mock serving WS8c hourly host metering."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._samples: list[MockPodUsageSample] = []
        self._queries: list[tuple[str, str]] = []
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def set_samples(self, samples: Sequence[MockPodUsageSample]) -> None:
        with self._lock:
            self._samples = list(samples)

    def query_log(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self._queries)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/api/v1/query"

    def _handle_query(self, promql: str, eval_time: str) -> dict[str, Any]:
        with self._lock:
            self._queries.append((promql, eval_time))
            samples = list(self._samples)

        ts = int(eval_time) if eval_time.isdigit() else int(time.time())
        matched = [
            s
            for s in samples
            if f'namespace="{s.namespace}"' in promql
            and (s.only_eval_time is None or s.only_eval_time == ts)
        ]
        result: list[dict[str, Any]] = []
        if "container_cpu_usage_seconds_total" in promql:
            for s in matched:
                result.append({"metric": {"pod": s.pod_name}, "value": [ts, s.cpu_seconds]})
        elif "container_memory_working_set_bytes" in promql:
            for s in matched:
                result.append({"metric": {"pod": s.pod_name}, "value": [ts, s.memory_byte_seconds]})
        elif "kube_pod_labels" in promql:
            for s in matched:
                metric = {"pod": s.pod_name}
                for k, v in s.labels.items():
                    sanitized = "".join(c if (c.isalnum() or c == "_") else "_" for c in k)
                    metric[f"label_{sanitized}"] = v
                result.append({"metric": metric, "value": [ts, "1"]})
        return {"status": "success", "data": {"resultType": "vector", "result": result}}

    def start(self) -> None:
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path != "/api/v1/query":
                    body = json.dumps({"status": "error"}).encode("utf-8")
                    self.send_response(404)
                else:
                    qs = parse_qs(parsed.query)
                    promql = (qs.get("query") or [""])[0]
                    eval_time = (qs.get("time") or ["0"])[0]
                    body = json.dumps(parent._handle_query(promql, eval_time)).encode("utf-8")
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
