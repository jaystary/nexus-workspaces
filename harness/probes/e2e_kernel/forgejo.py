# Feature: WS8a
"""A real Forgejo in a throwaway container for the WS8a probe: users, a GPG-signed declaration
repository, branch protection, short-lived OAuth2 access tokens, pull requests, reviews, commit
statuses and merges over its API."""

from __future__ import annotations

import base64
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from typing import Any, Mapping, Sequence
import urllib.error
import urllib.parse
import urllib.request

from harness.preflight import _load_deps_pins

FORGEJO_IMAGE_NAME = "codeberg.org/forgejo/forgejo"
FORGE_ADMIN_USER = "e2e-forge-admin"


def forgejo_image_ref() -> str:
    """The Forgejo image of deps.txt as `<name>:<tag>@sha256:<digest>`."""
    # The installation's own Forgejo admission (`host-service`); the probe starts that same image.
    pin = _load_deps_pins().get(("host-service", FORGEJO_IMAGE_NAME), "")
    if not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", pin):
        raise ValueError(f"deps.txt has no digest-pinned `host-service | {FORGEJO_IMAGE_NAME}` entry")
    return f"{FORGEJO_IMAGE_NAME}:{pin}"


def container_runtime_missing() -> str:
    """Why no container runtime can start Forgejo here, or "" when Docker answers."""
    if shutil.which("docker") is None:
        return "no container runtime: `docker` is not on PATH"
    res = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        return f"no container runtime: the docker daemon does not answer ({res.stderr.strip()[:160]})"
    return ""


def _run(args: Sequence[str], *, env: Mapping[str, str] | None = None, stdin: str | None = None, timeout: int = 120) -> str:
    res = subprocess.run(list(args), input=stdin, capture_output=True, text=True, env=env, timeout=timeout, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"`{args[0]} {args[1] if len(args) > 1 else ''}` failed rc={res.returncode}: {res.stderr.strip()[:300]}")
    return res.stdout


def _basic(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode("utf-8")).decode("ascii")


def _opener(ctx: ssl.SSLContext, tls_name: str, *handlers: Any) -> urllib.request.OpenerDirector:
    """HTTPS to the address of the URL, checking the server's certificate for `tls_name` when set (a
    port-forward on 127.0.0.1 to a Forgejo whose certificate names its Service only)."""

    class _Conn(http.client.HTTPSConnection):
        def connect(self) -> None:
            http.client.HTTPConnection.connect(self)
            self.sock = ctx.wrap_socket(self.sock, server_hostname=tls_name or self.host)

    class _Https(urllib.request.HTTPSHandler):
        def https_open(self, req: Any) -> Any:
            return self.do_open(_Conn, req)

    return urllib.request.build_opener(_Https(), *handlers)


def _decode(raw: bytes) -> Any:
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text) if text.strip() else None
    except json.JSONDecodeError:
        return text


class RealForgejo:
    """One Forgejo reached with TLS on 127.0.0.1: a container on the host network, or (with `exec_prefix`, the
    command that runs the `forgejo` CLI in its pod, `port` set to a port-forward, and `tls_name` the name its
    certificate carries) one in a cluster, seeded with an admin of its own (`admin_user`)."""

    def __init__(
        self,
        *,
        work_dir: Path,
        name: str,
        image: str,
        cert_path: Path,
        key_path: Path,
        ca_path: Path,
        exec_prefix: Sequence[str] = (),
        tls_name: str = "",
        admin_user: str = FORGE_ADMIN_USER,
    ) -> None:
        self.work_dir = work_dir
        self.name = name
        self.image = image
        self.exec_prefix = list(exec_prefix) or ["docker", "exec", name]
        self.tls_name = tls_name
        self.admin_user = admin_user
        self.ca_path = ca_path
        self._cert_path = cert_path
        self._key_path = key_path
        self._ctx = ssl.create_default_context(cafile=str(ca_path))
        self._open = _opener(self._ctx, tls_name)
        self._gnupg_home = work_dir / "gnupg"
        self._checkout = work_dir / "declarations"
        self._signing_key = ""
        self._passwords: dict[str, str] = {}
        self.tokens: dict[str, str] = {}
        # What `seed` created, as (kind, name) in creation order: what a teardown may remove.
        self.made: list[tuple[str, str]] = []
        self.repo_slug = ""
        self.port = 0

    @property
    def api_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/api/v1"

    @property
    def endpoint_addr(self) -> str:
        return f"127.0.0.1:{self.port}"

    def start(self, timeout_seconds: float = 180.0) -> str:
        """Pulls the pinned image, starts the container and returns the version Forgejo reports."""
        # The container's user (uid 1000) reads the TLS pair from a directory of its own.
        tls_dir = self.work_dir / "forgejo-tls"
        tls_dir.mkdir(mode=0o755)
        shutil.copyfile(self._cert_path, tls_dir / "cert.pem")
        shutil.copyfile(self._key_path, tls_dir / "key.pem")
        for f in tls_dir.iterdir():
            f.chmod(0o644)
        _run(["docker", "pull", "-q", self.image], timeout=600)
        # Picked after the pull, which can take minutes, to keep the window for a port clash short.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = int(s.getsockname()[1])
        settings = {
            "security__INSTALL_LOCK": "true",
            "database__DB_TYPE": "sqlite3",
            "server__PROTOCOL": "https",
            "server__CERT_FILE": "/certs/cert.pem",
            "server__KEY_FILE": "/certs/key.pem",
            "server__HTTP_ADDR": "127.0.0.1",
            "server__HTTP_PORT": str(self.port),
            "server__ROOT_URL": f"https://127.0.0.1:{self.port}/",
            "server__DISABLE_SSH": "true",
            "service__DISABLE_REGISTRATION": "true",
            # The controller's webhook listener is on loopback, which Forgejo refuses by default.
            "webhook__ALLOWED_HOST_LIST": "loopback",
            # Access tokens within the controller's U24 bound (`exp - iat` at most 900 s).
            "oauth2__ACCESS_TOKEN_EXPIRATION_TIME": "900",
        }
        args = ["docker", "run", "-d", "--name", self.name, "--network", "host", "-v", f"{tls_dir}:/certs:ro"]
        for key, value in settings.items():
            args += ["-e", f"FORGEJO__{key}={value}"]
        _run([*args, self.image])
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                status, doc = self.api("GET", "/version")
                if status == 200:
                    return str(doc.get("version", ""))
            except OSError:
                pass
            time.sleep(1.0)
        raise RuntimeError(f"Forgejo did not answer on {self.endpoint_addr}: {self.logs()}")

    def logs(self) -> str:
        res = subprocess.run(["docker", "logs", "--tail", "15", self.name], capture_output=True, text=True, timeout=30, check=False)
        return (res.stdout + res.stderr)[-1200:]

    def remove(self) -> bool:
        """Removes the container with its volumes and stops the GPG agent; True when the container is gone."""
        # Neither step may keep the other from running; `docker ps` below reports the outcome.
        try:
            subprocess.run(["docker", "rm", "-fv", self.name], capture_output=True, timeout=120, check=False)
        except subprocess.TimeoutExpired:
            pass
        if self._gnupg_home.exists():
            try:
                subprocess.run(["gpgconf", "--kill", "all"], env=self._gpg_env(), capture_output=True, timeout=30, check=False)
            except subprocess.TimeoutExpired:
                pass
        res = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"name=^{self.name}$"], capture_output=True, text=True, timeout=30, check=False
        )
        return res.returncode == 0 and not res.stdout.strip()

    def api(self, method: str, path: str, body: Any = None, *, user: str | None = None, bearer: str = "") -> tuple[int, Any]:
        """Calls the API as `user` (its token; the admin by password), with the access token `bearer`, or anonymously."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.api_url + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if bearer:
            req.add_header("Authorization", f"Bearer {bearer}")
        elif user in self.tokens:
            req.add_header("Authorization", f"token {self.tokens[user]}")
        elif user is not None:
            req.add_header("Authorization", _basic(user, self._passwords[user]))
        try:
            with self._open.open(req, timeout=30) as resp:
                return resp.status, _decode(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, _decode(err.read())

    def _must(self, expected: int, method: str, path: str, body: Any = None, *, user: str | None = None) -> Any:
        status, doc = self.api(method, path, body, user=user)
        if status != expected:
            raise RuntimeError(f"Forgejo {method} {path} answered {status}, expected {expected}: {str(doc)[:300]}")
        return doc

    def seed(self, *, repo_slug: str, writers: Sequence[str], token_users: Sequence[str] | None = None) -> None:
        """Creates the admin, the `writers` with write access, a personal access token for each of `token_users`
        (default: every writer), and the public repository `repo_slug`."""
        self.repo_slug = repo_slug
        owner, name = repo_slug.split("/", 1)
        # No secret on a command line: Forgejo picks the admin's password, which the probe keeps in memory only.
        created = _run(
            [
                *self.exec_prefix, "forgejo", "admin", "user", "create", "--admin", "--random-password",
                "--username", self.admin_user, "--email", f"{self.admin_user}@forge.test", "--must-change-password=false",
            ]
        )
        self.made.append(("admin", self.admin_user))
        found = re.search(r"generated random password is '([^']+)'", created)
        if not found:
            raise RuntimeError("Forgejo created the admin without telling its generated password")
        self._passwords[self.admin_user] = found.group(1)
        for user in writers:
            self._passwords[user] = secrets.token_urlsafe(18)
            self._must(201, "POST", "/admin/users", {
                "username": user, "email": f"{user}@forge.test", "password": self._passwords[user], "must_change_password": False,
            }, user=self.admin_user)
            self.made.append(("user", user))
        for user in writers if token_users is None else token_users:
            doc = self._must(201, "POST", f"/users/{user}/tokens", {
                "name": "e2e", "scopes": ["write:repository", "write:user"],
            }, user=user)
            self.tokens[user] = str(doc["sha1"])
        self._must(201, "POST", "/orgs", {"username": owner}, user=self.admin_user)
        self.made.append(("org", owner))
        self._must(201, "POST", f"/orgs/{owner}/repos", {"name": name, "default_branch": "main", "private": False}, user=self.admin_user)
        self.made.append(("repo", repo_slug))
        for user in writers:
            self._must(204, "PUT", f"/repos/{repo_slug}/collaborators/{user}", {"permission": "write"}, user=self.admin_user)

    def create_board_issue(self, *, user: str, label: str = "kind/task") -> int:
        """Creates `label` and one open issue carrying it in `repo_slug`, the board by default
        (SPEC.md sections 4.2, 4.3), and returns the issue's number for the Streams' `boardItem`."""
        made = self._must(201, "POST", f"/repos/{self.repo_slug}/labels", {"name": label, "color": "#0075ca"}, user=user)
        issue = self._must(201, "POST", f"/repos/{self.repo_slug}/issues", {"title": "e2e board task", "labels": [int(made["id"])]}, user=user)
        return int(issue["number"])

    def oauth_access_token(self, user: str) -> str:
        """A Forgejo-issued OAuth2 access token of `user` (an RS256 JWT with `iat`/`exp`, 900 s), from the
        authorization-code flow a browser would run: own application, sign-in, grant, code exchange."""
        redirect = "https://127.0.0.1/e2e-callback"
        req = urllib.request.Request(
            f"{self.api_url}/user/applications/oauth2",
            data=json.dumps({"name": "e2e", "redirect_uris": [redirect], "confidential_client": True}).encode("utf-8"),
            method="POST",
        )
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", _basic(user, self._passwords[user]))
        with self._open.open(req, timeout=30) as resp:
            app = json.loads(resp.read())

        class _Stop(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args: Any, **kwargs: Any) -> None:
                return None

        web = _opener(self._ctx, self.tls_name, urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _Stop)

        def post(path: str, form: Mapping[str, str]) -> tuple[int, str]:
            try:
                with web.open(f"https://{self.endpoint_addr}{path}", data=urllib.parse.urlencode(form).encode(), timeout=30) as r:
                    return r.status, r.headers.get("Location", "") + r.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as err:
                return err.code, err.headers.get("Location", "") or ""

        status, _ = post("/user/login", {"user_name": user, "password": self._passwords[user]})
        if status != 303:
            raise RuntimeError(f"Forgejo sign-in of {user} answered {status}")
        grant = {"client_id": app["client_id"], "redirect_uri": redirect, "state": "e2e", "scope": "", "nonce": "", "granted": "true"}
        with web.open(f"https://{self.endpoint_addr}/login/oauth/authorize?" + urllib.parse.urlencode(
            {"client_id": app["client_id"], "redirect_uri": redirect, "response_type": "code", "state": "e2e"}), timeout=30):
            pass
        status, location = post("/login/oauth/grant", grant)
        code = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("code", [""])[0]
        if status != 303 or not code:
            raise RuntimeError(f"Forgejo OAuth2 grant answered {status} without a code")
        status, body = post("/login/oauth/access_token", {
            "grant_type": "authorization_code", "code": code, "client_id": app["client_id"],
            "client_secret": app["client_secret"], "redirect_uri": redirect,
        })
        if status != 200:
            raise RuntimeError(f"Forgejo OAuth2 code exchange answered {status}")
        return str(json.loads(body)["access_token"])

    def _gpg_env(self) -> dict[str, str]:
        return dict(os.environ, GNUPGHOME=str(self._gnupg_home))

    def register_signing_key(self, user: str) -> None:
        """Gives `user` a fresh GPG key, proven to Forgejo by signing its key token, so its commits verify."""
        self._gnupg_home.mkdir(mode=0o700)
        env = self._gpg_env()
        _run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key", f"{user} <{user}@forge.test>", "ed25519", "sign", "never"], env=env)
        listing = _run(["gpg", "--with-colons", "--list-secret-keys"], env=env)
        self._signing_key = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
        public = _run(["gpg", "--armor", "--export", self._signing_key], env=env)
        _, token = self.api("GET", "/user/gpg_key_token", user=user)
        signature = _run(["gpg", "--batch", "--armor", "--detach-sign", "--local-user", self._signing_key], env=env, stdin=str(token))
        self._must(201, "POST", "/user/gpg_keys", {"armored_public_key": public, "armored_signature": signature}, user=user)

    def push(self, *, branch: str, files: Mapping[str, str], user: str, base: str = "") -> str:
        """Writes `files` on `branch` (cut from `base`), commits signed as `user`, pushes and returns the head SHA."""
        env = dict(
            self._gpg_env(),
            GIT_CONFIG_COUNT="3",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Authorization: {_basic(user, self.tokens[user])}",
            GIT_CONFIG_KEY_1="http.sslCAInfo",
            GIT_CONFIG_VALUE_1=str(self.ca_path),
            # With `tls_name`, git dials 127.0.0.1 under the name the certificate carries.
            GIT_CONFIG_KEY_2="http.curloptResolve",
            GIT_CONFIG_VALUE_2=f"{self.tls_name}:{self.port}:127.0.0.1" if self.tls_name else "",
        )
        git = [
            "git", "-C", str(self._checkout), "-c", f"user.name={user}", "-c", f"user.email={user}@forge.test",
            "-c", f"user.signingkey={self._signing_key}", "-c", "commit.gpgsign=true",
        ]
        url = f"https://{self.tls_name or '127.0.0.1'}:{self.port}/{self.repo_slug}.git"
        if not self._checkout.exists():
            _run(["git", "init", "-q", "-b", branch, str(self._checkout)], env=env)
        else:
            # Cut from `base` as Forgejo holds it, with the pull requests merged since.
            _run([*git, "fetch", "-q", url, base], env=env)
            _run([*git, "checkout", "-q", "-B", branch, "FETCH_HEAD"], env=env)
        for rel, text in files.items():
            target = self._checkout / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        _run([*git, "add", "-A"], env=env)
        _run([*git, "commit", "-q", "-m", f"e2e: {branch}"], env=env)
        _run([*git, "push", "-q", url, f"{branch}:{branch}"], env=env)
        head = _run([*git, "rev-parse", "HEAD"], env=env).strip()
        # Forgejo records pushed branches asynchronously; a pull request needs the branch recorded.
        deadline = time.monotonic() + 30.0
        while self.api("GET", f"/repos/{self.repo_slug}/branches/{branch}", user=user)[0] != 200:
            if time.monotonic() > deadline:
                raise RuntimeError(f"branch {branch} not visible in Forgejo after push")
            time.sleep(0.5)
        return head

    def open_pr(self, branch: str, *, user: str) -> int:
        doc = self._must(201, "POST", f"/repos/{self.repo_slug}/pulls", {"head": branch, "base": "main", "title": f"e2e {branch}"}, user=user)
        return int(doc["number"])

    def wait_for_status(self, sha: str, context: str, states: Sequence[str], timeout_seconds: float = 45.0) -> dict[str, Any] | None:
        """The newest status of `context` on `sha` once its state is one of `states`."""
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status, doc = self.api("GET", f"/repos/{self.repo_slug}/commits/{sha}/statuses?page=1&limit=50")
            if status == 200 and isinstance(doc, list):
                ours = [s for s in doc if s.get("context") == context]
                newest = max(ours, key=lambda s: int(s.get("id", 0)), default=None)
                if newest is not None and newest.get("status") in states:
                    return newest
            time.sleep(0.5)
        return None

    def merge(self, number: int, *, user: str) -> tuple[int, str]:
        """Tries to merge pull request `number` as `user`; returns the status and Forgejo's message."""
        deadline = time.monotonic() + 20.0
        # Forgejo tests mergeability asynchronously after a push; merge once that test has run.
        while time.monotonic() < deadline and not (self.api("GET", f"/repos/{self.repo_slug}/pulls/{number}")[1] or {}).get("mergeable"):
            time.sleep(0.5)
        status, doc = self.api("POST", f"/repos/{self.repo_slug}/pulls/{number}/merge", {"Do": "merge"}, user=user)
        return status, (doc.get("message", "") if isinstance(doc, dict) else str(doc or ""))
