# Feature: WS-UX-4 — In-Workspace Git / Forgejo Identity & Short-Lived Push Grants (WS-UX-4d, #185)
"""Sanitized `GIT_AUTHOR_*`/`GIT_COMMITTER_*` derivation, broker-mediated short-lived push grants,
and authenticated loopback credential endpoint for memory-only `git-credential-nexus`.

Security invariants (SPEC.md §§5.7, 5.10, 7.2, D19, W5):
  - `build_git_identity_env` derives Git author/committer environment variables strictly from
    verified `apps-login` identity headers (`X-Forwarded-Preferred-Username` / `X-Forwarded-Email`),
    stripping control chars/newlines and refusing empty or client-spoofed overrides.
  - `GitPushGrantManager` enforces:
      1. Active verified browser session (`owner-sub-hash`, `session_id`);
      2. Explicit human-approved short-lived push grant (`1 <= ttl <= 300 s`, `human_confirmed=True`);
      3. Strict repository path confinement (`<owner>/<repo>`);
      4. Strict single-host pinning to the installation's declared HTTPS Git/Forgejo host
         (refusing arbitrary external hosts like `github.com`, raw IPv4/IPv6 addresses,
         subdomains, non-HTTPS protocols, or userinfo fail-closed);
      5. Zero `human: true` kernel JWT exposure (actively inspects JWT payloads and refuses any
         credential carrying `human: true`);
      6. Purely in-memory grant lifecycle (zero PATs, tokens, or SSH keys written to disk).
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
import time
from typing import Any, Awaitable, Callable, Mapping
import unicodedata
from urllib.parse import urlsplit

try:
    from desktop.delegated_actor import OWNER_SUB_HASH_RE, SESSION_ID_RE
    from desktop.gateway_bridge import is_strict_loopback_ip
except ImportError:
    from .delegated_actor import OWNER_SUB_HASH_RE, SESSION_ID_RE
    from .gateway_bridge import is_strict_loopback_ip

MAX_PUSH_GRANT_TTL_SECONDS = 300
DEFAULT_PUSH_GRANT_TTL_SECONDS = 300
MAX_CHANNEL_CLOCK_SKEW_SECONDS = 30.0
ALLOWED_PUSH_SCOPES: frozenset[str] = frozenset({"read:repository", "write:repository"})
ALLOWED_AUTH_SOURCES: frozenset[str] = frozenset({"apps-login", "dev-cookie", "attach-token"})

FORBIDDEN_GIT_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "git_author_name",
        "git_author_email",
        "git_committer_name",
        "git_committer_email",
        "git-author-name",
        "git-author-email",
        "git-committer-name",
        "git-committer-email",
        "x-git-author-name",
        "x-git-author-email",
        "x-git-committer-name",
        "x-git-committer-email",
        "x_git_author_name",
        "x_git_author_email",
        "x_git_committer_name",
        "x_git_committer_email",
        "author_name",
        "author_email",
        "author-name",
        "author-email",
        "committer_name",
        "committer_email",
        "committer-name",
        "committer-email",
        "override_author",
        "override_email",
        "override-author",
        "override-email",
    }
)

DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
REPO_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
USERNAME_SLUG_RE = re.compile(r"[^a-z0-9._-]")
NONCE_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{9,12}$")


class GitIdentityError(ValueError):
    """Fail-closed refusal when deriving sanitized Git author/committer identity env vars."""


class GitPushGrantError(PermissionError):
    """Fail-closed refusal when issuing or resolving a short-lived Git push grant."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message


def _strip_control_and_angle_chars(raw: str) -> str:
    """Strips C0/C1 control chars (`Cc`), invisible/bidi format chars (`Cf`), and angle brackets `<`/`>`."""
    return "".join(
        ch
        for ch in raw
        if ch not in "<>"
        and unicodedata.category(ch) not in ("Cc", "Cf")
        and ord(ch) >= 0x20
        and ord(ch) != 0x7F
    )


def _sanitize_git_name(raw: str) -> str:
    cleaned = _strip_control_and_angle_chars(raw).strip(" \t.,:;\"'")
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned or len(cleaned) > 128:
        raise GitIdentityError("verified Git author name is empty or exceeds 128 chars after sanitization")
    return cleaned


def _sanitize_git_email(raw: str) -> str:
    cleaned = _strip_control_and_angle_chars(raw).strip()
    if (
        not cleaned
        or len(cleaned) > 254
        or ".." in cleaned
        or not EMAIL_RE.fullmatch(cleaned)
    ):
        raise GitIdentityError("verified Git author email is missing or malformed")
    return cleaned


def build_git_identity_env(
    verified_identity: Any,
    *,
    verified_headers: Mapping[str, str] | None = None,
    fallback_email_domain: str | None = None,
) -> dict[str, str]:
    """Derives sanitized `GIT_AUTHOR_*` & `GIT_COMMITTER_*` strictly from verified `apps-login` data.

    Accepts either a `VerifiedIdentity`-like object (plus optional `verified_headers` containing
    `X-Forwarded-Preferred-Username` / `X-Forwarded-Email`) or a verified headers mapping directly.
    Refuses client-supplied `GIT_AUTHOR_*` / `author_override` fields and empty/malformed values.
    """
    raw_name: str | None = None
    raw_email: str | None = None

    if isinstance(verified_identity, Mapping):
        lower = {str(k).lower(): v for k, v in verified_identity.items()}
        for key in lower:
            if key in FORBIDDEN_GIT_OVERRIDE_KEYS:
                raise GitIdentityError(f"client-supplied Git identity override {key!r} is forbidden")
        auth_src = lower.get("auth_source")
        if auth_src is not None and str(auth_src) not in ALLOWED_AUTH_SOURCES:
            raise GitIdentityError(f"untrusted auth_source {auth_src!r} refused")
        val_user = lower.get("x-forwarded-preferred-username") or lower.get("username")
        val_email = lower.get("x-forwarded-email") or lower.get("email")
        raw_name = str(val_user) if isinstance(val_user, str) else None
        raw_email = str(val_email) if isinstance(val_email, str) else None
    else:
        auth_src = getattr(verified_identity, "auth_source", None)
        if auth_src is not None and str(auth_src) not in ALLOWED_AUTH_SOURCES:
            raise GitIdentityError(f"untrusted auth_source {auth_src!r} refused")
        for forbidden_attr in FORBIDDEN_GIT_OVERRIDE_KEYS:
            if hasattr(verified_identity, forbidden_attr):
                raise GitIdentityError(f"spoofed identity override attribute {forbidden_attr!r} is forbidden")
        val_user = getattr(verified_identity, "username", None)
        val_email = getattr(verified_identity, "email", None)
        raw_name = str(val_user) if isinstance(val_user, str) else None
        raw_email = str(val_email) if isinstance(val_email, str) else None

    if verified_headers is not None:
        hdr_lower = {str(k).lower(): str(v) for k, v in verified_headers.items()}
        for key in hdr_lower:
            if key in FORBIDDEN_GIT_OVERRIDE_KEYS:
                raise GitIdentityError(f"client-supplied Git identity override header {key!r} is forbidden")
        if hdr_lower.get("x-forwarded-preferred-username"):
            raw_name = hdr_lower["x-forwarded-preferred-username"]
        if hdr_lower.get("x-forwarded-email"):
            raw_email = hdr_lower["x-forwarded-email"]

    if raw_name is None:
        raise GitIdentityError("missing verified X-Forwarded-Preferred-Username / username")
    clean_name = _sanitize_git_name(raw_name)

    if raw_email is not None and raw_email.strip():
        clean_email = _sanitize_git_email(raw_email)
    elif fallback_email_domain is not None:
        dom = fallback_email_domain.strip().lower()
        if not DNS_HOST_RE.fullmatch(dom):
            raise GitIdentityError(f"invalid fallback_email_domain {fallback_email_domain!r}")
        slug = USERNAME_SLUG_RE.sub("-", clean_name.lower()).strip(".-")
        if not slug:
            raise GitIdentityError("cannot derive email slug from sanitized username")
        clean_email = _sanitize_git_email(f"{slug}@{dom}")
    else:
        raise GitIdentityError("missing verified X-Forwarded-Email header")

    return {
        "GIT_AUTHOR_NAME": clean_name,
        "GIT_AUTHOR_EMAIL": clean_email,
        "GIT_COMMITTER_NAME": clean_name,
        "GIT_COMMITTER_EMAIL": clean_email,
    }


def normalize_declared_git_host(raw_host_or_url: str, *, allow_url: bool = True) -> str:
    """Validates and normalizes a single declared Git/Forgejo host (`host` or `host:port`).

    Refuses raw IPv4/IPv6 literals, `localhost`, wildcards, userinfo (including empty `https://@host`),
    non-HTTPS schemes, query/fragment components, and malformed hostnames fail-closed.
    When `allow_url=False` (used during credential resolution), rejects full URLs (`://`) as well.
    """
    raw = raw_host_or_url.strip()
    if not raw or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"invalid Git host declaration {raw_host_or_url!r}")
    if "://" in raw:
        if not allow_url:
            raise ValueError(f"Git credential host must be host[:port] without URL scheme: {raw_host_or_url!r}")
        if "?" in raw or "#" in raw:
            raise ValueError("declared Git URL must not contain query or fragment")
        parsed = urlsplit(raw)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"declared Git URL must use https:// with a valid hostname: {raw_host_or_url!r}")
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ValueError("declared Git URL must not contain userinfo")
        hostname = parsed.hostname.lower()
        port = parsed.port
    else:
        if "/" in raw or "@" in raw or "?" in raw or "#" in raw or "*" in raw:
            raise ValueError(f"declared Git host must be host[:port] only: {raw_host_or_url!r}")
        if raw.startswith("["):
            raise ValueError("raw IPv6 literal is forbidden as declared Git host")
        try:
            ipaddress.ip_address(raw)
            raise ValueError(f"raw IP address {raw!r} is forbidden as declared Git host")
        except ValueError as exc:
            if "raw IP address" in str(exc):
                raise
        if ":" in raw:
            host_part, port_part = raw.rsplit(":", 1)
            if not (port_part.isascii() and port_part.isdigit()):
                raise ValueError(f"invalid port in declared Git host {raw_host_or_url!r}")
            port = int(port_part)
            hostname = host_part.lower()
        else:
            hostname = raw.lower()
            port = None

    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"out-of-range port {port} in declared Git host")
    # Refuse raw IP addresses (IPv4 or IPv6) and localhost.
    try:
        ipaddress.ip_address(hostname)
        raise ValueError(f"raw IP address {hostname!r} is forbidden as declared Git host")
    except ValueError as exc:
        if "raw IP address" in str(exc):
            raise
    if hostname == "localhost" or hostname.endswith(".localhost") or not DNS_HOST_RE.fullmatch(hostname):
        raise ValueError(f"invalid DNS hostname {hostname!r} for declared Git host")

    if port is None or port == 443:
        return hostname
    return f"{hostname}:{port}"


def normalize_repo_path(raw_path: str) -> str:
    """Normalizes `<owner>/<repo>[.git]` strictly without traversal or query strings."""
    cleaned = raw_path.strip()
    if not cleaned or "?" in cleaned or "#" in cleaned or "\\" in cleaned:
        raise GitPushGrantError(400, "invalid_repository", "repository path contains forbidden characters")
    if cleaned.startswith("/"):
        cleaned = cleaned[1:]
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if ".." in cleaned.split("/") or not REPO_PATH_RE.fullmatch(cleaned):
        raise GitPushGrantError(400, "invalid_repository", f"repository path must match <owner>/<repo>, got {raw_path!r}")
    return cleaned


GRANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,63}$")


def _refuse_human_true_jwt(secret_value: str) -> None:
    """Defense-in-depth guard refusing any JWS carrying truthy `human` (`true`, `1`, `"true"`, `"yes"`)
    and any compact 5-segment JWE (L5: encrypted JWTs cannot be audited for `human != true`).
    """
    parts = secret_value.strip().split(".")
    if len(parts) == 5:
        try:
            hdr_part = parts[0]
            pad = "=" * ((4 - (len(hdr_part) % 4)) % 4)
            jwe_hdr = json.loads(base64.urlsafe_b64decode((hdr_part + pad).encode("ascii")).decode("utf-8"))
        except Exception:  # noqa: BLE001
            jwe_hdr = None
        if isinstance(jwe_hdr, dict) and ("enc" in jwe_hdr or "alg" in jwe_hdr):
            raise GitPushGrantError(
                403,
                "encrypted_jwt_forbidden",
                "refusing encrypted compact JWE credential because human!=true claim cannot be audited (D19/W5)",
            )
        return
    if len(parts) != 3:
        return
    try:
        mid = parts[1]
        pad = "=" * ((4 - (len(mid) % 4)) % 4)
        payload = json.loads(base64.urlsafe_b64decode((mid + pad).encode("ascii")).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return
    if not isinstance(payload, dict):
        return
    human_val = payload.get("human")
    is_truthy_human = (
        human_val is True
        or human_val == 1
        or (isinstance(human_val, str) and human_val.strip().lower() in {"true", "1", "yes"})
    )
    if is_truthy_human:
        raise GitPushGrantError(
            403,
            "human_token_forbidden",
            "refusing to expose a human:true token to an in-workspace Git credential helper (D19/W5)",
        )


@dataclass(frozen=True)
class GitPushGrant:
    """In-memory short-lived human-approved push grant bound to one user, session, host, and repo."""

    grant_id: str
    owner_sub_hash: str
    session_id: str
    allowed_host: str
    repository: str
    scope: str
    human_confirmed: bool
    issued_at: float
    expires_at: float
    credential_username: str
    credential_secret: str

    def to_public_dict(self) -> dict[str, Any]:
        """Serializes metadata only (NEVER includes `credential_secret`)."""
        return {
            "grant_id": self.grant_id,
            "owner_sub_hash": self.owner_sub_hash,
            "session_id": self.session_id,
            "allowed_host": self.allowed_host,
            "repository": self.repository,
            "scope": self.scope,
            "human_confirmed": self.human_confirmed,
            "issued_at": int(self.issued_at),
            "expires_at": int(self.expires_at),
        }


@dataclass(frozen=True)
class GitCredentialResult:
    """Memory-only credential returned to `git-credential-nexus get`."""

    protocol: str
    host: str
    path: str
    username: str
    password: str
    expires_at: int
    grant_id: str


class GitPushGrantManager:
    """Broker-side in-memory manager for single-host-pinned, human-approved short-lived push grants."""

    def __init__(
        self,
        *,
        allowed_git_host: str,
        active_session_checker: Callable[[str, str], bool],
        max_ttl_seconds: int = MAX_PUSH_GRANT_TTL_SECONDS,
    ) -> None:
        if type(max_ttl_seconds) is not int or not (1 <= max_ttl_seconds <= MAX_PUSH_GRANT_TTL_SECONDS):
            raise ValueError(f"max_ttl_seconds must be 1..{MAX_PUSH_GRANT_TTL_SECONDS}")
        self.allowed_git_host = normalize_declared_git_host(allowed_git_host)
        self._active_session_checker = active_session_checker
        self.max_ttl_seconds = max_ttl_seconds
        self._lock = threading.Lock()
        self._grants: dict[str, GitPushGrant] = {}

    def _prune_expired_locked(self, now: float) -> None:
        expired = [gid for gid, g in self._grants.items() if now >= g.expires_at]
        for gid in expired:
            self._grants.pop(gid, None)

    def issue_push_grant(
        self,
        *,
        owner_sub_hash: str,
        session_id: str,
        repository: str,
        credential_secret: str,
        credential_username: str = "oauth2",
        scope: str = "write:repository",
        human_confirmed: bool = False,
        ttl_seconds: int = DEFAULT_PUSH_GRANT_TTL_SECONDS,
        grant_id: str | None = None,
        now: float | None = None,
    ) -> GitPushGrant:
        """Issues a short-lived (`<= 300 s`) memory-only push grant after verifying session & confirmation."""
        if type(human_confirmed) is not bool or human_confirmed is not True:
            raise GitPushGrantError(403, "human_confirmation_required", "explicit human push grant confirmation required")
        clean_hash = owner_sub_hash.strip()
        clean_sid = session_id.strip()
        if not OWNER_SUB_HASH_RE.fullmatch(clean_hash):
            raise GitPushGrantError(400, "invalid_owner", "owner_sub_hash must be 12 lowercase hex chars")
        if not SESSION_ID_RE.fullmatch(clean_sid):
            raise GitPushGrantError(400, "invalid_session", "invalid session_id")
        if not self._active_session_checker(clean_sid, clean_hash):
            raise GitPushGrantError(401, "inactive_session", "an active verified browser session is required")
        if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= self.max_ttl_seconds):
            raise GitPushGrantError(400, "invalid_ttl", f"push grant ttl_seconds must be in 1..{self.max_ttl_seconds}")
        if scope not in ALLOWED_PUSH_SCOPES:
            raise GitPushGrantError(400, "invalid_scope", f"unsupported push grant scope {scope!r}")

        if grant_id is not None:
            resolved_gid = grant_id.strip()
            if not GRANT_ID_RE.fullmatch(resolved_gid):
                raise GitPushGrantError(400, "invalid_grant_id", "invalid grant_id format")
        else:
            resolved_gid = f"gpg-{secrets.token_hex(12)}"

        norm_repo = normalize_repo_path(repository)
        clean_user = credential_username.strip()
        clean_secret = credential_secret.strip()
        if not clean_user or any(ord(c) < 0x20 or ord(c) == 0x7F for c in clean_user):
            raise GitPushGrantError(400, "invalid_credential", "credential_username is empty or contains control chars")
        if not clean_secret or any(ord(c) < 0x20 or ord(c) == 0x7F for c in clean_secret):
            raise GitPushGrantError(400, "invalid_credential", "credential_secret is empty or contains control chars")
        _refuse_human_true_jwt(clean_secret)

        ts = time.time() if now is None else float(now)
        grant = GitPushGrant(
            grant_id=resolved_gid,
            owner_sub_hash=clean_hash,
            session_id=clean_sid,
            allowed_host=self.allowed_git_host,
            repository=norm_repo,
            scope=scope,
            human_confirmed=True,
            issued_at=ts,
            expires_at=ts + float(ttl_seconds),
            credential_username=clean_user,
            credential_secret=clean_secret,
        )
        with self._lock:
            self._prune_expired_locked(ts)
            self._grants[grant.grant_id] = grant
        return grant

    def resolve_credential(
        self,
        *,
        owner_sub_hash: str,
        session_id: str,
        protocol: str,
        host: str,
        path: str,
        now: float | None = None,
    ) -> GitCredentialResult:
        """Resolves a short-lived credential strictly for the pinned HTTPS Git host & granted repository."""
        if protocol.strip().lower() != "https":
            raise GitPushGrantError(403, "protocol_refused", "only https protocol is permitted for Git credentials")

        try:
            norm_host = normalize_declared_git_host(host, allow_url=False)
        except ValueError as exc:
            raise GitPushGrantError(403, "host_refused", f"invalid or raw-IP Git host refused: {exc}") from exc

        if not hmac.compare_digest(norm_host.encode("ascii"), self.allowed_git_host.encode("ascii")):
            raise GitPushGrantError(
                403,
                "host_not_declared",
                f"Git host {norm_host!r} is not the installation's declared Git host",
            )

        clean_hash = owner_sub_hash.strip()
        clean_sid = session_id.strip()
        if not OWNER_SUB_HASH_RE.fullmatch(clean_hash) or not SESSION_ID_RE.fullmatch(clean_sid):
            raise GitPushGrantError(401, "invalid_session", "invalid owner_sub_hash or session_id")

        if not self._active_session_checker(clean_sid, clean_hash):
            raise GitPushGrantError(401, "inactive_session", "no active verified browser session")

        norm_repo = normalize_repo_path(path)
        ts = time.time() if now is None else float(now)

        with self._lock:
            self._prune_expired_locked(ts)
            matching = [
                g
                for g in self._grants.values()
                if g.owner_sub_hash == clean_hash
                and g.session_id == clean_sid
                and g.repository == norm_repo
                and g.human_confirmed is True
                and ts < g.expires_at
            ]
        if not matching:
            raise GitPushGrantError(
                403,
                "no_active_grant",
                f"no active human-approved push grant for repository {norm_repo!r}",
            )
        # Choose the freshest matching grant.
        chosen = max(matching, key=lambda g: g.expires_at)
        return GitCredentialResult(
            protocol="https",
            host=self.allowed_git_host,
            path=norm_repo,
            username=chosen.credential_username,
            password=chosen.credential_secret,
            expires_at=int(chosen.expires_at),
            grant_id=chosen.grant_id,
        )

    def has_grant(
        self,
        grant_id: str,
        owner_sub_hash: str,
        *,
        session_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Non-mutating check whether an active grant exists for `(grant_id, owner_sub_hash[, session_id])` (R3-M2)."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(ts)
            grant = self._grants.get(grant_id)
            if grant is None or grant.owner_sub_hash != owner_sub_hash:
                return False
            if session_id is not None and grant.session_id != session_id:
                return False
            return ts < grant.expires_at

    def revoke_grant(
        self,
        grant_id: str,
        owner_sub_hash: str,
        *,
        session_id: str | None = None,
    ) -> bool:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None or grant.owner_sub_hash != owner_sub_hash:
                return False
            if session_id is not None and grant.session_id != session_id:
                return False
            self._grants.pop(grant_id, None)
            return True

    def revoke_for_repo(self, owner_sub_hash: str, session_id: str, path: str) -> int:
        try:
            norm_repo = normalize_repo_path(path)
        except GitPushGrantError:
            return 0
        removed = 0
        with self._lock:
            for gid, g in list(self._grants.items()):
                if g.owner_sub_hash == owner_sub_hash and g.session_id == session_id and g.repository == norm_repo:
                    self._grants.pop(gid, None)
                    removed += 1
        return removed

    def revoke_session(self, session_id: str) -> int:
        removed = 0
        with self._lock:
            for gid, g in list(self._grants.items()):
                if g.session_id == session_id:
                    self._grants.pop(gid, None)
                    removed += 1
        return removed


def build_git_credential_config(
    *,
    allowed_git_host: str,
    helper_path: str = "/opt/terminal-workbench/desktop/git-credential-nexus",
) -> str:
    """Renders a host-pinned `~/.gitconfig` credential block clearing fallback helpers and enabling `useHttpPath`."""
    norm_host = normalize_declared_git_host(allowed_git_host)
    if not re.fullmatch(r"^/[A-Za-z0-9._/-]{1,255}$", helper_path) or ".." in helper_path.split("/"):
        raise ValueError(f"invalid helper_path {helper_path!r}")
    return (
        "[credential]\n"
        "\thelper =\n"
        f'[credential "https://{norm_host}"]\n'
        f"\thelper = {helper_path}\n"
        "\tuseHttpPath = true\n"
    )


# ---------------------------------------------------------------------------
# Authenticated Loopback Channel (`git-credential-nexus` <-> `session_agent`/`terminal-broker`)
# ---------------------------------------------------------------------------


def compute_credential_channel_signature(
    channel_secret: str,
    timestamp: str,
    nonce: str,
    session_id: str,
    owner_sub_hash: str,
    path: str,
    body_bytes: bytes,
) -> str:
    """Computes HMAC-SHA256 binding a loopback credential request to the pod/broker session channel."""
    body_sha256 = hashlib.sha256(body_bytes).hexdigest()
    msg = f"gitcred:{timestamp}:{nonce}:{session_id}:{owner_sub_hash}:{path}:{body_sha256}".encode("utf-8")
    return hmac.new(channel_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class LoopbackGitCredentialServer:
    """Loopback-only HMAC-authenticated HTTP server serving `git-credential-nexus` from memory."""

    def __init__(
        self,
        *,
        grant_manager: GitPushGrantManager | None = None,
        resolve_fn: Callable[[str, str, str, str, str], Awaitable[GitCredentialResult]] | None = None,
        erase_fn: Callable[[str, str, str], Awaitable[int]] | None = None,
        channel_secret: str,
        expected_session_id: str,
        expected_owner_sub_hash: str,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if grant_manager is None and resolve_fn is None:
            raise ValueError("LoopbackGitCredentialServer requires either grant_manager or resolve_fn")
        if not is_strict_loopback_ip(bind_host):
            raise ValueError(f"LoopbackGitCredentialServer requires strict loopback bind host; got {bind_host!r}")
        if not channel_secret or len(channel_secret) < 32:
            raise ValueError("channel_secret must be >= 32 characters")
        if not SESSION_ID_RE.fullmatch(expected_session_id):
            raise ValueError(f"invalid expected_session_id {expected_session_id!r}")
        if not OWNER_SUB_HASH_RE.fullmatch(expected_owner_sub_hash):
            raise ValueError("invalid expected_owner_sub_hash")

        self.grant_manager = grant_manager
        self._resolve_fn = resolve_fn
        self._erase_fn = erase_fn
        self._secret = channel_secret
        self._expected_session_id = expected_session_id
        self._expected_owner_sub_hash = expected_owner_sub_hash
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.bound_port = bind_port
        self._clock = clock
        self._seen_nonces: dict[str, float] = {}
        self._server: asyncio.AbstractServer | None = None

    @property
    def endpoint_url(self) -> str:
        host_fmt = f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host
        return f"http://{host_fmt}:{self.bound_port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_connection, self.bind_host, self.bind_port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])

    async def shutdown(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _verify_channel_auth(self, headers: Mapping[str, str], path: str, body: bytes) -> tuple[str, str]:
        ts_str = headers.get("x-nexus-cred-timestamp", "")
        nonce = headers.get("x-nexus-cred-nonce", "")
        sig = headers.get("x-nexus-cred-signature", "")
        sid = headers.get("x-nexus-session-id", "")
        owner = headers.get("x-nexus-owner-hash", "")
        if not (ts_str and nonce and sig and sid and owner):
            raise GitPushGrantError(401, "missing_auth", "missing loopback channel auth headers")
        if not TIMESTAMP_RE.fullmatch(ts_str) or not NONCE_RE.fullmatch(nonce):
            raise GitPushGrantError(401, "invalid_auth_format", "invalid timestamp or nonce format")

        now = self._clock()
        if abs(now - float(int(ts_str))) > MAX_CHANNEL_CLOCK_SKEW_SECONDS:
            raise GitPushGrantError(401, "timestamp_skew", "loopback channel timestamp outside skew window")

        expected_sig = compute_credential_channel_signature(self._secret, ts_str, nonce, sid, owner, path, body)
        if not hmac.compare_digest(sig.lower().encode("ascii"), expected_sig.lower().encode("ascii")):
            raise GitPushGrantError(401, "invalid_signature", "loopback channel HMAC verification failed")

        cutoff = now - (MAX_CHANNEL_CLOCK_SKEW_SECONDS * 2.0)
        for old_n in [k for k, v in self._seen_nonces.items() if v < cutoff]:
            self._seen_nonces.pop(old_n, None)
        if nonce in self._seen_nonces:
            raise GitPushGrantError(401, "replayed_nonce", "replayed loopback channel nonce")
        if len(self._seen_nonces) >= 4096:
            oldest = min(self._seen_nonces, key=lambda k: self._seen_nonces[k])
            self._seen_nonces.pop(oldest, None)
        self._seen_nonces[nonce] = now

        if not hmac.compare_digest(sid.encode("utf-8"), self._expected_session_id.encode("utf-8")) or not hmac.compare_digest(
            owner.encode("utf-8"), self._expected_owner_sub_hash.encode("utf-8")
        ):
            raise GitPushGrantError(403, "session_latch_mismatch", "channel latched to another owner/session")
        return sid, owner

    async def _send_json(self, writer: asyncio.StreamWriter, status: int, payload: dict[str, Any]) -> None:
        reason = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            413: "Payload Too Large",
        }.get(status, "Error")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            try:
                raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
                return
            lines = raw_head[:-4].decode("iso-8859-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) != 3:
                await self._send_json(writer, 400, {"error": "malformed request line"})
                return
            method, path = parts[0].upper(), parts[1]
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" not in line:
                    await self._send_json(writer, 400, {"error": "malformed header"})
                    return
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl == "transfer-encoding":
                    await self._send_json(writer, 400, {"error": "transfer-encoding refused"})
                    return
                if kl in {"content-length", "x-nexus-cred-signature", "x-nexus-session-id", "x-nexus-owner-hash"} and kl in headers:
                    await self._send_json(writer, 400, {"error": f"duplicate header {kl} refused"})
                    return
                headers[kl] = v.strip()

            raw_cl = headers.get("content-length", "0")
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                await self._send_json(writer, 400, {"error": "invalid content-length"})
                return
            cl = int(raw_cl)
            if cl > 16384:
                await self._send_json(writer, 413, {"error": "body too large"})
                return
            body = await asyncio.wait_for(reader.readexactly(cl), timeout=10.0) if cl > 0 else b""

            if method != "POST":
                await self._send_json(writer, 405, {"error": "only POST permitted"})
                return
            if path not in {"/git-credential/get", "/git-credential/erase"}:
                await self._send_json(writer, 404, {"error": "not found"})
                return

            try:
                sid, owner = self._verify_channel_auth(headers, path, body)
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict):
                    raise GitPushGrantError(400, "invalid_body", "JSON object body required")
                if path == "/git-credential/get":
                    if self._resolve_fn is not None:
                        cred = await self._resolve_fn(
                            owner,
                            sid,
                            str(data.get("protocol") or ""),
                            str(data.get("host") or ""),
                            str(data.get("path") or ""),
                        )
                    else:
                        assert self.grant_manager is not None
                        cred = self.grant_manager.resolve_credential(
                            owner_sub_hash=owner,
                            session_id=sid,
                            protocol=str(data.get("protocol") or ""),
                            host=str(data.get("host") or ""),
                            path=str(data.get("path") or ""),
                            now=self._clock(),
                        )
                    await self._send_json(
                        writer,
                        200,
                        {
                            "protocol": cred.protocol,
                            "host": cred.host,
                            "username": cred.username,
                            "password": cred.password,
                            "expires_at": cred.expires_at,
                        },
                    )
                else:
                    if self._erase_fn is not None:
                        removed = await self._erase_fn(owner, sid, str(data.get("path") or ""))
                    else:
                        assert self.grant_manager is not None
                        removed = self.grant_manager.revoke_for_repo(owner, sid, str(data.get("path") or ""))
                    await self._send_json(writer, 200, {"revoked": removed})
            except GitPushGrantError as exc:
                await self._send_json(writer, exc.status, {"error": exc.code, "message": exc.message})
            except Exception:  # noqa: BLE001
                await self._send_json(writer, 400, {"error": "bad_request"})
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
