# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Identity verification, exact Stream group matching, loopback-only dev SSO, and single-use HMAC attach tokens."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
from http.cookies import SimpleCookie
import ipaddress
import json
import secrets
import time
from typing import Mapping
from urllib.parse import urlparse

DEV_COOKIE_NAME = "nexus_workbench_dev"
DEV_COOKIE_TTL_SECONDS = 8 * 3600
ATTACH_TOKEN_TTL_SECONDS = 60
ATTACH_TOKEN_PREFIX = "nat1"

FORBIDDEN_OWNER_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {"owner", "owner_sub_hash", "ownerSubHash", "sub", "user", "username", "groups"}
)


@dataclass(frozen=True)
class DemoPersona:
    persona_id: str
    sub: str
    username: str
    display_name: str
    role: str
    groups: tuple[str, ...]


# Strictly invented demo personas for loopback-only `--dev-login` mode (never used in cluster mode).
DEV_DEMO_PERSONAS: dict[str, DemoPersona] = {
    "alice": DemoPersona(
        persona_id="alice",
        sub="dev-sub-alice-01",
        username="alice",
        display_name="Alice (Stream Admin)",
        role="admin",
        groups=("admin", "developer"),
    ),
    "bob": DemoPersona(
        persona_id="bob",
        sub="dev-sub-bob-02",
        username="bob",
        display_name="Bob (GitOps Engineer)",
        role="gitops",
        groups=("gitops", "developer"),
    ),
    "carol": DemoPersona(
        persona_id="carol",
        sub="dev-sub-carol-03",
        username="carol",
        display_name="Carol (Developer)",
        role="developer",
        groups=("developer",),
    ),
}


@dataclass(frozen=True)
class VerifiedIdentity:
    sub: str
    username: str
    groups: tuple[str, ...]
    owner_sub_hash: str
    auth_source: str  # "apps-login" | "dev-cookie" | "attach-token"

    def to_public_dict(self) -> dict[str, object]:
        return {
            "username": self.username,
            "groups": list(self.groups),
            "owner_sub_hash": self.owner_sub_hash,
            "auth_source": self.auth_source,
        }


class AuthError(Exception):
    """Authentication or authorization refusal with HTTP status code."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def compute_owner_sub_hash(sub: str) -> str:
    """Derives the canonical 12-hex per-person isolation hash `sha256(sub)[:12]`."""
    return hashlib.sha256(sub.encode("utf-8")).hexdigest()[:12]


def is_strict_loopback_host(host: str) -> bool:
    """Returns True ONLY for strict loopback bind hosts (`127.0.0.1`, `::1`, `localhost`)."""
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return ip.is_loopback


def validate_dev_login_bind(host: str, dev_login: bool) -> None:
    """Fail-closed guard refusing `--dev-login` on any non-loopback address."""
    if dev_login and not is_strict_loopback_host(host):
        raise ValueError(
            f"--dev-login is strictly restricted to loopback addresses (127.0.0.1 / ::1 / localhost); refused bind host {host!r}"
        )


def render_stream_group(group_scheme: str, factory_name: str, stream_name: str, role: str) -> str:
    """Renders an exact Stream group string from `identity.groupScheme` (matching `connect/authz.rs`)."""
    for placeholder in ("{factory}", "{stream}", "{role}"):
        if placeholder not in group_scheme:
            raise ValueError(f"group_scheme {group_scheme!r} must contain {placeholder}")
    if not factory_name.strip() or not stream_name.strip() or not role.strip():
        raise ValueError("factory_name, stream_name, and role must be non-empty when group_scheme is set")
    return (
        group_scheme.replace("{factory}", factory_name.strip())
        .replace("{stream}", stream_name.strip())
        .replace("{role}", role.strip())
    )


def _const_eq(a: str, b: str) -> bool:
    """UTF-8 constant-time string comparison (never raises TypeError on non-ASCII strings)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    return base64.urlsafe_b64decode((encoded + pad).encode("ascii"))


def _sign_bytes(secret_key: bytes, data: bytes) -> str:
    return _b64url_encode(hmac.new(secret_key, data, hashlib.sha256).digest())


def _parse_groups(raw: str) -> tuple[str, ...]:
    items: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
    return tuple(items)


class Authenticator:
    """Authenticates REST and WebSocket callers with exact Stream-scoped group enforcement."""

    def __init__(
        self,
        *,
        dev_login: bool = False,
        allowed_roles: tuple[str, ...] = (),
        group_scheme: str = "",
        factory_name: str = "",
        stream_name: str = "",
        signing_key: bytes | None = None,
    ) -> None:
        self.dev_login = dev_login
        self.allowed_roles = tuple(r.strip() for r in allowed_roles if r.strip())
        self.group_scheme = group_scheme.strip()
        self.factory_name = factory_name.strip()
        self.stream_name = stream_name.strip()
        self._key = signing_key if signing_key is not None else secrets.token_bytes(32)

        # Precompute exact allowed group strings (zero loose suffix matching — H1).
        if self.allowed_roles and self.group_scheme:
            self._allowed_groups: frozenset[str] = frozenset(
                render_stream_group(self.group_scheme, self.factory_name, self.stream_name, role)
                for role in self.allowed_roles
            )
        else:
            self._allowed_groups = frozenset(self.allowed_roles)

        # Active minted single-use attach tokens: jti -> (exp_ts, session_id, owner_sub_hash, username, groups)
        self._attach_tokens: dict[str, tuple[float, str, str, str, tuple[str, ...]]] = {}

    def _check_roles(self, groups: tuple[str, ...]) -> None:
        if not self._allowed_groups:
            return
        if any(grp in self._allowed_groups for grp in groups):
            return
        raise AuthError(403, "caller lacks an authorized terminal role for this Stream")

    def issue_dev_cookie_value(self, persona_id: str, now: float | None = None) -> tuple[str, VerifiedIdentity]:
        if not self.dev_login:
            raise AuthError(404, "dev-login is disabled")
        persona = DEV_DEMO_PERSONAS.get(persona_id.strip().lower())
        if persona is None:
            raise AuthError(400, "unknown dev persona")
        ts = time.time() if now is None else now
        rendered_groups = (
            tuple(
                render_stream_group(self.group_scheme, self.factory_name, self.stream_name, r)
                for r in persona.groups
            )
            if self.group_scheme
            else persona.groups
        )
        payload = {
            "sub": persona.sub,
            "usr": persona.username,
            "grp": list(rendered_groups),
            "exp": int(ts + DEV_COOKIE_TTL_SECONDS),
        }
        body_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = _sign_bytes(self._key, f"devcookie:{body_b64}".encode("ascii"))
        cookie_val = f"{body_b64}.{sig}"
        ident = VerifiedIdentity(
            sub=persona.sub,
            username=persona.username,
            groups=rendered_groups,
            owner_sub_hash=compute_owner_sub_hash(persona.sub),
            auth_source="dev-cookie",
        )
        return cookie_val, ident

    def format_set_cookie(self, cookie_value: str) -> str:
        return (
            f"{DEV_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/; "
            f"Max-Age={DEV_COOKIE_TTL_SECONDS}"
        )

    def format_clear_cookie(self) -> str:
        return f"{DEV_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"

    def verify_dev_cookie(self, headers: Mapping[str, str], now: float | None = None) -> VerifiedIdentity:
        if not self.dev_login:
            raise AuthError(401, "authentication required")
        raw_cookie = ""
        for k, v in headers.items():
            if k.lower() == "cookie":
                raw_cookie = v
                break
        if not raw_cookie:
            raise AuthError(401, "dev session cookie required")
        jar: SimpleCookie[str] = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception as exc:  # noqa: BLE001
            raise AuthError(401, "malformed cookie") from exc
        morsel = jar.get(DEV_COOKIE_NAME)
        if morsel is None or "." not in morsel.value:
            raise AuthError(401, "dev session cookie missing")
        body_b64, got_sig = morsel.value.rsplit(".", 1)
        expected_sig = _sign_bytes(self._key, f"devcookie:{body_b64}".encode("utf-8"))
        if not _const_eq(got_sig, expected_sig):
            raise AuthError(401, "invalid dev session cookie signature")
        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise AuthError(401, "corrupt dev session cookie payload") from exc
        if not isinstance(payload, dict):
            raise AuthError(401, "invalid dev session cookie")
        ts = time.time() if now is None else now
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or ts > float(exp):
            raise AuthError(401, "dev session cookie expired")
        sub = payload.get("sub")
        usr = payload.get("usr")
        grp = payload.get("grp")
        if not isinstance(sub, str) or not sub.strip() or not isinstance(usr, str) or not usr.strip():
            raise AuthError(401, "incomplete dev session identity")
        groups = tuple(str(g).strip() for g in (grp if isinstance(grp, list) else []) if str(g).strip())
        self._check_roles(groups)
        return VerifiedIdentity(
            sub=sub.strip(),
            username=usr.strip(),
            groups=groups,
            owner_sub_hash=compute_owner_sub_hash(sub.strip()),
            auth_source="dev-cookie",
        )

    def authenticate_http(self, headers: Mapping[str, str], now: float | None = None) -> VerifiedIdentity:
        """Authenticates an HTTP or browser WebSocket request fail-closed."""
        if self.dev_login:
            return self.verify_dev_cookie(headers, now=now)

        # Cluster mode: authenticate strictly from apps-login verified X-Forwarded-* headers.
        lower = {k.lower(): v for k, v in headers.items()}
        raw_sub = lower.get("x-forwarded-user", "").strip()
        if not raw_sub:
            raise AuthError(401, "missing apps-login verified X-Forwarded-User header")
        raw_user = lower.get("x-forwarded-preferred-username", "").strip() or raw_sub
        groups = _parse_groups(lower.get("x-forwarded-groups", ""))
        self._check_roles(groups)
        return VerifiedIdentity(
            sub=raw_sub,
            username=raw_user,
            groups=groups,
            owner_sub_hash=compute_owner_sub_hash(raw_sub),
            auth_source="apps-login",
        )

    def _prune_attach_tokens(self, now: float) -> None:
        expired = [jti for jti, rec in self._attach_tokens.items() if rec[0] <= now]
        for jti in expired:
            self._attach_tokens.pop(jti, None)

    def mint_attach_token(
        self,
        identity: VerifiedIdentity,
        session_id: str,
        *,
        ttl_seconds: int = ATTACH_TOKEN_TTL_SECONDS,
        now: float | None = None,
    ) -> tuple[str, int]:
        """Mints a single-use HMAC-signed attach token bound strictly to (session_id, owner_sub_hash)."""
        ts = time.time() if now is None else now
        self._prune_attach_tokens(ts)
        if len(self._attach_tokens) >= 4096:
            oldest_jti = min(self._attach_tokens, key=lambda k: self._attach_tokens[k][0])
            self._attach_tokens.pop(oldest_jti, None)
        jti = secrets.token_hex(16)
        exp = ts + float(ttl_seconds)
        payload = {
            "jti": jti,
            "sid": session_id,
            "own": identity.owner_sub_hash,
            "exp": int(exp),
        }
        body_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = _sign_bytes(self._key, f"{ATTACH_TOKEN_PREFIX}:{body_b64}".encode("utf-8"))
        token = f"{ATTACH_TOKEN_PREFIX}.{body_b64}.{sig}"
        self._attach_tokens[jti] = (exp, session_id, identity.owner_sub_hash, identity.username, identity.groups)
        return token, ttl_seconds

    def consume_attach_token(
        self,
        token: str,
        expected_session_id: str,
        now: float | None = None,
    ) -> VerifiedIdentity:
        """Validates and atomically consumes a single-use attach token for `expected_session_id`."""
        ts = time.time() if now is None else now
        self._prune_attach_tokens(ts)
        parts = token.strip().split(".")
        if len(parts) != 3 or parts[0] != ATTACH_TOKEN_PREFIX:
            raise AuthError(401, "invalid attach token format")
        body_b64, got_sig = parts[1], parts[2]
        expected_sig = _sign_bytes(self._key, f"{ATTACH_TOKEN_PREFIX}:{body_b64}".encode("utf-8"))
        if not _const_eq(got_sig, expected_sig):
            raise AuthError(401, "invalid attach token signature")
        try:
            payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise AuthError(401, "corrupt attach token payload") from exc
        if not isinstance(payload, dict):
            raise AuthError(401, "invalid attach token payload")
        jti = payload.get("jti")
        sid = payload.get("sid")
        own = payload.get("own")
        exp = payload.get("exp")
        if (
            not isinstance(jti, str)
            or not isinstance(sid, str)
            or not isinstance(own, str)
            or not isinstance(exp, (int, float))
        ):
            raise AuthError(401, "incomplete attach token")
        if ts > float(exp):
            self._attach_tokens.pop(jti, None)
            raise AuthError(401, "attach token expired")
        rec = self._attach_tokens.get(jti)
        if rec is None:
            raise AuthError(401, "attach token already used or unknown")
        rec_exp, rec_sid, rec_own, rec_user, rec_groups = rec
        if ts > rec_exp:
            self._attach_tokens.pop(jti, None)
            raise AuthError(401, "attach token expired")
        if not _const_eq(rec_sid, sid) or not _const_eq(rec_own, own):
            raise AuthError(401, "attach token mismatch")
        if not _const_eq(rec_sid, expected_session_id):
            raise AuthError(403, "attach token is not valid for this session")
        self._attach_tokens.pop(jti, None)
        return VerifiedIdentity(
            sub=f"attach:{rec_own}",
            username=rec_user,
            groups=rec_groups,
            owner_sub_hash=rec_own,
            auth_source="attach-token",
        )


def validate_same_origin(
    headers: Mapping[str, str],
    *,
    require_origin_or_xhr: bool = False,
    require_origin: bool = False,
) -> None:
    """Rejects cross-origin state mutations and Cross-Site WebSocket Hijacking (CSWSH)."""
    lower = {k.lower(): v for k, v in headers.items()}
    host_hdr = lower.get("host", "").strip().lower()
    origin_hdr = lower.get("origin", "").strip()
    fetch_site = lower.get("sec-fetch-site", "").strip().lower()
    fwd_proto = lower.get("x-forwarded-proto", "").split(",")[0].strip().lower()

    if fetch_site and fetch_site not in {"same-origin", "none"}:
        raise AuthError(403, f"cross-site request blocked (Sec-Fetch-Site: {fetch_site})")

    if origin_hdr:
        parsed = urlparse(origin_hdr)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise AuthError(403, "malformed Origin header")
        if fwd_proto == "https" and parsed.scheme != "https":
            raise AuthError(403, "Origin scheme must be https behind TLS gateway")
        origin_host = parsed.netloc.lower()
        if not host_hdr or origin_host != host_hdr:
            raise AuthError(403, "cross-origin request refused")
        return

    if require_origin:
        raise AuthError(403, "same-origin Origin header required")

    if require_origin_or_xhr:
        xhr = lower.get("x-requested-with", "").strip().lower()
        if xhr != "nexus-terminal-workbench":
            raise AuthError(403, "same-origin Origin or X-Requested-With header required for state mutation")


def reject_client_owner_override(body: Mapping[str, object]) -> None:
    """Refuses any client-supplied identity/ownership override fields in JSON request bodies."""
    for key in body:
        if key in FORBIDDEN_OWNER_OVERRIDE_KEYS:
            raise AuthError(400, f"client-supplied identity field `{key}` is forbidden")
