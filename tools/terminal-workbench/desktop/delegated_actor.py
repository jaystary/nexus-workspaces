# Feature: WS-UX-4 — Signed Non-Human Delegated Audit Actor Assertions (WS-UX-4d, #185)
"""Short-lived broker-signed `X-Nexus-Delegated-Actor` assertions (`human: false`, zero PII).

Security invariants (SPEC.md §§5.7, 6, D19, D26, W5):
  - Every assertion is strictly short-lived (`1 <= exp - iat <= 300` seconds).
  - `human` MUST be strictly boolean `False` (`type(v) is bool and v is False`), making it
    structurally impossible for an autonomous workspace agent call to pass a `human: true`
    Hold or Gate check under D19/W5.
  - Strictly zero person PII (no plain usernames, emails, display names, groups, or top-level
    `sub` claims): carries only the pseudonymous 12-hex `owner-sub-hash` (`sub_hash`) and the
    Stream's verified SPIFFE workload identity `act.sub = spiffe://<trustDomain>/stream/<stream>`
    (preserving D26 / works-council zero-PII ledger hygiene).
  - Verifier pins the expected JWS algorithm (`HS256` stdlib HMAC-SHA256 or optional `EdDSA`
    Ed25519), rejects `alg: none`, rejects duplicate JSON keys, checks signatures before trusting
    any claim, and rejects expired, future, tampered, or mismatched assertions fail-closed.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any, Callable

DELEGATED_ACTOR_HEADER = "X-Nexus-Delegated-Actor"
DELEGATED_ACTOR_TYP = "nexus-actor+jwt"
DEFAULT_ISSUER = "terminal-broker"
MAX_ASSERTION_TTL_SECONDS = 300
DEFAULT_ASSERTION_TTL_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 15
MAX_TOKEN_LENGTH = 4096
MIN_HMAC_KEY_BYTES = 32

STREAM_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,33}[a-z0-9])?$")
OWNER_SUB_HASH_RE = re.compile(r"^[0-9a-f]{12}$")
SESSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
TRUST_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$")
JTI_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
B64URL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

ALLOWED_HEADER_KEYS: frozenset[str] = frozenset({"alg", "typ", "kid"})
ALLOWED_TOP_LEVEL_CLAIMS: frozenset[str] = frozenset(
    {"iss", "stream", "sub_hash", "session_id", "act", "human", "iat", "exp", "jti"}
)
FORBIDDEN_PII_KEYS: frozenset[str] = frozenset(
    {
        "email",
        "mail",
        "e_mail",
        "username",
        "user",
        "preferred_username",
        "name",
        "given_name",
        "family_name",
        "display_name",
        "full_name",
        "upn",
        "sub",
        "groups",
        "roles",
        "phone",
        "phone_number",
    }
)


class DelegatedActorError(ValueError):
    """Fail-closed validation or verification refusal for a delegated actor assertion."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class DelegatedActorClaims:
    """Verified, zero-PII, strictly non-human delegated actor claims."""

    iss: str
    stream: str
    sub_hash: str
    session_id: str
    act_sub: str
    human: bool
    iat: int
    exp: int
    jti: str | None = None

    @property
    def trust_domain(self) -> str:
        prefix = "spiffe://"
        rest = self.act_sub[len(prefix) :]
        return rest.split("/", 1)[0]

    def to_payload_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "iss": self.iss,
            "stream": self.stream,
            "sub_hash": self.sub_hash,
            "session_id": self.session_id,
            "act": {"sub": self.act_sub},
            "human": False,
            "iat": self.iat,
            "exp": self.exp,
        }
        if self.jti is not None:
            data["jti"] = self.jti
        return data


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not B64URL_SEGMENT_RE.fullmatch(segment):
        raise DelegatedActorError("malformed_encoding", "invalid base64url segment")
    pad = "=" * ((4 - (len(segment) % 4)) % 4)
    try:
        decoded = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise DelegatedActorError("malformed_encoding", "base64url decode failed") from exc
    # Enforce canonical base64url encoding (reject non-canonical trailing bits).
    if _b64url_encode(decoded) != segment:
        raise DelegatedActorError("malformed_encoding", "non-canonical base64url segment")
    return decoded


def _json_loads_strict(raw: bytes, label: str) -> dict[str, Any]:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise DelegatedActorError("duplicate_json_key", f"duplicate key {k!r} in {label}")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
    except DelegatedActorError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise DelegatedActorError("invalid_json", f"malformed JSON in {label}") from exc
    if not isinstance(parsed, dict):
        raise DelegatedActorError("invalid_json", f"{label} must be a JSON object")
    return parsed


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


def _validate_strict_int(value: Any, field_name: str) -> int:
    # Reject bools explicitly because isinstance(True, int) is True in Python.
    if type(value) is not int:
        raise DelegatedActorError("invalid_claim_type", f"{field_name} must be an integer")
    return value


def _check_no_pii_recursive(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise DelegatedActorError("invalid_claim_type", "claim keys must be strings")
            if k.lower() in FORBIDDEN_PII_KEYS and k != "sub":
                raise DelegatedActorError("pii_forbidden", f"PII claim {k!r} is forbidden (D26)")
            _check_no_pii_recursive(v)
    elif isinstance(obj, list):
        for item in obj:
            _check_no_pii_recursive(item)
    elif isinstance(obj, str):
        if CONTROL_CHAR_RE.search(obj):
            raise DelegatedActorError("control_chars_forbidden", "control characters are forbidden in claims")
        if "@" in obj:
            raise DelegatedActorError("pii_forbidden", "email-like value containing '@' is forbidden (D26)")


def format_stream_spiffe_id(trust_domain: str, stream: str) -> str:
    """Formats the exact two-segment Stream SPIFFE ID `spiffe://<trustDomain>/stream/<stream>`."""
    td = trust_domain.strip()
    st = stream.strip()
    if not TRUST_DOMAIN_RE.fullmatch(td):
        raise DelegatedActorError("invalid_trust_domain", f"invalid SPIFFE trust domain {trust_domain!r}")
    if not STREAM_NAME_RE.fullmatch(st):
        raise DelegatedActorError("invalid_stream", f"invalid Stream name {stream!r}")
    return f"spiffe://{td}/stream/{st}"


def _ed25519_sign_default(private_key: Any, signing_input: bytes) -> bytes:
    """Signs bytes with a `cryptography` Ed25519PrivateKey or callable signer."""
    if callable(private_key):
        sig = private_key(signing_input)
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
            raise DelegatedActorError("signature_error", "Ed25519 signer must return 64 raw signature bytes")
        return bytes(sig)
    sign_fn = getattr(private_key, "sign", None)
    if callable(sign_fn):
        sig = sign_fn(signing_input)
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
            raise DelegatedActorError("signature_error", "Ed25519 private key sign() must return 64 bytes")
        return bytes(sig)
    raise DelegatedActorError("invalid_key", "EdDSA requires an Ed25519 private key or signing callable")


def _ed25519_verify_default(public_key: Any, signature: bytes, signing_input: bytes) -> bool:
    """Verifies a 64-byte Ed25519 signature with a `cryptography` Ed25519PublicKey or callable verifier."""
    if len(signature) != 64:
        return False
    if callable(public_key):
        return bool(public_key(signature, signing_input))
    verify_fn = getattr(public_key, "verify", None)
    if callable(verify_fn):
        try:
            verify_fn(signature, signing_input)
            return True
        except Exception:  # noqa: BLE001
            return False
    raise DelegatedActorError("invalid_key", "EdDSA requires an Ed25519 public key or verifier callable")


class DelegatedActorSigner:
    """Mints compact JWS-style `X-Nexus-Delegated-Actor` assertions (`human: false`, `<= 300 s`)."""

    def __init__(
        self,
        *,
        algorithm: str = "HS256",
        hmac_key: bytes | None = None,
        ed25519_private_key: Any = None,
        issuer: str = DEFAULT_ISSUER,
        key_id: str | None = None,
    ) -> None:
        if algorithm not in {"HS256", "EdDSA"}:
            raise DelegatedActorError("unsupported_alg", f"unsupported algorithm {algorithm!r}")
        if not issuer or not issuer.strip() or CONTROL_CHAR_RE.search(issuer) or "@" in issuer:
            raise DelegatedActorError("invalid_issuer", f"invalid issuer {issuer!r}")
        if algorithm == "HS256":
            if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < MIN_HMAC_KEY_BYTES:
                raise DelegatedActorError(
                    "weak_key", f"HS256 signing requires >= {MIN_HMAC_KEY_BYTES} bytes of key material"
                )
            self._hmac_key: bytes | None = bytes(hmac_key)
            self._ed_key: Any = None
        else:
            if ed25519_private_key is None:
                raise DelegatedActorError("missing_key", "EdDSA signing requires ed25519_private_key")
            self._hmac_key = None
            self._ed_key = ed25519_private_key
        self.algorithm = algorithm
        self.issuer = issuer.strip()
        self.key_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else None

    def mint(
        self,
        *,
        stream: str,
        sub_hash: str,
        session_id: str,
        trust_domain: str,
        ttl_seconds: int = DEFAULT_ASSERTION_TTL_SECONDS,
        now: float | None = None,
        include_jti: bool = True,
    ) -> str:
        """Mints a signed non-human delegated actor assertion bounded to `<= 300 s`."""
        if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= MAX_ASSERTION_TTL_SECONDS):
            raise DelegatedActorError(
                "invalid_ttl",
                f"ttl_seconds must be an integer in 1..{MAX_ASSERTION_TTL_SECONDS}, got {ttl_seconds!r}",
            )
        clean_stream = stream.strip()
        clean_hash = sub_hash.strip()
        clean_sid = session_id.strip()
        if not STREAM_NAME_RE.fullmatch(clean_stream):
            raise DelegatedActorError("invalid_stream", f"invalid stream {stream!r}")
        if not OWNER_SUB_HASH_RE.fullmatch(clean_hash):
            raise DelegatedActorError("invalid_sub_hash", "sub_hash must be 12 lowercase hex characters")
        if not SESSION_ID_RE.fullmatch(clean_sid):
            raise DelegatedActorError("invalid_session_id", f"invalid session_id {session_id!r}")
        act_sub = format_stream_spiffe_id(trust_domain, clean_stream)

        iat = int(time.time() if now is None else now)
        exp = iat + ttl_seconds

        header: dict[str, str] = {"alg": self.algorithm, "typ": DELEGATED_ACTOR_TYP}
        if self.key_id is not None:
            header["kid"] = self.key_id

        payload: dict[str, Any] = {
            "iss": self.issuer,
            "stream": clean_stream,
            "sub_hash": clean_hash,
            "session_id": clean_sid,
            "act": {"sub": act_sub},
            "human": False,
            "iat": iat,
            "exp": exp,
        }
        if include_jti:
            payload["jti"] = secrets.token_hex(16)

        header_b64 = _b64url_encode(_canonical_json_bytes(header))
        payload_b64 = _b64url_encode(_canonical_json_bytes(payload))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        if self.algorithm == "HS256":
            assert self._hmac_key is not None
            sig_bytes = hmac.new(self._hmac_key, signing_input, hashlib.sha256).digest()
        else:
            sig_bytes = _ed25519_sign_default(self._ed_key, signing_input)

        sig_b64 = _b64url_encode(sig_bytes)
        return f"{header_b64}.{payload_b64}.{sig_b64}"


class DelegatedActorVerifier:
    """Fail-closed verifier for `X-Nexus-Delegated-Actor` assertions."""

    def __init__(
        self,
        *,
        algorithm: str = "HS256",
        hmac_key: bytes | None = None,
        ed25519_public_key: Any = None,
        expected_issuer: str = DEFAULT_ISSUER,
        expected_trust_domain: str | None = None,
        expected_stream: str | None = None,
        max_clock_skew_seconds: int = 0,
    ) -> None:
        if algorithm not in {"HS256", "EdDSA"}:
            raise DelegatedActorError("unsupported_alg", f"unsupported algorithm {algorithm!r}")
        if type(max_clock_skew_seconds) is not int or not (0 <= max_clock_skew_seconds <= MAX_CLOCK_SKEW_SECONDS):
            raise DelegatedActorError(
                "invalid_clock_skew",
                f"max_clock_skew_seconds must be an integer in 0..{MAX_CLOCK_SKEW_SECONDS}",
            )
        if algorithm == "HS256":
            if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < MIN_HMAC_KEY_BYTES:
                raise DelegatedActorError(
                    "weak_key", f"HS256 verification requires >= {MIN_HMAC_KEY_BYTES} bytes of key material"
                )
            self._hmac_key: bytes | None = bytes(hmac_key)
            self._ed_pub: Any = None
        else:
            if ed25519_public_key is None:
                raise DelegatedActorError("missing_key", "EdDSA verification requires ed25519_public_key")
            self._hmac_key = None
            self._ed_pub = ed25519_public_key

        self.algorithm = algorithm
        self.expected_issuer = expected_issuer
        self.expected_trust_domain = expected_trust_domain.strip() if expected_trust_domain else None
        self.expected_stream = expected_stream.strip() if expected_stream else None
        self.max_clock_skew_seconds = max_clock_skew_seconds

    def verify(
        self,
        token: str,
        *,
        expected_stream: str | None = None,
        expected_sub_hash: str | None = None,
        expected_session_id: str | None = None,
        expected_trust_domain: str | None = None,
        now: float | None = None,
    ) -> DelegatedActorClaims:
        """Verifies signature, algorithm, lifetime, SPIFFE binding, `human === false`, and zero PII."""
        if not isinstance(token, str):
            raise DelegatedActorError("invalid_token", "assertion token must be a string")
        cleaned = token.strip()
        if not cleaned or len(cleaned) > MAX_TOKEN_LENGTH or CONTROL_CHAR_RE.search(cleaned):
            raise DelegatedActorError("invalid_token", "assertion token missing, oversized, or contains control chars")
        parts = cleaned.split(".")
        if len(parts) != 3:
            raise DelegatedActorError("invalid_token", "assertion must have exactly three JWS segments")
        header_b64, payload_b64, sig_b64 = parts

        header = _json_loads_strict(_b64url_decode(header_b64), "header")
        for hkey in header:
            if hkey.lower() in FORBIDDEN_PII_KEYS:
                raise DelegatedActorError("pii_forbidden", f"PII header claim {hkey!r} rejected (D26)")
            if hkey not in ALLOWED_HEADER_KEYS:
                raise DelegatedActorError(
                    "unknown_header_claim", f"undeclared JWS header key {hkey!r} rejected fail-closed"
                )
        _check_no_pii_recursive(header)
        if "kid" in header:
            kid = header["kid"]
            if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
                raise DelegatedActorError("invalid_kid", "JWS header kid must match [A-Za-z0-9._-]{1,128}")
        if header.get("typ") != DELEGATED_ACTOR_TYP:
            raise DelegatedActorError("invalid_typ", f"header typ must equal {DELEGATED_ACTOR_TYP!r}")
        got_alg = header.get("alg")
        if not isinstance(got_alg, str) or got_alg != self.algorithm:
            raise DelegatedActorError("algorithm_mismatch", f"expected alg {self.algorithm!r}, got {got_alg!r}")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        got_sig = _b64url_decode(sig_b64)
        if self.algorithm == "HS256":
            assert self._hmac_key is not None
            expected_sig = hmac.new(self._hmac_key, signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(got_sig, expected_sig):
                raise DelegatedActorError("invalid_signature", "HMAC-SHA256 signature verification failed")
        else:
            if not _ed25519_verify_default(self._ed_pub, got_sig, signing_input):
                raise DelegatedActorError("invalid_signature", "Ed25519 signature verification failed")

        payload = _json_loads_strict(_b64url_decode(payload_b64), "payload")

        # Hard zero-PII & closed-schema check.
        for key in payload:
            if key.lower() in FORBIDDEN_PII_KEYS:
                raise DelegatedActorError("pii_forbidden", f"PII or forbidden top-level claim {key!r} rejected (D26)")
            if key not in ALLOWED_TOP_LEVEL_CLAIMS:
                raise DelegatedActorError("unknown_claim", f"undeclared claim {key!r} rejected fail-closed")
        _check_no_pii_recursive(payload)

        # Hard D19/W5 invariant: `human` MUST be strictly boolean False.
        human_val = payload.get("human")
        if type(human_val) is not bool or human_val is not False:
            raise DelegatedActorError(
                "human_claim_violation",
                "delegated actor assertion MUST carry strictly boolean human=false (D19/W5)",
            )

        iss = payload.get("iss")
        if not isinstance(iss, str) or not hmac.compare_digest(iss.encode("utf-8"), self.expected_issuer.encode("utf-8")):
            raise DelegatedActorError("issuer_mismatch", f"expected issuer {self.expected_issuer!r}")

        stream = payload.get("stream")
        if not isinstance(stream, str) or not STREAM_NAME_RE.fullmatch(stream):
            raise DelegatedActorError("invalid_stream", "missing or invalid stream claim")
        req_stream = expected_stream if expected_stream is not None else self.expected_stream
        if req_stream is not None and not hmac.compare_digest(stream.encode("utf-8"), req_stream.encode("utf-8")):
            raise DelegatedActorError("stream_mismatch", f"assertion stream {stream!r} does not match expected stream")

        sub_hash = payload.get("sub_hash")
        if not isinstance(sub_hash, str) or not OWNER_SUB_HASH_RE.fullmatch(sub_hash):
            raise DelegatedActorError("invalid_sub_hash", "sub_hash must be 12 lowercase hex chars")
        if expected_sub_hash is not None and not hmac.compare_digest(
            sub_hash.encode("utf-8"), expected_sub_hash.encode("utf-8")
        ):
            raise DelegatedActorError("sub_hash_mismatch", "assertion sub_hash mismatch")

        session_id = payload.get("session_id")
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            raise DelegatedActorError("invalid_session_id", "missing or invalid session_id claim")
        if expected_session_id is not None and not hmac.compare_digest(
            session_id.encode("utf-8"), expected_session_id.encode("utf-8")
        ):
            raise DelegatedActorError("session_id_mismatch", "assertion session_id mismatch")

        act = payload.get("act")
        if not isinstance(act, dict) or set(act.keys()) != {"sub"}:
            raise DelegatedActorError("invalid_act", "act claim must be an object containing solely 'sub'")
        act_sub = act.get("sub")
        if not isinstance(act_sub, str) or not act_sub.startswith("spiffe://"):
            raise DelegatedActorError("invalid_act_sub", "act.sub must be a spiffe:// URI")
        spiffe_rest = act_sub[len("spiffe://") :]
        spiffe_parts = spiffe_rest.split("/")
        if len(spiffe_parts) != 3 or spiffe_parts[1] != "stream":
            raise DelegatedActorError("invalid_act_sub", "act.sub must match spiffe://<trustDomain>/stream/<stream>")
        act_td, _, act_stream = spiffe_parts
        if not TRUST_DOMAIN_RE.fullmatch(act_td):
            raise DelegatedActorError("invalid_trust_domain", "act.sub trustDomain is invalid")
        if act_stream != stream:
            raise DelegatedActorError("act_stream_mismatch", "act.sub Stream segment does not match payload stream")
        req_td = expected_trust_domain if expected_trust_domain is not None else self.expected_trust_domain
        if req_td is not None and not hmac.compare_digest(act_td.encode("utf-8"), req_td.encode("utf-8")):
            raise DelegatedActorError("trust_domain_mismatch", "act.sub trustDomain mismatch")

        iat = _validate_strict_int(payload.get("iat"), "iat")
        exp = _validate_strict_int(payload.get("exp"), "exp")
        if exp <= iat:
            raise DelegatedActorError("invalid_lifetime", "exp must be strictly greater than iat")
        if (exp - iat) > MAX_ASSERTION_TTL_SECONDS:
            raise DelegatedActorError(
                "ttl_exceeded",
                f"assertion lifetime {exp - iat}s exceeds maximum {MAX_ASSERTION_TTL_SECONDS}s",
            )

        ts = time.time() if now is None else float(now)
        skew = float(self.max_clock_skew_seconds)
        if ts >= float(exp) + skew:
            raise DelegatedActorError("expired", "delegated actor assertion has expired")
        if float(iat) > ts + skew:
            raise DelegatedActorError("not_yet_valid", "delegated actor assertion iat is in the future")

        jti = payload.get("jti")
        if jti is not None:
            if not isinstance(jti, str) or not JTI_RE.fullmatch(jti):
                raise DelegatedActorError("invalid_jti", "jti must be 16..64 hex chars")

        return DelegatedActorClaims(
            iss=iss,
            stream=stream,
            sub_hash=sub_hash,
            session_id=session_id,
            act_sub=act_sub,
            human=False,
            iat=iat,
            exp=exp,
            jti=jti,
        )


class DelegatedActorProvider:
    """Thread-safe auto-refreshing provider yielding a valid short-lived assertion for a pod session."""

    def __init__(
        self,
        *,
        signer: DelegatedActorSigner,
        stream: str,
        sub_hash: str,
        session_id: str,
        trust_domain: str,
        ttl_seconds: int = DEFAULT_ASSERTION_TTL_SECONDS,
        refresh_margin_seconds: int = 30,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= MAX_ASSERTION_TTL_SECONDS):
            raise DelegatedActorError(
                "invalid_ttl", f"ttl_seconds must be an integer in 1..{MAX_ASSERTION_TTL_SECONDS}"
            )
        if type(refresh_margin_seconds) is not int or refresh_margin_seconds < 0:
            raise DelegatedActorError("invalid_refresh_margin", "refresh_margin_seconds must be a non-negative integer")
        self._signer = signer
        self._stream = stream
        self._sub_hash = sub_hash
        self._session_id = session_id
        self._trust_domain = trust_domain
        self._ttl_seconds = ttl_seconds
        self._refresh_margin = max(0, min(refresh_margin_seconds, max(0, ttl_seconds - 1)))
        self._clock = clock
        self._lock = threading.Lock()
        self._cached_token: str | None = None
        self._cached_exp: float = 0.0

    def get_assertion(self) -> str:
        with self._lock:
            now = self._clock()
            if self._cached_token is None or now >= (self._cached_exp - self._refresh_margin):
                self._cached_token = self._signer.mint(
                    stream=self._stream,
                    sub_hash=self._sub_hash,
                    session_id=self._session_id,
                    trust_domain=self._trust_domain,
                    ttl_seconds=self._ttl_seconds,
                    now=now,
                )
                self._cached_exp = float(int(now) + self._ttl_seconds)
            return self._cached_token


def extract_unverified_exp(token: str) -> int | None:
    """Extracts the `exp` integer from a well-formed 3-segment JWS solely for client cache expiry tracking."""
    if not isinstance(token, str):
        return None
    cleaned = token.strip()
    parts = cleaned.split(".")
    if len(parts) != 3 or not cleaned.isascii() or len(cleaned) > MAX_TOKEN_LENGTH:
        return None
    try:
        payload = _json_loads_strict(_b64url_decode(parts[1]), "payload")
    except DelegatedActorError:
        return None
    exp = payload.get("exp")
    return exp if type(exp) is int else None


class CachedDelegatedActorHolder:
    """Thread-safe pod-side holder caching a broker-pushed `X-Nexus-Delegated-Actor` assertion.

    Holds ZERO signing keys inside the session pod, latches immutably to the first verified
    `(owner_sub_hash, session_id)`, and fails closed (`DelegatedActorError`) if absent or expired.
    """

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._assertion: str | None = None
        self._exp: float = 0.0
        self._latched_owner: str | None = None
        self._latched_session_id: str | None = None

    @property
    def has_fresh_assertion(self) -> bool:
        with self._lock:
            return self._assertion is not None and self._clock() < self._exp

    def update(
        self,
        assertion: str,
        *,
        owner_sub_hash: str,
        session_id: str,
        exp_ts: int | None = None,
    ) -> int:
        clean_owner = owner_sub_hash.strip()
        clean_sid = session_id.strip()
        if not OWNER_SUB_HASH_RE.fullmatch(clean_owner) or not SESSION_ID_RE.fullmatch(clean_sid):
            raise DelegatedActorError("invalid_latch_identity", "invalid owner_sub_hash or session_id")
        if not isinstance(assertion, str):
            raise DelegatedActorError("invalid_token", "assertion must be a string")
        cleaned = assertion.strip()
        if (
            not cleaned
            or not cleaned.isascii()
            or len(cleaned) > MAX_TOKEN_LENGTH
            or CONTROL_CHAR_RE.search(cleaned)
            or len(cleaned.split(".")) != 3
        ):
            raise DelegatedActorError("invalid_token", "malformed delegated actor assertion")

        parsed_exp = extract_unverified_exp(cleaned)
        eff_exp = parsed_exp if parsed_exp is not None else exp_ts
        if type(eff_exp) is not int:
            raise DelegatedActorError("invalid_lifetime", "delegated actor assertion missing integer exp")
        if exp_ts is not None and parsed_exp is not None and exp_ts != parsed_exp:
            raise DelegatedActorError("invalid_lifetime", "supplied exp does not match assertion payload exp")
        now = self._clock()
        if float(eff_exp) <= now:
            raise DelegatedActorError("expired", "refusing to cache already-expired delegated actor assertion")
        if (float(eff_exp) - now) > float(MAX_ASSERTION_TTL_SECONDS + MAX_CLOCK_SKEW_SECONDS):
            raise DelegatedActorError("ttl_exceeded", "delegated actor assertion exceeds 300s cap")

        with self._lock:
            if self._latched_owner is not None:
                if not hmac.compare_digest(
                    self._latched_owner.encode("utf-8"), clean_owner.encode("utf-8")
                ) or not hmac.compare_digest(
                    (self._latched_session_id or "").encode("utf-8"), clean_sid.encode("utf-8")
                ):
                    raise DelegatedActorError("session_latch_mismatch", "holder is latched to another owner/session")
            else:
                self._latched_owner = clean_owner
                self._latched_session_id = clean_sid
            self._assertion = cleaned
            self._exp = float(eff_exp)
            return eff_exp

    def get_assertion(self) -> str:
        with self._lock:
            if self._assertion is None:
                raise DelegatedActorError(
                    "delegated_actor_unavailable", "no broker-signed delegated actor assertion cached"
                )
            if self._clock() >= self._exp:
                self._assertion = None
                raise DelegatedActorError("expired", "cached delegated actor assertion has expired")
            return self._assertion


def load_delegated_actor_signer_from_file(
    key_path: Path,
    *,
    algorithm: str = "auto",
    issuer: str = DEFAULT_ISSUER,
    key_id: str | None = None,
) -> DelegatedActorSigner:
    """Loads a broker signing key from a read-only Secret file (supports Ed25519 PEM or >=32B HS256 secret)."""
    if algorithm not in {"auto", "HS256", "EdDSA"}:
        raise DelegatedActorError("unsupported_alg", f"unsupported algorithm {algorithm!r}")
    p = Path(key_path)
    if not p.is_file():
        raise DelegatedActorError("missing_key", f"delegated actor key file not found: {p}")
    raw = p.read_bytes()
    if not raw:
        raise DelegatedActorError("missing_key", f"delegated actor key file is empty: {p}")

    stripped_bytes = raw.strip()
    is_pem = stripped_bytes.startswith(b"-----BEGIN ")
    if algorithm == "EdDSA" or is_pem:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
        except ImportError as exc:
            raise DelegatedActorError(
                "eddsa_dependency_missing",
                "EdDSA PEM key loading requires python cryptography package",
            ) from exc
        if is_pem:
            loaded = load_pem_private_key(stripped_bytes, password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise DelegatedActorError("invalid_key", "PEM key file must contain an Ed25519 private key")
            ed_key = loaded
        else:
            key_bytes = stripped_bytes
            if stripped_bytes.startswith(b"hex:"):
                key_bytes = bytes.fromhex(stripped_bytes[4:].decode("ascii"))
            elif stripped_bytes.startswith(b"b64:"):
                key_bytes = base64.b64decode(stripped_bytes[4:])
            if len(key_bytes) != 32:
                raise DelegatedActorError("invalid_key", "raw Ed25519 private key must be exactly 32 bytes")
            ed_key = Ed25519PrivateKey.from_private_bytes(key_bytes)
        return DelegatedActorSigner(
            algorithm="EdDSA",
            ed25519_private_key=ed_key,
            issuer=issuer,
            key_id=key_id,
        )

    # HS256 secret file: supports `hex:<hex>`, `b64:<base64>`, or raw >=32-byte key material.
    hmac_bytes = stripped_bytes
    if stripped_bytes.startswith(b"hex:"):
        try:
            hmac_bytes = bytes.fromhex(stripped_bytes[4:].decode("ascii"))
        except ValueError as exc:
            raise DelegatedActorError("invalid_key", "invalid hex: HS256 key file") from exc
    elif stripped_bytes.startswith(b"b64:"):
        try:
            hmac_bytes = base64.b64decode(stripped_bytes[4:], validate=True)
        except Exception as exc:  # noqa: BLE001
            raise DelegatedActorError("invalid_key", "invalid b64: HS256 key file") from exc
    return DelegatedActorSigner(
        algorithm="HS256",
        hmac_key=hmac_bytes,
        issuer=issuer,
        key_id=key_id,
    )


def mint_delegated_actor(
    *,
    hmac_key: bytes,
    stream: str,
    sub_hash: str,
    session_id: str,
    trust_domain: str,
    ttl_seconds: int = DEFAULT_ASSERTION_TTL_SECONDS,
    issuer: str = DEFAULT_ISSUER,
    now: float | None = None,
) -> str:
    """Convenience helper minting an HS256 `X-Nexus-Delegated-Actor` assertion."""
    return DelegatedActorSigner(algorithm="HS256", hmac_key=hmac_key, issuer=issuer).mint(
        stream=stream,
        sub_hash=sub_hash,
        session_id=session_id,
        trust_domain=trust_domain,
        ttl_seconds=ttl_seconds,
        now=now,
    )


def verify_delegated_actor(
    token: str,
    *,
    hmac_key: bytes,
    expected_stream: str | None = None,
    expected_sub_hash: str | None = None,
    expected_session_id: str | None = None,
    expected_trust_domain: str | None = None,
    expected_issuer: str = DEFAULT_ISSUER,
    max_clock_skew_seconds: int = 0,
    now: float | None = None,
) -> DelegatedActorClaims:
    """Convenience helper verifying an HS256 `X-Nexus-Delegated-Actor` assertion fail-closed."""
    verifier = DelegatedActorVerifier(
        algorithm="HS256",
        hmac_key=hmac_key,
        expected_issuer=expected_issuer,
        expected_trust_domain=expected_trust_domain,
        expected_stream=expected_stream,
        max_clock_skew_seconds=max_clock_skew_seconds,
    )
    return verifier.verify(
        token,
        expected_stream=expected_stream,
        expected_sub_hash=expected_sub_hash,
        expected_session_id=expected_session_id,
        expected_trust_domain=expected_trust_domain,
        now=now,
    )
