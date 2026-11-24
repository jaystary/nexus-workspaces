# Feature: WS10a, WS8a
"""Ephemeral Ed25519 SPIFFE X.509-SVID PKI, OIDC JWT signing, canonical JSON, and receipt verification."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
from typing import Any, Mapping, Sequence


def base64url_encode(data: bytes) -> str:
    """Encodes raw bytes using RFC 4648 base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def canonical_json_bytes(value: Any) -> bytes:
    """Serializes JSON deterministically matching nexus_v2 canonical JSON for ASCII keys and ints."""
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, bool):
            return b"true" if value else b"false"
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, float):
        raise ValueError("canonical JSON forbids floating-point numbers")
    if isinstance(value, (list, tuple)):
        parts = [canonical_json_bytes(item) for item in value]
        return b"[" + b",".join(parts) + b"]"
    if isinstance(value, Mapping):
        items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        encoded: list[bytes] = []
        for k, v in items:
            if not isinstance(k, str):
                raise ValueError(f"canonical JSON object keys must be strings, got {type(k).__name__}")
            key_bytes = json.dumps(k, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            encoded.append(key_bytes + b":" + canonical_json_bytes(v))
        return b"{" + b",".join(encoded) + b"}"
    raise ValueError(f"unsupported value for canonical JSON: {type(value).__name__}")


def canonical_sha256_ref(value: Any) -> str:
    """Computes `sha256:<64-lower-hex>` over the canonical JSON encoding of `value`."""
    digest = hashlib.sha256(canonical_json_bytes(value)).hexdigest()
    return f"sha256:{digest}"


def canonical_gate_request_key(request_body: Mapping[str, Any], caller: str) -> str:
    """Computes the exact `nexus_v2` `kernel-shell::gate::key_of` key (`sha256:<64-lower-hex>`)."""
    obj = {
        "body": request_body["body"],
        "caller": caller,
        "evidence": request_body.get("evidence", {}),
        "factory": request_body["factory"],
        "kind": request_body["kind"],
        "objects": list(request_body["objects"]),
        "stream": request_body["stream"],
        "task": request_body["task"],
        "time": int(request_body["time"]),
    }
    return canonical_sha256_ref(obj)


def compute_webhook_hmac_header(secret: bytes, body: bytes) -> str:
    """Computes the `sha256=<64-lower-hex>` HMAC-SHA256 webhook signature header."""
    tag = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return f"sha256={tag}"


def verify_ed25519_digest_signature(public_hex: str, digest_ref: str, sig_hex: str) -> bool:
    """Verifies an Ed25519 signature (`128-hex`) over the raw 32 bytes of `sha256:<64-hex>`."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not digest_ref.startswith("sha256:"):
        return False
    try:
        digest_bytes = bytes.fromhex(digest_ref[len("sha256:") :])
        pub_bytes = bytes.fromhex(public_hex)
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(digest_bytes) != 32 or len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    try:
        pub.verify(sig_bytes, digest_bytes)
        return True
    except InvalidSignature:
        return False


def verify_c2sp_checkpoint_note(note: str, expected_origin: str, public_hex: str) -> tuple[bool, str]:
    """Cryptographically verifies a C2SP signed checkpoint note against `expected_origin` and Ed25519 key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if "\n\n" not in note:
        return False, "missing blank-line separator between note body and signature"
    body_no_nl, sig_section = note.split("\n\n", 1)
    body_bytes = (body_no_nl + "\n").encode("utf-8")
    body_lines = body_no_nl.splitlines()
    if len(body_lines) != 4:
        return False, f"expected 4 checkpoint body lines, got {len(body_lines)}"
    origin, size_str, root_b64, ts_str = body_lines
    if origin != expected_origin:
        return False, f"origin mismatch: expected {expected_origin!r}, got {origin!r}"
    if not size_str.isdigit() or int(size_str) < 1:
        return False, f"invalid checkpoint tree size: {size_str!r}"
    if not ts_str.isdigit():
        return False, f"invalid checkpoint timestamp: {ts_str!r}"
    try:
        root_bytes = base64.b64decode(root_b64, validate=True)
    except Exception:  # noqa: BLE001
        return False, "invalid base64 root hash"
    if len(root_bytes) != 32:
        return False, f"root hash must be 32 bytes, got {len(root_bytes)}"

    sig_lines = [ln for ln in sig_section.splitlines() if ln.strip()]
    if not sig_lines:
        return False, "missing signature line"
    prefix = f"\u2014 {expected_origin} "
    if not sig_lines[0].startswith(prefix):
        return False, f"signature line missing C2SP prefix for {expected_origin!r}"
    try:
        raw_sig = base64.b64decode(sig_lines[0][len(prefix) :], validate=True)
        pub_bytes = bytes.fromhex(public_hex)
    except Exception:  # noqa: BLE001
        return False, "invalid base64 signature or non-hex public key"
    if len(raw_sig) != 68 or len(pub_bytes) != 32:
        return False, f"unexpected key_hash+sig length ({len(raw_sig)}) or public key length ({len(pub_bytes)})"
    key_hash, sig_bytes = raw_sig[:4], raw_sig[4:]
    expected_key_hash = hashlib.sha256(expected_origin.encode("utf-8") + b"\n\x01" + pub_bytes).digest()[:4]
    if key_hash != expected_key_hash:
        return False, f"key hash mismatch: expected {expected_key_hash.hex()}, got {key_hash.hex()}"
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, body_bytes)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    return True, f"origin={origin} size={size_str} key_hash={key_hash.hex()}"


def extract_x509_uri_sans(cert_der: bytes) -> tuple[str, ...]:
    """Extracts URI SAN entries from a DER-encoded X.509 certificate."""
    from cryptography import x509

    cert = x509.load_der_x509_certificate(cert_der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    return tuple(san.get_values_for_type(x509.UniformResourceIdentifier))


def _serialize_key_pem(private_key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _serialize_cert_pem(cert: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.PEM)


@dataclass
class EphemeralE2ePki:
    """Throwaway Ed25519 SPIFFE CA, X.509-SVIDs, Forgejo TLS cert, and OIDC JWT signer."""

    work_dir: Path
    trust_domain: str
    ca_cert_path: Path
    kernel_svid_id: str
    kernel_cert_path: Path
    kernel_key_path: Path
    controller_svid_id: str
    controller_cert_path: Path
    controller_key_path: Path
    stream_svid_id: str
    stream_cert_path: Path
    stream_key_path: Path
    unauth_svid_id: str
    unauth_cert_path: Path
    unauth_key_path: Path
    gateway_svid_id: str
    gateway_cert_path: Path
    gateway_key_path: Path
    forge_cert_path: Path
    forge_key_path: Path
    oidc_issuer: str
    oidc_audience: str
    oidc_kid: str
    edge_keys_doc: dict[str, Any]
    _oidc_private_key: Any

    @classmethod
    def generate(
        cls,
        work_dir: Path,
        *,
        trust_domain: str,
        stream_name: str,
        oidc_issuer: str,
        oidc_audience: str,
    ) -> EphemeralE2ePki:
        """Generates a fresh ephemeral Ed25519 PKI inside `work_dir` (never persisted to repo)."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        pki_dir = work_dir / "pki"
        pki_dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        not_before = now - timedelta(minutes=5)
        not_after = now + timedelta(days=7)

        ca_key = Ed25519PrivateKey.generate()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{trust_domain}-e2e-ca")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(1)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, None)
        )
        ca_cert_path = pki_dir / "spiffe-bundle.pem"
        ca_cert_path.write_bytes(_serialize_cert_pem(ca_cert))

        def _issue_svid(serial: int, slug: str, spiffe_id: str, *, is_server: bool) -> tuple[Path, Path]:
            leaf_key = Ed25519PrivateKey.generate()
            # Real SPIRE X.509-SVIDs carry both serverAuth and clientAuth; kernel-node verifies
            # `workloads.certificate` as server and `svid/svid.pem` as client (N55a).
            ekus = (
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                if is_server
                else [ExtendedKeyUsageOID.CLIENT_AUTH]
            )
            cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, slug)]))
                .issuer_name(ca_name)
                .public_key(leaf_key.public_key())
                .serial_number(serial)
                .not_valid_before(not_before)
                .not_valid_after(not_after)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(x509.ExtendedKeyUsage(ekus), critical=False)
                .add_extension(
                    x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
                    critical=False,
                )
                .sign(ca_key, None)
            )
            c_path = pki_dir / f"{slug}.pem"
            k_path = pki_dir / f"{slug}.key"
            c_path.write_bytes(_serialize_cert_pem(cert))
            k_path.write_bytes(_serialize_key_pem(leaf_key))
            k_path.chmod(0o600)
            return c_path, k_path

        kernel_svid_id = f"spiffe://{trust_domain}/kernel/node"
        controller_svid_id = f"spiffe://{trust_domain}/controller/workspace"
        stream_svid_id = f"spiffe://{trust_domain}/stream/{stream_name}"
        unauth_svid_id = f"spiffe://{trust_domain}/stream/other"
        gateway_svid_id = f"spiffe://{trust_domain}/core/gateway"

        kernel_cert, kernel_key = _issue_svid(2, "kernel-svid", kernel_svid_id, is_server=True)
        ctrl_cert, ctrl_key = _issue_svid(3, "controller-svid", controller_svid_id, is_server=False)
        stream_cert, stream_key = _issue_svid(4, "stream-svid", stream_svid_id, is_server=False)
        unauth_cert, unauth_key = _issue_svid(5, "unauth-svid", unauth_svid_id, is_server=False)
        gw_cert, gw_key = _issue_svid(6, "gateway-svid", gateway_svid_id, is_server=False)

        # HTTPS server cert for local mock Forgejo serving both `forge.test` (kernel-node #140)
        # and `127.0.0.1` / `localhost` (workspace-controller WS8a).
        forge_key = Ed25519PrivateKey.generate()
        forge_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "forge.test")]))
            .issuer_name(ca_name)
            .public_key(forge_key.public_key())
            .serial_number(7)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("forge.test"),
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(ca_key, None)
        )
        forge_cert_path = pki_dir / "forge-server.pem"
        forge_key_path = pki_dir / "forge-server.key"
        forge_cert_path.write_bytes(_serialize_cert_pem(forge_cert))
        forge_key_path.write_bytes(_serialize_key_pem(forge_key))
        forge_key_path.chmod(0o600)

        oidc_key = Ed25519PrivateKey.generate()
        oidc_pub_raw = oidc_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        oidc_kid = "e2e-oidc-ed25519-1"
        edge_keys_doc = {
            "keys": [
                {
                    "alg": "EdDSA",
                    "crv": "Ed25519",
                    "kid": oidc_kid,
                    "kty": "OKP",
                    "use": "sig",
                    "x": base64url_encode(oidc_pub_raw),
                }
            ]
        }

        return cls(
            work_dir=pki_dir,
            trust_domain=trust_domain,
            ca_cert_path=ca_cert_path,
            kernel_svid_id=kernel_svid_id,
            kernel_cert_path=kernel_cert,
            kernel_key_path=kernel_key,
            controller_svid_id=controller_svid_id,
            controller_cert_path=ctrl_cert,
            controller_key_path=ctrl_key,
            stream_svid_id=stream_svid_id,
            stream_cert_path=stream_cert,
            stream_key_path=stream_key,
            unauth_svid_id=unauth_svid_id,
            unauth_cert_path=unauth_cert,
            unauth_key_path=unauth_key,
            gateway_svid_id=gateway_svid_id,
            gateway_cert_path=gw_cert,
            gateway_key_path=gw_key,
            forge_cert_path=forge_cert_path,
            forge_key_path=forge_key_path,
            oidc_issuer=oidc_issuer,
            oidc_audience=oidc_audience,
            oidc_kid=oidc_kid,
            edge_keys_doc=edge_keys_doc,
            _oidc_private_key=oidc_key,
        )

    def sign_oidc_jwt(
        self,
        *,
        sub: str,
        roles: Sequence[str] = (),
        human: bool = True,
        audience: str | None = None,
        issuer: str | None = None,
        lifetime_secs: int = 600,
    ) -> str:
        """Issues a short-lived EdDSA JWT signed by the ephemeral OIDC key."""
        now_secs = int(datetime.now(timezone.utc).timestamp())
        header = {"alg": "EdDSA", "kid": self.oidc_kid, "typ": "JWT"}
        claims = {
            "iss": issuer or self.oidc_issuer,
            "aud": audience or self.oidc_audience,
            "sub": sub,
            "iat": now_secs - 5,
            "nbf": now_secs - 5,
            "exp": now_secs + lifetime_secs,
            "roles": list(roles),
            "human": human,
        }
        h_b64 = base64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        c_b64 = base64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{h_b64}.{c_b64}".encode("ascii")
        sig = self._oidc_private_key.sign(signing_input)
        return f"{h_b64}.{c_b64}.{base64url_encode(sig)}"
