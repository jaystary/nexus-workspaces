//! Strict public JWKS validation and virtual API server `/openid/v1/jwks` fetcher (`SPEC.md` §§4.4, 5.6, 5.7, `U4`).
//!
//! Feature: WS6
//!
//! Reads ONLY each Stream's exported `vc-<name>-access` kubeconfig Secret (never any private
//! signing-key Secret), connects to the virtual API server over verified TLS, enforces a hard
//! streaming body cap of 1 MiB, and refuses any JWK carrying private or symmetric key fields
//! (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`, `oth`, `kty: "oct"`) before anything leaves the fetcher.

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use futures_util::io::AsyncReadExt as _;
use k8s_openapi::api::core::v1::Secret;
use kube::Api;
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};
use workspace_model::domain::StreamName;

use crate::identity::IdentityError;

/// Standard Kubernetes OIDC discovery public key set path (`SPEC.md` §5.7, `U4`).
pub const OPENID_JWKS_PATH: &str = "/openid/v1/jwks";

/// Hard upper bound on `/openid/v1/jwks` HTTP response body size (`1 MiB`).
pub const MAX_JWKS_BODY_BYTES: usize = 1_048_576;

/// Hard upper bound on the number of keys accepted in a single Stream JWKS.
pub const MAX_JWKS_KEYS: usize = 64;

/// Maximum JSON nesting depth permitted while parsing `/openid/v1/jwks`.
const MAX_JWKS_JSON_DEPTH: usize = 8;

/// Maximum length of a JWK `kid` (`schemas/contracts/identity.schema.json`).
const MAX_JWK_KID_LEN: usize = 128;

/// Default per-call timeout for virtual cluster `/openid/v1/jwks` fetches.
pub const DEFAULT_VIRTUAL_JWKS_TIMEOUT: Duration = Duration::from_secs(10);

/// Key inside vCluster's exported `vc-<name>-access` Secret carrying the kubeconfig YAML (`U6`).
pub const VCLUSTER_ACCESS_SECRET_CONFIG_KEY: &str = "config";

/// JWK property names carrying private or symmetric cryptographic key material (RFC 7518; Invariant 3).
pub const FORBIDDEN_PRIVATE_JWK_FIELDS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/// Optional public X.509 certificate metadata allowed on a normalized public JWK
/// (`schemas/contracts/identity.schema.json` `$defs.publicJwk`).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct X509PublicMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<String>,
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
}

/// Public cryptographic key parameters for a supported asymmetric JWK (`RSA`, `EC`, or `OKP`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum JwkKeyMaterial {
    Rsa {
        alg: String,
        n: String,
        e: String,
    },
    Ec {
        alg: String,
        crv: String,
        x: String,
        y: String,
    },
    Okp {
        alg: String,
        crv: String,
        x: String,
    },
}

impl JwkKeyMaterial {
    /// Returns the JWK `kty` discriminator string.
    #[must_use]
    pub const fn kty(&self) -> &'static str {
        match self {
            Self::Rsa { .. } => "RSA",
            Self::Ec { .. } => "EC",
            Self::Okp { .. } => "OKP",
        }
    }

    /// Returns the JWK `alg` string.
    #[must_use]
    pub fn alg(&self) -> &str {
        match self {
            Self::Rsa { alg, .. } | Self::Ec { alg, .. } | Self::Okp { alg, .. } => alg.as_str(),
        }
    }
}

/// Validated, strictly public JSON Web Key (`schemas/contracts/identity.schema.json` `$defs.publicJwk`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicJwk {
    pub kid: String,
    pub key_use: String,
    pub material: JwkKeyMaterial,
    pub x509: X509PublicMetadata,
}

impl PublicJwk {
    /// Returns the JWK `kty` discriminator (`RSA`, `EC`, or `OKP`).
    #[must_use]
    pub const fn kty(&self) -> &'static str {
        self.material.kty()
    }

    /// Returns the JWK `alg` string.
    #[must_use]
    pub fn alg(&self) -> &str {
        self.material.alg()
    }

    fn to_canonical_value(&self) -> serde_json::Map<String, serde_json::Value> {
        // BTreeMap guarantees deterministic key ordering in canonical JSON output.
        let mut ordered = BTreeMap::<&'static str, serde_json::Value>::new();
        ordered.insert("kty", serde_json::Value::String(self.kty().to_owned()));
        ordered.insert("kid", serde_json::Value::String(self.kid.clone()));
        ordered.insert("use", serde_json::Value::String(self.key_use.clone()));
        match &self.material {
            JwkKeyMaterial::Rsa { alg, n, e } => {
                ordered.insert("alg", serde_json::Value::String(alg.clone()));
                ordered.insert("n", serde_json::Value::String(n.clone()));
                ordered.insert("e", serde_json::Value::String(e.clone()));
            }
            JwkKeyMaterial::Ec { alg, crv, x, y } => {
                ordered.insert("alg", serde_json::Value::String(alg.clone()));
                ordered.insert("crv", serde_json::Value::String(crv.clone()));
                ordered.insert("x", serde_json::Value::String(x.clone()));
                ordered.insert("y", serde_json::Value::String(y.clone()));
            }
            JwkKeyMaterial::Okp { alg, crv, x } => {
                ordered.insert("alg", serde_json::Value::String(alg.clone()));
                ordered.insert("crv", serde_json::Value::String(crv.clone()));
                ordered.insert("x", serde_json::Value::String(x.clone()));
            }
        }
        if let Some(ref x5c) = self.x509.x5c {
            ordered.insert(
                "x5c",
                serde_json::Value::Array(
                    x5c.iter()
                        .map(|item| serde_json::Value::String(item.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(ref x5t) = self.x509.x5t {
            ordered.insert("x5t", serde_json::Value::String(x5t.clone()));
        }
        if let Some(ref x5t_s256) = self.x509.x5t_s256 {
            ordered.insert("x5t#S256", serde_json::Value::String(x5t_s256.clone()));
        }

        let mut map = serde_json::Map::with_capacity(ordered.len());
        for (k, v) in ordered {
            map.insert(k.to_owned(), v);
        }
        map
    }
}

/// Validated, canonically sorted public JSON Web Key Set (`schemas/contracts/identity.schema.json`).
///
/// Equality is order-independent with respect to the raw `/openid/v1/jwks` array order because
/// keys are canonically sorted on construction, preventing spurious key-set writes during periodic
/// resyncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicJwks {
    keys: Vec<PublicJwk>,
}

impl PublicJwks {
    /// Parses raw JSON bytes from `/openid/v1/jwks` (or a stored JWKS string) and enforces every
    /// rule of `schemas/contracts/identity.schema.json` `$defs.publicJwks` plus Invariant 3.
    pub fn parse_and_validate(raw: &[u8]) -> Result<Self, IdentityError> {
        if raw.is_empty() {
            return Err(IdentityError::InvalidJwks {
                reason: "JWKS payload must not be empty",
            });
        }
        if raw.len() > MAX_JWKS_BODY_BYTES {
            return Err(IdentityError::ResponseTooLarge {
                limit_bytes: MAX_JWKS_BODY_BYTES,
            });
        }

        let parsed = parse_strict_json_no_duplicates(raw)?;
        let StrictJson::Object(root_map) = parsed else {
            return Err(IdentityError::InvalidJwks {
                reason: "JWKS root must be a JSON object",
            });
        };

        // `additionalProperties: false` on `publicJwks`.
        for key in root_map.keys() {
            if key != "keys" {
                return Err(IdentityError::InvalidJwks {
                    reason: "JWKS root object must contain only the `keys` property",
                });
            }
        }

        let Some(StrictJson::Array(raw_keys)) = root_map.get("keys") else {
            return Err(IdentityError::InvalidJwks {
                reason: "JWKS root object must contain a `keys` array",
            });
        };

        if raw_keys.is_empty() {
            return Err(IdentityError::InvalidJwks {
                reason: "JWKS `keys` array must contain at least one public key",
            });
        }
        if raw_keys.len() > MAX_JWKS_KEYS {
            return Err(IdentityError::InvalidJwks {
                reason: "JWKS `keys` array exceeds maximum supported key count (64)",
            });
        }

        let mut seen_kids = BTreeSet::new();
        let mut keys = Vec::with_capacity(raw_keys.len());

        for item in raw_keys {
            let StrictJson::Object(jwk_map) = item else {
                return Err(IdentityError::InvalidJwks {
                    reason: "each entry in JWKS `keys` must be a JSON object",
                });
            };
            let jwk = validate_single_jwk(jwk_map)?;
            if !seen_kids.insert(jwk.kid.clone()) {
                return Err(IdentityError::InvalidJwks {
                    reason: "JWKS contains duplicate `kid` entries",
                });
            }
            keys.push(jwk);
        }

        // Canonical sort so equality and serialized output are deterministic and order-independent.
        keys.sort_by(|a, b| {
            a.kid
                .cmp(&b.kid)
                .then_with(|| a.kty().cmp(b.kty()))
                .then_with(|| a.alg().cmp(b.alg()))
        });

        Ok(Self { keys })
    }

    /// Returns the canonically sorted public keys.
    #[must_use]
    pub fn keys(&self) -> &[PublicJwk] {
        &self.keys
    }

    /// Serializes the validated public JWKS into canonical compact JSON (`{"keys":[...]}`).
    pub fn to_canonical_json(&self) -> Result<String, IdentityError> {
        let mut root = serde_json::Map::with_capacity(1);
        let values = self
            .keys
            .iter()
            .map(|jwk| serde_json::Value::Object(jwk.to_canonical_value()))
            .collect();
        root.insert("keys".to_owned(), serde_json::Value::Array(values));
        serde_json::to_string(&serde_json::Value::Object(root)).map_err(|_| {
            IdentityError::SerializationFailed {
                context: "canonical public JWKS serialization",
            }
        })
    }
}

fn validate_single_jwk(map: &BTreeMap<String, StrictJson>) -> Result<PublicJwk, IdentityError> {
    // Invariant 3 FIRST: refuse any private or symmetric key field before inspecting anything else.
    for forbidden in FORBIDDEN_PRIVATE_JWK_FIELDS {
        if map.contains_key(forbidden) {
            return Err(IdentityError::PrivateKeyMaterialRejected {
                field: forbidden.to_owned(),
            });
        }
    }

    let kty = require_string(map, "kty", "JWK missing string `kty`")?;
    if kty == "oct" {
        return Err(IdentityError::PrivateKeyMaterialRejected {
            field: "kty=oct".to_owned(),
        });
    }

    let kid = require_string(map, "kid", "JWK missing string `kid`")?;
    if kid.is_empty()
        || kid.len() > MAX_JWK_KID_LEN
        || !kid
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(IdentityError::InvalidJwks {
            reason: "JWK `kid` must be 1..=128 printable non-whitespace ASCII characters",
        });
    }

    let key_use = require_string(map, "use", "JWK missing string `use`")?;
    if key_use != "sig" {
        return Err(IdentityError::InvalidJwks {
            reason: "JWK `use` must be `sig`",
        });
    }

    let alg = require_string(map, "alg", "JWK missing string `alg`")?;
    let x509 = parse_x509_metadata(map)?;

    let (material, allowed_keys): (JwkKeyMaterial, &[&str]) = match kty {
        "RSA" => {
            if !matches!(
                alg,
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512"
            ) {
                return Err(IdentityError::InvalidJwks {
                    reason: "RSA JWK `alg` must be one of RS256, RS384, RS512, PS256, PS384, PS512",
                });
            }
            let n = require_base64url(map, "n", "RSA JWK `n` must be valid base64url")?;
            let e = require_base64url(map, "e", "RSA JWK `e` must be valid base64url")?;
            (
                JwkKeyMaterial::Rsa {
                    alg: alg.to_owned(),
                    n,
                    e,
                },
                &[
                    "kty", "kid", "use", "alg", "n", "e", "x5c", "x5t", "x5t#S256",
                ],
            )
        }
        "EC" => {
            let crv = require_string(map, "crv", "EC JWK missing string `crv`")?;
            let valid_pair = matches!(
                (crv, alg),
                ("P-256", "ES256") | ("P-384", "ES384") | ("P-521", "ES512")
            );
            if !valid_pair {
                return Err(IdentityError::InvalidJwks {
                    reason: "EC JWK `(crv, alg)` must be a valid RFC 7518 pair (P-256/ES256, P-384/ES384, P-521/ES512)",
                });
            }
            let x = require_base64url(map, "x", "EC JWK `x` must be valid base64url")?;
            let y = require_base64url(map, "y", "EC JWK `y` must be valid base64url")?;
            (
                JwkKeyMaterial::Ec {
                    alg: alg.to_owned(),
                    crv: crv.to_owned(),
                    x,
                    y,
                },
                &[
                    "kty", "kid", "use", "alg", "crv", "x", "y", "x5c", "x5t", "x5t#S256",
                ],
            )
        }
        "OKP" => {
            if alg != "EdDSA" {
                return Err(IdentityError::InvalidJwks {
                    reason: "OKP JWK `alg` must be `EdDSA`",
                });
            }
            let crv = require_string(map, "crv", "OKP JWK missing string `crv`")?;
            if !matches!(crv, "Ed25519" | "Ed448") {
                return Err(IdentityError::InvalidJwks {
                    reason: "OKP JWK `crv` must be `Ed25519` or `Ed448`",
                });
            }
            let x = require_base64url(map, "x", "OKP JWK `x` must be valid base64url")?;
            (
                JwkKeyMaterial::Okp {
                    alg: alg.to_owned(),
                    crv: crv.to_owned(),
                    x,
                },
                &[
                    "kty", "kid", "use", "alg", "crv", "x", "x5c", "x5t", "x5t#S256",
                ],
            )
        }
        _ => {
            return Err(IdentityError::InvalidJwks {
                reason: "JWK `kty` must be `RSA`, `EC`, or `OKP`",
            });
        }
    };

    // Strict allow-list (`additionalProperties: false` in `identity.schema.json`).
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(IdentityError::InvalidJwks {
                reason: "JWK contains an unrecognized or disallowed property",
            });
        }
    }

    Ok(PublicJwk {
        kid: kid.to_owned(),
        key_use: key_use.to_owned(),
        material,
        x509,
    })
}

fn require_string<'a>(
    map: &'a BTreeMap<String, StrictJson>,
    key: &str,
    reason: &'static str,
) -> Result<&'a str, IdentityError> {
    match map.get(key) {
        Some(StrictJson::String(s)) => Ok(s.as_str()),
        _ => Err(IdentityError::InvalidJwks { reason }),
    }
}

fn require_base64url(
    map: &BTreeMap<String, StrictJson>,
    key: &str,
    reason: &'static str,
) -> Result<String, IdentityError> {
    let val = require_string(map, key, reason)?;
    if !is_valid_base64url(val) {
        return Err(IdentityError::InvalidJwks { reason });
    }
    Ok(val.to_owned())
}

fn parse_x509_metadata(
    map: &BTreeMap<String, StrictJson>,
) -> Result<X509PublicMetadata, IdentityError> {
    let x5c = match map.get("x5c") {
        None => None,
        Some(StrictJson::Array(items)) if !items.is_empty() => {
            let mut certs = Vec::with_capacity(items.len());
            for item in items {
                let StrictJson::String(cert) = item else {
                    return Err(IdentityError::InvalidJwks {
                        reason: "JWK `x5c` entries must be standard-base64 strings",
                    });
                };
                if !is_valid_base64_std(cert) {
                    return Err(IdentityError::InvalidJwks {
                        reason: "JWK `x5c` entries must be valid standard-base64 strings",
                    });
                }
                certs.push(cert.clone());
            }
            Some(certs)
        }
        Some(_) => {
            return Err(IdentityError::InvalidJwks {
                reason: "JWK `x5c` must be a non-empty array of base64 certificate strings",
            });
        }
    };

    let x5t = match map.get("x5t") {
        None => None,
        Some(StrictJson::String(s)) if is_valid_base64url(s) => Some(s.clone()),
        Some(_) => {
            return Err(IdentityError::InvalidJwks {
                reason: "JWK `x5t` must be a valid base64url string",
            });
        }
    };

    let x5t_s256 = match map.get("x5t#S256") {
        None => None,
        Some(StrictJson::String(s)) if is_valid_base64url(s) => Some(s.clone()),
        Some(_) => {
            return Err(IdentityError::InvalidJwks {
                reason: "JWK `x5t#S256` must be a valid base64url string",
            });
        }
    };

    Ok(X509PublicMetadata { x5c, x5t, x5t_s256 })
}

pub(crate) fn is_valid_base64url(input: &str) -> bool {
    !input.is_empty()
        && input.len() % 4 != 1
        && input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_base64_std(input: &str) -> bool {
    if input.len() < 4 || !input.len().is_multiple_of(4) {
        return false;
    }
    let bytes = input.as_bytes();
    let pad_count = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad_count > 2 {
        return false;
    }
    let data_len = bytes.len() - pad_count;
    bytes[..data_len]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

/// Minimal strict JSON AST whose deserializer rejects duplicate object keys and excessive nesting.
#[derive(Debug, Clone)]
enum StrictJson {
    Null,
    Bool,
    Number,
    String(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

struct StrictJsonSeed {
    depth: usize,
}

impl<'de> de::DeserializeSeed<'de> for StrictJsonSeed {
    type Value = StrictJson;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_JWKS_JSON_DEPTH {
            return Err(de::Error::custom("JSON nesting depth limit exceeded"));
        }
        deserializer.deserialize_any(StrictJsonVisitor { depth: self.depth })
    }
}

struct StrictJsonVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valid JSON value without duplicate object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJson::Null)
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(StrictJson::Bool)
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(StrictJson::Number)
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(StrictJson::Number)
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(StrictJson::Number)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(StrictJson::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(StrictJson::String(v))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed {
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(StrictJson::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let val = map.next_value_seed(StrictJsonSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(StrictJson::Object(out))
    }
}

fn parse_strict_json_no_duplicates(raw: &[u8]) -> Result<StrictJson, IdentityError> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    let value =
        de::DeserializeSeed::deserialize(StrictJsonSeed { depth: 0 }, &mut de).map_err(|_| {
            IdentityError::InvalidJwks {
                reason: "malformed JSON or duplicate object keys in JWKS payload",
            }
        })?;
    de.end().map_err(|_| IdentityError::InvalidJwks {
        reason: "trailing non-JSON bytes after JWKS document",
    })?;
    Ok(value)
}

/// TLS and server-endpoint policy enforced when building a virtual cluster HTTP client from
/// `vc-<name>-access` kubeconfig.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualClusterTlsPolicy {
    /// Require an explicit root CA certificate in the exported kubeconfig (default `true`).
    pub require_custom_ca: bool,
    /// When `Some(stream)`, require the kubeconfig `server` host to match
    /// `vc-<stream>.stream-<stream>.svc` (or `.cluster.local`) on port 443 to prevent SSRF.
    pub expected_in_cluster_stream: Option<StreamName>,
    /// Bounded request timeout for `/openid/v1/jwks`.
    pub timeout: Duration,
}

impl VirtualClusterTlsPolicy {
    /// Strict production policy enforcing custom CA and in-cluster Stream service host.
    #[must_use]
    pub fn strict_in_cluster(stream: StreamName) -> Self {
        Self {
            require_custom_ca: true,
            expected_in_cluster_stream: Some(stream),
            timeout: DEFAULT_VIRTUAL_JWKS_TIMEOUT,
        }
    }

    /// Strict verified-TLS policy without pinning the in-cluster service DNS name (used when
    /// connecting to a live vCluster via local port-forward / tunnel during sandbox verification).
    #[must_use]
    pub fn verified_tls_any_host(timeout: Duration) -> Self {
        Self {
            require_custom_ca: true,
            expected_in_cluster_stream: None,
            timeout,
        }
    }
}

/// Abstraction for fetching an awake Stream's public JWKS from its virtual API server (`U4`).
pub trait VirtualJwksFetcher: Send + Sync {
    /// Fetches and strictly validates `/openid/v1/jwks` for `stream`.
    fn fetch_stream_jwks(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<PublicJwks, IdentityError>> + Send;
}

/// Production [`VirtualJwksFetcher`] reading ONLY `Secret` `vc-<name>-access` in namespace
/// `stream-<name>` and calling `GET /openid/v1/jwks` over verified TLS (`SPEC.md` §§5.6, 5.7).
#[derive(Clone)]
pub struct KubeVirtualJwksFetcher {
    host_client: kube::Client,
    timeout: Duration,
    enforce_in_cluster_host: bool,
}

impl KubeVirtualJwksFetcher {
    /// Creates a production fetcher enforcing strict TLS verification and in-cluster host checks.
    #[must_use]
    pub fn new(host_client: kube::Client) -> Self {
        Self {
            host_client,
            timeout: DEFAULT_VIRTUAL_JWKS_TIMEOUT,
            enforce_in_cluster_host: true,
        }
    }

    /// Overrides the per-request fetch timeout (clamped to >= 100ms).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(100));
        self
    }

    /// Configures whether the kubeconfig `server` host must match `vc-<name>.stream-<name>.svc`.
    /// Production callers should leave this enabled (`true`).
    #[must_use]
    pub const fn with_enforce_in_cluster_host(mut self, enforce: bool) -> Self {
        self.enforce_in_cluster_host = enforce;
        self
    }
}

impl fmt::Debug for KubeVirtualJwksFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeVirtualJwksFetcher")
            .field("timeout", &self.timeout)
            .field("enforce_in_cluster_host", &self.enforce_in_cluster_host)
            .finish()
    }
}

impl VirtualJwksFetcher for KubeVirtualJwksFetcher {
    async fn fetch_stream_jwks(&self, stream: &StreamName) -> Result<PublicJwks, IdentityError> {
        let namespace = stream.namespace();
        let secret_name = format!("{}-access", stream.vcluster_release());
        let secrets: Api<Secret> = Api::namespaced(self.host_client.clone(), &namespace);

        let secret = secrets.get(&secret_name).await.map_err(|err| {
            let status_code = match &err {
                kube::Error::Api(status) => Some(status.code),
                _ => None,
            };
            IdentityError::VirtualAccessSecretUnavailable {
                stream: stream.as_str().to_owned(),
                status_code,
            }
        })?;

        let raw_config = secret
            .data
            .as_ref()
            .and_then(|map| map.get(VCLUSTER_ACCESS_SECRET_CONFIG_KEY))
            .ok_or_else(|| IdentityError::VirtualAccessSecretInvalid {
                stream: stream.as_str().to_owned(),
                reason: "exported access Secret is missing `data.config` kubeconfig entry",
            })?;

        let kubeconfig_yaml = core::str::from_utf8(&raw_config.0).map_err(|_| {
            IdentityError::VirtualAccessSecretInvalid {
                stream: stream.as_str().to_owned(),
                reason: "exported access Secret `data.config` is not valid UTF-8",
            }
        })?;

        let policy = VirtualClusterTlsPolicy {
            require_custom_ca: true,
            expected_in_cluster_stream: self.enforce_in_cluster_host.then(|| stream.clone()),
            timeout: self.timeout,
        };

        fetch_jwks_from_kubeconfig_yaml(stream, kubeconfig_yaml, &policy).await
    }
}

/// Validates a virtual cluster kubeconfig YAML against `policy`, fetches `GET /openid/v1/jwks`
/// over verified TLS with a hard streaming cap of [`MAX_JWKS_BODY_BYTES`] (`1 MiB`), and returns
/// the validated [`PublicJwks`].
pub async fn fetch_jwks_from_kubeconfig_yaml(
    stream: &StreamName,
    kubeconfig_yaml: &str,
    policy: &VirtualClusterTlsPolicy,
) -> Result<PublicJwks, IdentityError> {
    let client = build_verified_vcluster_client(stream, kubeconfig_yaml, policy).await?;
    fetch_jwks_with_client(stream, &client, policy.timeout).await
}

/// Builds a strictly verified-TLS `kube::Client` from a virtual cluster kubeconfig YAML.
///
/// Refuses `insecure-skip-tls-verify: true`, non-`https://` endpoints, missing CA bundles (when
/// `policy.require_custom_ca` is true), and mismatched server hosts (when
/// `policy.expected_in_cluster_stream` is set).
pub(crate) async fn build_verified_vcluster_client(
    stream: &StreamName,
    kubeconfig_yaml: &str,
    policy: &VirtualClusterTlsPolicy,
) -> Result<kube::Client, IdentityError> {
    let kubeconfig = Kubeconfig::from_yaml(kubeconfig_yaml).map_err(|_| {
        IdentityError::VirtualAccessSecretInvalid {
            stream: stream.as_str().to_owned(),
            reason: "failed to parse virtual cluster kubeconfig YAML",
        }
    })?;

    // Fail closed if ANY cluster entry disables TLS verification.
    for named in &kubeconfig.clusters {
        if let Some(cluster) = &named.cluster
            && cluster.insecure_skip_tls_verify == Some(true)
        {
            return Err(IdentityError::InsecureTlsConfig {
                reason: "virtual cluster kubeconfig sets `insecure-skip-tls-verify: true`",
            });
        }
    }

    let mut config =
        kube::Config::from_custom_kubeconfig(kubeconfig, &KubeConfigOptions::default())
            .await
            .map_err(|_| IdentityError::VirtualAccessSecretInvalid {
                stream: stream.as_str().to_owned(),
                reason: "virtual cluster kubeconfig context or credentials are invalid",
            })?;

    if config.accept_invalid_certs {
        return Err(IdentityError::InsecureTlsConfig {
            reason: "virtual cluster client configuration disables TLS certificate verification",
        });
    }

    if config.cluster_url.scheme_str() != Some("https") {
        return Err(IdentityError::InsecureTlsConfig {
            reason: "virtual cluster server URL must use `https://`",
        });
    }

    if policy.require_custom_ca
        && config
            .root_cert
            .as_ref()
            .is_none_or(|certs| certs.is_empty())
    {
        return Err(IdentityError::InsecureTlsConfig {
            reason: "virtual cluster kubeconfig must provide a certificate authority bundle",
        });
    }

    if let Some(ref expected_stream) = policy.expected_in_cluster_stream {
        validate_in_cluster_vcluster_uri(expected_stream, &config.cluster_url)?;
    }

    config.connect_timeout = Some(policy.timeout.min(Duration::from_secs(5)));
    config.read_timeout = Some(policy.timeout);
    config.write_timeout = Some(policy.timeout.min(Duration::from_secs(5)));
    config.reset_reader_on_write = true;
    config.default_retry = false;

    kube::Client::try_from(config).map_err(|_| IdentityError::VirtualAccessSecretInvalid {
        stream: stream.as_str().to_owned(),
        reason: "failed to initialize verified TLS client for virtual cluster",
    })
}

fn validate_in_cluster_vcluster_uri(
    stream: &StreamName,
    uri: &http::Uri,
) -> Result<(), IdentityError> {
    let expected_short = format!("{}.{}.svc", stream.vcluster_release(), stream.namespace());
    let expected_fqdn = format!("{expected_short}.cluster.local");

    let host = uri.host().unwrap_or("");
    if host != expected_short && host != expected_fqdn {
        return Err(IdentityError::InsecureTlsConfig {
            reason: "virtual cluster server URL host does not match expected in-cluster service",
        });
    }
    if let Some(port) = uri.port_u16()
        && port != 443
    {
        return Err(IdentityError::InsecureTlsConfig {
            reason: "virtual cluster server URL port must be 443",
        });
    }
    Ok(())
}

/// Fetches `GET /openid/v1/jwks` from `client` with a hard streaming cap of [`MAX_JWKS_BODY_BYTES`]
/// and strictly validates the returned [`PublicJwks`].
pub(crate) async fn fetch_jwks_with_client(
    stream: &StreamName,
    client: &kube::Client,
    timeout: Duration,
) -> Result<PublicJwks, IdentityError> {
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(OPENID_JWKS_PATH)
        .header(
            http::header::ACCEPT,
            "application/jwk-set+json, application/json;q=0.9",
        )
        .body(Vec::<u8>::new())
        .map_err(|_| IdentityError::VirtualJwksFetchFailed {
            stream: stream.as_str().to_owned(),
            status_code: None,
        })?;

    let bytes = tokio::time::timeout(timeout, async {
        let mut reader = client.request_stream(request).await.map_err(|err| {
            let status_code = match &err {
                kube::Error::Api(status) => Some(status.code),
                _ => None,
            };
            IdentityError::VirtualJwksFetchFailed {
                stream: stream.as_str().to_owned(),
                status_code,
            }
        })?;

        let cap = u64::try_from(MAX_JWKS_BODY_BYTES).unwrap_or(1_048_576);
        let mut buf = Vec::new();
        let mut limited = (&mut reader).take(cap.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|_| IdentityError::VirtualJwksFetchFailed {
                stream: stream.as_str().to_owned(),
                status_code: None,
            })?;

        if buf.len() > MAX_JWKS_BODY_BYTES {
            return Err(IdentityError::ResponseTooLarge {
                limit_bytes: MAX_JWKS_BODY_BYTES,
            });
        }
        Ok(buf)
    })
    .await
    .map_err(|_| IdentityError::VirtualJwksFetchFailed {
        stream: stream.as_str().to_owned(),
        status_code: None,
    })??;

    PublicJwks::parse_and_validate(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RSA_JWKS: &str = r#"{"keys":[{"use":"sig","kty":"RSA","kid":"k1","alg":"RS256","n":"sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHgnK8s","e":"AQAB"}]}"#;

    #[test]
    fn parses_valid_rsa_ec_and_okp_jwks_and_canonicalizes_order() {
        let raw = r#"{
            "keys": [
                {
                    "kty": "OKP",
                    "kid": "z-key",
                    "use": "sig",
                    "alg": "EdDSA",
                    "crv": "Ed25519",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
                },
                {
                    "kty": "EC",
                    "kid": "a-key",
                    "use": "sig",
                    "alg": "ES256",
                    "crv": "P-256",
                    "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                    "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                    "x5t#S256": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                }
            ]
        }"#;
        let reordered = r#"{
            "keys": [
                {
                    "x5t#S256": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                    "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                    "crv": "P-256",
                    "alg": "ES256",
                    "use": "sig",
                    "kid": "a-key",
                    "kty": "EC"
                },
                {
                    "kty": "OKP",
                    "kid": "z-key",
                    "use": "sig",
                    "alg": "EdDSA",
                    "crv": "Ed25519",
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
                }
            ]
        }"#;

        let first = PublicJwks::parse_and_validate(raw.as_bytes()).unwrap();
        let second = PublicJwks::parse_and_validate(reordered.as_bytes()).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.to_canonical_json().unwrap(),
            second.to_canonical_json().unwrap()
        );
        assert_eq!(first.keys()[0].kid, "a-key");
        assert_eq!(first.keys()[1].kid, "z-key");
    }

    #[test]
    fn rejects_every_forbidden_private_key_field_and_symmetric_kty() {
        for field in FORBIDDEN_PRIVATE_JWK_FIELDS {
            let payload = format!(
                r#"{{"keys":[{{"use":"sig","kty":"RSA","kid":"k1","alg":"RS256","n":"AQAB","e":"AQAB","{field}":"planted-private-material-999"}}]}}"#
            );
            let err = PublicJwks::parse_and_validate(payload.as_bytes()).unwrap_err();
            assert_eq!(err.code(), "identity-private-key-rejected");
            assert!(!err.to_string().contains("planted-private-material-999"));
        }

        let oct = r#"{"keys":[{"use":"sig","kty":"oct","kid":"k1","alg":"HS256","k":"c2VjcmV0"}]}"#;
        let err = PublicJwks::parse_and_validate(oct.as_bytes()).unwrap_err();
        assert_eq!(err.code(), "identity-private-key-rejected");
    }

    #[test]
    fn rejects_duplicate_json_keys_extra_fields_empty_keys_and_mismatched_ec_curve() {
        let dup_jwk_key = r#"{"keys":[{"use":"sig","kty":"RSA","kid":"k1","alg":"RS256","n":"AQAB","n":"AQAC","e":"AQAB"}]}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(dup_jwk_key.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );

        let extra_root = r#"{"keys":[{"use":"sig","kty":"RSA","kid":"k1","alg":"RS256","n":"AQAB","e":"AQAB"}],"extra":true}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(extra_root.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );

        let extra_jwk_prop = r#"{"keys":[{"use":"sig","kty":"RSA","kid":"k1","alg":"RS256","n":"AQAB","e":"AQAB","unknown":"x"}]}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(extra_jwk_prop.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );

        let empty = r#"{"keys":[]}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(empty.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );

        let bad_ec_pair = r#"{"keys":[{"kty":"EC","kid":"e1","use":"sig","alg":"ES512","crv":"P-256","x":"AQAB","y":"AQAB"}]}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(bad_ec_pair.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );

        let dup_kid = r#"{"keys":[{"use":"sig","kty":"RSA","kid":"same","alg":"RS256","n":"AQAB","e":"AQAB"},{"use":"sig","kty":"RSA","kid":"same","alg":"RS256","n":"AQAC","e":"AQAB"}]}"#;
        assert_eq!(
            PublicJwks::parse_and_validate(dup_kid.as_bytes())
                .unwrap_err()
                .code(),
            "identity-jwks-invalid"
        );
    }

    #[test]
    fn rejects_oversized_jwks_payload() {
        let mut oversized = vec![b' '; MAX_JWKS_BODY_BYTES + 1];
        oversized[..SAMPLE_RSA_JWKS.len()].copy_from_slice(SAMPLE_RSA_JWKS.as_bytes());
        let err = PublicJwks::parse_and_validate(&oversized).unwrap_err();
        assert_eq!(err.code(), "identity-response-too-large");
    }

    #[tokio::test]
    async fn refuses_insecure_skip_tls_verify_and_http_kubeconfigs() {
        let stream = StreamName::parse("alpha").unwrap();
        let policy = VirtualClusterTlsPolicy::strict_in_cluster(stream.clone());

        let insecure_yaml = r#"
apiVersion: v1
kind: Config
current-context: vc
clusters:
- name: vc
  cluster:
    server: https://vc-alpha.stream-alpha.svc:443
    insecure-skip-tls-verify: true
contexts:
- name: vc
  context:
    cluster: vc
    user: admin
users:
- name: admin
  user:
    token: test-token
"#;
        let err = build_verified_vcluster_client(&stream, insecure_yaml, &policy)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), "identity-insecure-tls-rejected");

        let plaintext_yaml = r#"
apiVersion: v1
kind: Config
current-context: vc
clusters:
- name: vc
  cluster:
    server: http://vc-alpha.stream-alpha.svc:80
contexts:
- name: vc
  context:
    cluster: vc
    user: admin
users:
- name: admin
  user:
    token: test-token
"#;
        let err2 = build_verified_vcluster_client(&stream, plaintext_yaml, &policy)
            .await
            .err()
            .unwrap();
        assert_eq!(err2.code(), "identity-insecure-tls-rejected");
    }
}
