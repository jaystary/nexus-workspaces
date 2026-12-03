//! Pure offline MCP/CLI OAuth 2.1 admission, scope, presenter-binding, and first-party
//! channel-provenance gate evaluator (`SPEC.md` §§5.7, 5.9, `UX-1a`, `W7`).
//!
//! Feature: WS-UX-4
//!
//! Operates strictly on verified JWT claims (after cryptographic signature/issuer/expiry checks by
//! the edge or caller) with zero I/O, zero external crate dependencies, and zero enterprise-specific
//! route or product literals (`W7`).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::identity::groups::{is_valid_canonical_stream_prefix, match_canonical_stream_role};
use crate::identity::keycloak::{
    CHANNEL_FIRST_PARTY, CHANNEL_MCP_CLOUD, CHANNEL_MCP_MANAGED, CHANNEL_MCP_PUBLIC,
    MCP_SCOPE_DRAFT, MCP_SCOPE_READ, MCP_SCOPE_UPLOAD, TRUST_TIER_CLOUD_CONNECTOR,
    TRUST_TIER_MANAGED_MTLS, TRUST_TIER_PUBLIC_LOOPBACK,
};

/// Operation classes gated by optional OAuth 2.1 scopes on the original caller token BEFORE any
/// RFC 8693 exchange (`UX-1a`, `OD-UX-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpOperation {
    /// Read-only MCP/CLI queries (`nexus:mcp:read`).
    Read,
    /// Draft creation/editing (`nexus:mcp:draft`).
    Draft,
    /// Artifact/attachment upload (`nexus:upload`).
    Upload,
}

impl McpOperation {
    /// Returns the exact optional OAuth 2.1 scope required for this operation.
    #[must_use]
    pub const fn required_scope(self) -> &'static str {
        match self {
            Self::Read => MCP_SCOPE_READ,
            Self::Draft => MCP_SCOPE_DRAFT,
            Self::Upload => MCP_SCOPE_UPLOAD,
        }
    }
}

/// Typed HTTP gate refusal produced by MCP and first-party channel policy checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRejection {
    pub status: u16,
    pub error: &'static str,
    pub www_authenticate: Option<String>,
    pub reason: &'static str,
}

/// Normalized JWT claim view consumed by [`check_mcp_admission`], [`check_mcp_operation_scope`],
/// [`check_managed_presenter_binding`], and [`check_first_party_channel_write`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecodedJwtClaims {
    pub aud: Vec<String>,
    pub sub: Option<String>,
    pub azp: Option<String>,
    pub exp: Option<u64>,
    pub scope: BTreeSet<String>,
    pub application_roles: Vec<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub human: Option<bool>,
    pub nexus_channel: Option<String>,
    pub client_trust_tier: Option<String>,
    pub destination_clearance: Option<String>,
    /// `true` whenever a non-null `cnf` claim object is present on the JWT payload.
    pub has_cnf: bool,
    pub cnf_x5t_s256: Option<String>,
}

fn opt_string_claim(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    err: &'static str,
) -> Result<Option<String>, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(err),
    }
}

fn opt_str_array_claim(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    err: &'static str,
) -> Result<Vec<String>, &'static str> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(err);
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(err),
    }
}

impl DecodedJwtClaims {
    /// Decodes the payload segment of a compact JWS (`header.payload.signature`) into a typed
    /// [`DecodedJwtClaims`] view. Callers must verify signature/issuer/expiry separately.
    pub fn from_compact_jwt(jwt: &str) -> Result<Self, &'static str> {
        let mut parts = jwt.split('.');
        let (Some(_hdr), Some(payload_b64), Some(_sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("JWT must contain exactly three dot-separated segments");
        };
        let bytes = decode_base64url_nopad(payload_b64)?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| "JWT payload is not valid JSON")?;
        Self::from_json_value(&value)
    }

    /// Extracts normalized claims from a parsed JSON JWT payload object, failing closed on any
    /// non-null malformed security claim type.
    pub fn from_json_value(value: &Value) -> Result<Self, &'static str> {
        let obj = value
            .as_object()
            .ok_or("JWT payload must be a JSON object")?;
        let aud = match obj.get("aud") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err("JWT `aud` array elements must be strings");
                    };
                    out.push(s.to_owned());
                }
                out
            }
            Some(_) => return Err("JWT `aud` claim must be a string or array of strings"),
        };
        let scope = match obj.get("scope") {
            None | Some(Value::Null) => BTreeSet::new(),
            Some(Value::String(raw)) => raw
                .split_ascii_whitespace()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            Some(_) => return Err("JWT `scope` claim must be a string"),
        };
        let exp = match obj.get("exp") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or("JWT `exp` must be a non-negative integer")?,
            ),
            Some(_) => return Err("JWT `exp` claim must be a non-negative integer"),
        };
        let human = match obj.get("human") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return Err("JWT `human` claim must be a boolean"),
        };
        let (has_cnf, cnf_x5t_s256) = match obj.get("cnf") {
            None | Some(Value::Null) => (false, None),
            Some(Value::Object(c)) => {
                let thumb = match c.get("x5t#S256") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(_) => return Err("JWT `cnf.x5t#S256` claim must be a string"),
                };
                (true, thumb)
            }
            Some(_) => return Err("JWT `cnf` claim must be a JSON object"),
        };
        Ok(Self {
            aud,
            sub: opt_string_claim(obj, "sub", "JWT `sub` claim must be a string")?,
            azp: opt_string_claim(obj, "azp", "JWT `azp` claim must be a string")?,
            exp,
            scope,
            application_roles: opt_str_array_claim(
                obj,
                "applicationRoles",
                "JWT `applicationRoles` claim must be an array of strings",
            )?,
            groups: opt_str_array_claim(
                obj,
                "groups",
                "JWT `groups` claim must be an array of strings",
            )?,
            roles: opt_str_array_claim(
                obj,
                "roles",
                "JWT `roles` claim must be an array of strings",
            )?,
            human,
            nexus_channel: opt_string_claim(
                obj,
                "nexus_channel",
                "JWT `nexus_channel` claim must be a string",
            )?,
            client_trust_tier: opt_string_claim(
                obj,
                "client_trust_tier",
                "JWT `client_trust_tier` claim must be a string",
            )?,
            destination_clearance: opt_string_claim(
                obj,
                "destination_clearance",
                "JWT `destination_clearance` claim must be a string",
            )?,
            has_cnf,
            cnf_x5t_s256,
        })
    }
}

/// Verifies Stream-scoped MCP/CLI admission (`UX-1a`, `SPEC.md` §§5.7, 5.9, `#209`):
/// - `aud` must contain the Stream's exact MCP resource URI (`https://<stream>-mcp.<appDomain>[:<port>]/mcp`),
/// - `human` must be `true`,
/// - `(nexus_channel, client_trust_tier)` must match one of the three declared MCP OAuth tiers:
///   `("mcp-public", "public-loopback")`, `("mcp-managed", "managed-mtls")`, or
///   `("mcp-cloud", "cloud-connector")`,
/// - `groups` and `roles` must be absent/empty on the MCP frontend access token,
/// - `expected_group_prefix` must be a valid canonical 2-segment Stream prefix `/{factory}/{stream}/`,
/// - `applicationRoles` (populated via `oidc-group-membership-mapper` from canonical
///   `/{factory}/{stream}/{role}` Realm Groups) must contain at least one canonical path under
///   `expected_group_prefix` whose leaf `<role>` matches `stream_application_roles` (`403`
///   otherwise; foreign-Stream paths, `/forgejo`, nested paths, and unscoped bare strings are
///   refused).
pub fn check_mcp_admission(
    claims: &DecodedJwtClaims,
    expected_resource_aud: &str,
    expected_group_prefix: &str,
    stream_application_roles: &[String],
) -> Result<(), GateRejection> {
    if !claims.aud.iter().any(|a| a == expected_resource_aud) {
        return Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "token audience does not match Stream MCP resource URI",
        });
    }
    let valid_channel_tier = matches!(
        (
            claims.nexus_channel.as_deref(),
            claims.client_trust_tier.as_deref(),
        ),
        (Some(CHANNEL_MCP_PUBLIC), Some(TRUST_TIER_PUBLIC_LOOPBACK))
            | (Some(CHANNEL_MCP_MANAGED), Some(TRUST_TIER_MANAGED_MTLS))
            | (Some(CHANNEL_MCP_CLOUD), Some(TRUST_TIER_CLOUD_CONNECTOR))
    );
    if claims.human != Some(true) || !valid_channel_tier {
        return Err(GateRejection {
            status: 403,
            error: "access_denied",
            www_authenticate: None,
            reason: "MCP admission requires human:true and a valid MCP (nexus_channel, client_trust_tier) pair",
        });
    }
    if !claims.groups.is_empty() || !claims.roles.is_empty() {
        return Err(GateRejection {
            status: 403,
            error: "access_denied",
            www_authenticate: None,
            reason: "MCP access token must never carry raw groups or realm roles claims",
        });
    }
    let admitted = is_valid_canonical_stream_prefix(expected_group_prefix)
        && !stream_application_roles.is_empty()
        && claims.application_roles.iter().any(|path| {
            match_canonical_stream_role(path, expected_group_prefix).is_some_and(|role| {
                stream_application_roles
                    .iter()
                    .any(|allowed| allowed == role)
            })
        });
    if !admitted {
        return Err(GateRejection {
            status: 403,
            error: "insufficient_role",
            www_authenticate: None,
            reason: "caller holds no declared canonical Stream applicationRoles Realm Group membership",
        });
    }
    Ok(())
}

/// Verifies operation-specific optional scope (`nexus:mcp:read`, `nexus:mcp:draft`, `nexus:upload`)
/// on the original caller token BEFORE any RFC 8693 exchange (`UX-1a`).
pub fn check_mcp_operation_scope(
    claims: &DecodedJwtClaims,
    operation: McpOperation,
) -> Result<(), GateRejection> {
    let required = operation.required_scope();
    if claims.scope.contains(required) {
        Ok(())
    } else {
        Err(GateRejection {
            status: 403,
            error: "insufficient_scope",
            www_authenticate: Some(format!(
                "Bearer error=\"insufficient_scope\", scope=\"{required}\""
            )),
            reason: "original MCP caller token lacks required operation scope",
        })
    }
}

/// Verifies **Phase-2** RFC 8705 §3 presenter binding (`cnf.x5t#S256`) fail-closed:
/// - Phase-1 `stream-<name>-mcp-managed` tokens intentionally omit `cnf`
///   (`tls.client.certificate.bound.access.tokens: "false"`) so `stream-<name>-mcp-kernel` can
///   complete RFC 8693 token exchange in Keycloak `26.8.2` while exact-DN `client-x509` client
///   authentication gates issuance at the token endpoint.
/// - On Phase-2 sender-constrained endpoints (or whenever a token carries `cnf`), this helper:
///   - rejects any token with a missing or unknown `client_trust_tier` (`401`),
///   - whenever a token carries `cnf` (`has_cnf == true`) OR claims the `managed-mtls` tier,
///     requires a non-empty `cnf.x5t#S256` thumbprint matching `presented_cert_x5t_s256` in
///     constant time (`401` otherwise).
pub fn check_managed_presenter_binding(
    claims: &DecodedJwtClaims,
    presented_cert_x5t_s256: Option<&str>,
) -> Result<(), GateRejection> {
    let known_tier = matches!(
        claims.client_trust_tier.as_deref(),
        Some(TRUST_TIER_PUBLIC_LOOPBACK | TRUST_TIER_MANAGED_MTLS | TRUST_TIER_CLOUD_CONNECTOR)
    );
    if !known_tier {
        return Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "token missing or carrying unknown client_trust_tier",
        });
    }
    let requires_cnf =
        claims.has_cnf || claims.client_trust_tier.as_deref() == Some(TRUST_TIER_MANAGED_MTLS);
    if !requires_cnf {
        return Ok(());
    }
    let Some(expected) = claims.cnf_x5t_s256.as_deref().filter(|s| !s.is_empty()) else {
        return Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "sender-constrained token missing RFC 8705 cnf.x5t#S256 thumbprint",
        });
    };
    let Some(presented) = presented_cert_x5t_s256.filter(|s| !s.is_empty()) else {
        return Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "sender-constrained request missing verified client certificate thumbprint",
        });
    };
    if constant_time_eq(expected.as_bytes(), presented.as_bytes()) {
        Ok(())
    } else {
        Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "presented client certificate thumbprint does not match cnf.x5t#S256",
        })
    }
}

/// Enforces universal first-party channel provenance (`nexus_channel == "first-party"`, `W5`,
/// `W7`, `UX-1a`) on caller-classified first-party-only write endpoints (`is_first_party_only`),
/// rejecting exchanged MCP/CLI tokens (`nexus_channel == "mcp"`) or untagged tokens with `403`.
pub fn check_first_party_channel_write<F>(
    claims: &DecodedJwtClaims,
    expected_kernel_aud: &str,
    method: &str,
    path: &str,
    is_first_party_only: F,
) -> Result<(), GateRejection>
where
    F: Fn(&str, &str) -> bool,
{
    if !claims.aud.iter().any(|a| a == expected_kernel_aud) {
        return Err(GateRejection {
            status: 401,
            error: "invalid_token",
            www_authenticate: Some("Bearer error=\"invalid_token\"".to_owned()),
            reason: "token audience does not match core.kernelAudience",
        });
    }
    if claims.human != Some(true) {
        return Err(GateRejection {
            status: 403,
            error: "access_denied",
            www_authenticate: None,
            reason: "protected endpoint requires human:true",
        });
    }
    if is_first_party_only(method, path)
        && claims.nexus_channel.as_deref() != Some(CHANNEL_FIRST_PARTY)
    {
        return Err(GateRejection {
            status: 403,
            error: "first_party_channel_required",
            www_authenticate: None,
            reason: "first-party-only write path rejects non-first-party tokens",
        });
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_base64url_nopad(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err("invalid base64url length");
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut idx = 0;
    while idx < bytes.len() {
        let rem = bytes.len() - idx;
        let v0 = b64url_val(bytes[idx])?;
        let v1 = b64url_val(bytes[idx + 1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if rem >= 3 {
            let v2 = b64url_val(bytes[idx + 2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if rem >= 4 {
                let v3 = b64url_val(bytes[idx + 3])?;
                out.push((v2 << 6) | v3);
                idx += 4;
            } else {
                idx += 3;
            }
        } else {
            idx += 2;
        }
    }
    Ok(out)
}

const fn b64url_val(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("invalid base64url character"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn synthetic_first_party_only(method: &str, path: &str) -> bool {
        if !method.eq_ignore_ascii_case("POST") {
            return false;
        }
        let clean = path.split('?').next().unwrap_or(path).trim_end_matches('/');
        clean == "/v1/confirmations/answer"
            || clean == "/v1/runs/begin"
            || clean
                .strip_prefix("/v1/holds/")
                .and_then(|rest| rest.strip_suffix("/answer"))
                .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    }

    #[test]
    fn mcp_admission_scope_presenter_binding_and_first_party_channel_gate() {
        let resource = "https://alpha-mcp.apps.example.org/mcp";
        let prefix = "/werkhof/alpha/";
        let roles = vec!["admin".to_owned(), "operator".to_owned()];

        // Multi-Stream caller holding both alpha and beta Realm Groups is admitted strictly via alpha's canonical path.
        let admitted = DecodedJwtClaims::from_json_value(&json!({
            "aud": ["stream-alpha-mcp-kernel", resource],
            "sub": "alice",
            "human": true,
            "nexus_channel": "mcp-public",
            "client_trust_tier": "public-loopback",
            "destination_clearance": "normal",
            "scope": "openid nexus:mcp:read",
            "applicationRoles": ["/werkhof/alpha/admin", "/werkhof/beta/admin"],
        }))
        .unwrap();
        assert!(check_mcp_admission(&admitted, resource, prefix, &roles).is_ok());
        assert!(check_mcp_operation_scope(&admitted, McpOperation::Read).is_ok());
        assert!(check_managed_presenter_binding(&admitted, None).is_ok());
        let draft_err = check_mcp_operation_scope(&admitted, McpOperation::Draft).unwrap_err();
        assert_eq!(draft_err.status, 403);
        assert_eq!(
            draft_err.www_authenticate.as_deref(),
            Some("Bearer error=\"insufficient_scope\", scope=\"nexus:mcp:draft\"")
        );
        let upload_err = check_mcp_operation_scope(&admitted, McpOperation::Upload).unwrap_err();
        assert_eq!(upload_err.status, 403);

        // Foreign-Stream, denied-root, nested, bare, and empty applicationRoles rejected 403.
        for rejected_roles in [
            json!([]),
            json!(["/werkhof/beta/admin"]),
            json!(["/other/alpha/admin"]),
            json!(["/forgejo"]),
            json!(["/werkhof/alpha/admin/nested"]),
            json!(["admin"]),
            json!(["/werkhof/alpha/undeclared"]),
        ] {
            let foreign = DecodedJwtClaims::from_json_value(&json!({
                "aud": [resource],
                "sub": "bob",
                "human": true,
                "nexus_channel": "mcp-public",
                "client_trust_tier": "public-loopback",
                "scope": "openid nexus:mcp:read",
                "applicationRoles": rejected_roles,
            }))
            .unwrap();
            let err = check_mcp_admission(&foreign, resource, prefix, &roles).unwrap_err();
            assert_eq!(err.status, 403);
            assert_eq!(err.error, "insufficient_role");
        }

        // Denied or invalid expected_group_prefix fails closed even with matching text.
        assert_eq!(
            check_mcp_admission(&admitted, resource, "/forgejo/alpha/", &roles)
                .unwrap_err()
                .status,
            403
        );

        // Mismatched (channel, tier) pair rejected 403.
        let mismatched = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
            "nexus_channel": "mcp-public",
            "client_trust_tier": "managed-mtls",
            "applicationRoles": ["/werkhof/alpha/admin"],
        }))
        .unwrap();
        assert_eq!(
            check_mcp_admission(&mismatched, resource, prefix, &roles)
                .unwrap_err()
                .status,
            403
        );

        // Token carrying raw groups or realm roles claim is rejected defense-in-depth.
        for leaky_val in [
            json!({
                "aud": [resource],
                "sub": "alice",
                "human": true,
                "nexus_channel": "mcp-public",
                "client_trust_tier": "public-loopback",
                "groups": ["/werkhof/beta/admin"],
                "applicationRoles": ["/werkhof/alpha/admin"],
            }),
            json!({
                "aud": [resource],
                "sub": "alice",
                "human": true,
                "nexus_channel": "mcp-public",
                "client_trust_tier": "public-loopback",
                "roles": ["/werkhof/beta/admin"],
                "applicationRoles": ["/werkhof/alpha/admin"],
            }),
        ] {
            let leaky = DecodedJwtClaims::from_json_value(&leaky_val).unwrap();
            assert_eq!(
                check_mcp_admission(&leaky, resource, prefix, &roles)
                    .unwrap_err()
                    .status,
                403
            );
        }

        // Managed mTLS presenter binding checks cnf.x5t#S256; unknown/missing tier and unexpected cnf fail closed.
        let managed = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
            "nexus_channel": "mcp-managed",
            "client_trust_tier": "managed-mtls",
            "destination_clearance": "confidential",
            "cnf": {"x5t#S256": "abc123thumbprint"},
            "applicationRoles": ["/werkhof/alpha/admin"],
        }))
        .unwrap();
        assert!(check_mcp_admission(&managed, resource, prefix, &roles).is_ok());
        assert!(check_managed_presenter_binding(&managed, Some("abc123thumbprint")).is_ok());
        assert_eq!(
            check_managed_presenter_binding(&managed, Some("wrong"))
                .unwrap_err()
                .status,
            401
        );
        assert_eq!(
            check_managed_presenter_binding(&managed, None)
                .unwrap_err()
                .status,
            401
        );

        let public_with_cnf = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
            "nexus_channel": "mcp-public",
            "client_trust_tier": "public-loopback",
            "cnf": {"x5t#S256": "abc123thumbprint"},
            "applicationRoles": ["admin"],
        }))
        .unwrap();
        assert_eq!(
            check_managed_presenter_binding(&public_with_cnf, None)
                .unwrap_err()
                .status,
            401
        );
        assert!(
            check_managed_presenter_binding(&public_with_cnf, Some("abc123thumbprint")).is_ok()
        );

        let unknown_tier = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
            "client_trust_tier": "unknown-tier",
        }))
        .unwrap();
        assert_eq!(
            check_managed_presenter_binding(&unknown_tier, None)
                .unwrap_err()
                .status,
            401
        );
        let missing_tier = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
        }))
        .unwrap();
        assert_eq!(
            check_managed_presenter_binding(&missing_tier, None)
                .unwrap_err()
                .status,
            401
        );

        // Malformed security claim types fail closed during decoding (SF-1).
        for malformed in [
            json!({"groups": "not-an-array"}),
            json!({"groups": [123]}),
            json!({"roles": {"a": 1}}),
            json!({"scope": ["openid"]}),
            json!({"aud": 42}),
            json!({"aud": ["ok", 42]}),
            json!({"human": "true"}),
            json!({"cnf": "not-an-object"}),
            json!({"cnf": {"x5t#S256": 123}}),
            json!({"applicationRoles": "admin"}),
            json!({"nexus_channel": true}),
            json!({"client_trust_tier": 99}),
        ] {
            assert!(
                DecodedJwtClaims::from_json_value(&malformed).is_err(),
                "malformed claim must fail closed: {malformed}"
            );
        }

        // Universal first-party channel provenance gate: rejects MCP channel (including tokens
        // carrying canonical `roles` emitted by `mcp-kernel-roles`) and untagged tokens
        // on protected write paths, accepts `nexus_channel == "first-party"`.
        let mcp_exchanged = DecodedJwtClaims::from_json_value(&json!({
            "aud": "nexus-kernel",
            "sub": "alice",
            "human": true,
            "nexus_channel": "mcp",
            "roles": ["/werkhof/alpha/admin"],
        }))
        .unwrap();
        let untagged = DecodedJwtClaims::from_json_value(&json!({
            "aud": "nexus-kernel",
            "sub": "alice",
            "human": true,
        }))
        .unwrap();
        let fp_exchanged = DecodedJwtClaims::from_json_value(&json!({
            "aud": "nexus-kernel",
            "sub": "alice",
            "human": true,
            "nexus_channel": "first-party",
        }))
        .unwrap();
        for path in [
            "/v1/confirmations/answer",
            "/v1/holds/hold-42/answer",
            "/v1/runs/begin",
        ] {
            for non_fp in [&mcp_exchanged, &untagged] {
                let err = check_first_party_channel_write(
                    non_fp,
                    "nexus-kernel",
                    "POST",
                    path,
                    synthetic_first_party_only,
                )
                .unwrap_err();
                assert_eq!(err.status, 403, "path={path}");
                assert_eq!(err.error, "first_party_channel_required");
            }
            assert!(
                check_first_party_channel_write(
                    &fp_exchanged,
                    "nexus-kernel",
                    "POST",
                    path,
                    synthetic_first_party_only,
                )
                .is_ok(),
                "path={path}"
            );
        }
        // Read-only / non-protected path allows MCP-exchanged kernel tokens.
        assert!(
            check_first_party_channel_write(
                &mcp_exchanged,
                "nexus-kernel",
                "GET",
                "/v1/holds",
                synthetic_first_party_only,
            )
            .is_ok()
        );
    }

    #[test]
    fn mcp_trust_tier_constants_match_identity_contract_schema_and_gate_pairs() {
        let schema_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../schemas/contracts/identity.schema.json");
        let raw = std::fs::read_to_string(&schema_path).unwrap();
        let schema: Value = serde_json::from_str(&raw).unwrap();
        let schema_tiers: BTreeSet<&str> = schema
            .pointer("/$defs/mcpHumanTokenClaims/properties/client_trust_tier/enum")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let code_tiers = BTreeSet::from([
            TRUST_TIER_PUBLIC_LOOPBACK,
            TRUST_TIER_MANAGED_MTLS,
            TRUST_TIER_CLOUD_CONNECTOR,
        ]);
        assert_eq!(
            code_tiers, schema_tiers,
            "TRUST_TIER_* constants must stay aligned with schemas/contracts/identity.schema.json"
        );
        assert_eq!(TRUST_TIER_MANAGED_MTLS, "managed-mtls");

        // Phase-1 managed-mtls token (no cnf) passes MCP admission for `mcp-managed`,
        // while Phase-2 sender-constrained presenter binding still fails closed without `cnf`.
        let resource = "https://alpha-mcp.apps.example.org/mcp";
        let prefix = "/werkhof/alpha/";
        let roles = vec!["operator".to_owned()];
        let managed_phase1 = DecodedJwtClaims::from_json_value(&json!({
            "aud": [resource],
            "sub": "alice",
            "human": true,
            "nexus_channel": CHANNEL_MCP_MANAGED,
            "client_trust_tier": TRUST_TIER_MANAGED_MTLS,
            "destination_clearance": "vertraulich",
            "scope": "openid nexus:mcp:read",
            "applicationRoles": ["/werkhof/alpha/operator"],
        }))
        .unwrap();
        assert!(check_mcp_admission(&managed_phase1, resource, prefix, &roles).is_ok());
        assert_eq!(
            check_managed_presenter_binding(&managed_phase1, None)
                .unwrap_err()
                .status,
            401
        );

        // Cross-tier mismatches and non-canonical tier strings fail closed at admission.
        for (channel, tier) in [
            (CHANNEL_MCP_MANAGED, TRUST_TIER_PUBLIC_LOOPBACK),
            (CHANNEL_MCP_MANAGED, TRUST_TIER_CLOUD_CONNECTOR),
            (CHANNEL_MCP_PUBLIC, TRUST_TIER_MANAGED_MTLS),
            (CHANNEL_MCP_CLOUD, TRUST_TIER_MANAGED_MTLS),
            (CHANNEL_MCP_MANAGED, "managed-attested"),
        ] {
            let bad = DecodedJwtClaims::from_json_value(&json!({
                "aud": [resource],
                "sub": "alice",
                "human": true,
                "nexus_channel": channel,
                "client_trust_tier": tier,
                "applicationRoles": ["/werkhof/alpha/operator"],
            }))
            .unwrap();
            assert_eq!(
                check_mcp_admission(&bad, resource, prefix, &roles)
                    .unwrap_err()
                    .status,
                403,
                "channel={channel} tier={tier} must fail closed"
            );
        }
    }
}
