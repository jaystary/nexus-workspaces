//! Pure, zero-secret `kubectl oidc-login` kubeconfig and connect-command generator
//! (`SPEC.md` §§4.4, 5.7, 5.8, `D19`, `W15`, `WS-UX-1`).
//!
//! Feature: WS-UX-1
//!
//! Generates downloadable Kubernetes `v1` `Config` YAML embedding ONLY:
//! - the Stream's external entry URL and `tls-server-name: <stream>.<entry.domain>`,
//! - the Stream's validated **public** virtual API server CA (`certificate-authority-data`),
//! - an `exec` credential plugin invoking `kubectl oidc-login get-token` (`int128/kubelogin`)
//!   against the per-Stream PKCE `S256` login client `stream-<stream>-login` (`aud: stream-<stream>`,
//!   automatic `<= 900 s` token renewal), plus optional public installation identity CA data.
//!
//! Structurally never embeds private keys, client certificates, client secrets, or bearer tokens.

use workspace_model::domain::StreamName;
use workspace_model::quantities::{
    UrlSchemeKind, is_entry_domain, is_valid_url, url_has_path_traversal,
};

use crate::connect::ConnectError;

/// Default external HTTPS port of `installation.entry` (`SPEC.md` §5.8).
pub const DEFAULT_CONNECT_ENTRY_PORT: u16 = 443;

/// Returns the external SNI / entry hostname `<stream>.<entry.domain>` for `stream`.
#[must_use]
pub fn stream_entry_host(stream: &StreamName, entry_domain: &str) -> String {
    format!("{}.{entry_domain}", stream.as_str())
}

/// Returns the external HTTPS virtual API server URL for `stream`.
#[must_use]
pub fn stream_server_url(stream: &StreamName, entry_domain: &str, entry_port: u16) -> String {
    let host = stream_entry_host(stream, entry_domain);
    if entry_port == DEFAULT_CONNECT_ENTRY_PORT {
        format!("https://{host}")
    } else {
        format!("https://{host}:{entry_port}")
    }
}

/// Returns the D19 per-Stream public PKCE login client ID (`stream-<stream>-login`, `SPEC.md` §5.7).
#[must_use]
pub fn stream_login_client_id(stream: &StreamName) -> String {
    format!("stream-{}-login", stream.as_str())
}

/// Returns the downloadable kubeconfig attachment filename (`nexus-<stream>.kubeconfig`).
#[must_use]
pub fn stream_kubeconfig_filename(stream: &StreamName) -> String {
    format!("nexus-{}.kubeconfig", stream.as_str())
}

/// Returns the copy-ready `kubectl` connect command using the downloaded kubeconfig.
#[must_use]
pub fn stream_connect_command(stream: &StreamName) -> String {
    format!(
        "kubectl --kubeconfig ./{} get namespaces",
        stream_kubeconfig_filename(stream)
    )
}

/// Renders a zero-secret, `kubectl oidc-login` PKCE `S256` kubeconfig YAML document for `stream`.
///
/// Validates that `virtual_ca_b64` (and optional `identity_ca_b64`) are canonical single-line
/// standard base64 strings and runs a defense-in-depth scan guaranteeing zero private keys,
/// client credentials, or JWTs appear in the output.
pub fn render_stream_kubeconfig_yaml(
    stream: &StreamName,
    entry_domain: &str,
    entry_port: u16,
    identity_issuer: &str,
    virtual_ca_b64: &str,
    identity_ca_b64: Option<&str>,
) -> Result<String, ConnectError> {
    if !is_canonical_single_line_base64(virtual_ca_b64) {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "virtual cluster CA data is not canonical single-line base64",
        });
    }
    if let Some(id_ca) = identity_ca_b64
        && !is_canonical_single_line_base64(id_ca)
    {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "identity issuer CA data is not canonical single-line base64",
        });
    }
    if !is_entry_domain(entry_domain) {
        return Err(ConnectError::InvalidConfig {
            field: "entryDomain",
            reason: "must be a valid qualified DNS entry domain (<= 214 chars)",
        });
    }
    if entry_port == 0 {
        return Err(ConnectError::InvalidConfig {
            field: "connectEntryPort",
            reason: "must be between 1 and 65535",
        });
    }
    if !is_valid_url(identity_issuer, UrlSchemeKind::HttpsOnly)
        || url_has_path_traversal(identity_issuer)
        || identity_issuer.contains('\'')
    {
        return Err(ConnectError::InvalidConfig {
            field: "identityIssuer",
            reason: "must be a valid https:// issuer URL without quotes, userinfo, or traversal",
        });
    }

    let host = stream_entry_host(stream, entry_domain);
    let server = stream_server_url(stream, entry_domain, entry_port);
    let client_id = stream_login_client_id(stream);
    let context_name = format!("nexus-{}", stream.as_str());
    let user_name = format!("nexus-{}-oidc", stream.as_str());

    let mut yaml = String::with_capacity(virtual_ca_b64.len() + 768);
    yaml.push_str("apiVersion: v1\n");
    yaml.push_str("kind: Config\n");
    yaml.push_str("preferences: {}\n");
    yaml.push_str("current-context: ");
    yaml.push_str(&context_name);
    yaml.push('\n');
    yaml.push_str("clusters:\n");
    yaml.push_str("  - name: ");
    yaml.push_str(&context_name);
    yaml.push('\n');
    yaml.push_str("    cluster:\n");
    yaml.push_str("      server: ");
    yaml.push_str(&server);
    yaml.push('\n');
    yaml.push_str("      tls-server-name: ");
    yaml.push_str(&host);
    yaml.push('\n');
    yaml.push_str("      certificate-authority-data: ");
    yaml.push_str(virtual_ca_b64);
    yaml.push('\n');
    yaml.push_str("contexts:\n");
    yaml.push_str("  - name: ");
    yaml.push_str(&context_name);
    yaml.push('\n');
    yaml.push_str("    context:\n");
    yaml.push_str("      cluster: ");
    yaml.push_str(&context_name);
    yaml.push('\n');
    yaml.push_str("      user: ");
    yaml.push_str(&user_name);
    yaml.push('\n');
    yaml.push_str("users:\n");
    yaml.push_str("  - name: ");
    yaml.push_str(&user_name);
    yaml.push('\n');
    yaml.push_str("    user:\n");
    yaml.push_str("      exec:\n");
    yaml.push_str("        apiVersion: client.authentication.k8s.io/v1\n");
    yaml.push_str("        interactiveMode: IfAvailable\n");
    yaml.push_str("        provideClusterInfo: false\n");
    yaml.push_str("        command: kubectl\n");
    yaml.push_str("        args:\n");
    yaml.push_str("          - oidc-login\n");
    yaml.push_str("          - get-token\n");
    yaml.push_str("          - --oidc-issuer-url=");
    yaml.push_str(identity_issuer);
    yaml.push('\n');
    yaml.push_str("          - --oidc-client-id=");
    yaml.push_str(&client_id);
    yaml.push('\n');
    yaml.push_str("          - --oidc-pkce-method=S256\n");
    if let Some(id_ca) = identity_ca_b64 {
        yaml.push_str("          - --certificate-authority-data=");
        yaml.push_str(id_ca);
        yaml.push('\n');
    }

    // Defense-in-depth invariant check: rendered kubeconfig must never carry private keys,
    // client credentials, or bearer tokens (`SPEC.md` §5.8).
    if contains_forbidden_secret_marker(&yaml) {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "rendered kubeconfig tripped zero-secret defense-in-depth guard",
        });
    }

    Ok(yaml)
}

/// Checks whether `text` contains any private-key, static-credential, or bearer-token marker
/// forbidden in connect page HTML and kubeconfig responses (`SPEC.md` §5.8).
#[must_use]
pub fn contains_forbidden_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let markers = [
        "private key-----",
        "client-key-data",
        "client-certificate-data",
        "client_secret",
        "access_token",
        "id_token",
        "refresh_token",
        "\ntoken:",
        " token:",
    ];
    markers.iter().any(|m| lower.contains(m)) || contains_jwt_like_token(text)
}

fn contains_jwt_like_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"eyJ" {
            let mut end = i + 3;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'.'))
            {
                end += 1;
            }
            let candidate = &text[i..end];
            let mut segs = candidate.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (segs.next(), segs.next(), segs.next(), segs.next())
                && h.len() >= 8
                && p.len() >= 8
                && s.len() >= 8
                && p.starts_with("eyJ")
            {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

fn is_canonical_single_line_base64(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(4)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;
    use workspace_model::strict_yaml::parse_strict_yaml;

    #[test]
    fn renders_valid_d19_kubelogin_kubeconfig_without_secrets() {
        let s = StreamName::parse("orchard").unwrap();
        let yaml = render_stream_kubeconfig_yaml(
            &s,
            "streams.kestrel.example.org",
            443,
            "https://id.kestrel.example.org/realms/kestrel",
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==",
            Some("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg=="),
        )
        .unwrap();

        let parsed = parse_strict_yaml(&yaml).unwrap();
        assert_eq!(parsed["kind"], "Config");
        assert_eq!(parsed["current-context"], "nexus-orchard");
        let cluster = &parsed["clusters"][0]["cluster"];
        assert_eq!(
            cluster["server"],
            "https://orchard.streams.kestrel.example.org"
        );
        assert_eq!(
            cluster["tls-server-name"],
            "orchard.streams.kestrel.example.org"
        );
        assert_eq!(
            cluster["certificate-authority-data"],
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg=="
        );
        let exec = &parsed["users"][0]["user"]["exec"];
        assert_eq!(exec["apiVersion"], "client.authentication.k8s.io/v1");
        assert_eq!(exec["command"], "kubectl");
        let args = exec["args"].as_array().unwrap();
        assert!(
            args.iter()
                .any(|v| v == "--oidc-client-id=stream-orchard-login")
        );
        assert!(args.iter().any(|v| v == "--oidc-pkce-method=S256"));
        assert!(
            args.iter()
                .any(|v| v
                    == "--certificate-authority-data=LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==")
        );
        assert!(!contains_forbidden_secret_marker(&yaml));
    }

    #[test]
    fn renders_non_default_entry_port_cleanly() {
        let s = StreamName::parse("cedar").unwrap();
        let yaml = render_stream_kubeconfig_yaml(
            &s,
            "streams.kestrel.example.org",
            8443,
            "https://id.kestrel.example.org/realms/kestrel",
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==",
            None,
        )
        .unwrap();
        let parsed = parse_strict_yaml(&yaml).unwrap();
        assert_eq!(
            parsed["clusters"][0]["cluster"]["server"],
            "https://cedar.streams.kestrel.example.org:8443"
        );
        assert_eq!(
            parsed["clusters"][0]["cluster"]["tls-server-name"],
            "cedar.streams.kestrel.example.org"
        );
        let args = parsed["users"][0]["user"]["exec"]["args"]
            .as_array()
            .unwrap();
        assert!(!args.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.starts_with("--certificate-authority-data="))
        }));
    }

    #[test]
    fn secret_marker_guard_catches_keys_tokens_and_jwts_without_tripping_on_prose() {
        assert!(!contains_forbidden_secret_marker(
            "Zero static tokens or private keys."
        ));
        let pk_hdr = ["-----BEGIN ", "PRIVATE", " KEY-----"].concat();
        assert!(contains_forbidden_secret_marker(&pk_hdr));
        assert!(contains_forbidden_secret_marker("client-key-data: abc"));
        assert!(contains_forbidden_secret_marker(
            "client-certificate-data: abc"
        ));
        assert!(contains_forbidden_secret_marker("client_secret=foo"));
        assert!(contains_forbidden_secret_marker("access_token=bar"));
        assert!(contains_forbidden_secret_marker("\ntoken: secret"));
        assert!(contains_forbidden_secret_marker(
            "header eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2lnbmF0dXJlMTIz trailer"
        ));
    }
}
