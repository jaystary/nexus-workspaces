//! Safe per-Stream identity-group and declaration-repository rights link builders
//! (`SPEC.md` §§5.8, 5.10, owner decision 2026-11-25, `WS-UX-1`, `WS-UX-3a`, `WS-UX-4a`).
//!
//! Feature: WS-UX-1, WS-UX-3a, WS-UX-4a
//!
//! Builds strictly validated `https://` links pointing to:
//! 1. The Stream's group console in the identity service (Keycloak 26 realm admin console
//!    `<base>/admin/<realm>/console/#/<realm>/groups`, or an explicit `identityGroupUrlTemplate`
//!    for non-Keycloak IdPs under `W18`).
//! 2. The declared rights/membership file at `main` of `installation.git.declarationRepo`
//!    (`enterprise/<enterprise>.yaml` for `usesKernel: true` Streams when declared, or
//!    `streams/<stream>.yaml` otherwise).
//!
//! Lists zero members and joins nothing (`nexus-enterprise#14`).

use percent_encoding::{
    AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode, utf8_percent_encode,
};
use workspace_model::declarations::{
    DesktopCodexMode, DesktopRoutingJudge, DesktopStorageMode, DesktopWorkVolumeMode,
};
use workspace_model::domain::{AccessMode, StreamName};

/// RFC 3986 unreserved set: percent-encode every byte outside `ALPHA / DIGIT / "-" / "." / "_" / "~"`.
const RFC3986_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Validated read-only link to the Stream's declared rights file at `main` of `git.declarationRepo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightsFileLink {
    /// Repository-relative file path shown to the user (e.g. `streams/<name>.yaml` or `enterprise/<name>.yaml`).
    pub repo_path: String,
    /// Verified `https://` web URL pointing to the file at branch `main`.
    pub url: String,
}

/// Validated read-only portal launch link to one browser application declared on a Stream
/// (`SPEC.md` §§5.8, 5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLaunchLink {
    /// Declared Kubernetes Service name (RFC 1035 label, 1..=59 chars).
    pub service: String,
    /// Declared URL path prefix (starts and ends with `/`, never under `/oauth2/`).
    pub path: String,
    /// Verified `https://<stream>.<entry.appDomain>[:<entryPort>]<path>` launch URL.
    pub url: String,
}

/// Validated read-only portal launch link to a Stream's interactive terminal workbench
/// (`SPEC.md` §§5.8, 5.10, `WS-UX-3a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalLaunchLink {
    /// Declared Kubernetes Service name (RFC 1035 label, 1..=59 chars).
    pub service: String,
    /// Declared URL path prefix (starts and ends with `/`, never under `/oauth2/`).
    pub path: String,
    /// Verified `https://<stream>.<entry.appDomain>[:<entryPort>]<path>` launch URL.
    pub url: String,
    /// Whether native authenticated WSS terminal attach is enabled on this Stream.
    pub allow_native_attach: bool,
    /// Whether multi-pane Split Cockpit layout is enabled on this Stream.
    pub cockpit_split_pane: bool,
}

/// Validated read-only portal launch link to a Stream's opt-in hybrid in-browser desktop
/// (`SPEC.md` §§5.8, 5.10, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopLaunchLink {
    /// Declared Kubernetes Service name (RFC 1035 label, 1..=59 chars).
    pub service: String,
    /// Declared non-root URL path prefix (starts and ends with `/`, never `/` or `/oauth2/`).
    pub path: String,
    /// Verified `https://<stream>.<entry.appDomain>[:<entryPort>]<path>` launch URL.
    pub url: String,
    /// Coding-agent execution placement (`pod` or `tab`).
    pub codex_mode: DesktopCodexMode,
    /// Browser storage policy (`ephemeral` or `browser-cache`).
    pub storage_mode: DesktopStorageMode,
    /// Routing judge mode (`table-only` or `gateway-systemone`).
    pub routing_judge: DesktopRoutingJudge,
    /// Session work-volume persistence mode (`ephemeral` or `persistent-per-user`).
    pub work_volume_mode: DesktopWorkVolumeMode,
    /// Optional validated PVC size (`1Gi`..`100Gi`) when `work_volume_mode == PersistentPerUser`.
    pub work_volume_size: Option<String>,
}

/// Validated read-only launch link to an optional deployed installation-level component declared
/// under `installation.connect.components[]` (`SPEC.md` §5.8, `#194`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectComponentLink {
    /// Unique lowercase RFC 1035 component identifier (`1..=45` chars).
    pub id: String,
    /// Human-readable component display label (`1..=64` trimmed printable ASCII chars).
    pub label: String,
    /// Verified `https://` launch URL.
    pub url: String,
    /// Optional concise summary (`1..=160` trimmed printable ASCII chars).
    pub description: Option<String>,
    /// Optional short category badge (`1..=32` trimmed printable ASCII chars).
    pub category: Option<String>,
}

/// Validates an optional installation component launch URL (`SPEC.md` §5.8, `#194`):
/// strictly `https://` with multi-label DNS host (`<= 253` chars), optional port, clean path
/// free of quotes, query, fragment, whitespace, control characters, userinfo, `.localhost`,
/// numeric IPv4 aliases, in-cluster Stream services (`*.stream-*`), and path traversal.
#[must_use]
pub fn validate_connect_component_url(raw: &str) -> Option<String> {
    if !workspace_model::quantities::is_safe_connect_component_url(raw) {
        return None;
    }
    validate_safe_https_link(raw)
}

/// Validates `stream.applications[].path` against `SPEC.md` §5.9 rules:
/// `/` or `/`-delimited URL-safe segments (`[A-Za-z0-9._~-]`), <= 256 bytes, no empty segments,
/// no segment starting with `.`, and never under `/oauth2/`.
#[must_use]
pub fn is_safe_application_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    path.len() <= 256
        && path.starts_with('/')
        && path.ends_with('/')
        && !path.starts_with("/oauth2/")
        && path[1..path.len() - 1].split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        })
}

/// Builds a strictly validated `https://<stream>.<app_domain>[:<entry_port>]<path>` launch URL
/// (omitting `:443`) for a declared Stream browser application (`SPEC.md` §§5.8, 5.9).
#[must_use]
pub fn build_app_launch_url(
    stream: &StreamName,
    app_domain: &str,
    entry_port: u16,
    path: &str,
) -> Option<String> {
    if entry_port == 0 || !is_safe_application_path(path) {
        return None;
    }
    let domain = app_domain.trim().to_ascii_lowercase();
    if !workspace_model::quantities::is_entry_domain(&domain) {
        return None;
    }
    let host = format!("{}.{domain}", stream.as_str());
    if host.len() > 253 {
        return None;
    }
    let raw = if entry_port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{entry_port}{path}")
    };
    validate_safe_https_link(&raw)
}

/// Builds a strictly validated `https://<stream>.<app_domain>[:<entry_port>]<desktop_path>` launch
/// URL for an opt-in hybrid in-browser desktop (`SPEC.md` §§5.8, 5.10, `WS-UX-4a`). Rejects `"/"`
/// and `/oauth2/` fail-closed.
#[must_use]
pub fn build_desktop_launch_url(
    stream: &StreamName,
    app_domain: &str,
    entry_port: u16,
    path: &str,
) -> Option<String> {
    if path == "/" {
        return None;
    }
    build_app_launch_url(stream, app_domain, entry_port, path)
}

/// Builds the identity-provider self-service Account Console URL (`<issuer>/account`) for the
/// top-bar Profile & Groups menu (`SPEC.md` §5.8, `WS-UX-3`).
#[must_use]
pub fn build_account_console_url(identity_issuer: &str) -> Option<String> {
    let trimmed = identity_issuer.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('?') || trimmed.contains('#') {
        return None;
    }
    validate_safe_https_link(&format!("{trimmed}/account"))
}

/// Builds the browser RP-Initiated Logout link (`/oauth2/sign_out?rd=...`) for the Connect Page
/// Sign out button (`SPEC.md` §5.8, `WS-UX-3`).
///
/// Directs `oauth2-proxy` (with `--whitelist-domain=<issuer-host[:port]>`) to clear
/// `__Host-ws_connect` and `302`-redirect the browser (carrying its identity-provider SSO cookie)
/// to `<issuer>/protocol/openid-connect/logout?client_id=<id>&post_logout_redirect_uri=<origin/>`.
/// Falls back to `/oauth2/sign_out` if `client_id` is omitted or the issuer URL fails validation.
#[must_use]
pub fn build_sign_out_url(
    identity_issuer: &str,
    client_id: Option<&str>,
    connect_hostname: &str,
    entry_port: u16,
) -> String {
    let Some(cid) = client_id.map(str::trim).filter(|c| !c.is_empty()) else {
        return "/oauth2/sign_out".to_owned();
    };
    let trimmed_issuer = identity_issuer.trim().trim_end_matches('/');
    if trimmed_issuer.is_empty()
        || trimmed_issuer.contains('?')
        || trimmed_issuer.contains('#')
        || entry_port == 0
    {
        return "/oauth2/sign_out".to_owned();
    }
    let post_logout = if entry_port == 443 {
        format!("https://{connect_hostname}/")
    } else {
        format!("https://{connect_hostname}:{entry_port}/")
    };
    if validate_safe_https_link(&post_logout).is_none() {
        return "/oauth2/sign_out".to_owned();
    }
    let idp_logout = format!(
        "{trimmed_issuer}/protocol/openid-connect/logout?client_id={}&post_logout_redirect_uri={}",
        percent_encode_component(cid),
        percent_encode_component(&post_logout),
    );
    let Some(safe_idp_logout) = validate_safe_https_link(&idp_logout) else {
        return "/oauth2/sign_out".to_owned();
    };
    format!(
        "/oauth2/sign_out?rd={}",
        percent_encode_component(&safe_idp_logout)
    )
}

/// Derives the identity-service Groups console URL for a Stream (`SPEC.md` §5.8).
///
/// - When `template` (`installation.connect.identityGroupUrlTemplate`) is configured, substitutes
///   percent-encoded `{factory}`, `{stream}`, `{role}`, and `{group}` placeholders and validates
///   the resulting `https://` URL.
/// - Otherwise, when `identity_issuer` follows Keycloak's `<base>/realms/<realm>` layout, returns
///   `<base>/admin/<realm>/console/#/<realm>/groups` (Keycloak 26 realm-specific admin console
///   groups route accessible to scoped realm users such as Stream lead-group members).
/// - Returns `None` if neither matches a safe `https://` URL.
#[must_use]
pub fn build_identity_group_url(
    identity_issuer: &str,
    template: Option<&str>,
    factory: &str,
    stream: &StreamName,
    access: AccessMode,
    group_path: &str,
) -> Option<String> {
    if let Some(tpl) = template {
        let rendered = tpl
            .replace("{factory}", &percent_encode_component(factory))
            .replace("{stream}", &percent_encode_component(stream.as_str()))
            .replace("{role}", &percent_encode_component(access.as_str()))
            .replace("{group}", &percent_encode_component(group_path));
        return validate_safe_https_link(&rendered);
    }

    let trimmed = identity_issuer.trim().trim_end_matches('/');
    let after_scheme = trimmed.strip_prefix("https://")?;
    if after_scheme.is_empty()
        || after_scheme.contains('?')
        || after_scheme.contains('#')
        || after_scheme.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }

    let marker = "/realms/";
    let marker_idx = after_scheme.rfind(marker)?;
    let prefix = &after_scheme[..marker_idx];
    let realm = &after_scheme[marker_idx + marker.len()..];
    if prefix.is_empty()
        || prefix
            .split('/')
            .next()
            .is_some_and(|a| a.is_empty() || a.contains('@'))
        || realm.is_empty()
        || realm.contains('/')
        || realm == "."
        || realm == ".."
    {
        return None;
    }

    let encoded_realm = percent_encode_path_segment_preserving_escapes(realm);
    let url = format!("https://{prefix}/admin/{encoded_realm}/console/#/{encoded_realm}/groups");
    validate_safe_https_link(&url)
}

/// Builds the read-only `main`-branch link to the Stream's declared rights file in
/// `installation.git.declarationRepo` (`SPEC.md` §5.8).
///
/// - For `uses_kernel == true` Streams when `rights_file` (`enterprise/<enterprise>.yaml`) is
///   configured, links to `<rights_file>` at `main`.
/// - Otherwise (all standalone / `usesKernel: false` Streams, or when `rights_file` is omitted),
///   links directly to `streams/<stream>.yaml` at `main`.
#[must_use]
pub fn build_rights_file_link(
    declaration_repo: &str,
    git_provider: &str,
    stream: &StreamName,
    uses_kernel: bool,
    rights_file: Option<&str>,
) -> Option<RightsFileLink> {
    let base = normalize_declaration_repo_web_url(declaration_repo)?;
    let repo_path = if uses_kernel {
        match rights_file {
            Some(rf) if workspace_model::quantities::is_connect_rights_file(rf) => rf.to_owned(),
            _ => format!("streams/{}.yaml", stream.as_str()),
        }
    } else {
        format!("streams/{}.yaml", stream.as_str())
    };

    let branch_prefix = match git_provider.trim().to_ascii_lowercase().as_str() {
        "github" => "/blob/main/",
        "gitlab" => "/-/blob/main/",
        _ => "/src/branch/main/",
    };
    let url = validate_safe_https_link(&format!("{base}{branch_prefix}{repo_path}"))?;
    Some(RightsFileLink { repo_path, url })
}

/// Normalizes `installation.git.declarationRepo` to a clean `https://` web repository base URL
/// with trailing `/` and `.git` removed, rejecting userinfo, queries, fragments, and traversal.
#[must_use]
pub fn normalize_declaration_repo_web_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let stripped = trimmed
        .strip_suffix(".git")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let validated = validate_safe_https_link(stripped)?;
    if validated.contains('?') || validated.contains('#') {
        return None;
    }
    Some(validated)
}

/// Validates that a rendered external hyperlink is strictly `https://`, free of userinfo (`@` in
/// authority), whitespace, control characters, and `.` / `..` path traversal segments.
#[must_use]
pub fn validate_safe_https_link(raw: &str) -> Option<String> {
    if raw.len() < 9 || raw.len() > 2048 {
        return None;
    }
    if raw.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || b == b'\\' || b == b'"' || b == b'\'' || b == b'<' || b == b'>'
    }) {
        return None;
    }
    let after_scheme = raw.strip_prefix("https://")?;
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let before_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);
    let before_query = before_fragment.split('?').next().unwrap_or(before_fragment);
    if let Some((_, path)) = before_query.split_once('/') {
        for seg in path.split('/') {
            let lower = seg.to_ascii_lowercase().replace("%2e", ".");
            if lower == "." || lower == ".." {
                return None;
            }
        }
    }
    Some(raw.to_owned())
}

fn percent_encode_component(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_COMPONENT).to_string()
}

fn percent_encode_path_segment_preserving_escapes(input: &str) -> String {
    let decoded: Vec<u8> = percent_decode_str(input).collect();
    percent_encode(&decoded, RFC3986_COMPONENT).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_keycloak_26_realm_groups_console_url() {
        let s = StreamName::parse("orchard").unwrap();
        let url = build_identity_group_url(
            "https://id.kestrel.example.org/realms/kestrel",
            None,
            "kestrel",
            &s,
            AccessMode::Gitops,
            "/kestrel/orchard/gitops",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://id.kestrel.example.org/admin/kestrel/console/#/kestrel/groups"
        );

        let prefixed = build_identity_group_url(
            "https://id.kestrel.example.org/auth/realms/kestrel/",
            None,
            "kestrel",
            &s,
            AccessMode::Admin,
            "/kestrel/orchard/admin",
        )
        .unwrap();
        assert_eq!(
            prefixed,
            "https://id.kestrel.example.org/auth/admin/kestrel/console/#/kestrel/groups"
        );
    }

    #[test]
    fn renders_custom_identity_group_url_template_and_rejects_unsafe_schemes() {
        let s = StreamName::parse("orchard").unwrap();
        let url = build_identity_group_url(
            "https://idp.kestrel.example.org/oidc",
            Some("https://idp.kestrel.example.org/groups/{factory}/{stream}?role={role}#g={group}"),
            "kestrel",
            &s,
            AccessMode::Gitops,
            "/kestrel/orchard/gitops",
        )
        .unwrap();
        assert_eq!(
            url,
            "https://idp.kestrel.example.org/groups/kestrel/orchard?role=gitops#g=%2Fkestrel%2Forchard%2Fgitops"
        );

        assert!(
            build_identity_group_url(
                "https://idp.kestrel.example.org/oidc",
                Some("javascript:alert(1)"),
                "kestrel",
                &s,
                AccessMode::Gitops,
                "/kestrel/orchard/gitops",
            )
            .is_none()
        );

        assert!(
            build_identity_group_url(
                "https://idp.kestrel.example.org/oidc",
                None,
                "kestrel",
                &s,
                AccessMode::Gitops,
                "/kestrel/orchard/gitops",
            )
            .is_none()
        );
    }

    #[test]
    fn builds_rights_links_for_standalone_and_kernel_enterprise_modes() {
        let s = StreamName::parse("orchard").unwrap();

        let standalone = build_rights_file_link(
            "https://git.kestrel.example.org/kestrel/declarations.git",
            "forgejo",
            &s,
            false,
            Some("enterprise/kestrel.yaml"),
        )
        .unwrap();
        assert_eq!(standalone.repo_path, "streams/orchard.yaml");
        assert_eq!(
            standalone.url,
            "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/streams/orchard.yaml"
        );

        let kernel = build_rights_file_link(
            "https://git.kestrel.example.org/kestrel/declarations.git",
            "forgejo",
            &s,
            true,
            Some("enterprise/kestrel.yaml"),
        )
        .unwrap();
        assert_eq!(kernel.repo_path, "enterprise/kestrel.yaml");
        assert_eq!(
            kernel.url,
            "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/enterprise/kestrel.yaml"
        );

        let github = build_rights_file_link(
            "https://github.example.org/kestrel/declarations.git",
            "github",
            &s,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            github.url,
            "https://github.example.org/kestrel/declarations/blob/main/streams/orchard.yaml"
        );
    }

    #[test]
    fn builds_and_validates_identity_account_console_url() {
        assert_eq!(
            build_account_console_url("https://id.kestrel.example.org/realms/kestrel/").as_deref(),
            Some("https://id.kestrel.example.org/realms/kestrel/account")
        );
        assert!(
            build_account_console_url("http://id.kestrel.example.org/realms/kestrel").is_none()
        );
        assert!(
            build_account_console_url("https://id.kestrel.example.org/realms/kestrel?x=1")
                .is_none()
        );
        assert!(build_account_console_url("javascript:alert(1)").is_none());

        let sign_out = build_sign_out_url(
            "https://id.kestrel.example.org/realms/kestrel/",
            Some("workspace-connect"),
            "connect.streams.kestrel.example.org",
            443,
        );
        assert!(sign_out.starts_with("/oauth2/sign_out?rd=https%3A%2F%2Fid.kestrel.example.org"));
        assert!(sign_out.contains("client_id%3Dworkspace-connect"));
        assert!(sign_out.contains("post_logout_redirect_uri%3Dhttps%253A%252F%252Fconnect.streams.kestrel.example.org%252F"));
        assert_eq!(
            build_sign_out_url(
                "https://id.kestrel.example.org/realms/kestrel",
                None,
                "connect.streams.kestrel.example.org",
                443,
            ),
            "/oauth2/sign_out"
        );
    }

    #[test]
    fn validates_connect_component_urls_fail_closed() {
        assert_eq!(
            validate_connect_component_url("https://portal.apps.kestrel.example.org/catalog/")
                .as_deref(),
            Some("https://portal.apps.kestrel.example.org/catalog/")
        );
        assert_eq!(
            validate_connect_component_url("https://ledger.kestrel.example.org:8443/overview")
                .as_deref(),
            Some("https://ledger.kestrel.example.org:8443/overview")
        );
        for bad in [
            "http://portal.apps.kestrel.example.org/catalog/",
            "javascript:alert(1)",
            "https://localhost/catalog",
            "https://app.localhost/catalog",
            "https://169.254.169.254/latest",
            "https://127.1/catalog",
            "https://svc.stream-alpha.svc/ui",
            "https://portal.apps.kestrel.example.org/a/../b",
            "https://portal.apps.kestrel.example.org/%2fadmin",
            "https://portal.apps.kestrel.example.org/?q=1",
            "https://portal.apps.kestrel.example.org/#frag",
            "https://portal.apps.kestrel.example.org/'quote'",
        ] {
            assert!(
                validate_connect_component_url(bad).is_none(),
                "must reject unsafe component URL {bad:?}"
            );
        }
    }
}
