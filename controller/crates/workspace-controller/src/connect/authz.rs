//! Verified caller identity and per-Stream group authorization for the read-only connect endpoint
//! (`SPEC.md` §§5.8, 5.10, `WS-UX-1`, `WS-UX-3a`).
//!
//! Feature: WS-UX-1, WS-UX-3a
//!
//! Parses caller identity strictly from headers stripped and injected by the co-located
//! `oauth2-proxy` sidecar over pod loopback (`X-Forwarded-User`, `X-Forwarded-Groups`,
//! `X-Forwarded-Preferred-Username`, `X-Forwarded-Email`). Direct unauthenticated requests
//! without a verified user header fail closed (`401 Unauthorized`), and duplicate identity
//! headers (including duplicate `X-Forwarded-Groups`) fail closed (`400 Bad Request`).

use std::collections::BTreeSet;

use workspace_model::domain::{AccessMode, Lifecycle, StreamName};
use workspace_model::quantities::is_dns_label;

/// Verified subject header injected by `oauth2-proxy` (`--pass-user-headers=true`, `--oidc-email-claim=sub`).
pub const HEADER_FORWARDED_USER: &str = "x-forwarded-user";

/// Verified group claim header injected by `oauth2-proxy` (`--oidc-groups-claim=<groupClaim>`).
pub const HEADER_FORWARDED_GROUPS: &str = "x-forwarded-groups";

/// Optional human-readable username header injected by `oauth2-proxy`.
pub const HEADER_FORWARDED_PREFERRED_USERNAME: &str = "x-forwarded-preferred-username";

/// Optional email header injected by `oauth2-proxy`.
pub const HEADER_FORWARDED_EMAIL: &str = "x-forwarded-email";

/// Maximum permitted byte length of a forwarded user/display identifier.
const MAX_IDENTITY_HEADER_LEN: usize = 256;

/// Maximum permitted byte length of the `X-Forwarded-Groups` header value (`16 KiB` fail-closed bound).
pub const MAX_GROUPS_HEADER_LEN: usize = 16 * 1024;

/// Maximum permitted byte length of one Stream group string (matches `installation.schema.json` `groupScheme` bound).
const MAX_SINGLE_GROUP_LEN: usize = 256;

/// Authenticated browser caller parsed from `oauth2-proxy` forwarded headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub user: String,
    pub display_name: String,
    /// Verified Stream group paths matching this installation's `(group_scheme, factory)`.
    pub groups: BTreeSet<String>,
    /// Deduplicated, sorted candidate Stream names extracted from `groups`.
    pub candidate_streams: BTreeSet<StreamName>,
}

/// Fail-closed caller header parsing errors (never echo raw header values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerAuthError {
    Unauthenticated,
    MalformedHeader(&'static str),
}

impl CallerAuthError {
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::MalformedHeader(_) => 400,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unauthenticated => "connect-unauthenticated",
            Self::MalformedHeader(_) => "connect-malformed-header",
        }
    }
}

/// Extracts a verified [`CallerIdentity`] from HTTP request headers `(lowercase_name, value)`
/// scoped strictly to `(group_scheme, factory)`.
///
/// Fails closed if `X-Forwarded-User` is absent/empty, if any forwarded identity header
/// (including `X-Forwarded-Groups`) appears more than once, contains control characters, or
/// exceeds its header byte-size bound. Unrelated or oversized (>256-byte) group tokens inside a
/// valid `X-Forwarded-Groups` header that cannot match a declared Stream group are skipped rather
/// than locking the caller out.
pub fn extract_caller_identity(
    headers: &[(String, String)],
    group_scheme: &str,
    factory: &str,
) -> Result<CallerIdentity, CallerAuthError> {
    let user = extract_single_identity_header(headers, HEADER_FORWARDED_USER)?
        .ok_or(CallerAuthError::Unauthenticated)?;

    let preferred = extract_single_identity_header(headers, HEADER_FORWARDED_PREFERRED_USERNAME)?;
    let email = extract_single_identity_header(headers, HEADER_FORWARDED_EMAIL)?;
    let display_name = preferred
        .or_else(|| email.filter(|e| e != &user))
        .unwrap_or_else(|| user.clone());

    let mut groups = BTreeSet::new();
    let mut candidate_streams = BTreeSet::new();
    let mut groups_seen = 0usize;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(HEADER_FORWARDED_GROUPS) {
            groups_seen = groups_seen.saturating_add(1);
            if groups_seen > 1 {
                return Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_GROUPS));
            }
            parse_groups_header_value(
                value,
                group_scheme,
                factory,
                &mut groups,
                &mut candidate_streams,
            )?;
        }
    }

    Ok(CallerIdentity {
        user,
        display_name,
        groups,
        candidate_streams,
    })
}

fn extract_single_identity_header(
    headers: &[(String, String)],
    target: &'static str,
) -> Result<Option<String>, CallerAuthError> {
    let mut found: Option<String> = None;
    let mut seen_count = 0usize;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case(target) {
            continue;
        }
        seen_count = seen_count.saturating_add(1);
        if seen_count > 1 {
            return Err(CallerAuthError::MalformedHeader(target));
        }
        if value.len() > MAX_IDENTITY_HEADER_LEN || has_forbidden_control_bytes(value) {
            return Err(CallerAuthError::MalformedHeader(target));
        }
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            found = Some(trimmed.to_owned());
        }
    }
    Ok(found)
}

/// Parses one `X-Forwarded-Groups` header value into `out_groups` and `out_streams`.
///
/// Parses strictly as comma-delimited group strings matching `oauth2-proxy`'s `flattenHeaders`
/// wire format (`/f/a/gitops,/f/b/admin`). Never sniffs JSON arrays (preventing spoofing from
/// literal group names like `["/f/s/admin"]`). Enforces the overall [`MAX_GROUPS_HEADER_LEN`]
/// size bound and control-character hygiene fail-closed, while skipping individual tokens that
/// cannot match `(group_scheme, factory)` (including unrelated >256-byte groups and large numbers
/// of unrelated corporate groups).
pub fn parse_groups_header_value(
    raw: &str,
    group_scheme: &str,
    factory: &str,
    out_groups: &mut BTreeSet<String>,
    out_streams: &mut BTreeSet<StreamName>,
) -> Result<(), CallerAuthError> {
    if raw.len() > MAX_GROUPS_HEADER_LEN || has_forbidden_control_bytes(raw) {
        return Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_GROUPS));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    for part in trimmed.split(',') {
        let token = part.trim();
        let matches = match_all_streams_and_roles_from_group_token(group_scheme, factory, token);
        if !matches.is_empty() {
            out_groups.insert(token.to_owned());
            for (stream, _) in matches {
                out_streams.insert(stream);
            }
        }
    }
    Ok(())
}

/// Returns `Some(StreamName)` iff `token` matches `group_scheme` for `(factory, <stream>, <role>)`
/// where `<stream>` is a valid [`StreamName`] and `<role>` is `admin`, `gitops`, or any valid DNS-label
/// role (covering `stream.applicationRoles` under `SPEC.md` §§5.8, 5.9).
///
/// Any token exceeding [`MAX_SINGLE_GROUP_LEN`] or not matching the installation's exact
/// `(group_scheme, factory)` shape returns `None` and is skipped without failing the request.
#[must_use]
pub fn match_stream_from_group_token(
    group_scheme: &str,
    factory: &str,
    token: &str,
) -> Option<StreamName> {
    match_stream_and_role_from_group_token(group_scheme, factory, token).map(|(stream, _)| stream)
}

/// Returns `Some((StreamName, role))` iff `token` exactly matches `group_scheme` for
/// `(factory, <stream>, <role>)`, preferring `admin`/`gitops` before general DNS-label roles.
#[must_use]
pub fn match_stream_and_role_from_group_token(
    group_scheme: &str,
    factory: &str,
    token: &str,
) -> Option<(StreamName, String)> {
    match_all_streams_and_roles_from_group_token(group_scheme, factory, token)
        .into_iter()
        .next()
}

/// Returns every valid `(StreamName, role)` split matching `group_scheme` for `(factory, token)`
/// (`admin`/`gitops` first, then all general DNS-label role splits). Trying all valid splits
/// avoids ambiguity on flat hyphen-separated schemes such as `{factory}-{stream}-{role}` (`SPEC.md` §9.8).
#[must_use]
pub fn match_all_streams_and_roles_from_group_token(
    group_scheme: &str,
    factory: &str,
    token: &str,
) -> Vec<(StreamName, String)> {
    let mut matches = Vec::new();
    if token.is_empty() || token.len() > MAX_SINGLE_GROUP_LEN {
        return matches;
    }
    let with_factory = group_scheme.replace("{factory}", factory);
    for role in [AccessMode::Admin.as_str(), AccessMode::Gitops.as_str()] {
        if let Some(stream) =
            match_stream_for_fixed_role(group_scheme, &with_factory, factory, role, token)
        {
            let pair = (stream, role.to_owned());
            if !matches.contains(&pair) {
                matches.push(pair);
            }
        }
    }

    let Some(stream_pos) = with_factory.find("{stream}") else {
        return matches;
    };
    let Some(role_pos) = with_factory.find("{role}") else {
        return matches;
    };
    let (first_is_stream, first_pos, first_len, second_pos, second_len) = if stream_pos < role_pos {
        (true, stream_pos, "{stream}".len(), role_pos, "{role}".len())
    } else {
        (
            false,
            role_pos,
            "{role}".len(),
            stream_pos,
            "{stream}".len(),
        )
    };
    let prefix = &with_factory[..first_pos];
    let sep = &with_factory[first_pos + first_len..second_pos];
    let suffix = &with_factory[second_pos + second_len..];
    if sep.is_empty() || sep.contains("{stream}") || sep.contains("{role}") {
        return matches;
    }
    let Some(after_prefix) = token.strip_prefix(prefix) else {
        return matches;
    };
    // When `suffix` itself contains additional placeholders (uncommon custom schemes), match up to
    // the next literal segment; otherwise strip the exact trailing literal suffix.
    let middle = if suffix.contains("{stream}") || suffix.contains("{role}") {
        let next_ph = suffix
            .find("{stream}")
            .into_iter()
            .chain(suffix.find("{role}"))
            .min()
            .unwrap_or(suffix.len());
        let tail_lit = &suffix[..next_ph];
        if tail_lit.is_empty() {
            return matches;
        }
        let Some((head, _)) = after_prefix.split_once(tail_lit) else {
            return matches;
        };
        head
    } else {
        let Some(head) = after_prefix.strip_suffix(suffix) else {
            return matches;
        };
        head
    };
    for (idx, _) in middle.match_indices(sep) {
        let first_val = &middle[..idx];
        let second_val = &middle[idx + sep.len()..];
        let (stream_cand, role_cand) = if first_is_stream {
            (first_val, second_val)
        } else {
            (second_val, first_val)
        };
        if is_dns_label(role_cand)
            && let Ok(stream) = StreamName::parse(stream_cand)
            && render_stream_group(group_scheme, factory, &stream, role_cand) == token
        {
            let pair = (stream, role_cand.to_owned());
            if !matches.contains(&pair) {
                matches.push(pair);
            }
        }
    }
    matches
}

fn match_stream_for_fixed_role(
    group_scheme: &str,
    with_factory: &str,
    factory: &str,
    role: &str,
    token: &str,
) -> Option<StreamName> {
    let pattern = with_factory.replace("{role}", role);
    let mut parts = pattern.split("{stream}");
    let prefix = parts.next()?;
    let after_prefix = token.strip_prefix(prefix)?;
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        return None;
    }
    if rest.len() == 1 {
        let suffix = rest[0];
        if let Some(candidate) = after_prefix.strip_suffix(suffix)
            && let Ok(stream) = StreamName::parse(candidate)
        {
            return Some(stream);
        }
    } else {
        let next_lit = rest[0];
        let candidate = if next_lit.is_empty() {
            after_prefix
        } else if let Some((head, _)) = after_prefix.split_once(next_lit) {
            head
        } else {
            return None;
        };
        if let Ok(stream) = StreamName::parse(candidate)
            && render_stream_group(group_scheme, factory, &stream, role) == token
        {
            return Some(stream);
        }
    }
    None
}

fn has_forbidden_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Renders the exact access group path for `(factory, stream, role)` using `group_scheme`
/// (`SPEC.md` §§4.2, 5.7, 5.8; matching `ClusterRoleBinding/workspace-members` verbatim).
#[must_use]
pub fn render_stream_group(
    group_scheme: &str,
    factory: &str,
    stream: &StreamName,
    role: &str,
) -> String {
    group_scheme
        .replace("{factory}", factory)
        .replace("{stream}", stream.as_str())
        .replace("{role}", role)
}

/// Returns `true` iff `caller` is authorized to view and download a kubeconfig for `(stream, lifecycle, access)`.
///
/// Detached Streams are ALWAYS refused regardless of group membership (`SPEC.md` §§4.6, 5.8).
#[must_use]
pub fn is_stream_authorized(
    group_scheme: &str,
    factory: &str,
    caller: &CallerIdentity,
    stream: &StreamName,
    lifecycle: Lifecycle,
    access: AccessMode,
) -> bool {
    if lifecycle == Lifecycle::Detached {
        return false;
    }
    let required = render_stream_group(group_scheme, factory, stream, access.as_str());
    caller.groups.contains(&required)
}

/// Returns `true` iff `caller`'s verified `X-Forwarded-Groups` match at least one declared role in
/// `application_roles` for `(factory, stream)` (`SPEC.md` §§5.8, 5.9).
///
/// Detached Streams and empty `application_roles` always fail closed (`false`).
#[must_use]
pub fn is_stream_app_authorized(
    group_scheme: &str,
    factory: &str,
    caller: &CallerIdentity,
    stream: &StreamName,
    lifecycle: Lifecycle,
    application_roles: &[String],
) -> bool {
    if lifecycle == Lifecycle::Detached || application_roles.is_empty() {
        return false;
    }
    application_roles.iter().any(|role| {
        is_dns_label(role)
            && caller
                .groups
                .contains(&render_stream_group(group_scheme, factory, stream, role))
    })
}

/// Returns `true` iff `caller`'s verified `X-Forwarded-Groups` match at least one declared role in
/// `terminal_roles` for `(factory, stream)` (`SPEC.md` §§5.8, 5.10, `WS-UX-3a`).
///
/// Detached Streams and empty `terminal_roles` always fail closed (`false`).
#[must_use]
pub fn is_stream_terminal_authorized(
    group_scheme: &str,
    factory: &str,
    caller: &CallerIdentity,
    stream: &StreamName,
    lifecycle: Lifecycle,
    terminal_roles: &[String],
) -> bool {
    if lifecycle == Lifecycle::Detached || terminal_roles.is_empty() {
        return false;
    }
    terminal_roles.iter().any(|role| {
        is_dns_label(role)
            && caller
                .groups
                .contains(&render_stream_group(group_scheme, factory, stream, role))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEME: &str = "/{factory}/{stream}/{role}";

    fn hdr(k: &str, v: &str) -> (String, String) {
        (k.to_owned(), v.to_owned())
    }

    #[test]
    fn parses_comma_separated_groups_without_json_sniffing_and_skips_unrelated() {
        let headers = vec![
            hdr("x-forwarded-user", "uid-101"),
            hdr("x-forwarded-preferred-username", "ada.example"),
            hdr(
                "x-forwarded-groups",
                "[all-staff], /kestrel/orchard/gitops, /kestrel/cedar/admin, [\"/kestrel/birch/admin\"]",
            ),
        ];
        let caller = extract_caller_identity(&headers, SCHEME, "kestrel").unwrap();
        assert_eq!(caller.user, "uid-101");
        assert_eq!(caller.display_name, "ada.example");
        assert!(caller.groups.contains("/kestrel/orchard/gitops"));
        assert!(caller.groups.contains("/kestrel/cedar/admin"));
        // Literal bracketed group name must NOT be JSON-parsed into `/kestrel/birch/admin`,
        // and unrelated corporate tokens are skipped cleanly.
        assert!(!caller.groups.contains("/kestrel/birch/admin"));
        assert!(!caller.groups.contains("[all-staff]"));
        assert_eq!(
            caller
                .candidate_streams
                .iter()
                .map(StreamName::as_str)
                .collect::<Vec<_>>(),
            vec!["cedar", "orchard"]
        );
    }

    #[test]
    fn skips_unrelated_oversized_and_many_groups_without_locking_user_out() {
        // 1. Unrelated >256-byte group token alongside a valid Stream group -> 200 (not 400).
        let huge_unrelated = format!("/corporate/{}", "x".repeat(400));
        let headers_long = vec![
            hdr("x-forwarded-user", "uid-long"),
            hdr(
                "x-forwarded-groups",
                &format!("{huge_unrelated},/kestrel/orchard/gitops"),
            ),
        ];
        let caller_long = extract_caller_identity(&headers_long, SCHEME, "kestrel").unwrap();
        assert!(caller_long.groups.contains("/kestrel/orchard/gitops"));
        assert_eq!(caller_long.groups.len(), 1);

        // 2. >512 unrelated corporate groups alongside a valid Stream group at the end (fitting
        //    within the 16 KiB header size limit) -> valid Stream still matches (not 400).
        let mut tokens: Vec<String> = (0..600).map(|i| format!("corp-g-{i:03}")).collect();
        tokens.push("/kestrel/cedar/admin".to_owned());
        let joined = tokens.join(",");
        assert!(joined.len() < MAX_GROUPS_HEADER_LEN);
        let headers_many = vec![
            hdr("x-forwarded-user", "uid-many"),
            hdr("x-forwarded-groups", &joined),
        ];
        let caller_many = extract_caller_identity(&headers_many, SCHEME, "kestrel").unwrap();
        assert!(caller_many.groups.contains("/kestrel/cedar/admin"));
        assert_eq!(caller_many.groups.len(), 1);

        // 3. Overall header size > 16 KiB still fails closed with 400.
        let over_budget = format!(
            "{},/kestrel/orchard/gitops",
            "a".repeat(MAX_GROUPS_HEADER_LEN + 1)
        );
        assert!(matches!(
            extract_caller_identity(
                &[
                    hdr("x-forwarded-user", "uid-over"),
                    hdr("x-forwarded-groups", &over_budget),
                ],
                SCHEME,
                "kestrel",
            ),
            Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_GROUPS))
        ));
    }

    #[test]
    fn rejects_unauthenticated_duplicate_or_malformed_headers_fail_closed() {
        assert_eq!(
            extract_caller_identity(&[], SCHEME, "kestrel"),
            Err(CallerAuthError::Unauthenticated)
        );
        assert_eq!(
            extract_caller_identity(
                &[hdr("x-forwarded-groups", "/kestrel/orchard/gitops")],
                SCHEME,
                "kestrel",
            ),
            Err(CallerAuthError::Unauthenticated)
        );
        // Duplicate X-Forwarded-User (conflicting, identical, or empty+present) -> 400.
        for dup_user in [
            vec![
                hdr("x-forwarded-user", "user-a"),
                hdr("x-forwarded-user", "user-b"),
            ],
            vec![
                hdr("x-forwarded-user", "user-a"),
                hdr("x-forwarded-user", "user-a"),
            ],
            vec![
                hdr("x-forwarded-user", ""),
                hdr("x-forwarded-user", "user-a"),
            ],
        ] {
            assert!(matches!(
                extract_caller_identity(&dup_user, SCHEME, "kestrel"),
                Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_USER))
            ));
        }
        // Duplicate X-Forwarded-Groups (distinct, identical, or empty+present) -> 400 (SPEC 5.8 item 3).
        for dup_groups in [
            vec![
                hdr("x-forwarded-user", "user-a"),
                hdr("x-forwarded-groups", "/kestrel/orchard/gitops"),
                hdr("x-forwarded-groups", "/kestrel/cedar/admin"),
            ],
            vec![
                hdr("x-forwarded-user", "user-a"),
                hdr("x-forwarded-groups", "/kestrel/orchard/gitops"),
                hdr("x-forwarded-groups", "/kestrel/orchard/gitops"),
            ],
            vec![
                hdr("x-forwarded-user", "user-a"),
                hdr("x-forwarded-groups", ""),
                hdr("x-forwarded-groups", "/kestrel/orchard/gitops"),
            ],
        ] {
            assert!(matches!(
                extract_caller_identity(&dup_groups, SCHEME, "kestrel"),
                Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_GROUPS))
            ));
        }
        assert!(matches!(
            extract_caller_identity(
                &[
                    hdr("x-forwarded-user", "user-a"),
                    hdr("x-forwarded-groups", "/kestrel/orchard/gitops\x00"),
                ],
                SCHEME,
                "kestrel",
            ),
            Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_GROUPS))
        ));
        assert!(matches!(
            extract_caller_identity(
                &[hdr("x-forwarded-user", "user-a\r\ninjected")],
                SCHEME,
                "kestrel",
            ),
            Err(CallerAuthError::MalformedHeader(HEADER_FORWARDED_USER))
        ));
    }

    #[test]
    fn authorizes_exact_factory_stream_access_group_and_refuses_detached() {
        let headers = vec![
            hdr("x-forwarded-user", "uid-202"),
            hdr(
                "x-forwarded-groups",
                "/kestrel/orchard/gitops,/other-factory/cedar/admin,/kestrel/linden/admin",
            ),
        ];
        let caller = extract_caller_identity(&headers, SCHEME, "kestrel").unwrap();
        let orchard = StreamName::parse("orchard").unwrap();
        let cedar = StreamName::parse("cedar").unwrap();
        let linden = StreamName::parse("linden").unwrap();

        assert!(is_stream_authorized(
            SCHEME,
            "kestrel",
            &caller,
            &orchard,
            Lifecycle::Active,
            AccessMode::Gitops,
        ));
        // Wrong access tier for orchard -> refused.
        assert!(!is_stream_authorized(
            SCHEME,
            "kestrel",
            &caller,
            &orchard,
            Lifecycle::Active,
            AccessMode::Admin,
        ));
        // Foreign factory -> refused.
        assert!(!is_stream_authorized(
            SCHEME,
            "kestrel",
            &caller,
            &cedar,
            Lifecycle::Active,
            AccessMode::Admin,
        ));
        // Detached Stream -> always refused even with matching group.
        assert!(!is_stream_authorized(
            SCHEME,
            "kestrel",
            &caller,
            &linden,
            Lifecycle::Detached,
            AccessMode::Admin,
        ));
        // Sleeping Stream with matching group -> visible.
        assert!(is_stream_authorized(
            SCHEME,
            "kestrel",
            &caller,
            &linden,
            Lifecycle::Sleeping,
            AccessMode::Admin,
        ));
    }

    #[test]
    fn supports_custom_group_schemes_under_w7() {
        let scheme = "{role}:{factory}:{stream}";
        let headers = vec![
            hdr("x-forwarded-user", "uid-custom"),
            hdr(
                "x-forwarded-groups",
                "unrelated,admin:kestrel:orchard,gitops:other:cedar",
            ),
        ];
        let caller = extract_caller_identity(&headers, scheme, "kestrel").unwrap();
        assert_eq!(
            caller.groups.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["admin:kestrel:orchard"]
        );
        assert_eq!(
            caller
                .candidate_streams
                .iter()
                .map(StreamName::as_str)
                .collect::<Vec<_>>(),
            vec!["orchard"]
        );
    }

    #[test]
    fn resolves_all_valid_splits_for_hyphen_separated_group_scheme() {
        let scheme = "{factory}-{stream}-{role}";
        let headers = vec![
            hdr("x-forwarded-user", "uid-hyphen"),
            hdr("x-forwarded-groups", "kestrel-foo-bar-baz"),
        ];
        let caller = extract_caller_identity(&headers, scheme, "kestrel").unwrap();
        assert_eq!(
            caller
                .candidate_streams
                .iter()
                .map(StreamName::as_str)
                .collect::<Vec<_>>(),
            vec!["foo", "foo-bar"]
        );
        let foo_bar = StreamName::parse("foo-bar").unwrap();
        assert!(is_stream_app_authorized(
            scheme,
            "kestrel",
            &caller,
            &foo_bar,
            Lifecycle::Active,
            &["baz".to_owned()],
        ));
    }
}
