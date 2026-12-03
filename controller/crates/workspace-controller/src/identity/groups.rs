//! Deterministic canonical `/{factory}/{stream}/{role}` Realm Group derivation, client-side
//! defense-in-depth denylist, and Stream-scoped claim matching (`SPEC.md` §§5.7, 7.1, `#209`).
//!
//! Feature: WS6, WS-UX-4
//!
//! Pure, zero-I/O, 100% domain-neutral (`W7`) helpers ensuring `workspace-controller`:
//! - derives Keycloak Realm Group paths deterministically strictly from `{factory, stream, role}`
//!   under exact `/{factory}/{stream}/{role}` (never accepting free-string paths or traversal),
//! - enforces a client-side defense-in-depth denylist refusing `/forgejo`, `realm-management`,
//!   and OpenTofu-owned platform bootstrap roles (`admin`, `gitops`, `lead`) on any group mutation
//!   in addition to Keycloak FGAP v2,
//! - never reads `enterprise.yaml` or embeds any enterprise-specific unit or role literal.

use std::collections::BTreeSet;

use workspace_model::domain::StreamName;
use workspace_model::quantities::{is_dns_label, is_factory_name};

use crate::identity::IdentityError;

/// Exact canonical 3-segment Realm Group path scheme required for Keycloak Realm Group
/// reconciliation (`SPEC.md` §§4.2, 5.7, 7.1).
pub const CANONICAL_REALM_GROUP_SCHEME: &str = "/{factory}/{stream}/{role}";

/// Platform bootstrap leaf roles owned exclusively by the installation base (OpenTofu-managed
/// platform leaf groups). `workspace-controller` MUST never create, modify, or delete these
/// groups (`#209`, defense-in-depth alongside Keycloak FGAP v2).
pub const PLATFORM_BOOTSTRAP_ROLES: [&str; 3] = ["admin", "gitops", "lead"];

/// Canonical `B3A` elected statutory roles protected by the `MF-7`/`SF-8` partition lock
/// (`BetrVG` / `SGB IX`, `SPEC.md` §§7.1, 8.4, `D-12`). `workspace-controller` MUST NEVER prune
/// these groups or mutate their user memberships.
pub const STATUTORY_B3A_ROLES: [&str; 3] = ["betriebsrat", "sbv", "jav"];

/// Canonical `B4` / Tier-0 control-plane leaf roles protected by the defense-in-depth denylist
/// (`SPEC.md` §7.1, `D-12`). `workspace-controller` MUST NEVER prune these groups or mutate their
/// user memberships.
pub const TIER0_B4_PROTECTED_ROLES: [&str; 8] = [
    "admin",
    "gitops",
    "lead",
    "systemverwaltung",
    "gate-owner",
    "factory-lead",
    "governance",
    "notfall",
];

/// Reserved Keycloak root/client/system segments that `workspace-controller` MUST refuse
/// unconditionally in any group segment or path (`#209`, defense-in-depth alongside FGAP v2).
pub const DENIED_REALM_GROUP_SEGMENTS: [&str; 2] = ["forgejo", "realm-management"];

/// Default blast-radius ceiling on stale Realm Groups pruned in a single Stream reconcile pass (`D-12`).
pub const DEFAULT_MAX_GROUP_PRUNES_PER_PASS: usize = 25;

/// Hard upper bound on configurable `max_group_prunes_per_pass` (`D-12`).
pub const MAX_ALLOWED_GROUP_PRUNES_PER_PASS: usize = 100;

/// Default blast-radius ceiling on stale user group memberships pruned in a single Stream pass (`D-12`).
pub const DEFAULT_MAX_MEMBERSHIP_PRUNES_PER_PASS: usize = 50;

/// Hard upper bound on configurable `max_membership_prunes_per_pass` (`D-12`).
pub const MAX_ALLOWED_MEMBERSHIP_PRUNES_PER_PASS: usize = 500;

/// Protection classification of a Realm Group role slug (`SPEC.md` §7.1, `D-12`, `MF-7`, `SF-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupProtectionClass {
    /// Non-B3A, non-B4, non-platform managed role eligible for desired-set creation, pruning,
    /// and live `e_auth` membership sync.
    Managed,
    /// OpenTofu-owned platform bootstrap role (`admin`, `gitops`, `lead`).
    PlatformBootstrap,
    /// `B3A` elected statutory role (`betriebsrat`, `sbv`, `jav`, or live `e_auth` `B3A`).
    B3aStatutory,
    /// `B4` / Tier-0 control-plane role (`systemverwaltung`, `gate-owner`, `factory-lead`,
    /// `governance`, `notfall`, or live `e_auth` `B4`).
    B4Tier0,
    /// Denied Keycloak system/root segment (`forgejo`, `realm-management`).
    DeniedSegment,
}

impl GroupProtectionClass {
    /// Returns `true` when this group MUST NEVER be created, modified, pruned, or have its user
    /// memberships mutated by `workspace-controller`.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::Managed)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::PlatformBootstrap => "platform-bootstrap",
            Self::B3aStatutory => "b3a-statutory",
            Self::B4Tier0 => "b4-tier0",
            Self::DeniedSegment => "denied-segment",
        }
    }
}

/// Combined static + dynamic (`e_auth`) protection policy for Realm Group pruning and membership
/// sync (`SPEC.md` §7.1, `D-12`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupProtectionPolicy {
    pub extra_b3a_roles: BTreeSet<String>,
    pub extra_b4_roles: BTreeSet<String>,
}

impl GroupProtectionPolicy {
    /// Classifies `role` fail-closed against all static and dynamic (`e_auth`) protection sets.
    #[must_use]
    pub fn classify(&self, role: &str) -> GroupProtectionClass {
        if is_denied_realm_group_segment(role) {
            return GroupProtectionClass::DeniedSegment;
        }
        if is_platform_bootstrap_role(role) {
            return GroupProtectionClass::PlatformBootstrap;
        }
        if is_statutory_b3a_role(role)
            || self
                .extra_b3a_roles
                .iter()
                .any(|r| r.eq_ignore_ascii_case(role))
        {
            return GroupProtectionClass::B3aStatutory;
        }
        if is_tier0_b4_protected_role(role)
            || self
                .extra_b4_roles
                .iter()
                .any(|r| r.eq_ignore_ascii_case(role))
        {
            return GroupProtectionClass::B4Tier0;
        }
        GroupProtectionClass::Managed
    }

    /// Merges live `B3A` and `B4` role sets discovered from `e_auth` into a copy of this policy.
    #[must_use]
    pub fn with_dynamic_protected(
        &self,
        b3a_roles: impl IntoIterator<Item = String>,
        b4_roles: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut merged = self.clone();
        for role in b3a_roles {
            merged.extra_b3a_roles.insert(role.to_ascii_lowercase());
        }
        for role in b4_roles {
            merged.extra_b4_roles.insert(role.to_ascii_lowercase());
        }
        merged
    }
}

/// Observed direct child Realm Group returned by Keycloak `GET /groups/{parent_id}/children`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExistingStreamChildGroup {
    pub id: String,
    pub name: String,
    pub path: String,
    pub parent_id: Option<String>,
    pub sub_group_count: u64,
}

/// Deterministic FGAP v2 desired-set Realm Group reconciliation plan (`SPEC.md` §7.1, `D-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmGroupDesiredSetPlan {
    pub factory: String,
    pub stream: String,
    pub parent_path: String,
    /// Managed non-protected leaf groups missing in Keycloak (to create via `POST /children`).
    pub to_create: Vec<CanonicalRealmGroup>,
    /// Managed non-protected leaf groups already present and desired.
    pub kept_desired: Vec<CanonicalRealmGroup>,
    /// Stale non-protected leaf groups eligible for pruning (`DELETE /groups/{id}`).
    pub to_prune: Vec<ExistingStreamChildGroup>,
    /// Protected groups (`PlatformBootstrap`, `B3A`, `B4`, `DeniedSegment`) preserved untouched.
    pub skipped_protected: Vec<(String, GroupProtectionClass)>,
    /// Optional reason why pruning was intentionally skipped (e.g. `empty_desired_roles`).
    pub prune_skipped_reason: Option<&'static str>,
}

/// Pure total Kani-verifiable classifier proving `B3A`, `B4`, `PlatformBootstrap`, `DeniedSegment`,
/// subgroup parents, non-canonical paths, wrong parents, and empty desired sets NEVER allow
/// pruning (`SPEC.md` §7.1, `D-12`).
#[must_use]
pub const fn is_realm_group_prune_permitted(
    protection: GroupProtectionClass,
    in_desired_set: bool,
    has_subgroups: bool,
    path_matches_canonical_leaf: bool,
    parent_id_matches: bool,
    prune_enabled: bool,
    desired_source_non_empty: bool,
) -> bool {
    matches!(protection, GroupProtectionClass::Managed)
        && !in_desired_set
        && !has_subgroups
        && path_matches_canonical_leaf
        && parent_id_matches
        && prune_enabled
        && desired_source_non_empty
}

/// Pure total Kani-verifiable classifier proving `B3A`, `B4`, `PlatformBootstrap`, `DeniedSegment`,
/// non-canonical paths, and unhealthy/stale `e_auth` snapshots NEVER allow Keycloak user group
/// membership mutation (`SPEC.md` §7.1, `D-12`).
#[must_use]
pub const fn is_realm_group_membership_sync_permitted(
    protection: GroupProtectionClass,
    path_matches_canonical_leaf: bool,
    e_auth_healthy_and_fresh: bool,
) -> bool {
    matches!(protection, GroupProtectionClass::Managed)
        && path_matches_canonical_leaf
        && e_auth_healthy_and_fresh
}

/// Deterministically derived canonical 3-segment Keycloak Realm Group under `/{factory}/{stream}/{role}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalRealmGroup {
    factory: String,
    stream: String,
    role: String,
    parent_path: String,
    full_path: String,
}

impl CanonicalRealmGroup {
    /// Validated installation Factory root slug.
    #[must_use]
    pub fn factory(&self) -> &str {
        &self.factory
    }

    /// Validated Stream parent slug.
    #[must_use]
    pub fn stream(&self) -> &str {
        &self.stream
    }

    /// Validated leaf role slug.
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Canonical 2-segment parent group path (`/{factory}/{stream}`, owned by the installation base).
    #[must_use]
    pub fn parent_path(&self) -> &str {
        &self.parent_path
    }

    /// Canonical 3-segment leaf group path (`/{factory}/{stream}/{role}`).
    #[must_use]
    pub fn full_path(&self) -> &str {
        &self.full_path
    }
}

/// Deterministic reconciliation plan partitioning a Stream's declared roles into OpenTofu-owned
/// platform bootstrap roles (skipped) and controller-reconcilable leaf Realm Groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmGroupReconcilePlan {
    pub factory: String,
    pub stream: String,
    pub parent_path: String,
    pub controller_groups: Vec<CanonicalRealmGroup>,
    pub skipped_platform_roles: Vec<String>,
}

/// Returns `true` when `role` matches one of the OpenTofu-owned platform bootstrap roles
/// (`admin`, `gitops`, `lead`), case-insensitively.
#[must_use]
pub fn is_platform_bootstrap_role(role: &str) -> bool {
    PLATFORM_BOOTSTRAP_ROLES
        .iter()
        .any(|reserved| role.eq_ignore_ascii_case(reserved))
}

/// Returns `true` when `role` matches one of the canonical `B3A` elected statutory roles
/// (`betriebsrat`, `sbv`, `jav`), case-insensitively (`MF-7`, `SF-8`, `D-12`).
#[must_use]
pub fn is_statutory_b3a_role(role: &str) -> bool {
    STATUTORY_B3A_ROLES
        .iter()
        .any(|reserved| role.eq_ignore_ascii_case(reserved))
}

/// Returns `true` when `role` matches one of the canonical `B4` / Tier-0 control-plane protected
/// roles, case-insensitively (`D-12`).
#[must_use]
pub fn is_tier0_b4_protected_role(role: &str) -> bool {
    TIER0_B4_PROTECTED_ROLES
        .iter()
        .any(|reserved| role.eq_ignore_ascii_case(reserved))
}

/// Returns `true` when `segment` matches a denied Keycloak root/system segment (`forgejo` or
/// `realm-management`), case-insensitively.
#[must_use]
pub fn is_denied_realm_group_segment(segment: &str) -> bool {
    DENIED_REALM_GROUP_SEGMENTS
        .iter()
        .any(|denied| segment.eq_ignore_ascii_case(denied))
}

/// Validates that `group_scheme` equals the exact canonical 3-segment scheme
/// `/{factory}/{stream}/{role}` required for deterministic Keycloak Realm Group reconciliation.
pub fn validate_canonical_group_scheme(group_scheme: &str) -> Result<(), IdentityError> {
    if group_scheme == CANONICAL_REALM_GROUP_SCHEME {
        Ok(())
    } else {
        Err(IdentityError::InvalidConfig {
            field: "groupScheme",
            reason: "canonical Realm Group reconciliation requires exact groupScheme `/{factory}/{stream}/{role}`",
        })
    }
}

/// Validates `{factory}` and `{stream}` and derives the canonical 2-segment Stream prefix
/// `/{factory}/{stream}/` used for Stream-scoped canonical group-path matching.
pub fn stream_canonical_group_prefix(
    group_scheme: &str,
    factory: &str,
    stream: &StreamName,
) -> Result<String, IdentityError> {
    validate_canonical_group_scheme(group_scheme)?;
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;
    Ok(format!("/{factory}/{}/", stream.as_str()))
}

/// Deterministically derives a canonical 3-segment Realm Group `/{factory}/{stream}/{role}` from
/// validated RFC 1123 slugs, rejecting traversal, free-string paths, and denied system segments.
///
/// Note: platform bootstrap roles (`admin`, `gitops`, `lead`) may be derived for read/claim
/// matching; call [`assert_group_mutation_allowed`] before any Keycloak Admin API mutation.
pub fn derive_canonical_realm_group(
    group_scheme: &str,
    factory: &str,
    stream: &StreamName,
    role: &str,
) -> Result<CanonicalRealmGroup, IdentityError> {
    validate_canonical_group_scheme(group_scheme)?;
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;
    validate_role_segment(role)?;

    let stream_str = stream.as_str();
    let parent_path = format!("/{factory}/{stream_str}");
    let full_path = format!("{parent_path}/{role}");
    Ok(CanonicalRealmGroup {
        factory: factory.to_owned(),
        stream: stream_str.to_owned(),
        role: role.to_owned(),
        parent_path,
        full_path,
    })
}

/// Defense-in-depth client-side guard enforced immediately before ANY Keycloak Realm Group
/// create, modify, or delete call.
///
/// Unconditionally refuses:
/// - any path or segment under `/forgejo` or referencing `realm-management`,
/// - any platform bootstrap role (`admin`, `gitops`, `lead`),
/// - any free-string path, traversal (`..`), non-canonical depth, or non-RFC-1123 slug.
pub fn assert_group_mutation_allowed(group: &CanonicalRealmGroup) -> Result<(), IdentityError> {
    validate_factory_segment(&group.factory)?;
    let stream = StreamName::parse(&group.stream).map_err(|_| IdentityError::InvalidConfig {
        field: "stream",
        reason: "must be a valid Stream name for Realm Group reconciliation",
    })?;
    validate_stream_segment(&stream)?;
    validate_role_segment(&group.role)?;

    if is_platform_bootstrap_role(&group.role) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: group.full_path.clone(),
            reason: "platform bootstrap roles (`admin`, `gitops`, `lead`) are owned by the installation base and never mutated by workspace-controller",
        });
    }

    let expected_parent = format!("/{}/{}", group.factory, group.stream);
    let expected_full = format!("{expected_parent}/{}", group.role);
    if group.parent_path != expected_parent || group.full_path != expected_full {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: group.full_path.clone(),
            reason: "Realm Group path must match canonical `/{factory}/{stream}/{role}`",
        });
    }

    assert_raw_group_path_not_denied(&group.full_path)
}

/// Defense-in-depth raw path guard refusing any group path that targets `/forgejo`,
/// `realm-management`, OpenTofu-owned platform bootstrap roles (`admin`, `gitops`, `lead`),
/// top-level or 2-segment parent groups, traversal, or non-RFC-1123 slugs.
pub fn assert_raw_group_path_not_denied(path: &str) -> Result<(), IdentityError> {
    if !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains("..")
        || path.contains('\\')
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: path.to_owned(),
            reason: "Realm Group path contains forbidden syntax, whitespace, or traversal",
        });
    }

    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    for seg in &segments {
        if is_denied_realm_group_segment(seg) {
            return Err(IdentityError::ForbiddenRealmGroup {
                target: path.to_owned(),
                reason: "Realm Group path targets forbidden `/forgejo` or `realm-management` namespace",
            });
        }
    }

    if segments.len() != 3 {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: path.to_owned(),
            reason: "workspace-controller may only reconcile 3-segment leaf groups `/{factory}/{stream}/{role}`",
        });
    }

    let (factory, stream, role) = (segments[0], segments[1], segments[2]);
    if !is_factory_name(factory) || StreamName::parse(stream).is_err() || !is_dns_label(role) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: path.to_owned(),
            reason: "Realm Group segments must be strict lowercase RFC 1123 slugs",
        });
    }

    if is_platform_bootstrap_role(role) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: path.to_owned(),
            reason: "platform bootstrap roles (`admin`, `gitops`, `lead`) are owned by the installation base and never mutated by workspace-controller",
        });
    }

    Ok(())
}

/// Validates a Stream's declared roles (strict RFC 1123 slugs + denylist) and produces a sorted,
/// deduplicated [`RealmGroupReconcilePlan`] skipping OpenTofu-owned platform bootstrap roles
/// (`admin`, `gitops`, `lead`) and deriving canonical `/{factory}/{stream}/{role}` entries for
/// every remaining role.
pub fn plan_stream_realm_groups(
    group_scheme: &str,
    factory: &str,
    stream: &StreamName,
    declared_roles: &[String],
) -> Result<RealmGroupReconcilePlan, IdentityError> {
    validate_canonical_group_scheme(group_scheme)?;
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;

    let mut controller_set = BTreeSet::new();
    let mut skipped_set = BTreeSet::new();

    for role in declared_roles {
        validate_role_segment(role)?;
        if is_platform_bootstrap_role(role) {
            skipped_set.insert(role.clone());
            continue;
        }
        let group = derive_canonical_realm_group(group_scheme, factory, stream, role)?;
        assert_group_mutation_allowed(&group)?;
        controller_set.insert(group);
    }

    let parent_path = format!("/{factory}/{}", stream.as_str());
    Ok(RealmGroupReconcilePlan {
        factory: factory.to_owned(),
        stream: stream.as_str().to_owned(),
        parent_path,
        controller_groups: controller_set.into_iter().collect(),
        skipped_platform_roles: skipped_set.into_iter().collect(),
    })
}

/// Defense-in-depth client-side guard enforced immediately before ANY Keycloak
/// `DELETE /groups/{child_id}` pruning call (`SPEC.md` §7.1, `D-12`, `MF-7`, `SF-8`).
///
/// Unconditionally refuses deleting any `B3A` statutory group, `B4` Tier-0 group, platform
/// bootstrap group, `/forgejo`, `realm-management`, non-leaf group (`sub_group_count > 0`),
/// mismatched parent group, or non-canonical path.
pub fn assert_group_prune_allowed(
    factory: &str,
    stream: &StreamName,
    parent_gid: &str,
    child: &ExistingStreamChildGroup,
    protection: &GroupProtectionPolicy,
) -> Result<(), IdentityError> {
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;

    let class = protection.classify(&child.name);
    let expected_path = format!("/{factory}/{}/{}", stream.as_str(), child.name);
    let path_matches = child.path == expected_path
        && is_dns_label(&child.name)
        && assert_raw_group_path_not_denied(&child.path).is_ok();
    let parent_matches = !parent_gid.is_empty() && child.parent_id.as_deref() == Some(parent_gid);

    if !is_realm_group_prune_permitted(
        class,
        false,
        child.sub_group_count > 0,
        path_matches,
        parent_matches,
        true,
        true,
    ) {
        let reason = match class {
            GroupProtectionClass::B3aStatutory => {
                "B3A elected statutory Realm Groups (`betriebsrat`, `sbv`, `jav`, or live e_auth B3A) are partition-locked and NEVER pruned by workspace-controller"
            }
            GroupProtectionClass::B4Tier0 => {
                "B4 / Tier-0 control-plane Realm Groups are protected and NEVER pruned by workspace-controller"
            }
            GroupProtectionClass::PlatformBootstrap => {
                "platform bootstrap roles (`admin`, `gitops`, `lead`) are owned by the installation base and NEVER pruned by workspace-controller"
            }
            GroupProtectionClass::DeniedSegment => {
                "Realm Group targets forbidden `/forgejo` or `realm-management` namespace"
            }
            GroupProtectionClass::Managed if child.sub_group_count > 0 => {
                "Realm Group has nested subgroups and MUST NOT be pruned"
            }
            GroupProtectionClass::Managed if !parent_matches => {
                "Realm Group parentId does not match the canonical `/{factory}/{stream}` parent group"
            }
            GroupProtectionClass::Managed => {
                "Realm Group path failed canonical `/{factory}/{stream}/{role}` leaf verification"
            }
        };
        return Err(IdentityError::ForbiddenRealmGroup {
            target: child.path.clone(),
            reason,
        });
    }

    Ok(())
}

/// Defense-in-depth client-side guard enforced immediately before ANY Keycloak user group
/// membership mutation (`PUT`/`DELETE /users/{uid}/groups/{gid}`, `SPEC.md` §7.1, `D-12`).
///
/// Unconditionally refuses touching memberships of `B3A` statutory groups, `B4` Tier-0 groups,
/// platform bootstrap groups, `/forgejo`, `realm-management`, or non-canonical paths.
pub fn assert_group_membership_sync_allowed(
    factory: &str,
    stream: &StreamName,
    role: &str,
    group_path: &str,
    protection: &GroupProtectionPolicy,
) -> Result<(), IdentityError> {
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;
    validate_role_segment(role)?;

    let class = protection.classify(role);
    let expected_path = format!("/{factory}/{}/{role}", stream.as_str());
    let path_matches =
        group_path == expected_path && assert_raw_group_path_not_denied(group_path).is_ok();

    if !is_realm_group_membership_sync_permitted(class, path_matches, true) {
        let reason = match class {
            GroupProtectionClass::B3aStatutory => {
                "B3A elected statutory group memberships are partition-locked and NEVER mutated by workspace-controller"
            }
            GroupProtectionClass::B4Tier0 => {
                "B4 / Tier-0 group memberships are protected and NEVER mutated by workspace-controller"
            }
            GroupProtectionClass::PlatformBootstrap => {
                "platform bootstrap group memberships are owned by the installation base and NEVER mutated by workspace-controller"
            }
            GroupProtectionClass::DeniedSegment => {
                "Realm Group targets forbidden `/forgejo` or `realm-management` namespace"
            }
            GroupProtectionClass::Managed => {
                "Realm Group path failed canonical `/{factory}/{stream}/{role}` verification"
            }
        };
        return Err(IdentityError::ForbiddenRealmGroup {
            target: group_path.to_owned(),
            reason,
        });
    }

    Ok(())
}

/// Computes a deterministic FGAP v2 desired-set Realm Group reconciliation plan (`to_create`,
/// `kept_desired`, `to_prune`, `skipped_protected`) respecting the `B3A` partition lock, `B4`
/// Tier-0 denylist, platform bootstrap denylist, subgroup safety, and empty-desired-set protection
/// (`SPEC.md` §7.1, `D-12`).
#[allow(
    clippy::too_many_arguments,
    reason = "pure deterministic desired-set planner separating policy, existing state, and flags cleanly"
)]
pub fn plan_stream_realm_group_desired_set(
    group_scheme: &str,
    factory: &str,
    stream: &StreamName,
    parent_gid: &str,
    declared_roles: &[String],
    existing_children: &[ExistingStreamChildGroup],
    protection: &GroupProtectionPolicy,
    prune_enabled: bool,
) -> Result<RealmGroupDesiredSetPlan, IdentityError> {
    validate_canonical_group_scheme(group_scheme)?;
    validate_factory_segment(factory)?;
    validate_stream_segment(stream)?;

    let mut desired_managed: BTreeSet<CanonicalRealmGroup> = BTreeSet::new();
    let mut skipped_protected_map: std::collections::BTreeMap<String, GroupProtectionClass> =
        std::collections::BTreeMap::new();

    for role in declared_roles {
        validate_role_segment(role)?;
        let class = protection.classify(role);
        if class.is_protected() {
            skipped_protected_map.insert(role.clone(), class);
            continue;
        }
        let group = derive_canonical_realm_group(group_scheme, factory, stream, role)?;
        assert_group_mutation_allowed(&group)?;
        desired_managed.insert(group);
    }

    let parent_path = format!("/{factory}/{}", stream.as_str());
    let desired_role_names: BTreeSet<&str> = desired_managed
        .iter()
        .map(CanonicalRealmGroup::role)
        .collect();
    let existing_names: BTreeSet<&str> =
        existing_children.iter().map(|c| c.name.as_str()).collect();

    let mut to_create = Vec::new();
    let mut kept_desired = Vec::new();
    for group in &desired_managed {
        if existing_names.contains(group.role()) {
            kept_desired.push(group.clone());
        } else {
            to_create.push(group.clone());
        }
    }

    let desired_source_non_empty = !declared_roles.is_empty();
    let prune_skipped_reason = if !prune_enabled {
        Some("pruning_disabled")
    } else if !desired_source_non_empty {
        Some("empty_desired_roles")
    } else {
        None
    };

    let mut sorted_existing: Vec<ExistingStreamChildGroup> = existing_children.to_vec();
    sorted_existing.sort();

    let mut to_prune = Vec::new();
    for child in sorted_existing {
        let class = protection.classify(&child.name);
        if class.is_protected() {
            skipped_protected_map.insert(child.name.clone(), class);
            continue;
        }
        let expected_path = format!("{parent_path}/{}", child.name);
        let path_matches = child.path == expected_path
            && is_dns_label(&child.name)
            && assert_raw_group_path_not_denied(&child.path).is_ok();
        let parent_matches =
            !parent_gid.is_empty() && child.parent_id.as_deref() == Some(parent_gid);
        let in_desired = desired_role_names.contains(child.name.as_str());

        if is_realm_group_prune_permitted(
            class,
            in_desired,
            child.sub_group_count > 0,
            path_matches,
            parent_matches,
            prune_enabled,
            desired_source_non_empty,
        ) {
            to_prune.push(child);
        }
    }

    Ok(RealmGroupDesiredSetPlan {
        factory: factory.to_owned(),
        stream: stream.as_str().to_owned(),
        parent_path,
        to_create,
        kept_desired,
        to_prune,
        skipped_protected: skipped_protected_map.into_iter().collect(),
        prune_skipped_reason,
    })
}

/// Validates that `prefix` is a safe canonical 2-segment Stream prefix `/{factory}/{stream}/`
/// outside denied system namespaces (`/forgejo`, `realm-management`).
#[must_use]
pub fn is_valid_canonical_stream_prefix(prefix: &str) -> bool {
    let Some(inner) = prefix.strip_prefix('/').and_then(|s| s.strip_suffix('/')) else {
        return false;
    };
    let mut parts = inner.split('/');
    let (Some(factory), Some(stream), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    is_factory_name(factory)
        && StreamName::parse(stream).is_ok()
        && !is_denied_realm_group_segment(factory)
        && !is_denied_realm_group_segment(stream)
}

/// Extracts the exact leaf role slug from a canonical Realm Group claim path
/// `/{factory}/{stream}/{role}` when it matches `expected_prefix` (`/{factory}/{stream}/`),
/// returning `None` for any foreign Stream, denied segment, nested sub-path, traversal, or
/// non-canonical/bare string.
#[must_use]
pub fn match_canonical_stream_role<'a>(
    group_path: &'a str,
    expected_prefix: &str,
) -> Option<&'a str> {
    if !is_valid_canonical_stream_prefix(expected_prefix) {
        return None;
    }
    let role = group_path.strip_prefix(expected_prefix)?;
    if is_dns_label(role) && !is_denied_realm_group_segment(role) {
        Some(role)
    } else {
        None
    }
}

fn validate_factory_segment(factory: &str) -> Result<(), IdentityError> {
    if is_denied_realm_group_segment(factory) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: format!("/{factory}"),
            reason: "factory segment must never target `/forgejo` or `realm-management`",
        });
    }
    if !is_factory_name(factory) {
        return Err(IdentityError::InvalidConfig {
            field: "factoryName",
            reason: "must be a valid RFC 1123 DNS label of at most 30 characters without dots",
        });
    }
    Ok(())
}

fn validate_stream_segment(stream: &StreamName) -> Result<(), IdentityError> {
    if is_denied_realm_group_segment(stream.as_str()) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: stream.as_str().to_owned(),
            reason: "stream segment must never target `forgejo` or `realm-management`",
        });
    }
    Ok(())
}

fn validate_role_segment(role: &str) -> Result<(), IdentityError> {
    if is_denied_realm_group_segment(role) {
        return Err(IdentityError::ForbiddenRealmGroup {
            target: role.to_owned(),
            reason: "role segment must never target `forgejo` or `realm-management`",
        });
    }
    if !is_dns_label(role) {
        return Err(IdentityError::InvalidConfig {
            field: "applicationRoles",
            reason: "role key must be a strict lowercase RFC 1123 DNS label (no paths, traversal, or uppercase)",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_plan_skips_platform_bootstrap_roles_and_sorts_deduplicates_enterprise_roles() {
        let stream = StreamName::parse("alpha").unwrap();
        let roles = vec![
            "admin".to_owned(),
            "reviewer".to_owned(),
            "gitops".to_owned(),
            "analyst".to_owned(),
            "reviewer".to_owned(),
            "lead".to_owned(),
        ];
        let plan =
            plan_stream_realm_groups(CANONICAL_REALM_GROUP_SCHEME, "werkhof", &stream, &roles)
                .unwrap();
        assert_eq!(plan.parent_path, "/werkhof/alpha");
        assert_eq!(
            plan.skipped_platform_roles,
            vec!["admin".to_owned(), "gitops".to_owned(), "lead".to_owned()]
        );
        let paths: Vec<&str> = plan
            .controller_groups
            .iter()
            .map(CanonicalRealmGroup::full_path)
            .collect();
        assert_eq!(
            paths,
            vec!["/werkhof/alpha/analyst", "/werkhof/alpha/reviewer"]
        );
    }

    #[test]
    fn denylist_refuses_forgejo_realm_management_platform_roles_and_traversal() {
        let alpha = StreamName::parse("alpha").unwrap();

        // Forbidden factory segments.
        for bad_factory in ["forgejo", "Forgejo", "realm-management", "Realm-Management"] {
            let err = plan_stream_realm_groups(
                CANONICAL_REALM_GROUP_SCHEME,
                bad_factory,
                &alpha,
                &["analyst".to_owned()],
            )
            .unwrap_err();
            assert_eq!(err.code(), "identity-forbidden-realm-group");
        }

        // Forbidden stream segments.
        for bad_stream in ["forgejo", "realm-management"] {
            let s = StreamName::parse(bad_stream).unwrap();
            let err = plan_stream_realm_groups(
                CANONICAL_REALM_GROUP_SCHEME,
                "werkhof",
                &s,
                &["analyst".to_owned()],
            )
            .unwrap_err();
            assert_eq!(err.code(), "identity-forbidden-realm-group");
        }

        // Forbidden role segments in declared roles.
        for bad_role in ["forgejo", "Forgejo", "realm-management", "REALM-MANAGEMENT"] {
            let err = plan_stream_realm_groups(
                CANONICAL_REALM_GROUP_SCHEME,
                "werkhof",
                &alpha,
                &[bad_role.to_owned()],
            )
            .unwrap_err();
            assert_eq!(err.code(), "identity-forbidden-realm-group");
        }

        // Free-string paths, traversal, uppercase, and invalid slugs rejected fail-closed.
        for bad_role in [
            "/werkhof/alpha/analyst",
            "../forgejo",
            "a/b",
            "analyst/nested",
            "Analyst",
            "role with space",
            "",
            "-bad",
            "bad-",
            "bad_underscore",
            "bad.dot",
        ] {
            let err = plan_stream_realm_groups(
                CANONICAL_REALM_GROUP_SCHEME,
                "werkhof",
                &alpha,
                &[bad_role.to_owned()],
            )
            .unwrap_err();
            assert_eq!(err.code(), "identity-config-invalid", "role={bad_role}");
        }

        // Non-canonical groupScheme rejected fail-closed.
        for bad_scheme in [
            "/custom/{factory}/{stream}/{role}",
            "/{factory}/{stream}/{role}/extra",
            "/{factory}/{role}",
            "{factory}:{stream}:{role}",
            "/{factory}/{stream}/../forgejo/{role}",
        ] {
            let err =
                plan_stream_realm_groups(bad_scheme, "werkhof", &alpha, &["analyst".to_owned()])
                    .unwrap_err();
            assert_eq!(err.code(), "identity-config-invalid", "scheme={bad_scheme}");
        }

        // Direct mutation guard refuses platform bootstrap roles even when validly derived.
        for platform_role in ["admin", "gitops", "lead"] {
            let grp = derive_canonical_realm_group(
                CANONICAL_REALM_GROUP_SCHEME,
                "werkhof",
                &alpha,
                platform_role,
            )
            .unwrap();
            let err = assert_group_mutation_allowed(&grp).unwrap_err();
            assert_eq!(err.code(), "identity-forbidden-realm-group");
        }

        // Raw path guard refuses /forgejo, realm-management, parent/root paths, traversal, platform roles.
        for forbidden_path in [
            "/forgejo",
            "/forgejo/alpha/analyst",
            "/Forgejo/alpha/analyst",
            "/werkhof/forgejo/analyst",
            "/werkhof/alpha/forgejo",
            "/realm-management",
            "/werkhof/realm-management/analyst",
            "/werkhof/alpha/realm-management",
            "/werkhof/alpha/admin",
            "/werkhof/alpha/gitops",
            "/werkhof/alpha/lead",
            "/werkhof",
            "/werkhof/alpha",
            "/werkhof/alpha/analyst/nested",
            "werkhof/alpha/analyst",
            "/werkhof/alpha/analyst/",
            "/werkhof/../forgejo/analyst",
            "/werkhof//alpha/analyst",
        ] {
            let err = assert_raw_group_path_not_denied(forbidden_path).unwrap_err();
            assert_eq!(
                err.code(),
                "identity-forbidden-realm-group",
                "path={forbidden_path}"
            );
        }

        assert!(assert_raw_group_path_not_denied("/werkhof/alpha/analyst").is_ok());
    }

    #[test]
    fn canonical_stream_role_matching_enforces_exact_stream_prefix_and_slug() {
        let prefix = "/werkhof/alpha/";
        assert_eq!(
            match_canonical_stream_role("/werkhof/alpha/admin", prefix),
            Some("admin")
        );
        assert_eq!(
            match_canonical_stream_role("/werkhof/alpha/analyst", prefix),
            Some("analyst")
        );
        for rejected in [
            "/werkhof/beta/admin",
            "/other/alpha/admin",
            "/forgejo",
            "/werkhof/alpha/forgejo",
            "/werkhof/alpha/realm-management",
            "/werkhof/alpha/admin/nested",
            "/werkhof/alpha/",
            "admin",
            "/werkhof/alpha/../beta/admin",
            "/werkhof/alpha/Admin",
        ] {
            assert_eq!(
                match_canonical_stream_role(rejected, prefix),
                None,
                "path={rejected}"
            );
        }
        // Invalid or denied prefix always fails closed.
        for bad_prefix in [
            "",
            "/",
            "/werkhof/alpha",
            "/forgejo/alpha/",
            "/werkhof/realm-management/",
            "/werkhof/alpha/extra/",
            "werkhof/alpha/",
        ] {
            assert_eq!(
                match_canonical_stream_role("/werkhof/alpha/admin", bad_prefix),
                None,
                "prefix={bad_prefix}"
            );
        }
    }
}
