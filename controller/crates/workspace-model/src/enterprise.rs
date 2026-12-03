//! Typed models and validators for W2 enterprise binding (`enterprise/<enterprise>.yaml`) and
//! generated kernel values (`kernel/enterprise.generated.yaml`) (`SPEC.md` §§8.4, 8.5).
//!
//! Feature: WS-ENT-2, WS-ENT-1
//!
//! Enforces strict single-writer separation (`W6`), universality (`W7`), exact YAML `null`
//! preservation vs Helm `coalesceTables` prohibition, `spiffe://` subject exclusion, unique
//! `accounts[].forge` logins (`nexus_v2#207`), strict `declarations.calls` allow-listing
//! (`nexus_v2#206`), and canonical RFC 8785 authority sizing (`<= 786,423` bytes on `head`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::MAX_DNS_LABEL_LEN;
use crate::adapter::{decode_hex_32, is_known_weak_ed25519_point};
use crate::canonical::{
    MAX_CANONICAL_AUTHORITY_BYTES, MAX_CANONICAL_SIGNED_INT, canonical_json_bytes,
};
use crate::declarations::{TreeSide, ValidationFinding};
use crate::domain::validate_rfc1035_label;
use crate::quantities::{is_spiffe_id, spiffe_path, spiffe_trust_domain};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};

/// Required `schema` constant in `enterprise/<enterprise>.yaml` (`SPEC.md` §8.4).
pub const ENTERPRISE_SCHEMA_VERSION: &str = "enterprise/v1";

/// Sole permitted regular filename under `kernel/` in `git.declarationRepo` (`SPEC.md` §8.4, `W6`).
pub const KERNEL_GENERATED_FILENAME: &str = "enterprise.generated.yaml";

/// Full repository-relative path of the generated kernel values overlay (`SPEC.md` §8.4).
pub const KERNEL_GENERATED_REPO_PATH: &str = "kernel/enterprise.generated.yaml";

/// Literal object key emitted in `CodeGateRequest.objects` whenever any `enterprise/<name>.yaml`
/// changes (`SPEC.md` §8.4). Concrete `enterprise/<name>.yaml` paths are NEVER emitted.
pub const ENTERPRISE_GATE_OBJECT_KEY: &str = "enterprise/*";

/// Allowed top-level keys of `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4).
///
/// Every other top-level key in `nexus-kernel`'s `values.schema.json` (plus `installationCalls`
/// from `nexus_v2#207` and any unknown key) belongs strictly to installation `valuesObject` or the
/// chart and is refused fail-closed.
pub const ALLOWED_KERNEL_GENERATED_TOP_LEVEL_KEYS: &[&str] = &["declarations", "streams"];

/// Allowed keys inside `declarations` of `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4).
///
/// Coordinator note (W2): `declarations.principles` is intentionally excluded from this allow-list
/// today because `nexus-enterprise`'s lowering emits no principles yet and `kernel-shell::gate::authority`
/// does not judge `principles` (`SPEC.md` §8.4 *Ungated `declarations.principles` boundary*). It is
/// the one member expected to follow the lowering once lowering emits principles AND `kind: "authority"`
/// gates its `principle` count.
pub const ALLOWED_KERNEL_GENERATED_DECLARATION_KEYS: &[&str] = &[
    "authority",
    "capabilities",
    "new_runs",
    "rule_sets",
    "rule_signatures",
    "flow",
    "calls",
    "bindings",
    "adapters",
    "views",
    "four_eyes",
    "duties",
    "inbound",
    "questions",
    "tables",
];

/// Allowed top-level keys inside `declarations.authority` (`nexus_v2` `kernel-load/src/authority.rs`,
/// extended with S2 Org-Derived Authority keys per `SPEC.md` §8.4, `MF-7`, `SF-8`).
pub const ALLOWED_AUTHORITY_KEYS: &[&str] = &[
    "capabilities",
    "rows",
    "limits",
    "accounts",
    "groups",
    "exceptions",
    "longest_term",
    "units",
    "role_specs",
    "statutory_partitions",
    "dynamic_unit_templates",
    "birthright_rules",
    "sod_rules",
];

/// Canonical `B3A` elected statutory roles protected by the `MF-7`/`SF-8` partition lock
/// (`BetrVG` / `SGB IX`, `SPEC.md` §8.4).
pub const CANONICAL_B3A_ROLES: &[&str] = &["betriebsrat", "sbv", "jav"];

/// Canonical `B3B` appointed oversight roles (`SF-8`, `SPEC.md` §8.4).
pub const CANONICAL_B3B_ROLES: &[&str] = &["datenschutzbeauftragter", "interne-revision"];

/// Canonical `B4` / Tier-0 root organizational units under which dynamic project units are
/// strictly forbidden (`MF-7`, `FORBID_TIER0_ROOT`, `SPEC.md` §8.4).
pub const CANONICAL_B4_ROOT_UNITS: &[&str] = &["alle"];

/// Returns `true` iff `role` is one of the canonical `B3A` elected statutory roles
/// (`betriebsrat`, `sbv`, `jav`).
#[must_use]
pub fn is_canonical_b3a_role(role: &str) -> bool {
    CANONICAL_B3A_ROLES.contains(&role)
}

/// Returns `true` iff `role` is one of the canonical `B3B` appointed oversight roles
/// (`datenschutzbeauftragter`, `interne-revision`).
#[must_use]
pub fn is_canonical_b3b_role(role: &str) -> bool {
    CANONICAL_B3B_ROLES.contains(&role)
}

/// Returns `true` iff `unit` is a canonical Tier-0 root unit (`alle`).
#[must_use]
pub fn is_canonical_b4_root_unit(unit: &str) -> bool {
    CANONICAL_B4_ROOT_UNITS.contains(&unit)
}

/// Four-bucket S2 Org-Derived Authority classification (`MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleBucket {
    B1Birthright,
    B2Discretionary,
    B3aElectedStatutory,
    B3bAppointedOversight,
    B4Tier0ControlPlane,
}

impl RoleBucket {
    /// Parses canonical S2 bucket names (`B1_Birthright` .. `B4_Tier0ControlPlane`) and short
    /// aliases (`B1` .. `B4`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "B1_Birthright" | "B1" => Some(Self::B1Birthright),
            "B2_Discretionary" | "B2" => Some(Self::B2Discretionary),
            "B3A_ElectedStatutory" | "B3A" => Some(Self::B3aElectedStatutory),
            "B3B_AppointedOversight" | "B3B" => Some(Self::B3bAppointedOversight),
            "B4_Tier0ControlPlane" | "B4" => Some(Self::B4Tier0ControlPlane),
            _ => None,
        }
    }

    /// Canonical serialized bucket string (`SPEC.md` §8.4).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::B1Birthright => "B1_Birthright",
            Self::B2Discretionary => "B2_Discretionary",
            Self::B3aElectedStatutory => "B3A_ElectedStatutory",
            Self::B3bAppointedOversight => "B3B_AppointedOversight",
            Self::B4Tier0ControlPlane => "B4_Tier0ControlPlane",
        }
    }

    /// Returns `true` for `B3A_ElectedStatutory`.
    #[must_use]
    pub const fn is_b3a(self) -> bool {
        matches!(self, Self::B3aElectedStatutory)
    }

    /// Returns `true` for `B4_Tier0ControlPlane`.
    #[must_use]
    pub const fn is_b4(self) -> bool {
        matches!(self, Self::B4Tier0ControlPlane)
    }

    /// Returns `true` for buckets that are strictly non-delegable (`B3A`, `B3B`, `B4`).
    #[must_use]
    pub const fn is_non_delegable(self) -> bool {
        matches!(
            self,
            Self::B3aElectedStatutory | Self::B3bAppointedOversight | Self::B4Tier0ControlPlane
        )
    }
}

/// Delegation transfer mode declared on an S2 role (`MF-7`, `SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegMode {
    None,
    Transfer,
    DualNotifiedGrant,
}

impl DelegMode {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "None" | "none" => Some(Self::None),
            "Transfer" | "transfer" => Some(Self::Transfer),
            "DualNotifiedGrant" | "dual_notified_grant" => Some(Self::DualNotifiedGrant),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Transfer => "Transfer",
            Self::DualNotifiedGrant => "DualNotifiedGrant",
        }
    }
}

/// Organizational unit kind (`N42`, `MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    Static,
    Project,
    Service,
}

impl UnitKind {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "static" => Some(Self::Static),
            "project" => Some(Self::Project),
            "service" => Some(Self::Service),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Project => "project",
            Self::Service => "service",
        }
    }

    /// Returns `true` when this unit kind represents a dynamic project unit (`MF-7`).
    #[must_use]
    pub const fn is_project(self) -> bool {
        matches!(self, Self::Project)
    }
}

/// One validated Ed25519 partition co-signature public key inside
/// `enterprise.statutoryPartitions.<partition>.{cosign_keys,wahlvorstand_keys}[]` or
/// `enterprise.roles.<role>.partition_keys[]` (`MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionKeySpec {
    /// JSON Pointer to the `public` field for accurate span reporting during cryptographic checks.
    pub pointer: String,
    pub id: String,
    pub public: [u8; 32],
}

/// Validated S2 role specification inside `enterprise.roles.<role>` or
/// `declarations.authority.role_specs.<role>` (`MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePolicySpec {
    pub stream: Option<String>,
    pub bucket: Option<RoleBucket>,
    pub max_data_class: Option<String>,
    pub delegable: Option<bool>,
    pub deleg_mode: Option<DelegMode>,
    pub max_deleg_days: Option<u64>,
    pub max_total_deleg_days: Option<u64>,
    pub scoped_to_unit: Option<bool>,
    pub exempt_from_longest_term: Option<bool>,
    pub statutory_partition: Option<String>,
    pub steward_role: Option<String>,
    pub min_holders: Option<u64>,
    pub partition_keys: Vec<PartitionKeySpec>,
}

impl RolePolicySpec {
    /// Effective authority bucket for `role_name`, resolving explicit `bucket`, declared
    /// `statutory_partition`, or canonical statutory/oversight role defaults (`MF-7`, `SF-8`).
    #[must_use]
    pub fn effective_bucket(
        &self,
        role_name: &str,
        partitions: &BTreeMap<String, PartitionDeclarationSpec>,
    ) -> Option<RoleBucket> {
        if let Some(bucket) = self.bucket {
            return Some(bucket);
        }
        if let Some(ref pid) = self.statutory_partition
            && let Some(part) = partitions.get(pid)
        {
            return Some(part.bucket);
        }
        if is_canonical_b3a_role(role_name) {
            return Some(RoleBucket::B3aElectedStatutory);
        }
        if is_canonical_b3b_role(role_name) {
            return Some(RoleBucket::B3bAppointedOversight);
        }
        None
    }

    /// Effective `B3A` partition identifier owning `role_name`.
    #[must_use]
    pub fn effective_partition_id(&self, role_name: &str) -> String {
        self.statutory_partition
            .clone()
            .unwrap_or_else(|| role_name.to_owned())
    }
}

/// Validated `enterprise.statutoryPartitions.<partition_id>` /
/// `declarations.authority.statutory_partitions.<partition_id>` block (`MF-7`, `SF-8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionDeclarationSpec {
    pub id: String,
    pub pointer: String,
    pub bucket: RoleBucket,
    pub cosign_keys: Vec<PartitionKeySpec>,
    pub wahlvorstand_keys: Vec<PartitionKeySpec>,
    pub statutory_term_days: Option<u64>,
    pub min_signatures: u64,
}

/// Validated organizational unit policy entry inside `enterprise.units[]` or
/// `declarations.authority.units[]` (`N42`, `MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitPolicySpec {
    pub id: String,
    pub pointer: String,
    pub parent: Option<String>,
    pub status: Option<String>,
    pub kind: UnitKind,
    pub dynamic_children_allowed: bool,
    pub statutory_partition: Option<String>,
    pub bucket: Option<RoleBucket>,
    pub privileged_root: bool,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
}

/// Validated dynamic project-unit template inside `enterprise.dynamicUnitTemplates[]` or
/// `declarations.authority.dynamic_unit_templates[]` (`MF-7`, `SF-8`, `SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicUnitTemplateSpec {
    pub id: String,
    pub pointer: String,
    pub parent_unit: String,
    pub unit_kind: UnitKind,
    pub allowed_roles: Vec<String>,
    pub max_duration_days: Option<u64>,
    pub require_valid_until: Option<bool>,
    pub atomic_revoke_on_close: Option<bool>,
}

/// One validated `declarations.authority.rows[]` entry summarized for `MF-7` B3A lock and
/// dynamic-unit checks (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAuthorityRowSummary {
    pub pointer: String,
    pub subject: String,
    pub action: Option<String>,
    pub target_role: Option<String>,
    pub target_unit: Option<String>,
    pub canonical_bytes: Vec<u8>,
}

/// Verdict of the `MF-7`/`SF-8` B3A role transition lock (`SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum B3aRoleTransitionVerdict {
    Admitted,
    RejectedCosignRequired,
    RejectedCanonicalBucketInvalid,
    RejectedB3aInvariantViolation,
}

/// Pure total classifier for `B3A` elected statutory role creation, rebucketing, weakening,
/// and removal (`MF-7`, `SF-8`, `SPEC.md` §8.4).
///
/// Called directly by production `validate_declaration_pr_with_verified_partitions` and formally
/// verified symbolically over all input axes by Kani (`verify_mf7_b3a_partition_lock_fail_closed`).
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "models every orthogonal MF-7 B3A role transition axis cleanly without heap allocation"
)]
pub const fn classify_b3a_role_transition(
    is_canonical_b3a: bool,
    existed_in_base_as_b3a: bool,
    exists_in_head: bool,
    base_explicit_b3a: bool,
    head_bucket: Option<RoleBucket>,
    head_delegable: Option<bool>,
    head_deleg_mode: Option<DelegMode>,
    head_max_deleg_days: Option<u64>,
    head_exempt_from_longest_term: Option<bool>,
    role_spec_mutated: bool,
    partition_cosigned: bool,
) -> B3aRoleTransitionVerdict {
    if existed_in_base_as_b3a {
        let rebucketed = match head_bucket {
            Some(RoleBucket::B3aElectedStatutory) => false,
            Some(_) => true,
            None => base_explicit_b3a || !is_canonical_b3a,
        };
        let weakened = matches!(head_delegable, Some(true))
            || matches!(
                head_deleg_mode,
                Some(DelegMode::Transfer | DelegMode::DualNotifiedGrant)
            )
            || matches!(head_max_deleg_days, Some(d) if d > 0)
            || matches!(head_exempt_from_longest_term, Some(false));
        if (!exists_in_head || rebucketed || weakened || role_spec_mutated) && !partition_cosigned {
            return B3aRoleTransitionVerdict::RejectedCosignRequired;
        }
    }

    if !exists_in_head {
        return B3aRoleTransitionVerdict::Admitted;
    }

    if is_canonical_b3a && !matches!(head_bucket, None | Some(RoleBucket::B3aElectedStatutory)) {
        return B3aRoleTransitionVerdict::RejectedCanonicalBucketInvalid;
    }

    let head_is_b3a = matches!(head_bucket, Some(RoleBucket::B3aElectedStatutory))
        || (head_bucket.is_none() && is_canonical_b3a);
    if head_is_b3a {
        let violates_invariant = matches!(head_delegable, Some(true))
            || matches!(
                head_deleg_mode,
                Some(DelegMode::Transfer | DelegMode::DualNotifiedGrant)
            )
            || matches!(head_max_deleg_days, Some(d) if d > 0)
            || matches!(head_exempt_from_longest_term, Some(false));
        if violates_invariant {
            return B3aRoleTransitionVerdict::RejectedB3aInvariantViolation;
        }
    }

    B3aRoleTransitionVerdict::Admitted
}

/// Verdict of the `MF-7`/`SF-8` dynamic project-unit placement guard (`SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicUnitPlacementVerdict {
    Admitted,
    ForbiddenUnderB3a,
    ForbiddenUnderB4OrRoot,
}

/// Pure total classifier for dynamic project units, `dynamic_children_allowed`,
/// `dynamicUnitTemplates[]`, and `AdminUnitCreate`/`AdminUnitClose` targets (`MF-7`, `SF-8`).
///
/// Called directly by production `validate_declaration_pr_with_verified_partitions` and formally
/// verified symbolically by Kani (`verify_mf7_dynamic_unit_b3a_b4_prohibition`).
#[must_use]
pub const fn classify_dynamic_unit_placement(
    is_dynamic_unit_or_allows_dynamic_children: bool,
    in_b3a_subtree: bool,
    in_b4_subtree: bool,
    parent_or_self_is_privileged_root: bool,
) -> DynamicUnitPlacementVerdict {
    if !is_dynamic_unit_or_allows_dynamic_children {
        return DynamicUnitPlacementVerdict::Admitted;
    }
    if in_b3a_subtree {
        return DynamicUnitPlacementVerdict::ForbiddenUnderB3a;
    }
    if in_b4_subtree || parent_or_self_is_privileged_root {
        return DynamicUnitPlacementVerdict::ForbiddenUnderB4OrRoot;
    }
    DynamicUnitPlacementVerdict::Admitted
}

/// Allowed capability-scoped enterprise calls in `declarations.calls` (`capability != ""`,
/// `object_type == ""`, `SPEC.md` §8.4).
pub const ALLOWED_CAPABILITY_CALLS: &[&str] = &[
    "project",
    "fold",
    "records",
    "release-history",
    "stop",
    "pause",
    "resume",
];

/// Allowed Factory-scoped enterprise calls in `declarations.calls` (`capability == ""`,
/// `object_type == installation.factory`, `SPEC.md` §8.4, `nexus_v2#274` `N11d`).
pub const ALLOWED_FACTORY_CALLS: &[&str] = &[
    "holds",
    "signals",
    "stream-open",
    "mode",
    "budgets",
    "staging",
    "staging-read",
];

/// Capability-scoped calls admitted for lowered authority row-read subjects
/// (`bearbeitung:<capability>`, `beteiligte:<name>[@<unit>]`) in `declarations.calls`
/// (`SPEC.md` §8.4).
pub const ALLOWED_ROW_CAPABILITY_CALLS: &[&str] = &["project", "records"];

/// Factory-scoped calls admitted for lowered authority row-read subjects
/// (`bearbeitung:<capability>`, `beteiligte:<name>[@<unit>]`) and `person:<capability>`
/// subjects in `declarations.calls` (`SPEC.md` §8.4, `nexus_v2#217`, `nexus_v2#274` `N11d`).
pub const ALLOWED_ROW_FACTORY_CALLS: &[&str] = &["holds", "signals", "staging", "staging-read"];

/// Validated `enterprise/<enterprise>.yaml` installation binding (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseBindingFile {
    pub enterprise_name: String,
    /// Map of capability name -> target Stream name.
    pub capabilities: BTreeMap<String, String>,
    /// Map of role name -> target Stream name.
    pub roles: BTreeMap<String, String>,
    /// Full validated S2 role policy specifications from `enterprise.roles.<role>` (`MF-7`, `SF-8`).
    pub role_specs: BTreeMap<String, RolePolicySpec>,
    /// Validated `enterprise.statutoryPartitions.<partition_id>` blocks (`MF-7`, `SF-8`).
    pub statutory_partitions: BTreeMap<String, PartitionDeclarationSpec>,
    /// Declared organizational unit IDs from `enterprise.units[]` (`nexus_v2` `N42`).
    pub declared_units: BTreeSet<String>,
    /// Full validated S2 organizational unit specifications keyed by unit ID (`MF-7`, `SF-8`).
    pub unit_specs: BTreeMap<String, UnitPolicySpec>,
    /// Validated `enterprise.dynamicUnitTemplates[]` templates (`MF-7`, `SF-8`).
    pub dynamic_unit_templates: Vec<DynamicUnitTemplateSpec>,
    pub accounts: Vec<EnterpriseAccountSpec>,
    pub longest_term: Option<u64>,
    pub has_principles: bool,
    pub emergency: Vec<String>,
    pub adapters: BTreeMap<String, EnterpriseAdapterSpec>,
    /// Deterministic RFC 8785 canonical JSON bytes of the full `enterprise/<enterprise>.yaml`
    /// document (used for cryptographic `nexus-partition-cosign-v1` digest binding, `MF-7`).
    pub canonical_bytes: Vec<u8>,
}

/// One validated direct organizational-unit assignment inside `accounts[].units[]`,
/// admitting either a legacy unbounded `unitId` string (`nexus_v2` `N42`) or an `N63a`
/// bitemporal window `{unit, valid_from, valid_until?, recorded_from, recorded_until?}`
/// (`nexus_v2@4b87c62` `kernel-load/src/authority.rs::unit_assignment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountUnitAssignment {
    pub unit: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub recorded_from: Option<String>,
    pub recorded_until: Option<String>,
}

impl AccountUnitAssignment {
    /// Legacy unbounded direct unit assignment (`"units": ["<unitId>"]`).
    #[must_use]
    pub fn unbounded(unit: String) -> Self {
        Self {
            unit,
            valid_from: None,
            valid_until: None,
            recorded_from: None,
            recorded_until: None,
        }
    }

    /// Returns `true` when this assignment is a legacy unbounded string assignment.
    #[must_use]
    pub fn is_unbounded(&self) -> bool {
        self.valid_from.is_none()
            && self.valid_until.is_none()
            && self.recorded_from.is_none()
            && self.recorded_until.is_none()
    }

    /// Exact parity with `nexus_v2@4b87c62` `kernel-core/src/authority.rs::UnitAssignment::overlaps`:
    /// `true` iff both assignments target the same unit with overlapping inclusive valid-time
    /// windows AND overlapping inclusive recording-time windows.
    ///
    /// Parses each bound into `(year, month, day)` so malformed unvalidated strings fail closed
    /// (treated as unbounded) rather than comparing raw text.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.unit == other.unit
            && date_intervals_overlap(
                self.valid_from.as_deref().and_then(parse_calendar_ymd),
                self.valid_until.as_deref().and_then(parse_calendar_ymd),
                other.valid_from.as_deref().and_then(parse_calendar_ymd),
                other.valid_until.as_deref().and_then(parse_calendar_ymd),
            )
            && date_intervals_overlap(
                self.recorded_from.as_deref().and_then(parse_calendar_ymd),
                self.recorded_until.as_deref().and_then(parse_calendar_ymd),
                other.recorded_from.as_deref().and_then(parse_calendar_ymd),
                other.recorded_until.as_deref().and_then(parse_calendar_ymd),
            )
    }
}

/// Exact parity with `nexus_v2@4b87c62` `kernel-core/src/authority.rs::intervals_overlap` over
/// parsed `(year, month, day)` Gregorian tuples (`0001-01-01..=9999-12-31`).
fn date_intervals_overlap(
    a_from: Option<(u32, u32, u32)>,
    a_until: Option<(u32, u32, u32)>,
    b_from: Option<(u32, u32, u32)>,
    b_until: Option<(u32, u32, u32)>,
) -> bool {
    let a_before_b = a_until.zip(b_from).is_some_and(|(au, bf)| au < bf);
    let b_before_a = b_until.zip(a_from).is_some_and(|(bu, af)| bu < af);
    !a_before_b && !b_before_a
}

/// One validated Ed25519 approval public key inside `accounts[].approval_keys[]`
/// (`SPEC.md` §8.4, `nexus_v2#350` `N13i`, `kernel-load/src/authority.rs::approval_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountApprovalKey {
    /// JSON Pointer to the `public` field for accurate span reporting during cryptographic checks.
    pub pointer: String,
    pub id: String,
    pub public: [u8; 32],
}

/// One validated account entry inside `enterprise.accounts[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseAccountSpec {
    pub id: String,
    pub forge: Option<String>,
    pub approval_keys: Vec<AccountApprovalKey>,
    pub person: Option<String>,
    pub tier0_dedicated: bool,
    pub funktionsrolle: Option<String>,
    pub units: Vec<AccountUnitAssignment>,
    pub memberships: Vec<EnterpriseMembershipSpec>,
}

/// One validated membership window inside `enterprise.accounts[].memberships[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseMembershipSpec {
    pub role: String,
    pub from: String,
    pub until: String,
    pub record: String,
    pub unit: Option<String>,
}

/// One validated adapter binding entry inside `enterprise.adapters.*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseAdapterSpec {
    pub at: Option<String>,
    pub path: Option<String>,
}

/// One `declarations.bindings[]` entry parsed for W1 parity and `level == 0` checks (`SPEC.md` §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelBindingEntry {
    pub index: usize,
    pub name: Option<String>,
    pub level: Option<u8>,
    pub backend_adapters: Vec<String>,
    pub canonical_bytes: Option<Vec<u8>>,
}

/// Context distinguishing `declarations.authority.{rows,groups,limits}` subject positions for
/// cross-file role-scheme validation (`SPEC.md` §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoritySubjectContext {
    /// `declarations.authority.rows[].subject`
    Row,
    /// `declarations.authority.groups[].subject`
    GroupMember,
    /// `declarations.authority.groups[].group`
    GroupTarget,
    /// `declarations.authority.limits[].subject`
    Limit,
}

/// One `declarations.authority.{rows,groups,limits}` subject extracted for cross-file validation
/// (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAuthoritySubject {
    pub pointer: String,
    pub subject: String,
    pub kind: AuthoritySubjectContext,
}

/// One `declarations.authority.accounts[].memberships[].subject` entry extracted for cross-file
/// two-spelling role validation (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAuthorityMembershipSubject {
    pub pointer: String,
    pub subject: String,
}

/// One path-spelled token role inside `declarations.capabilities[]` (`consent.roles[]` or `ask`
/// `roles[]` in `declaration.states.*` / `table.states.*.instruction`) (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCapabilityTokenRole {
    pub pointer: String,
    pub role: String,
}

/// Validated `kernel/enterprise.generated.yaml` Helm values overlay (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelGeneratedFile {
    /// Raw JSON representation of `declarations.authority` (strictly free of YAML `null`s).
    pub authority_value: Value,
    /// Exact RFC 8785 canonical JSON bytes of `declarations.authority`.
    pub authority_canonical_bytes: Vec<u8>,
    pub authority_subjects: Vec<KernelAuthoritySubject>,
    pub authority_membership_subjects: Vec<KernelAuthorityMembershipSubject>,
    /// Summarized `declarations.authority.rows[]` entries for `MF-7` B3A lock and dynamic-unit checks.
    pub authority_rows: Vec<KernelAuthorityRowSummary>,
    /// Declared organizational unit IDs from `declarations.authority.units[]` (`nexus_v2` `N42`).
    pub authority_units: BTreeSet<String>,
    /// Full validated S2 organizational unit specs from `declarations.authority.units[]` (`MF-7`).
    pub authority_unit_specs: BTreeMap<String, UnitPolicySpec>,
    /// Validated S2 role specs from `declarations.authority.role_specs` (`MF-7`, `SF-8`).
    pub authority_role_specs: BTreeMap<String, RolePolicySpec>,
    /// Validated S2 statutory partitions from `declarations.authority.statutory_partitions` (`MF-7`).
    pub authority_statutory_partitions: BTreeMap<String, PartitionDeclarationSpec>,
    /// Validated S2 dynamic unit templates from `declarations.authority.dynamic_unit_templates[]`.
    pub authority_dynamic_unit_templates: Vec<DynamicUnitTemplateSpec>,
    /// Validated per-account direct unit assignments from `declarations.authority.accounts[].units[]`
    /// (`nexus_v2` `N42` / `N63a`), keyed by account `id`.
    pub authority_account_units: BTreeMap<String, Vec<AccountUnitAssignment>>,
    /// Validated Ed25519 approval public keys from `declarations.authority.accounts[].approval_keys[]`
    /// (`SPEC.md` §8.4, `nexus_v2#350` `N13i`) for cryptographic curve/weak-key verification.
    pub authority_approval_keys: Vec<AccountApprovalKey>,
    pub capability_token_roles: Vec<KernelCapabilityTokenRole>,
    /// Declared capability names from `declarations.capabilities[]` (`N11c` / `N40b`).
    pub declared_capabilities: BTreeSet<String>,
    /// Declared domain object types from `over: "object"` entries in `declarations.views[]` (`N21b`).
    pub object_view_types: BTreeSet<String>,
    /// Declared domain object types that have at least one non-`stockOnly` `over: "object"` view (`N21b`).
    pub non_stock_object_view_types: BTreeSet<String>,
    pub flow: Option<KernelFlowSpec>,
    pub questions_factory: Option<String>,
    pub calls: Vec<KernelCallSpec>,
    pub adapters: BTreeMap<String, KernelAdapterSpec>,
    pub bindings: Vec<KernelBindingEntry>,
    pub streams_reads: Option<Vec<String>>,
}

/// Validated `declarations.flow` security-checked fields (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFlowSpec {
    pub model: String,
    pub classes: Vec<String>,
}

/// One validated `declarations.calls[]` entry (`SPEC.md` §8.4, `nexus_v2#206`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelCallSpec {
    pub index: usize,
    pub subject: String,
    pub call: String,
    pub capability: String,
    pub object_type: String,
}

/// One validated `declarations.adapters.<name>` entry (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAdapterSpec {
    pub at: String,
    pub id: String,
}

/// Confined read-only mount prefix for `wasm-core/1` capability modules (`SPEC.md` §8.4).
pub const WASM_MODULES_MOUNT_PREFIX: &str = "/var/run/nexus/modules/";

/// Maximum byte length of a confined `wasm-core/1` module basename (`<name>.wasm`).
pub const MAX_WASM_MODULE_BASENAME_LEN: usize = 128;

/// Returns `true` iff `raw` matches `^/var/run/nexus/modules/[a-z0-9][a-z0-9._-]*\.wasm$` with
/// no `..`, no nested path separators, and basename length `<= MAX_WASM_MODULE_BASENAME_LEN`.
#[must_use]
pub fn is_valid_confined_wasm_module_path(raw: &str) -> bool {
    let Some(basename) = raw.strip_prefix(WASM_MODULES_MOUNT_PREFIX) else {
        return false;
    };
    if basename.len() > MAX_WASM_MODULE_BASENAME_LEN || basename.contains("..") {
        return false;
    }
    let Some(stem) = basename.strip_suffix(".wasm") else {
        return false;
    };
    let bytes = stem.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates `<enterprise>` filename stem (RFC 1035 DNS label, 1..=63 characters, `SPEC.md` §8.4).
#[must_use]
pub fn is_valid_enterprise_name(stem: &str) -> bool {
    validate_rfc1035_label(stem, MAX_DNS_LABEL_LEN).is_ok()
}

/// Returns `true` when `raw` carries the `spiffe://` URI scheme case-insensitively.
#[must_use]
pub fn contains_spiffe_scheme_ci(raw: &str) -> bool {
    raw.to_ascii_lowercase().contains("spiffe://")
}

/// Validates a relative SPIFFE path (`enterprise.adapters.*.path`):
/// `^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$` with no empty, `.`, or `..` segments.
#[must_use]
pub fn is_valid_relative_spiffe_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 2048 || raw.starts_with('/') || raw.ends_with('/') {
        return false;
    }
    raw.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Returns `true` when a relative SPIFFE path (without leading `/`) equals `stream` or starts with
/// `stream/` (`SPEC.md` §8.4: prevents Stream workload identities masquerading as adapter IDs).
#[must_use]
pub fn is_stream_spiffe_path(relative_path: &str) -> bool {
    let trimmed = relative_path.strip_prefix('/').unwrap_or(relative_path);
    trimmed == "stream" || trimmed.starts_with("stream/")
}

/// Returns `true` if `value` begins with the reserved `forge:` prefix (case-insensitive),
/// which `nexus_v2#207` reserves for unmapped forge logins (`forge:<login>`).
#[must_use]
pub fn has_reserved_forge_prefix_ci(value: &str) -> bool {
    value.len() >= 6 && value.as_bytes()[..6].eq_ignore_ascii_case(b"forge:")
}

/// Validates an adapter `host:port` endpoint (`SPEC.md` §8.4, `W31`), refusing raw IPv4 literals
/// and Stream namespace cluster services (`*.stream-*`).
#[must_use]
pub fn is_valid_adapter_host_port(raw: &str) -> bool {
    let Some((host, port_str)) = raw.rsplit_once(':') else {
        return false;
    };
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return false;
    }
    // W31: refuse raw IPv4 literals (e.g. `169.254.169.254:80`, `127.0.0.1:8443`).
    if labels.len() == 4
        && labels
            .iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_digit()) && part.parse::<u8>().is_ok())
    {
        return false;
    }
    // W31: refuse targeting a Stream namespace Kubernetes service (`*.stream-*`).
    if labels
        .iter()
        .skip(1)
        .any(|label| label.starts_with("stream-"))
    {
        return false;
    }
    if port_str.is_empty()
        || port_str.len() > 5
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    port_str.parse::<u16>().is_ok_and(|p| p >= 1)
}

/// Parses a strict ISO-8601 calendar date `YYYY-MM-DD` (`0001-01-01..=9999-12-31`) into
/// `(year, month, day)`, enforcing real month and leap-year bounds (matching `nexus_v2`
/// `kernel-core/src/functions.rs` and `nexus-enterprise` `schemas/installation-binding.schema.json`).
fn parse_calendar_ymd(raw: &str) -> Option<(u32, u32, u32)> {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digit_positions = [0, 1, 2, 3, 5, 6, 8, 9];
    if !digit_positions.iter().all(|&i| b[i].is_ascii_digit()) {
        return None;
    }
    let year = raw[0..4].parse::<u32>().ok()?;
    let month = raw[5..7].parse::<u32>().ok()?;
    let day = raw[8..10].parse::<u32>().ok()?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=max_day).contains(&day).then_some((year, month, day))
}

/// Validates a strict ISO-8601 calendar date `YYYY-MM-DD` with real month and leap-year bounds
/// (matching `nexus-enterprise` `schemas/installation-binding.schema.json` and `nexus_v2` O27).
#[must_use]
pub fn is_valid_calendar_date(raw: &str) -> bool {
    parse_calendar_ymd(raw).is_some()
}

/// Returns `true` if `value` begins with the `group:` role prefix (case-insensitive).
#[must_use]
pub fn has_group_prefix_ci(value: &str) -> bool {
    value.len() >= 6 && value.as_bytes()[..6].eq_ignore_ascii_case(b"group:")
}

/// Maximum byte length of an organizational unit identifier (`nexus_v2` `N42`, `authority.rs`).
pub const UNIT_ID_MAX_LEN: usize = 128;

/// Maximum cumulative parent-walk steps permitted when traversing a declared organizational unit
/// tree (`nexus_v2@4b87c62` `kernel-core/src/authority.rs::MAX_WORK` = `1 << 16`).
pub const MAX_UNIT_TREE_WORK: usize = 1 << 16;

/// Validates an organizational unit identifier (`nexus_v2` `N42`, `kernel-core/src/authority.rs`):
/// non-empty, at most 128 bytes, first byte ASCII alphanumeric, all bytes ASCII alphanumeric or
/// `-`, `_`, `.` (forbidding `@`, `/`, `:`, whitespace, quotes, and control characters).
#[must_use]
pub fn is_valid_unit_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= UNIT_ID_MAX_LEN
        && first.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Splits an optional `@<unit>` organizational unit suffix (`nexus_v2` `N42`).
///
/// Returns `Some((raw, None))` when no `@` is present, `Some((base, Some(unit)))` when `@` is
/// followed by a valid [`is_valid_unit_id`], or `None` when `@` is followed by an empty or
/// malformed unit identifier (including a second `@`).
#[must_use]
pub fn split_optional_unit_suffix(raw: &str) -> Option<(&str, Option<&str>)> {
    match raw.split_once('@') {
        None => Some((raw, None)),
        Some((base, unit)) if !base.is_empty() && is_valid_unit_id(unit) => {
            Some((base, Some(unit)))
        }
        Some(_) => None,
    }
}

/// Validates canonical standard RFC 4648 base64 with padding (`nexus_v2` `kernel-core/src/dsse.rs:88-116`),
/// rejecting padding outside the final quartet and non-zero trailing padding bits (e.g. `"AB=="`, `"AAB="`).
#[must_use]
pub fn is_valid_standard_base64(raw: &str) -> bool {
    fn sextet(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return false;
    }
    let last_idx = chunks.len() - 1;
    for (idx, chunk) in chunks.iter().enumerate() {
        let pad = match chunk {
            [_, _, b'=', b'='] => 2,
            [_, _, _, b'='] => 1,
            _ => 0,
        };
        if pad > 0 && idx != last_idx {
            return false;
        }
        let mut n: u32 = 0;
        for (j, &b) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad {
                0
            } else {
                let Some(s) = sextet(b) else {
                    return false;
                };
                s
            };
            n = (n << 6) | u32::from(v);
        }
        let [_, a, b, c] = n.to_be_bytes();
        let decoded = [a, b, c];
        if decoded[3 - pad..].iter().any(|&d| d != 0) {
            return false;
        }
    }
    true
}

/// Validates a lowered authority processing or participant subject (`bearbeitung:<capability>[@<unit>]`
/// or `beteiligte:<name>[@<unit>]`) emitted by `bind` in `declarations.authority` and
/// `declarations.calls` (`row_calls`, `SPEC.md` §8.4).
#[must_use]
pub fn is_valid_authority_row_subject(raw: &str) -> bool {
    if let Some(rest) = raw
        .strip_prefix("bearbeitung:")
        .or_else(|| raw.strip_prefix("beteiligte:"))
    {
        return match split_optional_unit_suffix(rest) {
            Some((name, _)) => validate_rfc1035_label(name, MAX_DNS_LABEL_LEN).is_ok(),
            None => false,
        };
    }
    false
}

/// Extracts `<capability>` from a lowered `N11c` person-targeted Hold subject
/// (`person:<capability>`) when `<capability>` is a valid RFC 1035 DNS label (no `@<unit>` suffix,
/// `SPEC.md` §8.4).
#[must_use]
pub fn parse_person_capability_subject(raw: &str) -> Option<&str> {
    let cap = raw.strip_prefix("person:")?;
    validate_rfc1035_label(cap, MAX_DNS_LABEL_LEN)
        .ok()
        .map(|()| cap)
}

/// Validates a non-group lowered authority subject (`bearbeitung:<capability>`,
/// `beteiligte:<name>[@<unit>]`, `capability:<capability>`, or `person:<capability>`) emitted by
/// `bind`/`lower` in `declarations.authority.rows[].subject` and `limits[].subject` (`SPEC.md` §8.4).
#[must_use]
pub fn is_valid_authority_entity_subject(raw: &str) -> bool {
    if is_valid_authority_row_subject(raw) {
        return true;
    }
    if parse_person_capability_subject(raw).is_some() {
        return true;
    }
    if let Some(cap) = raw.strip_prefix("capability:") {
        return validate_rfc1035_label(cap, MAX_DNS_LABEL_LEN).is_ok();
    }
    false
}

/// Validates a kernel `k:Name` identifier (`nexus_v2` `vocabulary/kernel.ttl`:
/// `^[A-Za-z0-9._:/@+-]{1,200}$`).
#[must_use]
pub fn is_valid_kernel_name(raw: &str) -> bool {
    (1..=200).contains(&raw.len())
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'+' | b'-')
        })
}

/// Validates a capability budget Task name (`c-<capability>`) admitted on `budgets` in
/// `declarations.calls[]` (`SPEC.md` §8.4). Refuses standing installation/Stream Tasks (`betrieb`,
/// `betrieb/{stream}`) and template placeholders.
#[must_use]
pub fn is_valid_capability_budget_task(raw: &str) -> bool {
    let Some(cap) = raw.strip_prefix("c-") else {
        return false;
    };
    validate_rfc1035_label(cap, MAX_DNS_LABEL_LEN).is_ok()
}

/// Parses a bare role path (`<groupScheme>`, e.g. `/<factory>/<stream>/<role>`, matching what W5
/// token exchange emits in JWT `roles`) against `installation.identity.groupScheme` and extracts
/// `(factory, stream, role)` (`SPEC.md` §8.4, `W7`).
///
/// Refuses the `group:` prefix and supports any schema-valid `installation.identity.groupScheme`
/// containing `{factory}`, `{stream}`, and `{role}` exactly once.
#[must_use]
pub fn match_role_path_against_scheme<'a>(
    role_path: &'a str,
    group_scheme: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    if role_path.is_empty() || has_group_prefix_ci(role_path) {
        return None;
    }

    const TOKENS: [(&str, usize); 3] = [("{factory}", 0), ("{stream}", 1), ("{role}", 2)];
    let mut positions: Vec<(usize, usize, usize)> = Vec::with_capacity(3);
    for (tok, idx) in TOKENS {
        let first = group_scheme.find(tok)?;
        if group_scheme[first + tok.len()..].contains(tok) {
            return None;
        }
        positions.push((first, tok.len(), idx));
    }
    positions.sort_by_key(|&(pos, _, _)| pos);

    let (p0, l0, k0) = positions[0];
    let (p1, l1, k1) = positions[1];
    let (p2, l2, k2) = positions[2];

    let lit0 = &group_scheme[..p0];
    let lit1 = &group_scheme[p0 + l0..p1];
    let lit2 = &group_scheme[p1 + l1..p2];
    let lit3 = &group_scheme[p2 + l2..];
    if lit1.is_empty() || lit2.is_empty() {
        return None;
    }

    let after0 = role_path.strip_prefix(lit0)?;
    let inner = after0.strip_suffix(lit3)?;
    let (v0, rest) = inner.split_once(lit1)?;
    let (v1, v2) = rest.split_once(lit2)?;

    if [v0, v1, v2]
        .iter()
        .any(|v| v.is_empty() || v.contains('/') || v.bytes().any(|b| b.is_ascii_control()))
    {
        return None;
    }

    let mut out = ["", "", ""];
    out[k0] = v0;
    out[k1] = v1;
    out[k2] = v2;
    Some((out[0], out[1], out[2]))
}

/// Parses a `group:<path>` role subject against `installation.identity.groupScheme` and extracts
/// `(factory, stream, role)` (`SPEC.md` §8.4, `nexus_v2#206`, `W7`).
///
/// Supports any schema-valid `installation.identity.groupScheme` containing `{factory}`,
/// `{stream}`, and `{role}` exactly once (with or without a leading `/`, and with arbitrary
/// literal path segments or separators).
#[must_use]
pub fn match_group_subject_against_scheme<'a>(
    subject: &'a str,
    group_scheme: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let group_path = subject.strip_prefix("group:")?;
    match_role_path_against_scheme(group_path, group_scheme)
}

struct EnterpriseValidatorCtx<'a> {
    file_path: &'a str,
    side: TreeSide,
    spans: &'a SpanMap,
    findings: Vec<ValidationFinding>,
}

impl<'a> EnterpriseValidatorCtx<'a> {
    fn new(file_path: &'a str, side: TreeSide, spans: &'a SpanMap) -> Self {
        Self {
            file_path,
            side,
            spans,
            findings: Vec::new(),
        }
    }

    fn err_val(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.value_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn err_key(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.key_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn require_object<'v>(
        &mut self,
        val: &'v Value,
        pointer: &str,
    ) -> Option<&'v Map<String, Value>> {
        match val.as_object() {
            Some(map) => Some(map),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a YAML mapping", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn check_closed_keys(
        &mut self,
        obj: &Map<String, Value>,
        pointer: &str,
        allowed: &[&str],
        code: &str,
        rule_ref: &str,
    ) {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                let key_ptr = join_pointer(pointer, key);
                let safe_key: String = key.escape_debug().collect();
                self.err_key(
                    &key_ptr,
                    code,
                    rule_ref,
                    format!(
                        "unexpected property `{safe_key}` at `{}` (additionalProperties: false)",
                        display_ptr(pointer)
                    ),
                );
            }
        }
    }

    fn require_field<'v>(
        &mut self,
        obj: &'v Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<&'v Value> {
        match obj.get(key) {
            Some(v) => Some(v),
            None => {
                self.err_key(
                    parent_ptr,
                    "schema-missing-field",
                    "schema",
                    format!(
                        "missing required property `{key}` at `{}`",
                        display_ptr(parent_ptr)
                    ),
                );
                None
            }
        }
    }

    fn require_non_empty_string(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<String> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        self.as_non_empty_string(val, &ptr)
    }

    fn as_non_empty_string(&mut self, val: &Value, pointer: &str) -> Option<String> {
        match val.as_str() {
            Some(s) if !s.trim().is_empty() && !s.bytes().any(|b| b.is_ascii_control()) => {
                Some(s.to_owned())
            }
            Some(_) => {
                self.err_val(
                    pointer,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a non-empty printable string",
                        display_ptr(pointer)
                    ),
                );
                None
            }
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn as_trimmed_non_empty_string(&mut self, val: &Value, pointer: &str) -> Option<String> {
        match val.as_str() {
            Some(s)
                if !s.is_empty() && s == s.trim() && !s.bytes().any(|b| b.is_ascii_control()) =>
            {
                Some(s.to_owned())
            }
            Some(_) => {
                self.err_val(
                    pointer,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a non-empty printable string with no leading or trailing whitespace",
                        display_ptr(pointer)
                    ),
                );
                None
            }
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn require_trimmed_non_empty_string(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<String> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        self.as_trimmed_non_empty_string(val, &ptr)
    }

    fn check_no_deep_null(&mut self, val: &Value, pointer: &str) {
        match val {
            Value::Null => {
                self.err_val(
                    pointer,
                    "kernel-generated-null-forbidden",
                    "W6",
                    format!(
                        "YAML `null` is forbidden at `{}` in `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4)",
                        display_ptr(pointer)
                    ),
                );
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let item_ptr = join_index(pointer, idx);
                    self.check_no_deep_null(item, &item_ptr);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let child_ptr = join_pointer(pointer, k);
                    self.check_no_deep_null(v, &child_ptr);
                }
            }
            Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

fn display_ptr(pointer: &str) -> &str {
    if pointer.is_empty() { "/" } else { pointer }
}

/// Validates a parsed `enterprise/<enterprise>.yaml` document against `SPEC.md` §8.4 and
/// `nexus-enterprise` `schemas/installation-binding.schema.json` (extended with optional unique
/// `accounts[].forge` per `nexus_v2#207`).
#[must_use]
pub fn validate_enterprise_binding_value(
    enterprise_name: &str,
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<EnterpriseBindingFile>, Vec<ValidationFinding>) {
    let mut ctx = EnterpriseValidatorCtx::new(file_path, side, spans);

    if !is_valid_enterprise_name(enterprise_name) {
        ctx.err_val(
            "",
            "invalid-enterprise-filename",
            "W6",
            format!(
                "enterprise filename stem `{enterprise_name}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)"
            ),
        );
    }

    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(
        root,
        "",
        &["schema", "enterprise"],
        "schema-unknown-field",
        "schema",
    );

    if let Some(schema_val) = ctx.require_field(root, "", "schema") {
        let ptr = "/schema";
        match schema_val.as_str() {
            Some(ENTERPRISE_SCHEMA_VERSION) => {}
            Some(_) => ctx.err_val(
                ptr,
                "schema-invalid-const",
                "schema",
                format!("`/schema` must equal `{ENTERPRISE_SCHEMA_VERSION}`"),
            ),
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/schema` must be a string",
            ),
        }
    }

    let Some(ent_val) = ctx.require_field(root, "", "enterprise") else {
        return (None, ctx.findings);
    };
    let Some(ent_obj) = ctx.require_object(ent_val, "/enterprise") else {
        return (None, ctx.findings);
    };
    // Enterprise-owned extension keys on `/enterprise` (outside the workspace-boundary keys
    // validated below) are admitted opaquely as long as they are non-null, so enterprise-domain
    // evolutions never leak enterprise domain concepts into `nexus-workspaces` (`W6`, `W7`).
    for (k, v) in ent_obj {
        if v.is_null() {
            let child_ptr = join_pointer("/enterprise", k);
            ctx.err_val(
                &child_ptr,
                "schema-invalid-type",
                "schema",
                format!(
                    "`{}` must not be null in `enterprise/<enterprise>.yaml`",
                    display_ptr(&child_ptr)
                ),
            );
        }
    }

    let capabilities =
        validate_enterprise_stream_map(&mut ctx, ent_obj, "/enterprise", "capabilities");
    let (roles, role_specs) = validate_enterprise_roles_map(&mut ctx, ent_obj, "/enterprise");

    let statutory_partitions = match ent_obj.get("statutoryPartitions") {
        None => BTreeMap::new(),
        Some(v) if v.is_null() => BTreeMap::new(),
        Some(v) => validate_statutory_partitions_section(
            &mut ctx,
            v,
            "/enterprise/statutoryPartitions",
            "enterprise-partition-key-weak-public",
            "enterprise-duplicate-partition-key-id",
            "enterprise-duplicate-partition-public-key",
        ),
    };

    let mut longest_term = None;
    if let Some(term_val) = ent_obj.get("longestTerm") {
        let ptr = "/enterprise/longestTerm";
        match term_val.as_i64() {
            Some(n) if (1..=MAX_CANONICAL_SIGNED_INT).contains(&n) => {
                longest_term = u64::try_from(n).ok();
            }
            Some(_) => ctx.err_val(
                ptr,
                "schema-invalid-format",
                "schema",
                "`/enterprise/longestTerm` must be an integer >= 1 within RFC 8785 range",
            ),
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/enterprise/longestTerm` must be an integer >= 1",
            ),
        }
    }

    let (declared_units, unit_specs) = match ent_obj.get("units") {
        None => (Some(BTreeSet::new()), BTreeMap::new()),
        Some(units_val) if units_val.is_null() => (None, BTreeMap::new()),
        Some(units_val) => match validate_declared_units_section(
            &mut ctx,
            units_val,
            &UnitsTreeContext {
                units_ptr: "/enterprise/units",
                allow_null_parent: true,
                spiffe_code: "enterprise-spiffe-subject-forbidden",
                duplicate_code: "enterprise-duplicate-unit",
                unknown_code: "enterprise-unknown-unit",
                cycle_code: "enterprise-unit-cycle",
                limit_code: "enterprise-unit-tree-limit",
            },
        ) {
            Some((ids, specs)) => (Some(ids), specs),
            None => (None, BTreeMap::new()),
        },
    };

    let dynamic_unit_templates = match ent_obj.get("dynamicUnitTemplates") {
        None => Vec::new(),
        Some(v) if v.is_null() => Vec::new(),
        Some(v) => validate_dynamic_unit_templates_section(
            &mut ctx,
            v,
            "/enterprise/dynamicUnitTemplates",
            declared_units.as_ref(),
            "enterprise-spiffe-subject-forbidden",
            "enterprise-unknown-unit",
        ),
    };

    let mut accounts = Vec::new();
    if let Some(accs_val) = ent_obj.get("accounts") {
        let ptr = "/enterprise/accounts";
        match accs_val.as_array() {
            Some(items) => {
                let mut seen_ids = BTreeSet::new();
                let mut seen_forges = BTreeSet::new();
                let mut seen_approval_publics = BTreeSet::new();
                for (idx, item) in items.iter().enumerate() {
                    let item_ptr = join_index(ptr, idx);
                    let Some(acc_obj) = ctx.require_object(item, &item_ptr) else {
                        continue;
                    };
                    ctx.check_closed_keys(
                        acc_obj,
                        &item_ptr,
                        &[
                            "id",
                            "memberships",
                            "forge",
                            "approval_keys",
                            "person",
                            "units",
                            "tier0_dedicated",
                            "funktionsrolle",
                        ],
                        "schema-unknown-field",
                        "schema",
                    );

                    let id = ctx.require_trimmed_non_empty_string(acc_obj, &item_ptr, "id");
                    if let Some(ref id_str) = id {
                        let id_ptr = join_pointer(&item_ptr, "id");
                        if contains_spiffe_scheme_ci(id_str) {
                            ctx.err_val(
                                &id_ptr,
                                "enterprise-spiffe-subject-forbidden",
                                "W6",
                                "`enterprise.accounts[].id` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            );
                        } else if has_reserved_forge_prefix_ci(id_str) {
                            ctx.err_val(
                                &id_ptr,
                                "enterprise-reserved-account-id",
                                "W6",
                                "`enterprise.accounts[].id` must not start with the reserved `forge:` prefix (`nexus_v2#207`)",
                            );
                        } else if !seen_ids.insert(id_str.clone()) {
                            ctx.err_val(
                                &id_ptr,
                                "enterprise-duplicate-account-id",
                                "W6",
                                format!(
                                    "duplicate account `id` `{id_str}` across `enterprise.accounts[]` (`nexus_v2#207`)"
                                ),
                            );
                        }
                    }

                    let mut forge = None;
                    if let Some(forge_val) = acc_obj.get("forge") {
                        let forge_ptr = join_pointer(&item_ptr, "forge");
                        if let Some(forge_str) =
                            ctx.as_trimmed_non_empty_string(forge_val, &forge_ptr)
                        {
                            if contains_spiffe_scheme_ci(&forge_str) {
                                ctx.err_val(
                                    &forge_ptr,
                                    "enterprise-spiffe-subject-forbidden",
                                    "W6",
                                    "`enterprise.accounts[].forge` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                );
                            } else if !seen_forges.insert(forge_str.to_ascii_lowercase()) {
                                ctx.err_val(
                                    &forge_ptr,
                                    "enterprise-duplicate-forge-login",
                                    "W6",
                                    format!(
                                        "duplicate `forge` login `{forge_str}` (case-insensitive) across `enterprise.accounts[]` (`SPEC.md` §8.4, `nexus_v2#207`)"
                                    ),
                                );
                            } else {
                                forge = Some(forge_str);
                            }
                        }
                    }

                    let mut person = None;
                    if let Some(person_val) = acc_obj.get("person") {
                        let person_ptr = join_pointer(&item_ptr, "person");
                        if let Some(person_str) =
                            ctx.as_trimmed_non_empty_string(person_val, &person_ptr)
                        {
                            if contains_spiffe_scheme_ci(&person_str) {
                                ctx.err_val(
                                    &person_ptr,
                                    "enterprise-spiffe-subject-forbidden",
                                    "W6",
                                    "`enterprise.accounts[].person` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                );
                            } else {
                                person = Some(person_str);
                            }
                        }
                    }

                    let mut tier0_dedicated = false;
                    if let Some(t0_val) = acc_obj.get("tier0_dedicated") {
                        let t0_ptr = join_pointer(&item_ptr, "tier0_dedicated");
                        match t0_val.as_bool() {
                            Some(b) => tier0_dedicated = b,
                            None => ctx.err_val(
                                &t0_ptr,
                                "schema-invalid-type",
                                "schema",
                                format!("`{}` must be a boolean", display_ptr(&t0_ptr)),
                            ),
                        }
                    }

                    let mut funktionsrolle = None;
                    if let Some(fr_val) = acc_obj.get("funktionsrolle") {
                        let fr_ptr = join_pointer(&item_ptr, "funktionsrolle");
                        if let Some(fr_str) = ctx.as_trimmed_non_empty_string(fr_val, &fr_ptr) {
                            if contains_spiffe_scheme_ci(&fr_str) {
                                ctx.err_val(
                                    &fr_ptr,
                                    "enterprise-spiffe-subject-forbidden",
                                    "W6",
                                    "`enterprise.accounts[].funktionsrolle` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                );
                            } else {
                                funktionsrolle = Some(fr_str);
                            }
                        }
                    }

                    let mut approval_keys = Vec::new();
                    if let Some(ak_val) = acc_obj.get("approval_keys") {
                        approval_keys = validate_account_approval_keys(
                            &mut ctx,
                            acc_obj,
                            ak_val,
                            &item_ptr,
                            &mut seen_approval_publics,
                            &ApprovalKeysContext {
                                duplicate_id_code: "enterprise-duplicate-approval-key-id",
                                duplicate_public_code: "enterprise-duplicate-approval-public-key",
                                weak_public_code: "enterprise-approval-key-weak-public",
                                missing_person_code: "enterprise-approval-key-missing-person",
                            },
                        );
                    }

                    let mut units = Vec::new();
                    if let Some(units_val) = acc_obj.get("units") {
                        let units_ptr = join_pointer(&item_ptr, "units");
                        units = validate_account_units_list(
                            &mut ctx,
                            units_val,
                            &units_ptr,
                            &AccountUnitsContext {
                                allow_null_until: true,
                                spiffe_code: "enterprise-spiffe-subject-forbidden",
                                unknown_unit_code: "enterprise-unknown-unit",
                                declared_units: declared_units.as_ref(),
                            },
                        );
                    }

                    let mut memberships = Vec::new();
                    if let Some(mem_val) = ctx.require_field(acc_obj, &item_ptr, "memberships") {
                        let mem_ptr = join_pointer(&item_ptr, "memberships");
                        match mem_val.as_array() {
                            Some(mem_items) => {
                                for (m_idx, m_item) in mem_items.iter().enumerate() {
                                    let mp = join_index(&mem_ptr, m_idx);
                                    let Some(m_obj) = ctx.require_object(m_item, &mp) else {
                                        continue;
                                    };
                                    ctx.check_closed_keys(
                                        m_obj,
                                        &mp,
                                        &[
                                            "role",
                                            "from",
                                            "until",
                                            "record",
                                            "unit",
                                            "kind",
                                            "principle",
                                            "first",
                                            "source_account",
                                        ],
                                        "schema-unknown-field",
                                        "schema",
                                    );
                                    let mut mem_unit: Option<String> = None;
                                    if let Some(unit_val) = m_obj.get("unit") {
                                        let unit_ptr = join_pointer(&mp, "unit");
                                        if let Some(unit_str) =
                                            ctx.as_trimmed_non_empty_string(unit_val, &unit_ptr)
                                        {
                                            if contains_spiffe_scheme_ci(&unit_str) {
                                                ctx.err_val(
                                                    &unit_ptr,
                                                    "enterprise-spiffe-subject-forbidden",
                                                    "W6",
                                                    "`enterprise.accounts[].memberships[].unit` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                                );
                                            } else if !is_valid_unit_id(&unit_str) {
                                                ctx.err_val(
                                                    &unit_ptr,
                                                    "schema-invalid-format",
                                                    "schema",
                                                    format!(
                                                        "`{}` must be a valid organizational unit id (`nexus_v2` `N42`)",
                                                        display_ptr(&unit_ptr)
                                                    ),
                                                );
                                            } else if let Some(ref declared) = declared_units
                                                && !declared.contains(&unit_str)
                                            {
                                                ctx.err_val(
                                                    &unit_ptr,
                                                    "enterprise-unknown-unit",
                                                    "W6",
                                                    format!(
                                                        "`{}` references undeclared organizational unit `{unit_str}` (`nexus_v2` `N42`)",
                                                        display_ptr(&unit_ptr)
                                                    ),
                                                );
                                            } else {
                                                mem_unit = Some(unit_str);
                                            }
                                        }
                                    }
                                    if let Some(kind_val) = m_obj.get("kind") {
                                        let kind_ptr = join_pointer(&mp, "kind");
                                        if let Some(kind_str) =
                                            ctx.as_trimmed_non_empty_string(kind_val, &kind_ptr)
                                            && !matches!(
                                                kind_str.as_str(),
                                                "regular"
                                                    | "temporary"
                                                    | "birthright"
                                                    | "statutory"
                                            )
                                        {
                                            ctx.err_val(
                                                &kind_ptr,
                                                "schema-invalid-format",
                                                "schema",
                                                format!(
                                                    "`{}` must be `regular`, `temporary`, `birthright`, or `statutory`",
                                                    display_ptr(&kind_ptr)
                                                ),
                                            );
                                        }
                                    }
                                    if let Some(prin_val) = m_obj.get("principle") {
                                        let prin_ptr = join_pointer(&mp, "principle");
                                        let _ =
                                            ctx.as_trimmed_non_empty_string(prin_val, &prin_ptr);
                                    }
                                    if let Some(first_val) = m_obj.get("first")
                                        && !first_val.is_boolean()
                                    {
                                        let first_ptr = join_pointer(&mp, "first");
                                        ctx.err_val(
                                            &first_ptr,
                                            "schema-invalid-type",
                                            "schema",
                                            format!(
                                                "`{}` must be a boolean",
                                                display_ptr(&first_ptr)
                                            ),
                                        );
                                    }
                                    if let Some(sa_val) = m_obj.get("source_account") {
                                        let sa_ptr = join_pointer(&mp, "source_account");
                                        if let Some(sa_str) =
                                            ctx.as_trimmed_non_empty_string(sa_val, &sa_ptr)
                                            && contains_spiffe_scheme_ci(&sa_str)
                                        {
                                            ctx.err_val(
                                                &sa_ptr,
                                                "enterprise-spiffe-subject-forbidden",
                                                "W6",
                                                "`enterprise.accounts[].memberships[].source_account` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                            );
                                        }
                                    }
                                    let role = ctx.require_non_empty_string(m_obj, &mp, "role");
                                    if let Some(ref r) = role
                                        && validate_rfc1035_label(r, MAX_DNS_LABEL_LEN).is_err()
                                    {
                                        ctx.err_val(
                                            &join_pointer(&mp, "role"),
                                            "schema-invalid-format",
                                            "schema",
                                            "membership `role` must be a lowercase RFC 1035 DNS label",
                                        );
                                    }
                                    let from = ctx.require_non_empty_string(m_obj, &mp, "from");
                                    let mut from_ok = false;
                                    if let Some(ref f) = from {
                                        if !is_valid_calendar_date(f) {
                                            ctx.err_val(
                                                &join_pointer(&mp, "from"),
                                                "schema-invalid-format",
                                                "schema",
                                                "membership `from` must be a valid calendar date (`YYYY-MM-DD`)",
                                            );
                                        } else {
                                            from_ok = true;
                                        }
                                    }
                                    let until = ctx.require_non_empty_string(m_obj, &mp, "until");
                                    let mut until_ok = false;
                                    if let Some(ref u) = until {
                                        if !is_valid_calendar_date(u) {
                                            ctx.err_val(
                                                &join_pointer(&mp, "until"),
                                                "schema-invalid-format",
                                                "schema",
                                                "membership `until` must be a valid calendar date (`YYYY-MM-DD`)",
                                            );
                                        } else {
                                            until_ok = true;
                                        }
                                    }
                                    if from_ok
                                        && until_ok
                                        && let (Some(f), Some(u)) =
                                            (from.as_deref(), until.as_deref())
                                        && u < f
                                    {
                                        ctx.err_val(
                                            &join_pointer(&mp, "until"),
                                            "schema-invalid-format",
                                            "schema",
                                            "membership `until` must not precede `from`",
                                        );
                                    }
                                    let record = ctx.require_non_empty_string(m_obj, &mp, "record");
                                    if let (Some(role), Some(from), Some(until), Some(record)) =
                                        (role, from, until, record)
                                    {
                                        memberships.push(EnterpriseMembershipSpec {
                                            role,
                                            from,
                                            until,
                                            record,
                                            unit: mem_unit,
                                        });
                                    }
                                }
                            }
                            None => ctx.err_val(
                                &mem_ptr,
                                "schema-invalid-type",
                                "schema",
                                format!("`{}` must be a YAML sequence", display_ptr(&mem_ptr)),
                            ),
                        }
                    }

                    if let Some(id) = id {
                        accounts.push(EnterpriseAccountSpec {
                            id,
                            forge,
                            approval_keys,
                            person,
                            tier0_dedicated,
                            funktionsrolle,
                            units,
                            memberships,
                        });
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/enterprise/accounts` must be a YAML sequence",
            ),
        }
    }

    let mut has_principles = false;
    if let Some(prin_val) = ent_obj.get("principles")
        && ctx
            .require_object(prin_val, "/enterprise/principles")
            .is_some()
    {
        has_principles = true;
    }

    let mut emergency = Vec::new();
    if let Some(em_val) = ent_obj.get("emergency") {
        let ptr = "/enterprise/emergency";
        match em_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ptr, idx);
                    if let Some(subj) = ctx.as_non_empty_string(item, &ip) {
                        if contains_spiffe_scheme_ci(&subj) {
                            ctx.err_val(
                                &ip,
                                "enterprise-spiffe-subject-forbidden",
                                "W6",
                                "`enterprise.emergency[]` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            );
                        } else {
                            emergency.push(subj);
                        }
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/enterprise/emergency` must be a YAML sequence",
            ),
        }
    }

    let mut adapters = BTreeMap::new();
    if let Some(ad_val) = ent_obj.get("adapters")
        && let Some(ad_map) = ctx.require_object(ad_val, "/enterprise/adapters")
    {
        for (adapter_name, entry_val) in ad_map {
            let entry_ptr = join_pointer("/enterprise/adapters", adapter_name);
            let Some(entry_obj) = ctx.require_object(entry_val, &entry_ptr) else {
                continue;
            };
            ctx.check_closed_keys(
                entry_obj,
                &entry_ptr,
                &["at", "path"],
                "schema-unknown-field",
                "schema",
            );

            let mut at = None;
            if let Some(at_val) = entry_obj.get("at") {
                let at_ptr = join_pointer(&entry_ptr, "at");
                if let Some(at_str) = ctx.as_non_empty_string(at_val, &at_ptr) {
                    if !is_valid_adapter_host_port(&at_str) {
                        ctx.err_val(
                            &at_ptr,
                            "schema-invalid-format",
                            "W31",
                            "adapter `at` must have `host:port` form with port 1..=65535 (`SPEC.md` §8.4)",
                        );
                    } else {
                        at = Some(at_str);
                    }
                }
            }

            let mut path = None;
            if let Some(path_val) = entry_obj.get("path") {
                let path_ptr = join_pointer(&entry_ptr, "path");
                if let Some(path_str) = ctx.as_non_empty_string(path_val, &path_ptr) {
                    if !is_valid_relative_spiffe_path(&path_str) {
                        ctx.err_val(
                            &path_ptr,
                            "enterprise-adapter-invalid-path",
                            "W6",
                            "adapter `path` must consist of valid SPIFFE path segments with no empty, `.`, or `..` segments (`SPEC.md` §8.4)",
                        );
                    } else if is_stream_spiffe_path(&path_str) {
                        ctx.err_val(
                            &path_ptr,
                            "enterprise-adapter-stream-path-forbidden",
                            "W6",
                            "adapter `path` must not lie under `stream/` (`SPEC.md` §8.4)",
                        );
                    } else {
                        path = Some(path_str);
                    }
                }
            }

            adapters.insert(adapter_name.clone(), EnterpriseAdapterSpec { at, path });
        }
    }

    if ctx.findings.is_empty() {
        let canonical_bytes = canonical_json_bytes(value)
            .unwrap_or_else(|_| serde_json::to_vec(value).unwrap_or_default());
        (
            Some(EnterpriseBindingFile {
                enterprise_name: enterprise_name.to_owned(),
                capabilities,
                roles,
                role_specs,
                statutory_partitions,
                declared_units: declared_units.unwrap_or_default(),
                unit_specs,
                dynamic_unit_templates,
                accounts,
                longest_term,
                has_principles,
                emergency,
                adapters,
                canonical_bytes,
            }),
            ctx.findings,
        )
    } else {
        (None, ctx.findings)
    }
}

impl EnterpriseBindingFile {
    /// Collects every Ed25519 partition key (`cosign_keys`, `wahlvorstand_keys`, and inline
    /// `roles.<role>.partition_keys`) for cryptographic curve/weak-key verification (`MF-7`).
    #[must_use]
    pub fn all_partition_keys(&self) -> Vec<&PartitionKeySpec> {
        let mut out = Vec::new();
        for part in self.statutory_partitions.values() {
            out.extend(part.cosign_keys.iter());
            out.extend(part.wahlvorstand_keys.iter());
        }
        for spec in self.role_specs.values() {
            out.extend(spec.partition_keys.iter());
        }
        out
    }
}

impl KernelGeneratedFile {
    /// Collects every Ed25519 partition key declared inside `declarations.authority` for
    /// cryptographic curve/weak-key verification (`MF-7`).
    #[must_use]
    pub fn all_partition_keys(&self) -> Vec<&PartitionKeySpec> {
        let mut out = Vec::new();
        for part in self.authority_statutory_partitions.values() {
            out.extend(part.cosign_keys.iter());
            out.extend(part.wahlvorstand_keys.iter());
        }
        for spec in self.authority_role_specs.values() {
            out.extend(spec.partition_keys.iter());
        }
        out
    }
}

const ALLOWED_ROLE_SPEC_KEYS: &[&str] = &[
    "stream",
    "bucket",
    "max_data_class",
    "delegable",
    "deleg_mode",
    "max_deleg_days",
    "max_total_deleg_days",
    "scoped_to_unit",
    "exempt_from_longest_term",
    "statutory_partition",
    "steward_role",
    "min_holders",
    "partition_keys",
];

fn validate_enterprise_roles_map(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    parent: &Map<String, Value>,
    parent_ptr: &str,
) -> (BTreeMap<String, String>, BTreeMap<String, RolePolicySpec>) {
    let mut streams = BTreeMap::new();
    let mut specs = BTreeMap::new();
    let Some(val) = ctx.require_field(parent, parent_ptr, "roles") else {
        return (streams, specs);
    };
    let ptr = join_pointer(parent_ptr, "roles");
    let Some(map) = ctx.require_object(val, &ptr) else {
        return (streams, specs);
    };
    for (name, entry) in map {
        let entry_ptr = join_pointer(&ptr, name);
        let Some(entry_obj) = ctx.require_object(entry, &entry_ptr) else {
            continue;
        };
        if let Some(spec) = validate_role_policy_spec(
            ctx,
            entry_obj,
            &entry_ptr,
            true,
            "enterprise-partition-key-weak-public",
            "enterprise-duplicate-partition-key-id",
            "enterprise-duplicate-partition-public-key",
        ) {
            if let Some(ref stream_name) = spec.stream {
                streams.insert(name.clone(), stream_name.clone());
            }
            specs.insert(name.clone(), spec);
        }
    }
    (streams, specs)
}

#[allow(
    clippy::too_many_arguments,
    reason = "reuses exact role policy schema validator across enterprise.yaml and declarations.authority"
)]
fn validate_role_policy_spec(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    entry_obj: &Map<String, Value>,
    entry_ptr: &str,
    require_stream: bool,
    weak_key_code: &str,
    dup_key_id_code: &str,
    dup_key_pub_code: &str,
) -> Option<RolePolicySpec> {
    ctx.check_closed_keys(
        entry_obj,
        entry_ptr,
        ALLOWED_ROLE_SPEC_KEYS,
        "schema-unknown-field",
        "schema",
    );

    let mut stream: Option<String> = None;
    if require_stream {
        if let Some(stream_name) = ctx.require_non_empty_string(entry_obj, entry_ptr, "stream") {
            if validate_rfc1035_label(&stream_name, MAX_DNS_LABEL_LEN).is_err() {
                ctx.err_val(
                    &join_pointer(entry_ptr, "stream"),
                    "schema-invalid-format",
                    "schema",
                    "bound `stream` name must be a lowercase RFC 1035 DNS label",
                );
            } else {
                stream = Some(stream_name);
            }
        }
    } else if let Some(stream_val) = entry_obj.get("stream") {
        let sp = join_pointer(entry_ptr, "stream");
        if let Some(stream_name) = ctx.as_non_empty_string(stream_val, &sp) {
            if validate_rfc1035_label(&stream_name, MAX_DNS_LABEL_LEN).is_err() {
                ctx.err_val(
                    &sp,
                    "schema-invalid-format",
                    "schema",
                    "bound `stream` name must be a lowercase RFC 1035 DNS label",
                );
            } else {
                stream = Some(stream_name);
            }
        }
    }

    let mut bucket = None;
    if let Some(b_val) = entry_obj.get("bucket") {
        let bp = join_pointer(entry_ptr, "bucket");
        if let Some(raw) = ctx.as_trimmed_non_empty_string(b_val, &bp) {
            match RoleBucket::parse(&raw) {
                Some(parsed) => bucket = Some(parsed),
                None => ctx.err_val(
                    &bp,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` value `{raw}` must be one of `B1_Birthright`, `B2_Discretionary`, `B3A_ElectedStatutory`, `B3B_AppointedOversight`, or `B4_Tier0ControlPlane`",
                        display_ptr(&bp)
                    ),
                ),
            }
        }
    }

    let mut max_data_class = None;
    if let Some(dc_val) = entry_obj.get("max_data_class") {
        let dp = join_pointer(entry_ptr, "max_data_class");
        if let Some(raw) = ctx.as_trimmed_non_empty_string(dc_val, &dp) {
            max_data_class = Some(raw);
        }
    }

    let delegable = parse_optional_bool(ctx, entry_obj, entry_ptr, "delegable");

    let mut deleg_mode = None;
    if let Some(dm_val) = entry_obj.get("deleg_mode") {
        let dmp = join_pointer(entry_ptr, "deleg_mode");
        if let Some(raw) = ctx.as_trimmed_non_empty_string(dm_val, &dmp) {
            match DelegMode::parse(&raw) {
                Some(parsed) => deleg_mode = Some(parsed),
                None => ctx.err_val(
                    &dmp,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` value `{raw}` must be `None`, `Transfer`, or `DualNotifiedGrant`",
                        display_ptr(&dmp)
                    ),
                ),
            }
        }
    }

    let max_deleg_days = parse_optional_nonneg_int(ctx, entry_obj, entry_ptr, "max_deleg_days", 0);
    let max_total_deleg_days =
        parse_optional_nonneg_int(ctx, entry_obj, entry_ptr, "max_total_deleg_days", 0);
    let scoped_to_unit = parse_optional_bool(ctx, entry_obj, entry_ptr, "scoped_to_unit");
    let exempt_from_longest_term =
        parse_optional_bool(ctx, entry_obj, entry_ptr, "exempt_from_longest_term");

    let mut statutory_partition = None;
    if let Some(sp_val) = entry_obj.get("statutory_partition") {
        let spp = join_pointer(entry_ptr, "statutory_partition");
        if let Some(raw) = ctx.as_trimmed_non_empty_string(sp_val, &spp) {
            if contains_spiffe_scheme_ci(&raw) {
                ctx.err_val(
                    &spp,
                    "enterprise-spiffe-subject-forbidden",
                    "W6",
                    "`statutory_partition` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                );
            } else if !is_valid_unit_id(&raw) {
                ctx.err_val(
                    &spp,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a valid partition identifier",
                        display_ptr(&spp)
                    ),
                );
            } else {
                statutory_partition = Some(raw);
            }
        }
    }

    let mut steward_role = None;
    if let Some(sr_val) = entry_obj.get("steward_role") {
        let srp = join_pointer(entry_ptr, "steward_role");
        if let Some(raw) = ctx.as_trimmed_non_empty_string(sr_val, &srp) {
            if contains_spiffe_scheme_ci(&raw) {
                ctx.err_val(
                    &srp,
                    "enterprise-spiffe-subject-forbidden",
                    "W6",
                    "`steward_role` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                );
            } else {
                steward_role = Some(raw);
            }
        }
    }

    let min_holders = parse_optional_nonneg_int(ctx, entry_obj, entry_ptr, "min_holders", 1);

    let mut partition_keys = Vec::new();
    if let Some(pk_val) = entry_obj.get("partition_keys") {
        let pkp = join_pointer(entry_ptr, "partition_keys");
        partition_keys = validate_partition_keys_list(
            ctx,
            pk_val,
            &pkp,
            weak_key_code,
            dup_key_id_code,
            dup_key_pub_code,
        );
    }

    if require_stream && stream.is_none() {
        return None;
    }

    Some(RolePolicySpec {
        stream,
        bucket,
        max_data_class,
        delegable,
        deleg_mode,
        max_deleg_days,
        max_total_deleg_days,
        scoped_to_unit,
        exempt_from_longest_term,
        statutory_partition,
        steward_role,
        min_holders,
        partition_keys,
    })
}

fn parse_optional_bool(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
) -> Option<bool> {
    let val = obj.get(field)?;
    let ptr = join_pointer(parent_ptr, field);
    match val.as_bool() {
        Some(b) => Some(b),
        None => {
            ctx.err_val(
                &ptr,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be a boolean", display_ptr(&ptr)),
            );
            None
        }
    }
}

fn parse_optional_nonneg_int(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
    min_val: i64,
) -> Option<u64> {
    let val = obj.get(field)?;
    let ptr = join_pointer(parent_ptr, field);
    match val.as_i64() {
        Some(n) if (min_val..=MAX_CANONICAL_SIGNED_INT).contains(&n) => u64::try_from(n).ok(),
        Some(_) => {
            ctx.err_val(
                &ptr,
                "schema-invalid-format",
                "schema",
                format!(
                    "`{}` must be an integer >= {min_val} within RFC 8785 range",
                    display_ptr(&ptr)
                ),
            );
            None
        }
        None => {
            ctx.err_val(
                &ptr,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be an integer >= {min_val}", display_ptr(&ptr)),
            );
            None
        }
    }
}

fn validate_partition_keys_list(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    keys_val: &Value,
    keys_ptr: &str,
    weak_key_code: &str,
    dup_key_id_code: &str,
    dup_key_pub_code: &str,
) -> Vec<PartitionKeySpec> {
    let Some(items) = keys_val.as_array() else {
        ctx.err_val(
            keys_ptr,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be a YAML sequence", display_ptr(keys_ptr)),
        );
        return Vec::new();
    };
    let mut seen_ids = BTreeSet::new();
    let mut seen_publics = BTreeSet::new();
    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let kp = join_index(keys_ptr, idx);
        let Some(k_obj) = ctx.require_object(item, &kp) else {
            continue;
        };
        ctx.check_closed_keys(
            k_obj,
            &kp,
            &["id", "scheme", "public"],
            "schema-unknown-field",
            "schema",
        );
        let valid_id = match ctx.require_trimmed_non_empty_string(k_obj, &kp, "id") {
            Some(id_str) => {
                let id_ptr = join_pointer(&kp, "id");
                if !seen_ids.insert(id_str.clone()) {
                    ctx.err_val(
                        &id_ptr,
                        dup_key_id_code,
                        "MF-7",
                        format!(
                            "duplicate partition key `id` `{id_str}` within `{}` (`SPEC.md` §8.4)",
                            display_ptr(keys_ptr)
                        ),
                    );
                    None
                } else {
                    Some(id_str)
                }
            }
            None => None,
        };
        let mut scheme_ok = false;
        if let Some(scheme_val) = ctx.require_field(k_obj, &kp, "scheme") {
            let sp = join_pointer(&kp, "scheme");
            match scheme_val.as_str() {
                Some("ed25519") => scheme_ok = true,
                Some(_) => ctx.err_val(
                    &sp,
                    "schema-invalid-format",
                    "schema",
                    format!("`{}` must be `ed25519` (`MF-7`)", display_ptr(&sp)),
                ),
                None => ctx.err_val(
                    &sp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string (`ed25519`)", display_ptr(&sp)),
                ),
            }
        }
        let pub_ptr = join_pointer(&kp, "public");
        let mut decoded_pub: Option<[u8; 32]> = None;
        if let Some(pub_val) = ctx.require_field(k_obj, &kp, "public") {
            match pub_val.as_str() {
                Some(hex) => match decode_hex_32(hex) {
                    Some(bytes) if bytes == [0u8; 32] || is_known_weak_ed25519_point(&bytes) => {
                        ctx.err_val(
                            &pub_ptr,
                            weak_key_code,
                            "MF-7",
                            format!(
                                "`{}` must be a non-zero, non-weak Ed25519 public key (`SPEC.md` §8.4)",
                                display_ptr(&pub_ptr)
                            ),
                        );
                    }
                    Some(bytes) => {
                        if !seen_publics.insert(bytes) {
                            ctx.err_val(
                                &pub_ptr,
                                dup_key_pub_code,
                                "MF-7",
                                format!(
                                    "duplicate Ed25519 partition public key at `{}` (`SPEC.md` §8.4)",
                                    display_ptr(&pub_ptr)
                                ),
                            );
                        } else {
                            decoded_pub = Some(bytes);
                        }
                    }
                    None => ctx.err_val(
                        &pub_ptr,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be exactly 64 lowercase hexadecimal characters (32-byte Ed25519 public key, `MF-7`)",
                            display_ptr(&pub_ptr)
                        ),
                    ),
                },
                None => ctx.err_val(
                    &pub_ptr,
                    "schema-invalid-type",
                    "schema",
                    format!(
                        "`{}` must be a 64-character lowercase hexadecimal string",
                        display_ptr(&pub_ptr)
                    ),
                ),
            }
        }
        if scheme_ok && let (Some(id), Some(public)) = (valid_id, decoded_pub) {
            out.push(PartitionKeySpec {
                pointer: pub_ptr,
                id,
                public,
            });
        }
    }
    out
}

fn validate_statutory_partitions_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
    weak_key_code: &str,
    dup_key_id_code: &str,
    dup_key_pub_code: &str,
) -> BTreeMap<String, PartitionDeclarationSpec> {
    let mut out = BTreeMap::new();
    let Some(map) = ctx.require_object(val, ptr) else {
        return out;
    };
    for (part_id, entry) in map {
        let ep = join_pointer(ptr, part_id);
        if contains_spiffe_scheme_ci(part_id) || !is_valid_unit_id(part_id) {
            ctx.err_key(
                &ep,
                "schema-invalid-format",
                "schema",
                format!(
                    "statutory partition key `{part_id}` at `{}` must be a valid partition identifier",
                    display_ptr(&ep)
                ),
            );
        }
        let Some(p_obj) = ctx.require_object(entry, &ep) else {
            continue;
        };
        ctx.check_closed_keys(
            p_obj,
            &ep,
            &[
                "bucket",
                "cosign_keys",
                "wahlvorstand_keys",
                "statutory_term_days",
                "min_signatures",
            ],
            "schema-unknown-field",
            "schema",
        );

        let mut bucket = None;
        if let Some(b_val) = ctx.require_field(p_obj, &ep, "bucket") {
            let bp = join_pointer(&ep, "bucket");
            if let Some(raw) = ctx.as_trimmed_non_empty_string(b_val, &bp) {
                match RoleBucket::parse(&raw) {
                    Some(
                        parsed @ (RoleBucket::B3aElectedStatutory
                        | RoleBucket::B3bAppointedOversight),
                    ) => {
                        bucket = Some(parsed);
                    }
                    _ => ctx.err_val(
                        &bp,
                        "schema-invalid-format",
                        "MF-7",
                        format!(
                            "`{}` must be `B3A_ElectedStatutory` or `B3B_AppointedOversight` (`SF-8`)",
                            display_ptr(&bp)
                        ),
                    ),
                }
            }
        }

        let cosign_keys = match p_obj.get("cosign_keys") {
            Some(ck_val) => validate_partition_keys_list(
                ctx,
                ck_val,
                &join_pointer(&ep, "cosign_keys"),
                weak_key_code,
                dup_key_id_code,
                dup_key_pub_code,
            ),
            None => Vec::new(),
        };
        let wahlvorstand_keys = match p_obj.get("wahlvorstand_keys") {
            Some(wk_val) => validate_partition_keys_list(
                ctx,
                wk_val,
                &join_pointer(&ep, "wahlvorstand_keys"),
                weak_key_code,
                dup_key_id_code,
                dup_key_pub_code,
            ),
            None => Vec::new(),
        };

        let statutory_term_days =
            parse_optional_nonneg_int(ctx, p_obj, &ep, "statutory_term_days", 1);
        let min_signatures =
            parse_optional_nonneg_int(ctx, p_obj, &ep, "min_signatures", 1).unwrap_or(1);

        if !cosign_keys.is_empty() && min_signatures > cosign_keys.len() as u64 {
            ctx.err_val(
                &join_pointer(&ep, "min_signatures"),
                "schema-invalid-format",
                "MF-7",
                format!(
                    "`{}` ({min_signatures}) exceeds declared `cosign_keys` count ({})",
                    display_ptr(&join_pointer(&ep, "min_signatures")),
                    cosign_keys.len()
                ),
            );
        }

        if let Some(bucket) = bucket {
            out.insert(
                part_id.clone(),
                PartitionDeclarationSpec {
                    id: part_id.clone(),
                    pointer: ep,
                    bucket,
                    cosign_keys,
                    wahlvorstand_keys,
                    statutory_term_days,
                    min_signatures,
                },
            );
        }
    }
    out
}

fn validate_dynamic_unit_templates_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
    declared_units: Option<&BTreeSet<String>>,
    spiffe_code: &str,
    unknown_unit_code: &str,
) -> Vec<DynamicUnitTemplateSpec> {
    let mut out = Vec::new();
    let Some(items) = val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            format!("`{ptr}` must be a YAML sequence"),
        );
        return out;
    };
    let mut seen_ids = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        let ip = join_index(ptr, idx);
        let Some(obj) = ctx.require_object(item, &ip) else {
            continue;
        };
        ctx.check_closed_keys(
            obj,
            &ip,
            &[
                "id",
                "parent_unit",
                "unit_kind",
                "kind",
                "allowed_roles",
                "max_duration_days",
                "require_valid_until",
                "atomic_revoke_on_close",
            ],
            "schema-unknown-field",
            "schema",
        );

        let id = ctx.require_trimmed_non_empty_string(obj, &ip, "id");
        if let Some(ref id_str) = id {
            let id_ptr = join_pointer(&ip, "id");
            if contains_spiffe_scheme_ci(id_str) {
                ctx.err_val(
                    &id_ptr,
                    spiffe_code,
                    "W6",
                    format!(
                        "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                        display_ptr(&id_ptr)
                    ),
                );
            } else if !is_valid_unit_id(id_str) {
                ctx.err_val(
                    &id_ptr,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a valid template identifier",
                        display_ptr(&id_ptr)
                    ),
                );
            } else if !seen_ids.insert(id_str.clone()) {
                ctx.err_val(
                    &id_ptr,
                    "schema-duplicate-entry",
                    "schema",
                    format!("duplicate dynamic unit template `id` `{id_str}` in `{ptr}`"),
                );
            }
        }

        let parent_unit = ctx.require_trimmed_non_empty_string(obj, &ip, "parent_unit");
        if let Some(ref pu) = parent_unit {
            let pup = join_pointer(&ip, "parent_unit");
            if contains_spiffe_scheme_ci(pu) {
                ctx.err_val(
                    &pup,
                    spiffe_code,
                    "W6",
                    format!(
                        "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                        display_ptr(&pup)
                    ),
                );
            } else if !is_valid_unit_id(pu) {
                ctx.err_val(
                    &pup,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a valid organizational unit id",
                        display_ptr(&pup)
                    ),
                );
            } else if let Some(declared) = declared_units
                && !declared.is_empty()
                && !declared.contains(pu)
            {
                ctx.err_val(
                    &pup,
                    unknown_unit_code,
                    "W6",
                    format!(
                        "`{}` references undeclared organizational unit `{pu}`",
                        display_ptr(&pup)
                    ),
                );
            }
        }

        let mut unit_kind = UnitKind::Project;
        let kind_field = obj
            .get("unit_kind")
            .map(|v| ("unit_kind", v))
            .or_else(|| obj.get("kind").map(|v| ("kind", v)));
        if let Some((field_name, kind_val)) = kind_field {
            let kp = join_pointer(&ip, field_name);
            if let Some(raw) = ctx.as_trimmed_non_empty_string(kind_val, &kp) {
                match UnitKind::parse(&raw) {
                    Some(parsed @ (UnitKind::Project | UnitKind::Service)) => unit_kind = parsed,
                    _ => ctx.err_val(
                        &kp,
                        "schema-invalid-format",
                        "MF-7",
                        format!(
                            "`{}` must be `project` or `service` (`SPEC.md` §8.4)",
                            display_ptr(&kp)
                        ),
                    ),
                }
            }
        }

        let mut allowed_roles = Vec::new();
        if let Some(ar_val) = obj.get("allowed_roles") {
            let arp = join_pointer(&ip, "allowed_roles");
            match ar_val.as_array() {
                Some(roles) => {
                    for (r_idx, r_val) in roles.iter().enumerate() {
                        let rip = join_index(&arp, r_idx);
                        if let Some(r_str) = ctx.as_trimmed_non_empty_string(r_val, &rip) {
                            if validate_rfc1035_label(&r_str, MAX_DNS_LABEL_LEN).is_err() {
                                ctx.err_val(
                                    &rip,
                                    "schema-invalid-format",
                                    "schema",
                                    format!(
                                        "`{}` role `{r_str}` must be a lowercase RFC 1035 DNS label",
                                        display_ptr(&rip)
                                    ),
                                );
                            } else {
                                allowed_roles.push(r_str);
                            }
                        }
                    }
                }
                None => ctx.err_val(
                    &arp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a YAML sequence", display_ptr(&arp)),
                ),
            }
        }

        let max_duration_days = parse_optional_nonneg_int(ctx, obj, &ip, "max_duration_days", 1);
        let require_valid_until = parse_optional_bool(ctx, obj, &ip, "require_valid_until");
        let atomic_revoke_on_close = parse_optional_bool(ctx, obj, &ip, "atomic_revoke_on_close");

        if let (Some(id), Some(parent_unit)) = (id, parent_unit) {
            out.push(DynamicUnitTemplateSpec {
                id,
                pointer: ip,
                parent_unit,
                unit_kind,
                allowed_roles,
                max_duration_days,
                require_valid_until,
                atomic_revoke_on_close,
            });
        }
    }
    out
}

fn validate_enterprise_stream_map(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    parent: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(val) = ctx.require_field(parent, parent_ptr, field) else {
        return out;
    };
    let ptr = join_pointer(parent_ptr, field);
    let Some(map) = ctx.require_object(val, &ptr) else {
        return out;
    };
    for (name, entry) in map {
        let entry_ptr = join_pointer(&ptr, name);
        let Some(entry_obj) = ctx.require_object(entry, &entry_ptr) else {
            continue;
        };
        ctx.check_closed_keys(
            entry_obj,
            &entry_ptr,
            &["stream"],
            "schema-unknown-field",
            "schema",
        );
        if let Some(stream_name) = ctx.require_non_empty_string(entry_obj, &entry_ptr, "stream") {
            if validate_rfc1035_label(&stream_name, MAX_DNS_LABEL_LEN).is_err() {
                ctx.err_val(
                    &join_pointer(&entry_ptr, "stream"),
                    "schema-invalid-format",
                    "schema",
                    "bound `stream` name must be a lowercase RFC 1035 DNS label",
                );
            } else {
                out.insert(name.clone(), stream_name);
            }
        }
    }
    out
}

/// Validates a parsed `kernel/enterprise.generated.yaml` document against `SPEC.md` §8.4.
///
/// Enforces:
/// - Strict top-level (`declarations`, optional `streams.reads`) and `declarations` allow-lists
///   (`authority`, `capabilities`, `new_runs`, `rule_sets`, `rule_signatures`, `flow`, `calls`,
///   `bindings`, `adapters`, `views`, `four_eyes`, `duties`, `inbound`, `questions`, `tables`),
///   refusing all chart/infrastructure/installation and unemitted keys (`input`, `installationCalls`,
///   `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`, `declarations.gate`,
///   `declarations.svid`, `declarations.views_key`, `declarations.principles`, `declarations.keys`,
///   `declarations.publish`, `declarations.windows`, etc.).
/// - Exact YAML `null` rule (`SPEC.md` §8.4): deeply forbidden in `declarations.authority`,
///   `declarations.new_runs`, `declarations.rule_signatures`, `declarations.flow`,
///   `declarations.adapters`, `declarations.calls`, `declarations.views`, `declarations.four_eyes`,
///   `declarations.duties`, `declarations.inbound`, `declarations.questions`, `declarations.tables`,
///   `streams`, on all top-level and direct child keys, and as bare `null` list elements; admitted
///   strictly inside carried list-element payloads of `declarations.rule_sets[]`,
///   `declarations.capabilities[]`, and `declarations.bindings[]`.
/// - `declarations.authority` explicit `capabilities` and `rows` arrays, case-insensitive
///   `spiffe://` exclusion across all subject fields, unique non-empty optional `accounts[].forge`,
///   extracted `accounts[].memberships[].subject` entries for cross-file two-spelling validation,
///   exact RFC 8785 canonical JSON serializability, and `<= 786,423` bytes cap on `head`.
/// - `declarations.capabilities[]`: `carrier == "dispatch/1"` with no `module` key, OR
///   `carrier == "wasm-core/1"` with a required confined `module` path under
///   `/var/run/nexus/modules/<safe-basename>.wasm` (no `..` or nested slashes), plus path-spelled
///   `<groupScheme>` roles on `consent.roles[]` and `ask` `roles[]` (refusing `group:` and
///   `spiffe://`).
/// - `declarations.new_runs`: deeply zero `null`s, YAML mapping `{ <capability>: <version> }` of
///   trimmed non-empty printable strings where every entry matches a `(name, version)` declared in
///   `declarations.capabilities[]`, and every capability declaring `> 1` distinct versions is named
///   (`nexus_v2` `N40b`, `config.rs:1114-1127`).
/// - `declarations.calls[]`: exact 4-field shape (`subject`, `call`, `capability`, `object_type`)
///   — plus required non-empty capability `tasks: ["c-<capability>", ...]` strictly on `budgets` —
///   `group:<groupScheme>` role subjects (or `bearbeitung:`/`beteiligte:` strictly for `project`,
///   `records`, `holds`, `signals`, `staging`, `staging-read`, and `view`, `person:<capability>`
///   strictly for `project`, `records`, `holds`, `signals`, `staging`, `staging-read`, and
///   `bearbeitung:<capability>` for `inbound`), zero `spiffe://` or bare paths, and strict
///   enterprise call allow-list.
/// - `declarations.adapters.*`: `at` (`host:port`) and `id` (`spiffe://...` outside `stream/`).
/// - `declarations.views[]`, `declarations.four_eyes[]`, `declarations.tables`: strict kernel-load
///   shape parity (`nexus_v2` `view.rs`, `row.rs`, `config.rs`).
#[must_use]
pub fn validate_kernel_generated_value(
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<KernelGeneratedFile>, Vec<ValidationFinding>) {
    let mut ctx = EnterpriseValidatorCtx::new(file_path, side, spans);

    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(
        root,
        "",
        ALLOWED_KERNEL_GENERATED_TOP_LEVEL_KEYS,
        "kernel-generated-forbidden-key",
        "W6",
    );

    // Optional `streams` top-level block: sole allowed key `reads: [<non-empty string>...]`,
    // deeply forbidding YAML `null`.
    let mut streams_reads = None;
    if let Some(streams_val) = root.get("streams") {
        let ptr = "/streams";
        ctx.check_no_deep_null(streams_val, ptr);
        if let Some(streams_obj) = ctx.require_object(streams_val, ptr) {
            ctx.check_closed_keys(
                streams_obj,
                ptr,
                &["reads"],
                "kernel-generated-forbidden-key",
                "W6",
            );
            if let Some(reads_val) = ctx.require_field(streams_obj, ptr, "reads") {
                let reads_ptr = "/streams/reads";
                match reads_val.as_array() {
                    Some(items) => {
                        let mut reads = Vec::with_capacity(items.len());
                        for (idx, item) in items.iter().enumerate() {
                            let ip = join_index(reads_ptr, idx);
                            if let Some(s) = ctx.as_non_empty_string(item, &ip) {
                                reads.push(s);
                            }
                        }
                        streams_reads = Some(reads);
                    }
                    None => ctx.err_val(
                        reads_ptr,
                        "schema-invalid-type",
                        "schema",
                        "`/streams/reads` must be a YAML sequence of non-empty capability names",
                    ),
                }
            }
        }
    }

    let Some(decl_val) = ctx.require_field(root, "", "declarations") else {
        return (None, ctx.findings);
    };
    if decl_val.is_null() {
        ctx.err_val(
            "/declarations",
            "kernel-generated-null-forbidden",
            "W6",
            "YAML `null` is forbidden at `/declarations` in `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4)",
        );
        return (None, ctx.findings);
    }
    let Some(decl_obj) = ctx.require_object(decl_val, "/declarations") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(
        decl_obj,
        "/declarations",
        ALLOWED_KERNEL_GENERATED_DECLARATION_KEYS,
        "kernel-generated-forbidden-key",
        "W6",
    );

    // Every direct child of `declarations` must be non-null (exact YAML `null` rule).
    for (k, v) in decl_obj {
        if v.is_null() {
            let child_ptr = join_pointer("/declarations", k);
            ctx.err_val(
                &child_ptr,
                "kernel-generated-null-forbidden",
                "W6",
                format!(
                    "YAML `null` is forbidden on direct child `{}` in `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4)",
                    display_ptr(&child_ptr)
                ),
            );
        }
    }

    // 1. Required `declarations.authority`.
    let mut parsed_authority: Option<(Value, Vec<u8>)> = None;
    let mut authority_collected = AuthorityCollected::default();
    if let Some(auth_val) = ctx.require_field(decl_obj, "/declarations", "authority")
        && !auth_val.is_null()
    {
        parsed_authority =
            validate_authority_section(&mut ctx, auth_val, side, &mut authority_collected);
    }

    // 2. Optional `declarations.capabilities[]`: non-null objects, `carrier == "dispatch/1"`,
    //    NO `module` key; carried JSON `null`s inside element payloads are preserved verbatim;
    //    `consent.roles[]` and `ask` `roles[]` use the path spelling (`<groupScheme>`).
    let mut capability_token_roles = Vec::new();
    let mut declared_cap_versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut declared_cap_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut caps_missing_version: BTreeMap<String, String> = BTreeMap::new();
    if let Some(caps_val) = decl_obj.get("capabilities")
        && !caps_val.is_null()
    {
        let ptr = "/declarations/capabilities";
        match caps_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ptr, idx);
                    if item.is_null() {
                        ctx.err_val(
                            &ip,
                            "kernel-generated-null-forbidden",
                            "W6",
                            format!(
                                "bare `null` list element is forbidden at `{}` (`SPEC.md` §8.4)",
                                display_ptr(&ip)
                            ),
                        );
                        continue;
                    }
                    let Some(cap_obj) = ctx.require_object(item, &ip) else {
                        continue;
                    };
                    let cap_name = ctx.require_trimmed_non_empty_string(cap_obj, &ip, "name");
                    let cap_version = cap_obj.get("version").and_then(|v| {
                        ctx.as_trimmed_non_empty_string(v, &join_pointer(&ip, "version"))
                    });
                    if let Some(ref name) = cap_name {
                        *declared_cap_counts.entry(name.clone()).or_insert(0) += 1;
                        if let Some(ref version) = cap_version {
                            if !declared_cap_versions
                                .entry(name.clone())
                                .or_default()
                                .insert(version.clone())
                            {
                                ctx.err_val(
                                    &join_pointer(&ip, "version"),
                                    "kernel-capability-duplicate-version",
                                    "W6",
                                    format!(
                                        "duplicate capability version `{name}` `{version}` in `declarations.capabilities[]` (`SPEC.md` §8.4, `nexus_v2` `N40b`)"
                                    ),
                                );
                            }
                        } else if !cap_obj.contains_key("version") {
                            caps_missing_version
                                .entry(name.clone())
                                .or_insert_with(|| ip.clone());
                        }
                    }
                    match cap_obj.get("carrier").and_then(Value::as_str) {
                        Some("dispatch/1") => {
                            if cap_obj.contains_key("module") {
                                ctx.err_key(
                                    &join_pointer(&ip, "module"),
                                    "kernel-capability-module-forbidden",
                                    "W6",
                                    "`declarations.capabilities[].module` is forbidden on `dispatch/1` capabilities (`SPEC.md` §8.4)",
                                );
                            }
                        }
                        Some("wasm-core/1") => match cap_obj.get("module") {
                            None => ctx.err_key(
                                &ip,
                                "kernel-capability-module-missing",
                                "W6",
                                "`declarations.capabilities[].module` is required for `wasm-core/1` capabilities and must lie under `/var/run/nexus/modules/` (`SPEC.md` §8.4)",
                            ),
                            Some(Value::String(path))
                                if is_valid_confined_wasm_module_path(path) => {}
                            Some(_) => ctx.err_val(
                                &join_pointer(&ip, "module"),
                                "kernel-capability-module-invalid",
                                "W6",
                                "`declarations.capabilities[].module` must match `^/var/run/nexus/modules/[a-z0-9][a-z0-9._-]*\\.wasm$` with no `..` or nested path (`SPEC.md` §8.4)",
                            ),
                        },
                        _ => {
                            if cap_obj.contains_key("module") {
                                ctx.err_key(
                                    &join_pointer(&ip, "module"),
                                    "kernel-capability-module-forbidden",
                                    "W6",
                                    "`declarations.capabilities[].module` is only admitted on `wasm-core/1` capabilities (`SPEC.md` §8.4)",
                                );
                            }
                            ctx.err_val(
                                &join_pointer(&ip, "carrier"),
                                "kernel-capability-invalid-carrier",
                                "W6",
                                "`declarations.capabilities[].carrier` must be `dispatch/1` or `wasm-core/1` (`SPEC.md` §8.4)",
                            );
                        }
                    }
                    collect_capability_token_roles(
                        &mut ctx,
                        cap_obj,
                        &ip,
                        &mut capability_token_roles,
                    );
                }
                for (name, count) in &declared_cap_counts {
                    if *count > 1
                        && let Some(missing_ptr) = caps_missing_version.get(name)
                    {
                        ctx.err_key(
                            missing_ptr,
                            "schema-missing-field",
                            "schema",
                            format!(
                                "missing required property `version` at `{}` for multi-entry capability `{name}`",
                                display_ptr(missing_ptr)
                            ),
                        );
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/capabilities` must be a YAML sequence",
            ),
        }
    }

    // 2b. Optional `declarations.new_runs`: deeply zero `null`s, mapping `{ <cap>: <version> }`
    //     whose entries match declared `(name, version)` pairs in `declarations.capabilities[]`,
    //     and required for every capability declaring `> 1` distinct versions (`nexus_v2` `N40b`).
    validate_new_runs_section(&mut ctx, decl_obj, &declared_cap_versions);

    // 3. Optional `declarations.rule_sets[]` and `declarations.bindings[]`: list of non-null
    //    objects (carried payload `null`s inside each object are admitted).
    let mut bindings = Vec::new();
    for list_field in ["rule_sets", "bindings"] {
        if let Some(list_val) = decl_obj.get(list_field)
            && !list_val.is_null()
        {
            let ptr = join_pointer("/declarations", list_field);
            match list_val.as_array() {
                Some(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        let ip = join_index(&ptr, idx);
                        if item.is_null() {
                            ctx.err_val(
                                &ip,
                                "kernel-generated-null-forbidden",
                                "W6",
                                format!(
                                    "bare `null` list element is forbidden at `{}` (`SPEC.md` §8.4)",
                                    display_ptr(&ip)
                                ),
                            );
                        } else if let Some(b_obj) = ctx.require_object(item, &ip)
                            && list_field == "bindings"
                        {
                            let name = b_obj.get("name").and_then(Value::as_str).map(str::to_owned);
                            let level = b_obj
                                .get("level")
                                .and_then(Value::as_u64)
                                .and_then(|n| u8::try_from(n).ok());
                            let backend_adapters = b_obj
                                .get("backends")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|b| {
                                            b.as_object()
                                                .and_then(|o| o.get("adapter"))
                                                .and_then(Value::as_str)
                                                .map(str::to_owned)
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let canonical_bytes = canonical_json_bytes(item).ok();
                            bindings.push(KernelBindingEntry {
                                index: idx,
                                name,
                                level,
                                backend_adapters,
                                canonical_bytes,
                            });
                        }
                    }
                }
                None => ctx.err_val(
                    &ptr,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a YAML sequence", display_ptr(&ptr)),
                ),
            }
        }
    }

    // 4. Optional `declarations.flow`: deeply zero `null`s, required `model` and `classes` checked
    //    against `installation.yaml` in cross-file validation.
    let mut flow = None;
    if let Some(flow_val) = decl_obj.get("flow")
        && !flow_val.is_null()
    {
        let ptr = "/declarations/flow";
        ctx.check_no_deep_null(flow_val, ptr);
        if let Some(flow_obj) = ctx.require_object(flow_val, ptr) {
            let model = ctx.require_non_empty_string(flow_obj, ptr, "model");
            let mut classes = None;
            if let Some(cls_val) = ctx.require_field(flow_obj, ptr, "classes") {
                let cls_ptr = "/declarations/flow/classes";
                match cls_val.as_array() {
                    Some(items) if !items.is_empty() => {
                        let mut out = Vec::with_capacity(items.len());
                        let mut ok = true;
                        for (idx, item) in items.iter().enumerate() {
                            let ip = join_index(cls_ptr, idx);
                            if let Some(s) = ctx.as_non_empty_string(item, &ip) {
                                out.push(s);
                            } else {
                                ok = false;
                            }
                        }
                        if ok {
                            classes = Some(out);
                        }
                    }
                    Some(_) => ctx.err_val(
                        cls_ptr,
                        "schema-empty-collection",
                        "schema",
                        "`/declarations/flow/classes` must contain at least one data class",
                    ),
                    None => ctx.err_val(
                        cls_ptr,
                        "schema-invalid-type",
                        "schema",
                        "`/declarations/flow/classes` must be a YAML sequence",
                    ),
                }
            }
            if let (Some(model), Some(classes)) = (model, classes) {
                flow = Some(KernelFlowSpec { model, classes });
            }
        }
    }

    // 5. Optional `declarations.calls[]`: deeply zero `null`s, exact 4-field shape (`subject`,
    //    `call`, `capability`, `object_type`) — plus required non-empty capability `tasks`
    //    strictly for `budgets` — `group:` subjects (or `bearbeitung:`/`beteiligte:` row-read
    //    subjects strictly for `project`/`records`/`holds`/`signals`/`staging`/`staging-read`/`view`,
    //    `person:<cap>` for `project`/`records`/`holds`/`signals`/`staging`/`staging-read` against
    //    declared capabilities, or `bearbeitung:<cap>` for `inbound`), zero `spiffe://`, strict
    //    enterprise call allow-list.
    let mut calls = Vec::new();
    let mut has_inbound_call = false;
    if let Some(calls_val) = decl_obj.get("calls")
        && !calls_val.is_null()
    {
        let ptr = "/declarations/calls";
        ctx.check_no_deep_null(calls_val, ptr);
        match calls_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ptr, idx);
                    let Some(c_obj) = ctx.require_object(item, &ip) else {
                        continue;
                    };
                    let is_budgets = c_obj.get("call").and_then(Value::as_str) == Some("budgets");
                    let is_inbound = c_obj.get("call").and_then(Value::as_str) == Some("inbound");
                    let is_view = c_obj.get("call").and_then(Value::as_str) == Some("view");
                    let allowed_call_fields: &[&str] = if is_budgets {
                        &["subject", "call", "capability", "object_type", "tasks"]
                    } else {
                        &["subject", "call", "capability", "object_type"]
                    };
                    ctx.check_closed_keys(
                        c_obj,
                        &ip,
                        allowed_call_fields,
                        "kernel-call-forbidden-field",
                        "W6",
                    );

                    let subject = ctx.require_non_empty_string(c_obj, &ip, "subject");
                    let call = ctx.require_non_empty_string(c_obj, &ip, "call");
                    let capability = require_string_allow_empty(&mut ctx, c_obj, &ip, "capability");
                    let object_type =
                        require_string_allow_empty(&mut ctx, c_obj, &ip, "object_type");

                    if is_budgets {
                        validate_budgets_call_tasks(&mut ctx, c_obj, &ip);
                    }

                    let mut call_allowed = false;
                    let mut row_call_allowed = false;
                    let mut person_call_allowed = false;
                    if let (Some(call_str), Some(cap_str), Some(ot_str)) = (
                        call.as_deref(),
                        capability.as_deref(),
                        object_type.as_deref(),
                    ) {
                        if call_str == "inbound" {
                            call_allowed =
                                cap_str.is_empty() && is_trimmed_non_empty_printable(ot_str);
                            if call_allowed {
                                has_inbound_call = true;
                            }
                        } else if call_str == "view" {
                            call_allowed = cap_str.is_empty()
                                && is_valid_kernel_name(ot_str)
                                && !contains_spiffe_scheme_ci(ot_str);
                            row_call_allowed = call_allowed;
                        } else {
                            let cap_scoped = !cap_str.is_empty() && ot_str.is_empty();
                            let factory_scoped = cap_str.is_empty() && !ot_str.is_empty();
                            call_allowed = (cap_scoped
                                && ALLOWED_CAPABILITY_CALLS.contains(&call_str))
                                || (factory_scoped && ALLOWED_FACTORY_CALLS.contains(&call_str));
                            row_call_allowed = (cap_scoped
                                && ALLOWED_ROW_CAPABILITY_CALLS.contains(&call_str))
                                || (factory_scoped
                                    && ALLOWED_ROW_FACTORY_CALLS.contains(&call_str));
                            person_call_allowed = row_call_allowed;
                        }
                        if !call_allowed {
                            ctx.err_val(
                                &join_pointer(&ip, "call"),
                                "kernel-call-forbidden",
                                "W6",
                                format!(
                                    "call `{call_str}` (capability=`{cap_str}`, object_type=`{ot_str}`) is forbidden in `declarations.calls` (`SPEC.md` §8.4)"
                                ),
                            );
                        }
                    }

                    if let Some(ref subj) = subject {
                        if contains_spiffe_scheme_ci(subj) {
                            ctx.err_val(
                                &join_pointer(&ip, "subject"),
                                "kernel-call-spiffe-subject-forbidden",
                                "W6",
                                "`declarations.calls[].subject` must not be a `spiffe://` subject; only `group:` role subjects (or `bearbeitung:`/`beteiligte:` for `project`/`records`/`holds`/`signals`/`staging`/`staging-read`/`view`, `person:<capability>` for `project`/`records`/`holds`/`signals`/`staging`/`staging-read`, or `bearbeitung:<capability>` for `inbound`) are admitted (`SPEC.md` §8.4)",
                            );
                        } else if is_inbound {
                            let ok = subj.strip_prefix("bearbeitung:").is_some_and(|cap| {
                                validate_rfc1035_label(cap, MAX_DNS_LABEL_LEN).is_ok()
                            });
                            if !ok {
                                ctx.err_val(
                                    &join_pointer(&ip, "subject"),
                                    "kernel-call-invalid-subject",
                                    "W6",
                                    "`declarations.calls[]` with `call: inbound` admits only `bearbeitung:<capability>` subjects (`SPEC.md` §8.4, `nexus_v2` `N20a`)",
                                );
                            }
                        } else if is_view {
                            if !is_valid_authority_row_subject(subj) {
                                ctx.err_val(
                                    &join_pointer(&ip, "subject"),
                                    "kernel-call-invalid-subject",
                                    "W6",
                                    "`declarations.calls[]` with `call: view` admits only `bearbeitung:` and `beteiligte:` subjects (never `group:`, `person:`, or `spiffe://`; `SPEC.md` §8.4)",
                                );
                            }
                        } else if subj.starts_with("group:") && subj.len() > "group:".len() {
                            // Cross-file `validate.rs` checks exact `group:<groupScheme>`, factory, Stream, and role.
                        } else if is_valid_authority_row_subject(subj) {
                            if call_allowed && !row_call_allowed {
                                ctx.err_val(
                                    &join_pointer(&ip, "subject"),
                                    "kernel-call-invalid-subject",
                                    "W6",
                                    "`bearbeitung:` and `beteiligte:` subjects in `declarations.calls` are admitted only for `project`, `records`, `holds`, `signals`, `staging`, `staging-read`, and `view` (`SPEC.md` §8.4)",
                                );
                            }
                        } else if let Some(person_cap) = parse_person_capability_subject(subj) {
                            if call_allowed && !person_call_allowed {
                                ctx.err_val(
                                    &join_pointer(&ip, "subject"),
                                    "kernel-call-invalid-subject",
                                    "W6",
                                    "`person:<capability>` subjects in `declarations.calls` are admitted only for `project`, `records`, `holds`, `signals`, `staging`, and `staging-read` (`SPEC.md` §8.4, `nexus_v2` `N11c`/`N11d`)",
                                );
                            } else if person_call_allowed {
                                if !declared_cap_counts.contains_key(person_cap) {
                                    ctx.err_val(
                                        &join_pointer(&ip, "subject"),
                                        "kernel-call-unknown-capability",
                                        "W6",
                                        format!(
                                            "`declarations.calls[].subject` `{subj}` references capability `{person_cap}` not declared in `declarations.capabilities[]` (`SPEC.md` §8.4, `nexus_v2` `N11c`)"
                                        ),
                                    );
                                } else if let Some(cap_str) = capability.as_deref()
                                    && !cap_str.is_empty()
                                    && cap_str != person_cap
                                {
                                    ctx.err_val(
                                        &join_pointer(&ip, "subject"),
                                        "kernel-call-invalid-subject",
                                        "W6",
                                        format!(
                                            "`declarations.calls[].subject` `{subj}` for capability-scoped call must match `capability` `{cap_str}` (`SPEC.md` §8.4, `nexus_v2` `N11c`)"
                                        ),
                                    );
                                }
                            }
                        } else {
                            ctx.err_val(
                                &join_pointer(&ip, "subject"),
                                "kernel-call-invalid-subject",
                                "W6",
                                "`declarations.calls[].subject` must use `group:<groupScheme>` (or `bearbeitung:`/`beteiligte:` for `project`/`records`/`holds`/`signals`/`staging`/`staging-read`/`view`, or `person:<capability>` for `project`/`records`/`holds`/`signals`/`staging`/`staging-read`) (`SPEC.md` §8.4)",
                            );
                        }
                    }

                    if let (Some(subject), Some(call), Some(capability), Some(object_type)) =
                        (subject, call, capability, object_type)
                    {
                        calls.push(KernelCallSpec {
                            index: idx,
                            subject,
                            call,
                            capability,
                            object_type,
                        });
                    }
                }
            }
            None => ctx.err_val(
                ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/calls` must be a YAML sequence",
            ),
        }
    }

    // 6. Optional `declarations.adapters`: deeply zero `null`s, each entry has `at` (`host:port`)
    //    and `id` (`spiffe://...` with valid segments, outside `stream/`).
    let mut adapters = BTreeMap::new();
    if let Some(ad_val) = decl_obj.get("adapters")
        && !ad_val.is_null()
    {
        let ptr = "/declarations/adapters";
        ctx.check_no_deep_null(ad_val, ptr);
        if let Some(ad_map) = ctx.require_object(ad_val, ptr) {
            for (adapter_name, entry_val) in ad_map {
                let ep = join_pointer(ptr, adapter_name);
                let Some(entry_obj) = ctx.require_object(entry_val, &ep) else {
                    continue;
                };
                ctx.check_closed_keys(
                    entry_obj,
                    &ep,
                    &["at", "id"],
                    "schema-unknown-field",
                    "schema",
                );
                let at = ctx.require_non_empty_string(entry_obj, &ep, "at");
                if let Some(ref at_str) = at
                    && !is_valid_adapter_host_port(at_str)
                {
                    ctx.err_val(
                        &join_pointer(&ep, "at"),
                        "schema-invalid-format",
                        "W31",
                        "adapter `at` must have `host:port` form with port 1..=65535 (`SPEC.md` §8.4)",
                    );
                }
                let id = ctx.require_non_empty_string(entry_obj, &ep, "id");
                if let Some(ref id_str) = id {
                    if !is_spiffe_id(id_str) || spiffe_trust_domain(id_str).is_none() {
                        ctx.err_val(
                            &join_pointer(&ep, "id"),
                            "kernel-adapter-invalid-spiffe-id",
                            "W31",
                            "adapter `id` must be a valid `spiffe://<trustDomain>/<path>` URI with non-empty non-dot segments (`SPEC.md` §8.4)",
                        );
                    } else if let Some(path) = spiffe_path(id_str)
                        && is_stream_spiffe_path(path)
                    {
                        ctx.err_val(
                            &join_pointer(&ep, "id"),
                            "kernel-adapter-stream-path-forbidden",
                            "W6",
                            "adapter `id` must not lie under `spiffe://<trustDomain>/stream/` (`SPEC.md` §8.4)",
                        );
                    }
                }
                if let (Some(at), Some(id)) = (at, id) {
                    adapters.insert(adapter_name.clone(), KernelAdapterSpec { at, id });
                }
            }
        }
    }

    // 7. Optional `declarations.views[]`: deeply zero `null`s (`nexus_v2` `N21a` & `N21b`).
    let mut object_view_types = BTreeSet::new();
    let mut non_stock_object_view_types = BTreeSet::new();
    if let Some(views_val) = decl_obj.get("views")
        && !views_val.is_null()
    {
        (object_view_types, non_stock_object_view_types) =
            validate_views_section(&mut ctx, views_val);
    }
    for call in &calls {
        if call.call == "view" && call.capability.is_empty() && !call.object_type.is_empty() {
            let entry_ptr = join_index("/declarations/calls", call.index);
            if !object_view_types.contains(&call.object_type) {
                ctx.err_val(
                    &join_pointer(&entry_ptr, "object_type"),
                    "kernel-call-unknown-view-object-type",
                    "W6",
                    format!(
                        "`declarations.calls[]` `view` call references `object_type` `{}` not declared by any `over: \"object\"` view in `declarations.views[]` (`SPEC.md` §8.4, `nexus_v2` `N21b`)",
                        call.object_type
                    ),
                );
            } else if !non_stock_object_view_types.contains(&call.object_type) {
                ctx.err_val(
                    &join_pointer(&entry_ptr, "object_type"),
                    "kernel-call-stock-only-view-object-type",
                    "W6",
                    format!(
                        "`declarations.calls[]` `view` call references `object_type` `{}` whose declared `over: \"object\"` views are all `stockOnly: true` (`SPEC.md` §8.4, `nexus_v2` `N21b`)",
                        call.object_type
                    ),
                );
            }
        }
    }

    // 8. Optional `declarations.four_eyes[]`: deeply zero `null`s, capability names (`nexus_v2` `N12a`).
    if let Some(fe_val) = decl_obj.get("four_eyes")
        && !fe_val.is_null()
    {
        validate_four_eyes_section(&mut ctx, fe_val);
    }

    // 9. Optional `declarations.tables`: deeply zero `null`s, row-rule table declarations (`nexus_v2` `N39`).
    if let Some(tables_val) = decl_obj.get("tables")
        && !tables_val.is_null()
    {
        validate_tables_section(&mut ctx, tables_val);
    }

    // 10. Optional `declarations.rule_signatures[]`: deeply zero `null`s, DSSE v1 envelopes (`nexus_v2#238`).
    if let Some(sigs_val) = decl_obj.get("rule_signatures")
        && !sigs_val.is_null()
    {
        validate_rule_signatures_section(&mut ctx, sigs_val);
    }

    // 11. Optional `declarations.duties`: deeply zero `null`s, per-action kernel duties (`nexus_v2` `N12a`).
    if let Some(duties_val) = decl_obj.get("duties")
        && !duties_val.is_null()
    {
        validate_duties_section(&mut ctx, duties_val);
    }

    // 12. Optional `declarations.inbound`: deeply zero `null`s, required whenever any `call: inbound`
    //     exists in `declarations.calls` (`nexus_v2` `N20a`).
    let has_inbound_section = if let Some(inbound_val) = decl_obj.get("inbound")
        && !inbound_val.is_null()
    {
        validate_inbound_section(&mut ctx, inbound_val);
        true
    } else {
        false
    };
    if has_inbound_call && !has_inbound_section {
        ctx.err_val(
            "/declarations/calls",
            "kernel-inbound-missing-config",
            "W6",
            "`declarations.calls` declares `call: inbound`, which requires `declarations.inbound` (`SPEC.md` §8.4, `nexus_v2` `N20a`)",
        );
    }

    // 13. Optional `declarations.questions`: deeply zero `null`s, closed keys (`nexus_v2` `N43`).
    let mut questions_factory = None;
    if let Some(questions_val) = decl_obj.get("questions")
        && !questions_val.is_null()
    {
        questions_factory = validate_questions_section(&mut ctx, questions_val);
    }

    if ctx.findings.is_empty()
        && let Some((authority_value, authority_canonical_bytes)) = parsed_authority
    {
        (
            Some(KernelGeneratedFile {
                authority_value,
                authority_canonical_bytes,
                authority_subjects: authority_collected.subjects,
                authority_membership_subjects: authority_collected.membership_subjects,
                authority_rows: authority_collected.rows,
                authority_units: authority_collected.units,
                authority_unit_specs: authority_collected.unit_specs,
                authority_role_specs: authority_collected.role_specs,
                authority_statutory_partitions: authority_collected.statutory_partitions,
                authority_dynamic_unit_templates: authority_collected.dynamic_unit_templates,
                authority_account_units: authority_collected.account_units,
                authority_approval_keys: authority_collected.approval_keys,
                capability_token_roles,
                declared_capabilities: declared_cap_counts.into_keys().collect(),
                object_view_types,
                non_stock_object_view_types,
                flow,
                questions_factory,
                calls,
                adapters,
                bindings,
                streams_reads,
            }),
            ctx.findings,
        )
    } else {
        (None, ctx.findings)
    }
}

fn require_string_allow_empty(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    key: &str,
) -> Option<String> {
    let val = ctx.require_field(obj, parent_ptr, key)?;
    let ptr = join_pointer(parent_ptr, key);
    match val.as_str() {
        Some(s) if !s.bytes().any(|b| b.is_ascii_control()) => Some(s.to_owned()),
        Some(_) => {
            ctx.err_val(
                &ptr,
                "schema-invalid-format",
                "schema",
                format!(
                    "`{}` must not contain control characters",
                    display_ptr(&ptr)
                ),
            );
            None
        }
        None => {
            ctx.err_val(
                &ptr,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be a string", display_ptr(&ptr)),
            );
            None
        }
    }
}

fn validate_budgets_call_tasks(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    c_obj: &Map<String, Value>,
    call_ptr: &str,
) {
    let Some(tasks_val) = ctx.require_field(c_obj, call_ptr, "tasks") else {
        return;
    };
    let tasks_ptr = join_pointer(call_ptr, "tasks");
    match tasks_val.as_array() {
        Some(items) if !items.is_empty() => {
            let mut seen = BTreeSet::new();
            for (t_idx, item) in items.iter().enumerate() {
                let tp = join_index(&tasks_ptr, t_idx);
                if let Some(task) = ctx.as_trimmed_non_empty_string(item, &tp) {
                    if !is_valid_capability_budget_task(&task) {
                        ctx.err_val(
                            &tp,
                            "kernel-call-invalid-task",
                            "W6",
                            format!(
                                "`declarations.calls[].tasks` entry `{task}` for `budgets` must name a capability Task `c-<capability>` (`SPEC.md` §8.4)"
                            ),
                        );
                    } else if !seen.insert(task.clone()) {
                        ctx.err_val(
                            &tp,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "duplicate `declarations.calls[].tasks` entry `{task}` (`SPEC.md` §8.4)"
                            ),
                        );
                    }
                }
            }
        }
        Some(_) => ctx.err_val(
            &tasks_ptr,
            "schema-empty-collection",
            "schema",
            "`declarations.calls[].tasks` for `budgets` must contain at least one capability Task (`SPEC.md` §8.4)",
        ),
        None => ctx.err_val(
            &tasks_ptr,
            "schema-invalid-type",
            "schema",
            "`declarations.calls[].tasks` must be a YAML sequence",
        ),
    }
}

fn collect_capability_token_roles(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    cap_obj: &Map<String, Value>,
    cap_ptr: &str,
    out: &mut Vec<KernelCapabilityTokenRole>,
) {
    if let Some(consent_val) = cap_obj.get("consent") {
        let consent_ptr = join_pointer(cap_ptr, "consent");
        if let Some(consent_obj) = ctx.require_object(consent_val, &consent_ptr)
            && let Some(roles_val) = consent_obj.get("roles")
        {
            collect_token_role_list(
                ctx,
                roles_val,
                &join_pointer(&consent_ptr, "roles"),
                true,
                out,
            );
        }
    }

    if let Some(states_obj) = cap_obj
        .get("declaration")
        .and_then(Value::as_object)
        .and_then(|d| d.get("states"))
        .and_then(Value::as_object)
    {
        let states_ptr = join_pointer(&join_pointer(cap_ptr, "declaration"), "states");
        for (state_name, state_val) in states_obj {
            if let Some(state_obj) = state_val.as_object()
                && state_obj.get("kind").and_then(Value::as_str) == Some("ask")
            {
                let st_ptr = join_pointer(&states_ptr, state_name);
                if let Some(roles_val) = ctx.require_field(state_obj, &st_ptr, "roles") {
                    collect_token_role_list(
                        ctx,
                        roles_val,
                        &join_pointer(&st_ptr, "roles"),
                        false,
                        out,
                    );
                }
            }
        }
    }

    if let Some(states_obj) = cap_obj
        .get("table")
        .and_then(Value::as_object)
        .and_then(|t| t.get("states"))
        .and_then(Value::as_object)
    {
        let states_ptr = join_pointer(&join_pointer(cap_ptr, "table"), "states");
        for (state_name, state_val) in states_obj {
            if let Some(inst_obj) = state_val
                .as_object()
                .and_then(|s| s.get("instruction"))
                .and_then(Value::as_object)
                && inst_obj.get("kind").and_then(Value::as_str) == Some("ask")
            {
                let inst_ptr = join_pointer(&join_pointer(&states_ptr, state_name), "instruction");
                if let Some(roles_val) = ctx.require_field(inst_obj, &inst_ptr, "roles") {
                    collect_token_role_list(
                        ctx,
                        roles_val,
                        &join_pointer(&inst_ptr, "roles"),
                        false,
                        out,
                    );
                }
            }
        }
    }
}

fn collect_token_role_list(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    val: &Value,
    ptr: &str,
    allow_empty: bool,
    out: &mut Vec<KernelCapabilityTokenRole>,
) {
    match val.as_array() {
        Some(items) => {
            if !allow_empty && items.is_empty() {
                ctx.err_val(
                    ptr,
                    "schema-empty-collection",
                    "schema",
                    format!(
                        "`{}` must contain at least one role path (`SPEC.md` §8.4)",
                        display_ptr(ptr)
                    ),
                );
                return;
            }
            let mut seen = BTreeSet::new();
            for (idx, item) in items.iter().enumerate() {
                let rp = join_index(ptr, idx);
                let Some(role) = ctx.as_trimmed_non_empty_string(item, &rp) else {
                    continue;
                };
                if contains_spiffe_scheme_ci(&role) {
                    ctx.err_val(
                        &rp,
                        "kernel-capability-spiffe-role-forbidden",
                        "W6",
                        format!(
                            "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            display_ptr(&rp)
                        ),
                    );
                } else if has_group_prefix_ci(&role) {
                    ctx.err_val(
                        &rp,
                        "kernel-capability-invalid-role",
                        "W6",
                        format!(
                            "`{}` must use the path spelling `<groupScheme>` without `group:` (`SPEC.md` §8.4)",
                            display_ptr(&rp)
                        ),
                    );
                } else if !seen.insert(role.clone()) {
                    ctx.err_val(
                        &rp,
                        "schema-invalid-format",
                        "schema",
                        format!("duplicate role `{role}` at `{}`", display_ptr(&rp)),
                    );
                } else {
                    out.push(KernelCapabilityTokenRole { pointer: rp, role });
                }
            }
        }
        None => ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be a YAML sequence", display_ptr(ptr)),
        ),
    }
}

const ALLOWED_VIEW_FIELDS: &[&str] = &["chain", "capability", "version", "stream", "began", "end"];
const ALLOWED_VIEW_FILTERS: &[&str] = &["capability", "end"];
const RUN_VIEW_KEYS: &[&str] = &["view", "over", "fields", "filters"];
const OBJECT_VIEW_KEYS: &[&str] = &[
    "view",
    "over",
    "objectType",
    "binding",
    "fields",
    "filters",
    "temporal",
    "aggregates",
    "stockOnly",
];
const OBJECT_VIEW_FIELDS_MAX: usize = 64;
const OBJECT_VIEW_FILTERS_MAX: usize = 32;
const OBJECT_VIEW_AGGREGATES_MAX: usize = 4;
const ALLOWED_OBJECT_VIEW_TEMPORAL: &[&str] = &["none", "bitemporal"];
const ALLOWED_OBJECT_VIEW_AGGREGATES: &[&str] = &["count"];
const ALLOWED_TABLE_COLUMN_TYPES: &[&str] = &["text", "bigint", "timestamptz"];
const ALLOWED_TABLE_CONTEXT_TYPES: &[&str] = &[
    "bool",
    "text",
    "bigint",
    "timestamptz",
    "text[]",
    "bigint[]",
    "timestamptz[]",
];
const KERNEL_TEXT_CONTEXT_KEYS: &[&str] = &["person", "lauf_person", "lauf_fall", "lauf_einheit"];

fn is_valid_qualified_table_name(raw: &str) -> bool {
    let Some((schema, table)) = raw.split_once('.') else {
        return false;
    };
    !schema.is_empty()
        && !table.is_empty()
        && !table.contains('.')
        && !raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn is_trimmed_non_empty_printable(raw: &str) -> bool {
    !raw.is_empty() && raw == raw.trim() && !raw.bytes().any(|b| b.is_ascii_control())
}

fn validate_new_runs_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    decl_obj: &Map<String, Value>,
    declared_cap_versions: &BTreeMap<String, BTreeSet<String>>,
) {
    let ptr = "/declarations/new_runs";
    let mut mentioned_caps = BTreeSet::new();
    let mut has_new_runs_key = false;

    if let Some(nr_val) = decl_obj.get("new_runs") {
        has_new_runs_key = true;
        if !nr_val.is_null() {
            ctx.check_no_deep_null(nr_val, ptr);
            if let Some(nr_map) = ctx.require_object(nr_val, ptr) {
                for (cap, ver_val) in nr_map {
                    let ep = join_pointer(ptr, cap);
                    let key_ok = if is_trimmed_non_empty_printable(cap) {
                        true
                    } else {
                        ctx.err_key(
                            &ep,
                            "schema-invalid-format",
                            "schema",
                            "`/declarations/new_runs` keys must be non-empty printable capability names with no leading or trailing whitespace",
                        );
                        false
                    };
                    let ver = ctx.as_trimmed_non_empty_string(ver_val, &ep);
                    if key_ok {
                        mentioned_caps.insert(cap.as_str());
                        if let Some(ver_str) = ver {
                            match declared_cap_versions.get(cap) {
                                None => ctx.err_val(
                                    &ep,
                                    "kernel-new-runs-unknown-capability",
                                    "W6",
                                    format!(
                                        "`declarations.new_runs.{cap}` references capability `{cap}` not declared in `declarations.capabilities[]` (`SPEC.md` §8.4, `nexus_v2` `N40b`)"
                                    ),
                                ),
                                Some(versions) if !versions.contains(&ver_str) => ctx.err_val(
                                    &ep,
                                    "kernel-new-runs-unknown-version",
                                    "W6",
                                    format!(
                                        "`declarations.new_runs.{cap}` selects version `{ver_str}` not declared for capability `{cap}` in `declarations.capabilities[]` (`SPEC.md` §8.4, `nexus_v2` `N40b`)"
                                    ),
                                ),
                                Some(_) => {}
                            }
                        }
                    }
                }
            }
        }
    }

    for (cap, versions) in declared_cap_versions {
        if versions.len() > 1 && !mentioned_caps.contains(cap.as_str()) {
            let err_ptr = if has_new_runs_key {
                ptr
            } else {
                "/declarations/capabilities"
            };
            ctx.err_val(
                err_ptr,
                "kernel-new-runs-missing-capability",
                "W6",
                format!(
                    "capability `{cap}` declares {} distinct versions in `declarations.capabilities[]` and must be named in `declarations.new_runs` (`SPEC.md` §8.4, `nexus_v2` `N40b`)",
                    versions.len()
                ),
            );
        }
    }
}

fn validate_views_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    views_val: &Value,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let ptr = "/declarations/views";
    ctx.check_no_deep_null(views_val, ptr);
    let mut object_view_types = BTreeSet::new();
    let mut non_stock_object_view_types = BTreeSet::new();
    let Some(items) = views_val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            "`/declarations/views` must be a YAML sequence",
        );
        return (object_view_types, non_stock_object_view_types);
    };
    let mut seen_views = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        let ip = join_index(ptr, idx);
        let Some(v_obj) = ctx.require_object(item, &ip) else {
            continue;
        };
        if let Some(name) = ctx.require_trimmed_non_empty_string(v_obj, &ip, "view") {
            let vp = join_pointer(&ip, "view");
            if !is_valid_kernel_name(&name) {
                ctx.err_val(
                    &vp,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` value `{name}` must match kernel `k:Name` (`^[A-Za-z0-9._:/@+-]{{1,200}}$`, `nexus_v2` `N21a`/`N21b`)",
                        display_ptr(&vp)
                    ),
                );
            } else if !seen_views.insert(name.clone()) {
                ctx.err_val(
                    &vp,
                    "schema-invalid-format",
                    "schema",
                    format!("duplicate view name `{name}` in `/declarations/views`"),
                );
            }
        }
        let over = ctx.require_trimmed_non_empty_string(v_obj, &ip, "over");
        match over.as_deref() {
            Some("run") => {
                ctx.check_closed_keys(v_obj, &ip, RUN_VIEW_KEYS, "schema-unknown-field", "schema");
                if let Some(fields_val) = ctx.require_field(v_obj, &ip, "fields") {
                    let fp = join_pointer(&ip, "fields");
                    match fields_val.as_array() {
                        Some(f_items) if !f_items.is_empty() => {
                            let mut seen_fields = BTreeSet::new();
                            for (f_idx, f_item) in f_items.iter().enumerate() {
                                let fip = join_index(&fp, f_idx);
                                if let Some(field) = ctx.as_trimmed_non_empty_string(f_item, &fip) {
                                    if !ALLOWED_VIEW_FIELDS.contains(&field.as_str()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "unsupported view field `{field}` at `{fip}` (`nexus_v2` `N21a`)"
                                            ),
                                        );
                                    } else if !seen_fields.insert(field.clone()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!("duplicate view field `{field}` at `{fip}`"),
                                        );
                                    }
                                }
                            }
                        }
                        Some(_) => ctx.err_val(
                            &fp,
                            "schema-empty-collection",
                            "schema",
                            format!("`{}` must contain at least one field", display_ptr(&fp)),
                        ),
                        None => ctx.err_val(
                            &fp,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a YAML sequence", display_ptr(&fp)),
                        ),
                    }
                }
                if let Some(filters_val) = v_obj.get("filters") {
                    let fp = join_pointer(&ip, "filters");
                    match filters_val.as_array() {
                        Some(f_items) => {
                            let mut seen_filters = BTreeSet::new();
                            for (f_idx, f_item) in f_items.iter().enumerate() {
                                let fip = join_index(&fp, f_idx);
                                if let Some(filter) = ctx.as_trimmed_non_empty_string(f_item, &fip)
                                {
                                    if !ALLOWED_VIEW_FILTERS.contains(&filter.as_str()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "unsupported view filter `{filter}` at `{fip}` (`nexus_v2` `N21a`)"
                                            ),
                                        );
                                    } else if !seen_filters.insert(filter.clone()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!("duplicate view filter `{filter}` at `{fip}`"),
                                        );
                                    }
                                }
                            }
                        }
                        None => ctx.err_val(
                            &fp,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a YAML sequence", display_ptr(&fp)),
                        ),
                    }
                }
            }
            Some("object") => {
                ctx.check_closed_keys(
                    v_obj,
                    &ip,
                    OBJECT_VIEW_KEYS,
                    "schema-unknown-field",
                    "schema",
                );
                if let Some(obj_type) =
                    ctx.require_trimmed_non_empty_string(v_obj, &ip, "objectType")
                {
                    let otp = join_pointer(&ip, "objectType");
                    if !is_valid_kernel_name(&obj_type) || contains_spiffe_scheme_ci(&obj_type) {
                        ctx.err_val(
                            &otp,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{}` value `{obj_type}` must match kernel `k:Name` without `spiffe://` (`nexus_v2` `N21b`)",
                                display_ptr(&otp)
                            ),
                        );
                    } else {
                        let is_stock_only =
                            v_obj.get("stockOnly").and_then(Value::as_bool) == Some(true);
                        if !is_stock_only {
                            non_stock_object_view_types.insert(obj_type.clone());
                        }
                        object_view_types.insert(obj_type);
                    }
                }
                if let Some(binding_val) = v_obj.get("binding") {
                    let bp = join_pointer(&ip, "binding");
                    if let Some(binding) = ctx.as_trimmed_non_empty_string(binding_val, &bp)
                        && (!is_valid_kernel_name(&binding) || contains_spiffe_scheme_ci(&binding))
                    {
                        ctx.err_val(
                            &bp,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{}` value `{binding}` must match kernel `k:Name` without `spiffe://` (`nexus_v2` `N21b`)",
                                display_ptr(&bp)
                            ),
                        );
                    }
                }
                if let Some(fields_val) = ctx.require_field(v_obj, &ip, "fields") {
                    let fp = join_pointer(&ip, "fields");
                    match fields_val.as_array() {
                        Some(f_items) if f_items.is_empty() => ctx.err_val(
                            &fp,
                            "schema-empty-collection",
                            "schema",
                            format!("`{}` must contain at least one field", display_ptr(&fp)),
                        ),
                        Some(f_items) => {
                            if f_items.len() > OBJECT_VIEW_FIELDS_MAX {
                                ctx.err_val(
                                    &fp,
                                    "schema-invalid-format",
                                    "schema",
                                    format!(
                                        "`{}` exceeds maximum of {OBJECT_VIEW_FIELDS_MAX} fields (`nexus_v2` `N21b`)",
                                        display_ptr(&fp)
                                    ),
                                );
                            }
                            let mut seen_fields = BTreeSet::new();
                            for (f_idx, f_item) in f_items.iter().enumerate() {
                                let fip = join_index(&fp, f_idx);
                                if let Some(field) = ctx.as_trimmed_non_empty_string(f_item, &fip) {
                                    if !is_valid_kernel_name(&field) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "invalid object view field `{field}` at `{fip}` (must match kernel `k:Name`, `nexus_v2` `N21b`)"
                                            ),
                                        );
                                    } else if !seen_fields.insert(field.clone()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!("duplicate view field `{field}` at `{fip}`"),
                                        );
                                    }
                                }
                            }
                        }
                        None => ctx.err_val(
                            &fp,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a YAML sequence", display_ptr(&fp)),
                        ),
                    }
                }
                if let Some(filters_val) = v_obj.get("filters") {
                    let fp = join_pointer(&ip, "filters");
                    match filters_val.as_array() {
                        Some(f_items) => {
                            if f_items.len() > OBJECT_VIEW_FILTERS_MAX {
                                ctx.err_val(
                                    &fp,
                                    "schema-invalid-format",
                                    "schema",
                                    format!(
                                        "`{}` exceeds maximum of {OBJECT_VIEW_FILTERS_MAX} filters (`nexus_v2` `N21b`)",
                                        display_ptr(&fp)
                                    ),
                                );
                            }
                            let mut seen_filters = BTreeSet::new();
                            for (f_idx, f_item) in f_items.iter().enumerate() {
                                let fip = join_index(&fp, f_idx);
                                if let Some(filter) = ctx.as_trimmed_non_empty_string(f_item, &fip)
                                {
                                    if !is_valid_kernel_name(&filter) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "invalid object view filter `{filter}` at `{fip}` (must match kernel `k:Name`, `nexus_v2` `N21b`)"
                                            ),
                                        );
                                    } else if !seen_filters.insert(filter.clone()) {
                                        ctx.err_val(
                                            &fip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!("duplicate view filter `{filter}` at `{fip}`"),
                                        );
                                    }
                                }
                            }
                        }
                        None => ctx.err_val(
                            &fp,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a YAML sequence", display_ptr(&fp)),
                        ),
                    }
                }
                if let Some(temporal_val) = v_obj.get("temporal") {
                    let tp = join_pointer(&ip, "temporal");
                    if let Some(temporal) = ctx.as_trimmed_non_empty_string(temporal_val, &tp)
                        && !ALLOWED_OBJECT_VIEW_TEMPORAL.contains(&temporal.as_str())
                    {
                        ctx.err_val(
                            &tp,
                            "schema-invalid-const",
                            "schema",
                            format!("`{tp}` must be `none` or `bitemporal` (`nexus_v2` `N21b`)"),
                        );
                    }
                }
                if let Some(agg_val) = v_obj.get("aggregates") {
                    let ap = join_pointer(&ip, "aggregates");
                    match agg_val.as_array() {
                        Some(a_items) => {
                            if a_items.len() > OBJECT_VIEW_AGGREGATES_MAX {
                                ctx.err_val(
                                    &ap,
                                    "schema-invalid-format",
                                    "schema",
                                    format!(
                                        "`{}` exceeds maximum of {OBJECT_VIEW_AGGREGATES_MAX} aggregates (`nexus_v2` `N21b`)",
                                        display_ptr(&ap)
                                    ),
                                );
                            }
                            let mut seen_aggs = BTreeSet::new();
                            for (a_idx, a_item) in a_items.iter().enumerate() {
                                let aip = join_index(&ap, a_idx);
                                if let Some(agg) = ctx.as_trimmed_non_empty_string(a_item, &aip) {
                                    if !ALLOWED_OBJECT_VIEW_AGGREGATES.contains(&agg.as_str()) {
                                        ctx.err_val(
                                            &aip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "unsupported object view aggregate `{agg}` at `{aip}` (`nexus_v2` `N21b`)"
                                            ),
                                        );
                                    } else if !seen_aggs.insert(agg.clone()) {
                                        ctx.err_val(
                                            &aip,
                                            "schema-invalid-format",
                                            "schema",
                                            format!(
                                                "duplicate object view aggregate `{agg}` at `{aip}`"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        None => ctx.err_val(
                            &ap,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a YAML sequence", display_ptr(&ap)),
                        ),
                    }
                }
                if let Some(stock_val) = v_obj.get("stockOnly")
                    && !stock_val.is_boolean()
                {
                    let sp = join_pointer(&ip, "stockOnly");
                    ctx.err_val(
                        &sp,
                        "schema-invalid-type",
                        "schema",
                        format!(
                            "`{}` must be a boolean (`nexus_v2` `N21b`)",
                            display_ptr(&sp)
                        ),
                    );
                }
            }
            Some(_) => {
                ctx.err_val(
                    &join_pointer(&ip, "over"),
                    "schema-invalid-const",
                    "schema",
                    format!(
                        "`{}` must equal `run` or `object` (`nexus_v2` `N21a`/`N21b`)",
                        join_pointer(&ip, "over")
                    ),
                );
                ctx.check_closed_keys(
                    v_obj,
                    &ip,
                    OBJECT_VIEW_KEYS,
                    "schema-unknown-field",
                    "schema",
                );
            }
            None => {
                ctx.check_closed_keys(
                    v_obj,
                    &ip,
                    OBJECT_VIEW_KEYS,
                    "schema-unknown-field",
                    "schema",
                );
            }
        }
    }
    (object_view_types, non_stock_object_view_types)
}

fn validate_four_eyes_section(ctx: &mut EnterpriseValidatorCtx<'_>, fe_val: &Value) {
    let ptr = "/declarations/four_eyes";
    ctx.check_no_deep_null(fe_val, ptr);
    let Some(items) = fe_val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            "`/declarations/four_eyes` must be a YAML sequence",
        );
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let _ = ctx.as_trimmed_non_empty_string(item, &join_index(ptr, idx));
    }
}

fn validate_tables_section(ctx: &mut EnterpriseValidatorCtx<'_>, tables_val: &Value) {
    let ptr = "/declarations/tables";
    ctx.check_no_deep_null(tables_val, ptr);
    let Some(tables_map) = ctx.require_object(tables_val, ptr) else {
        return;
    };
    for (obj_type, entry_val) in tables_map {
        let ep = join_pointer(ptr, obj_type);
        if !is_trimmed_non_empty_printable(obj_type) {
            ctx.err_key(
                &ep,
                "schema-invalid-format",
                "schema",
                "`/declarations/tables` keys must be non-empty printable object types",
            );
        }
        let Some(entry_obj) = ctx.require_object(entry_val, &ep) else {
            continue;
        };
        ctx.check_closed_keys(
            entry_obj,
            &ep,
            &["table", "columns", "context"],
            "schema-unknown-field",
            "schema",
        );
        if let Some(table_name) = ctx.require_trimmed_non_empty_string(entry_obj, &ep, "table")
            && !is_valid_qualified_table_name(&table_name)
        {
            ctx.err_val(
                &join_pointer(&ep, "table"),
                "schema-invalid-format",
                "schema",
                format!(
                    "`{}` must be a qualified `<schema>.<table>` name (`nexus_v2` `row.rs`)",
                    join_pointer(&ep, "table")
                ),
            );
        }
        if let Some(cols_val) = ctx.require_field(entry_obj, &ep, "columns") {
            let cp = join_pointer(&ep, "columns");
            if let Some(cols_map) = ctx.require_object(cols_val, &cp) {
                if cols_map.is_empty() {
                    ctx.err_val(
                        &cp,
                        "schema-empty-collection",
                        "schema",
                        format!("`{cp}` must declare at least one column"),
                    );
                }
                for (col, ty_val) in cols_map {
                    let col_ptr = join_pointer(&cp, col);
                    if !is_trimmed_non_empty_printable(col) {
                        ctx.err_key(
                            &col_ptr,
                            "schema-invalid-format",
                            "schema",
                            "table column name must be a non-empty printable string",
                        );
                    }
                    if let Some(ty) = ctx.as_trimmed_non_empty_string(ty_val, &col_ptr)
                        && !ALLOWED_TABLE_COLUMN_TYPES.contains(&ty.as_str())
                    {
                        ctx.err_val(
                            &col_ptr,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "unsupported table column type `{ty}` at `{col_ptr}` (`nexus_v2` `row.rs`)"
                            ),
                        );
                    }
                }
            }
        }
        if let Some(ctx_val) = ctx.require_field(entry_obj, &ep, "context") {
            let xp = join_pointer(&ep, "context");
            if let Some(ctx_map) = ctx.require_object(ctx_val, &xp) {
                if ctx_map.is_empty() {
                    ctx.err_val(
                        &xp,
                        "schema-empty-collection",
                        "schema",
                        format!(
                            "`{xp}` must declare at least one context key (`nexus_v2` `row.rs`)"
                        ),
                    );
                }
                for (k, ty_val) in ctx_map {
                    let k_ptr = join_pointer(&xp, k);
                    if !is_trimmed_non_empty_printable(k) {
                        ctx.err_key(
                            &k_ptr,
                            "schema-invalid-format",
                            "schema",
                            "table context key must be a non-empty printable string",
                        );
                    }
                    if let Some(ty) = ctx.as_trimmed_non_empty_string(ty_val, &k_ptr) {
                        if !ALLOWED_TABLE_CONTEXT_TYPES.contains(&ty.as_str()) {
                            ctx.err_val(
                                &k_ptr,
                                "schema-invalid-format",
                                "schema",
                                format!(
                                    "unsupported table context type `{ty}` at `{k_ptr}` (`nexus_v2` `row.rs`)"
                                ),
                            );
                        } else if KERNEL_TEXT_CONTEXT_KEYS.contains(&k.as_str()) && ty != "text" {
                            ctx.err_val(
                                &k_ptr,
                                "schema-invalid-const",
                                "schema",
                                format!(
                                    "kernel-filled context key `{k}` at `{k_ptr}` must have type `text` (`nexus_v2` `N38a`)"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

const ALLOWED_DUTY_NAMES: &[&str] = &["vier-augen", "datenschutz.fachdaten-person"];
const DSSE_INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

fn validate_rule_signatures_section(ctx: &mut EnterpriseValidatorCtx<'_>, sigs_val: &Value) {
    let ptr = "/declarations/rule_signatures";
    ctx.check_no_deep_null(sigs_val, ptr);
    let Some(items) = sigs_val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            "`/declarations/rule_signatures` must be a YAML sequence",
        );
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let ip = join_index(ptr, idx);
        let Some(env_obj) = ctx.require_object(item, &ip) else {
            continue;
        };
        ctx.check_closed_keys(
            env_obj,
            &ip,
            &["payloadType", "payload", "signatures"],
            "schema-unknown-field",
            "schema",
        );
        if let Some(pt) = ctx.require_trimmed_non_empty_string(env_obj, &ip, "payloadType")
            && pt != DSSE_INTOTO_PAYLOAD_TYPE
        {
            ctx.err_val(
                &join_pointer(&ip, "payloadType"),
                "schema-invalid-const",
                "schema",
                format!(
                    "`{}` must equal `{DSSE_INTOTO_PAYLOAD_TYPE}` (`nexus_v2#238`)",
                    join_pointer(&ip, "payloadType")
                ),
            );
        }
        if let Some(payload) = ctx.require_trimmed_non_empty_string(env_obj, &ip, "payload")
            && !is_valid_standard_base64(&payload)
        {
            ctx.err_val(
                &join_pointer(&ip, "payload"),
                "schema-invalid-format",
                "schema",
                format!(
                    "`{}` must be standard padded base64 (`nexus_v2#238`)",
                    join_pointer(&ip, "payload")
                ),
            );
        }
        if let Some(sigs_field) = ctx.require_field(env_obj, &ip, "signatures") {
            let sp = join_pointer(&ip, "signatures");
            match sigs_field.as_array() {
                Some(sig_items) if !sig_items.is_empty() => {
                    let mut seen_keyids: BTreeSet<String> = BTreeSet::new();
                    for (s_idx, sig_item) in sig_items.iter().enumerate() {
                        let sip = join_index(&sp, s_idx);
                        let Some(sig_obj) = ctx.require_object(sig_item, &sip) else {
                            continue;
                        };
                        ctx.check_closed_keys(
                            sig_obj,
                            &sip,
                            &["keyid", "sig"],
                            "schema-unknown-field",
                            "schema",
                        );
                        if let Some(keyid) =
                            ctx.require_trimmed_non_empty_string(sig_obj, &sip, "keyid")
                            && !seen_keyids.insert(keyid.clone())
                        {
                            ctx.err_val(
                                &join_pointer(&sip, "keyid"),
                                "schema-duplicate-entry",
                                "schema",
                                format!(
                                    "duplicate `keyid` `{keyid}` within `{sp}` (`nexus_v2#238`)"
                                ),
                            );
                        }
                        if let Some(sig) =
                            ctx.require_trimmed_non_empty_string(sig_obj, &sip, "sig")
                            && !is_valid_standard_base64(&sig)
                        {
                            ctx.err_val(
                                &join_pointer(&sip, "sig"),
                                "schema-invalid-format",
                                "schema",
                                format!(
                                    "`{}` must be standard padded base64 (`nexus_v2#238`)",
                                    join_pointer(&sip, "sig")
                                ),
                            );
                        }
                    }
                }
                Some(_) => ctx.err_val(
                    &sp,
                    "schema-empty-collection",
                    "schema",
                    format!("`{sp}` must contain at least one signature (`nexus_v2#238`)"),
                ),
                None => ctx.err_val(
                    &sp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{sp}` must be a YAML sequence"),
                ),
            }
        }
    }
}

fn validate_duties_section(ctx: &mut EnterpriseValidatorCtx<'_>, duties_val: &Value) {
    let ptr = "/declarations/duties";
    ctx.check_no_deep_null(duties_val, ptr);
    let Some(duties_map) = ctx.require_object(duties_val, ptr) else {
        return;
    };
    for (action, list_val) in duties_map {
        let ap = join_pointer(ptr, action);
        if !is_trimmed_non_empty_printable(action) {
            ctx.err_key(
                &ap,
                "schema-invalid-format",
                "schema",
                "`/declarations/duties` action names must be trimmed non-empty printable strings",
            );
        }
        match list_val.as_array() {
            Some(items) if !items.is_empty() => {
                let mut seen = BTreeSet::new();
                for (idx, item) in items.iter().enumerate() {
                    let dp = join_index(&ap, idx);
                    if let Some(duty) = ctx.as_trimmed_non_empty_string(item, &dp) {
                        if !ALLOWED_DUTY_NAMES.contains(&duty.as_str()) {
                            ctx.err_val(
                                &dp,
                                "schema-invalid-format",
                                "schema",
                                format!("unsupported duty `{duty}` at `{dp}` (`nexus_v2` `N12a`)"),
                            );
                        } else if !seen.insert(duty.clone()) {
                            ctx.err_val(
                                &dp,
                                "schema-invalid-format",
                                "schema",
                                format!("duplicate duty `{duty}` at `{dp}` (`nexus_v2` `N12a`)"),
                            );
                        }
                    }
                }
            }
            Some(_) => ctx.err_val(
                &ap,
                "schema-empty-collection",
                "schema",
                format!("`{ap}` must declare at least one duty (`nexus_v2` `N12a`)"),
            ),
            None => ctx.err_val(
                &ap,
                "schema-invalid-type",
                "schema",
                format!("`{ap}` must be a YAML sequence"),
            ),
        }
    }
}

fn validate_inbound_section(ctx: &mut EnterpriseValidatorCtx<'_>, inbound_val: &Value) {
    let ptr = "/declarations/inbound";
    ctx.check_no_deep_null(inbound_val, ptr);
    let Some(inbound_obj) = ctx.require_object(inbound_val, ptr) else {
        return;
    };
    ctx.check_closed_keys(
        inbound_obj,
        ptr,
        &["chain", "task"],
        "schema-unknown-field",
        "schema",
    );
    if let Some(chain) = ctx.require_trimmed_non_empty_string(inbound_obj, ptr, "chain") {
        let rest = chain.replacen("{id}", "", 1);
        if !chain.contains("{id}") || rest.contains(['{', '}']) {
            ctx.err_val(
                "/declarations/inbound/chain",
                "schema-invalid-format",
                "schema",
                "`/declarations/inbound/chain` must contain `{id}` exactly once and no other placeholders (`nexus_v2` `N20a`)",
            );
        }
    }
    if let Some(task) = ctx.require_trimmed_non_empty_string(inbound_obj, ptr, "task")
        && task.contains(['{', '}'])
    {
        ctx.err_val(
            "/declarations/inbound/task",
            "schema-invalid-format",
            "schema",
            "`/declarations/inbound/task` must not contain template placeholders (`nexus_v2` `N20a`)",
        );
    }
}

fn validate_questions_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    questions_val: &Value,
) -> Option<String> {
    let ptr = "/declarations/questions";
    ctx.check_no_deep_null(questions_val, ptr);
    let q_obj = ctx.require_object(questions_val, ptr)?;
    ctx.check_closed_keys(
        q_obj,
        ptr,
        &["chain", "factory", "min_holders", "released", "cuts"],
        "schema-unknown-field",
        "schema",
    );

    if let Some(chain) = ctx.require_trimmed_non_empty_string(q_obj, ptr, "chain") {
        let rest = chain
            .replacen("{factory}", "", 1)
            .replacen("{question}", "", 1);
        if !chain.contains("{factory}")
            || !chain.contains("{question}")
            || rest.contains(['{', '}'])
        {
            ctx.err_val(
                "/declarations/questions/chain",
                "schema-invalid-format",
                "schema",
                "`/declarations/questions/chain` must contain `{factory}` and `{question}` once each and no other placeholders (`nexus_v2` `N43`)",
            );
        }
    }

    let factory = ctx.require_trimmed_non_empty_string(q_obj, ptr, "factory");

    if let Some(mh_val) = ctx.require_field(q_obj, ptr, "min_holders") {
        let mh_ptr = "/declarations/questions/min_holders";
        let valid = mh_val
            .as_i64()
            .is_some_and(|n| (1..=MAX_CANONICAL_SIGNED_INT).contains(&n));
        if !valid {
            ctx.err_val(
                mh_ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/questions/min_holders` must be an integer >= 1 within RFC 8785 range (`nexus_v2` `N43`)",
            );
        }
    }

    if let Some(cuts_val) = q_obj.get("cuts") {
        let cuts_ptr = "/declarations/questions/cuts";
        if let Some(cuts) = ctx.as_trimmed_non_empty_string(cuts_val, cuts_ptr) {
            let rest = cuts
                .replacen("{factory}", "", 1)
                .replacen("{capability}", "", 1)
                .replacen("{state}", "", 1);
            if !cuts.contains("{factory}")
                || !cuts.contains("{capability}")
                || !cuts.contains("{state}")
                || rest.contains(['{', '}'])
            {
                ctx.err_val(
                    cuts_ptr,
                    "schema-invalid-format",
                    "schema",
                    "`/declarations/questions/cuts` must contain `{factory}`, `{capability}`, and `{state}` once each and no other placeholders (`nexus_v2` `N32b`)",
                );
            }
        }
    }

    if let Some(released_val) = ctx.require_field(q_obj, ptr, "released") {
        let rel_ptr = "/declarations/questions/released";
        match released_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(rel_ptr, idx);
                    let Some(r_obj) = ctx.require_object(item, &ip) else {
                        continue;
                    };
                    ctx.check_closed_keys(
                        r_obj,
                        &ip,
                        &["declaration", "cases"],
                        "schema-unknown-field",
                        "schema",
                    );
                    if let Some(decl_val) = ctx.require_field(r_obj, &ip, "declaration") {
                        let dp = join_pointer(&ip, "declaration");
                        if let Some(decl_obj) = ctx.require_object(decl_val, &dp)
                            && let Some(kind_val) = ctx.require_field(decl_obj, &dp, "kind")
                        {
                            let kp = join_pointer(&dp, "kind");
                            match kind_val.as_str() {
                                Some("DecisionQuestion") => {}
                                Some(_) => ctx.err_val(
                                    &kp,
                                    "schema-invalid-const",
                                    "schema",
                                    format!(
                                        "`{kp}` must equal `DecisionQuestion` (`nexus_v2` `N43`)"
                                    ),
                                ),
                                None => ctx.err_val(
                                    &kp,
                                    "schema-invalid-type",
                                    "schema",
                                    format!("`{kp}` must be a string"),
                                ),
                            }
                        }
                    }
                    if let Some(cases_val) = ctx.require_field(r_obj, &ip, "cases") {
                        let cp = join_pointer(&ip, "cases");
                        match cases_val.as_array() {
                            Some(cases) => {
                                for (c_idx, case_item) in cases.iter().enumerate() {
                                    let _ = ctx.require_object(case_item, &join_index(&cp, c_idx));
                                }
                            }
                            None => ctx.err_val(
                                &cp,
                                "schema-invalid-type",
                                "schema",
                                format!("`{cp}` must be a YAML sequence"),
                            ),
                        }
                    }
                }
            }
            None => ctx.err_val(
                rel_ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/questions/released` must be a YAML sequence",
            ),
        }
    }

    factory
}

#[derive(Default)]
struct AuthorityCollected {
    subjects: Vec<KernelAuthoritySubject>,
    membership_subjects: Vec<KernelAuthorityMembershipSubject>,
    rows: Vec<KernelAuthorityRowSummary>,
    units: BTreeSet<String>,
    unit_specs: BTreeMap<String, UnitPolicySpec>,
    role_specs: BTreeMap<String, RolePolicySpec>,
    statutory_partitions: BTreeMap<String, PartitionDeclarationSpec>,
    dynamic_unit_templates: Vec<DynamicUnitTemplateSpec>,
    account_units: BTreeMap<String, Vec<AccountUnitAssignment>>,
    approval_keys: Vec<AccountApprovalKey>,
}

fn validate_authority_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    auth_val: &Value,
    side: TreeSide,
    collected: &mut AuthorityCollected,
) -> Option<(Value, Vec<u8>)> {
    let authority_subjects = &mut collected.subjects;
    let membership_subjects = &mut collected.membership_subjects;
    let authority_rows = &mut collected.rows;
    let authority_units = &mut collected.units;
    let authority_unit_specs = &mut collected.unit_specs;
    let authority_role_specs = &mut collected.role_specs;
    let authority_statutory_partitions = &mut collected.statutory_partitions;
    let authority_dynamic_unit_templates = &mut collected.dynamic_unit_templates;
    let authority_account_units = &mut collected.account_units;
    let authority_approval_keys = &mut collected.approval_keys;
    let ptr = "/declarations/authority";
    ctx.check_no_deep_null(auth_val, ptr);
    let auth_obj = ctx.require_object(auth_val, ptr)?;

    ctx.check_closed_keys(
        auth_obj,
        ptr,
        ALLOWED_AUTHORITY_KEYS,
        "schema-unknown-field",
        "W6",
    );

    // Validate `declarations.authority.units` first so `accounts[].units[]` and
    // `dynamic_unit_templates[]` can verify every referenced unit exists in the declared acyclic
    // unit tree (`nexus_v2` `N42` / `N63a` / `MF-7`).
    let declared_authority_units = match auth_obj.get("units") {
        None => Some(BTreeSet::new()),
        Some(units_val) if units_val.is_null() => None,
        Some(units_val) => match validate_declared_units_section(
            ctx,
            units_val,
            &UnitsTreeContext {
                units_ptr: "/declarations/authority/units",
                allow_null_parent: false,
                spiffe_code: "authority-spiffe-subject-forbidden",
                duplicate_code: "authority-duplicate-unit",
                unknown_code: "authority-unknown-unit",
                cycle_code: "authority-unit-cycle",
                limit_code: "authority-unit-tree-limit",
            },
        ) {
            Some((ids, specs)) => {
                authority_unit_specs.extend(specs);
                Some(ids)
            }
            None => None,
        },
    };
    if let Some(ref declared) = declared_authority_units {
        authority_units.extend(declared.iter().cloned());
    }

    if let Some(rs_val) = auth_obj.get("role_specs")
        && let Some(rs_map) = ctx.require_object(rs_val, "/declarations/authority/role_specs")
    {
        for (role_name, entry) in rs_map {
            let ep = join_pointer("/declarations/authority/role_specs", role_name);
            let Some(entry_obj) = ctx.require_object(entry, &ep) else {
                continue;
            };
            if let Some(spec) = validate_role_policy_spec(
                ctx,
                entry_obj,
                &ep,
                false,
                "authority-partition-key-weak-public",
                "authority-duplicate-partition-key-id",
                "authority-duplicate-partition-public-key",
            ) {
                authority_role_specs.insert(role_name.clone(), spec);
            }
        }
    }

    if let Some(sp_val) = auth_obj.get("statutory_partitions") {
        let parsed = validate_statutory_partitions_section(
            ctx,
            sp_val,
            "/declarations/authority/statutory_partitions",
            "authority-partition-key-weak-public",
            "authority-duplicate-partition-key-id",
            "authority-duplicate-partition-public-key",
        );
        authority_statutory_partitions.extend(parsed);
    }

    if let Some(dut_val) = auth_obj.get("dynamic_unit_templates") {
        let parsed = validate_dynamic_unit_templates_section(
            ctx,
            dut_val,
            "/declarations/authority/dynamic_unit_templates",
            declared_authority_units.as_ref(),
            "authority-spiffe-subject-forbidden",
            "authority-unknown-unit",
        );
        authority_dynamic_unit_templates.extend(parsed);
    }

    for rule_list_key in ["birthright_rules", "sod_rules"] {
        if let Some(rl_val) = auth_obj.get(rule_list_key) {
            let rlp = join_pointer(ptr, rule_list_key);
            match rl_val.as_array() {
                Some(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        let ip = join_index(&rlp, idx);
                        if let Some(obj) = ctx.require_object(item, &ip) {
                            for field in ["subject", "role", "unit", "funktionsrolle"] {
                                check_subject_field_no_spiffe(ctx, obj, &ip, field);
                            }
                        }
                    }
                }
                None => ctx.err_val(
                    &rlp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{rlp}` must be a YAML sequence"),
                ),
            }
        }
    }

    // Explicit `capabilities` and `rows` arrays are BOTH required so raw-file hashing matches
    // Helm's merged `input.json` from `values.yaml` (`SPEC.md` §8.4).
    if let Some(caps_val) = ctx.require_field(auth_obj, ptr, "capabilities") {
        let caps_ptr = "/declarations/authority/capabilities";
        match caps_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(caps_ptr, idx);
                    if let Some(obj) = ctx.require_object(item, &ip) {
                        check_subject_field_no_spiffe(ctx, obj, &ip, "run");
                    }
                }
            }
            None => ctx.err_val(
                caps_ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/capabilities` must be a YAML sequence",
            ),
        }
    }

    if let Some(rows_val) = ctx.require_field(auth_obj, ptr, "rows") {
        let rows_ptr = "/declarations/authority/rows";
        match rows_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(rows_ptr, idx);
                    if let Some(obj) = ctx.require_object(item, &ip) {
                        let before_len = authority_subjects.len();
                        collect_authority_subject(
                            ctx,
                            obj,
                            &ip,
                            "subject",
                            AuthoritySubjectContext::Row,
                            authority_subjects,
                        );
                        let subject = authority_subjects
                            .get(before_len)
                            .map(|s| s.subject.clone())
                            .unwrap_or_default();
                        let action = obj
                            .get("action")
                            .or_else(|| obj.get("kind"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let target_role = obj
                            .get("role")
                            .or_else(|| obj.get("target_role"))
                            .or_else(|| obj.get("membership"))
                            .or_else(|| obj.get("object"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let target_unit = obj
                            .get("unit")
                            .or_else(|| obj.get("parent_unit"))
                            .or_else(|| obj.get("target_unit"))
                            .or_else(|| obj.get("scope_unit"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let canonical_bytes = canonical_json_bytes(item)
                            .unwrap_or_else(|_| serde_json::to_vec(item).unwrap_or_default());
                        authority_rows.push(KernelAuthorityRowSummary {
                            pointer: ip,
                            subject,
                            action,
                            target_role,
                            target_unit,
                            canonical_bytes,
                        });
                    }
                }
            }
            None => ctx.err_val(
                rows_ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/rows` must be a YAML sequence",
            ),
        }
    }

    if let Some(accounts_val) = auth_obj.get("accounts") {
        let accs_ptr = "/declarations/authority/accounts";
        match accounts_val.as_array() {
            Some(items) => {
                let mut seen_ids = BTreeSet::new();
                let mut seen_forges = BTreeSet::new();
                let mut seen_approval_publics = BTreeSet::new();
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(accs_ptr, idx);
                    let Some(obj) = ctx.require_object(item, &ip) else {
                        continue;
                    };
                    ctx.check_closed_keys(
                        obj,
                        &ip,
                        &[
                            "id",
                            "memberships",
                            "forge",
                            "approval_keys",
                            "person",
                            "units",
                            "tier0_dedicated",
                            "funktionsrolle",
                        ],
                        "schema-unknown-field",
                        "schema",
                    );
                    if let Some(t0_val) = obj.get("tier0_dedicated")
                        && !t0_val.is_boolean()
                    {
                        let t0_ptr = join_pointer(&ip, "tier0_dedicated");
                        ctx.err_val(
                            &t0_ptr,
                            "schema-invalid-type",
                            "schema",
                            format!("`{}` must be a boolean", display_ptr(&t0_ptr)),
                        );
                    }
                    if let Some(fr_val) = obj.get("funktionsrolle") {
                        let fr_ptr = join_pointer(&ip, "funktionsrolle");
                        if let Some(fr_str) = ctx.as_trimmed_non_empty_string(fr_val, &fr_ptr)
                            && contains_spiffe_scheme_ci(&fr_str)
                        {
                            ctx.err_val(
                                &fr_ptr,
                                "authority-spiffe-subject-forbidden",
                                "W6",
                                "`declarations.authority.accounts[].funktionsrolle` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            );
                        }
                    }
                    let mut valid_account_id: Option<String> = None;
                    if let Some(id_str) = ctx.require_trimmed_non_empty_string(obj, &ip, "id") {
                        let id_ptr = join_pointer(&ip, "id");
                        if contains_spiffe_scheme_ci(&id_str) {
                            ctx.err_val(
                                &id_ptr,
                                "authority-spiffe-subject-forbidden",
                                "W6",
                                "`declarations.authority.accounts[].id` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            );
                        } else if has_reserved_forge_prefix_ci(&id_str) {
                            ctx.err_val(
                                &id_ptr,
                                "authority-reserved-account-id",
                                "W6",
                                "`declarations.authority.accounts[].id` must not start with the reserved `forge:` prefix (`nexus_v2#207`)",
                            );
                        } else if !seen_ids.insert(id_str.clone()) {
                            ctx.err_val(
                                &id_ptr,
                                "authority-duplicate-account-id",
                                "W6",
                                format!(
                                    "duplicate account `id` `{id_str}` across `declarations.authority.accounts[]` (`nexus_v2#207`)"
                                ),
                            );
                        } else {
                            valid_account_id = Some(id_str);
                        }
                    }
                    if let Some(forge_val) = obj.get("forge") {
                        let fp = join_pointer(&ip, "forge");
                        if let Some(forge_str) = ctx.as_trimmed_non_empty_string(forge_val, &fp) {
                            if contains_spiffe_scheme_ci(&forge_str) {
                                ctx.err_val(
                                    &fp,
                                    "authority-spiffe-subject-forbidden",
                                    "W6",
                                    "`declarations.authority.accounts[].forge` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                );
                            } else if !seen_forges.insert(forge_str.to_ascii_lowercase()) {
                                ctx.err_val(
                                    &fp,
                                    "authority-duplicate-forge-login",
                                    "W6",
                                    format!(
                                        "duplicate `forge` login `{forge_str}` (case-insensitive) across `declarations.authority.accounts[]` (`SPEC.md` §8.4, `nexus_v2#207`)"
                                    ),
                                );
                            }
                        }
                    }
                    // `nexus_v2#210` / `#242` / `#291` (`N63a`) / `#350` (`N13i`) optional
                    // `accounts[].person`, `accounts[].approval_keys`, and `accounts[].units`.
                    if let Some(person_val) = obj.get("person") {
                        let pp = join_pointer(&ip, "person");
                        if let Some(person_str) = ctx.as_trimmed_non_empty_string(person_val, &pp)
                            && contains_spiffe_scheme_ci(&person_str)
                        {
                            ctx.err_val(
                                &pp,
                                "authority-spiffe-subject-forbidden",
                                "W6",
                                "`declarations.authority.accounts[].person` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            );
                        }
                    }
                    if let Some(ak_val) = obj.get("approval_keys") {
                        let keys = validate_account_approval_keys(
                            ctx,
                            obj,
                            ak_val,
                            &ip,
                            &mut seen_approval_publics,
                            &ApprovalKeysContext {
                                duplicate_id_code: "authority-duplicate-approval-key-id",
                                duplicate_public_code: "authority-duplicate-approval-public-key",
                                weak_public_code: "authority-approval-key-weak-public",
                                missing_person_code: "authority-approval-key-missing-person",
                            },
                        );
                        authority_approval_keys.extend(keys);
                    }
                    let mut account_units = Vec::new();
                    if let Some(units_val) = obj.get("units") {
                        let up = join_pointer(&ip, "units");
                        account_units = validate_account_units_list(
                            ctx,
                            units_val,
                            &up,
                            &AccountUnitsContext {
                                allow_null_until: false,
                                spiffe_code: "authority-spiffe-subject-forbidden",
                                unknown_unit_code: "authority-unknown-unit",
                                declared_units: declared_authority_units.as_ref(),
                            },
                        );
                    }
                    if let Some(acc_id) = valid_account_id {
                        authority_account_units.insert(acc_id, account_units);
                    }
                    if let Some(mem_val) = ctx.require_field(obj, &ip, "memberships") {
                        let mp = join_pointer(&ip, "memberships");
                        match mem_val.as_array() {
                            Some(m_items) => {
                                for (m_idx, m_item) in m_items.iter().enumerate() {
                                    let mip = join_index(&mp, m_idx);
                                    if let Some(m_obj) = ctx.require_object(m_item, &mip) {
                                        // Defensive guard: `nexus_v2` lowers unit scoping into `subject` as `<subject>@<unit>`.
                                        check_subject_field_no_spiffe(ctx, m_obj, &mip, "unit");
                                        if let Some(subj_val) =
                                            ctx.require_field(m_obj, &mip, "subject")
                                        {
                                            let subj_ptr = join_pointer(&mip, "subject");
                                            if let Some(subj_str) =
                                                ctx.as_trimmed_non_empty_string(subj_val, &subj_ptr)
                                            {
                                                if contains_spiffe_scheme_ci(&subj_str) {
                                                    ctx.err_val(
                                                        &subj_ptr,
                                                        "authority-spiffe-subject-forbidden",
                                                        "W6",
                                                        format!(
                                                            "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                                            display_ptr(&subj_ptr)
                                                        ),
                                                    );
                                                } else {
                                                    membership_subjects.push(
                                                        KernelAuthorityMembershipSubject {
                                                            pointer: subj_ptr,
                                                            subject: subj_str,
                                                        },
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            None => ctx.err_val(
                                &mp,
                                "schema-invalid-type",
                                "schema",
                                format!("`{}` must be a YAML sequence", display_ptr(&mp)),
                            ),
                        }
                    }
                }
            }
            None => ctx.err_val(
                accs_ptr,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/accounts` must be a YAML sequence",
            ),
        }
    }

    if let Some(groups_val) = auth_obj.get("groups") {
        let gp = "/declarations/authority/groups";
        match groups_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(gp, idx);
                    if let Some(obj) = ctx.require_object(item, &ip) {
                        collect_authority_subject(
                            ctx,
                            obj,
                            &ip,
                            "subject",
                            AuthoritySubjectContext::GroupMember,
                            authority_subjects,
                        );
                        collect_authority_subject(
                            ctx,
                            obj,
                            &ip,
                            "group",
                            AuthoritySubjectContext::GroupTarget,
                            authority_subjects,
                        );
                    }
                }
            }
            None => ctx.err_val(
                gp,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/groups` must be a YAML sequence",
            ),
        }
    }

    if let Some(limits_val) = auth_obj.get("limits") {
        let lp = "/declarations/authority/limits";
        match limits_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(lp, idx);
                    if let Some(obj) = ctx.require_object(item, &ip) {
                        collect_authority_subject(
                            ctx,
                            obj,
                            &ip,
                            "subject",
                            AuthoritySubjectContext::Limit,
                            authority_subjects,
                        );
                    }
                }
            }
            None => ctx.err_val(
                lp,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/limits` must be a YAML sequence",
            ),
        }
    }

    if let Some(exc_val) = auth_obj.get("exceptions") {
        let ep = "/declarations/authority/exceptions";
        match exc_val.as_array() {
            Some(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let ip = join_index(ep, idx);
                    if let Some(obj) = ctx.require_object(item, &ip) {
                        check_subject_field_no_spiffe(ctx, obj, &ip, "subject");
                        check_subject_field_no_spiffe(ctx, obj, &ip, "start");
                    }
                }
            }
            None => ctx.err_val(
                ep,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/exceptions` must be a YAML sequence",
            ),
        }
    }

    if let Some(term_val) = auth_obj.get("longest_term") {
        let tp = "/declarations/authority/longest_term";
        let valid = term_val
            .as_i64()
            .is_some_and(|n| (0..=MAX_CANONICAL_SIGNED_INT).contains(&n));
        if !valid {
            ctx.err_val(
                tp,
                "schema-invalid-type",
                "schema",
                "`/declarations/authority/longest_term` must be a non-negative integer within RFC 8785 range",
            );
        }
    }

    match canonical_json_bytes(auth_val) {
        Ok(canonical_bytes) => {
            if side == TreeSide::Head && canonical_bytes.len() > MAX_CANONICAL_AUTHORITY_BYTES {
                ctx.err_val(
                    ptr,
                    "authority-too-large",
                    "W6",
                    format!(
                        "canonical `declarations.authority` JSON ({} bytes) exceeds maximum {} bytes (`SPEC.md` §8.4)",
                        canonical_bytes.len(),
                        MAX_CANONICAL_AUTHORITY_BYTES
                    ),
                );
                return None;
            }
            Some((auth_val.clone(), canonical_bytes))
        }
        Err(err) => {
            ctx.err_val(
                ptr,
                "authority-non-canonical-json",
                "W6",
                format!(
                    "`declarations.authority` cannot be encoded as RFC 8785 canonical JSON: {err}"
                ),
            );
            None
        }
    }
}

struct ApprovalKeysContext {
    duplicate_id_code: &'static str,
    duplicate_public_code: &'static str,
    weak_public_code: &'static str,
    missing_person_code: &'static str,
}

fn validate_account_approval_keys(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    acc_obj: &Map<String, Value>,
    keys_val: &Value,
    acc_ptr: &str,
    seen_publics: &mut BTreeSet<[u8; 32]>,
    ak_ctx: &ApprovalKeysContext,
) -> Vec<AccountApprovalKey> {
    let keys_ptr = join_pointer(acc_ptr, "approval_keys");
    let Some(items) = keys_val.as_array() else {
        ctx.err_val(
            &keys_ptr,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be a YAML sequence", display_ptr(&keys_ptr)),
        );
        return Vec::new();
    };
    // `nexus_v2#350` (`N13i`, `kernel-load/src/authority.rs:146-154`): every account carrying
    // non-empty `approval_keys` MUST declare `person` so two accounts of one human cannot count
    // as distinct signers.
    if !items.is_empty() && acc_obj.get("person").is_none() {
        ctx.err_key(
            acc_ptr,
            ak_ctx.missing_person_code,
            "W6",
            format!(
                "`{}` declaring non-empty `approval_keys` must also declare `person` (`SPEC.md` §8.4, `nexus_v2#350`)",
                display_ptr(acc_ptr)
            ),
        );
    }
    let mut seen_key_ids: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for (k_idx, k_item) in items.iter().enumerate() {
        let kp = join_index(&keys_ptr, k_idx);
        let Some(k_obj) = ctx.require_object(k_item, &kp) else {
            continue;
        };
        ctx.check_closed_keys(
            k_obj,
            &kp,
            &["id", "scheme", "public"],
            "schema-unknown-field",
            "schema",
        );
        let valid_id = match ctx.require_trimmed_non_empty_string(k_obj, &kp, "id") {
            Some(id_str) => {
                let id_ptr = join_pointer(&kp, "id");
                if !seen_key_ids.insert(id_str.clone()) {
                    ctx.err_val(
                        &id_ptr,
                        ak_ctx.duplicate_id_code,
                        "W6",
                        format!(
                            "duplicate approval key `id` `{id_str}` within `{}` (`SPEC.md` §8.4, `nexus_v2#350`)",
                            display_ptr(&keys_ptr)
                        ),
                    );
                    None
                } else {
                    Some(id_str)
                }
            }
            None => None,
        };
        let mut scheme_ok = false;
        if let Some(scheme_val) = ctx.require_field(k_obj, &kp, "scheme") {
            let sp = join_pointer(&kp, "scheme");
            match scheme_val.as_str() {
                Some("ed25519") => scheme_ok = true,
                Some(_) => ctx.err_val(
                    &sp,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be `ed25519` (`SPEC.md` §8.4, `nexus_v2#350`)",
                        display_ptr(&sp)
                    ),
                ),
                None => ctx.err_val(
                    &sp,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string (`ed25519`)", display_ptr(&sp)),
                ),
            }
        }
        let pub_ptr = join_pointer(&kp, "public");
        let mut decoded_pub: Option<[u8; 32]> = None;
        if let Some(pub_val) = ctx.require_field(k_obj, &kp, "public") {
            match pub_val.as_str() {
                Some(hex) => match decode_hex_32(hex) {
                    Some(bytes) if bytes == [0u8; 32] || is_known_weak_ed25519_point(&bytes) => {
                        ctx.err_val(
                            &pub_ptr,
                            ak_ctx.weak_public_code,
                            "W6",
                            format!(
                                "`{}` must be a non-zero, non-weak Ed25519 public key (`SPEC.md` §8.4, `nexus_v2#350`)",
                                display_ptr(&pub_ptr)
                            ),
                        );
                    }
                    Some(bytes) => {
                        if !seen_publics.insert(bytes) {
                            ctx.err_val(
                                &pub_ptr,
                                ak_ctx.duplicate_public_code,
                                "W6",
                                format!(
                                    "duplicate Ed25519 `approval_keys[].public` at `{}` (`SPEC.md` §8.4, `nexus_v2#350`)",
                                    display_ptr(&pub_ptr)
                                ),
                            );
                        } else {
                            decoded_pub = Some(bytes);
                        }
                    }
                    None => ctx.err_val(
                        &pub_ptr,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be exactly 64 lowercase hexadecimal characters (32-byte Ed25519 public key, `nexus_v2#350`)",
                            display_ptr(&pub_ptr)
                        ),
                    ),
                },
                None => ctx.err_val(
                    &pub_ptr,
                    "schema-invalid-type",
                    "schema",
                    format!(
                        "`{}` must be a 64-character lowercase hexadecimal string",
                        display_ptr(&pub_ptr)
                    ),
                ),
            }
        }
        if scheme_ok && let (Some(id), Some(public)) = (valid_id, decoded_pub) {
            out.push(AccountApprovalKey {
                pointer: pub_ptr,
                id,
                public,
            });
        }
    }
    out
}

struct UnitsTreeContext {
    units_ptr: &'static str,
    allow_null_parent: bool,
    spiffe_code: &'static str,
    duplicate_code: &'static str,
    unknown_code: &'static str,
    cycle_code: &'static str,
    limit_code: &'static str,
}

fn check_unit_attr_text(ctx: &mut EnterpriseValidatorCtx<'_>, val: &Value, pointer: &str) {
    match val.as_str() {
        Some(s) if !s.is_empty() && !s.contains('\0') => {}
        Some(_) => ctx.err_val(
            pointer,
            "schema-invalid-format",
            "schema",
            format!(
                "`{}` must be a non-empty string without NUL (`nexus_v2` `N42`)",
                display_ptr(pointer)
            ),
        ),
        None => ctx.err_val(
            pointer,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be a string", display_ptr(pointer)),
        ),
    }
}

fn validate_declared_units_section(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    units_val: &Value,
    tree_ctx: &UnitsTreeContext,
) -> Option<(BTreeSet<String>, BTreeMap<String, UnitPolicySpec>)> {
    let up = tree_ctx.units_ptr;
    let Some(items) = units_val.as_array() else {
        ctx.err_val(
            up,
            "schema-invalid-type",
            "schema",
            format!("`{up}` must be a YAML sequence"),
        );
        return None;
    };
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut unit_specs: BTreeMap<String, UnitPolicySpec> = BTreeMap::new();
    let mut parent_links: Vec<(String, String, String)> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let ip = join_index(up, idx);
        let Some(obj) = ctx.require_object(item, &ip) else {
            continue;
        };
        ctx.check_closed_keys(
            obj,
            &ip,
            &[
                "id",
                "parent",
                "attributes",
                "status",
                "kind",
                "dynamic_children_allowed",
                "statutory_partition",
                "bucket",
                "privileged_root",
                "valid_from",
                "valid_until",
            ],
            "schema-unknown-field",
            "schema",
        );
        let mut valid_id: Option<String> = None;
        if let Some(id_str) = ctx.require_trimmed_non_empty_string(obj, &ip, "id") {
            let id_ptr = join_pointer(&ip, "id");
            if contains_spiffe_scheme_ci(&id_str) {
                ctx.err_val(
                    &id_ptr,
                    tree_ctx.spiffe_code,
                    "W6",
                    format!(
                        "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                        display_ptr(&id_ptr)
                    ),
                );
            } else if !is_valid_unit_id(&id_str) {
                ctx.err_val(
                    &id_ptr,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "`{}` must be a valid organizational unit id (`nexus_v2` `N42`)",
                        display_ptr(&id_ptr)
                    ),
                );
            } else if !seen_ids.insert(id_str.clone()) {
                ctx.err_val(
                    &id_ptr,
                    tree_ctx.duplicate_code,
                    "W6",
                    format!(
                        "duplicate organizational unit id `{id_str}` in `{up}` (`nexus_v2` `N42`)"
                    ),
                );
            } else {
                valid_id = Some(id_str);
            }
        }
        let mut valid_parent: Option<String> = None;
        if let Some(parent_val) = obj.get("parent")
            && !(tree_ctx.allow_null_parent && parent_val.is_null())
        {
            let parent_ptr = join_pointer(&ip, "parent");
            if let Some(parent_str) = ctx.as_trimmed_non_empty_string(parent_val, &parent_ptr) {
                if contains_spiffe_scheme_ci(&parent_str) {
                    ctx.err_val(
                        &parent_ptr,
                        tree_ctx.spiffe_code,
                        "W6",
                        format!(
                            "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            display_ptr(&parent_ptr)
                        ),
                    );
                } else if !is_valid_unit_id(&parent_str) {
                    ctx.err_val(
                        &parent_ptr,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be a valid organizational unit id (`nexus_v2` `N42`)",
                            display_ptr(&parent_ptr)
                        ),
                    );
                } else if let Some(ref unit_id) = valid_id {
                    valid_parent = Some(parent_str.clone());
                    parent_links.push((unit_id.clone(), parent_str, parent_ptr));
                }
            }
        }
        if let Some(attrs_val) = obj.get("attributes") {
            let ap = join_pointer(&ip, "attributes");
            if let Some(attrs_map) = ctx.require_object(attrs_val, &ap) {
                for (k, v) in attrs_map {
                    let kp = join_pointer(&ap, k);
                    if !is_trimmed_non_empty_printable(k) {
                        ctx.err_key(
                            &kp,
                            "schema-invalid-format",
                            "schema",
                            "unit attribute key must be a trimmed non-empty printable string",
                        );
                    }
                    match v {
                        Value::String(_) => check_unit_attr_text(ctx, v, &kp),
                        Value::Array(vals) => {
                            for (v_idx, item_v) in vals.iter().enumerate() {
                                check_unit_attr_text(ctx, item_v, &join_index(&kp, v_idx));
                            }
                        }
                        _ => ctx.err_val(
                            &kp,
                            "schema-invalid-type",
                            "schema",
                            format!(
                                "`{}` must be a string or sequence of strings (`nexus_v2` `N42`)",
                                display_ptr(&kp)
                            ),
                        ),
                    }
                }
            }
        }
        let mut status = None;
        if let Some(st_val) = obj.get("status") {
            let stp = join_pointer(&ip, "status");
            if let Some(st_str) = ctx.as_trimmed_non_empty_string(st_val, &stp) {
                if !matches!(st_str.as_str(), "active" | "closed" | "retired") {
                    ctx.err_val(
                        &stp,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be `active`, `closed`, or `retired`",
                            display_ptr(&stp)
                        ),
                    );
                } else {
                    status = Some(st_str);
                }
            }
        }
        let mut kind = UnitKind::Static;
        if let Some(kind_val) = obj.get("kind") {
            let kp = join_pointer(&ip, "kind");
            if let Some(k_str) = ctx.as_trimmed_non_empty_string(kind_val, &kp) {
                match UnitKind::parse(&k_str) {
                    Some(parsed) => kind = parsed,
                    None => ctx.err_val(
                        &kp,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be `static`, `project`, or `service` (`MF-7`)",
                            display_ptr(&kp)
                        ),
                    ),
                }
            }
        }
        let dynamic_children_allowed =
            parse_optional_bool(ctx, obj, &ip, "dynamic_children_allowed").unwrap_or(false);
        let mut statutory_partition = None;
        if let Some(sp_val) = obj.get("statutory_partition") {
            let spp = join_pointer(&ip, "statutory_partition");
            if let Some(sp_str) = ctx.as_trimmed_non_empty_string(sp_val, &spp) {
                if contains_spiffe_scheme_ci(&sp_str) {
                    ctx.err_val(
                        &spp,
                        tree_ctx.spiffe_code,
                        "W6",
                        format!(
                            "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            display_ptr(&spp)
                        ),
                    );
                } else if !is_valid_unit_id(&sp_str) {
                    ctx.err_val(
                        &spp,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be a valid partition identifier",
                            display_ptr(&spp)
                        ),
                    );
                } else {
                    statutory_partition = Some(sp_str);
                }
            }
        }
        let mut bucket = None;
        if let Some(b_val) = obj.get("bucket") {
            let bp = join_pointer(&ip, "bucket");
            if let Some(raw) = ctx.as_trimmed_non_empty_string(b_val, &bp) {
                match RoleBucket::parse(&raw) {
                    Some(parsed) => bucket = Some(parsed),
                    None => ctx.err_val(
                        &bp,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` value `{raw}` must be a valid S2 role bucket (`MF-7`)",
                            display_ptr(&bp)
                        ),
                    ),
                }
            }
        }
        let privileged_root =
            parse_optional_bool(ctx, obj, &ip, "privileged_root").unwrap_or(false);
        let (valid_from, vf_ok) = validate_optional_unit_assignment_date(
            ctx,
            obj,
            &ip,
            "valid_from",
            tree_ctx.allow_null_parent,
        );
        let (valid_until, vu_ok) = validate_optional_unit_assignment_date(
            ctx,
            obj,
            &ip,
            "valid_until",
            tree_ctx.allow_null_parent,
        );
        if vf_ok
            && vu_ok
            && let (Some(vf), Some(vu)) = (valid_from.as_deref(), valid_until.as_deref())
            && vu < vf
        {
            ctx.err_val(
                &join_pointer(&ip, "valid_until"),
                "schema-invalid-format",
                "schema",
                "unit `valid_until` must not precede `valid_from`",
            );
        }
        if let Some(id) = valid_id {
            unit_specs.insert(
                id.clone(),
                UnitPolicySpec {
                    id,
                    pointer: ip,
                    parent: valid_parent,
                    status,
                    kind,
                    dynamic_children_allowed,
                    statutory_partition,
                    bucket,
                    privileged_root,
                    valid_from,
                    valid_until,
                },
            );
        }
    }
    let mut parent_map: BTreeMap<&str, &str> = BTreeMap::new();
    for (unit_id, parent_id, parent_ptr) in &parent_links {
        if !seen_ids.contains(parent_id) {
            ctx.err_val(
                parent_ptr,
                tree_ctx.unknown_code,
                "W6",
                format!(
                    "`{}` references undeclared parent unit `{parent_id}` (`nexus_v2` `N42`)",
                    display_ptr(parent_ptr)
                ),
            );
        } else {
            parent_map.insert(unit_id.as_str(), parent_id.as_str());
        }
    }
    let mut total_walk: usize = 0;
    'walk: for (unit_id, _, parent_ptr) in &parent_links {
        let mut at = unit_id.as_str();
        let mut steps: usize = 0;
        while let Some(&next) = parent_map.get(at) {
            steps = steps.saturating_add(1);
            total_walk = total_walk.saturating_add(1);
            if steps > seen_ids.len() {
                ctx.err_val(
                    parent_ptr,
                    tree_ctx.cycle_code,
                    "W6",
                    format!(
                        "`{}` participates in an organizational unit parent cycle (`nexus_v2` `N42`)",
                        display_ptr(parent_ptr)
                    ),
                );
                break;
            }
            if total_walk > MAX_UNIT_TREE_WORK {
                ctx.err_val(
                    up,
                    tree_ctx.limit_code,
                    "W6",
                    format!(
                        "`{up}` parent-walk work exceeds maximum {MAX_UNIT_TREE_WORK} steps (`nexus_v2` `MAX_WORK`)"
                    ),
                );
                break 'walk;
            }
            at = next;
        }
    }
    Some((seen_ids, unit_specs))
}

struct AccountUnitsContext<'a> {
    allow_null_until: bool,
    spiffe_code: &'static str,
    unknown_unit_code: &'static str,
    declared_units: Option<&'a BTreeSet<String>>,
}

/// Validates `accounts[].units[]` for both `enterprise/<enterprise>.yaml` and
/// `declarations.authority`, admitting either legacy plain `unitId` strings (`N42`) or `N63a`
/// bitemporal `{unit, valid_from, valid_until?, recorded_from, recorded_until?}` objects
/// matching `nexus_v2@4b87c62` `kernel-load/src/authority.rs::unit_assignment` and
/// `UnitAssignment::overlaps`.
fn validate_account_units_list(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    units_val: &Value,
    units_ptr: &str,
    acct_ctx: &AccountUnitsContext<'_>,
) -> Vec<AccountUnitAssignment> {
    let Some(u_items) = units_val.as_array() else {
        ctx.err_val(
            units_ptr,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be a YAML sequence", display_ptr(units_ptr)),
        );
        return Vec::new();
    };
    let mut accepted: Vec<AccountUnitAssignment> = Vec::new();
    for (u_idx, u_item) in u_items.iter().enumerate() {
        let up = join_index(units_ptr, u_idx);
        match u_item {
            Value::String(_) => {
                if let Some(u_str) = ctx.as_trimmed_non_empty_string(u_item, &up) {
                    if contains_spiffe_scheme_ci(&u_str) {
                        ctx.err_val(
                            &up,
                            acct_ctx.spiffe_code,
                            "W6",
                            format!(
                                "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                display_ptr(&up)
                            ),
                        );
                    } else if !is_valid_unit_id(&u_str) {
                        ctx.err_val(
                            &up,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{}` must be a valid organizational unit id (`nexus_v2` `N42`)",
                                display_ptr(&up)
                            ),
                        );
                    } else {
                        if let Some(declared) = acct_ctx.declared_units
                            && !declared.contains(&u_str)
                        {
                            ctx.err_val(
                                &up,
                                acct_ctx.unknown_unit_code,
                                "W6",
                                format!(
                                    "`{}` references undeclared organizational unit `{u_str}` (`nexus_v2` `N42`)",
                                    display_ptr(&up)
                                ),
                            );
                        }
                        let assignment = AccountUnitAssignment::unbounded(u_str);
                        if let Some(prev) = accepted.iter().find(|prev| assignment.overlaps(prev)) {
                            let msg = if prev.is_unbounded() {
                                format!(
                                    "duplicate unit id `{}` in `{}` (`nexus_v2` `N42`)",
                                    assignment.unit,
                                    display_ptr(units_ptr)
                                )
                            } else {
                                format!(
                                    "unbounded unit `{}` overlaps existing bitemporal assignment in `{}` (`nexus_v2` `N63a`)",
                                    assignment.unit,
                                    display_ptr(units_ptr)
                                )
                            };
                            ctx.err_val(&up, "schema-duplicate-entry", "schema", msg);
                        } else {
                            accepted.push(assignment);
                        }
                    }
                }
            }
            Value::Object(u_obj) => {
                ctx.check_closed_keys(
                    u_obj,
                    &up,
                    &[
                        "unit",
                        "valid_from",
                        "valid_until",
                        "recorded_from",
                        "recorded_until",
                    ],
                    "schema-unknown-field",
                    "schema",
                );
                let unit_ptr = join_pointer(&up, "unit");
                let mut valid_unit: Option<String> = None;
                if let Some(u_str) = ctx.require_trimmed_non_empty_string(u_obj, &up, "unit") {
                    if contains_spiffe_scheme_ci(&u_str) {
                        ctx.err_val(
                            &unit_ptr,
                            acct_ctx.spiffe_code,
                            "W6",
                            format!(
                                "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                                display_ptr(&unit_ptr)
                            ),
                        );
                    } else if !is_valid_unit_id(&u_str) {
                        ctx.err_val(
                            &unit_ptr,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{}` must be a valid organizational unit id (`nexus_v2` `N42`)",
                                display_ptr(&unit_ptr)
                            ),
                        );
                    } else {
                        if let Some(declared) = acct_ctx.declared_units
                            && !declared.contains(&u_str)
                        {
                            ctx.err_val(
                                &unit_ptr,
                                acct_ctx.unknown_unit_code,
                                "W6",
                                format!(
                                    "`{}` references undeclared organizational unit `{u_str}` (`nexus_v2` `N42`)",
                                    display_ptr(&unit_ptr)
                                ),
                            );
                        }
                        valid_unit = Some(u_str);
                    }
                }

                let valid_from =
                    validate_required_unit_assignment_date(ctx, u_obj, &up, "valid_from");
                let (valid_until, valid_until_ok) = validate_optional_unit_assignment_date(
                    ctx,
                    u_obj,
                    &up,
                    "valid_until",
                    acct_ctx.allow_null_until,
                );
                let mut valid_range_ok = valid_from.is_some() && valid_until_ok;
                if let (Some(vf), Some(vu)) = (valid_from.as_deref(), valid_until.as_deref())
                    && vu < vf
                {
                    ctx.err_val(
                        &join_pointer(&up, "valid_until"),
                        "schema-invalid-format",
                        "schema",
                        "unit assignment `valid_until` must not precede `valid_from` (`nexus_v2` `N63a`)",
                    );
                    valid_range_ok = false;
                }

                let recorded_from =
                    validate_required_unit_assignment_date(ctx, u_obj, &up, "recorded_from");
                let (recorded_until, recorded_until_ok) = validate_optional_unit_assignment_date(
                    ctx,
                    u_obj,
                    &up,
                    "recorded_until",
                    acct_ctx.allow_null_until,
                );
                let mut recorded_range_ok = recorded_from.is_some() && recorded_until_ok;
                if let (Some(rf), Some(ru)) = (recorded_from.as_deref(), recorded_until.as_deref())
                    && ru < rf
                {
                    ctx.err_val(
                        &join_pointer(&up, "recorded_until"),
                        "schema-invalid-format",
                        "schema",
                        "unit assignment `recorded_until` must not precede `recorded_from` (`nexus_v2` `N63a`)",
                    );
                    recorded_range_ok = false;
                }

                if let (Some(unit), true, true) = (valid_unit, valid_range_ok, recorded_range_ok) {
                    let assignment = AccountUnitAssignment {
                        unit,
                        valid_from,
                        valid_until,
                        recorded_from,
                        recorded_until,
                    };
                    if accepted.iter().any(|prev| assignment.overlaps(prev)) {
                        ctx.err_val(
                            &up,
                            "schema-duplicate-entry",
                            "schema",
                            format!(
                                "overlapping bitemporal unit assignment for `{}` in `{}` (`nexus_v2` `N63a`)",
                                assignment.unit,
                                display_ptr(units_ptr)
                            ),
                        );
                    } else {
                        accepted.push(assignment);
                    }
                }
            }
            _ => {
                ctx.err_val(
                    &up,
                    "schema-invalid-type",
                    "schema",
                    format!(
                        "`{}` must be a unit id string or bitemporal unit assignment object (`nexus_v2` `N63a`)",
                        display_ptr(&up)
                    ),
                );
            }
        }
    }
    accepted
}

fn validate_required_unit_assignment_date(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
) -> Option<String> {
    let val = ctx.require_field(obj, parent_ptr, field)?;
    let ptr = join_pointer(parent_ptr, field);
    let raw = ctx.as_non_empty_string(val, &ptr)?;
    if !is_valid_calendar_date(&raw) {
        ctx.err_val(
            &ptr,
            "schema-invalid-format",
            "schema",
            format!("unit assignment `{field}` must be a valid calendar date (`YYYY-MM-DD`)"),
        );
        return None;
    }
    Some(raw)
}

fn validate_optional_unit_assignment_date(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
    allow_null: bool,
) -> (Option<String>, bool) {
    let Some(val) = obj.get(field) else {
        return (None, true);
    };
    if allow_null && val.is_null() {
        return (None, true);
    }
    let ptr = join_pointer(parent_ptr, field);
    let Some(raw) = ctx.as_non_empty_string(val, &ptr) else {
        return (None, false);
    };
    if !is_valid_calendar_date(&raw) {
        ctx.err_val(
            &ptr,
            "schema-invalid-format",
            "schema",
            format!("unit assignment `{field}` must be a valid calendar date (`YYYY-MM-DD`)"),
        );
        return (None, false);
    }
    (Some(raw), true)
}

fn collect_authority_subject(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
    kind: AuthoritySubjectContext,
    out: &mut Vec<KernelAuthoritySubject>,
) {
    let Some(val) = ctx.require_field(obj, parent_ptr, field) else {
        return;
    };
    let ptr = join_pointer(parent_ptr, field);
    if let Some(subj) = ctx.as_trimmed_non_empty_string(val, &ptr) {
        if contains_spiffe_scheme_ci(&subj) {
            ctx.err_val(
                &ptr,
                "authority-spiffe-subject-forbidden",
                "W6",
                format!(
                    "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                    display_ptr(&ptr)
                ),
            );
        } else {
            out.push(KernelAuthoritySubject {
                pointer: ptr,
                subject: subj,
                kind,
            });
        }
    }
}

fn check_subject_field_no_spiffe(
    ctx: &mut EnterpriseValidatorCtx<'_>,
    obj: &Map<String, Value>,
    parent_ptr: &str,
    field: &str,
) {
    let Some(val) = obj.get(field) else {
        return;
    };
    let ptr = join_pointer(parent_ptr, field);
    match val {
        Value::String(s) => {
            if contains_spiffe_scheme_ci(s) {
                ctx.err_val(
                    &ptr,
                    "authority-spiffe-subject-forbidden",
                    "W6",
                    format!(
                        "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                        display_ptr(&ptr)
                    ),
                );
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if let Some(s) = item.as_str()
                    && contains_spiffe_scheme_ci(s)
                {
                    ctx.err_val(
                        &join_index(&ptr, idx),
                        "authority-spiffe-subject-forbidden",
                        "W6",
                        format!(
                            "`{}` must not carry a `spiffe://` subject (`SPEC.md` §8.4)",
                            display_ptr(&join_index(&ptr, idx))
                        ),
                    );
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_scheme_matching_supports_arbitrary_w7_schemes() {
        assert_eq!(
            match_group_subject_against_scheme(
                "group:/acme/billing/stewards",
                "/{factory}/{stream}/{role}"
            ),
            Some(("acme", "billing", "stewards"))
        );
        assert_eq!(
            match_group_subject_against_scheme(
                "group:/org/delta/ws/alpha-ops/role/lead",
                "/org/{factory}/ws/{stream}/role/{role}"
            ),
            Some(("delta", "alpha-ops", "lead"))
        );
        assert_eq!(
            match_group_subject_against_scheme(
                "group:org/delta/billing/lead",
                "org/{factory}/{stream}/{role}"
            ),
            Some(("delta", "billing", "lead"))
        );
        assert_eq!(
            match_group_subject_against_scheme(
                "group:/delta-billing/lead",
                "/{factory}-{stream}/{role}"
            ),
            Some(("delta", "billing", "lead"))
        );
        assert_eq!(
            match_group_subject_against_scheme(
                "spiffe://trust.example.org/stream/billing",
                "/{factory}/{stream}/{role}"
            ),
            None
        );
        assert_eq!(
            match_role_path_against_scheme("/acme/billing/stewards", "/{factory}/{stream}/{role}"),
            Some(("acme", "billing", "stewards"))
        );
        assert_eq!(
            match_role_path_against_scheme(
                "/org/delta/ws/alpha-ops/role/lead",
                "/org/{factory}/ws/{stream}/role/{role}"
            ),
            Some(("delta", "alpha-ops", "lead"))
        );
        assert_eq!(
            match_role_path_against_scheme(
                "group:/acme/billing/stewards",
                "/{factory}/{stream}/{role}"
            ),
            None
        );
        assert_eq!(
            match_role_path_against_scheme("group:a/b/c", "{factory}/{stream}/{role}"),
            None
        );

        assert!(is_valid_authority_row_subject("bearbeitung:vertragsfrist"));
        assert!(is_valid_authority_row_subject(
            "bearbeitung:vertragsfrist@fachbereich-betrieb"
        ));
        assert!(is_valid_authority_row_subject(
            "beteiligte:vertragsverantwortung"
        ));
        assert!(is_valid_authority_row_subject(
            "beteiligte:vertragsverantwortung-lesen@fachbereich-betrieb"
        ));
        assert!(is_valid_authority_row_subject(
            "beteiligte:pruefung@Dept_01.North"
        ));
        assert!(!is_valid_authority_row_subject("bearbeitung:"));
        assert!(!is_valid_authority_row_subject("bearbeitung:foo@"));
        assert!(!is_valid_authority_row_subject("beteiligte:foo@bar@baz"));
        assert!(!is_valid_authority_row_subject("/acme/billing/stewards"));

        assert_eq!(parse_person_capability_subject("person:zeit"), Some("zeit"));
        assert_eq!(
            parse_person_capability_subject("person:vertragsfrist"),
            Some("vertragsfrist")
        );
        assert_eq!(parse_person_capability_subject("person:"), None);
        assert_eq!(parse_person_capability_subject("person:zeit@dept-1"), None);
        assert_eq!(parse_person_capability_subject("person:BadCap"), None);
        assert_eq!(parse_person_capability_subject("bearbeitung:zeit"), None);

        assert!(is_valid_unit_id("fachbereich-betrieb"));
        assert!(is_valid_unit_id("Dept_01.North"));
        assert!(!is_valid_unit_id(""));
        assert!(!is_valid_unit_id("-bad"));
        assert!(!is_valid_unit_id("a@b"));
        assert!(!is_valid_unit_id("a/b"));
        assert_eq!(
            split_optional_unit_suffix("/acme/billing/lead@dept-1"),
            Some(("/acme/billing/lead", Some("dept-1")))
        );
        assert_eq!(
            split_optional_unit_suffix("/acme/billing/lead"),
            Some(("/acme/billing/lead", None))
        );
        assert_eq!(split_optional_unit_suffix("/acme/billing/lead@"), None);
        assert_eq!(split_optional_unit_suffix("/acme/billing/lead@a@b"), None);
        assert!(is_valid_standard_base64("eyJ0ZXN0IjoxfQ=="));
        assert!(!is_valid_standard_base64(""));
        assert!(!is_valid_standard_base64("not-base64!"));
        assert!(!is_valid_standard_base64("abc"));

        assert!(is_valid_capability_budget_task("c-vertragsfrist"));
        assert!(is_valid_capability_budget_task("c-dispatch-check"));
        assert!(!is_valid_capability_budget_task("betrieb"));
        assert!(!is_valid_capability_budget_task("betrieb/{stream}"));
        assert!(!is_valid_capability_budget_task("c-{stream}"));
        assert!(!is_valid_capability_budget_task("c-"));
    }

    #[test]
    fn adapter_host_port_and_spiffe_path_validators_fail_closed() {
        assert!(is_valid_adapter_host_port("adapter.billing.svc:8443"));
        assert!(!is_valid_adapter_host_port("adapter.billing.svc:0"));
        assert!(!is_valid_adapter_host_port("adapter.billing.svc:65536"));
        assert!(!is_valid_adapter_host_port(
            "https://adapter.billing.svc:8443"
        ));
        assert!(!is_valid_adapter_host_port("Adapter.SVC:8443"));
        // W31: refuse raw IPv4 literals and `*.stream-*` Stream cluster services.
        assert!(!is_valid_adapter_host_port("169.254.169.254:80"));
        assert!(!is_valid_adapter_host_port("127.0.0.1:8443"));
        assert!(!is_valid_adapter_host_port("adapter.stream-alpha.svc:8443"));
        assert!(!is_valid_adapter_host_port("svc.stream-billing:8443"));

        assert!(is_valid_relative_spiffe_path("adapters/registry-adapter"));
        assert!(!is_valid_relative_spiffe_path(""));
        assert!(!is_valid_relative_spiffe_path("/adapters/a"));
        assert!(!is_valid_relative_spiffe_path("adapters/../x"));
        assert!(!is_valid_relative_spiffe_path("adapters/./x"));
        assert!(is_stream_spiffe_path("stream"));
        assert!(is_stream_spiffe_path("stream/billing/adapter"));
        assert!(is_stream_spiffe_path("/stream/billing"));
        assert!(!is_stream_spiffe_path("streams/adapter"));
        assert!(!is_stream_spiffe_path("adapters/stream-proxy"));
    }

    #[test]
    fn calendar_date_validation_enforces_calendar_bounds() {
        assert!(is_valid_calendar_date("2026-11-01"));
        assert!(is_valid_calendar_date("2024-02-29"));
        assert!(is_valid_calendar_date("0001-01-01"));
        assert!(is_valid_calendar_date("9999-12-31"));
        assert!(!is_valid_calendar_date("0000-01-01"));
        assert!(!is_valid_calendar_date("2025-02-29"));
        assert!(!is_valid_calendar_date("2026-11-25T08:30:00Z"));
        assert!(!is_valid_calendar_date("2026-13-01"));
        assert!(!is_valid_calendar_date("2026-00-10"));
        assert!(!is_valid_calendar_date("2026-04-31"));
    }

    #[test]
    fn account_unit_assignment_overlaps_matches_kernel_core_semantics() {
        let mk = |u: &str, vf: &str, vu: Option<&str>, rf: &str, ru: Option<&str>| {
            AccountUnitAssignment {
                unit: u.to_owned(),
                valid_from: Some(vf.to_owned()),
                valid_until: vu.map(str::to_owned),
                recorded_from: Some(rf.to_owned()),
                recorded_until: ru.map(str::to_owned),
            }
        };

        let legacy_a = AccountUnitAssignment::unbounded("dept-a".to_owned());
        let legacy_b = AccountUnitAssignment::unbounded("dept-b".to_owned());
        let open_a = mk("dept-a", "2026-01-01", None, "2026-01-01", None);
        let h1_a = mk(
            "dept-a",
            "2026-01-01",
            Some("2026-06-30"),
            "2026-01-01",
            None,
        );
        let h2_a = mk(
            "dept-a",
            "2026-07-01",
            Some("2026-12-31"),
            "2026-01-01",
            None,
        );
        let touch_valid_a = mk(
            "dept-a",
            "2026-06-30",
            Some("2026-12-31"),
            "2026-01-01",
            None,
        );
        let corr_old_a = mk(
            "dept-a",
            "2026-01-01",
            Some("2026-12-31"),
            "2026-01-01",
            Some("2026-03-31"),
        );
        let corr_new_a = mk(
            "dept-a",
            "2026-01-01",
            Some("2026-12-31"),
            "2026-04-01",
            None,
        );
        let corr_touch_a = mk(
            "dept-a",
            "2026-01-01",
            Some("2026-12-31"),
            "2026-03-31",
            None,
        );

        // Same unit + overlapping valid and recording windows -> overlaps.
        assert!(legacy_a.overlaps(&legacy_a));
        assert!(legacy_a.overlaps(&open_a));
        assert!(open_a.overlaps(&legacy_a));
        assert!(open_a.overlaps(&h1_a));
        assert!(h1_a.overlaps(&touch_valid_a));
        assert!(corr_old_a.overlaps(&corr_touch_a));

        // Disjoint unit, disjoint valid-time, or disjoint recording-time -> non-overlapping.
        assert!(!legacy_a.overlaps(&legacy_b));
        assert!(!legacy_b.overlaps(&open_a));
        assert!(!h1_a.overlaps(&h2_a));
        assert!(!h2_a.overlaps(&h1_a));
        assert!(!corr_old_a.overlaps(&corr_new_a));
        assert!(!corr_new_a.overlaps(&corr_old_a));
    }

    #[test]
    fn accounts_approval_keys_positive_and_negative_matrix_both_validators() {
        use crate::strict_yaml::parse_strict_yaml_with_spans;

        // RFC 8032 §7.1 deterministic Ed25519 public keys (TEST 1, TEST 2, TEST 3).
        const PUB_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        const PUB_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        const PUB_3: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
        const WEAK_IDENTITY: &str =
            "0100000000000000000000000000000000000000000000000000000000000000";
        const ZERO_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000000";

        let parse_ent = |yaml: &str| {
            let (val, spans) = parse_strict_yaml_with_spans(yaml).expect("strict yaml");
            validate_enterprise_binding_value(
                "acme",
                &val,
                &spans,
                "enterprise/acme.yaml",
                TreeSide::Head,
            )
        };
        let parse_kgen = |yaml: &str| {
            let (val, spans) = parse_strict_yaml_with_spans(yaml).expect("strict yaml");
            validate_kernel_generated_value(
                &val,
                &spans,
                KERNEL_GENERATED_REPO_PATH,
                TreeSide::Head,
            )
        };

        // Positive: two distinct accounts, each declaring `person` + distinct Ed25519 keys
        // (same key id `k1` on two distinct accounts is allowed per `kernel-load`, while a third
        // account with explicit empty `approval_keys: []` needs no `person`).
        let valid_ent = format!(
            r#"schema: enterprise/v1
enterprise:
  capabilities: {{}}
  roles: {{}}
  accounts:
    - id: "acc-1"
      forge: "alice"
      person: "p-alice"
      approval_keys:
        - id: "k1"
          scheme: "ed25519"
          public: "{PUB_1}"
        - id: "k2"
          scheme: "ed25519"
          public: "{PUB_2}"
      memberships: []
    - id: "acc-2"
      forge: "bob"
      person: "p-bob"
      approval_keys:
        - id: "k1"
          scheme: "ed25519"
          public: "{PUB_3}"
      memberships: []
    - id: "acc-3"
      approval_keys: []
      memberships: []
"#
        );
        let (ent_doc, ent_findings) = parse_ent(&valid_ent);
        assert!(
            ent_findings.is_empty(),
            "unexpected findings: {ent_findings:?}"
        );
        let ent_doc = ent_doc.expect("valid enterprise doc");
        assert_eq!(ent_doc.accounts[0].approval_keys.len(), 2);
        assert_eq!(ent_doc.accounts[1].approval_keys.len(), 1);
        assert!(ent_doc.accounts[2].approval_keys.is_empty());

        let valid_kgen = format!(
            r#"declarations:
  authority:
    capabilities: []
    rows: []
    accounts:
      - id: "acc-1"
        forge: "alice"
        person: "p-alice"
        approval_keys:
          - id: "k1"
            scheme: "ed25519"
            public: "{PUB_1}"
          - id: "k2"
            scheme: "ed25519"
            public: "{PUB_2}"
        memberships: []
      - id: "acc-2"
        forge: "bob"
        person: "p-bob"
        approval_keys:
          - id: "k1"
            scheme: "ed25519"
            public: "{PUB_3}"
        memberships: []
      - id: "acc-3"
        approval_keys: []
        memberships: []
"#
        );
        let (kgen_doc, kgen_findings) = parse_kgen(&valid_kgen);
        assert!(
            kgen_findings.is_empty(),
            "unexpected findings: {kgen_findings:?}"
        );
        assert_eq!(
            kgen_doc
                .expect("valid kgen doc")
                .authority_approval_keys
                .len(),
            3
        );

        // Negative matrix mirrored across BOTH `enterprise/<enterprise>.yaml` and
        // `kernel/enterprise.generated.yaml`.
        let bad_cases: &[(&str, &str, &str, &str)] = &[
            (
                "missing-person-on-keyed-account",
                &format!(
                    "    - id: \"acc-1\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "enterprise-approval-key-missing-person",
                "authority-approval-key-missing-person",
            ),
            (
                "empty-person-on-keyed-account",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "schema-invalid-format",
                "schema-invalid-format",
            ),
            (
                "duplicate-key-id-same-account",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_2}\"\n      memberships: []\n"
                ),
                "enterprise-duplicate-approval-key-id",
                "authority-duplicate-approval-key-id",
            ),
            (
                "duplicate-public-across-accounts",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n    - id: \"acc-2\"\n      person: \"p-bob\"\n      approval_keys:\n        - id: \"k2\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "enterprise-duplicate-approval-public-key",
                "authority-duplicate-approval-public-key",
            ),
            (
                "wrong-scheme",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"rsa\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "schema-invalid-format",
                "schema-invalid-format",
            ),
            (
                "uppercase-hex-public",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{}\"\n      memberships: []\n",
                    PUB_1.to_ascii_uppercase()
                ),
                "schema-invalid-format",
                "schema-invalid-format",
            ),
            (
                "short-hex-public",
                "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"abcd\"\n      memberships: []\n",
                "schema-invalid-format",
                "schema-invalid-format",
            ),
            (
                "all-zero-public",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{ZERO_KEY}\"\n      memberships: []\n"
                ),
                "enterprise-approval-key-weak-public",
                "authority-approval-key-weak-public",
            ),
            (
                "weak-torsion-point-public",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{WEAK_IDENTITY}\"\n      memberships: []\n"
                ),
                "enterprise-approval-key-weak-public",
                "authority-approval-key-weak-public",
            ),
            (
                "unknown-extra-field",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n          extra: true\n      memberships: []\n"
                ),
                "schema-unknown-field",
                "schema-unknown-field",
            ),
            (
                "non-array-approval-keys",
                "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys: \"not-a-list\"\n      memberships: []\n",
                "schema-invalid-type",
                "schema-invalid-type",
            ),
            (
                "missing-key-id",
                &format!(
                    "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys:\n        - scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "schema-missing-field",
                "schema-missing-field",
            ),
            (
                "null-approval-keys",
                "    - id: \"acc-1\"\n      person: \"p-alice\"\n      approval_keys: null\n      memberships: []\n",
                "schema-invalid-type",
                "kernel-generated-null-forbidden",
            ),
            (
                "null-person-on-keyed-account",
                &format!(
                    "    - id: \"acc-1\"\n      person: null\n      approval_keys:\n        - id: \"k1\"\n          scheme: \"ed25519\"\n          public: \"{PUB_1}\"\n      memberships: []\n"
                ),
                "schema-invalid-type",
                "kernel-generated-null-forbidden",
            ),
        ];

        for &(label, accounts_yaml, expected_ent_code, expected_kgen_code) in bad_cases {
            let ent_yaml = format!(
                "schema: enterprise/v1\nenterprise:\n  capabilities: {{}}\n  roles: {{}}\n  accounts:\n{accounts_yaml}"
            );
            let (ed, ef) = parse_ent(&ent_yaml);
            assert!(ed.is_none(), "enterprise case `{label}` must fail closed");
            assert!(
                ef.iter().any(|f| f.code == expected_ent_code),
                "enterprise case `{label}` expected `{expected_ent_code}`, got {ef:?}"
            );

            let kgen_accounts = accounts_yaml
                .lines()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            let kgen_yaml = format!(
                "declarations:\n  authority:\n    capabilities: []\n    rows: []\n    accounts:\n{kgen_accounts}\n"
            );
            let (kd, kf) = parse_kgen(&kgen_yaml);
            assert!(kd.is_none(), "authority case `{label}` must fail closed");
            assert!(
                kf.iter().any(|f| f.code == expected_kgen_code),
                "authority case `{label}` expected `{expected_kgen_code}`, got {kf:?}"
            );
        }
    }
}
