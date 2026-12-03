//! Deterministic cross-file and PR-diff declaration validator (`SPEC.md` §§4.1–4.3, 4.6, 5.7, 5.10, 8.4–8.7, 10.3, 12).
//!
//! Feature: WS4b, WS-ENT-2, WS-ENT-1, WS-ENT-3, WS-ENT-4, WS-COST-6, WS-UX-3a, WS-UX-4a
//!
//! Pure offline validation over `base` and `head` declaration snapshots with zero Kubernetes,
//! filesystem, or network dependencies. Enforces `W2`, `W6`, `W10`, `W15`, `W31`, `W34`, `W35`,
//! `W36`, `W38`, `W40`, and `U18`.

use std::collections::{BTreeMap, BTreeSet};

use crate::adapter::{
    AdapterBindingFile, AdapterFile, AdapterKeysFile, AdapterKind, AdapterLifecycle,
};
use crate::budgets::{BUDGETS_REPO_PATH, BudgetSingleWriter, BudgetsFile};
use crate::declarations::{
    CANONICAL_CPU_USAGE_UNIT, CANONICAL_MEMORY_USAGE_UNIT, CANONICAL_OWN_NODE_USAGE_UNIT,
    CANONICAL_STORAGE_USAGE_UNIT, DesktopRoutingJudge, DesktopStorageMode, IdentityTarget,
    InstallationFile, StreamFile, TombstonesFile, TreeSide, ValidationFinding,
};
use crate::domain::{AccessMode, Lifecycle, PoolKind, RuntimeKind, validate_rfc1035_label};
use crate::enterprise::{
    AuthoritySubjectContext, B3aRoleTransitionVerdict, DelegMode, DynamicUnitPlacementVerdict,
    DynamicUnitTemplateSpec, EnterpriseBindingFile, KERNEL_GENERATED_REPO_PATH,
    KernelGeneratedFile, PartitionDeclarationSpec, PartitionKeySpec, RoleBucket, RolePolicySpec,
    UnitPolicySpec, classify_b3a_role_transition, classify_dynamic_unit_placement,
    is_canonical_b3a_role, is_canonical_b4_root_unit, is_valid_authority_entity_subject,
    is_valid_authority_row_subject, match_group_subject_against_scheme,
    match_role_path_against_scheme, split_optional_unit_suffix,
};
use crate::quantities::{
    CpuMillicores, ExactBytes, is_derived_mcp_resource_uri_for_app_domain, is_ipv4_literal_host,
    is_numeric_ipv4_host, is_reserved_host_service_namespace, is_stream_cluster_service_url,
    oci_chart_authority, oci_chart_repo_path, oci_chart_version, pinned_image_authority,
    pinned_image_repo_path, pinned_image_tag, repo_matches_registry_prefix, spiffe_path,
    spiffe_trust_domain, url_authority, url_has_path_traversal, url_host, url_path_prefix,
};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};
use crate::u18::U18Matrix;
use crate::{
    ADAPTER_NAMESPACE_PREFIX, MAX_DNS_LABEL_LEN, SCHEDULER_NAMESPACE_PREFIX,
    STREAM_NAMESPACE_PREFIX,
};

/// Validated declaration document paired with its relative path and YAML [`SpanMap`].
#[derive(Debug, Clone)]
pub struct LoadedDoc<T> {
    pub path: String,
    pub doc: T,
    pub spans: SpanMap,
}

/// Validated `streams/<stem>.yaml` entry paired with its filename stem.
#[derive(Debug, Clone)]
pub struct StreamEntry {
    pub file_stem: String,
    pub loaded: LoadedDoc<StreamFile>,
}

/// Loaded files for one `adapters/<adapter>/` slot (`SPEC.md` §8.5).
#[derive(Debug, Clone, Default)]
pub struct LoadedAdapterSlot {
    pub has_adapter_yaml: bool,
    pub adapter_yaml: Option<LoadedDoc<AdapterFile>>,
    pub has_binding_json: bool,
    pub binding_json: Option<AdapterBindingFile>,
    pub has_keys_json: bool,
    pub keys_json: Option<AdapterKeysFile>,
}

/// Loaded dedicated non-stream scheduler declaration slot under `schedulers/<name>/` (`SPEC.md` §8.6).
#[derive(Debug, Clone, Default)]
pub struct LoadedSchedulerSlot {
    pub has_scheduler_yaml: bool,
    pub scheduler_yaml: Option<LoadedDoc<crate::scheduler::SchedulerFile>>,
}

/// Full parsed declaration set for one side (`base` or `head`) of a pull request.
#[derive(Debug, Clone, Default)]
pub struct DeclarationSet {
    pub has_installation_file: bool,
    pub installation: Option<LoadedDoc<InstallationFile>>,
    pub has_tombstones_file: bool,
    pub tombstones: Option<LoadedDoc<TombstonesFile>>,
    /// True whenever root `budgets.yaml` (regular file or symlink) exists on this side (`SPEC.md` §9.8).
    pub has_budgets_file: bool,
    pub budgets: Option<LoadedDoc<BudgetsFile>>,
    /// Every `streams/<stem>.yaml` stem physically present on disk (even if YAML/schema failed),
    /// preventing broken files from triggering false-positive Stream deletion findings.
    pub present_stream_stems: BTreeSet<String>,
    pub streams: Vec<StreamEntry>,
    /// True whenever an `enterprise` root entry (directory, file, or symlink) exists on this side.
    pub has_enterprise_entries: bool,
    pub enterprise: Option<LoadedDoc<EnterpriseBindingFile>>,
    /// True whenever a `kernel` root entry (directory, file, or symlink) exists on this side.
    pub has_kernel_entries: bool,
    pub kernel_generated: Option<LoadedDoc<KernelGeneratedFile>>,
    /// True whenever an `adapters` root entry (directory, file, or symlink) exists on this side.
    pub has_adapters_entries: bool,
    /// Every direct `<adapter>` directory name physically present under `adapters/` (even if files
    /// failed to parse), preventing false-positive deletion or bootstrap detection.
    pub present_adapter_dirs: BTreeSet<String>,
    /// Loaded W1 binding-adapter slots keyed by directory name (`adapters/<name>/`).
    pub adapters: BTreeMap<String, LoadedAdapterSlot>,
    /// True whenever a `schedulers` root entry (directory, file, or symlink) exists on this side (`SPEC.md` §8.6).
    pub has_schedulers_entries: bool,
    /// Every direct `<name>` directory physically present under `schedulers/` (even if files failed to parse).
    pub present_scheduler_dirs: BTreeSet<String>,
    /// Loaded dedicated non-stream scheduler slots keyed by directory name (`schedulers/<name>/`).
    pub schedulers: BTreeMap<String, LoadedSchedulerSlot>,
    /// True whenever an unknown root file or directory exists on this side (`SPEC.md` §§4.1, 8.4).
    pub has_unknown_root_entries: bool,
}

impl DeclarationSet {
    /// Returns `true` when this tree is a completely empty bootstrap base with no declaration files.
    #[must_use]
    pub fn is_empty_bootstrap(&self) -> bool {
        !self.has_installation_file
            && !self.has_tombstones_file
            && !self.has_budgets_file
            && self.budgets.is_none()
            && self.present_stream_stems.is_empty()
            && self.streams.is_empty()
            && !self.has_enterprise_entries
            && self.enterprise.is_none()
            && !self.has_kernel_entries
            && self.kernel_generated.is_none()
            && !self.has_adapters_entries
            && self.present_adapter_dirs.is_empty()
            && self.adapters.is_empty()
            && !self.has_schedulers_entries
            && self.present_scheduler_dirs.is_empty()
            && self.schedulers.is_empty()
            && !self.has_unknown_root_entries
    }
}

/// Options governing offline cross-file validation.
#[derive(Debug, Clone, Default)]
pub struct ValidationOptions {
    pub u18_matrix: U18Matrix,
    pub host_k8s_minor: Option<(u64, u64)>,
}

/// Trusted `B3A` statutory partition co-signature policy extracted strictly from merge `base`
/// (`MF-7`, `SF-8`, `SPEC.md` §8.4).
///
/// Public keys from `head` are NEVER admitted into this policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseB3aPartitionPolicy {
    pub partition_id: String,
    pub cosign_keys: Vec<PartitionKeySpec>,
    pub min_signatures: u64,
}

/// Extracts all trusted `B3A` statutory partition verification policies strictly from merge `base`
/// (`MF-7`, `SF-8`, `SPEC.md` §8.4).
#[must_use]
pub fn collect_base_b3a_partitions(
    base: &DeclarationSet,
) -> BTreeMap<String, BaseB3aPartitionPolicy> {
    let mut out: BTreeMap<String, BaseB3aPartitionPolicy> = BTreeMap::new();
    if base.is_empty_bootstrap() {
        return out;
    }

    fn register_partition(
        out: &mut BTreeMap<String, BaseB3aPartitionPolicy>,
        pid: &str,
        keys: &[PartitionKeySpec],
        min_sigs: u64,
        authoritative: bool,
    ) {
        let entry = out
            .entry(pid.to_owned())
            .or_insert_with(|| BaseB3aPartitionPolicy {
                partition_id: pid.to_owned(),
                cosign_keys: Vec::new(),
                min_signatures: min_sigs.max(1),
            });
        if authoritative {
            entry.min_signatures = entry.min_signatures.max(min_sigs.max(1));
        }
        for k in keys {
            if !entry
                .cosign_keys
                .iter()
                .any(|e| e.id == k.id || e.public == k.public)
            {
                entry.cosign_keys.push(k.clone());
            }
        }
    }

    if let Some(ref ent_doc) = base.enterprise {
        let ent = &ent_doc.doc;
        for (pid, part) in &ent.statutory_partitions {
            if part.bucket.is_b3a() {
                register_partition(&mut out, pid, &part.cosign_keys, part.min_signatures, true);
            }
        }
        for (role_name, spec) in &ent.role_specs {
            if spec.effective_bucket(role_name, &ent.statutory_partitions)
                == Some(RoleBucket::B3aElectedStatutory)
            {
                let pid = spec.effective_partition_id(role_name);
                register_partition(&mut out, &pid, &spec.partition_keys, 1, false);
            }
        }
    }

    if let Some(ref kgen_doc) = base.kernel_generated {
        let kgen = &kgen_doc.doc;
        for (pid, part) in &kgen.authority_statutory_partitions {
            if part.bucket.is_b3a() && !out.contains_key(pid) {
                register_partition(&mut out, pid, &part.cosign_keys, part.min_signatures, true);
            }
        }
        for (role_name, spec) in &kgen.authority_role_specs {
            if spec.effective_bucket(role_name, &kgen.authority_statutory_partitions)
                == Some(RoleBucket::B3aElectedStatutory)
            {
                let pid = spec.effective_partition_id(role_name);
                if !out.contains_key(&pid) {
                    register_partition(&mut out, &pid, &spec.partition_keys, 1, false);
                }
            }
        }
    }

    out
}

/// Runs all cross-file and `base`-vs-`head` PR validation rules deterministically without any
/// verified `B3A` partition co-signatures (fail-closed offline default).
#[must_use]
pub fn validate_declaration_pr(
    base: &DeclarationSet,
    head: &DeclarationSet,
    opts: &ValidationOptions,
) -> Vec<ValidationFinding> {
    validate_declaration_pr_with_verified_partitions(base, head, opts, &BTreeSet::new())
}

/// Runs all cross-file and `base`-vs-`head` PR validation rules deterministically, admitting
/// `B3A` statutory partition changes strictly for partition IDs present in
/// `verified_b3a_partitions` (cryptographically verified against merge `base` keys by the PR
/// gate pipeline, `SPEC.md` §8.4, `MF-7`, `SF-8`).
#[must_use]
pub fn validate_declaration_pr_with_verified_partitions(
    base: &DeclarationSet,
    head: &DeclarationSet,
    opts: &ValidationOptions,
    verified_b3a_partitions: &BTreeSet<String>,
) -> Vec<ValidationFinding> {
    let mut findings = Vec::new();
    check_required_files(base, head, &mut findings);
    check_names_and_tombstones(head, &mut findings);
    check_tombstone_append_only(base, head, &mut findings);
    check_stream_deletions(base, head, &mut findings);
    check_lifecycle_and_uses_kernel(base, head, &mut findings);
    check_access_ratchet(base, head, &mut findings);
    check_rings_and_u18(base, head, opts, &mut findings);
    check_capacity_sum(head, &mut findings);
    check_stream_refs_offers_and_reaches(head, &mut findings);
    check_installation_consistency_and_w31(head, &mut findings);
    check_enterprise_and_kernel_slots(base, head, &mut findings);
    check_b3a_partition_lock_and_dynamic_units(base, head, verified_b3a_partitions, &mut findings);
    check_binding_adapters_slots(base, head, &mut findings);
    check_core_schedulers(base, head, &mut findings);
    check_stream_push_broker(head, &mut findings);
    check_budgets(base, head, &mut findings);
    check_board_items(head, &mut findings);
    check_applications(head, &mut findings);
    sort_findings(&mut findings);
    findings
}

/// Applications (`SPEC.md` §§4.2, 4.3, 5.9): `entry.appDomain` keeps apart from `entry.domain`, and an
/// application role names a group of its own Stream only, under any `identity.groupScheme`.
fn check_applications(head: &DeclarationSet, findings: &mut Vec<ValidationFinding>) {
    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;
    let issuer_host =
        crate::quantities::url_host(&inst.identity.issuer).map(str::to_ascii_lowercase);
    if let Some(app_domain) = inst.entry.app_domain.as_deref() {
        let domain = inst.entry.domain.as_str();
        // Equal, parent or child: a Stream's application host would meet its API host or the connect page's.
        if app_domain == domain
            || app_domain.ends_with(&format!(".{domain}"))
            || domain.ends_with(&format!(".{app_domain}"))
        {
            push_head(
                findings,
                head_inst,
                "/installation/entry/appDomain",
                "app-domain-overlaps-entry-domain",
                "schema",
                format!(
                    "`installation.entry.appDomain` `{app_domain}` must be neither `entry.domain` `{domain}` nor a parent or child of it"
                ),
            );
        }
        if let Some(ref ihost) = issuer_host
            && (ihost == app_domain || ihost.ends_with(&format!(".{app_domain}")))
        {
            push_head(
                findings,
                head_inst,
                "/installation/identity/issuer",
                "issuer-overlaps-app-domain",
                "W15",
                format!(
                    "`installation.identity.issuer` host `{ihost}` must not equal or lie under `installation.entry.appDomain` `{app_domain}` (`--whitelist-domain` must never trust a tenant subdomain)"
                ),
            );
        }
    }
    if let (Some(connect), Some(ihost)) = (inst.connect.as_ref(), issuer_host.as_deref()) {
        let default_connect_host = format!("connect.{}", inst.entry.domain);
        let connect_host = connect
            .hostname
            .as_deref()
            .unwrap_or(default_connect_host.as_str());
        if ihost == connect_host {
            push_head(
                findings,
                head_inst,
                "/installation/identity/issuer",
                "issuer-overlaps-connect-hostname",
                "W15",
                format!(
                    "`installation.identity.issuer` host `{ihost}` must not equal Connect hostname `{connect_host}`"
                ),
            );
        }
    }
    let group = |stream: &str, role: &str| {
        inst.identity
            .group_scheme
            .replace("{factory}", &inst.factory)
            .replace("{stream}", stream)
            .replace("{role}", role)
    };
    // A Stream's people come through its three access groups and its application roles.
    for entry in &head.streams {
        let s = &entry.loaded.doc.stream;
        if s.isolated_confirmation_origin {
            if s.applications.len() != 1 || s.applications[0].path != "/" {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/isolatedConfirmationOrigin",
                    "isolated-confirmation-origin-invalid",
                    "W5",
                    format!(
                        "Stream `{}` sets `isolatedConfirmationOrigin: true`, which requires exactly one application mounted at path `/` (`SPEC.md` §§4.3, 5.9)",
                        s.name
                    ),
                );
            } else {
                let iso_ns = &s.applications[0].namespace;
                if let Some(ref mcp) = s.mcp
                    && mcp.namespace == *iso_ns
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/mcp/namespace",
                        "mcp-isolated-namespace-collision",
                        "W5",
                        format!(
                            "Stream `{}` `mcp.namespace` (`{}`) must differ from the isolated confirmation application namespace (`SPEC.md` §5.9)",
                            s.name, mcp.namespace
                        ),
                    );
                }
                for (idx, offer) in s.offers.iter().enumerate() {
                    if offer.namespace == *iso_ns {
                        let ptr = join_pointer(&join_index("/stream/offers", idx), "namespace");
                        push_head(
                            findings,
                            &entry.loaded,
                            &ptr,
                            "isolated-origin-offer-collision",
                            "W5",
                            format!(
                                "Stream `{}` offer `{}` targets isolated confirmation application namespace `{}` (`SPEC.md` §5.9)",
                                s.name, offer.service, offer.namespace
                            ),
                        );
                    }
                }
            }
        }
        if let Some(ref mcp) = s.mcp {
            if let Some(app_domain) = inst.entry.app_domain.as_deref() {
                let mcp_host = format!("{}-mcp.{app_domain}", s.name);
                if mcp_host.len() > 253 {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/mcp",
                        "mcp-hostname-too-long",
                        "W2",
                        format!(
                            "derived MCP hostname `{mcp_host}` ({} chars) exceeds 253-character DNS limit (`SPEC.md` §§4.3, 5.9)",
                            mcp_host.len()
                        ),
                    );
                }
            }
            for (idx, offer) in s.offers.iter().enumerate() {
                if offer.namespace == mcp.namespace {
                    let ptr = join_pointer(&join_index("/stream/offers", idx), "namespace");
                    push_head(
                        findings,
                        &entry.loaded,
                        &ptr,
                        "mcp-offer-collision",
                        "W5",
                        format!(
                            "Stream `{}` offer `{}` targets MCP namespace `{}` (`SPEC.md` §5.9)",
                            s.name, offer.service, offer.namespace
                        ),
                    );
                }
            }
            for app in &s.applications {
                if app.service == mcp.service {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/mcp/service",
                        "mcp-application-service-collision",
                        "W6",
                        format!(
                            "Stream `{}` `mcp.service` `{}` collides with `applications[].service` on host Service `app-{}` (`SPEC.md` §§4.3, 5.9)",
                            s.name, mcp.service, mcp.service
                        ),
                    );
                }
                if app.namespace == mcp.namespace && app.port == mcp.port {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/mcp/port",
                        "mcp-application-port-collision",
                        "W5",
                        format!(
                            "Stream `{}` `mcp.port` ({}) must differ from `applications[].port` when sharing virtual namespace `{}` (`SPEC.md` §5.9)",
                            s.name, mcp.port, mcp.namespace
                        ),
                    );
                }
            }
            if !s.applications.is_empty() && s.uses_kernel && !s.isolated_confirmation_origin {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/mcp",
                    "mcp-requires-isolated-confirmation-origin",
                    "W5",
                    format!(
                        "Stream `{}` declares `mcp`, `applications`, and `usesKernel: true`, so `isolatedConfirmationOrigin: true` is required (`SPEC.md` §§4.3, 5.9)",
                        s.name
                    ),
                );
            }
        }
        if let Some(ref terminal) = s.terminal {
            if s.isolated_confirmation_origin {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/terminal",
                    "terminal-forbidden-with-isolated-origin",
                    "W5",
                    format!(
                        "Stream `{}` cannot declare `terminal` when `isolatedConfirmationOrigin: true` (`SPEC.md` §§4.3, 5.10)",
                        s.name
                    ),
                );
            }
            if !s.applications.is_empty() {
                let app_role_set: BTreeSet<&str> =
                    s.application_roles.iter().map(String::as_str).collect();
                for role in &terminal.roles {
                    if !app_role_set.contains(role.as_str()) {
                        push_head(
                            findings,
                            &entry.loaded,
                            "/stream/terminal/roles",
                            "terminal-roles-widen-application-access",
                            "W15",
                            format!(
                                "Stream `{}` `terminal.roles` entry `{role}` must be included in `applicationRoles` when `applications` is non-empty so `apps-login` never widens application access (`SPEC.md` §§4.3, 5.10)",
                                s.name
                            ),
                        );
                    }
                }
            }
            for (idx, offer) in s.offers.iter().enumerate() {
                if offer.namespace == terminal.namespace {
                    let ptr = join_pointer(&join_index("/stream/offers", idx), "namespace");
                    push_head(
                        findings,
                        &entry.loaded,
                        &ptr,
                        "terminal-offer-collision",
                        "W5",
                        format!(
                            "Stream `{}` offer `{}` targets terminal namespace `{}` (`SPEC.md` §5.10)",
                            s.name, offer.service, offer.namespace
                        ),
                    );
                }
            }
            for app in &s.applications {
                if app.service == terminal.service {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/service",
                        "terminal-application-service-collision",
                        "W6",
                        format!(
                            "Stream `{}` `terminal.service` `{}` collides with `applications[].service` on host Service `app-{}` (`SPEC.md` §5.10)",
                            s.name, terminal.service, terminal.service
                        ),
                    );
                }
                if app.namespace == terminal.namespace {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/namespace",
                        "terminal-application-namespace-collision",
                        "W5",
                        format!(
                            "Stream `{}` `terminal.namespace` `{}` must be distinct from `applications[].namespace` (`SPEC.md` §5.10)",
                            s.name, terminal.namespace
                        ),
                    );
                }
                if crate::declarations::is_terminal_path_overlapping_app(&app.path, &terminal.path)
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/path",
                        "terminal-application-path-collision",
                        "W6",
                        format!(
                            "Stream `{}` `terminal.path` `{}` collides or overlaps with `applications[].path` `{}` (`SPEC.md` §5.10)",
                            s.name, terminal.path, app.path
                        ),
                    );
                }
                if let Some(ref desktop) = terminal.desktop
                    && crate::declarations::is_terminal_path_overlapping_app(
                        &app.path,
                        &desktop.path,
                    )
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/desktop/path",
                        "terminal-desktop-application-path-collision",
                        "W6",
                        format!(
                            "Stream `{}` `terminal.desktop.path` `{}` collides or overlaps with `applications[].path` `{}` (`SPEC.md` §5.10)",
                            s.name, desktop.path, app.path
                        ),
                    );
                }
            }
            if let Some(ref desktop) = terminal.desktop
                && crate::declarations::is_desktop_path_overlapping_terminal(
                    &terminal.path,
                    &desktop.path,
                )
            {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/terminal/desktop/path",
                    "terminal-desktop-path-collision",
                    "W6",
                    format!(
                        "Stream `{}` `terminal.desktop.path` `{}` collides or overlaps with `terminal.path` `{}` (`SPEC.md` §5.10)",
                        s.name, desktop.path, terminal.path
                    ),
                );
            }
            if let Some(ref mcp) = s.mcp {
                if mcp.service == terminal.service {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/service",
                        "terminal-mcp-service-collision",
                        "W6",
                        format!(
                            "Stream `{}` `terminal.service` `{}` collides with `mcp.service` on host Service `app-{}` (`SPEC.md` §5.10)",
                            s.name, terminal.service, terminal.service
                        ),
                    );
                }
                if mcp.namespace == terminal.namespace {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/namespace",
                        "terminal-mcp-namespace-collision",
                        "W5",
                        format!(
                            "Stream `{}` `terminal.namespace` `{}` must be distinct from `mcp.namespace` (`SPEC.md` §5.10)",
                            s.name, terminal.namespace
                        ),
                    );
                }
            }
        }
        for other in &head.streams {
            let o = &other.loaded.doc.stream;
            if o.name == s.name {
                continue;
            }
            for role in &s.application_roles {
                let g = group(&s.name, role);
                let collides = ["admin", "gitops", "lead"]
                    .into_iter()
                    .chain(o.application_roles.iter().map(String::as_str))
                    .chain(
                        o.terminal
                            .iter()
                            .flat_map(|t| t.roles.iter().map(String::as_str)),
                    )
                    .any(|r| group(&o.name, r) == g);
                if collides {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/applicationRoles",
                        "application-role-group-collision",
                        "schema",
                        format!(
                            "application role `{role}` of Stream `{}` renders group `{g}`, which is also a group of Stream `{}` under `identity.groupScheme`",
                            s.name, o.name
                        ),
                    );
                }
            }
            if let Some(ref terminal) = s.terminal {
                for role in &terminal.roles {
                    let g = group(&s.name, role);
                    let collides = ["admin", "gitops", "lead"]
                        .into_iter()
                        .chain(o.application_roles.iter().map(String::as_str))
                        .chain(
                            o.terminal
                                .iter()
                                .flat_map(|t| t.roles.iter().map(String::as_str)),
                        )
                        .any(|r| group(&o.name, r) == g);
                    if collides {
                        push_head(
                            findings,
                            &entry.loaded,
                            "/stream/terminal/roles",
                            "terminal-role-group-collision",
                            "W15",
                            format!(
                                "terminal role `{role}` of Stream `{}` renders group `{g}`, which is also a group of Stream `{}` under `identity.groupScheme` (`SPEC.md` §5.10)",
                                s.name, o.name
                            ),
                        );
                    }
                }
            }
        }
    }
}

/// `boardItem` is required on head only, so the one pull request that adds it to existing
/// Streams passes (`SPEC.md` §4.3, `W43`); whether the item exists is the pipeline's board read.
fn check_board_items(head: &DeclarationSet, findings: &mut Vec<ValidationFinding>) {
    for entry in &head.streams {
        if entry.loaded.doc.stream.board_item.is_none() {
            push_head(
                findings,
                &entry.loaded,
                "/stream",
                "stream-board-item-missing",
                "W43",
                "`stream.boardItem` is required: the number of the one epic or task the Stream's cost is referred to",
            );
        }
    }
}

fn default_board_repo_for_installation(
    inst: &crate::declarations::InstallationSpec,
) -> Option<String> {
    if let Some(repo) = inst.board.as_ref().and_then(|b| b.repo.as_deref()) {
        return Some(repo.to_owned());
    }
    let trimmed = inst.git.declaration_repo.trim().trim_end_matches('/');
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let (_, raw_path) = after_scheme.split_once('/')?;
    let clean = raw_path
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or(raw_path.trim_matches('/'));
    let mut parts = clean.split('/');
    let owner = parts.next()?;
    let name = parts.next()?;
    if parts.next().is_some() || owner.is_empty() || name.is_empty() {
        return None;
    }
    Some(format!("{owner}/{name}"))
}

/// Validates root `budgets.yaml`, `installation.budgets.required`, and four-eyes raise approvals
/// (`SPEC.md` §§4.2, 9.8; `W59`, `W60`, `W61`).
fn check_budgets(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    for (side, set) in [(TreeSide::Base, base), (TreeSide::Head, head)] {
        if side == TreeSide::Base && set.is_empty_bootstrap() {
            continue;
        }
        let has_core = set
            .installation
            .as_ref()
            .is_some_and(|i| i.doc.installation.core.is_some());
        if let Some(ref b_doc) = set.budgets
            && b_doc.doc.budgets.single_writer == BudgetSingleWriter::Enterprise
            && !has_core
        {
            push_side(
                findings,
                side,
                b_doc,
                "/budgets/singleWriter",
                "budgets-enterprise-requires-core",
                "W59",
                "`budgets.singleWriter: enterprise` requires `installation.core` (`SPEC.md` §9.8)",
            );
        }
    }

    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;
    let default_repo = default_board_repo_for_installation(inst);

    let mut head_epics_by_key: BTreeMap<(String, u64), usize> = BTreeMap::new();
    if let Some(ref b_doc) = head.budgets {
        for (idx, epic) in b_doc.doc.budgets.epics.iter().enumerate() {
            let eff_repo = epic
                .board_repo
                .as_deref()
                .or(default_repo.as_deref())
                .unwrap_or("");
            let key = (eff_repo.to_owned(), epic.board_item);
            if head_epics_by_key.insert(key, idx).is_some() {
                push_head(
                    findings,
                    b_doc,
                    &join_index("/budgets/epics", idx),
                    "budget-duplicate-epic",
                    "W59",
                    format!(
                        "duplicate epic budget entry for `{eff_repo}`#{} in `budgets.epics[]` (`SPEC.md` §9.8)",
                        epic.board_item
                    ),
                );
            }
        }
    }

    if inst.budgets.as_ref().is_some_and(|b| b.required) {
        if !head.has_budgets_file {
            findings.push(ValidationFinding::new(
                "budgets-file-missing",
                TreeSide::Head,
                BUDGETS_REPO_PATH,
                1,
                1,
                "W60",
                "`installation.budgets.required` is `true` but root `budgets.yaml` is missing (`SPEC.md` §9.8)",
            ));
        } else if head.budgets.is_some()
            && let Some(ref def_repo) = default_repo
        {
            for entry in &head.streams {
                let s = &entry.loaded.doc.stream;
                if s.lifecycle == Lifecycle::Detached {
                    continue;
                }
                if let Some(board_item) = s.board_item
                    && !head_epics_by_key.contains_key(&(def_repo.clone(), board_item))
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/boardItem",
                        "epic-budget-missing",
                        "W60",
                        format!(
                            "Stream `{}` references epic `{def_repo}`#{board_item} which has no monthly budget entry in `budgets.yaml` (`SPEC.md` §9.8)",
                            s.name
                        ),
                    );
                }
            }
        }
    }

    // Four-eyes raise approval (`W61`): any increase in effective spending headroom
    // relative to merge `base` requires a fresh four-eyes `raiseApproval` (`requestedBy !=
    // approvedBy`, differing from merge `base`), closing direct raises AND bypass paths
    // (removing `allocations[]`, changing `allocationKey` off a capped allocation, changing
    // `currency`, raising `thresholds.suspendPercent`, or switching a Stream to a higher-cap epic).
    if let (Some(base_b), Some(head_b)) = (base.budgets.as_ref(), head.budgets.as_ref()) {
        let base_default_repo = base
            .installation
            .as_ref()
            .and_then(|i| default_board_repo_for_installation(&i.doc.installation));
        let mut base_epics: BTreeMap<(String, u64), &crate::budgets::EpicBudgetEntry> =
            BTreeMap::new();
        for b_epic in &base_b.doc.budgets.epics {
            let repo = b_epic
                .board_repo
                .as_deref()
                .or(base_default_repo.as_deref())
                .unwrap_or("");
            base_epics.insert((repo.to_owned(), b_epic.board_item), b_epic);
        }
        let base_allocs: BTreeMap<&str, &crate::budgets::AllocationBudgetEntry> = base_b
            .doc
            .budgets
            .allocations
            .iter()
            .map(|a| (a.allocation_key.as_str(), a))
            .collect();
        let head_allocs: BTreeMap<&str, &crate::budgets::AllocationBudgetEntry> = head_b
            .doc
            .budgets
            .allocations
            .iter()
            .map(|a| (a.allocation_key.as_str(), a))
            .collect();

        let currency_changed = base_b.doc.budgets.currency != head_b.doc.budgets.currency;
        let suspend_pct_raised = head_b.doc.budgets.thresholds.suspend_percent
            > base_b.doc.budgets.thresholds.suspend_percent;
        let board_repo_changed = base_default_repo != default_repo;

        // Track head epics referenced by a non-detached Stream whose `boardItem` switched from a
        // lower-cap base epic (`SPEC.md` §9.8).
        let base_stream_items: BTreeMap<&str, u64> = base
            .streams
            .iter()
            .filter_map(|s| {
                s.loaded
                    .doc
                    .stream
                    .board_item
                    .map(|item| (s.loaded.doc.stream.name.as_str(), item))
            })
            .collect();
        let effective_base_cap = |repo: &str, item: u64| -> Option<u64> {
            let e = base_epics.get(&(repo.to_owned(), item))?;
            let shared = base_allocs
                .get(e.allocation_key.as_str())
                .map(|a| a.monthly_budget_cents);
            Some(shared.map_or(e.monthly_budget_cents, |s| e.monthly_budget_cents.min(s)))
        };
        let effective_head_cap = |e: &crate::budgets::EpicBudgetEntry| -> u64 {
            let shared = head_allocs
                .get(e.allocation_key.as_str())
                .map(|a| a.monthly_budget_cents);
            shared.map_or(e.monthly_budget_cents, |s| e.monthly_budget_cents.min(s))
        };
        let mut repointed_higher_epics: BTreeSet<(String, u64)> = BTreeSet::new();
        if let (Some(b_def), Some(h_def)) = (base_default_repo.as_deref(), default_repo.as_deref())
        {
            for entry in &head.streams {
                let s = &entry.loaded.doc.stream;
                if s.lifecycle == Lifecycle::Detached {
                    continue;
                }
                if let (Some(&old_item), Some(new_item)) =
                    (base_stream_items.get(s.name.as_str()), s.board_item)
                    && old_item != new_item
                    && let Some(old_cap) = effective_base_cap(b_def, old_item)
                    && let Some(&h_idx) = head_epics_by_key.get(&(h_def.to_owned(), new_item))
                    && let Some(h_epic) = head_b.doc.budgets.epics.get(h_idx)
                    && effective_head_cap(h_epic) > old_cap
                {
                    repointed_higher_epics.insert((h_def.to_owned(), new_item));
                }
            }
        }

        for (idx, h_epic) in head_b.doc.budgets.epics.iter().enumerate() {
            let repo = h_epic
                .board_repo
                .as_deref()
                .or(default_repo.as_deref())
                .unwrap_or("");
            let key = (repo.to_owned(), h_epic.board_item);
            let b_epic = base_epics.get(&key).copied().or_else(|| {
                if h_epic.board_repo.is_none() && board_repo_changed {
                    base_default_repo
                        .as_deref()
                        .and_then(|b_def| base_epics.get(&(b_def.to_owned(), h_epic.board_item)))
                        .copied()
                } else {
                    None
                }
            });
            let reason_for_approval: Option<String> = if let Some(b_e) = b_epic {
                if h_epic.monthly_budget_cents > b_e.monthly_budget_cents {
                    Some(format!(
                        "raising epic `{repo}`#{} `monthlyBudgetCents` from {} to {}",
                        h_epic.board_item, b_e.monthly_budget_cents, h_epic.monthly_budget_cents
                    ))
                } else if board_repo_changed && h_epic.board_repo.is_none() {
                    Some(format!(
                        "changing `installation.board.repo` for existing default-repo epic `{repo}`#{}",
                        h_epic.board_item
                    ))
                } else if currency_changed {
                    Some(format!(
                        "changing `budgets.currency` from {:?} to {:?} for existing epic `{repo}`#{}",
                        base_b.doc.budgets.currency, head_b.doc.budgets.currency, h_epic.board_item
                    ))
                } else if suspend_pct_raised {
                    Some(format!(
                        "raising `budgets.thresholds.suspendPercent` from {} to {} for existing epic `{repo}`#{}",
                        base_b.doc.budgets.thresholds.suspend_percent,
                        head_b.doc.budgets.thresholds.suspend_percent,
                        h_epic.board_item
                    ))
                } else if b_e.allocation_key != h_epic.allocation_key
                    && base_allocs.contains_key(b_e.allocation_key.as_str())
                {
                    Some(format!(
                        "changing epic `{repo}`#{} `allocationKey` from capped `{}` to `{}`",
                        h_epic.board_item, b_e.allocation_key, h_epic.allocation_key
                    ))
                } else if base_allocs.contains_key(h_epic.allocation_key.as_str())
                    && !head_allocs.contains_key(h_epic.allocation_key.as_str())
                {
                    Some(format!(
                        "removing shared `allocations[]` cap for `{}` used by epic `{repo}`#{}",
                        h_epic.allocation_key, h_epic.board_item
                    ))
                } else if repointed_higher_epics.contains(&key) {
                    Some(format!(
                        "re-pointing a Stream to higher-cap epic `{repo}`#{}",
                        h_epic.board_item
                    ))
                } else {
                    None
                }
            } else if repointed_higher_epics.contains(&key) {
                Some(format!(
                    "re-pointing a Stream to newly declared higher-cap epic `{repo}`#{}",
                    h_epic.board_item
                ))
            } else {
                None
            };

            if let Some(action_desc) = reason_for_approval {
                let item_ptr = join_index("/budgets/epics", idx);
                let base_approval = b_epic.and_then(|e| e.raise_approval.as_ref());
                match &h_epic.raise_approval {
                    None => push_head(
                        findings,
                        head_b,
                        &join_pointer(&item_ptr, "monthlyBudgetCents"),
                        "budget-raise-approval-missing",
                        "W61",
                        format!(
                            "{action_desc} requires a four-eyes `raiseApproval` (`SPEC.md` §9.8)"
                        ),
                    ),
                    Some(h_app) if base_approval == Some(h_app) => push_head(
                        findings,
                        head_b,
                        &join_pointer(&item_ptr, "raiseApproval"),
                        "budget-raise-approval-reused",
                        "W61",
                        format!(
                            "{action_desc} cannot reuse merge-base `raiseApproval`; provide a fresh four-eyes approval (`SPEC.md` §9.8)"
                        ),
                    ),
                    Some(_) => {}
                }
            }
        }

        for (idx, h_alloc) in head_b.doc.budgets.allocations.iter().enumerate() {
            if let Some(b_alloc) = base_allocs.get(h_alloc.allocation_key.as_str()) {
                let needs_approval =
                    h_alloc.monthly_budget_cents > b_alloc.monthly_budget_cents || currency_changed;
                if needs_approval {
                    let item_ptr = join_index("/budgets/allocations", idx);
                    match &h_alloc.raise_approval {
                        None => push_head(
                            findings,
                            head_b,
                            &join_pointer(&item_ptr, "monthlyBudgetCents"),
                            "budget-raise-approval-missing",
                            "W61",
                            format!(
                                "raising or changing currency on allocation `{}` (`{}` -> `{}`) requires a four-eyes `raiseApproval` (`SPEC.md` §9.8)",
                                h_alloc.allocation_key,
                                b_alloc.monthly_budget_cents,
                                h_alloc.monthly_budget_cents
                            ),
                        ),
                        Some(h_app) if b_alloc.raise_approval.as_ref() == Some(h_app) => push_head(
                            findings,
                            head_b,
                            &join_pointer(&item_ptr, "raiseApproval"),
                            "budget-raise-approval-reused",
                            "W61",
                            format!(
                                "raising or changing currency on allocation `{}` cannot reuse merge-base `raiseApproval`; provide a fresh four-eyes approval (`SPEC.md` §9.8)",
                                h_alloc.allocation_key
                            ),
                        ),
                        Some(_) => {}
                    }
                }
            }
        }
    }
}

/// Deterministically sorts findings for reproducible JSON/text reports (`WS8a` contract).
pub fn sort_findings(findings: &mut [ValidationFinding]) {
    findings.sort_by(|a, b| {
        (
            a.side,
            &a.path,
            a.line,
            a.column,
            &a.code,
            &a.rule_ref,
            &a.message,
        )
            .cmp(&(
                b.side,
                &b.path,
                b.line,
                b.column,
                &b.code,
                &b.rule_ref,
                &b.message,
            ))
    });
}

fn push_head<T>(
    findings: &mut Vec<ValidationFinding>,
    doc: &LoadedDoc<T>,
    pointer: &str,
    code: &str,
    rule_ref: &str,
    message: impl Into<String>,
) {
    let (line, column) = doc.spans.value_span(pointer);
    findings.push(ValidationFinding::new(
        code,
        TreeSide::Head,
        &doc.path,
        line,
        column,
        rule_ref,
        message,
    ));
}

fn check_required_files(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    if !head.has_installation_file {
        findings.push(ValidationFinding::new(
            "missing-installation-file",
            TreeSide::Head,
            "installation.yaml",
            1,
            1,
            "W1",
            "declaration repository must contain `installation.yaml`",
        ));
    }
    if !head.has_tombstones_file {
        findings.push(ValidationFinding::new(
            "missing-tombstones-file",
            TreeSide::Head,
            "tombstones.yaml",
            1,
            1,
            "W2",
            "declaration repository must contain `tombstones.yaml`",
        ));
    }
    if !base.is_empty_bootstrap() && !base.has_installation_file {
        findings.push(ValidationFinding::new(
            "missing-installation-file",
            TreeSide::Base,
            "installation.yaml",
            1,
            1,
            "W1",
            "non-empty base declaration tree is missing `installation.yaml`",
        ));
    }
}

fn check_names_and_tombstones(head: &DeclarationSet, findings: &mut Vec<ValidationFinding>) {
    let mut seen_names = BTreeSet::new();
    let head_tombstones: BTreeSet<&str> = head
        .tombstones
        .as_ref()
        .map(|t| t.doc.tombstones.iter().map(String::as_str).collect())
        .unwrap_or_default();

    for entry in &head.streams {
        let name = &entry.loaded.doc.stream.name;
        if name != &entry.file_stem {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-filename-mismatch",
                "W2",
                format!(
                    "stream.name `{name}` must equal file stem `{}` (`SPEC.md` §4.1)",
                    entry.file_stem
                ),
            );
        }
        if !seen_names.insert(name.as_str()) {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "duplicate-stream-name",
                "W2",
                format!("duplicate Stream name `{name}` across `streams/*.yaml`"),
            );
        }
        if head_tombstones.contains(name.as_str()) {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-name-tombstoned",
                "W2",
                format!("Stream name `{name}` is tombstoned and may never be reused (`W2`)"),
            );
        }
    }

    // W15 / W5 / D19: prevent OIDC client-ID collisions between `<stream>`'s public PKCE login
    // client (`stream-<stream>-login`) or kernel token-exchange client (`stream-<stream>-kernel`)
    // and another Stream named `<stream>-login` / `<stream>-kernel` (active or tombstoned), as
    // well as collisions with `installation.controller.identityClientId`.
    let has_core = head
        .installation
        .as_ref()
        .is_some_and(|inst| inst.doc.installation.core.is_some());
    let uses_kernel_names: BTreeSet<&str> = head
        .streams
        .iter()
        .filter(|entry| entry.loaded.doc.stream.uses_kernel)
        .map(|entry| entry.loaded.doc.stream.name.as_str())
        .collect();
    // SPEC.md §§5.9, 5.10: Streams with `stream-<name>-apps` (applications or interactive terminal declared).
    let apps_names: BTreeSet<&str> = head
        .streams
        .iter()
        .filter(|entry| {
            !entry.loaded.doc.stream.applications.is_empty()
                || entry.loaded.doc.stream.terminal.is_some()
        })
        .map(|entry| entry.loaded.doc.stream.name.as_str())
        .collect();
    // UX-1a / D19 / SPEC.md §§5.7, 5.9: Full cross-Stream derived OIDC client-ID collision check
    // across ALL active Streams and tombstones (`<name>`, `<name>-login`, `<name>-apps`,
    // `<name>-kernel`, `<name>-host-<alias>`, `<name>-mcp`, `<name>-mcp-managed`,
    // `<name>-mcp-kernel`, `<name>-mcp-cloud-<vendor>`).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DerivedClientKind {
        Core,
        Mcp,
        HostService,
    }
    let mut derived_clients: BTreeMap<String, Vec<(&StreamEntry, String, DerivedClientKind)>> =
        BTreeMap::new();
    let head_host_services: &[crate::declarations::CoreHostServiceSpec] = head
        .installation
        .as_ref()
        .and_then(|inst| inst.doc.installation.core.as_ref())
        .map_or(&[], |core| core.host_services.as_slice());
    for entry in &head.streams {
        let s = &entry.loaded.doc.stream;
        let name = s.name.as_str();
        derived_clients
            .entry(format!("stream-{name}"))
            .or_default()
            .push((entry, "/stream/name".to_owned(), DerivedClientKind::Core));
        derived_clients
            .entry(format!("stream-{name}-login"))
            .or_default()
            .push((entry, "/stream/name".to_owned(), DerivedClientKind::Core));
        if has_core && s.uses_kernel {
            derived_clients
                .entry(format!("stream-{name}-kernel"))
                .or_default()
                .push((entry, "/stream/name".to_owned(), DerivedClientKind::Core));
            if s.push_broker.is_none() {
                for (hs_idx, hs) in head_host_services.iter().enumerate() {
                    if hs.audience.is_some() && hs.applies_to_stream(name) {
                        derived_clients
                            .entry(format!("stream-{name}-host-{}", hs.alias))
                            .or_default()
                            .push((
                                entry,
                                format!("/installation/core/hostServices/{hs_idx}/alias"),
                                DerivedClientKind::HostService,
                            ));
                    }
                }
            }
        }
        if !s.applications.is_empty() || s.terminal.is_some() {
            let ptr = if !s.applications.is_empty() {
                "/stream/applications"
            } else {
                "/stream/terminal"
            };
            derived_clients
                .entry(format!("stream-{name}-apps"))
                .or_default()
                .push((entry, ptr.to_owned(), DerivedClientKind::Core));
        }
        if let Some(ref mcp) = s.mcp {
            derived_clients
                .entry(format!("stream-{name}-mcp"))
                .or_default()
                .push((entry, "/stream/mcp".to_owned(), DerivedClientKind::Mcp));
            if mcp.managed_client.is_some() {
                derived_clients
                    .entry(format!("stream-{name}-mcp-managed"))
                    .or_default()
                    .push((
                        entry,
                        "/stream/mcp/managedClient".to_owned(),
                        DerivedClientKind::Mcp,
                    ));
            }
            if has_core && s.uses_kernel {
                derived_clients
                    .entry(format!("stream-{name}-mcp-kernel"))
                    .or_default()
                    .push((entry, "/stream/mcp".to_owned(), DerivedClientKind::Mcp));
            }
            for (idx, cc) in mcp.cloud_connectors.iter().enumerate() {
                derived_clients
                    .entry(format!("stream-{name}-mcp-cloud-{}", cc.vendor))
                    .or_default()
                    .push((
                        entry,
                        join_index("/stream/mcp/cloudConnectors", idx),
                        DerivedClientKind::Mcp,
                    ));
            }
        }
    }
    let mut tombstone_reserved_clients: BTreeMap<String, &str> = BTreeMap::new();
    for &tomb in &head_tombstones {
        for suffix in [
            "",
            "-login",
            "-apps",
            "-kernel",
            "-mcp",
            "-mcp-managed",
            "-mcp-kernel",
        ] {
            tombstone_reserved_clients.insert(format!("stream-{tomb}{suffix}"), tomb);
        }
    }
    for (client_id, owners) in &derived_clients {
        let distinct_streams: BTreeSet<&str> = owners
            .iter()
            .map(|(e, _, _)| e.loaded.doc.stream.name.as_str())
            .collect();
        if distinct_streams.len() > 1 {
            for (owner_entry, ptr, kind) in owners {
                let others: Vec<&str> = distinct_streams
                    .iter()
                    .copied()
                    .filter(|&n| n != owner_entry.loaded.doc.stream.name.as_str())
                    .collect();
                match kind {
                    DerivedClientKind::Mcp => {
                        push_head(
                            findings,
                            &owner_entry.loaded,
                            ptr,
                            "stream-mcp-client-id-collision",
                            "W15",
                            format!(
                                "Stream `{}` derived client ID `{client_id}` collides with sibling Stream(s) `{}` (`SPEC.md` §5.7)",
                                owner_entry.loaded.doc.stream.name,
                                others.join(", ")
                            ),
                        );
                    }
                    DerivedClientKind::HostService => {
                        if let Some(head_inst) = head.installation.as_ref() {
                            push_head(
                                findings,
                                head_inst,
                                ptr,
                                "host-service-client-id-collision",
                                "W15",
                                format!(
                                    "Stream `{}` derived host-service exchange client ID `{client_id}` collides with sibling Stream(s) `{}` (`W15`, `SPEC.md` §5.7)",
                                    owner_entry.loaded.doc.stream.name,
                                    others.join(", ")
                                ),
                            );
                        }
                    }
                    DerivedClientKind::Core => {}
                }
            }
        }
        let Some(bare_derived) = client_id.strip_prefix("stream-") else {
            continue;
        };
        for (owner_entry, ptr, kind) in owners {
            let owner_name = owner_entry.loaded.doc.stream.name.as_str();
            let tomb_cloud_match = head_tombstones.iter().copied().find(|&tomb| {
                tomb != owner_name
                    && bare_derived
                        .strip_prefix(&format!("{tomb}-mcp-cloud-"))
                        .is_some_and(crate::quantities::is_mcp_vendor_name)
            });
            let tomb_host_match = head_tombstones.iter().copied().find(|&tomb| {
                tomb != owner_name
                    && bare_derived
                        .strip_prefix(&format!("{tomb}-host-"))
                        .is_some_and(crate::quantities::is_host_service_alias)
            });
            match kind {
                DerivedClientKind::Mcp => {
                    if let Some(&tomb) = tombstone_reserved_clients
                        .get(client_id.as_str())
                        .filter(|&&t| t != owner_name)
                    {
                        push_head(
                            findings,
                            &owner_entry.loaded,
                            ptr,
                            "stream-mcp-tombstone-collision",
                            "W2",
                            format!(
                                "Stream `{owner_name}` derived MCP client ID `{client_id}` collides with tombstoned Stream `{tomb}` (`W2`, `SPEC.md` §§4.6, 5.9)"
                            ),
                        );
                    } else if let Some(base_tomb) = tomb_cloud_match.or(tomb_host_match) {
                        push_head(
                            findings,
                            &owner_entry.loaded,
                            ptr,
                            "stream-mcp-tombstone-collision",
                            "W2",
                            format!(
                                "Stream `{owner_name}` derived MCP client ID `{client_id}` collides with tombstoned Stream `{base_tomb}` (`W2`, `SPEC.md` §§4.6, 5.9)"
                            ),
                        );
                    }
                }
                DerivedClientKind::HostService => {
                    if let Some(head_inst) = head.installation.as_ref() {
                        if let Some(&tomb) = tombstone_reserved_clients
                            .get(client_id.as_str())
                            .filter(|&&t| t != owner_name)
                        {
                            push_head(
                                findings,
                                head_inst,
                                ptr,
                                "host-service-client-id-collision",
                                "W15",
                                format!(
                                    "Stream `{owner_name}` derived host-service exchange client ID `{client_id}` collides with tombstoned Stream `{tomb}` (`W15`, `SPEC.md` §§4.6, 5.7)"
                                ),
                            );
                        } else if let Some(base_tomb) = tomb_cloud_match.or(tomb_host_match) {
                            push_head(
                                findings,
                                head_inst,
                                ptr,
                                "host-service-client-id-collision",
                                "W15",
                                format!(
                                    "Stream `{owner_name}` derived host-service exchange client ID `{client_id}` collides with reserved client ID space of tombstoned Stream `{base_tomb}` (`W15`, `SPEC.md` §§4.6, 5.7)"
                                ),
                            );
                        }
                    }
                }
                DerivedClientKind::Core => {
                    if let Some(&tomb) = tombstone_reserved_clients
                        .get(client_id.as_str())
                        .filter(|&&t| t != owner_name)
                    {
                        let is_tomb_mcp_suffix = bare_derived == format!("{tomb}-mcp")
                            || bare_derived == format!("{tomb}-mcp-managed")
                            || bare_derived == format!("{tomb}-mcp-kernel");
                        let already_reported_reverse = client_id == &format!("stream-{owner_name}")
                            && (bare_derived == format!("{tomb}-login")
                                || bare_derived == format!("{tomb}-apps")
                                || (has_core && bare_derived == format!("{tomb}-kernel")));
                        if is_tomb_mcp_suffix {
                            push_head(
                                findings,
                                &owner_entry.loaded,
                                ptr,
                                "stream-mcp-client-id-collision",
                                "W15",
                                format!(
                                    "Stream `{owner_name}` derived client ID `{client_id}` collides with reserved MCP client ID space of tombstoned Stream `{tomb}` (`SPEC.md` §5.7)"
                                ),
                            );
                        } else if !already_reported_reverse {
                            push_head(
                                findings,
                                &owner_entry.loaded,
                                ptr,
                                "stream-tombstone-client-id-collision",
                                "W2",
                                format!(
                                    "Stream `{owner_name}` derived client ID `{client_id}` collides with tombstoned Stream `{tomb}` (`W2`, `SPEC.md` §§4.6, 5.7)"
                                ),
                            );
                        }
                    } else if let Some(base_tomb) = tomb_cloud_match {
                        push_head(
                            findings,
                            &owner_entry.loaded,
                            ptr,
                            "stream-mcp-client-id-collision",
                            "W15",
                            format!(
                                "Stream `{owner_name}` derived client ID `{client_id}` collides with reserved MCP client ID space of tombstoned Stream `{base_tomb}` (`SPEC.md` §5.7)"
                            ),
                        );
                    } else if let Some(base_tomb) = tomb_host_match {
                        push_head(
                            findings,
                            &owner_entry.loaded,
                            ptr,
                            "host-service-client-id-collision",
                            "W15",
                            format!(
                                "Stream `{owner_name}` derived client ID `{client_id}` collides with reserved host-service exchange client ID space of tombstoned Stream `{base_tomb}` (`W15`, `SPEC.md` §§4.6, 5.7)"
                            ),
                        );
                    }
                }
            }
        }
    }
    let controller_client_id = head
        .installation
        .as_ref()
        .map(|inst| inst.doc.installation.controller.identity_client_id.as_str());
    let connect_client_id = head.installation.as_ref().and_then(|inst| {
        inst.doc
            .installation
            .connect
            .as_ref()
            .map(|c| c.client_id.as_str())
    });
    for entry in &head.streams {
        let name = entry.loaded.doc.stream.name.as_str();
        if let Some(base_name) = name.strip_suffix("-login")
            && (seen_names.contains(base_name) || head_tombstones.contains(base_name))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-login-client-id-collision",
                "W15",
                format!(
                    "Stream name `{name}` collides with the public login client ID `stream-{base_name}-login` of Stream `{base_name}` (`SPEC.md` §5.7)"
                ),
            );
        }
        if has_core
            && let Some(base_name) = name.strip_suffix("-kernel")
            && (uses_kernel_names.contains(base_name) || head_tombstones.contains(base_name))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-kernel-client-id-collision",
                "W5",
                format!(
                    "Stream name `{name}` collides with the kernel token-exchange client ID `stream-{base_name}-kernel` of Stream `{base_name}` (`SPEC.md` §5.7)"
                ),
            );
        }
        if let Some(base_name) = name.strip_suffix("-apps")
            && (apps_names.contains(base_name) || head_tombstones.contains(base_name))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-apps-client-id-collision",
                "W15",
                format!(
                    "Stream name `{name}` collides with the application login client ID `stream-{base_name}-apps` of Stream `{base_name}` (`SPEC.md` §§5.7, 5.9)"
                ),
            );
        }
        if let Some(base_name) = name.strip_suffix("-root")
            && (seen_names.contains(base_name) || head_tombstones.contains(base_name))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "stream-object-name-collision",
                "W6",
                format!(
                    "Stream name `{name}` collides with delivery root Application `stream-{base_name}-root` of Stream `{base_name}` (`SPEC.md` §4.4)"
                ),
            );
        }
        let has_internal_gw = head
            .installation
            .as_ref()
            .and_then(|i| i.doc.installation.core.as_ref())
            .is_some_and(|c| c.gateway.internal_gateway_name.is_some());
        if has_core && let Some(inner) = name.strip_suffix("-hosted-deny") {
            for (prefix, pol_prefix, needs_internal) in [
                ("stream-", "workspace-stream-", false),
                ("budget-stream-", "workspace-budget-stream-", false),
                ("internal-stream-", "workspace-internal-stream-", true),
                ("internal-deny-", "workspace-internal-deny-", true),
                ("budget-internal-", "workspace-budget-internal-", true),
            ] {
                if needs_internal && !has_internal_gw {
                    continue;
                }
                let colliding_stream = format!("{prefix}{inner}");
                if seen_names.contains(colliding_stream.as_str())
                    || head_tombstones.contains(colliding_stream.as_str())
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/name",
                        "stream-object-name-collision",
                        "W6",
                        format!(
                            "Stream name `{name}` (`{pol_prefix}{name}`) collides with `AgentgatewayPolicy/workspace-{colliding_stream}-hosted-deny` (`SPEC.md` §4.4)"
                        ),
                    );
                }
            }
        }
        if has_core {
            for (prefix, pol_prefix, needs_internal) in [
                ("stream-", "workspace-stream-", false),
                ("budget-stream-", "workspace-budget-stream-", false),
                ("internal-stream-", "workspace-internal-stream-", true),
                ("internal-deny-", "workspace-internal-deny-", true),
                ("budget-internal-", "workspace-budget-internal-", true),
            ] {
                if needs_internal && !has_internal_gw {
                    continue;
                }
                if let Some(inner) = name.strip_prefix(prefix) {
                    let colliding_deny = format!("{inner}-hosted-deny");
                    if head_tombstones.contains(colliding_deny.as_str()) {
                        push_head(
                            findings,
                            &entry.loaded,
                            "/stream/name",
                            "stream-object-name-collision",
                            "W6",
                            format!(
                                "Stream name `{name}` (`workspace-{name}-hosted-deny`) collides with tombstoned Stream `{colliding_deny}` (`{pol_prefix}{colliding_deny}`) (`SPEC.md` §4.4)"
                            ),
                        );
                    }
                }
            }
        }
        let workload_id = format!("stream-{name}");
        let login_id = format!("stream-{name}-login");
        let kernel_id = format!("stream-{name}-kernel");
        let apps_id = format!("stream-{name}-apps");
        let mcp_id = format!("stream-{name}-mcp");
        let mcp_managed_id = format!("stream-{name}-mcp-managed");
        let mcp_kernel_id = format!("stream-{name}-mcp-kernel");
        let mcp_spec = entry.loaded.doc.stream.mcp.as_ref();
        let mcp_cloud_ids: Vec<String> = mcp_spec
            .map(|m| {
                m.cloud_connectors
                    .iter()
                    .map(|cc| format!("stream-{name}-mcp-cloud-{}", cc.vendor))
                    .collect()
            })
            .unwrap_or_default();
        let host_service_ids: Vec<String> = if has_core
            && entry.loaded.doc.stream.uses_kernel
            && entry.loaded.doc.stream.push_broker.is_none()
        {
            head_host_services
                .iter()
                .filter(|hs| hs.audience.is_some() && hs.applies_to_stream(name))
                .map(|hs| format!("stream-{name}-host-{}", hs.alias))
                .collect()
        } else {
            Vec::new()
        };
        if let Some(ctrl_id) = controller_client_id
            && (ctrl_id == workload_id
                || ctrl_id == login_id
                || ctrl_id == kernel_id
                || ctrl_id == apps_id
                || ctrl_id == mcp_id
                || ctrl_id == mcp_managed_id
                || ctrl_id == mcp_kernel_id
                || mcp_cloud_ids.iter().any(|cid| cid == ctrl_id)
                || ctrl_id
                    .strip_prefix(&format!("stream-{name}-mcp-cloud-"))
                    .is_some_and(crate::quantities::is_mcp_vendor_name)
                || host_service_ids.iter().any(|cid| cid == ctrl_id)
                || ctrl_id
                    .strip_prefix(&format!("stream-{name}-host-"))
                    .is_some_and(crate::quantities::is_host_service_alias))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "controller-client-id-collision",
                "W15",
                format!(
                    "Stream `{name}` client ID (`{ctrl_id}`) collides with `installation.controller.identityClientId` (`SPEC.md` §5.7)"
                ),
            );
        }
        if let Some(conn_id) = connect_client_id
            && (conn_id == workload_id
                || conn_id == login_id
                || conn_id == kernel_id
                || conn_id == apps_id
                || conn_id == mcp_id
                || conn_id == mcp_managed_id
                || conn_id == mcp_kernel_id
                || mcp_cloud_ids.iter().any(|cid| cid == conn_id)
                || conn_id
                    .strip_prefix(&format!("stream-{name}-mcp-cloud-"))
                    .is_some_and(crate::quantities::is_mcp_vendor_name)
                || host_service_ids.iter().any(|cid| cid == conn_id)
                || conn_id
                    .strip_prefix(&format!("stream-{name}-host-"))
                    .is_some_and(crate::quantities::is_host_service_alias))
        {
            push_head(
                findings,
                &entry.loaded,
                "/stream/name",
                "connect-client-id-collision",
                "W15",
                format!(
                    "Stream `{name}` client ID (`{conn_id}`) collides with `installation.connect.clientId` (`SPEC.md` §5.8)"
                ),
            );
        }
    }
    if let Some(head_inst) = head.installation.as_ref()
        && let Some(ref core) = head_inst.doc.installation.core
        && let Some(app_domain) = head_inst.doc.installation.entry.app_domain.as_deref()
    {
        let entry_port = head_inst
            .doc
            .installation
            .connect
            .as_ref()
            .and_then(|c| c.entry_port)
            .unwrap_or(443);
        let matches_mcp_uri = |candidate: &str, stream_name: &str| {
            let portless = format!("https://{stream_name}-mcp.{app_domain}/mcp");
            let with_port = format!("https://{stream_name}-mcp.{app_domain}:{entry_port}/mcp");
            candidate == portless || (entry_port != 443 && candidate == with_port)
        };
        let app_entry_port = Some(entry_port);
        for (idx, hs) in core.host_services.iter().enumerate() {
            if let Some(ref aud) = hs.audience
                && is_derived_mcp_resource_uri_for_app_domain(aud, app_domain, app_entry_port)
            {
                let ptr = format!("/installation/core/hostServices/{idx}/audience");
                push_head(
                    findings,
                    head_inst,
                    &ptr,
                    "host-service-audience-mcp-resource-collision",
                    "D19",
                    format!(
                        "`installation.core.hostServices[{idx}].audience` (`{aud}`) must not match a derived Stream MCP resource URI under `entry.appDomain` `{app_domain}` (`D19`, `SPEC.md` §5.7)"
                    ),
                );
            }
        }
        for entry in &head.streams {
            let name = entry.loaded.doc.stream.name.as_str();
            if matches_mcp_uri(&core.kernel_audience, name) {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/kernelAudience",
                    "kernel-audience-mcp-resource-collision",
                    "D19",
                    format!(
                        "`installation.core.kernelAudience` (`{}`) must not equal derived MCP resource URI of Stream `{name}` (would bypass RFC 8693 token exchange, `SPEC.md` §5.7)",
                        core.kernel_audience
                    ),
                );
            }
        }
        for &tomb in &head_tombstones {
            if matches_mcp_uri(&core.kernel_audience, tomb) {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/kernelAudience",
                    "kernel-audience-mcp-resource-collision",
                    "D19",
                    format!(
                        "`installation.core.kernelAudience` (`{}`) must not equal derived MCP resource URI of tombstoned Stream `{tomb}` (would bypass RFC 8693 token exchange, `SPEC.md` §5.7)",
                        core.kernel_audience
                    ),
                );
            }
        }
    }
}

fn check_tombstone_append_only(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let (Some(b_tomb), Some(h_tomb)) = (base.tombstones.as_ref(), head.tombstones.as_ref()) else {
        return;
    };
    let head_set: BTreeSet<&str> = h_tomb.doc.tombstones.iter().map(String::as_str).collect();
    for name in &b_tomb.doc.tombstones {
        if !head_set.contains(name.as_str()) {
            push_head(
                findings,
                h_tomb,
                "/tombstones",
                "tombstone-removed",
                "W2",
                format!(
                    "tombstone `{name}` was removed; `tombstones.yaml` is strictly append-only (`W2`)"
                ),
            );
        }
    }
}

fn check_stream_deletions(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let head_by_name: BTreeMap<&str, &StreamEntry> = head
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();
    let head_by_stem: BTreeMap<&str, &StreamEntry> = head
        .streams
        .iter()
        .map(|e| (e.file_stem.as_str(), e))
        .collect();
    let head_tombstones: BTreeSet<&str> = head
        .tombstones
        .as_ref()
        .map(|t| t.doc.tombstones.iter().map(String::as_str).collect())
        .unwrap_or_default();

    for b_entry in &base.streams {
        let base_name = b_entry.loaded.doc.stream.name.as_str();
        // Check for in-place rename inside the same filename.
        if let Some(h_same_file) = head_by_stem.get(b_entry.file_stem.as_str()) {
            if h_same_file.loaded.doc.stream.name != base_name {
                push_head(
                    findings,
                    &h_same_file.loaded,
                    "/stream/name",
                    "stream-rename-forbidden",
                    "W2",
                    format!(
                        "Stream `{base_name}` cannot be renamed in place to `{}` (`SPEC.md` §4.3)",
                        h_same_file.loaded.doc.stream.name
                    ),
                );
            }
            continue;
        }
        // If file stem still exists on disk (even with syntax/schema errors) or stream name
        // still exists in head, it was not deleted.
        if head.present_stream_stems.contains(&b_entry.file_stem)
            || head_by_name.contains_key(base_name)
        {
            continue;
        }

        // Stream file was removed between base and head.
        if b_entry.loaded.doc.stream.lifecycle != Lifecycle::Detached {
            findings.push(ValidationFinding::new(
                "stream-delete-not-detached",
                TreeSide::Head,
                &b_entry.loaded.path,
                1,
                1,
                "W36",
                format!(
                    "Stream `{base_name}` cannot be deleted from lifecycle `{}`; it must be `detached` at merge base (`SPEC.md` §4.6)",
                    b_entry.loaded.doc.stream.lifecycle
                ),
            ));
        }

        if let Some(h_tomb) = head.tombstones.as_ref()
            && !head_tombstones.contains(base_name)
        {
            push_head(
                findings,
                h_tomb,
                "/tombstones",
                "stream-delete-missing-tombstone",
                "W2",
                format!(
                    "deleted Stream `{base_name}` must be added to `tombstones.yaml` in the same pull request (`SPEC.md` §4.6)"
                ),
            );
        }
    }
}

fn check_lifecycle_and_uses_kernel(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let base_by_name: BTreeMap<&str, &StreamEntry> = base
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();

    for h_entry in &head.streams {
        let hs = &h_entry.loaded.doc.stream;
        let Some(b_entry) = base_by_name.get(hs.name.as_str()) else {
            // New Stream: allowed initial states are `active` or `sleeping` only.
            if !matches!(hs.lifecycle, Lifecycle::Active | Lifecycle::Sleeping) {
                push_head(
                    findings,
                    &h_entry.loaded,
                    "/stream/lifecycle",
                    "lifecycle-invalid-initial-state",
                    "W35",
                    format!(
                        "new Stream `{}` must start in `active` or `sleeping`, not `{}` (`SPEC.md` §4.6)",
                        hs.name, hs.lifecycle
                    ),
                );
            }
            continue;
        };

        let bs = &b_entry.loaded.doc.stream;

        // W34 / SPEC.md §§4.3, 4.6: `usesKernel: true -> false` only when `sleeping` or `detached`
        // at merge base (prevents bypassing `draining` + K4 `stream-open`).
        if bs.uses_kernel
            && !hs.uses_kernel
            && !matches!(bs.lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
        {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/usesKernel",
                "uses-kernel-disable-requires-stopped",
                "W34",
                format!(
                    "Stream `{}` cannot change `usesKernel` from `true` to `false` while `{}` at merge base; must be `sleeping` or `detached` (`SPEC.md` §4.6)",
                    hs.name, bs.lifecycle
                ),
            );
        }

        // SPEC.md §4.6: leaving `draining` to `sleeping`/`detached` skips K4 only when
        // `usesKernel: false` at BOTH merge base and head; turning `usesKernel` on while leaving
        // `draining` in the same PR is refused.
        if !bs.uses_kernel
            && hs.uses_kernel
            && bs.lifecycle == Lifecycle::Draining
            && matches!(hs.lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
        {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/usesKernel",
                "uses-kernel-enable-during-drain-exit",
                "W34",
                format!(
                    "Stream `{}` cannot enable `usesKernel` while transitioning from `draining` to `{}` in the same pull request (`SPEC.md` §4.6)",
                    hs.name, hs.lifecycle
                ),
            );
        }

        // Exact lifecycle transition state machine (`SPEC.md` §4.6).
        let transition_allowed = match (bs.lifecycle, hs.lifecycle) {
            (Lifecycle::Active, Lifecycle::Active | Lifecycle::Draining) => true,
            (Lifecycle::Active, Lifecycle::Sleeping | Lifecycle::Detached) => {
                !bs.uses_kernel && !hs.uses_kernel
            }
            (
                Lifecycle::Draining,
                Lifecycle::Draining | Lifecycle::Active | Lifecycle::Sleeping | Lifecycle::Detached,
            ) => true,
            (
                Lifecycle::Sleeping,
                Lifecycle::Sleeping | Lifecycle::Active | Lifecycle::Detached,
            ) => true,
            (Lifecycle::Sleeping, Lifecycle::Draining) => false,
            (Lifecycle::Detached, Lifecycle::Detached | Lifecycle::Active) => true,
            (Lifecycle::Detached, Lifecycle::Draining | Lifecycle::Sleeping) => false,
        };

        if !transition_allowed {
            let rule_ref = if bs.lifecycle == Lifecycle::Active
                && matches!(hs.lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
            {
                "W34"
            } else {
                "W35"
            };
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/lifecycle",
                "lifecycle-transition-forbidden",
                rule_ref,
                format!(
                    "Stream `{}` cannot transition lifecycle from `{}` to `{}` (base usesKernel={}, head usesKernel={}; `SPEC.md` §4.6)",
                    hs.name, bs.lifecycle, hs.lifecycle, bs.uses_kernel, hs.uses_kernel
                ),
            );
        }
    }
}

fn check_access_ratchet(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let base_by_name: BTreeMap<&str, &StreamEntry> = base
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();

    for h_entry in &head.streams {
        let hs = &h_entry.loaded.doc.stream;
        if let Some(b_entry) = base_by_name.get(hs.name.as_str())
            && b_entry.loaded.doc.stream.access == AccessMode::Admin
            && hs.access == AccessMode::Gitops
        {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/access",
                "access-downgrade-forbidden",
                "W15",
                format!(
                    "Stream `{}` cannot downgrade `access` from `admin` to `gitops` (`SPEC.md` §5.7, `W15`)",
                    hs.name
                ),
            );
        }
    }
}

fn check_rings_and_u18(
    base: &DeclarationSet,
    head: &DeclarationSet,
    opts: &ValidationOptions,
    findings: &mut Vec<ValidationFinding>,
) {
    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let h_rings = &head_inst.doc.installation.rings;

    // Verify every head ring's vCluster chart version, virtual Kubernetes minor, and tagged
    // `images.kubernetes` version match the U18 matrix and declared `kubernetesVersion`.
    for (&ring_id, pin) in h_rings {
        if let Some(vc_ver) = oci_chart_version(&pin.vcluster_chart)
            && !opts.u18_matrix.is_vcluster_version_admitted(vc_ver)
        {
            let ptr = format!("/installation/rings/{ring_id}/vclusterChart");
            push_head(
                findings,
                head_inst,
                &ptr,
                "ring-vcluster-version-not-admitted",
                "U18",
                format!(
                    "ring `{ring_id}` vclusterChart version `{vc_ver}` is not in the U18 compatibility matrix (`SPEC.md` §10.3)"
                ),
            );
        }

        // shortcut: digest-only `images.kubernetes` references without an explicit tag cannot be
        // checked for semver match offline without OCI manifest inspection; enforce OCI label
        // parity in the WS10a live probe.
        if let Some(raw_tag) = pinned_image_tag(&pin.images.kubernetes) {
            let normalized_tag = raw_tag.strip_prefix('v').unwrap_or(raw_tag);
            let declared_ver = pin.kubernetes_version.to_string();
            if normalized_tag != declared_ver {
                let ptr = format!("/installation/rings/{ring_id}/images/kubernetes");
                push_head(
                    findings,
                    head_inst,
                    &ptr,
                    "ring-k8s-image-version-mismatch",
                    "W40",
                    format!(
                        "ring `{ring_id}` `images.kubernetes` tag `{raw_tag}` does not match declared `kubernetesVersion` `{declared_ver}` (`W40`)"
                    ),
                );
            }
        }

        let minor = pin.kubernetes_version.minor_pair();
        if !opts
            .u18_matrix
            .is_virtual_minor_admitted(minor, opts.host_k8s_minor)
        {
            let ptr = format!("/installation/rings/{ring_id}/kubernetesVersion");
            let detail = match opts.host_k8s_minor {
                Some((hmaj, hmin)) => format!(
                    "ring `{ring_id}` virtual Kubernetes version `{}` (minor `{}.{}`) is not admitted for host `{hmaj}.{hmin}` in the U18 compatibility matrix",
                    pin.kubernetes_version, minor.0, minor.1
                ),
                None => format!(
                    "ring `{ring_id}` virtual Kubernetes version `{}` (minor `{}.{}`) is not in the U18 admitted compatibility matrix",
                    pin.kubernetes_version, minor.0, minor.1
                ),
            };
            push_head(
                findings,
                head_inst,
                &ptr,
                "ring-k8s-version-not-admitted",
                "U18",
                detail,
            );
        }
    }

    // Refuse lowering rings[r].kubernetesVersion between base and head (numeric semver compare).
    if let Some(base_inst) = base.installation.as_ref() {
        let b_rings = &base_inst.doc.installation.rings;
        for (&ring_id, h_pin) in h_rings {
            if let Some(b_pin) = b_rings.get(&ring_id)
                && h_pin.kubernetes_version < b_pin.kubernetes_version
            {
                let ptr = format!("/installation/rings/{ring_id}/kubernetesVersion");
                push_head(
                    findings,
                    head_inst,
                    &ptr,
                    "ring-version-downgrade",
                    "W40",
                    format!(
                        "ring `{ring_id}` cannot lower `kubernetesVersion` from `{}` to `{}` (`W40`)",
                        b_pin.kubernetes_version, h_pin.kubernetes_version
                    ),
                );
            }
        }
    }

    // Verify every Stream references an existing ring and never moves to a lower Kubernetes version.
    let base_by_name: BTreeMap<&str, &StreamEntry> = base
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();

    for h_entry in &head.streams {
        let hs = &h_entry.loaded.doc.stream;
        let Some(h_pin) = h_rings.get(&hs.ring) else {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/ring",
                "unknown-stream-ring",
                "W40",
                format!(
                    "Stream `{}` references undeclared ring `{}` (`W40`)",
                    hs.name, hs.ring
                ),
            );
            continue;
        };

        // The boundary chart renders snapshot jobs for every awake or sleeping `admin` Stream, and their only image
        // source is the ring's `images.snapshot` (SPEC.md sections 4.2, 10.1): refuse here instead of at delivery.
        if hs.access == AccessMode::Admin
            && hs.lifecycle != Lifecycle::Detached
            && h_pin.images.snapshot.is_none()
        {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/ring",
                "admin-stream-ring-without-snapshot-image",
                "W39",
                format!(
                    "`access: admin` Stream `{}` runs on ring `{}`, which declares no `images.snapshot` for its snapshot jobs (`W39`)",
                    hs.name, hs.ring
                ),
            );
        }

        // An application is opened at `<stream>.<entry.appDomain>` (SPEC.md section 5.9): without the
        // domain the boundary chart has no host to route.
        if !hs.applications.is_empty() && head_inst.doc.installation.entry.app_domain.is_none() {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/applications",
                "applications-without-app-domain",
                "schema",
                format!(
                    "Stream `{}` declares applications, but `installation.entry.appDomain` is not set",
                    hs.name
                ),
            );
        }
        if hs.mcp.is_some() && head_inst.doc.installation.entry.app_domain.is_none() {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/mcp",
                "mcp-without-app-domain",
                "schema",
                format!(
                    "Stream `{}` declares `mcp`, but `installation.entry.appDomain` is not set (`SPEC.md` §§4.3, 5.9)",
                    hs.name
                ),
            );
        }
        if hs.terminal.is_some() && head_inst.doc.installation.entry.app_domain.is_none() {
            push_head(
                findings,
                &h_entry.loaded,
                "/stream/terminal",
                "terminal-without-app-domain",
                "schema",
                format!(
                    "Stream `{}` declares `terminal`, but `installation.entry.appDomain` is not set (`SPEC.md` §§4.3, 5.10)",
                    hs.name
                ),
            );
        }

        if let (Some(base_inst), Some(b_entry)) = (
            base.installation.as_ref(),
            base_by_name.get(hs.name.as_str()),
        ) {
            let b_ring = b_entry.loaded.doc.stream.ring;
            if let Some(b_pin) = base_inst.doc.installation.rings.get(&b_ring)
                && hs.ring != b_ring
                && h_pin.kubernetes_version < b_pin.kubernetes_version
            {
                push_head(
                    findings,
                    &h_entry.loaded,
                    "/stream/ring",
                    "stream-ring-version-downgrade",
                    "W40",
                    format!(
                        "Stream `{}` cannot move from ring `{b_ring}` (`{}`) to ring `{}` (`{}`) with a lower Kubernetes version (`W40`)",
                        hs.name, b_pin.kubernetes_version, hs.ring, h_pin.kubernetes_version
                    ),
                );
            }
        }
    }
}

fn check_capacity_sum(head: &DeclarationSet, findings: &mut Vec<ValidationFinding>) {
    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;

    let mut total_cpu = CpuMillicores::ZERO;
    let mut cpu_overflow = false;
    let mut total_mem = ExactBytes::ZERO;
    let mut mem_overflow = false;

    for entry in &head.streams {
        let s = &entry.loaded.doc.stream;
        if s.lifecycle == Lifecycle::Detached {
            continue;
        }
        let Some(size) = inst.sizes.get(&s.size) else {
            continue;
        };
        match total_cpu.checked_add(size.workloads.cpu) {
            Some(next) => total_cpu = next,
            None => cpu_overflow = true,
        }
        match total_mem.checked_add(size.workloads.memory) {
            Some(next) => total_mem = next,
            None => mem_overflow = true,
        }
    }

    if cpu_overflow || total_cpu > inst.capacity.cpu {
        let msg = if cpu_overflow {
            "sum of active/draining/sleeping Streams' workload CPU quotas overflows capacity range (`W38`)"
                .to_owned()
        } else {
            format!(
                "sum of active/draining/sleeping Streams' workload CPU quotas ({total_cpu}) exceeds installation capacity ({}) (`W38`)",
                inst.capacity.cpu
            )
        };
        push_head(
            findings,
            head_inst,
            "/installation/capacity/cpu",
            "capacity-cpu-exceeded",
            "W38",
            msg,
        );
    }

    if mem_overflow || total_mem > inst.capacity.memory {
        let msg = if mem_overflow {
            "sum of active/draining/sleeping Streams' workload memory quotas overflows capacity range (`W38`)"
                .to_owned()
        } else {
            format!(
                "sum of active/draining/sleeping Streams' workload memory quotas ({total_mem}) exceeds installation capacity ({}) (`W38`)",
                inst.capacity.memory
            )
        };
        push_head(
            findings,
            head_inst,
            "/installation/capacity/memory",
            "capacity-memory-exceeded",
            "W38",
            msg,
        );
    }
}

fn check_stream_refs_offers_and_reaches(
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;

    let data_class_rank: BTreeMap<&str, usize> = inst
        .data_classes
        .iter()
        .enumerate()
        .map(|(i, dc)| (dc.as_str(), i))
        .collect();

    let approved_declassifications: BTreeSet<(&str, &str, &str)> = inst
        .declassifications
        .iter()
        .map(|d| {
            (
                d.stream.as_str(),
                d.service.as_str(),
                d.output_data_class.as_str(),
            )
        })
        .collect();

    let head_by_name: BTreeMap<&str, &StreamEntry> = head
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();

    for entry in &head.streams {
        let s = &entry.loaded.doc.stream;

        if !inst.sizes.contains_key(&s.size) {
            push_head(
                findings,
                &entry.loaded,
                "/stream/size",
                "unknown-stream-size",
                "W38",
                format!(
                    "Stream `{}` references undeclared size class `{}`",
                    s.name, s.size
                ),
            );
        }

        let stream_dc_rank = data_class_rank.get(s.data_class.as_str()).copied();
        if stream_dc_rank.is_none() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/dataClass",
                "unknown-stream-data-class",
                "W38",
                format!(
                    "Stream `{}` references undeclared dataClass `{}`",
                    s.name, s.data_class
                ),
            );
        }

        if let Some(ref terminal) = s.terminal
            && let Some(ref desktop) = terminal.desktop
        {
            if desktop.storage_mode == DesktopStorageMode::BrowserCache {
                let clearance_rank = data_class_rank
                    .get(inst.hosted_model_clearance.as_str())
                    .copied();
                let exceeds_clearance = match (stream_dc_rank, clearance_rank) {
                    (Some(s_rank), Some(c_rank)) => s_rank > c_rank,
                    _ => true,
                };
                if exceeds_clearance {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/terminal/desktop/storageMode",
                        "terminal-desktop-browser-cache-exceeds-clearance",
                        "W10",
                        format!(
                            "Stream `{}` `terminal.desktop.storageMode: browser-cache` is refused fail-closed because `dataClass` `{}` exceeds `installation.hostedModelClearance` `{}` (`SPEC.md` §5.10)",
                            s.name, s.data_class, inst.hosted_model_clearance
                        ),
                    );
                }
            }
            if desktop.routing_judge == DesktopRoutingJudge::GatewaySystemone && inst.core.is_none()
            {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/terminal/desktop/routingJudge",
                    "terminal-desktop-routing-judge-requires-core",
                    "W20",
                    format!(
                        "Stream `{}` `terminal.desktop.routingJudge: gateway-systemone` requires `installation.core` (`SPEC.md` §5.10)",
                        s.name
                    ),
                );
            }
        }

        // Offers: unique `service` per Stream and `outputDataClass <= stream.dataClass`
        // with Class-3 `installation.declassifications` approval when lowered.
        let mut seen_offer_services = BTreeSet::new();
        for (idx, offer) in s.offers.iter().enumerate() {
            let op = join_index("/stream/offers", idx);
            if !seen_offer_services.insert(offer.service.as_str()) {
                push_head(
                    findings,
                    &entry.loaded,
                    &join_pointer(&op, "service"),
                    "duplicate-offer-service",
                    "W38",
                    format!(
                        "Stream `{}` offers duplicate service name `{}` (collides on host Service `offer-{}`)",
                        s.name, offer.service, offer.service
                    ),
                );
            }

            if let Some(out_dc) = &offer.output_data_class {
                let out_ptr = join_pointer(&op, "outputDataClass");
                match data_class_rank.get(out_dc.as_str()).copied() {
                    None => {
                        push_head(
                            findings,
                            &entry.loaded,
                            &out_ptr,
                            "unknown-offer-output-data-class",
                            "W38",
                            format!(
                                "offer `{}` in Stream `{}` references undeclared outputDataClass `{out_dc}`",
                                offer.service, s.name
                            ),
                        );
                    }
                    Some(out_rank) => {
                        if let Some(s_rank) = stream_dc_rank {
                            if out_rank > s_rank {
                                push_head(
                                    findings,
                                    &entry.loaded,
                                    &out_ptr,
                                    "offer-output-data-class-exceeds-stream",
                                    "W38",
                                    format!(
                                        "offer `{}` in Stream `{}` declares outputDataClass `{out_dc}` higher than Stream dataClass `{}` (`SPEC.md` §4.3)",
                                        offer.service, s.name, s.data_class
                                    ),
                                );
                            } else if out_rank < s_rank
                                && !approved_declassifications.contains(&(
                                    s.name.as_str(),
                                    offer.service.as_str(),
                                    out_dc.as_str(),
                                ))
                            {
                                push_head(
                                    findings,
                                    &entry.loaded,
                                    &out_ptr,
                                    "offer-declassification-unapproved",
                                    "W38",
                                    format!(
                                        "offer `{}` in Stream `{}` lowers outputDataClass from `{}` to `{out_dc}` without a matching Class-3 entry in `installation.declassifications` (`SPEC.md` §4.3)",
                                        offer.service, s.name, s.data_class
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Reaches: no self-reach, alias length <= 63, alias unique, target offer exists with
        // matching port, and bidirectional data-class safety (A-08 / SPEC.md §4.3).
        let mut seen_reach_aliases = BTreeSet::new();
        for (idx, reach) in s.reaches.iter().enumerate() {
            let rp = join_index("/stream/reaches", idx);

            if reach.stream == s.name {
                push_head(
                    findings,
                    &entry.loaded,
                    &join_pointer(&rp, "stream"),
                    "reach-self-forbidden",
                    "W38",
                    format!("Stream `{}` may not reach itself (`SPEC.md` §4.3)", s.name),
                );
            }

            let alias = format!("{}-{}", reach.stream, reach.service);
            if alias.len() > MAX_DNS_LABEL_LEN {
                push_head(
                    findings,
                    &entry.loaded,
                    &rp,
                    "reach-alias-too-long",
                    "W38",
                    format!(
                        "replicated service alias `{alias}` ({} chars) exceeds Kubernetes 63-character limit (`SPEC.md` §4.3)",
                        alias.len()
                    ),
                );
            }
            if !seen_reach_aliases.insert(alias.clone()) {
                push_head(
                    findings,
                    &entry.loaded,
                    &rp,
                    "duplicate-reach-alias",
                    "W38",
                    format!(
                        "Stream `{}` has colliding replicated service alias `{alias}` across `reaches` (`SPEC.md` §4.3)",
                        s.name
                    ),
                );
            }

            if reach.stream == s.name {
                continue;
            }

            let Some(target_entry) = head_by_name.get(reach.stream.as_str()) else {
                push_head(
                    findings,
                    &entry.loaded,
                    &join_pointer(&rp, "stream"),
                    "reach-target-stream-missing",
                    "W38",
                    format!(
                        "Stream `{}` reaches unknown Stream `{}` (`W38`)",
                        s.name, reach.stream
                    ),
                );
                continue;
            };

            let ts = &target_entry.loaded.doc.stream;
            let Some(offer) = ts.offers.iter().find(|o| o.service == reach.service) else {
                push_head(
                    findings,
                    &entry.loaded,
                    &join_pointer(&rp, "service"),
                    "reach-target-service-missing",
                    "W38",
                    format!(
                        "Stream `{}` reaches service `{}` not offered by Stream `{}` (`W38`)",
                        s.name, reach.service, ts.name
                    ),
                );
                continue;
            };

            if offer.port != reach.port {
                push_head(
                    findings,
                    &entry.loaded,
                    &join_pointer(&rp, "port"),
                    "reach-target-port-mismatch",
                    "W38",
                    format!(
                        "Stream `{}` reaches `{}/{}` on port {}, but offer exposes port {} (`W38`)",
                        s.name, ts.name, reach.service, reach.port, offer.port
                    ),
                );
            }

            // Bidirectional data-class flow check (`A-08` / `SPEC.md` §4.3):
            // 1. reaching.dataClass <= offering.dataClass (requests never flow downward)
            // 2. effective offer.outputDataClass <= reaching.dataClass (responses never leak upward)
            if let (Some(r_rank), Some(o_rank)) = (
                stream_dc_rank,
                data_class_rank.get(ts.data_class.as_str()).copied(),
            ) {
                if r_rank > o_rank {
                    push_head(
                        findings,
                        &entry.loaded,
                        &rp,
                        "reach-request-data-class-violation",
                        "W38",
                        format!(
                            "Stream `{}` (dataClass `{}`) cannot reach lower-class Stream `{}` (dataClass `{}`) (`SPEC.md` §4.3)",
                            s.name, s.data_class, ts.name, ts.data_class
                        ),
                    );
                }

                let effective_out = offer
                    .output_data_class
                    .as_deref()
                    .unwrap_or(ts.data_class.as_str());
                if let Some(out_rank) = data_class_rank.get(effective_out).copied()
                    && out_rank > r_rank
                {
                    push_head(
                        findings,
                        &entry.loaded,
                        &rp,
                        "reach-response-data-class-violation",
                        "W38",
                        format!(
                            "Stream `{}` (dataClass `{}`) cannot receive effective outputDataClass `{effective_out}` from `{}/{}` without approved declassification to `<= {}` (`SPEC.md` §4.3)",
                            s.name, s.data_class, ts.name, offer.service, s.data_class
                        ),
                    );
                }
            }
        }
    }
}

fn check_installation_consistency_and_w31(
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;
    let dc_set: BTreeSet<&str> = inst.data_classes.iter().map(String::as_str).collect();

    if !dc_set.contains(inst.hosted_model_clearance.as_str()) {
        push_head(
            findings,
            head_inst,
            "/installation/hostedModelClearance",
            "unknown-hosted-model-clearance",
            "W10",
            format!(
                "hostedModelClearance `{}` must be one of `installation.dataClasses`",
                inst.hosted_model_clearance
            ),
        );
    }

    if !inst.runtimes.allowed.contains(&inst.runtimes.sandboxed) {
        push_head(
            findings,
            head_inst,
            "/installation/runtimes/sandboxed",
            "sandboxed-runtime-not-allowed",
            "schema",
            format!(
                "sandboxed runtime `{}` must be included in `installation.runtimes.allowed`",
                inst.runtimes.sandboxed
            ),
        );
    }

    let mut seen_declass_targets = BTreeSet::new();
    for (idx, decl) in inst.declassifications.iter().enumerate() {
        let dp = join_index("/installation/declassifications", idx);
        if !dc_set.contains(decl.output_data_class.as_str()) {
            push_head(
                findings,
                head_inst,
                &join_pointer(&dp, "outputDataClass"),
                "unknown-declassification-data-class",
                "W38",
                format!(
                    "declassification for `{}/{}` references undeclared dataClass `{}`",
                    decl.stream, decl.service, decl.output_data_class
                ),
            );
        }
        if !seen_declass_targets.insert((decl.stream.as_str(), decl.service.as_str())) {
            push_head(
                findings,
                head_inst,
                &dp,
                "duplicate-declassification",
                "W38",
                format!(
                    "duplicate declassification entry for `{}/{}`",
                    decl.stream, decl.service
                ),
            );
        }
    }

    // W31 / K2 / W20: when `installation.core` is present, verify SPIFFE IDs belong to this
    // installation's trustDomain, stay distinct, and never impersonate `/stream/...`.
    // When `installation.core` is omitted (standalone mode), fail closed if any Stream sets
    // `usesKernel: true`.
    if let Some(ref core) = inst.core {
        for (ptr, spiffe_id, label) in [
            (
                "/installation/core/kernelSpiffeId",
                core.kernel_spiffe_id.as_str(),
                "kernelSpiffeId",
            ),
            (
                "/installation/core/controllerSpiffeId",
                core.controller_spiffe_id.as_str(),
                "controllerSpiffeId",
            ),
        ] {
            if spiffe_trust_domain(spiffe_id) != Some(core.trust_domain.as_str()) {
                push_head(
                    findings,
                    head_inst,
                    ptr,
                    "spiffe-trust-domain-mismatch",
                    "W31",
                    format!(
                        "`{label}` trust domain does not match `installation.core.trustDomain` (`{}`) (`W31`)",
                        core.trust_domain
                    ),
                );
            }
            if spiffe_path(spiffe_id).is_some_and(|p| p == "/stream" || p.starts_with("/stream/")) {
                push_head(
                    findings,
                    head_inst,
                    ptr,
                    "spiffe-stream-prefix-forbidden",
                    "W31",
                    format!("`{label}` must not use the reserved `/stream/` SPIFFE path prefix"),
                );
            }
            if spiffe_path(spiffe_id).is_some_and(|p| p == "/adapter" || p.starts_with("/adapter/"))
            {
                push_head(
                    findings,
                    head_inst,
                    ptr,
                    "spiffe-adapter-prefix-forbidden",
                    "W31",
                    format!(
                        "`{label}` must not use the reserved `/adapter` or `/adapter/` SPIFFE path prefix (`SPEC.md` §8.5)"
                    ),
                );
            }
            if spiffe_path(spiffe_id)
                .is_some_and(|p| p == "/scheduler" || p.starts_with("/scheduler/"))
            {
                push_head(
                    findings,
                    head_inst,
                    ptr,
                    "spiffe-scheduler-prefix-forbidden",
                    "W31",
                    format!(
                        "`{label}` must not use the reserved `/scheduler` or `/scheduler/` SPIFFE path prefix (`SPEC.md` §8.6)"
                    ),
                );
            }
        }
        if let Some(ref internal_gw) = core.gateway.internal_gateway_name
            && internal_gw == &core.gateway.gateway_name
        {
            push_head(
                findings,
                head_inst,
                "/installation/core/gateway/internalGatewayName",
                "internal-gateway-name-collision",
                "W9",
                "`installation.core.gateway.internalGatewayName` must be distinct from `installation.core.gateway.gatewayName` (`SPEC.md` §8.7)",
            );
        }
        if core.kernel_spiffe_id == core.controller_spiffe_id {
            push_head(
                findings,
                head_inst,
                "/installation/core/controllerSpiffeId",
                "spiffe-identity-collision",
                "W31",
                "`controllerSpiffeId` must be distinct from `kernelSpiffeId` (`K2`)",
            );
        }

        // WS-INST-2 / SPEC.md §9: enforce exact canonical emitted units on `core.usageKinds` so
        // declarations can never disagree with `workspace-controller`'s integer metering units
        // (`nexus_v2` stores declared units verbatim without conversion), and require four distinct
        // usage kind names.
        let mut seen_usage_kind_names = BTreeSet::new();
        for (kind_key, spec, expected_unit) in [
            ("cpu", &core.usage_kinds.cpu, CANONICAL_CPU_USAGE_UNIT),
            (
                "memory",
                &core.usage_kinds.memory,
                CANONICAL_MEMORY_USAGE_UNIT,
            ),
            (
                "storage",
                &core.usage_kinds.storage,
                CANONICAL_STORAGE_USAGE_UNIT,
            ),
            (
                "ownNode",
                &core.usage_kinds.own_node,
                CANONICAL_OWN_NODE_USAGE_UNIT,
            ),
        ] {
            if spec.unit != expected_unit {
                let ptr = format!("/installation/core/usageKinds/{kind_key}/unit");
                push_head(
                    findings,
                    head_inst,
                    &ptr,
                    "usage-kind-unit-mismatch",
                    "W14",
                    format!(
                        "`installation.core.usageKinds.{kind_key}.unit` must equal canonical emitted unit `{expected_unit}`, got `{}` (`SPEC.md` §9)",
                        spec.unit
                    ),
                );
            }
            if !seen_usage_kind_names.insert(spec.name.as_str()) {
                let ptr = format!("/installation/core/usageKinds/{kind_key}/name");
                push_head(
                    findings,
                    head_inst,
                    &ptr,
                    "duplicate-usage-kind-name",
                    "W14",
                    format!(
                        "`installation.core.usageKinds.{kind_key}.name` (`{}`) must be distinct across `cpu`, `memory`, `storage`, and `ownNode` (`SPEC.md` §9)",
                        spec.name
                    ),
                );
            }
        }

        // Cross-field checks for optional `installation.core.hostServices[]` (`SPEC.md` §§4.2, 5.2, 5.7, D19, W9, U9).
        let mut forbidden_host_ns: BTreeSet<&str> = BTreeSet::new();
        forbidden_host_ns.insert("default");
        forbidden_host_ns.insert(inst.controller.namespace.as_str());
        forbidden_host_ns.insert(inst.delivery.namespace.as_str());
        forbidden_host_ns.insert(inst.entry.data_plane_namespace.as_str());
        if let Some((ns, _)) = inst.entry.gateway.split_once('/') {
            forbidden_host_ns.insert(ns);
        }
        forbidden_host_ns.insert(inst.host.dns.namespace.as_str());
        if let IdentityTarget::InCluster { ref service, .. } = inst.identity.target
            && let Some((ns, _)) = service.split_once('/')
        {
            forbidden_host_ns.insert(ns);
        }
        for svc_ref in [
            core.kernel.service.as_str(),
            core.gateway.service.as_str(),
            core.telemetry.service.as_str(),
            core.spiffe_trust_bundle_config_map.as_str(),
        ] {
            if let Some((ns, _)) = svc_ref.split_once('/') {
                forbidden_host_ns.insert(ns);
            }
        }
        if let Some(cgw) = core
            .adapters
            .as_ref()
            .and_then(|a| a.credential_gateway.as_ref())
            && let Some((ns, _)) = cgw.service.split_once('/')
        {
            forbidden_host_ns.insert(ns);
        }

        let head_streams_by_name: BTreeMap<&str, &crate::declarations::StreamSpec> = head
            .streams
            .iter()
            .map(|e| (e.loaded.doc.stream.name.as_str(), &e.loaded.doc.stream))
            .collect();

        for (idx, hs) in core.host_services.iter().enumerate() {
            let hs_ptr = join_index("/installation/core/hostServices", idx);
            if let Some((svc_ns, _)) = hs.service.split_once('/')
                && (is_reserved_host_service_namespace(svc_ns)
                    || forbidden_host_ns.contains(svc_ns))
            {
                push_head(
                    findings,
                    head_inst,
                    &join_pointer(&hs_ptr, "service"),
                    "host-service-reserved-namespace",
                    "W9",
                    format!(
                        "`installation.core.hostServices[{idx}].service` (`{}`) targets reserved or installation-protected host namespace `{svc_ns}` (`SPEC.md` §5.2, `W9`)",
                        hs.service
                    ),
                );
            }
            if let Some(ref aud) = hs.audience {
                let aud_ptr = join_pointer(&hs_ptr, "audience");
                if aud == &inst.controller.identity_client_id {
                    push_head(
                        findings,
                        head_inst,
                        &aud_ptr,
                        "host-service-audience-collision",
                        "D19",
                        format!(
                            "`installation.core.hostServices[{idx}].audience` (`{aud}`) must be distinct from `installation.controller.identityClientId` (`D19`)"
                        ),
                    );
                }
                if inst
                    .connect
                    .as_ref()
                    .is_some_and(|connect| connect.client_id == *aud)
                {
                    push_head(
                        findings,
                        head_inst,
                        &aud_ptr,
                        "host-service-audience-collision",
                        "D19",
                        format!(
                            "`installation.core.hostServices[{idx}].audience` (`{aud}`) must be distinct from `installation.connect.clientId` (`D19`)"
                        ),
                    );
                }
                let eff_workload_sub = inst
                    .identity
                    .workload_subject
                    .as_deref()
                    .unwrap_or(crate::quantities::DEFAULT_WORKLOAD_SUBJECT);
                let eff_ke_sub = inst
                    .identity
                    .kernel_exchange_subject
                    .as_deref()
                    .unwrap_or(crate::quantities::DEFAULT_KERNEL_EXCHANGE_SUBJECT);
                let eff_mcp_sub = inst
                    .identity
                    .mcp_exchange_subject
                    .as_deref()
                    .unwrap_or(crate::quantities::DEFAULT_MCP_EXCHANGE_SUBJECT);
                let eff_hs_ns = hs.workload_namespace.as_deref().unwrap_or_else(|| {
                    eff_ke_sub
                        .strip_prefix("system:serviceaccount:")
                        .and_then(|rest| rest.split_once(':'))
                        .map_or("default", |(ns, _)| ns)
                });
                let derived_hs_sub = format!(
                    "system:serviceaccount:{eff_hs_ns}:host-exchange-{}",
                    hs.alias
                );
                if derived_hs_sub == eff_workload_sub
                    || derived_hs_sub == eff_ke_sub
                    || derived_hs_sub == eff_mcp_sub
                {
                    push_head(
                        findings,
                        head_inst,
                        &join_pointer(&hs_ptr, "alias"),
                        "host-service-subject-collision",
                        "D19",
                        format!(
                            "derived host-service exchange subject `{derived_hs_sub}` for `installation.core.hostServices[{idx}]` collides with an existing Stream ServiceAccount subject (`D19`)"
                        ),
                    );
                }
            }
            if let Some(ref listed_streams) = hs.streams {
                let streams_ptr = join_pointer(&hs_ptr, "streams");
                for (sidx, target_stream) in listed_streams.iter().enumerate() {
                    let sptr = join_index(&streams_ptr, sidx);
                    match head_streams_by_name.get(target_stream.as_str()) {
                        None => push_head(
                            findings,
                            head_inst,
                            &sptr,
                            "host-service-unknown-stream",
                            "W9",
                            format!(
                                "`installation.core.hostServices[{idx}].streams[{sidx}]` (`{target_stream}`) must name a declared head Stream (no standing grants for undeclared or tombstoned Streams)"
                            ),
                        ),
                        Some(stream) if !stream.uses_kernel || stream.push_broker.is_some() => {
                            push_head(
                                findings,
                                head_inst,
                                &sptr,
                                "host-service-stream-ineligible",
                                "W9",
                                format!(
                                    "`installation.core.hostServices[{idx}].streams[{sidx}]` (`{target_stream}`) must name a Stream with `usesKernel: true` and no `pushBroker`"
                                ),
                            );
                        }
                        Some(_) => {}
                    }
                }
            }
            for entry in &head.streams {
                let stream = &entry.loaded.doc.stream;
                if stream.uses_kernel
                    && stream.push_broker.is_none()
                    && hs.applies_to_stream(stream.name.as_str())
                {
                    for (ridx, reach) in stream.reaches.iter().enumerate() {
                        let reach_alias = format!("{}-{}", reach.stream, reach.service);
                        if reach_alias == hs.alias {
                            let rptr = join_index("/stream/reaches", ridx);
                            push_head(
                                findings,
                                &entry.loaded,
                                &rptr,
                                "host-service-alias-reach-collision",
                                "U9",
                                format!(
                                    "Stream `{}` reach `{reach_alias}` collides with `installation.core.hostServices[{idx}].alias` (`{}`) in virtual namespace `workspace` (`U9`)",
                                    stream.name, hs.alias
                                ),
                            );
                        }
                    }
                }
            }
        }
    } else {
        for entry in &head.streams {
            if entry.loaded.doc.stream.uses_kernel {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/usesKernel",
                    "uses-kernel-requires-core",
                    "W20",
                    format!(
                        "Stream `{}` declares `usesKernel: true`, which requires `installation.core` to be configured (`SPEC.md` §4.2, `W20`)",
                        entry.loaded.doc.stream.name
                    ),
                );
            }
        }
    }

    // W31 / SPEC.md §§4.2, 7.4: all ring charts and images must come from `installation.registry.url`
    // (matching both authority `host[:port]` and any configured registry path prefix).
    if let Some(reg_auth) = url_authority(&inst.registry.url) {
        let reg_prefix = url_path_prefix(&inst.registry.url);
        for (&ring_id, pin) in &inst.rings {
            for (field, chart_ref) in [
                ("vclusterChart", pin.vcluster_chart.as_str()),
                ("boundaryChart", pin.boundary_chart.as_str()),
            ] {
                let auth_ok = oci_chart_authority(chart_ref) == Some(reg_auth);
                let path_ok = oci_chart_repo_path(chart_ref)
                    .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
                if !(auth_ok && path_ok) {
                    let ptr = format!("/installation/rings/{ring_id}/{field}");
                    push_head(
                        findings,
                        head_inst,
                        &ptr,
                        "ring-registry-host-mismatch",
                        "W31",
                        format!(
                            "ring `{ring_id}` `{field}` must be mirrored under `installation.registry.url` (`{}`) (`W31`)",
                            inst.registry.url
                        ),
                    );
                }
            }
            for (field, img_ref) in [
                ("vcluster", Some(pin.images.vcluster.as_str())),
                ("kubernetes", Some(pin.images.kubernetes.as_str())),
                ("coredns", Some(pin.images.coredns.as_str())),
                ("rewriteHosts", pin.images.rewrite_hosts.as_deref()),
                ("snapshot", pin.images.snapshot.as_deref()),
            ]
            .into_iter()
            .filter_map(|(field, img_ref)| img_ref.map(|r| (field, r)))
            {
                let auth_ok = pinned_image_authority(img_ref) == Some(reg_auth);
                let path_ok = pinned_image_repo_path(img_ref)
                    .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
                if !(auth_ok && path_ok) {
                    let ptr = format!("/installation/rings/{ring_id}/images/{field}");
                    push_head(
                        findings,
                        head_inst,
                        &ptr,
                        "ring-registry-host-mismatch",
                        "W31",
                        format!(
                            "ring `{ring_id}` image `{field}` must be mirrored under `installation.registry.url` (`{}`) (`W31`)",
                            inst.registry.url
                        ),
                    );
                }
            }
        }
    }

    // W11 / D22: when installation.core is present, agentgateway's Envoy rls.proto limitOverride
    // uses uint32 requestsPerUnit (ceiling 4_294_967_295). Reject larger caps at PR check time so
    // check never admits a declaration that charts/boundary/templates/gateway.yaml refuses.
    if inst.core.is_some() {
        let max_u32 = u64::from(u32::MAX);
        if inst.model_tokens_per_day > max_u32 {
            push_head(
                findings,
                head_inst,
                "/installation/modelTokensPerDay",
                "gateway-token-cap-exceeds-u32",
                "W11",
                format!(
                    "`installation.modelTokensPerDay` ({}) exceeds agentgateway uint32 limitOverride ceiling ({max_u32})",
                    inst.model_tokens_per_day
                ),
            );
        }
        for entry in &head.streams {
            let stream = &entry.loaded.doc.stream;
            if stream.model_tokens_per_day > max_u32 {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/modelTokensPerDay",
                    "gateway-token-cap-exceeds-u32",
                    "W11",
                    format!(
                        "stream `{}` `modelTokensPerDay` ({}) exceeds agentgateway uint32 limitOverride ceiling ({max_u32})",
                        stream.name, stream.model_tokens_per_day
                    ),
                );
            }
        }
    }

    // W31: forbid URL path traversal (`..` / `.`) and targeting Stream virtual-cluster services.
    let inst_urls: Vec<(String, &str, bool)> = {
        let mut list = vec![
            (
                "/installation/identity/issuer".to_owned(),
                inst.identity.issuer.as_str(),
                true,
            ),
            (
                "/installation/identity/adminUrl".to_owned(),
                inst.identity.admin_url.as_str(),
                true,
            ),
            (
                "/installation/identity/tokenProxyPath".to_owned(),
                inst.identity.token_proxy_path.as_str(),
                false,
            ),
            (
                "/installation/git/declarationRepo".to_owned(),
                inst.git.declaration_repo.as_str(),
                true,
            ),
            (
                "/installation/git/apiUrl".to_owned(),
                inst.git.api_url.as_str(),
                true,
            ),
            (
                "/installation/registry/url".to_owned(),
                inst.registry.url.as_str(),
                true,
            ),
        ];
        if let Some(ref core) = inst.core {
            list.push((
                "/installation/core/metricsQuery".to_owned(),
                core.metrics_query.as_str(),
                true,
            ));
            if let Some(ref token_path) = core.gateway.identity_token_path {
                list.push((
                    "/installation/core/gateway/identityTokenPath".to_owned(),
                    token_path.as_str(),
                    false,
                ));
            }
            if let Some(ref collector) = core.gateway.internal_access_log_collector {
                list.push((
                    "/installation/core/gateway/internalAccessLogCollector".to_owned(),
                    collector.as_str(),
                    true,
                ));
            }
        }
        for (idx, src) in inst.delivery.catalog_sources.iter().enumerate() {
            list.push((
                join_index("/installation/delivery/catalogSources", idx),
                src.as_str(),
                true,
            ));
        }
        if let Some(ref connect) = inst.connect {
            if let Some(ref tpl) = connect.identity_group_url_template {
                list.push((
                    "/installation/connect/identityGroupUrlTemplate".to_owned(),
                    tpl.as_str(),
                    true,
                ));
            }
            for (idx, comp) in connect.components.iter().enumerate() {
                let comp_ptr = join_index("/installation/connect/components", idx);
                list.push((join_pointer(&comp_ptr, "url"), comp.url.as_str(), true));
            }
        }
        list
    };

    // WS-UX-1 / SPEC.md §5.8: cross-field validation for optional `installation.connect`.
    if let Some(ref connect) = inst.connect {
        if connect.client_id == inst.controller.identity_client_id {
            push_head(
                findings,
                head_inst,
                "/installation/connect/clientId",
                "connect-client-id-collision",
                "W15",
                "`installation.connect.clientId` must be distinct from `installation.controller.identityClientId` (`SPEC.md` §5.8)",
            );
        }
        if let Some(ref core) = inst.core
            && connect.client_id == core.kernel_audience
        {
            push_head(
                findings,
                head_inst,
                "/installation/connect/clientId",
                "connect-client-id-collision",
                "W15",
                "`installation.connect.clientId` must be distinct from `installation.core.kernelAudience` (`D19`, `SPEC.md` §5.8)",
            );
        }
        if let Some(ref tombs) = head.tombstones {
            for tomb_name in &tombs.doc.tombstones {
                let workload_id = format!("stream-{tomb_name}");
                let login_id = format!("stream-{tomb_name}-login");
                let kernel_id = format!("stream-{tomb_name}-kernel");
                let apps_id = format!("stream-{tomb_name}-apps");
                let mcp_id = format!("stream-{tomb_name}-mcp");
                let mcp_managed_id = format!("stream-{tomb_name}-mcp-managed");
                let mcp_kernel_id = format!("stream-{tomb_name}-mcp-kernel");
                let mcp_cloud_prefix = format!("stream-{tomb_name}-mcp-cloud-");
                let host_service_prefix = format!("stream-{tomb_name}-host-");
                if connect.client_id == workload_id
                    || connect.client_id == login_id
                    || connect.client_id == kernel_id
                    || connect.client_id == apps_id
                    || connect.client_id == mcp_id
                    || connect.client_id == mcp_managed_id
                    || connect.client_id == mcp_kernel_id
                    || connect
                        .client_id
                        .strip_prefix(&mcp_cloud_prefix)
                        .is_some_and(crate::quantities::is_mcp_vendor_name)
                    || connect
                        .client_id
                        .strip_prefix(&host_service_prefix)
                        .is_some_and(crate::quantities::is_host_service_alias)
                {
                    push_head(
                        findings,
                        head_inst,
                        "/installation/connect/clientId",
                        "connect-client-id-collision",
                        "W15",
                        format!(
                            "`installation.connect.clientId` (`{}`) collides with tombstoned Stream `{tomb_name}` client ID (`SPEC.md` §5.8)",
                            connect.client_id
                        ),
                    );
                }
            }
        }
        let suffix = format!(".{}", inst.entry.domain);
        let connect_label: Option<&str> = match connect.hostname.as_deref() {
            Some(host) => match host.strip_suffix(&suffix) {
                Some(label)
                    if !label.is_empty()
                        && !label.contains('.')
                        && crate::quantities::is_dns_label(label) =>
                {
                    Some(label)
                }
                _ => {
                    push_head(
                        findings,
                        head_inst,
                        "/installation/connect/hostname",
                        "connect-hostname-outside-entry-domain",
                        "W31",
                        format!(
                            "`installation.connect.hostname` (`{host}`) must be `<label>.{}` with a single RFC 1123 DNS label (`SPEC.md` §5.8)",
                            inst.entry.domain
                        ),
                    );
                    None
                }
            },
            None => Some("connect"),
        };
        if let Some(label) = connect_label {
            for entry in &head.streams {
                if entry.loaded.doc.stream.name == label {
                    push_head(
                        findings,
                        &entry.loaded,
                        "/stream/name",
                        "connect-hostname-stream-collision",
                        "W31",
                        format!(
                            "Stream name `{label}` collides with connect hostname `{label}.{}` (`SPEC.md` §5.8)",
                            inst.entry.domain
                        ),
                    );
                }
            }
        }
        if let Some(ref rights_file) = connect.rights_file {
            if inst.core.is_none() {
                push_head(
                    findings,
                    head_inst,
                    "/installation/connect/rightsFile",
                    "connect-rights-file-requires-core",
                    "W20",
                    "`installation.connect.rightsFile` referencing `enterprise/` requires `installation.core` (standalone installations link directly to `streams/<stream>.yaml`, `SPEC.md` §§4.1, 5.8)",
                );
            } else {
                match head.enterprise.as_ref() {
                    Some(ent) if ent.path != *rights_file => {
                        push_head(
                            findings,
                            head_inst,
                            "/installation/connect/rightsFile",
                            "connect-rights-file-mismatch",
                            "W38",
                            format!(
                                "`installation.connect.rightsFile` (`{rights_file}`) does not match declared enterprise file `{}` (`SPEC.md` §5.8)",
                                ent.path
                            ),
                        );
                    }
                    None => {
                        push_head(
                            findings,
                            head_inst,
                            "/installation/connect/rightsFile",
                            "connect-rights-file-missing",
                            "W38",
                            format!(
                                "`installation.connect.rightsFile` (`{rights_file}`) references an enterprise file that is not present in the declaration repository (`SPEC.md` §5.8)"
                            ),
                        );
                    }
                    Some(_) => {}
                }
            }
        }
        let mut seen_component_ids: BTreeSet<&str> = BTreeSet::new();
        for (idx, comp) in connect.components.iter().enumerate() {
            let comp_ptr = join_index("/installation/connect/components", idx);
            if !seen_component_ids.insert(comp.id.as_str()) {
                push_head(
                    findings,
                    head_inst,
                    &join_pointer(&comp_ptr, "id"),
                    "connect-component-duplicate-id",
                    "W31",
                    format!(
                        "`installation.connect.components[{idx}].id` (`{}`) duplicates an earlier component (`SPEC.md` §5.8)",
                        comp.id
                    ),
                );
            }
            if let Some(host) = url_host(&comp.url) {
                let url_ptr = join_pointer(&comp_ptr, "url");
                if host.ends_with(".localhost") {
                    push_head(
                        findings,
                        head_inst,
                        &url_ptr,
                        "connect-component-url-invalid",
                        "W31",
                        format!(
                            "`{url_ptr}` must not target a `.localhost` hostname (`SPEC.md` §5.8)"
                        ),
                    );
                } else if !is_ipv4_literal_host(host) && is_numeric_ipv4_host(host) {
                    push_head(
                        findings,
                        head_inst,
                        &url_ptr,
                        "ip-literal-url-forbidden",
                        "W31",
                        format!(
                            "`{url_ptr}` must use a DNS hostname rather than a numeric IPv4 alias (`W31`)"
                        ),
                    );
                }
            }
        }
    }

    for (ptr, raw_url, check_host) in inst_urls {
        if url_has_path_traversal(raw_url) {
            push_head(
                findings,
                head_inst,
                &ptr,
                "url-path-traversal",
                "W31",
                format!("`{ptr}` must not contain `.` or `..` path traversal segments (`W31`)"),
            );
        }
        if check_host && targets_stream_cluster_service(raw_url) {
            push_head(
                findings,
                head_inst,
                &ptr,
                "cross-stream-url-forbidden",
                "W31",
                format!(
                    "`{ptr}` must not target a Stream namespace service (`*.stream-*`) (`W31`)"
                ),
            );
        }
        if check_host && url_host(raw_url).is_some_and(is_ipv4_literal_host) {
            push_head(
                findings,
                head_inst,
                &ptr,
                "ip-literal-url-forbidden",
                "W31",
                format!("`{ptr}` must use a DNS hostname rather than a raw IPv4 literal (`W31`)"),
            );
        }
    }

    for entry in &head.streams {
        if let Some(del) = &entry.loaded.doc.stream.delivery {
            if url_has_path_traversal(&del.repo) {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/delivery/repo",
                    "url-path-traversal",
                    "W31",
                    "`/stream/delivery/repo` must not contain `.` or `..` path traversal segments (`W31`)",
                );
            }
            if targets_stream_cluster_service(&del.repo) {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/delivery/repo",
                    "cross-stream-url-forbidden",
                    "W31",
                    "`/stream/delivery/repo` must not target a Stream namespace service (`*.stream-*`) (`W31`)",
                );
            }
            if url_host(&del.repo).is_some_and(is_ipv4_literal_host) {
                push_head(
                    findings,
                    &entry.loaded,
                    "/stream/delivery/repo",
                    "ip-literal-url-forbidden",
                    "W31",
                    "`/stream/delivery/repo` must use a DNS hostname rather than a raw IPv4 literal (`W31`)",
                );
            }
        }
    }

    // W31 / W1: installation system namespaces must never collide with the reserved `stream-*`
    // Stream namespace range (`SPEC.md` §4.4).
    let mut system_namespaces: Vec<(&str, &str)> = vec![
        (
            "/installation/delivery/namespace",
            inst.delivery.namespace.as_str(),
        ),
        (
            "/installation/controller/namespace",
            inst.controller.namespace.as_str(),
        ),
        (
            "/installation/entry/dataPlaneNamespace",
            inst.entry.data_plane_namespace.as_str(),
        ),
        (
            "/installation/entry/gateway",
            namespace_prefix(&inst.entry.gateway),
        ),
        (
            "/installation/host/dns/namespace",
            inst.host.dns.namespace.as_str(),
        ),
    ];
    if let Some(ref core) = inst.core {
        system_namespaces.push((
            "/installation/core/kernel/service",
            namespace_prefix(&core.kernel.service),
        ));
        system_namespaces.push((
            "/installation/core/gateway/service",
            namespace_prefix(&core.gateway.service),
        ));
        system_namespaces.push((
            "/installation/core/telemetry/service",
            namespace_prefix(&core.telemetry.service),
        ));
        system_namespaces.push((
            "/installation/core/spiffeTrustBundleConfigMap",
            namespace_prefix(&core.spiffe_trust_bundle_config_map),
        ));
        if let Some(ref adapters) = core.adapters
            && let Some(ref cgw) = adapters.credential_gateway
        {
            system_namespaces.push((
                "/installation/core/adapters/credentialGateway/service",
                namespace_prefix(&cgw.service),
            ));
        }
    }
    if let IdentityTarget::InCluster { service, .. } = &inst.identity.target {
        system_namespaces.push(("/installation/identity/service", namespace_prefix(service)));
    }
    if let Some(ref b) = inst.budgets {
        system_namespaces.push((
            "/installation/budgets/spendConfigMap/namespace",
            b.effective_spend_cm_namespace(),
        ));
    }
    for (ptr, ns) in system_namespaces {
        if ns.starts_with(STREAM_NAMESPACE_PREFIX) {
            push_head(
                findings,
                head_inst,
                ptr,
                "reserved-stream-namespace-collision",
                "W31",
                format!(
                    "installation namespace `{ns}` at `{ptr}` collides with the reserved `{STREAM_NAMESPACE_PREFIX}*` Stream namespace prefix (`W31`)"
                ),
            );
        }
        if ns.starts_with(ADAPTER_NAMESPACE_PREFIX) {
            push_head(
                findings,
                head_inst,
                ptr,
                "reserved-adapter-namespace-collision",
                "W31",
                format!(
                    "installation namespace `{ns}` at `{ptr}` collides with the reserved `{ADAPTER_NAMESPACE_PREFIX}*` binding-adapter namespace prefix (`SPEC.md` §8.5)"
                ),
            );
        }
        if ns.starts_with(SCHEDULER_NAMESPACE_PREFIX) {
            push_head(
                findings,
                head_inst,
                ptr,
                "reserved-scheduler-namespace-collision",
                "W31",
                format!(
                    "installation namespace `{ns}` at `{ptr}` collides with the reserved `{SCHEDULER_NAMESPACE_PREFIX}*` scheduler namespace prefix (`SPEC.md` §8.6)"
                ),
            );
        }
    }
}

/// Validates optional `installation.core.schedulers[]` and `installation.core.schedulerRuntime`
/// cross-file parity (`SPEC.md` §8.6).
fn check_core_schedulers(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    let head_core = head
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref());

    // Refuse `schedulers/` directory when `installation.core` or `installation.core.schedulers[]`
    // is absent/empty (`SPEC.md` §8.6).
    for (set, side) in [(base, TreeSide::Base), (head, TreeSide::Head)] {
        if set.has_schedulers_entries {
            let core = set
                .installation
                .as_ref()
                .and_then(|i| i.doc.installation.core.as_ref());
            if core.is_none() {
                findings.push(ValidationFinding::new(
                    "schedulers-slot-requires-core",
                    side,
                    "schedulers",
                    1,
                    1,
                    "W6",
                    "`schedulers/` is forbidden when `installation.core` is absent (standalone mode) or invalid (`SPEC.md` §8.6)",
                ));
            } else if core.is_some_and(|c| c.schedulers.is_empty()) {
                findings.push(ValidationFinding::new(
                    "schedulers-slot-requires-core-schedulers",
                    side,
                    "schedulers",
                    1,
                    1,
                    "W6",
                    "`schedulers/` is forbidden when `installation.core.schedulers[]` is absent or empty (`SPEC.md` §8.6)",
                ));
            }
        }
    }

    // Removing a declared scheduler requires transitioning it from `active` to `disabled` in
    // an earlier merge before deleting its entry from `installation.core.schedulers[]` or deleting
    // `schedulers/<name>/scheduler.yaml`.
    if !base.is_empty_bootstrap()
        && let Some(base_inst) = base.installation.as_ref()
        && let Some(base_core) = base_inst.doc.installation.core.as_ref()
    {
        let head_sched_names: BTreeSet<&str> = head_core
            .map(|c| c.schedulers.iter().map(|s| s.name.as_str()).collect())
            .unwrap_or_default();
        for base_sched in &base_core.schedulers {
            if base_sched.lifecycle == crate::scheduler::SchedulerLifecycle::Active
                && !head_sched_names.contains(base_sched.name.as_str())
            {
                let (line, col) = head
                    .installation
                    .as_ref()
                    .map_or((1, 1), |i| i.spans.value_span("/installation/core"));
                findings.push(ValidationFinding::new(
                    "active-scheduler-removal-requires-disabled",
                    TreeSide::Head,
                    "installation.yaml",
                    line,
                    col,
                    "W38",
                    format!(
                        "active scheduler `{}` cannot be removed directly; transition its lifecycle to `disabled` in an earlier merge first (`SPEC.md` §8.6)",
                        base_sched.name
                    ),
                ));
            }
        }
        // Retaining `installation.core.schedulerRuntime` while removing the last disabled
        // scheduler keeps `AppProject/workspace-host` (`scheduler-*` destination + `schedulerChart`
        // sourceRepo), `PriorityClass/workspace-scheduler`, `ApplicationSet/workspace-schedulers`,
        // and all 3 scheduler VAPs alive so Argo CD can prune `Application/scheduler-<last>`
        // cleanly without orphaning resources or dropping admission guards. Require removing
        // `schedulerRuntime` only AFTER `base.core.schedulers` is already empty (2-step retire).
        if !base_core.schedulers.is_empty()
            && head_core.is_none_or(|c| c.scheduler_runtime.is_none())
        {
            let (line, col) = head
                .installation
                .as_ref()
                .map_or((1, 1), |i| i.spans.value_span("/installation/core"));
            findings.push(ValidationFinding::new(
                "scheduler-runtime-removal-requires-empty-schedulers",
                TreeSide::Head,
                "installation.yaml",
                line,
                col,
                "W38",
                "`installation.core.schedulerRuntime` cannot be removed while `base` still declares `installation.core.schedulers[]`; remove all disabled schedulers (`schedulers: []`) in an earlier merge first so Argo CD prunes scheduler resources under active AppProject and admission guards (`SPEC.md` §8.6)".to_owned(),
            ));
        }
    }

    let Some(head_inst) = head.installation.as_ref() else {
        return;
    };
    let inst = &head_inst.doc.installation;
    let Some(ref core) = inst.core else {
        return;
    };

    if let Some(ref rt) = core.scheduler_runtime {
        if let Some(reg_auth) = url_authority(&inst.registry.url) {
            let reg_prefix = url_path_prefix(&inst.registry.url);
            let chart_ok = oci_chart_authority(&rt.scheduler_chart) == Some(reg_auth)
                && oci_chart_repo_path(&rt.scheduler_chart)
                    .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
            if !chart_ok {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/schedulerRuntime/schedulerChart",
                    "scheduler-registry-host-mismatch",
                    "W31",
                    format!(
                        "`installation.core.schedulerRuntime.schedulerChart` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.6)",
                        inst.registry.url
                    ),
                );
            }
            let helper_ok = pinned_image_authority(&rt.spiffe_helper_image) == Some(reg_auth)
                && pinned_image_repo_path(&rt.spiffe_helper_image)
                    .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
            if !helper_ok {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/schedulerRuntime/spiffeHelperImage",
                    "scheduler-registry-host-mismatch",
                    "W31",
                    format!(
                        "`installation.core.schedulerRuntime.spiffeHelperImage` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.6)",
                        inst.registry.url
                    ),
                );
            }
        }
        if selectors_overlap_subset_or_superset(&rt.node_selector, &inst.pools.shared.node_selector)
        {
            push_head(
                findings,
                head_inst,
                "/installation/core/schedulerRuntime/nodeSelector",
                "scheduler-node-selector-not-disjoint",
                "W6",
                "`installation.core.schedulerRuntime.nodeSelector` must be disjoint from `installation.pools.shared.nodeSelector` (neither equal, subset, nor superset; `SPEC.md` §8.6)".to_owned(),
            );
        }
        if selectors_overlap_subset_or_superset(
            &rt.node_selector,
            &inst.pools.control_plane.node_selector,
        ) {
            push_head(
                findings,
                head_inst,
                "/installation/core/schedulerRuntime/nodeSelector",
                "scheduler-node-selector-not-disjoint",
                "W6",
                "`installation.core.schedulerRuntime.nodeSelector` must be disjoint from `installation.pools.controlPlane.nodeSelector` (neither equal, subset, nor superset; `SPEC.md` §8.6)".to_owned(),
            );
        }
        let pool_label_key = format!("{}/pool", inst.label_prefix);
        if let Some(sched_pool_val) = rt.node_selector.get(&pool_label_key) {
            if inst.pools.shared.node_selector.get(&pool_label_key) == Some(sched_pool_val)
                || inst.pools.control_plane.node_selector.get(&pool_label_key)
                    == Some(sched_pool_val)
            {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/schedulerRuntime/nodeSelector",
                    "scheduler-node-selector-not-disjoint",
                    "W6",
                    format!(
                        "`installation.core.schedulerRuntime.nodeSelector[\"{pool_label_key}\"]` must not equal `pools.shared` or `pools.controlPlane` pool value (`SPEC.md` §8.6)"
                    ),
                );
            }
            if let Some(tombs) = head.tombstones.as_ref()
                && tombs.doc.tombstones.iter().any(|t| t == sched_pool_val)
            {
                push_head(
                    findings,
                    head_inst,
                    "/installation/core/schedulerRuntime/nodeSelector",
                    "scheduler-node-selector-not-disjoint",
                    "W6",
                    format!(
                        "`installation.core.schedulerRuntime.nodeSelector[\"{pool_label_key}\"]` (`{sched_pool_val}`) collides with a tombstoned Stream name (`SPEC.md` §8.6)"
                    ),
                );
            }
            for se in &head.streams {
                if se.loaded.doc.stream.name == *sched_pool_val {
                    push_head(
                        findings,
                        head_inst,
                        "/installation/core/schedulerRuntime/nodeSelector",
                        "scheduler-node-selector-not-disjoint",
                        "W6",
                        format!(
                            "`installation.core.schedulerRuntime.nodeSelector[\"{pool_label_key}\"]` (`{sched_pool_val}`) collides with declared Stream `{}` (`SPEC.md` §8.6)",
                            se.loaded.doc.stream.name
                        ),
                    );
                }
            }
        }
    }

    if core.schedulers.is_empty() {
        return;
    }

    if core.scheduler_runtime.is_none() {
        push_head(
            findings,
            head_inst,
            "/installation/core/schedulers",
            "scheduler-runtime-required",
            "W38",
            "`installation.core.schedulerRuntime` is required when `installation.core.schedulers[]` is non-empty (`SPEC.md` §8.6)".to_owned(),
        );
    }

    // Unconditionally enforce adapter parity even when `installation.core.adapters` is omitted
    // (empty declared map -> fail closed on every target adapter).
    let adapter_map: BTreeMap<&str, u16> = core
        .adapters
        .as_ref()
        .map(|ads| {
            ads.declared
                .iter()
                .map(|d| (d.name.as_str(), d.port))
                .collect()
        })
        .unwrap_or_default();
    let enterprise_caps: Option<&BTreeMap<String, String>> =
        head.enterprise.as_ref().map(|e| &e.doc.capabilities);

    let mut seen_names = BTreeSet::new();
    for (idx, sched) in core.schedulers.iter().enumerate() {
        let sp = join_index("/installation/core/schedulers", idx);
        if !seen_names.insert(sched.name.as_str()) {
            push_head(
                findings,
                head_inst,
                &join_pointer(&sp, "name"),
                "duplicate-scheduler-name",
                "W38",
                format!(
                    "duplicate scheduler `{}` in `installation.core.schedulers[]` (`SPEC.md` §8.6)",
                    sched.name
                ),
            );
        }
        for (a_idx, target) in sched.adapters.iter().enumerate() {
            let ap = join_index(&join_pointer(&sp, "adapters"), a_idx);
            match adapter_map.get(target.name.as_str()) {
                None => push_head(
                    findings,
                    head_inst,
                    &join_pointer(&ap, "name"),
                    "scheduler-unknown-adapter",
                    "W38",
                    format!(
                        "scheduler `{}` targets undeclared binding adapter `{}` not in `installation.core.adapters.declared` (`SPEC.md` §8.6)",
                        sched.name, target.name
                    ),
                ),
                Some(&declared_port) if declared_port != target.port => push_head(
                    findings,
                    head_inst,
                    &join_pointer(&ap, "port"),
                    "scheduler-adapter-port-mismatch",
                    "W38",
                    format!(
                        "scheduler `{}` targets adapter `{}` on port {}, but `installation.core.adapters.declared` declares port {} (`SPEC.md` §8.6)",
                        sched.name, target.name, target.port, declared_port
                    ),
                ),
                Some(_) => {}
            }
        }
        if let Some(caps) = enterprise_caps {
            for (c_idx, cap) in sched.start_capabilities.iter().enumerate() {
                if !caps.contains_key(cap.as_str()) {
                    let cp = join_index(&join_pointer(&sp, "startCapabilities"), c_idx);
                    push_head(
                        findings,
                        head_inst,
                        &cp,
                        "scheduler-unknown-capability",
                        "W38",
                        format!(
                            "scheduler `{}` startCapability `{cap}` is not declared in `enterprise.capabilities` (`SPEC.md` §8.6)",
                            sched.name
                        ),
                    );
                }
            }
            for (c_idx, cap) in sched.project_capabilities.iter().enumerate() {
                if !caps.contains_key(cap.as_str()) {
                    let cp = join_index(&join_pointer(&sp, "projectCapabilities"), c_idx);
                    push_head(
                        findings,
                        head_inst,
                        &cp,
                        "scheduler-unknown-capability",
                        "W38",
                        format!(
                            "scheduler `{}` projectCapability `{cap}` is not declared in `enterprise.capabilities` (`SPEC.md` §8.6)",
                            sched.name
                        ),
                    );
                }
            }
        }
        if let Some(ref kgen_doc) = head.kernel_generated
            && let Some(ref view_ots) = sched.view_object_types
        {
            for (v_idx, ot) in view_ots.iter().enumerate() {
                if !kgen_doc.doc.object_view_types.contains(ot.as_str()) {
                    let vp = join_index(&join_pointer(&sp, "viewObjectTypes"), v_idx);
                    push_head(
                        findings,
                        head_inst,
                        &vp,
                        "scheduler-unknown-view-object-type",
                        "W38",
                        format!(
                            "scheduler `{}` viewObjectType `{ot}` is not declared by any `over: \"object\"` view in `declarations.views[]` (`SPEC.md` §8.6)",
                            sched.name
                        ),
                    );
                }
            }
        }
        // 1-to-1 parity with `schedulers/<name>/scheduler.yaml` (`SPEC.md` §8.6).
        match head.schedulers.get(&sched.name) {
            Some(slot) if slot.has_scheduler_yaml => {
                if let Some(ref sdoc) = slot.scheduler_yaml {
                    if let Some(reg_auth) = url_authority(&inst.registry.url) {
                        let reg_prefix = url_path_prefix(&inst.registry.url);
                        let img = &sdoc.doc.scheduler.image;
                        let img_ok = pinned_image_authority(img) == Some(reg_auth)
                            && pinned_image_repo_path(img)
                                .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
                        if !img_ok {
                            push_head(
                                findings,
                                sdoc,
                                "/scheduler/image",
                                "scheduler-registry-host-mismatch",
                                "W31",
                                format!(
                                    "`schedulers/{}/scheduler.yaml` image `{img}` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.6)",
                                    sched.name, inst.registry.url
                                ),
                            );
                        }
                    }
                    if let Some(ref db) = sdoc.doc.scheduler.database
                        && let crate::scheduler::SchedulerDatabaseTarget::InCluster {
                            ref service,
                            ..
                        } = db.target
                        && let Some(pg_ns) = service.split('/').next()
                    {
                        let mut forbidden_pg_ns: BTreeSet<&str> = BTreeSet::from([
                            "default",
                            inst.controller.namespace.as_str(),
                            inst.delivery.namespace.as_str(),
                            namespace_prefix(&inst.entry.gateway),
                            inst.entry.data_plane_namespace.as_str(),
                            inst.host.dns.namespace.as_str(),
                            namespace_prefix(&core.kernel.service),
                            namespace_prefix(&core.gateway.service),
                            namespace_prefix(&core.telemetry.service),
                            namespace_prefix(&core.spiffe_trust_bundle_config_map),
                        ]);
                        if let crate::declarations::IdentityTarget::InCluster {
                            ref service, ..
                        } = inst.identity.target
                        {
                            forbidden_pg_ns.insert(namespace_prefix(service));
                        }
                        if let Some(ref adapters) = core.adapters
                            && let Some(ref cred_gw) = adapters.credential_gateway
                        {
                            forbidden_pg_ns.insert(namespace_prefix(&cred_gw.service));
                        }
                        if forbidden_pg_ns.contains(pg_ns) {
                            push_head(
                                findings,
                                sdoc,
                                "/scheduler/database/target/service",
                                "scheduler-database-forbidden-namespace",
                                "W6",
                                format!(
                                    "`schedulers/{}/scheduler.yaml` database target `{service}` must not target controller, delivery, kernel, gateway, telemetry, SPIRE, DNS, entry, credential-gateway, or identity namespaces (`SPEC.md` §8.6)",
                                    sched.name
                                ),
                            );
                        }
                    }
                }
            }
            _ => {
                push_head(
                    findings,
                    head_inst,
                    &sp,
                    "scheduler-yaml-missing",
                    "W38",
                    format!(
                        "declared scheduler `{}` is missing `schedulers/{}/scheduler.yaml` (`SPEC.md` §8.6)",
                        sched.name, sched.name
                    ),
                );
            }
        }
    }

    // Reverse parity: every `schedulers/<name>/` directory must be declared in `installation.core.schedulers[]`.
    for dir_name in &head.present_scheduler_dirs {
        if !seen_names.contains(dir_name.as_str()) {
            findings.push(ValidationFinding::new(
                "scheduler-yaml-undeclared",
                TreeSide::Head,
                format!("schedulers/{dir_name}/scheduler.yaml"),
                1,
                1,
                "W38",
                format!(
                    "`schedulers/{dir_name}/` is not declared in `installation.core.schedulers[]` (`SPEC.md` §8.6)"
                ),
            ));
        }
    }

    // Aggregate byte ceiling for `ConfigMap/workspace-scheduler-kernel-overlay` (`<= 512 KiB`,
    // leaving >500 KiB headroom below Kubernetes' `1 MiB` ConfigMap/etcd limit; `SPEC.md` §8.6).
    let overlay = crate::scheduler::render_scheduler_layer2_overlay(core);
    if let Ok(serialized) = serde_json::to_string(&overlay)
        && serialized.len() > crate::scheduler::MAX_SCHEDULER_KERNEL_OVERLAY_BYTES
    {
        push_head(
            findings,
            head_inst,
            "/installation/core/schedulers",
            "scheduler-kernel-overlay-too-large",
            "W38",
            format!(
                "rendered `ConfigMap/workspace-scheduler-kernel-overlay` JSON payload ({} bytes) exceeds {}-byte ConfigMap safety ceiling (`SPEC.md` §8.6)",
                serialized.len(),
                crate::scheduler::MAX_SCHEDULER_KERNEL_OVERLAY_BYTES
            ),
        );
    }
}

/// Validates optional `stream.pushBroker` zero-egress sandboxed isolation profile (`SPEC.md` §8.7).
fn check_stream_push_broker(head: &DeclarationSet, findings: &mut Vec<ValidationFinding>) {
    let trust_domain = head
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref())
        .map(|c| c.trust_domain.as_str());

    for entry in &head.streams {
        let s = &entry.loaded.doc.stream;
        let Some(ref pb) = s.push_broker else {
            continue;
        };
        if s.runtime != RuntimeKind::Sandboxed {
            push_head(
                findings,
                &entry.loaded,
                "/stream/runtime",
                "push-broker-requires-sandboxed-runtime",
                "W22",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must set `runtime: sandboxed` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if s.uses_kernel {
            push_head(
                findings,
                &entry.loaded,
                "/stream/usesKernel",
                "push-broker-forbids-kernel-egress",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must set `usesKernel: false` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if s.model_tokens_per_day != 0 {
            push_head(
                findings,
                &entry.loaded,
                "/stream/modelTokensPerDay",
                "push-broker-requires-zero-model-tokens",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must set `modelTokensPerDay: 0` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if !s.offers.is_empty() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/offers",
                "push-broker-forbids-offers",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must declare `offers: []` (cross-Stream offer ingress is forbidden; `SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if !s.reaches.is_empty() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/reaches",
                "push-broker-forbids-reaches",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must declare `reaches: []` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if !s.applications.is_empty() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/applications",
                "push-broker-forbids-applications",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must not declare browser `applications` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if s.mcp.is_some() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/mcp",
                "push-broker-forbids-mcp",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must not declare `mcp` (`SPEC.md` §8.7)",
                    s.name
                ),
            );
        }
        if s.terminal.is_some() {
            push_head(
                findings,
                &entry.loaded,
                "/stream/terminal",
                "push-broker-forbids-terminal",
                "W26",
                format!(
                    "Stream `{}` declares `pushBroker` zero-egress profile and must not declare `terminal` (`SPEC.md` §§5.10, 8.7)",
                    s.name
                ),
            );
        }
        for key in pb.allowed_caller_pod_selector.keys() {
            if key.starts_with("io.kubernetes.") || key.starts_with("io.cilium.") {
                let kp = join_pointer("/stream/pushBroker/allowedCallerPodSelector", key);
                push_head(
                    findings,
                    &entry.loaded,
                    &kp,
                    "push-broker-reserved-selector-key",
                    "W26",
                    format!(
                        "`{kp}` forbids reserved Kubernetes/Cilium identity key `{key}` (`SPEC.md` §8.7)"
                    ),
                );
            }
        }
        for (idx, spiffe_id) in pb.allowed_caller_spiffe_ids.iter().enumerate() {
            let sid_ptr = join_index("/stream/pushBroker/allowedCallerSpiffeIds", idx);
            if let Some(td) = trust_domain
                && spiffe_trust_domain(spiffe_id) != Some(td)
            {
                push_head(
                    findings,
                    &entry.loaded,
                    &sid_ptr,
                    "push-broker-foreign-trust-domain",
                    "W31",
                    format!(
                        "`{sid_ptr}` (`{spiffe_id}`) must lie under `installation.core.trustDomain` (`{td}`) (`SPEC.md` §8.7)"
                    ),
                );
            }
            if spiffe_path(spiffe_id).is_some_and(|p| p == "/stream" || p.starts_with("/stream/")) {
                push_head(
                    findings,
                    &entry.loaded,
                    &sid_ptr,
                    "push-broker-stream-caller-spiffe-forbidden",
                    "W31",
                    format!(
                        "`{sid_ptr}` (`{spiffe_id}`) must not name a Stream workload `/stream/*` SPIFFE ID (`SPEC.md` §8.7)"
                    ),
                );
            }
        }
    }
}

fn push_side<T>(
    findings: &mut Vec<ValidationFinding>,
    side: TreeSide,
    doc: &LoadedDoc<T>,
    pointer: &str,
    code: &str,
    rule_ref: &str,
    message: impl Into<String>,
) {
    let (line, column) = doc.spans.value_span(pointer);
    findings.push(ValidationFinding::new(
        code, side, &doc.path, line, column, rule_ref, message,
    ));
}

fn check_enterprise_and_kernel_slots(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    if !base.is_empty_bootstrap() {
        check_enterprise_and_kernel_for_side(base, TreeSide::Base, findings);
    }
    check_enterprise_and_kernel_for_side(head, TreeSide::Head, findings);
}

fn check_enterprise_and_kernel_for_side(
    set: &DeclarationSet,
    side: TreeSide,
    findings: &mut Vec<ValidationFinding>,
) {
    let core = set
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref());

    if set.has_enterprise_entries && core.is_none() {
        let path = set
            .enterprise
            .as_ref()
            .map_or("enterprise", |e| e.path.as_str());
        findings.push(ValidationFinding::new(
            "enterprise-slot-requires-core",
            side,
            path,
            1,
            1,
            "W6",
            "`enterprise/` is forbidden when `installation.core` is absent or `installation.yaml` is missing/invalid (`SPEC.md` §§7.2, 8.4)",
        ));
    }
    if set.has_kernel_entries && core.is_none() {
        let path = set
            .kernel_generated
            .as_ref()
            .map_or("kernel", |k| k.path.as_str());
        findings.push(ValidationFinding::new(
            "kernel-slot-requires-core",
            side,
            path,
            1,
            1,
            "W6",
            "`kernel/` is forbidden when `installation.core` is absent or `installation.yaml` is missing/invalid (`SPEC.md` §§7.2, 8.4)",
        ));
    }
    let (Some(inst_doc), Some(core)) = (set.installation.as_ref(), core) else {
        return;
    };
    if set.has_kernel_entries && !set.has_enterprise_entries {
        let path = set
            .kernel_generated
            .as_ref()
            .map_or(KERNEL_GENERATED_REPO_PATH, |k| k.path.as_str());
        findings.push(ValidationFinding::new(
            "kernel-generated-requires-enterprise",
            side,
            path,
            1,
            1,
            "W6",
            "`kernel/enterprise.generated.yaml` is admitted only when `enterprise/<enterprise>.yaml` is also present (`SPEC.md` §8.4)",
        ));
    }
    let inst = &inst_doc.doc.installation;

    let stream_map: BTreeMap<&str, &StreamEntry> = set
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();
    let tombstones: BTreeSet<&str> = set
        .tombstones
        .as_ref()
        .map(|t| t.doc.tombstones.iter().map(String::as_str).collect())
        .unwrap_or_default();

    if let Some(ent_doc) = set.enterprise.as_ref() {
        for (cap_name, target_stream) in &ent_doc.doc.capabilities {
            let ptr = join_pointer(
                &join_pointer("/enterprise/capabilities", cap_name),
                "stream",
            );
            if tombstones.contains(target_stream.as_str()) {
                push_side(
                    findings,
                    side,
                    ent_doc,
                    &ptr,
                    "enterprise-capability-tombstoned-stream",
                    "W6",
                    format!(
                        "`enterprise.capabilities.{cap_name}.stream` references tombstoned Stream `{target_stream}` (`SPEC.md` §8.4)"
                    ),
                );
            } else {
                match stream_map.get(target_stream.as_str()) {
                    None => push_side(
                        findings,
                        side,
                        ent_doc,
                        &ptr,
                        "enterprise-capability-unknown-stream",
                        "W6",
                        format!(
                            "`enterprise.capabilities.{cap_name}.stream` references undeclared Stream `{target_stream}` (`SPEC.md` §8.4)"
                        ),
                    ),
                    Some(se) if !se.loaded.doc.stream.uses_kernel => push_side(
                        findings,
                        side,
                        ent_doc,
                        &ptr,
                        "enterprise-capability-stream-without-kernel",
                        "W6",
                        format!(
                            "`enterprise.capabilities.{cap_name}.stream` references Stream `{target_stream}` which does not declare `usesKernel: true` (`SPEC.md` §8.4)"
                        ),
                    ),
                    Some(_) => {}
                }
            }
        }

        for (role_name, target_stream) in &ent_doc.doc.roles {
            let ptr = join_pointer(&join_pointer("/enterprise/roles", role_name), "stream");
            if tombstones.contains(target_stream.as_str()) {
                push_side(
                    findings,
                    side,
                    ent_doc,
                    &ptr,
                    "enterprise-role-tombstoned-stream",
                    "W6",
                    format!(
                        "`enterprise.roles.{role_name}.stream` references tombstoned Stream `{target_stream}` (`SPEC.md` §8.4)"
                    ),
                );
            } else if !stream_map.contains_key(target_stream.as_str()) {
                push_side(
                    findings,
                    side,
                    ent_doc,
                    &ptr,
                    "enterprise-role-unknown-stream",
                    "W6",
                    format!(
                        "`enterprise.roles.{role_name}.stream` references undeclared Stream `{target_stream}` (`SPEC.md` §8.4)"
                    ),
                );
            }
        }

        for (adapter_name, adapter) in &ent_doc.doc.adapters {
            if let Some(ref rel_path) = adapter.path {
                let full_id = format!("spiffe://{}/{rel_path}", core.trust_domain);
                if full_id == core.controller_spiffe_id || full_id == core.kernel_spiffe_id {
                    let ptr =
                        join_pointer(&join_pointer("/enterprise/adapters", adapter_name), "path");
                    push_side(
                        findings,
                        side,
                        ent_doc,
                        &ptr,
                        "enterprise-adapter-reserved-spiffe-path",
                        "W6",
                        format!(
                            "`enterprise.adapters.{adapter_name}.path` resolves to a reserved controller/kernel SPIFFE ID (`SPEC.md` §8.4)"
                        ),
                    );
                }
            }
        }
    }

    if let Some(kgen_doc) = set.kernel_generated.as_ref() {
        if let Some(ref flow) = kgen_doc.doc.flow {
            if flow.model != inst.hosted_model_clearance {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    "/declarations/flow/model",
                    "kernel-flow-model-mismatch",
                    "W6",
                    format!(
                        "`declarations.flow.model` (`{}`) must equal `installation.hostedModelClearance` (`{}`) (`SPEC.md` §8.4)",
                        flow.model, inst.hosted_model_clearance
                    ),
                );
            }
            if flow.classes != inst.data_classes {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    "/declarations/flow/classes",
                    "kernel-flow-classes-mismatch",
                    "W6",
                    "`declarations.flow.classes` must match `installation.dataClasses` in exact order (`SPEC.md` §8.4)",
                );
            }
        }

        if let Some(ref questions_factory) = kgen_doc.doc.questions_factory
            && questions_factory != &inst.factory
        {
            push_side(
                findings,
                side,
                kgen_doc,
                "/declarations/questions/factory",
                "kernel-questions-foreign-factory",
                "W31",
                format!(
                    "`declarations.questions.factory` (`{questions_factory}`) must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                    inst.factory
                ),
            );
        }

        for call in &kgen_doc.doc.calls {
            let entry_ptr = join_index("/declarations/calls", call.index);
            let subj_ptr = join_pointer(&entry_ptr, "subject");
            // `enterprise.rs` already emits `kernel-call-spiffe-subject-forbidden` for any
            // `spiffe://` subject; avoid emitting a duplicate finding on the same pointer.
            if crate::enterprise::contains_spiffe_scheme_ci(&call.subject) {
                continue;
            }
            if call.subject == core.controller_spiffe_id || call.subject == core.kernel_spiffe_id {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &subj_ptr,
                    "kernel-call-spiffe-subject-forbidden",
                    "W6",
                    "`declarations.calls[].subject` must not name controller or kernel SPIFFE IDs (`SPEC.md` §8.4)",
                );
            } else if is_valid_authority_row_subject(&call.subject) {
                // `enterprise.rs` already restricts `bearbeitung:` / `beteiligte:` call subjects to
                // `project`, `records`, `holds`, `signals`, `staging`, `staging-read`, and `view`
                // (and `bearbeitung:<cap>` for `inbound`); Factory/object-view `object_type` parity
                // is checked below.
            } else if let Some(person_cap) =
                crate::enterprise::parse_person_capability_subject(&call.subject)
            {
                let in_kgen = kgen_doc.doc.declared_capabilities.contains(person_cap);
                let in_ent = set
                    .enterprise
                    .as_ref()
                    .is_none_or(|e| e.doc.capabilities.contains_key(person_cap));
                if !in_kgen || !in_ent {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        &subj_ptr,
                        "kernel-call-unknown-capability",
                        "W6",
                        format!(
                            "`declarations.calls[].subject` `{}` references undeclared capability `{person_cap}` (`SPEC.md` §8.4, `nexus_v2` `N11c`)",
                            call.subject
                        ),
                    );
                }
            } else {
                match split_optional_unit_suffix(&call.subject).and_then(|(base, _)| {
                    match_group_subject_against_scheme(base, &inst.identity.group_scheme)
                }) {
                    None => push_side(
                        findings,
                        side,
                        kgen_doc,
                        &subj_ptr,
                        "kernel-call-invalid-subject",
                        "W6",
                        format!(
                            "`declarations.calls[].subject` must match `group:{}` (`SPEC.md` §8.4, `nexus_v2#206`)",
                            inst.identity.group_scheme
                        ),
                    ),
                    Some((factory, stream, role)) => {
                        if factory != inst.factory {
                            push_side(
                                findings,
                                side,
                                kgen_doc,
                                &subj_ptr,
                                "kernel-call-foreign-factory",
                                "W31",
                                format!(
                                    "`declarations.calls[].subject` factory `{factory}` must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                                    inst.factory
                                ),
                            );
                        }
                        if tombstones.contains(stream) || !stream_map.contains_key(stream) {
                            push_side(
                                findings,
                                side,
                                kgen_doc,
                                &subj_ptr,
                                "kernel-call-unknown-stream",
                                "W6",
                                format!(
                                    "`declarations.calls[].subject` references undeclared or tombstoned Stream `{stream}` (`SPEC.md` §8.4)"
                                ),
                            );
                        }
                        if validate_rfc1035_label(role, MAX_DNS_LABEL_LEN).is_err() {
                            push_side(
                                findings,
                                side,
                                kgen_doc,
                                &subj_ptr,
                                "kernel-call-invalid-role",
                                "W6",
                                format!(
                                    "`declarations.calls[].subject` role `{role}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)"
                                ),
                            );
                        }
                    }
                }
            }

            if call.call == "view" {
                // Deliberate defense-in-depth mirror of `enterprise.rs` `call: view` object-view
                // validation so `view` calls never fall through to `kernel-call-foreign-factory`.
                if !kgen_doc.doc.object_view_types.contains(&call.object_type) {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        &join_pointer(&entry_ptr, "object_type"),
                        "kernel-call-unknown-view-object-type",
                        "W6",
                        format!(
                            "`declarations.calls[]` `view` call references `object_type` `{}` not declared by any `over: \"object\"` view in `declarations.views[]` (`SPEC.md` §8.4, `nexus_v2` `N21b`)",
                            call.object_type
                        ),
                    );
                } else if !kgen_doc
                    .doc
                    .non_stock_object_view_types
                    .contains(&call.object_type)
                {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        &join_pointer(&entry_ptr, "object_type"),
                        "kernel-call-stock-only-view-object-type",
                        "W6",
                        format!(
                            "`declarations.calls[]` `view` call references `object_type` `{}` whose declared `over: \"object\"` views are all `stockOnly: true` (`SPEC.md` §8.4, `nexus_v2` `N21b`)",
                            call.object_type
                        ),
                    );
                }
            } else if call.call != "inbound"
                && call.capability.is_empty()
                && !call.object_type.is_empty()
                && call.object_type != inst.factory
            {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &join_pointer(&entry_ptr, "object_type"),
                    "kernel-call-foreign-factory",
                    "W31",
                    format!(
                        "Factory-scoped `declarations.calls[].object_type` (`{}`) must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                        call.object_type, inst.factory
                    ),
                );
            }
        }

        for subj in &kgen_doc.doc.authority_subjects {
            match subj.kind {
                AuthoritySubjectContext::Row | AuthoritySubjectContext::Limit => {
                    if is_valid_authority_entity_subject(&subj.subject) {
                        continue;
                    }
                    let (field_label, invalid_code, foreign_code, stream_code, role_code) =
                        if matches!(subj.kind, AuthoritySubjectContext::Row) {
                            (
                                "declarations.authority.rows[].subject",
                                "authority-row-invalid-subject",
                                "authority-row-foreign-factory",
                                "authority-row-unknown-stream",
                                "authority-row-invalid-role",
                            )
                        } else {
                            (
                                "declarations.authority.limits[].subject",
                                "authority-limit-invalid-subject",
                                "authority-limit-foreign-factory",
                                "authority-limit-unknown-stream",
                                "authority-limit-invalid-role",
                            )
                        };
                    match split_optional_unit_suffix(&subj.subject).and_then(|(base, _)| {
                        match_group_subject_against_scheme(base, &inst.identity.group_scheme)
                    }) {
                        None => push_side(
                            findings,
                            side,
                            kgen_doc,
                            &subj.pointer,
                            invalid_code,
                            "W6",
                            format!(
                                "`{field_label}` must match `group:{}` or `bearbeitung:`/`beteiligte:`/`capability:`/`person:` (bare path spelling forbidden, `SPEC.md` §8.4)",
                                inst.identity.group_scheme
                            ),
                        ),
                        Some((factory, stream, role)) => {
                            if factory != inst.factory {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    foreign_code,
                                    "W31",
                                    format!(
                                        "`{field_label}` factory `{factory}` must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                                        inst.factory
                                    ),
                                );
                            }
                            if tombstones.contains(stream) || !stream_map.contains_key(stream) {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    stream_code,
                                    "W6",
                                    format!(
                                        "`{field_label}` references undeclared or tombstoned Stream `{stream}` (`SPEC.md` §8.4)"
                                    ),
                                );
                            }
                            if validate_rfc1035_label(role, MAX_DNS_LABEL_LEN).is_err() {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    role_code,
                                    "W6",
                                    format!(
                                        "`{field_label}` role `{role}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)"
                                    ),
                                );
                            }
                        }
                    }
                }
                AuthoritySubjectContext::GroupMember => {
                    if !is_valid_authority_row_subject(&subj.subject) {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &subj.pointer,
                            "authority-group-invalid-subject",
                            "W6",
                            "`declarations.authority.groups[].subject` must be `bearbeitung:<capability>` or `beteiligte:<name>[@<unit>]` (`SPEC.md` §8.4)",
                        );
                    }
                }
                AuthoritySubjectContext::GroupTarget => {
                    match split_optional_unit_suffix(&subj.subject).and_then(|(base, _)| {
                        match_group_subject_against_scheme(base, &inst.identity.group_scheme)
                    }) {
                        None => push_side(
                            findings,
                            side,
                            kgen_doc,
                            &subj.pointer,
                            "authority-group-invalid-target",
                            "W6",
                            format!(
                                "`declarations.authority.groups[].group` must match `group:{}` (bare path spelling forbidden, `SPEC.md` §8.4)",
                                inst.identity.group_scheme
                            ),
                        ),
                        Some((factory, stream, role)) => {
                            if factory != inst.factory {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    "authority-group-foreign-factory",
                                    "W31",
                                    format!(
                                        "`declarations.authority.groups[].group` factory `{factory}` must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                                        inst.factory
                                    ),
                                );
                            }
                            if tombstones.contains(stream) || !stream_map.contains_key(stream) {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    "authority-group-unknown-stream",
                                    "W6",
                                    format!(
                                        "`declarations.authority.groups[].group` references undeclared or tombstoned Stream `{stream}` (`SPEC.md` §8.4)"
                                    ),
                                );
                            }
                            if validate_rfc1035_label(role, MAX_DNS_LABEL_LEN).is_err() {
                                push_side(
                                    findings,
                                    side,
                                    kgen_doc,
                                    &subj.pointer,
                                    "authority-group-invalid-role",
                                    "W6",
                                    format!(
                                        "`declarations.authority.groups[].group` role `{role}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        for mem in &kgen_doc.doc.authority_membership_subjects {
            if is_valid_authority_row_subject(&mem.subject) {
                continue;
            }
            let parsed = split_optional_unit_suffix(&mem.subject).and_then(|(base, _)| {
                match_group_subject_against_scheme(base, &inst.identity.group_scheme)
                    .or_else(|| match_role_path_against_scheme(base, &inst.identity.group_scheme))
            });
            match parsed {
                None => push_side(
                    findings,
                    side,
                    kgen_doc,
                    &mem.pointer,
                    "authority-membership-invalid-subject",
                    "W6",
                    format!(
                        "`declarations.authority.accounts[].memberships[].subject` must match `{}` (token role path), `group:{}` (authority role), or `bearbeitung:`/`beteiligte:` (`SPEC.md` §8.4)",
                        inst.identity.group_scheme, inst.identity.group_scheme
                    ),
                ),
                Some((factory, stream, role)) => {
                    if factory != inst.factory {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &mem.pointer,
                            "authority-membership-foreign-factory",
                            "W31",
                            format!(
                                "`declarations.authority.accounts[].memberships[].subject` factory `{factory}` must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                                inst.factory
                            ),
                        );
                    }
                    if tombstones.contains(stream) || !stream_map.contains_key(stream) {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &mem.pointer,
                            "authority-membership-unknown-stream",
                            "W6",
                            format!(
                                "`declarations.authority.accounts[].memberships[].subject` references undeclared or tombstoned Stream `{stream}` (`SPEC.md` §8.4)"
                            ),
                        );
                    }
                    if validate_rfc1035_label(role, MAX_DNS_LABEL_LEN).is_err() {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &mem.pointer,
                            "authority-membership-invalid-role",
                            "W6",
                            format!(
                                "`declarations.authority.accounts[].memberships[].subject` role `{role}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)"
                            ),
                        );
                    }
                }
            }
        }

        for cap_role in &kgen_doc.doc.capability_token_roles {
            match match_role_path_against_scheme(&cap_role.role, &inst.identity.group_scheme) {
                None => push_side(
                    findings,
                    side,
                    kgen_doc,
                    &cap_role.pointer,
                    "kernel-capability-invalid-role",
                    "W6",
                    format!(
                        "`{}` must match `{}` (path spelling without `group:`, `SPEC.md` §8.4)",
                        cap_role.pointer, inst.identity.group_scheme
                    ),
                ),
                Some((factory, stream, role)) => {
                    if factory != inst.factory {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &cap_role.pointer,
                            "kernel-capability-foreign-factory",
                            "W31",
                            format!(
                                "`{}` factory `{factory}` must equal `installation.factory` (`{}`) (`SPEC.md` §8.4)",
                                cap_role.pointer, inst.factory
                            ),
                        );
                    }
                    if tombstones.contains(stream) || !stream_map.contains_key(stream) {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &cap_role.pointer,
                            "kernel-capability-unknown-stream",
                            "W6",
                            format!(
                                "`{}` references undeclared or tombstoned Stream `{stream}` (`SPEC.md` §8.4)",
                                cap_role.pointer
                            ),
                        );
                    }
                    if validate_rfc1035_label(role, MAX_DNS_LABEL_LEN).is_err() {
                        push_side(
                            findings,
                            side,
                            kgen_doc,
                            &cap_role.pointer,
                            "kernel-capability-invalid-role",
                            "W6",
                            format!(
                                "`{}` role `{role}` must be a lowercase RFC 1035 DNS label (`SPEC.md` §8.4)",
                                cap_role.pointer
                            ),
                        );
                    }
                }
            }
        }

        for (adapter_name, adapter) in &kgen_doc.doc.adapters {
            let id_ptr = join_pointer(&join_pointer("/declarations/adapters", adapter_name), "id");
            if spiffe_trust_domain(&adapter.id) != Some(core.trust_domain.as_str()) {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &id_ptr,
                    "kernel-adapter-foreign-trust-domain",
                    "W31",
                    format!(
                        "`declarations.adapters.{adapter_name}.id` must lie under `spiffe://{}/` (`SPEC.md` §8.4)",
                        core.trust_domain
                    ),
                );
            }
            if adapter.id == core.controller_spiffe_id || adapter.id == core.kernel_spiffe_id {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &id_ptr,
                    "kernel-adapter-reserved-spiffe-id",
                    "W6",
                    format!(
                        "`declarations.adapters.{adapter_name}.id` must be distinct from controller and kernel SPIFFE IDs (`SPEC.md` §8.4)"
                    ),
                );
            }
        }
    }
}

/// Enforces the `MF-7` / `SF-8` `B3A` elected statutory role partition lock and the unconditional
/// dynamic project-unit prohibition under `B3A` and `B4`/`alle` (`SPEC.md` §8.4).
fn check_b3a_partition_lock_and_dynamic_units(
    base: &DeclarationSet,
    head: &DeclarationSet,
    verified_b3a_partitions: &BTreeSet<String>,
    findings: &mut Vec<ValidationFinding>,
) {
    // 1. Enterprise role & statutory partition lock (`base` vs `head`) + `head` structural S2 invariants.
    check_b3a_roles_and_partitions_for_enterprise(base, head, verified_b3a_partitions, findings);

    // 2. Generated kernel `declarations.authority` B3A lock (`base` vs `head`) + cross-file parity.
    check_b3a_roles_and_partitions_for_authority(base, head, verified_b3a_partitions, findings);

    // 3. Unconditional dynamic project-unit guard (`FORBID_STATUTORY_PARTITION` & `FORBID_TIER0_ROOT`)
    //    across both `enterprise/<enterprise>.yaml` and `kernel/enterprise.generated.yaml`.
    if let Some(ref head_ent) = head.enterprise {
        check_dynamic_units_for_tree(
            head_ent,
            &head_ent.doc.unit_specs,
            &head_ent.doc.statutory_partitions,
            &head_ent.doc.dynamic_unit_templates,
            &[],
            findings,
        );
    }
    if let Some(ref head_kgen) = head.kernel_generated {
        let mut combined_partitions = head_kgen.doc.authority_statutory_partitions.clone();
        if let Some(ref head_ent) = head.enterprise {
            for (k, v) in &head_ent.doc.statutory_partitions {
                combined_partitions
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }
        check_dynamic_units_for_tree(
            head_kgen,
            &head_kgen.doc.authority_unit_specs,
            &combined_partitions,
            &head_kgen.doc.authority_dynamic_unit_templates,
            &head_kgen.doc.authority_rows,
            findings,
        );
    }
}

fn check_b3a_roles_and_partitions_for_enterprise(
    base: &DeclarationSet,
    head: &DeclarationSet,
    verified_b3a_partitions: &BTreeSet<String>,
    findings: &mut Vec<ValidationFinding>,
) {
    let base_ent = (!base.is_empty_bootstrap())
        .then_some(base.enterprise.as_ref())
        .flatten();
    let head_ent = head.enterprise.as_ref();

    let mut base_b3a_roles: BTreeMap<&str, (&RolePolicySpec, String)> = BTreeMap::new();
    if let Some(b_ent) = base_ent {
        for (role_name, spec) in &b_ent.doc.role_specs {
            if spec.effective_bucket(role_name, &b_ent.doc.statutory_partitions)
                == Some(RoleBucket::B3aElectedStatutory)
            {
                let pid = spec.effective_partition_id(role_name);
                base_b3a_roles.insert(role_name.as_str(), (spec, pid));
            }
        }
    }

    // If `enterprise/<enterprise>.yaml` was removed while `base` declared B3A roles or partitions,
    // fail closed unless every affected B3A partition is co-signed.
    if let (Some(b_ent), None) = (base_ent, head_ent) {
        let mut reported = BTreeSet::new();
        for (role_name, (_, pid)) in &base_b3a_roles {
            if !verified_b3a_partitions.contains(pid) && reported.insert(pid.clone()) {
                findings.push(ValidationFinding::new(
                    "b3a-partition-cosign-required",
                    TreeSide::Head,
                    &b_ent.path,
                    1,
                    1,
                    "MF-7",
                    format!(
                        "removing `B3A` elected statutory role `{role_name}` (partition `{pid}`) requires a verified `nexus-partition-cosign-v1` attestation signed by merge `base` partition keys (`SPEC.md` §8.4)"
                    ),
                ));
            }
        }
        for (pid, part) in &b_ent.doc.statutory_partitions {
            if part.bucket.is_b3a()
                && !verified_b3a_partitions.contains(pid)
                && reported.insert(pid.clone())
            {
                findings.push(ValidationFinding::new(
                    "b3a-partition-cosign-required",
                    TreeSide::Head,
                    &b_ent.path,
                    1,
                    1,
                    "MF-7",
                    format!(
                        "removing `B3A` statutory partition `{pid}` requires a verified `nexus-partition-cosign-v1` attestation signed by merge `base` partition keys (`SPEC.md` §8.4)"
                    ),
                ));
            }
        }
        return;
    }

    let Some(h_ent) = head_ent else {
        return;
    };

    let mut all_role_names: BTreeSet<&str> = BTreeSet::new();
    all_role_names.extend(base_b3a_roles.keys().copied());
    all_role_names.extend(h_ent.doc.role_specs.keys().map(String::as_str));

    for role_name in all_role_names {
        let base_entry = base_b3a_roles.get(role_name);
        let existed_in_base_as_b3a = base_entry.is_some();
        let base_spec = base_entry.map(|(s, _)| *s);
        let base_explicit_b3a =
            base_spec.is_some_and(|s| s.bucket == Some(RoleBucket::B3aElectedStatutory));
        let head_spec = h_ent.doc.role_specs.get(role_name);
        let partition_id = base_entry
            .map(|(_, pid)| pid.clone())
            .or_else(|| head_spec.map(|s| s.effective_partition_id(role_name)))
            .unwrap_or_else(|| role_name.to_owned());

        let head_bucket_for_classifier = match head_spec {
            None => None,
            Some(hs) if hs.bucket.is_some() => hs.bucket,
            Some(_) if base_explicit_b3a => None,
            Some(hs) => hs.effective_bucket(role_name, &h_ent.doc.statutory_partitions),
        };
        let role_spec_mutated = base_spec.is_some() && head_spec != base_spec;
        let partition_cosigned = verified_b3a_partitions.contains(&partition_id);

        let verdict = classify_b3a_role_transition(
            is_canonical_b3a_role(role_name),
            existed_in_base_as_b3a,
            head_spec.is_some(),
            base_explicit_b3a,
            head_bucket_for_classifier,
            head_spec.and_then(|s| s.delegable),
            head_spec.and_then(|s| s.deleg_mode),
            head_spec.and_then(|s| s.max_deleg_days),
            head_spec.and_then(|s| s.exempt_from_longest_term),
            role_spec_mutated,
            partition_cosigned,
        );

        let role_ptr = if head_spec.is_some() {
            join_pointer("/enterprise/roles", role_name)
        } else {
            "/enterprise/roles".to_owned()
        };

        match verdict {
            B3aRoleTransitionVerdict::Admitted => {}
            B3aRoleTransitionVerdict::RejectedCosignRequired => {
                push_head(
                    findings,
                    h_ent,
                    &role_ptr,
                    "b3a-partition-cosign-required",
                    "MF-7",
                    format!(
                        "`B3A` elected statutory role `{role_name}` (partition `{partition_id}`) cannot be re-bucketed, weakened, modified, or removed without a verified `nexus-partition-cosign-v1` attestation signed by merge `base` partition keys (`SPEC.md` §8.4, `MF-7`, `SF-8`)"
                    ),
                );
                if is_canonical_b3a_role(role_name)
                    && head_spec
                        .and_then(|s| s.bucket)
                        .is_some_and(|b| !b.is_b3a())
                {
                    push_head(
                        findings,
                        h_ent,
                        &join_pointer(&role_ptr, "bucket"),
                        "b3a-canonical-role-bucket-invalid",
                        "MF-7",
                        format!(
                            "canonical `B3A` elected statutory role `{role_name}` must declare `bucket: B3A_ElectedStatutory` (`SPEC.md` §8.4, `MF-7`, `SF-8`)"
                        ),
                    );
                }
            }
            B3aRoleTransitionVerdict::RejectedCanonicalBucketInvalid => {
                push_head(
                    findings,
                    h_ent,
                    &join_pointer(&role_ptr, "bucket"),
                    "b3a-canonical-role-bucket-invalid",
                    "MF-7",
                    format!(
                        "canonical `B3A` elected statutory role `{role_name}` must declare `bucket: B3A_ElectedStatutory` (`SPEC.md` §8.4, `MF-7`, `SF-8`)"
                    ),
                );
            }
            B3aRoleTransitionVerdict::RejectedB3aInvariantViolation => {
                push_head(
                    findings,
                    h_ent,
                    &role_ptr,
                    "b3a-role-invariant-violation",
                    "MF-7",
                    format!(
                        "`B3A` elected statutory role `{role_name}` must keep `delegable: false`, `deleg_mode: None`, `max_deleg_days: 0`, and `exempt_from_longest_term: true` (`SPEC.md` §8.4, `MF-7`, `SF-8`)"
                    ),
                );
            }
        }

        // Structural non-delegability check for `B3B_AppointedOversight` and `B4_Tier0ControlPlane` (`SF-8`).
        if let Some(hs) = head_spec
            && let Some(eff) = hs.effective_bucket(role_name, &h_ent.doc.statutory_partitions)
            && matches!(
                eff,
                RoleBucket::B3bAppointedOversight | RoleBucket::B4Tier0ControlPlane
            )
            && is_spec_delegable(hs)
        {
            push_head(
                findings,
                h_ent,
                &role_ptr,
                "non-delegable-bucket-violation",
                "SF-8",
                format!(
                    "role `{role_name}` in bucket `{}` is strictly non-delegable (`delegable: false`, `deleg_mode: None`, `max_deleg_days: 0`; `SPEC.md` §8.4, `SF-8`)",
                    eff.as_str()
                ),
            );
        }
    }

    // Statutory partition mutations (`enterprise.statutoryPartitions.<p>`) on any `base` B3A partition.
    if let Some(b_ent) = base_ent {
        for (pid, b_part) in &b_ent.doc.statutory_partitions {
            if !b_part.bucket.is_b3a() {
                continue;
            }
            let h_part = h_ent.doc.statutory_partitions.get(pid);
            if h_part != Some(b_part) && !verified_b3a_partitions.contains(pid) {
                let ptr = if h_part.is_some() {
                    join_pointer("/enterprise/statutoryPartitions", pid)
                } else {
                    "/enterprise/statutoryPartitions".to_owned()
                };
                push_head(
                    findings,
                    h_ent,
                    &ptr,
                    "b3a-partition-cosign-required",
                    "MF-7",
                    format!(
                        "modifying or removing `B3A` statutory partition `{pid}` requires a verified `nexus-partition-cosign-v1` attestation signed by merge `base` partition keys (`SPEC.md` §8.4, `MF-7`)"
                    ),
                );
            }
        }

        // Guard against injecting a new `statutoryPartitions.<p>` block for a `B3A` role that
        // already existed on `base` without one (prevents 2-PR key-injection bypass).
        let base_b3a_pids: BTreeSet<&str> = base_b3a_roles
            .values()
            .map(|(_, pid)| pid.as_str())
            .collect();
        for (pid, h_part) in &h_ent.doc.statutory_partitions {
            if base_b3a_pids.contains(pid.as_str())
                && !b_ent.doc.statutory_partitions.contains_key(pid)
                && !verified_b3a_partitions.contains(pid)
            {
                let _ = h_part;
                push_head(
                    findings,
                    h_ent,
                    &join_pointer("/enterprise/statutoryPartitions", pid),
                    "b3a-partition-cosign-required",
                    "MF-7",
                    format!(
                        "attaching `statutoryPartitions.{pid}` to existing merge-`base` `B3A` partition `{pid}` requires a verified `nexus-partition-cosign-v1` attestation (`SPEC.md` §8.4, `MF-7`)"
                    ),
                );
            }
        }

        // Enterprise account membership mutations touching any merge-`base` `B3A` role.
        if !base_b3a_roles.is_empty() {
            let base_mems = collect_enterprise_b3a_memberships(&b_ent.doc, &base_b3a_roles);
            let head_mems = collect_enterprise_b3a_memberships(&h_ent.doc, &base_b3a_roles);
            for (role_name, (_, pid)) in &base_b3a_roles {
                if base_mems.get(*role_name) != head_mems.get(*role_name)
                    && !verified_b3a_partitions.contains(pid)
                {
                    push_head(
                        findings,
                        h_ent,
                        "/enterprise/accounts",
                        "b3a-partition-cosign-required",
                        "MF-7",
                        format!(
                            "mutating account memberships for `B3A` elected statutory role `{role_name}` (partition `{pid}`) requires a verified `nexus-partition-cosign-v1` attestation signed by merge `base` partition keys (`SPEC.md` §8.4, `MF-7`)"
                        ),
                    );
                }
            }
        }
    }
}

fn check_b3a_roles_and_partitions_for_authority(
    base: &DeclarationSet,
    head: &DeclarationSet,
    verified_b3a_partitions: &BTreeSet<String>,
    findings: &mut Vec<ValidationFinding>,
) {
    let base_kgen = (!base.is_empty_bootstrap())
        .then_some(base.kernel_generated.as_ref())
        .flatten();
    let head_kgen = head.kernel_generated.as_ref();

    // Build complete map of `base` B3A roles across `enterprise` and `declarations.authority`.
    let mut base_b3a_role_to_pid: BTreeMap<String, String> = BTreeMap::new();
    if !base.is_empty_bootstrap() {
        if let Some(ref b_ent) = base.enterprise {
            for (r, spec) in &b_ent.doc.role_specs {
                if spec.effective_bucket(r, &b_ent.doc.statutory_partitions)
                    == Some(RoleBucket::B3aElectedStatutory)
                {
                    base_b3a_role_to_pid.insert(r.clone(), spec.effective_partition_id(r));
                }
            }
        }
        if let Some(b_kgen) = base_kgen {
            for (r, spec) in &b_kgen.doc.authority_role_specs {
                if spec.effective_bucket(r, &b_kgen.doc.authority_statutory_partitions)
                    == Some(RoleBucket::B3aElectedStatutory)
                {
                    base_b3a_role_to_pid
                        .entry(r.clone())
                        .or_insert_with(|| spec.effective_partition_id(r));
                }
            }
        }
    }

    let Some(h_kgen) = head_kgen else {
        if let Some(b_kgen) = base_kgen {
            let mut reported = BTreeSet::new();
            for (r, spec) in &b_kgen.doc.authority_role_specs {
                if spec.effective_bucket(r, &b_kgen.doc.authority_statutory_partitions)
                    == Some(RoleBucket::B3aElectedStatutory)
                {
                    let pid = spec.effective_partition_id(r);
                    if !verified_b3a_partitions.contains(&pid) && reported.insert(pid.clone()) {
                        findings.push(ValidationFinding::new(
                            "b3a-partition-cosign-required",
                            TreeSide::Head,
                            &b_kgen.path,
                            1,
                            1,
                            "MF-7",
                            format!(
                                "removing `kernel/enterprise.generated.yaml` containing `B3A` role `{r}` (partition `{pid}`) requires a verified `nexus-partition-cosign-v1` attestation (`SPEC.md` §8.4)"
                            ),
                        ));
                    }
                }
            }
        }
        return;
    };

    // 1. `declarations.authority.role_specs` B3A transitions.
    let mut base_auth_b3a_roles: BTreeMap<&str, (&RolePolicySpec, String)> = BTreeMap::new();
    if let Some(b_kgen) = base_kgen {
        for (r, spec) in &b_kgen.doc.authority_role_specs {
            if spec.effective_bucket(r, &b_kgen.doc.authority_statutory_partitions)
                == Some(RoleBucket::B3aElectedStatutory)
            {
                base_auth_b3a_roles.insert(r.as_str(), (spec, spec.effective_partition_id(r)));
            }
        }
    }

    let mut all_auth_roles: BTreeSet<&str> = BTreeSet::new();
    all_auth_roles.extend(base_auth_b3a_roles.keys().copied());
    all_auth_roles.extend(h_kgen.doc.authority_role_specs.keys().map(String::as_str));

    for role_name in all_auth_roles {
        let base_entry = base_auth_b3a_roles.get(role_name);
        let existed_in_base_as_b3a = base_entry.is_some();
        let base_spec = base_entry.map(|(s, _)| *s);
        let base_explicit_b3a =
            base_spec.is_some_and(|s| s.bucket == Some(RoleBucket::B3aElectedStatutory));
        let head_spec = h_kgen.doc.authority_role_specs.get(role_name);
        let partition_id = base_entry
            .map(|(_, pid)| pid.clone())
            .or_else(|| base_b3a_role_to_pid.get(role_name).cloned())
            .or_else(|| head_spec.map(|s| s.effective_partition_id(role_name)))
            .unwrap_or_else(|| role_name.to_owned());

        let head_bucket_for_classifier = match head_spec {
            None => None,
            Some(hs) if hs.bucket.is_some() => hs.bucket,
            Some(_) if base_explicit_b3a => None,
            Some(hs) => hs.effective_bucket(role_name, &h_kgen.doc.authority_statutory_partitions),
        };
        let role_spec_mutated = base_spec.is_some() && head_spec != base_spec;
        let partition_cosigned = verified_b3a_partitions.contains(&partition_id);

        let verdict = classify_b3a_role_transition(
            is_canonical_b3a_role(role_name),
            existed_in_base_as_b3a,
            head_spec.is_some(),
            base_explicit_b3a,
            head_bucket_for_classifier,
            head_spec.and_then(|s| s.delegable),
            head_spec.and_then(|s| s.deleg_mode),
            head_spec.and_then(|s| s.max_deleg_days),
            head_spec.and_then(|s| s.exempt_from_longest_term),
            role_spec_mutated,
            partition_cosigned,
        );

        let ptr = if head_spec.is_some() {
            join_pointer("/declarations/authority/role_specs", role_name)
        } else {
            "/declarations/authority/role_specs".to_owned()
        };

        match verdict {
            B3aRoleTransitionVerdict::Admitted => {}
            B3aRoleTransitionVerdict::RejectedCosignRequired => {
                push_head(
                    findings,
                    h_kgen,
                    &ptr,
                    "b3a-partition-cosign-required",
                    "MF-7",
                    format!(
                        "`declarations.authority.role_specs.{role_name}` (partition `{partition_id}`) cannot re-bucket, weaken, modify, or remove a `B3A` role without a verified `nexus-partition-cosign-v1` attestation (`SPEC.md` §8.4, `MF-7`)"
                    ),
                );
                if is_canonical_b3a_role(role_name)
                    && head_spec
                        .and_then(|s| s.bucket)
                        .is_some_and(|b| !b.is_b3a())
                {
                    push_head(
                        findings,
                        h_kgen,
                        &join_pointer(&ptr, "bucket"),
                        "b3a-canonical-role-bucket-invalid",
                        "MF-7",
                        format!(
                            "`declarations.authority.role_specs.{role_name}` must declare `bucket: B3A_ElectedStatutory` (`SPEC.md` §8.4, `MF-7`)"
                        ),
                    );
                }
            }
            B3aRoleTransitionVerdict::RejectedCanonicalBucketInvalid => push_head(
                findings,
                h_kgen,
                &join_pointer(&ptr, "bucket"),
                "b3a-canonical-role-bucket-invalid",
                "MF-7",
                format!(
                    "`declarations.authority.role_specs.{role_name}` must declare `bucket: B3A_ElectedStatutory` (`SPEC.md` §8.4, `MF-7`)"
                ),
            ),
            B3aRoleTransitionVerdict::RejectedB3aInvariantViolation => push_head(
                findings,
                h_kgen,
                &ptr,
                "b3a-role-invariant-violation",
                "MF-7",
                format!(
                    "`declarations.authority.role_specs.{role_name}` violates `B3A` non-delegability or longest-term exemption (`SPEC.md` §8.4, `MF-7`)"
                ),
            ),
        }

        if let Some(hs) = head_spec
            && let Some(eff) =
                hs.effective_bucket(role_name, &h_kgen.doc.authority_statutory_partitions)
            && matches!(
                eff,
                RoleBucket::B3bAppointedOversight | RoleBucket::B4Tier0ControlPlane
            )
            && is_spec_delegable(hs)
        {
            push_head(
                findings,
                h_kgen,
                &ptr,
                "non-delegable-bucket-violation",
                "SF-8",
                format!(
                    "`declarations.authority.role_specs.{role_name}` in bucket `{}` is strictly non-delegable (`SPEC.md` §8.4, `SF-8`)",
                    eff.as_str()
                ),
            );
        }
    }

    // Cross-file parity on `head`: `declarations.authority.role_specs` must never re-bucket a
    // `B3A` role declared in `enterprise/<enterprise>.yaml`.
    if let Some(ref h_ent) = head.enterprise {
        for (role_name, ent_spec) in &h_ent.doc.role_specs {
            let ent_eff = ent_spec.effective_bucket(role_name, &h_ent.doc.statutory_partitions);
            if ent_eff == Some(RoleBucket::B3aElectedStatutory)
                && let Some(auth_spec) = h_kgen.doc.authority_role_specs.get(role_name)
                && auth_spec.effective_bucket(role_name, &h_kgen.doc.authority_statutory_partitions)
                    != Some(RoleBucket::B3aElectedStatutory)
            {
                push_head(
                    findings,
                    h_kgen,
                    &join_pointer("/declarations/authority/role_specs", role_name),
                    "authority-b3a-role-bucket-mismatch",
                    "MF-7",
                    format!(
                        "`declarations.authority.role_specs.{role_name}` re-buckets `B3A` role `{role_name}` declared in `enterprise.roles` (`SPEC.md` §8.4, `MF-7`)"
                    ),
                );
            }
        }
    }

    // 2. `declarations.authority.statutory_partitions` mutations.
    if let Some(b_kgen) = base_kgen {
        for (pid, b_part) in &b_kgen.doc.authority_statutory_partitions {
            if !b_part.bucket.is_b3a() {
                continue;
            }
            let h_part = h_kgen.doc.authority_statutory_partitions.get(pid);
            if h_part != Some(b_part) && !verified_b3a_partitions.contains(pid) {
                let ptr = if h_part.is_some() {
                    join_pointer("/declarations/authority/statutory_partitions", pid)
                } else {
                    "/declarations/authority/statutory_partitions".to_owned()
                };
                push_head(
                    findings,
                    h_kgen,
                    &ptr,
                    "b3a-partition-cosign-required",
                    "MF-7",
                    format!(
                        "modifying or removing `declarations.authority.statutory_partitions.{pid}` requires a verified `nexus-partition-cosign-v1` attestation (`SPEC.md` §8.4, `MF-7`)"
                    ),
                );
            }
        }

        // 3. `declarations.authority` rows, groups, limits, and memberships referencing any `base` B3A role.
        if !base_b3a_role_to_pid.is_empty() {
            let base_scheme = base
                .installation
                .as_ref()
                .map(|i| i.doc.installation.identity.group_scheme.as_str())
                .unwrap_or("/{factory}/{stream}/{role}");
            let head_scheme = head
                .installation
                .as_ref()
                .map(|i| i.doc.installation.identity.group_scheme.as_str())
                .unwrap_or(base_scheme);

            let base_refs =
                collect_authority_b3a_surface(&b_kgen.doc, base_scheme, &base_b3a_role_to_pid);
            let head_refs =
                collect_authority_b3a_surface(&h_kgen.doc, head_scheme, &base_b3a_role_to_pid);
            for (role_name, pid) in &base_b3a_role_to_pid {
                if base_refs.get(role_name) != head_refs.get(role_name)
                    && !verified_b3a_partitions.contains(pid)
                {
                    push_head(
                        findings,
                        h_kgen,
                        "/declarations/authority",
                        "b3a-partition-cosign-required",
                        "MF-7",
                        format!(
                            "mutating `declarations.authority` rows/groups/memberships for `B3A` elected statutory role `{role_name}` (partition `{pid}`) requires a verified `nexus-partition-cosign-v1` attestation (`SPEC.md` §8.4, `MF-7`)"
                        ),
                    );
                }
            }
        }
    }
}

fn is_spec_delegable(spec: &RolePolicySpec) -> bool {
    spec.delegable == Some(true)
        || matches!(
            spec.deleg_mode,
            Some(DelegMode::Transfer | DelegMode::DualNotifiedGrant)
        )
        || spec.max_deleg_days.is_some_and(|d| d > 0)
}

type EnterpriseMembershipKey = (String, String, String, String, Option<String>);

fn collect_enterprise_b3a_memberships<'a>(
    ent: &'a EnterpriseBindingFile,
    b3a_roles: &BTreeMap<&'a str, (&RolePolicySpec, String)>,
) -> BTreeMap<&'a str, BTreeSet<EnterpriseMembershipKey>> {
    let mut out: BTreeMap<&'a str, BTreeSet<EnterpriseMembershipKey>> = BTreeMap::new();
    for acc in &ent.accounts {
        for mem in &acc.memberships {
            if let Some((&role_key, _)) = b3a_roles.get_key_value(mem.role.as_str()) {
                out.entry(role_key).or_default().insert((
                    acc.id.clone(),
                    mem.from.clone(),
                    mem.until.clone(),
                    mem.record.clone(),
                    mem.unit.clone(),
                ));
            }
        }
    }
    out
}

fn extract_role_from_subject<'a>(subject: &'a str, group_scheme: &str) -> Option<&'a str> {
    let (base, _) = split_optional_unit_suffix(subject)?;
    match_group_subject_against_scheme(base, group_scheme)
        .or_else(|| match_role_path_against_scheme(base, group_scheme))
        .map(|(_, _, role)| role)
}

fn extract_role_from_row_target<'a>(raw: &'a str, group_scheme: &str) -> Option<&'a str> {
    if let Some(inner) = raw
        .strip_prefix("Membership(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return extract_role_from_subject(inner, group_scheme).or(Some(inner));
    }
    if let Some(inner) = raw.strip_prefix("membership:") {
        return extract_role_from_subject(inner, group_scheme).or(Some(inner));
    }
    extract_role_from_subject(raw, group_scheme).or(Some(raw))
}

fn collect_authority_b3a_surface(
    kgen: &KernelGeneratedFile,
    group_scheme: &str,
    b3a_roles: &BTreeMap<String, String>,
) -> BTreeMap<String, BTreeSet<Vec<u8>>> {
    let mut out: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for row in &kgen.authority_rows {
        let mut matched_roles: BTreeSet<&str> = BTreeSet::new();
        if let Some(role) = extract_role_from_subject(&row.subject, group_scheme)
            && b3a_roles.contains_key(role)
        {
            matched_roles.insert(role);
        }
        if let Some(ref tr) = row.target_role
            && let Some(role) = extract_role_from_row_target(tr, group_scheme)
            && b3a_roles.contains_key(role)
        {
            matched_roles.insert(role);
        }
        for role in matched_roles {
            let mut key = b"row:".to_vec();
            key.extend_from_slice(&row.canonical_bytes);
            out.entry(role.to_owned()).or_default().insert(key);
        }
    }
    for subj in &kgen.authority_subjects {
        if matches!(
            subj.kind,
            AuthoritySubjectContext::GroupTarget | AuthoritySubjectContext::Limit
        ) && let Some(role) = extract_role_from_subject(&subj.subject, group_scheme)
            && b3a_roles.contains_key(role)
        {
            let tag = match subj.kind {
                AuthoritySubjectContext::GroupTarget => "group:",
                AuthoritySubjectContext::Limit => "limit:",
                _ => "subj:",
            };
            let mut key = tag.as_bytes().to_vec();
            key.extend_from_slice(subj.subject.as_bytes());
            out.entry(role.to_owned()).or_default().insert(key);
        }
    }
    if let Some(accounts) = kgen
        .authority_value
        .get("accounts")
        .and_then(serde_json::Value::as_array)
    {
        for acc in accounts {
            let acc_id = acc
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let acc_forge = acc
                .get("forge")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let Some(mems) = acc.get("memberships").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for mem in mems {
                let Some(subj) = mem.get("subject").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                if let Some(role) = extract_role_from_subject(subj, group_scheme)
                    && b3a_roles.contains_key(role)
                {
                    let mut rec = serde_json::Map::with_capacity(3);
                    rec.insert(
                        "account".to_owned(),
                        serde_json::Value::String(acc_id.to_owned()),
                    );
                    rec.insert(
                        "forge".to_owned(),
                        serde_json::Value::String(acc_forge.to_owned()),
                    );
                    rec.insert("membership".to_owned(), mem.clone());
                    let val = serde_json::Value::Object(rec);
                    let encoded = crate::canonical::canonical_json_bytes(&val)
                        .unwrap_or_else(|_| serde_json::to_vec(&val).unwrap_or_default());
                    let mut key = b"acct_mem:".to_vec();
                    key.extend_from_slice(&encoded);
                    out.entry(role.to_owned()).or_default().insert(key);
                }
            }
        }
    }
    for mem in &kgen.authority_membership_subjects {
        if let Some(role) = extract_role_from_subject(&mem.subject, group_scheme)
            && b3a_roles.contains_key(role)
        {
            let mut key = b"mem:".to_vec();
            key.extend_from_slice(mem.subject.as_bytes());
            out.entry(role.to_owned()).or_default().insert(key);
        }
    }
    out
}

fn unit_is_privileged_root(unit_id: &str, unit_specs: &BTreeMap<String, UnitPolicySpec>) -> bool {
    is_canonical_b4_root_unit(unit_id)
        || unit_specs
            .get(unit_id)
            .is_some_and(|spec| spec.privileged_root)
}

fn unit_subtree_flags(
    unit_id: &str,
    unit_specs: &BTreeMap<String, UnitPolicySpec>,
    statutory_partitions: &BTreeMap<String, PartitionDeclarationSpec>,
) -> (bool, bool) {
    let mut in_b3a = false;
    let mut in_b4 = false;
    let mut current = Some(unit_id);
    let max_hops = unit_specs.len().saturating_add(2);
    for _ in 0..max_hops {
        let Some(id) = current else {
            break;
        };
        let spec = unit_specs.get(id);
        let node_is_b3a = is_canonical_b3a_role(id)
            || spec.is_some_and(|s| {
                s.bucket == Some(RoleBucket::B3aElectedStatutory)
                    || s.statutory_partition.as_ref().is_some_and(|pid| {
                        statutory_partitions
                            .get(pid)
                            .is_none_or(|p| p.bucket.is_b3a())
                    })
            });
        if node_is_b3a {
            in_b3a = true;
        }
        if spec.is_some_and(|s| s.bucket == Some(RoleBucket::B4Tier0ControlPlane)) {
            in_b4 = true;
        }
        current = spec.and_then(|s| s.parent.as_deref());
    }
    (in_b3a, in_b4)
}

fn check_dynamic_units_for_tree<T>(
    doc: &LoadedDoc<T>,
    unit_specs: &BTreeMap<String, UnitPolicySpec>,
    statutory_partitions: &BTreeMap<String, PartitionDeclarationSpec>,
    templates: &[DynamicUnitTemplateSpec],
    authority_rows: &[crate::enterprise::KernelAuthorityRowSummary],
    findings: &mut Vec<ValidationFinding>,
) {
    // 1. Declared units with `kind: project` or `dynamic_children_allowed: true`.
    for (unit_id, spec) in unit_specs {
        let (in_b3a, in_b4) = unit_subtree_flags(unit_id, unit_specs, statutory_partitions);
        if spec.kind.is_project() {
            let parent_or_self_root = unit_is_privileged_root(unit_id, unit_specs)
                || spec
                    .parent
                    .as_deref()
                    .is_some_and(|p| unit_is_privileged_root(p, unit_specs));
            match classify_dynamic_unit_placement(true, in_b3a, in_b4, parent_or_self_root) {
                DynamicUnitPlacementVerdict::Admitted => {}
                DynamicUnitPlacementVerdict::ForbiddenUnderB3a => push_head(
                    findings,
                    doc,
                    &spec.pointer,
                    "dynamic-unit-forbidden-under-b3a",
                    "MF-7",
                    format!(
                        "dynamic project unit `{unit_id}` is strictly forbidden under a `B3A` elected statutory partition subtree (`FORBID_STATUTORY_PARTITION`, `SPEC.md` §8.4, `MF-7`)"
                    ),
                ),
                DynamicUnitPlacementVerdict::ForbiddenUnderB4OrRoot => push_head(
                    findings,
                    doc,
                    &spec.pointer,
                    "dynamic-unit-forbidden-under-b4",
                    "MF-7",
                    format!(
                        "dynamic project unit `{unit_id}` is strictly forbidden under a `B4` / Tier-0 or privileged root unit (`FORBID_TIER0_ROOT`, `SPEC.md` §8.4, `MF-7`)"
                    ),
                ),
            }
        }
        if spec.dynamic_children_allowed {
            let self_root = unit_is_privileged_root(unit_id, unit_specs);
            match classify_dynamic_unit_placement(true, in_b3a, in_b4, self_root) {
                DynamicUnitPlacementVerdict::Admitted => {}
                DynamicUnitPlacementVerdict::ForbiddenUnderB3a => push_head(
                    findings,
                    doc,
                    &join_pointer(&spec.pointer, "dynamic_children_allowed"),
                    "dynamic-unit-forbidden-under-b3a",
                    "MF-7",
                    format!(
                        "unit `{unit_id}` in a `B3A` elected statutory partition subtree must not enable `dynamic_children_allowed: true` (`FORBID_STATUTORY_PARTITION`, `SPEC.md` §8.4, `MF-7`)"
                    ),
                ),
                DynamicUnitPlacementVerdict::ForbiddenUnderB4OrRoot => push_head(
                    findings,
                    doc,
                    &join_pointer(&spec.pointer, "dynamic_children_allowed"),
                    "dynamic-unit-forbidden-under-b4",
                    "MF-7",
                    format!(
                        "unit `{unit_id}` (`B4` / Tier-0 or privileged root) must not enable `dynamic_children_allowed: true` (`FORBID_TIER0_ROOT`, `SPEC.md` §8.4, `MF-7`)"
                    ),
                ),
            }
        }
    }

    // 2. Dynamic project-unit templates (`dynamicUnitTemplates[]` / `dynamic_unit_templates[]`).
    for tpl in templates {
        let (in_b3a, in_b4) =
            unit_subtree_flags(&tpl.parent_unit, unit_specs, statutory_partitions);
        let parent_is_root = unit_is_privileged_root(&tpl.parent_unit, unit_specs);
        match classify_dynamic_unit_placement(true, in_b3a, in_b4, parent_is_root) {
            DynamicUnitPlacementVerdict::Admitted => {}
            DynamicUnitPlacementVerdict::ForbiddenUnderB3a => push_head(
                findings,
                doc,
                &join_pointer(&tpl.pointer, "parent_unit"),
                "dynamic-unit-forbidden-under-b3a",
                "MF-7",
                format!(
                    "dynamic unit template `{}` targets `parent_unit` `{}` inside a `B3A` elected statutory partition subtree (`FORBID_STATUTORY_PARTITION`, `SPEC.md` §8.4, `MF-7`)",
                    tpl.id, tpl.parent_unit
                ),
            ),
            DynamicUnitPlacementVerdict::ForbiddenUnderB4OrRoot => push_head(
                findings,
                doc,
                &join_pointer(&tpl.pointer, "parent_unit"),
                "dynamic-unit-forbidden-under-b4",
                "MF-7",
                format!(
                    "dynamic unit template `{}` targets `parent_unit` `{}` under a `B4` / Tier-0 or privileged root unit (`FORBID_TIER0_ROOT`, `SPEC.md` §8.4, `MF-7`)",
                    tpl.id, tpl.parent_unit
                ),
            ),
        }
    }

    // 3. `AdminUnitCreate` / `AdminUnitClose` rows targeting a `B3A` or `B4`/`alle` unit.
    for row in authority_rows {
        let is_unit_admin = row.action.as_deref().is_some_and(|a| {
            matches!(
                a,
                "AdminUnitCreate" | "AdminUnitClose" | "unit_create" | "unit_close"
            )
        });
        if !is_unit_admin {
            continue;
        }
        let target_unit = row
            .target_unit
            .as_deref()
            .or_else(|| split_optional_unit_suffix(&row.subject).and_then(|(_, unit)| unit));
        if let Some(unit_id) = target_unit {
            let (in_b3a, in_b4) = unit_subtree_flags(unit_id, unit_specs, statutory_partitions);
            let is_root = unit_is_privileged_root(unit_id, unit_specs);
            match classify_dynamic_unit_placement(true, in_b3a, in_b4, is_root) {
                DynamicUnitPlacementVerdict::Admitted => {}
                DynamicUnitPlacementVerdict::ForbiddenUnderB3a => push_head(
                    findings,
                    doc,
                    &row.pointer,
                    "dynamic-unit-forbidden-under-b3a",
                    "MF-7",
                    format!(
                        "`{}` row targeting unit `{unit_id}` inside a `B3A` statutory partition subtree is strictly forbidden (`FORBID_STATUTORY_PARTITION`, `SPEC.md` §8.4, `MF-7`)",
                        row.action.as_deref().unwrap_or("AdminUnitCreate")
                    ),
                ),
                DynamicUnitPlacementVerdict::ForbiddenUnderB4OrRoot => push_head(
                    findings,
                    doc,
                    &row.pointer,
                    "dynamic-unit-forbidden-under-b4",
                    "MF-7",
                    format!(
                        "`{}` row targeting `B4` / Tier-0 or privileged root unit `{unit_id}` is strictly forbidden (`FORBID_TIER0_ROOT`, `SPEC.md` §8.4, `MF-7`)",
                        row.action.as_deref().unwrap_or("AdminUnitCreate")
                    ),
                ),
            }
        }
    }
}

fn selectors_overlap_subset_or_superset(
    a: &BTreeMap<String, String>,
    b: &BTreeMap<String, String>,
) -> bool {
    let a_sub_b = a.iter().all(|(k, v)| b.get(k) == Some(v));
    let b_sub_a = b.iter().all(|(k, v)| a.get(k) == Some(v));
    a_sub_b || b_sub_a
}

fn check_binding_adapters_slots(
    base: &DeclarationSet,
    head: &DeclarationSet,
    findings: &mut Vec<ValidationFinding>,
) {
    if !base.is_empty_bootstrap() {
        check_binding_adapters_for_side(base, TreeSide::Base, findings);
    }
    check_binding_adapters_for_side(head, TreeSide::Head, findings);

    // Base-vs-head deletion rule (`SPEC.md` §8.5): deleting `adapters/<name>/` is refused unless
    // `adapter.yaml` was `disabled` at merge `base` AND `<name>` is absent from
    // `enterprise.adapters` and `declarations.adapters` on `head`.
    if !base.is_empty_bootstrap() {
        let mut base_names: BTreeSet<&str> = base
            .present_adapter_dirs
            .iter()
            .map(String::as_str)
            .collect();
        for name in base.adapters.keys() {
            base_names.insert(name.as_str());
        }
        for name in base_names {
            if head.present_adapter_dirs.contains(name) || head.adapters.contains_key(name) {
                if let (Some(base_ad), Some(head_ad)) = (
                    base.adapters
                        .get(name)
                        .and_then(|s| s.adapter_yaml.as_ref()),
                    head.adapters
                        .get(name)
                        .and_then(|s| s.adapter_yaml.as_ref()),
                ) {
                    if base_ad.doc.adapter.kind != head_ad.doc.adapter.kind {
                        push_head(
                            findings,
                            head_ad,
                            "/adapter/kind",
                            "adapter-kind-change-forbidden",
                            "W6",
                            format!(
                                "binding adapter `{name}` cannot mutate `adapter.kind` in place (`{}` -> `{}`); disable and delete it before creating a replacement (`SPEC.md` §8.5, `A9`)",
                                base_ad.doc.adapter.kind.as_str(),
                                head_ad.doc.adapter.kind.as_str()
                            ),
                        );
                    } else if let (Some(base_st), Some(head_st)) = (
                        base_ad.doc.adapter.database_storage.as_ref(),
                        head_ad.doc.adapter.database_storage.as_ref(),
                    ) && base_st != head_st
                    {
                        push_head(
                            findings,
                            head_ad,
                            "/adapter/databaseStorage",
                            "adapter-storage-change-forbidden",
                            "W6",
                            format!(
                                "binding adapter `{name}` cannot mutate `adapter.databaseStorage` in place (`size`/`storageClassName` on `StatefulSet.spec.volumeClaimTemplates` are immutable in Kubernetes; `SPEC.md` §8.5)"
                            ),
                        );
                    }
                }
                continue;
            }
            let was_disabled_at_base = base
                .adapters
                .get(name)
                .and_then(|s| s.adapter_yaml.as_ref())
                .is_some_and(|doc| doc.doc.adapter.lifecycle == AdapterLifecycle::Disabled);
            if !was_disabled_at_base {
                findings.push(ValidationFinding::new(
                    "adapter-delete-requires-disabled-base",
                    TreeSide::Head,
                    format!("adapters/{name}/adapter.yaml"),
                    1,
                    1,
                    "W36",
                    format!(
                        "binding adapter `{name}` cannot be deleted unless `adapters/{name}/adapter.yaml` has `lifecycle: disabled` on merge `base` (`SPEC.md` §8.5)"
                    ),
                ));
            }
            if let Some(ent) = head.enterprise.as_ref()
                && ent.doc.adapters.contains_key(name)
            {
                push_head(
                    findings,
                    ent,
                    &join_pointer("/enterprise/adapters", name),
                    "adapter-delete-still-referenced-enterprise",
                    "W38",
                    format!(
                        "binding adapter `{name}` cannot be deleted while still referenced in `enterprise.adapters.{name}` (`SPEC.md` §8.5)"
                    ),
                );
            }
            if let Some(kgen) = head.kernel_generated.as_ref()
                && kgen.doc.adapters.contains_key(name)
            {
                push_head(
                    findings,
                    kgen,
                    &join_pointer("/declarations/adapters", name),
                    "adapter-delete-still-referenced-kernel",
                    "W38",
                    format!(
                        "binding adapter `{name}` cannot be deleted while still referenced in `declarations.adapters.{name}` (`SPEC.md` §8.5)"
                    ),
                );
            }
        }
    }
}

fn check_binding_adapters_for_side(
    set: &DeclarationSet,
    side: TreeSide,
    findings: &mut Vec<ValidationFinding>,
) {
    let core = set
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref());
    let core_adapters = core.and_then(|c| c.adapters.as_ref());

    if set.has_adapters_entries && core_adapters.is_none() {
        let (code, msg) = if core.is_none() {
            (
                "adapters-slot-requires-core",
                "`adapters/` is forbidden when `installation.core` is absent (standalone mode) or invalid (`SPEC.md` §8.5)",
            )
        } else {
            (
                "adapters-slot-requires-core-adapters",
                "`adapters/` is forbidden when `installation.core.adapters` is absent or invalid (`SPEC.md` §8.5)",
            )
        };
        findings.push(ValidationFinding::new(
            code, side, "adapters", 1, 1, "W6", msg,
        ));
    }

    if core_adapters.is_none() {
        if let Some(ent) = set.enterprise.as_ref() {
            for name in ent.doc.adapters.keys() {
                push_side(
                    findings,
                    side,
                    ent,
                    &join_pointer("/enterprise/adapters", name),
                    "enterprise-adapter-requires-core-adapters",
                    "W6",
                    format!(
                        "`enterprise.adapters.{name}` requires `installation.core.adapters` (`SPEC.md` §8.5)"
                    ),
                );
            }
        }
        if let Some(kgen) = set.kernel_generated.as_ref() {
            for name in kgen.doc.adapters.keys() {
                push_side(
                    findings,
                    side,
                    kgen,
                    &join_pointer("/declarations/adapters", name),
                    "kernel-adapter-requires-core-adapters",
                    "W6",
                    format!(
                        "`declarations.adapters.{name}` requires `installation.core.adapters` (`SPEC.md` §8.5)"
                    ),
                );
            }
        }
        return;
    }

    let (Some(inst_doc), Some(core), Some(core_adapters)) =
        (set.installation.as_ref(), core, core_adapters)
    else {
        return;
    };
    let inst = &inst_doc.doc.installation;

    // 1. Validate `installation.core.adapters` registry mirroring, nodeSelector disjointness, and
    //    optional `credentialGateway` isolation (`SPEC.md` §8.5).
    if let Some(reg_auth) = url_authority(&inst.registry.url) {
        let reg_prefix = url_path_prefix(&inst.registry.url);
        let chart_ok = oci_chart_authority(&core_adapters.adapter_chart) == Some(reg_auth)
            && oci_chart_repo_path(&core_adapters.adapter_chart)
                .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
        if !chart_ok {
            push_side(
                findings,
                side,
                inst_doc,
                "/installation/core/adapters/adapterChart",
                "adapter-registry-host-mismatch",
                "W31",
                format!(
                    "`installation.core.adapters.adapterChart` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.5)",
                    inst.registry.url
                ),
            );
        }
        let helper_ok = pinned_image_authority(&core_adapters.spiffe_helper_image)
            == Some(reg_auth)
            && pinned_image_repo_path(&core_adapters.spiffe_helper_image)
                .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
        if !helper_ok {
            push_side(
                findings,
                side,
                inst_doc,
                "/installation/core/adapters/spiffeHelperImage",
                "adapter-registry-host-mismatch",
                "W31",
                format!(
                    "`installation.core.adapters.spiffeHelperImage` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.5)",
                    inst.registry.url
                ),
            );
        }
    }

    if selectors_overlap_subset_or_superset(
        &core_adapters.node_selector,
        &inst.pools.shared.node_selector,
    ) {
        push_side(
            findings,
            side,
            inst_doc,
            "/installation/core/adapters/nodeSelector",
            "adapter-node-selector-overlaps-shared-pool",
            "W6",
            "`installation.core.adapters.nodeSelector` must be disjoint from `installation.pools.shared.nodeSelector` (neither equal, subset, nor superset; `SPEC.md` §8.5)",
        );
    }
    if selectors_overlap_subset_or_superset(
        &core_adapters.node_selector,
        &inst.pools.control_plane.node_selector,
    ) {
        push_side(
            findings,
            side,
            inst_doc,
            "/installation/core/adapters/nodeSelector",
            "adapter-node-selector-overlaps-control-plane-pool",
            "W6",
            "`installation.core.adapters.nodeSelector` must be disjoint from `installation.pools.controlPlane.nodeSelector` (neither equal, subset, nor superset; `SPEC.md` §8.5)",
        );
    }

    let pool_label_key = format!("{}/pool", inst.label_prefix);
    if let Some(adapter_pool_val) = core_adapters.node_selector.get(&pool_label_key) {
        if inst.pools.shared.node_selector.get(&pool_label_key) == Some(adapter_pool_val) {
            push_side(
                findings,
                side,
                inst_doc,
                "/installation/core/adapters/nodeSelector",
                "adapter-node-selector-pool-collision",
                "W6",
                format!(
                    "`installation.core.adapters.nodeSelector[\"{pool_label_key}\"]` must not equal `installation.pools.shared.nodeSelector`'s value (`SPEC.md` §8.5)"
                ),
            );
        }
        if inst.pools.control_plane.node_selector.get(&pool_label_key) == Some(adapter_pool_val) {
            push_side(
                findings,
                side,
                inst_doc,
                "/installation/core/adapters/nodeSelector",
                "adapter-node-selector-pool-collision",
                "W6",
                format!(
                    "`installation.core.adapters.nodeSelector[\"{pool_label_key}\"]` must not equal `installation.pools.controlPlane.nodeSelector`'s value (`SPEC.md` §8.5)"
                ),
            );
        }
        if let Some(tombs) = set.tombstones.as_ref()
            && tombs.doc.tombstones.iter().any(|t| t == adapter_pool_val)
        {
            push_side(
                findings,
                side,
                inst_doc,
                "/installation/core/adapters/nodeSelector",
                "adapter-node-selector-tombstoned-stream-collision",
                "W6",
                format!(
                    "`installation.core.adapters.nodeSelector[\"{pool_label_key}\"]` (`{adapter_pool_val}`) collides with a tombstoned Stream name (`SPEC.md` §8.5)"
                ),
            );
        }
        for stream_entry in &set.streams {
            let s = &stream_entry.loaded.doc.stream;
            if s.name == *adapter_pool_val {
                let code = if s.pool == PoolKind::Own {
                    "stream-own-pool-collides-with-adapter-pool"
                } else {
                    "adapter-node-selector-stream-collision"
                };
                push_side(
                    findings,
                    side,
                    &stream_entry.loaded,
                    "/stream/name",
                    code,
                    "W6",
                    format!(
                        "Stream `{}` collides with `installation.core.adapters.nodeSelector[\"{pool_label_key}\"]` (`SPEC.md` §8.5)",
                        s.name
                    ),
                );
            }
        }
    }

    if let Some(ref cgw) = core_adapters.credential_gateway {
        let cgw_p = "/installation/core/adapters/credentialGateway";
        if cgw.gateway_name == core.gateway.gateway_name {
            push_side(
                findings,
                side,
                inst_doc,
                &join_pointer(cgw_p, "gatewayName"),
                "credential-gateway-name-collision",
                "W9",
                "`credentialGateway.gatewayName` must be distinct from `installation.core.gateway.gatewayName` (`SPEC.md` §8.5)",
            );
        }
        if cgw.service == core.gateway.service {
            push_side(
                findings,
                side,
                inst_doc,
                &join_pointer(cgw_p, "service"),
                "credential-gateway-service-collision",
                "W9",
                "`credentialGateway.service` must be distinct from `installation.core.gateway.service` (`SPEC.md` §8.5)",
            );
        }
        let cgw_ns = namespace_prefix(&cgw.service);
        let core_gw_ns = namespace_prefix(&core.gateway.service);
        if cgw_ns == core_gw_ns {
            let has_conflicting_key = cgw
                .pod_selector
                .iter()
                .any(|(k, v)| core.gateway.pod_selector.get(k).is_some_and(|cv| cv != v));
            if !has_conflicting_key {
                push_side(
                    findings,
                    side,
                    inst_doc,
                    &join_pointer(cgw_p, "podSelector"),
                    "credential-gateway-pod-selector-not-disjoint",
                    "W9",
                    "`credentialGateway.podSelector` must share a conflicting label key with `installation.core.gateway.podSelector` when sharing a namespace (`SPEC.md` §8.5)",
                );
            }
        }
        let mut forbidden_ns: BTreeSet<&str> = BTreeSet::from([
            "default",
            inst.controller.namespace.as_str(),
            inst.delivery.namespace.as_str(),
            namespace_prefix(&inst.entry.gateway),
            inst.entry.data_plane_namespace.as_str(),
            inst.host.dns.namespace.as_str(),
            namespace_prefix(&core.kernel.service),
            namespace_prefix(&core.telemetry.service),
            namespace_prefix(&core.spiffe_trust_bundle_config_map),
        ]);
        if let IdentityTarget::InCluster { ref service, .. } = inst.identity.target {
            forbidden_ns.insert(namespace_prefix(service));
        }
        if cgw_ns.starts_with(STREAM_NAMESPACE_PREFIX)
            || cgw_ns.starts_with(ADAPTER_NAMESPACE_PREFIX)
            || cgw_ns.starts_with("kube-")
            || forbidden_ns.contains(cgw_ns)
        {
            push_side(
                findings,
                side,
                inst_doc,
                &join_pointer(cgw_p, "service"),
                "credential-gateway-forbidden-namespace",
                "W9",
                format!(
                    "`credentialGateway.service` namespace `{cgw_ns}` targets a forbidden system/stream/adapter namespace (`SPEC.md` §8.5)"
                ),
            );
        }
        if let Some(ref sid) = cgw.spiffe_id {
            let sid_ptr = join_pointer(cgw_p, "spiffeId");
            if spiffe_trust_domain(sid) != Some(core.trust_domain.as_str()) {
                push_side(
                    findings,
                    side,
                    inst_doc,
                    &sid_ptr,
                    "credential-gateway-foreign-spiffe-id",
                    "W31",
                    format!(
                        "`credentialGateway.spiffeId` must lie under `spiffe://{}/` (`SPEC.md` §8.5)",
                        core.trust_domain
                    ),
                );
            }
            if spiffe_path(sid).is_some_and(|p| {
                p == "/stream"
                    || p.starts_with("/stream/")
                    || p == "/adapter"
                    || p.starts_with("/adapter/")
                    || p == "/scheduler"
                    || p.starts_with("/scheduler/")
            }) || sid == &core.kernel_spiffe_id
                || sid == &core.controller_spiffe_id
            {
                push_side(
                    findings,
                    side,
                    inst_doc,
                    &sid_ptr,
                    "credential-gateway-reserved-spiffe-id",
                    "W31",
                    "`credentialGateway.spiffeId` must not use `/stream`, `/adapter`, `/scheduler`, `kernelSpiffeId`, or `controllerSpiffeId` (`SPEC.md` §§8.5, 8.6)",
                );
            }
        }
    }

    // 2. Exact 1-to-1 `{name, port, kind?}` parity between `installation.core.adapters.declared[]`
    //    and `adapters/<name>/adapter.yaml` (`SPEC.md` §8.5, `W38`).
    let mut declared_map: BTreeMap<&str, (usize, u16, Option<AdapterKind>)> = BTreeMap::new();
    for (idx, decl) in core_adapters.declared.iter().enumerate() {
        declared_map.insert(decl.name.as_str(), (idx, decl.port, decl.kind));
    }

    for (idx, decl) in core_adapters.declared.iter().enumerate() {
        let dp = join_index("/installation/core/adapters/declared", idx);
        match set.adapters.get(&decl.name) {
            None => {
                if !set.present_adapter_dirs.contains(&decl.name) {
                    push_side(
                        findings,
                        side,
                        inst_doc,
                        &dp,
                        "declared-adapter-missing-declaration",
                        "W38",
                        format!(
                            "`installation.core.adapters.declared[{idx}]` declares adapter `{}` but `adapters/{}/adapter.yaml` is missing (`SPEC.md` §8.5)",
                            decl.name, decl.name
                        ),
                    );
                }
            }
            Some(slot) => {
                if let Some(ref ad_doc) = slot.adapter_yaml {
                    if ad_doc.doc.adapter.port != decl.port {
                        push_side(
                            findings,
                            side,
                            ad_doc,
                            "/adapter/port",
                            "adapter-declared-port-mismatch",
                            "W38",
                            format!(
                                "`adapters/{}/adapter.yaml` port {} disagrees with `installation.core.adapters.declared` port {} (`SPEC.md` §8.5)",
                                decl.name, ad_doc.doc.adapter.port, decl.port
                            ),
                        );
                    }
                    if let Some(expected_kind) = decl.kind
                        && ad_doc.doc.adapter.kind != expected_kind
                    {
                        push_side(
                            findings,
                            side,
                            ad_doc,
                            "/adapter/kind",
                            "adapter-declared-kind-mismatch",
                            "W38",
                            format!(
                                "`adapters/{}/adapter.yaml` kind `{}` disagrees with `installation.core.adapters.declared` kind `{}` (`SPEC.md` §8.5)",
                                decl.name,
                                ad_doc.doc.adapter.kind.as_str(),
                                expected_kind.as_str()
                            ),
                        );
                    }
                }
            }
        }
    }

    // Build forbidden system namespace set for `extraCallers[]` checks.
    let mut forbidden_caller_ns: BTreeSet<&str> = BTreeSet::from([
        "default",
        inst.controller.namespace.as_str(),
        inst.delivery.namespace.as_str(),
        namespace_prefix(&inst.entry.gateway),
        inst.entry.data_plane_namespace.as_str(),
        inst.host.dns.namespace.as_str(),
        namespace_prefix(&core.gateway.service),
        namespace_prefix(&core.telemetry.service),
        namespace_prefix(&core.spiffe_trust_bundle_config_map),
    ]);
    if let IdentityTarget::InCluster { ref service, .. } = inst.identity.target {
        forbidden_caller_ns.insert(namespace_prefix(service));
    }

    // 3. Per-adapter slot validation (registry mirroring, credentialGateway for `kind: gateway`,
    //    `extraCallers[]` isolation, active requires binding+keys, `kind: reference-pg` requires
    //    `level == 0`, declared[] membership).
    let reg_auth_opt = url_authority(&inst.registry.url);
    let reg_prefix = url_path_prefix(&inst.registry.url);

    for (name, slot) in &set.adapters {
        if !declared_map.contains_key(name.as_str()) {
            if let Some(ref ad_doc) = slot.adapter_yaml {
                push_side(
                    findings,
                    side,
                    ad_doc,
                    "/adapter/name",
                    "adapter-missing-from-installation-declared",
                    "W38",
                    format!(
                        "`adapters/{name}/adapter.yaml` is absent from `installation.core.adapters.declared` (`SPEC.md` §8.5)"
                    ),
                );
            } else {
                findings.push(ValidationFinding::new(
                    "adapter-missing-from-installation-declared",
                    side,
                    format!("adapters/{name}/adapter.yaml"),
                    1,
                    1,
                    "W38",
                    format!(
                        "`adapters/{name}/` is absent from `installation.core.adapters.declared` (`SPEC.md` §8.5)"
                    ),
                ));
            }
        }

        if let Some(ref ad_doc) = slot.adapter_yaml {
            let ad = &ad_doc.doc.adapter;
            if let Some(reg_auth) = reg_auth_opt {
                let img_ok = pinned_image_authority(&ad.image) == Some(reg_auth)
                    && pinned_image_repo_path(&ad.image)
                        .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
                if !img_ok {
                    push_side(
                        findings,
                        side,
                        ad_doc,
                        "/adapter/image",
                        "adapter-registry-host-mismatch",
                        "W31",
                        format!(
                            "`adapters/{name}/adapter.yaml` `adapter.image` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.5)",
                            inst.registry.url
                        ),
                    );
                }
                if let Some(ref db_image) = ad.database_image {
                    let db_img_ok = pinned_image_authority(db_image) == Some(reg_auth)
                        && pinned_image_repo_path(db_image)
                            .is_some_and(|repo| repo_matches_registry_prefix(repo, reg_prefix));
                    if !db_img_ok {
                        push_side(
                            findings,
                            side,
                            ad_doc,
                            "/adapter/databaseImage",
                            "adapter-registry-host-mismatch",
                            "W31",
                            format!(
                                "`adapters/{name}/adapter.yaml` `adapter.databaseImage` must be mirrored under `installation.registry.url` (`{}`) (`SPEC.md` §8.5)",
                                inst.registry.url
                            ),
                        );
                    }
                }
            }

            if ad.kind == AdapterKind::Gateway && core_adapters.credential_gateway.is_none() {
                push_side(
                    findings,
                    side,
                    ad_doc,
                    "/adapter/kind",
                    "gateway-adapter-missing-credential-gateway",
                    "W9",
                    format!(
                        "`adapters/{name}/adapter.yaml` uses `kind: gateway`, which requires `installation.core.adapters.credentialGateway` (`SPEC.md` §8.5)"
                    ),
                );
            }

            for (c_idx, caller) in ad.extra_callers.iter().enumerate() {
                let cp = join_index("/adapter/extraCallers", c_idx);
                if caller.namespace.starts_with(STREAM_NAMESPACE_PREFIX)
                    || caller.namespace.starts_with(ADAPTER_NAMESPACE_PREFIX)
                    || caller
                        .namespace
                        .starts_with(crate::SCHEDULER_NAMESPACE_PREFIX)
                    || caller.namespace.starts_with("kube-")
                    || forbidden_caller_ns.contains(caller.namespace.as_str())
                {
                    push_side(
                        findings,
                        side,
                        ad_doc,
                        &join_pointer(&cp, "namespace"),
                        "adapter-extra-caller-forbidden-namespace",
                        "W9",
                        format!(
                            "`adapters/{name}/adapter.yaml` `extraCallers[{c_idx}].namespace` (`{}`) targets a forbidden stream/adapter/scheduler/system namespace (`SPEC.md` §8.5)",
                            caller.namespace
                        ),
                    );
                }
                if let Some(ref sid) = caller.spiffe_id {
                    let sp = join_pointer(&cp, "spiffeId");
                    if spiffe_trust_domain(sid) != Some(core.trust_domain.as_str()) {
                        push_side(
                            findings,
                            side,
                            ad_doc,
                            &sp,
                            "adapter-extra-caller-foreign-spiffe-id",
                            "W31",
                            format!(
                                "`adapters/{name}/adapter.yaml` `extraCallers[{c_idx}].spiffeId` must lie under `spiffe://{}/` (`SPEC.md` §8.5)",
                                core.trust_domain
                            ),
                        );
                    }
                    if spiffe_path(sid).is_some_and(|p| {
                        let pl = p.to_ascii_lowercase();
                        pl == "/stream"
                            || pl.starts_with("/stream/")
                            || pl == "/adapter"
                            || pl.starts_with("/adapter/")
                            || pl == "/scheduler"
                            || pl.starts_with("/scheduler/")
                    }) || sid == &core.kernel_spiffe_id
                        || sid == &core.controller_spiffe_id
                    {
                        push_side(
                            findings,
                            side,
                            ad_doc,
                            &sp,
                            "adapter-extra-caller-reserved-spiffe-id",
                            "W31",
                            format!(
                                "`adapters/{name}/adapter.yaml` `extraCallers[{c_idx}].spiffeId` must not use `/stream`, `/adapter`, `/scheduler`, `kernelSpiffeId`, or `controllerSpiffeId` (`SPEC.md` §8.5)"
                            ),
                        );
                    }
                }
            }

            if ad.lifecycle == AdapterLifecycle::Active {
                if !slot.has_binding_json {
                    push_side(
                        findings,
                        side,
                        ad_doc,
                        "/adapter/lifecycle",
                        "active-adapter-missing-binding-json",
                        "W38",
                        format!(
                            "`adapters/{name}/adapter.yaml` has `lifecycle: active` but `adapters/{name}/binding.json` is missing (`SPEC.md` §8.5)"
                        ),
                    );
                }
                if !slot.has_keys_json {
                    push_side(
                        findings,
                        side,
                        ad_doc,
                        "/adapter/lifecycle",
                        "active-adapter-missing-keys-json",
                        "W38",
                        format!(
                            "`adapters/{name}/adapter.yaml` has `lifecycle: active` but `adapters/{name}/keys.json` is missing (`SPEC.md` §8.5)"
                        ),
                    );
                }
            }

            if ad.kind == AdapterKind::ReferencePg
                && let Some(ref b_doc) = slot.binding_json
                && b_doc.level != 0
            {
                findings.push(ValidationFinding::new(
                    "reference-pg-requires-level-zero",
                    side,
                    format!("adapters/{name}/binding.json"),
                    1,
                    1,
                    "W6",
                    format!(
                        "`kind: reference-pg` requires `binding.json` `level == 0`, got `level: {}` (`level >= 1` requires `schema-pg`, `schema-pg-rds`, or `gateway`; `SPEC.md` §8.5)",
                        b_doc.level
                    ),
                ));
            }
        }
    }

    // 4. Forward parity: `enterprise.adapters.<n>` -> `adapters/<n>/adapter.yaml` (`at` and `path`).
    if let Some(ent_doc) = set.enterprise.as_ref() {
        for (name, ent_ad) in &ent_doc.doc.adapters {
            let base_ptr = join_pointer("/enterprise/adapters", name);
            let Some(ad_doc) = set.adapters.get(name).and_then(|s| s.adapter_yaml.as_ref()) else {
                push_side(
                    findings,
                    side,
                    ent_doc,
                    &base_ptr,
                    "enterprise-adapter-missing-slot",
                    "W38",
                    format!(
                        "`enterprise.adapters.{name}` has no matching `adapters/{name}/adapter.yaml` declaration (`SPEC.md` §8.5)"
                    ),
                );
                continue;
            };
            let port = ad_doc.doc.adapter.port;
            let short_at = format!("adapter.adapter-{name}.svc:{port}");
            let fqdn_at = format!("adapter.adapter-{name}.svc.cluster.local:{port}");
            match ent_ad.at.as_deref() {
                Some(at) if at == short_at || at == fqdn_at => {}
                _ => push_side(
                    findings,
                    side,
                    ent_doc,
                    &join_pointer(&base_ptr, "at"),
                    "enterprise-adapter-at-mismatch",
                    "W38",
                    format!(
                        "`enterprise.adapters.{name}.at` must equal `{short_at}` (or `{fqdn_at}`) (`SPEC.md` §8.5)"
                    ),
                ),
            }
            let expected_path = format!("adapter/{name}");
            match ent_ad.path.as_deref() {
                Some(p) if p == expected_path => {}
                _ => push_side(
                    findings,
                    side,
                    ent_doc,
                    &join_pointer(&base_ptr, "path"),
                    "enterprise-adapter-path-mismatch",
                    "W38",
                    format!(
                        "`enterprise.adapters.{name}.path` must equal `{expected_path}` (`SPEC.md` §8.5)"
                    ),
                ),
            }
        }
    }

    // 5. Forward parity: `declarations.adapters.<n>` -> `adapters/<n>/*` and `declarations.bindings[]`.
    if let Some(kgen_doc) = set.kernel_generated.as_ref() {
        for (name, k_ad) in &kgen_doc.doc.adapters {
            let base_ptr = join_pointer("/declarations/adapters", name);
            let Some(slot) = set.adapters.get(name) else {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &base_ptr,
                    "kernel-adapter-missing-slot",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}` has no matching `adapters/{name}/adapter.yaml` declaration (`SPEC.md` §8.5)"
                    ),
                );
                continue;
            };
            let Some(ref ad_doc) = slot.adapter_yaml else {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &base_ptr,
                    "kernel-adapter-missing-slot",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}` has no valid `adapters/{name}/adapter.yaml` declaration (`SPEC.md` §8.5)"
                    ),
                );
                continue;
            };
            let port = ad_doc.doc.adapter.port;
            let short_at = format!("adapter.adapter-{name}.svc:{port}");
            let fqdn_at = format!("adapter.adapter-{name}.svc.cluster.local:{port}");
            if k_ad.at != short_at && k_ad.at != fqdn_at {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &join_pointer(&base_ptr, "at"),
                    "kernel-adapter-at-mismatch",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}.at` (`{}`) must equal `{short_at}` (or `{fqdn_at}`) (`SPEC.md` §8.5)",
                        k_ad.at
                    ),
                );
            }
            if let Some(ent_doc) = set.enterprise.as_ref()
                && let Some(ent_ad) = ent_doc.doc.adapters.get(name)
                && let Some(ref ent_at) = ent_ad.at
                && ent_at != &k_ad.at
            {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &join_pointer(&base_ptr, "at"),
                    "kernel-enterprise-adapter-at-mismatch",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}.at` (`{}`) must equal `enterprise.adapters.{name}.at` (`{ent_at}`) (`SPEC.md` §8.5)",
                        k_ad.at
                    ),
                );
            }
            let expected_id = format!("spiffe://{}/adapter/{name}", core.trust_domain);
            if k_ad.id != expected_id {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &join_pointer(&base_ptr, "id"),
                    "kernel-adapter-id-mismatch",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}.id` (`{}`) must equal `{expected_id}` (`SPEC.md` §8.5)",
                        k_ad.id
                    ),
                );
            }
            if !slot.has_binding_json {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &base_ptr,
                    "kernel-adapter-missing-binding-json",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}` requires `adapters/{name}/binding.json` (`SPEC.md` §8.5)"
                    ),
                );
            }
            if !slot.has_keys_json {
                push_side(
                    findings,
                    side,
                    kgen_doc,
                    &base_ptr,
                    "kernel-adapter-missing-keys-json",
                    "W38",
                    format!(
                        "`declarations.adapters.{name}` requires `adapters/{name}/keys.json` (`SPEC.md` §8.5)"
                    ),
                );
            }

            // Require a `declarations.bindings[]` entry naming `name` in `backends[].adapter` whose
            // canonical JSON equals `adapters/<name>/binding.json` byte-for-byte.
            if let Some(ref b_doc) = slot.binding_json {
                let matching: Vec<_> = kgen_doc
                    .doc
                    .bindings
                    .iter()
                    .filter(|kb| kb.backend_adapters.iter().any(|a| a == name))
                    .collect();
                if matching.is_empty() {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        "/declarations/bindings",
                        "kernel-bindings-missing-adapter-entry",
                        "W38",
                        format!(
                            "`declarations.adapters.{name}` requires a matching `SystemBinding` in `declarations.bindings[]` naming `{name}` in `backends[].adapter` (`SPEC.md` §8.5)"
                        ),
                    );
                } else if !matching.iter().any(|kb| {
                    kb.canonical_bytes.as_deref() == Some(b_doc.canonical_bytes.as_slice())
                }) {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        "/declarations/bindings",
                        "kernel-binding-json-parity-mismatch",
                        "W38",
                        format!(
                            "`declarations.bindings[]` entry for adapter `{name}` disagrees with `adapters/{name}/binding.json` canonical JSON (`SPEC.md` §8.5)"
                        ),
                    );
                }
            }
        }

        // Also enforce canonical JSON parity and `level == 0` for `kind: reference-pg` on EVERY
        // `declarations.bindings[]` entry naming an adapter in `backends[].adapter` or matching
        // `binding.json.name` (`SPEC.md` §8.5 line 607).
        for kb in &kgen_doc.doc.bindings {
            let bp = join_index("/declarations/bindings", kb.index);
            for (name, slot) in &set.adapters {
                let names_adapter = kb.backend_adapters.iter().any(|a| a == name);
                let matches_binding_name = slot
                    .binding_json
                    .as_ref()
                    .is_some_and(|b| kb.name.as_deref() == Some(b.name.as_str()));
                if !names_adapter && !matches_binding_name {
                    continue;
                }
                if let Some(ref ad_doc) = slot.adapter_yaml
                    && ad_doc.doc.adapter.kind == AdapterKind::ReferencePg
                    && kb.level != Some(0)
                {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        &join_pointer(&bp, "level"),
                        "reference-pg-requires-level-zero",
                        "W6",
                        format!(
                            "`declarations.bindings[{}]` targets `kind: reference-pg` adapter `{name}` and requires `level == 0` (`SPEC.md` §8.5)",
                            kb.index
                        ),
                    );
                }
                if let Some(ref b_doc) = slot.binding_json
                    && kb.canonical_bytes.as_deref() != Some(b_doc.canonical_bytes.as_slice())
                {
                    push_side(
                        findings,
                        side,
                        kgen_doc,
                        &bp,
                        "kernel-binding-json-parity-mismatch",
                        "W38",
                        format!(
                            "`declarations.bindings[{}]` canonical JSON disagrees with `adapters/{name}/binding.json` (`SPEC.md` §8.5)",
                            kb.index
                        ),
                    );
                }
            }
        }
    }

    // 6. Reverse parity (`adapters/<n>/*` -> `declarations.adapters` and `enterprise.adapters`):
    //    Whenever `enterprise/` or `kernel/` is present on that side, every `adapters/<n>/`
    //    carrying `binding.json` or `keys.json` OR having `lifecycle: active` MUST appear in BOTH
    //    `declarations.adapters.<n>` and `enterprise.adapters.<n>` (`SPEC.md` §8.5).
    if set.has_enterprise_entries || set.has_kernel_entries {
        for (name, slot) in &set.adapters {
            let is_active = slot
                .adapter_yaml
                .as_ref()
                .is_some_and(|doc| doc.doc.adapter.lifecycle == AdapterLifecycle::Active);
            let has_bind_files = slot.has_binding_json || slot.has_keys_json;
            if !is_active && !has_bind_files {
                continue;
            }
            let in_enterprise = set
                .enterprise
                .as_ref()
                .is_some_and(|e| e.doc.adapters.contains_key(name));
            if !in_enterprise {
                let path = format!("adapters/{name}/adapter.yaml");
                findings.push(ValidationFinding::new(
                    "adapter-missing-from-enterprise-adapters",
                    side,
                    path,
                    1,
                    1,
                    "W38",
                    format!(
                        "`adapters/{name}/` (active or carrying binding/keys JSON) must be declared in `enterprise.adapters.{name}` when `enterprise/` or `kernel/` is present (`SPEC.md` §8.5)"
                    ),
                ));
            }
            let in_kernel = set
                .kernel_generated
                .as_ref()
                .is_some_and(|k| k.doc.adapters.contains_key(name));
            if !in_kernel {
                let path = format!("adapters/{name}/adapter.yaml");
                findings.push(ValidationFinding::new(
                    "adapter-missing-from-kernel-adapters",
                    side,
                    path,
                    1,
                    1,
                    "W38",
                    format!(
                        "`adapters/{name}/` (active or carrying binding/keys JSON) must be declared in `kernel/enterprise.generated.yaml` `declarations.adapters.{name}` when `enterprise/` or `kernel/` is present (`SPEC.md` §8.5)"
                    ),
                ));
            }
        }
    }
}

fn namespace_prefix(namespaced: &str) -> &str {
    namespaced.split('/').next().unwrap_or("")
}

fn targets_stream_cluster_service(raw_url: &str) -> bool {
    is_stream_cluster_service_url(raw_url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declarations::{
        validate_installation_value, validate_stream_value, validate_tombstones_value,
    };
    use crate::strict_yaml::parse_strict_yaml_with_spans;

    fn sample_installation_yaml() -> &'static str {
        r#"
schema: workspaces/v1
installation:
  name: sample-eu
  factory: sample-factory
  modelTokensPerDay: 10000000
  capacity:
    cpu: "10"
    memory: 16Gi
  identity:
    issuer: https://id.sample.example.org/oidc
    service: id-sys/idp-http
    port: 8443
    podSelector:
      app: idp
    adminUrl: https://id.sample.example.org/admin
    tokenProxyPath: /oidc/token
    groupClaim: groups
    groupScheme: /{factory}/{stream}/{role}
  git:
    declarationRepo: https://git.sample.example.org/org/decl.git
    apiUrl: https://git.sample.example.org/api/v1
    provider: forgejo
    statusContext: workspace
  delivery:
    namespace: delivery-sys
    podSelector:
      app: delivery
    catalogSources:
      - oci://reg.sample.example.org/catalog
  controller:
    namespace: ctrl-sys
    podSelector:
      app: ctrl
    serviceAccount: ctrl-sa
    identityClientId: ctrl-client
    webhookSecretName: hook-secret
  registry:
    url: oci://reg.sample.example.org/mirror
  core:
    kernel:
      service: kern-sys/kernel-api
      port: 8443
      podSelector:
        app: kernel
    gateway:
      service: gw-sys/gateway
      port: 8080
      podSelector:
        app: gateway
      gatewayName: model-gateway
      hostedBackend: hosted-models
      selfHostedBackend: self-hosted-models
      identityBackend: identity-token
      tokenLimitService:
        name: token-rls
        port: 8081
        domain: sample-tokens
    telemetry:
      service: obs-sys/otel
      port: 4317
      podSelector:
        app: otel
    kernelAudience: sample-kernel
    trustDomain: trust.sample.example.org
    kernelSpiffeId: spiffe://trust.sample.example.org/core/kernel
    controllerSpiffeId: spiffe://trust.sample.example.org/core/controller
    spiffeTrustBundleConfigMap: trust-sys/bundle
    metricsQuery: https://metrics.sample.example.org/api/v1/query
    usageKinds:
      cpu: {name: host_cpu, unit: mcpu-s}
      memory: {name: host_mem, unit: mib-s}
      storage: {name: host_vol, unit: gib-h}
      ownNode: {name: host_node, unit: node-s}
  entry:
    gateway: entry-sys/gw
    dataPlaneNamespace: entry-sys
    podSelector:
      app: entry
    domain: ws.sample.example.org
  host:
    apiServerEgress: cniEntity
    cniPolicyKind: CiliumNetworkPolicy
    dns:
      namespace: kube-system
      podSelector:
        k8s-app: kube-dns
      port: 53
  storage:
    controlPlaneClass: gp3-retain
    volumeSnapshotClass: vsc-delete
  rings:
    "0":
      vclusterChart: oci://reg.sample.example.org/mirror/vcluster:0.37.7@sha256:1111111111111111111111111111111111111111111111111111111111111111
      boundaryChart: oci://reg.sample.example.org/mirror/boundary:0.1.0@sha256:2222222222222222222222222222222222222222222222222222222222222222
      kubernetesVersion: 1.36.6
      images:
        vcluster: reg.sample.example.org/mirror/vcluster-oss:0.37.7@sha256:3333333333333333333333333333333333333333333333333333333333333333
        kubernetes: reg.sample.example.org/mirror/kubernetes:1.36.6@sha256:4444444444444444444444444444444444444444444444444444444444444444
        coredns: reg.sample.example.org/mirror/coredns:1.15.0@sha256:5555555555555555555555555555555555555555555555555555555555555555
    "1":
      vclusterChart: oci://reg.sample.example.org/mirror/vcluster:0.37.7@sha256:1111111111111111111111111111111111111111111111111111111111111111
      boundaryChart: oci://reg.sample.example.org/mirror/boundary:0.1.0@sha256:2222222222222222222222222222222222222222222222222222222222222222
      kubernetesVersion: 1.35.10
      images:
        vcluster: reg.sample.example.org/mirror/vcluster-oss:0.37.7@sha256:3333333333333333333333333333333333333333333333333333333333333333
        kubernetes: reg.sample.example.org/mirror/kubernetes:1.35.10@sha256:6666666666666666666666666666666666666666666666666666666666666666
        coredns: reg.sample.example.org/mirror/coredns:1.15.0@sha256:5555555555555555555555555555555555555555555555555555555555555555
  sizes:
    small:
      controlPlane: {cpu: 500m, memory: 1Gi, storage: 5Gi, ephemeralStorage: 2Gi}
      workloads: {cpu: "4", memory: 8Gi, storage: 20Gi, ephemeralStorage: 10Gi, pods: 30, claims: 10, objects: 50}
    large:
      controlPlane: {cpu: "1", memory: 2Gi, storage: 10Gi, ephemeralStorage: 2Gi}
      workloads: {cpu: "8", memory: 12Gi, storage: 100Gi, ephemeralStorage: 40Gi, pods: 100, claims: 25, objects: 200}
  pools:
    controlPlane:
      nodeSelector: {pool: cp}
    shared:
      nodeSelector: {pool: shared}
    own:
      provisioner: karpenter
      nodeClass: default-nc
      sandboxedNodeClass: kata-nc
  runtimes:
    allowed: [runc, kata]
    sandboxed: kata
  dataClasses: [public, normal, restricted]
  hostedModelClearance: normal
  snapshots:
    everyHours: 24
    keep: 7
  labelPrefix: ws.sample.example.org
"#
    }

    fn make_set(
        tombstones: &[&str],
        streams: &[(&str, Lifecycle, AccessMode, bool, &str, u64)],
    ) -> DeclarationSet {
        let (inst_val, inst_spans) =
            parse_strict_yaml_with_spans(sample_installation_yaml()).unwrap();
        let (inst_doc, inst_findings) = validate_installation_value(
            &inst_val,
            &inst_spans,
            "installation.yaml",
            TreeSide::Head,
        );
        assert!(inst_findings.is_empty(), "inst findings: {inst_findings:?}");

        let tomb_yaml = if tombstones.is_empty() {
            "schema: workspaces/v1\ntombstones: []\n".to_owned()
        } else {
            let mut s = "schema: workspaces/v1\ntombstones:\n".to_owned();
            for t in tombstones {
                s.push_str(&format!("  - {t}\n"));
            }
            s
        };
        let (tomb_val, tomb_spans) = parse_strict_yaml_with_spans(&tomb_yaml).unwrap();
        let (tomb_doc, tomb_findings) =
            validate_tombstones_value(&tomb_val, &tomb_spans, "tombstones.yaml", TreeSide::Head);
        assert!(tomb_findings.is_empty(), "tomb findings: {tomb_findings:?}");

        let mut set = DeclarationSet {
            has_installation_file: true,
            installation: Some(LoadedDoc {
                path: "installation.yaml".to_owned(),
                doc: inst_doc.unwrap(),
                spans: inst_spans,
            }),
            has_tombstones_file: true,
            tombstones: Some(LoadedDoc {
                path: "tombstones.yaml".to_owned(),
                doc: tomb_doc.unwrap(),
                spans: tomb_spans,
            }),
            present_stream_stems: BTreeSet::new(),
            streams: Vec::new(),
            ..DeclarationSet::default()
        };

        for &(name, lc, acc, uses_k, size, ring) in streams {
            let yaml = format!(
                "schema: workspaces/v1\nstream:\n  name: {name}\n  lifecycle: {lc}\n  size: {size}\n  pool: shared\n  runtime: default\n  access: {acc}\n  usesKernel: {uses_k}\n  dataClass: normal\n  modelTokensPerDay: 1000\n  offers: []\n  reaches: []\n  ring: {ring}\n  boardItem: 1\n"
            );
            let path = format!("streams/{name}.yaml");
            let (val, spans) = parse_strict_yaml_with_spans(&yaml).unwrap();
            let (doc, f) = validate_stream_value(&val, &spans, &path, TreeSide::Head);
            assert!(f.is_empty(), "stream findings: {f:?}");
            set.present_stream_stems.insert(name.to_owned());
            set.streams.push(StreamEntry {
                file_stem: name.to_owned(),
                loaded: LoadedDoc {
                    path,
                    doc: doc.unwrap(),
                    spans,
                },
            });
        }
        set
    }

    #[test]
    fn exhaustive_72_cell_lifecycle_and_uses_kernel_transition_matrix() {
        use Lifecycle::{Active, Detached, Draining, Sleeping};
        let all_states = [Active, Draining, Sleeping, Detached];
        let opts = ValidationOptions::default();

        // Hard-coded literal oracle transcribed directly from `SPEC.md` §4.6 (independent of
        // implementation `match` arms so misreadings cannot cancel out).
        let allowed_new: [(Lifecycle, bool); 4] = [
            (Active, false),
            (Active, true),
            (Sleeping, false),
            (Sleeping, true),
        ];

        let empty_base = make_set(&[], &[]);
        for lc in all_states {
            for uses_k in [false, true] {
                let head = make_set(
                    &[],
                    &[("alpha", lc, AccessMode::Gitops, uses_k, "small", 1)],
                );
                let findings = validate_declaration_pr(&empty_base, &head, &opts);
                let expected_ok = allowed_new.contains(&(lc, uses_k));
                assert_eq!(
                    findings.is_empty(),
                    expected_ok,
                    "new Stream ({lc}, usesKernel={uses_k}) mismatch: {findings:?}"
                );
            }
        }

        // All 38 permitted existing-Stream `(base_lc, base_k, head_lc, head_k)` cells per SPEC §4.6.
        let allowed_existing: [(Lifecycle, bool, Lifecycle, bool); 38] = [
            // From (Active, false)
            (Active, false, Active, false),
            (Active, false, Active, true),
            (Active, false, Draining, false),
            (Active, false, Draining, true),
            (Active, false, Sleeping, false),
            (Active, false, Detached, false),
            // From (Active, true)
            (Active, true, Active, true),
            (Active, true, Draining, true),
            // From (Draining, false)
            (Draining, false, Draining, false),
            (Draining, false, Draining, true),
            (Draining, false, Active, false),
            (Draining, false, Active, true),
            (Draining, false, Sleeping, false),
            (Draining, false, Detached, false),
            // From (Draining, true)
            (Draining, true, Draining, true),
            (Draining, true, Active, true),
            (Draining, true, Sleeping, true),
            (Draining, true, Detached, true),
            // From (Sleeping, false)
            (Sleeping, false, Sleeping, false),
            (Sleeping, false, Sleeping, true),
            (Sleeping, false, Active, false),
            (Sleeping, false, Active, true),
            (Sleeping, false, Detached, false),
            (Sleeping, false, Detached, true),
            // From (Sleeping, true)
            (Sleeping, true, Sleeping, false),
            (Sleeping, true, Sleeping, true),
            (Sleeping, true, Active, false),
            (Sleeping, true, Active, true),
            (Sleeping, true, Detached, false),
            (Sleeping, true, Detached, true),
            // From (Detached, false)
            (Detached, false, Detached, false),
            (Detached, false, Detached, true),
            (Detached, false, Active, false),
            (Detached, false, Active, true),
            // From (Detached, true)
            (Detached, true, Detached, false),
            (Detached, true, Detached, true),
            (Detached, true, Active, false),
            (Detached, true, Active, true),
        ];

        for b_lc in all_states {
            for h_lc in all_states {
                for b_k in [false, true] {
                    for h_k in [false, true] {
                        let base =
                            make_set(&[], &[("alpha", b_lc, AccessMode::Gitops, b_k, "small", 1)]);
                        let head =
                            make_set(&[], &[("alpha", h_lc, AccessMode::Gitops, h_k, "small", 1)]);
                        let findings = validate_declaration_pr(&base, &head, &opts);
                        let expected_ok = allowed_existing.contains(&(b_lc, b_k, h_lc, h_k));
                        assert_eq!(
                            findings.is_empty(),
                            expected_ok,
                            "transition ({b_lc}, {b_k}) -> ({h_lc}, {h_k}) expected_ok={expected_ok}, got {findings:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn planted_faults_are_uniquely_caught_by_their_owning_rule() {
        let opts = ValidationOptions::default();

        // Helper running every rule EXCEPT a single named planted-fault omission.
        let run_without = |omit: &str, base: &DeclarationSet, head: &DeclarationSet| {
            let mut f = Vec::new();
            check_required_files(base, head, &mut f);
            check_names_and_tombstones(head, &mut f);
            if omit != "tombstone_append_only" {
                check_tombstone_append_only(base, head, &mut f);
            }
            check_stream_deletions(base, head, &mut f);
            if omit != "lifecycle_and_uses_kernel" {
                check_lifecycle_and_uses_kernel(base, head, &mut f);
            }
            if omit != "access_ratchet" {
                check_access_ratchet(base, head, &mut f);
            }
            if omit != "rings_and_u18" {
                check_rings_and_u18(base, head, &opts, &mut f);
            }
            if omit != "capacity_sum" {
                check_capacity_sum(head, &mut f);
            }
            check_stream_refs_offers_and_reaches(head, &mut f);
            check_installation_consistency_and_w31(head, &mut f);
            f
        };

        // 1. Planted fault: skipping tombstone removal check.
        let base_tomb = make_set(&["old-one", "old-two"], &[]);
        let head_tomb = make_set(&["old-one"], &[]);
        let strict_tomb = validate_declaration_pr(&base_tomb, &head_tomb, &opts);
        assert_eq!(strict_tomb.len(), 1);
        assert_eq!(strict_tomb[0].code, "tombstone-removed");
        assert!(run_without("tombstone_append_only", &base_tomb, &head_tomb).is_empty());

        // 2. Planted fault: allowing `admin -> gitops`.
        let base_acc = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Admin,
                false,
                "small",
                1,
            )],
        );
        let head_acc = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                1,
            )],
        );
        let strict_acc = validate_declaration_pr(&base_acc, &head_acc, &opts);
        assert_eq!(strict_acc.len(), 1);
        assert_eq!(strict_acc[0].code, "access-downgrade-forbidden");
        assert!(run_without("access_ratchet", &base_acc, &head_acc).is_empty());

        // 3. Planted fault: ignoring capacity overflow (4 + 8 = 12 CPU > 10 CPU, 8 + 12 = 20Gi > 16Gi).
        let base_cap = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                1,
            )],
        );
        let head_cap = make_set(
            &[],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    1,
                ),
                (
                    "beta",
                    Lifecycle::Sleeping,
                    AccessMode::Gitops,
                    false,
                    "large",
                    1,
                ),
            ],
        );
        let strict_cap = validate_declaration_pr(&base_cap, &head_cap, &opts);
        assert_eq!(strict_cap.len(), 2);
        assert!(strict_cap.iter().any(|f| f.code == "capacity-cpu-exceeded"));
        assert!(
            strict_cap
                .iter()
                .any(|f| f.code == "capacity-memory-exceeded")
        );
        assert!(run_without("capacity_sum", &base_cap, &head_cap).is_empty());

        // 4. Planted fault: allowing `active -> sleeping` on a `usesKernel: true` Stream.
        let base_kern = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                true,
                "small",
                1,
            )],
        );
        let head_kern = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Sleeping,
                AccessMode::Gitops,
                true,
                "small",
                1,
            )],
        );
        let strict_kern = validate_declaration_pr(&base_kern, &head_kern, &opts);
        assert_eq!(strict_kern.len(), 1);
        assert_eq!(strict_kern[0].code, "lifecycle-transition-forbidden");
        assert!(run_without("lifecycle_and_uses_kernel", &base_kern, &head_kern).is_empty());

        // 5. Planted fault: allowing ring version downgrade (ring 0 `1.36.6` -> ring 1 `1.35.10`).
        let base_ring = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        let head_ring = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                1,
            )],
        );
        let strict_ring = validate_declaration_pr(&base_ring, &head_ring, &opts);
        assert_eq!(strict_ring.len(), 1);
        assert_eq!(strict_ring[0].code, "stream-ring-version-downgrade");
        assert!(run_without("rings_and_u18", &base_ring, &head_ring).is_empty());
    }

    #[test]
    fn standalone_installation_without_core_accepts_non_kernel_streams_and_rejects_uses_kernel() {
        let mut base = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        if let Some(ref mut inst) = base.installation {
            inst.doc.installation.core = None;
        }
        let head_ok = base.clone();
        let opts = ValidationOptions::default();
        assert!(
            validate_declaration_pr(&base, &head_ok, &opts).is_empty(),
            "standalone installation with usesKernel=false must pass with zero findings"
        );

        let mut head_bad = make_set(
            &[],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
                (
                    "beta",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    0,
                ),
            ],
        );
        if let Some(ref mut inst) = head_bad.installation {
            inst.doc.installation.core = None;
        }
        let findings = validate_declaration_pr(&base, &head_bad, &opts);
        assert_eq!(findings.len(), 1, "expected 1 finding, got {findings:?}");
        assert_eq!(findings[0].code, "uses-kernel-requires-core");
        assert_eq!(findings[0].rule_ref, "W20");
        assert_eq!(findings[0].path, "streams/beta.yaml");
    }

    #[test]
    fn usage_kinds_reject_non_canonical_units_in_schema_and_pr_validation() {
        // 1. Single-file schema validator (`declarations.rs`) rejects each non-canonical unit.
        for (old, bad, expected) in [
            ("unit: mcpu-s", "unit: mcpu-hour", "mcpu-s"),
            ("unit: mib-s", "unit: mib-hour", "mib-s"),
            ("unit: gib-h", "unit: gib-hour", "gib-h"),
            ("unit: node-s", "unit: node-hour", "node-s"),
        ] {
            let mutated_yaml = sample_installation_yaml().replacen(old, bad, 1);
            let (val, spans) = parse_strict_yaml_with_spans(&mutated_yaml).unwrap();
            let (doc, findings) =
                validate_installation_value(&val, &spans, "installation.yaml", TreeSide::Head);
            assert!(doc.is_none(), "expected rejection for {bad}");
            assert_eq!(
                findings.len(),
                1,
                "unexpected findings for {bad}: {findings:?}"
            );
            assert_eq!(findings[0].code, "schema-invalid-const");
            assert!(
                findings[0].message.contains(expected),
                "message should name canonical unit `{expected}`: {}",
                findings[0].message
            );
        }

        // 2. Cross-file PR validator (`validate.rs`) ALSO rejects non-canonical units even if a
        //    caller constructs `DeclarationSet` programmatically bypassing `validate_installation_value`.
        let opts = ValidationOptions::default();
        let base = make_set(&[], &[]);
        type UnitAccessor = fn(&mut crate::declarations::UsageKindsSpec) -> &mut String;
        let cases: [(&str, &str, &str, UnitAccessor); 4] = [
            ("cpu", "mcpu-hour", CANONICAL_CPU_USAGE_UNIT, |uk| {
                &mut uk.cpu.unit
            }),
            ("memory", "mib-hour", CANONICAL_MEMORY_USAGE_UNIT, |uk| {
                &mut uk.memory.unit
            }),
            ("storage", "gib-hour", CANONICAL_STORAGE_USAGE_UNIT, |uk| {
                &mut uk.storage.unit
            }),
            (
                "ownNode",
                "node-hour",
                CANONICAL_OWN_NODE_USAGE_UNIT,
                |uk| &mut uk.own_node.unit,
            ),
        ];
        for (kind_key, bad_unit, expected_unit, accessor) in cases {
            let mut head = make_set(&[], &[]);
            let core = head
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .core
                .as_mut()
                .unwrap();
            *accessor(&mut core.usage_kinds) = bad_unit.to_owned();
            let findings = validate_declaration_pr(&base, &head, &opts);
            assert_eq!(
                findings.len(),
                1,
                "expected 1 finding for {kind_key}={bad_unit}, got {findings:?}"
            );
            assert_eq!(findings[0].code, "usage-kind-unit-mismatch");
            assert_eq!(findings[0].rule_ref, "W14");
            assert!(findings[0].message.contains(expected_unit));
            assert!(findings[0].message.contains(bad_unit));
        }

        // 3. Duplicate usageKind names are also rejected by `validate.rs`.
        let mut head_dup = make_set(&[], &[]);
        let core = head_dup
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap();
        core.usage_kinds.memory.name = core.usage_kinds.cpu.name.clone();
        let dup_findings = validate_declaration_pr(&base, &head_dup, &opts);
        assert_eq!(
            dup_findings.len(),
            1,
            "expected 1 finding, got {dup_findings:?}"
        );
        assert_eq!(dup_findings[0].code, "duplicate-usage-kind-name");
        assert_eq!(dup_findings[0].rule_ref, "W14");
    }

    #[test]
    fn ux1a_mcp_and_isolated_confirmation_origin_pr_validation() {
        use crate::declarations::{
            ApplicationSpec, McpCloudConnectorSpec, McpManagedClientSpec, StreamMcpSpec,
        };

        let make_mcp_stream_set = |with_app_domain: bool| {
            let mut set = make_set(
                &[],
                &[(
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    0,
                )],
            );
            if with_app_domain {
                set.installation
                    .as_mut()
                    .unwrap()
                    .doc
                    .installation
                    .entry
                    .app_domain = Some("apps.example.org".to_owned());
            }
            let s = &mut set.streams[0].loaded.doc.stream;
            s.application_roles = vec!["admin".to_owned(), "bearbeiter".to_owned()];
            s.applications = vec![ApplicationSpec {
                namespace: "ui-app".to_owned(),
                service: "ui-http".to_owned(),
                port: 8080,
                path: "/".to_owned(),
            }];
            s.isolated_confirmation_origin = true;
            s.mcp = Some(StreamMcpSpec {
                namespace: "mcp-gw".to_owned(),
                service: "mcp-server".to_owned(),
                port: 8443,
                allowed_scopes: Some(vec![
                    "nexus:mcp:read".to_owned(),
                    "nexus:mcp:draft".to_owned(),
                    "nexus:upload".to_owned(),
                ]),
                managed_client: Some(McpManagedClientSpec {
                    enabled: true,
                    subject_dn: "CN=desktop.example.org".to_owned(),
                    redirect_uris: vec!["http://127.0.0.1/callback".to_owned()],
                }),
                cloud_connectors: vec![McpCloudConnectorSpec {
                    vendor: "partner".to_owned(),
                    redirect_uris: vec!["https://partner.example.org/oauth/cb".to_owned()],
                }],
            });
            set
        };

        let opts = ValidationOptions::default();
        let base = make_set(&[], &[]);

        // 1. Valid full UX-1a Stream with appDomain passes with zero findings.
        let ok_head = make_mcp_stream_set(true);
        let ok_findings = validate_declaration_pr(&base, &ok_head, &opts);
        assert!(
            ok_findings.is_empty(),
            "expected zero findings, got {ok_findings:?}"
        );

        // 2. Missing installation.entry.appDomain triggers mcp-without-app-domain.
        let no_domain = make_mcp_stream_set(false);
        let no_domain_findings = validate_declaration_pr(&base, &no_domain, &opts);
        assert!(
            no_domain_findings
                .iter()
                .any(|f| f.code == "mcp-without-app-domain"),
            "expected mcp-without-app-domain, got {no_domain_findings:?}"
        );

        // 3. mcp + applications + usesKernel=true without isolatedConfirmationOrigin fails closed.
        let mut no_iso = make_mcp_stream_set(true);
        no_iso.streams[0]
            .loaded
            .doc
            .stream
            .isolated_confirmation_origin = false;
        let no_iso_findings = validate_declaration_pr(&base, &no_iso, &opts);
        assert!(
            no_iso_findings
                .iter()
                .any(|f| f.code == "mcp-requires-isolated-confirmation-origin"),
            "expected mcp-requires-isolated-confirmation-origin, got {no_iso_findings:?}"
        );

        // 4. isolatedConfirmationOrigin with non-'/' path or >1 app triggers isolated-confirmation-origin-invalid.
        let mut bad_path = make_mcp_stream_set(true);
        bad_path.streams[0].loaded.doc.stream.applications[0].path = "/ui".to_owned();
        let bad_path_findings = validate_declaration_pr(&base, &bad_path, &opts);
        assert!(
            bad_path_findings
                .iter()
                .any(|f| f.code == "isolated-confirmation-origin-invalid"),
            "expected isolated-confirmation-origin-invalid, got {bad_path_findings:?}"
        );

        // 5. Service name collision and same-namespace port collision between mcp and applications.
        let mut svc_coll = make_mcp_stream_set(true);
        svc_coll.streams[0]
            .loaded
            .doc
            .stream
            .mcp
            .as_mut()
            .unwrap()
            .service = "ui-http".to_owned();
        let svc_coll_findings = validate_declaration_pr(&base, &svc_coll, &opts);
        assert!(
            svc_coll_findings
                .iter()
                .any(|f| f.code == "mcp-application-service-collision"),
            "expected mcp-application-service-collision, got {svc_coll_findings:?}"
        );

        let mut port_coll = make_mcp_stream_set(true);
        let mcp_pc = port_coll.streams[0].loaded.doc.stream.mcp.as_mut().unwrap();
        mcp_pc.namespace = "ui-app".to_owned();
        mcp_pc.port = 8080;
        let port_coll_findings = validate_declaration_pr(&base, &port_coll, &opts);
        assert!(
            port_coll_findings
                .iter()
                .any(|f| f.code == "mcp-application-port-collision"),
            "expected mcp-application-port-collision, got {port_coll_findings:?}"
        );
        // MF-2a: isolated confirmation origin forbids sharing ANY port in its namespace with mcp.
        assert!(
            port_coll_findings
                .iter()
                .any(|f| f.code == "mcp-isolated-namespace-collision"),
            "expected mcp-isolated-namespace-collision, got {port_coll_findings:?}"
        );
        let mut iso_ns_coll = make_mcp_stream_set(true);
        iso_ns_coll.streams[0]
            .loaded
            .doc
            .stream
            .mcp
            .as_mut()
            .unwrap()
            .namespace = "ui-app".to_owned();
        let iso_ns_findings = validate_declaration_pr(&base, &iso_ns_coll, &opts);
        assert!(
            iso_ns_findings
                .iter()
                .any(|f| f.code == "mcp-isolated-namespace-collision"),
            "expected mcp-isolated-namespace-collision even with distinct port, got {iso_ns_findings:?}"
        );

        // MF-2b: offers targeting isolated confirmation app namespace OR mcp namespace fail closed.
        let mut iso_offer = make_mcp_stream_set(true);
        iso_offer.streams[0]
            .loaded
            .doc
            .stream
            .offers
            .push(crate::declarations::OfferSpec {
                namespace: "ui-app".to_owned(),
                service: "shared-offer".to_owned(),
                port: 8080,
                output_data_class: None,
            });
        let iso_offer_findings = validate_declaration_pr(&base, &iso_offer, &opts);
        assert!(
            iso_offer_findings
                .iter()
                .any(|f| f.code == "isolated-origin-offer-collision"),
            "expected isolated-origin-offer-collision, got {iso_offer_findings:?}"
        );

        let mut mcp_offer = make_mcp_stream_set(true);
        mcp_offer.streams[0]
            .loaded
            .doc
            .stream
            .offers
            .push(crate::declarations::OfferSpec {
                namespace: "mcp-gw".to_owned(),
                service: "mcp-offer".to_owned(),
                port: 8443,
                output_data_class: None,
            });
        let mcp_offer_findings = validate_declaration_pr(&base, &mcp_offer, &opts);
        assert!(
            mcp_offer_findings
                .iter()
                .any(|f| f.code == "mcp-offer-collision"),
            "expected mcp-offer-collision, got {mcp_offer_findings:?}"
        );

        // 6. MCP hostname > 253 chars triggers mcp-hostname-too-long.
        let mut long_host = make_mcp_stream_set(true);
        long_host
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some(format!(
            "{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(65)
        ));
        let long_host_findings = validate_declaration_pr(&base, &long_host, &opts);
        assert!(
            long_host_findings
                .iter()
                .any(|f| f.code == "mcp-hostname-too-long"),
            "expected mcp-hostname-too-long, got {long_host_findings:?}"
        );

        // 7. Sibling Stream client-ID collisions (`alpha-mcp`, `alpha-mcp-managed`, `alpha-mcp-kernel`, `alpha-mcp-cloud-partner`).
        for sibling_name in [
            "alpha-mcp",
            "alpha-mcp-managed",
            "alpha-mcp-kernel",
            "alpha-mcp-cloud-partner",
        ] {
            let mut coll = make_set(
                &[],
                &[
                    (
                        "alpha",
                        Lifecycle::Active,
                        AccessMode::Gitops,
                        true,
                        "small",
                        0,
                    ),
                    (
                        sibling_name,
                        Lifecycle::Active,
                        AccessMode::Gitops,
                        false,
                        "small",
                        0,
                    ),
                ],
            );
            coll.installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .entry
                .app_domain = Some("apps.example.org".to_owned());
            let s = &mut coll.streams[0].loaded.doc.stream;
            s.application_roles = vec!["admin".to_owned()];
            s.mcp = ok_head.streams[0].loaded.doc.stream.mcp.clone();
            let findings = validate_declaration_pr(&base, &coll, &opts);
            assert!(
                findings
                    .iter()
                    .any(|f| f.code == "stream-mcp-client-id-collision"),
                "expected stream-mcp-client-id-collision for sibling `{sibling_name}`, got {findings:?}"
            );
        }

        // 8. Tombstone collision against derived MCP client ID (`alpha-mcp`).
        let mut tomb_set = make_set(
            &["alpha-mcp"],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                true,
                "small",
                0,
            )],
        );
        tomb_set
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        tomb_set.streams[0].loaded.doc.stream.application_roles = vec!["admin".to_owned()];
        tomb_set.streams[0].loaded.doc.stream.mcp =
            ok_head.streams[0].loaded.doc.stream.mcp.clone();
        let tomb_base = make_set(&["alpha-mcp"], &[]);
        let tomb_findings = validate_declaration_pr(&tomb_base, &tomb_set, &opts);
        assert!(
            tomb_findings
                .iter()
                .any(|f| f.code == "stream-mcp-tombstone-collision"),
            "expected stream-mcp-tombstone-collision, got {tomb_findings:?}"
        );

        // 9. Controller identityClientId colliding with stream-alpha-mcp fails closed.
        let mut ctrl_coll = make_mcp_stream_set(true);
        ctrl_coll
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .controller
            .identity_client_id = "stream-alpha-mcp".to_owned();
        let ctrl_findings = validate_declaration_pr(&base, &ctrl_coll, &opts);
        assert!(
            ctrl_findings
                .iter()
                .any(|f| f.code == "controller-client-id-collision"),
            "expected controller-client-id-collision, got {ctrl_findings:?}"
        );

        // 10. installation.identity.mcpExchangeSubject YAML parser validation (valid, collides with kernelExchangeSubject, without core).
        let with_mcp_sub = sample_installation_yaml().replace(
            "  identity:\n",
            "  identity:\n    mcpExchangeSubject: system:serviceaccount:mcp-gw:mcp-exchange\n",
        );
        let (val, spans) = parse_strict_yaml_with_spans(&with_mcp_sub).unwrap();
        let (doc, findings) =
            validate_installation_value(&val, &spans, "installation.yaml", TreeSide::Head);
        assert!(
            doc.is_some() && findings.is_empty(),
            "valid mcpExchangeSubject rejected: {findings:?}"
        );
        assert_eq!(
            doc.unwrap()
                .installation
                .identity
                .mcp_exchange_subject
                .as_deref(),
            Some("system:serviceaccount:mcp-gw:mcp-exchange")
        );

        let colliding_sub = sample_installation_yaml().replace(
            "  identity:\n",
            "  identity:\n    mcpExchangeSubject: system:serviceaccount:default:kernel-exchange\n",
        );
        let (val_c, spans_c) = parse_strict_yaml_with_spans(&colliding_sub).unwrap();
        let (doc_c, findings_c) =
            validate_installation_value(&val_c, &spans_c, "installation.yaml", TreeSide::Head);
        assert!(
            doc_c.is_none() && !findings_c.is_empty(),
            "colliding mcpExchangeSubject must be rejected"
        );

        // 11. MF-5b: cross-Stream derived client-ID collision for cloudConnectors vendor suffix
        //     (`alpha` vendor `acme-login` vs sibling Stream `alpha-mcp-cloud-acme` `-login` client,
        //     AND tombstone `alpha-mcp-cloud-acme`).
        let mut suffix_coll = make_set(
            &[],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
                (
                    "alpha-mcp-cloud-acme",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
            ],
        );
        suffix_coll
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        suffix_coll.streams[0].loaded.doc.stream.application_roles = vec!["admin".to_owned()];
        suffix_coll.streams[0].loaded.doc.stream.mcp = Some(StreamMcpSpec {
            namespace: "mcp-gw".to_owned(),
            service: "mcp-server".to_owned(),
            port: 8443,
            allowed_scopes: None,
            managed_client: None,
            cloud_connectors: vec![McpCloudConnectorSpec {
                vendor: "acme-login".to_owned(),
                redirect_uris: vec!["https://acme.example.org/cb".to_owned()],
            }],
        });
        let suffix_findings = validate_declaration_pr(&base, &suffix_coll, &opts);
        assert!(
            suffix_findings
                .iter()
                .any(|f| f.code == "stream-mcp-client-id-collision"),
            "expected cross-Stream cloud connector suffix collision, got {suffix_findings:?}"
        );

        let mut tomb_suffix_set = make_set(
            &["alpha-mcp-cloud-acme"],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        tomb_suffix_set
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        tomb_suffix_set.streams[0]
            .loaded
            .doc
            .stream
            .application_roles = vec!["admin".to_owned()];
        tomb_suffix_set.streams[0].loaded.doc.stream.mcp =
            suffix_coll.streams[0].loaded.doc.stream.mcp.clone();
        let tomb_suffix_base = make_set(&["alpha-mcp-cloud-acme"], &[]);
        let tomb_suffix_findings =
            validate_declaration_pr(&tomb_suffix_base, &tomb_suffix_set, &opts);
        assert!(
            tomb_suffix_findings
                .iter()
                .any(|f| f.code == "stream-mcp-tombstone-collision"),
            "expected tombstone suffix collision, got {tomb_suffix_findings:?}"
        );

        // 12. MF-1b, MF-5a, MF-6: quantities & declarations parser reject blank/missing subjectDn,
        //     reserved service `mcp-ingress`, and HTTPS loopback redirect URIs.
        assert!(!crate::quantities::is_mcp_subject_dn(""));
        assert!(!crate::quantities::is_mcp_subject_dn("   "));
        assert!(crate::quantities::is_mcp_subject_dn(
            "CN=desktop.example.org"
        ));
        for loopback in [
            "https://localhost/cb",
            "https://localhost:8443/cb",
            "https://sub.localhost/cb",
            "https://127.0.0.1/cb",
            "https://127.1.2.3:8443/cb",
            "https://127.1/cb",
            "https://127.0.1/cb",
            "https://0177.0.0.1/cb",
            "https://2130706433/cb",
            "https://0x7f000001/cb",
            "https://0.0.0.0/cb",
            "https://0/cb",
            "https://[::1]/cb",
        ] {
            assert!(
                !crate::quantities::is_https_redirect_uri(loopback),
                "loopback/numeric HTTPS redirect URI must be rejected: {loopback}"
            );
        }
        assert!(crate::quantities::is_https_redirect_uri(
            "https://localhost.example.org/cb"
        ));
        assert!(crate::quantities::is_https_redirect_uri(
            "https://123.example.org:8443/cb"
        ));

        // 13. Round 2 MF-1, MF-2, MF-5 regression coverage:
        //     - controller.identityClientId colliding with stream-<name>-mcp* even when mcp is None
        //     - core.kernelAudience colliding with active or tombstoned Stream's derived MCP URI
        //     - tombstoned alpha-login / alpha-apps / alpha-kernel blocked against new alpha
        //     - tombstoned a-mcp-cloud-b blocked against new a-mcp-cloud-b-mcp-cloud-c
        for bad_ctrl_id in [
            "stream-alpha-mcp",
            "stream-alpha-mcp-managed",
            "stream-alpha-mcp-kernel",
            "stream-alpha-mcp-cloud-partner",
        ] {
            let mut ctrl_coll = make_set(
                &[],
                &[(
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                )],
            );
            ctrl_coll
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .controller
                .identity_client_id = bad_ctrl_id.to_owned();
            let c_findings = validate_declaration_pr(&base, &ctrl_coll, &opts);
            assert!(
                c_findings
                    .iter()
                    .any(|f| f.code == "controller-client-id-collision"),
                "expected controller-client-id-collision for {bad_ctrl_id}, got {c_findings:?}"
            );
        }

        // MF-2: core.kernelAudience == active or tombstoned Stream MCP resource URI (443 & custom port).
        for (tombs, streams, port, aud) in [
            (
                vec![],
                vec![(
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    0,
                )],
                None,
                "https://alpha-mcp.apps.example.org/mcp",
            ),
            (
                vec![],
                vec![(
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    0,
                )],
                Some(8443),
                "https://alpha-mcp.apps.example.org:8443/mcp",
            ),
            (
                vec!["old-stream"],
                vec![(
                    "beta",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    0,
                )],
                None,
                "https://old-stream-mcp.apps.example.org/mcp",
            ),
        ] {
            let mut ka_set = make_set(&tombs, &streams);
            let inst = &mut ka_set.installation.as_mut().unwrap().doc.installation;
            inst.entry.app_domain = Some("apps.example.org".to_owned());
            inst.core.as_mut().unwrap().kernel_audience = aud.to_owned();
            if let Some(p) = port {
                inst.connect = Some(crate::declarations::ConnectSpec {
                    client_id: "connect-client".to_owned(),
                    hostname: None,
                    entry_port: Some(p),
                    identity_group_url_template: None,
                    rights_file: None,
                    components: Vec::new(),
                });
            }
            let ka_base = make_set(&tombs, &[]);
            let ka_findings = validate_declaration_pr(&ka_base, &ka_set, &opts);
            assert!(
                ka_findings
                    .iter()
                    .any(|f| f.code == "kernel-audience-mcp-resource-collision"),
                "expected kernel-audience-mcp-resource-collision for {aud}, got {ka_findings:?}"
            );
        }

        // MF-5a: tombstoned `alpha-login` blocked against new Stream `alpha` deriving `stream-alpha-login`.
        let tomb_login_base = make_set(&["alpha-login"], &[]);
        let tomb_login_head = make_set(
            &["alpha-login"],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        let tomb_login_findings =
            validate_declaration_pr(&tomb_login_base, &tomb_login_head, &opts);
        assert!(
            tomb_login_findings
                .iter()
                .any(|f| f.code == "stream-tombstone-client-id-collision"),
            "tombstoned alpha-login must block new alpha, got {tomb_login_findings:?}"
        );

        // MF-5b: tombstoned `a-mcp-cloud-b` blocked against new `a-mcp-cloud-b-mcp-cloud-c`.
        let tomb_nested_base = make_set(&["a-mcp-cloud-b"], &[]);
        let tomb_nested_head = make_set(
            &["a-mcp-cloud-b"],
            &[(
                "a-mcp-cloud-b-mcp-cloud-c",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        let tomb_nested_findings =
            validate_declaration_pr(&tomb_nested_base, &tomb_nested_head, &opts);
        assert!(
            tomb_nested_findings
                .iter()
                .any(|f| f.code == "stream-mcp-client-id-collision"),
            "tombstoned a-mcp-cloud-b must block a-mcp-cloud-b-mcp-cloud-c, got {tomb_nested_findings:?}"
        );
        let reserved_svc_yaml = "\
schema: workspaces/v1
stream:
  name: alpha
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 1000
  offers: []
  reaches: []
  applicationRoles: [admin]
  applications:
    - namespace: ui-app
      service: mcp-ingress
      port: 8080
      path: /
  ring: 0
  boardItem: 1
";
        let (rval, rspans) = parse_strict_yaml_with_spans(reserved_svc_yaml).unwrap();
        let (rdoc, rfindings) =
            validate_stream_value(&rval, &rspans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            rdoc.is_none() && !rfindings.is_empty(),
            "applications[].service == mcp-ingress must fail closed"
        );
    }

    #[test]
    fn ws_ux3a_stream_terminal_validation_and_exclusions() {
        use crate::declarations::{
            ApplicationSpec, OfferSpec, PushBrokerSpec, StreamMcpSpec, StreamTerminalSpec,
            validate_stream_value,
        };
        use crate::strict_yaml::parse_strict_yaml_with_spans;

        // 1. Minimal terminal-only YAML parses with canonical defaults and requires no applicationRoles.
        let minimal_yaml = "\
schema: workspaces/v1
stream:
  name: alpha
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 1000
  offers: []
  reaches: []
  terminal:
    namespace: terminal-wb
    service: terminal-broker
    port: 7681
    roles: [dev, ops]
  ring: 0
  boardItem: 1
";
        let (mval, mspans) = parse_strict_yaml_with_spans(minimal_yaml).unwrap();
        let (mdoc, mfindings) =
            validate_stream_value(&mval, &mspans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            mfindings.is_empty(),
            "expected clean minimal terminal parse: {mfindings:?}"
        );
        let term = mdoc.unwrap().stream.terminal.unwrap();
        assert_eq!(term.path, "/terminal/");
        assert_eq!(term.max_sessions_per_user, 4);
        assert_eq!(term.max_total_sessions, 16);
        assert_eq!(term.warm_pool_size, 3);
        assert_eq!(term.idle_timeout_minutes, 60);
        assert!(term.allow_native_attach);
        assert!(term.cockpit_split_pane);

        // 2. Schema-level bounds and invalid format failures.
        for (label, snippet, expected_code) in [
            (
                "total-below-per-user",
                "    maxSessionsPerUser: 6\n    maxTotalSessions: 4\n",
                "terminal-max-total-below-per-user",
            ),
            (
                "default-per-user-exceeds-total",
                "    maxTotalSessions: 2\n    warmPoolSize: 1\n",
                "terminal-max-total-below-per-user",
            ),
            (
                "warm-exceeds-total",
                "    maxSessionsPerUser: 2\n    maxTotalSessions: 3\n    warmPoolSize: 4\n",
                "terminal-warm-pool-exceeds-max-total",
            ),
            (
                "default-warm-exceeds-total",
                "    maxSessionsPerUser: 2\n    maxTotalSessions: 2\n",
                "terminal-warm-pool-exceeds-max-total",
            ),
            (
                "oauth2-path",
                "    path: /oauth2/term/\n",
                "schema-invalid-format",
            ),
            (
                "kube-system-ns",
                "    namespace: kube-system\n",
                "schema-invalid-format",
            ),
            (
                "mcp-ingress-svc",
                "    service: mcp-ingress\n",
                "schema-invalid-format",
            ),
            (
                "unknown-key",
                "    extraKey: true\n",
                "schema-unknown-field",
            ),
        ] {
            let mut mutated = minimal_yaml.to_owned();
            if snippet.contains("namespace:") {
                mutated = mutated.replace("    namespace: terminal-wb\n", snippet);
            } else if snippet.contains("service:") {
                mutated = mutated.replace("    service: terminal-broker\n", snippet);
            } else {
                mutated = mutated.replace(
                    "    roles: [dev, ops]\n",
                    &format!("    roles: [dev, ops]\n{snippet}"),
                );
            }
            let (v, sp) = parse_strict_yaml_with_spans(&mutated).unwrap();
            let (doc, findings) =
                validate_stream_value(&v, &sp, "streams/alpha.yaml", TreeSide::Head);
            assert!(
                doc.is_none() && findings.iter().any(|f| f.code == expected_code),
                "case `{label}` expected `{expected_code}`, got {findings:?}"
            );
        }

        // 2b. 200-char terminal.path (<= 256) passes; 257-char path and 33 roles fail closed.
        let long_path_200 = format!("/{}/", "a".repeat(198));
        assert_eq!(long_path_200.len(), 200);
        let long_yaml = minimal_yaml.replace(
            "    roles: [dev, ops]\n",
            &format!("    path: {long_path_200}\n    roles: [dev, ops]\n"),
        );
        let (lp_val, lp_spans) = parse_strict_yaml_with_spans(&long_yaml).unwrap();
        let (lp_doc, lp_findings) =
            validate_stream_value(&lp_val, &lp_spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            lp_doc.is_some() && lp_findings.is_empty(),
            "200-char terminal.path must pass: {lp_findings:?}"
        );

        let too_long_path = format!("/{}/", "a".repeat(255));
        let too_long_yaml = minimal_yaml.replace(
            "    roles: [dev, ops]\n",
            &format!("    path: {too_long_path}\n    roles: [dev, ops]\n"),
        );
        let (tl_val, tl_spans) = parse_strict_yaml_with_spans(&too_long_yaml).unwrap();
        let (tl_doc, tl_findings) =
            validate_stream_value(&tl_val, &tl_spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            tl_doc.is_none() && !tl_findings.is_empty(),
            "257-char terminal.path must fail closed"
        );

        let roles_33 = (0..33)
            .map(|i| format!("r{i:02}"))
            .collect::<Vec<_>>()
            .join(", ");
        let roles_33_yaml =
            minimal_yaml.replace("roles: [dev, ops]", &format!("roles: [{roles_33}]"));
        let (r33_val, r33_spans) = parse_strict_yaml_with_spans(&roles_33_yaml).unwrap();
        let (r33_doc, r33_findings) =
            validate_stream_value(&r33_val, &r33_spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            r33_doc.is_none() && !r33_findings.is_empty(),
            "33 terminal.roles entries must fail closed"
        );

        // #209 (P2-1): Reserved Keycloak group segments (`forgejo`, `realm-management`) are
        // rejected at declaration validation time in BOTH `terminal.roles` and `applicationRoles`.
        for reserved in ["forgejo", "realm-management"] {
            let bad_term_yaml =
                minimal_yaml.replace("roles: [dev, ops]", &format!("roles: [dev, {reserved}]"));
            let (bt_val, bt_spans) = parse_strict_yaml_with_spans(&bad_term_yaml).unwrap();
            let (bt_doc, bt_findings) =
                validate_stream_value(&bt_val, &bt_spans, "streams/alpha.yaml", TreeSide::Head);
            assert!(
                bt_doc.is_none()
                    && bt_findings
                        .iter()
                        .any(|f| f.code == "schema-reserved-role" && f.rule_ref == "W15"),
                "reserved terminal.roles `{reserved}` must fail with schema-reserved-role: {bt_findings:?}"
            );

            let bad_app_yaml = format!(
                "{minimal_yaml}  applications:\n    - namespace: app\n      service: web\n      port: 8080\n      path: /\n  applicationRoles: [admin, {reserved}]\n"
            );
            let (ba_val, ba_spans) = parse_strict_yaml_with_spans(&bad_app_yaml).unwrap();
            let (ba_doc, ba_findings) =
                validate_stream_value(&ba_val, &ba_spans, "streams/alpha.yaml", TreeSide::Head);
            assert!(
                ba_doc.is_none()
                    && ba_findings
                        .iter()
                        .any(|f| f.code == "schema-reserved-role" && f.rule_ref == "W15"),
                "reserved applicationRoles `{reserved}` must fail with schema-reserved-role: {ba_findings:?}"
            );
        }

        // 3. Cross-file PR validation: valid terminal-only & root-app+terminal (with terminal.roles ⊆ applicationRoles) pass cleanly.
        let opts = ValidationOptions::default();
        let base = make_set(&[], &[]);
        let mk_term = || StreamTerminalSpec {
            namespace: "terminal-wb".to_owned(),
            service: "terminal-broker".to_owned(),
            port: 7681,
            path: "/terminal/".to_owned(),
            roles: vec!["dev".to_owned()],
            max_sessions_per_user: 4,
            max_total_sessions: 16,
            warm_pool_size: 3,
            idle_timeout_minutes: 60,
            allow_native_attach: true,
            cockpit_split_pane: true,
            desktop: None,
        };

        let mut valid_head = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        valid_head
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        valid_head.streams[0].loaded.doc.stream.application_roles =
            vec!["operator".to_owned(), "dev".to_owned()];
        valid_head.streams[0].loaded.doc.stream.applications = vec![ApplicationSpec {
            namespace: "ui-app".to_owned(),
            service: "ui-http".to_owned(),
            port: 8080,
            path: "/".to_owned(),
        }];
        valid_head.streams[0].loaded.doc.stream.terminal = Some(mk_term());
        let ok_findings = validate_declaration_pr(&base, &valid_head, &opts);
        assert!(
            ok_findings.is_empty(),
            "root app + non-root terminal with subset roles should pass cleanly: {ok_findings:?}"
        );

        // 3b. Terminal-only Stream (no applications, no applicationRoles) passes cleanly.
        let mut term_only_head = valid_head.clone();
        term_only_head.streams[0]
            .loaded
            .doc
            .stream
            .applications
            .clear();
        term_only_head.streams[0]
            .loaded
            .doc
            .stream
            .application_roles
            .clear();
        let term_only_findings = validate_declaration_pr(&base, &term_only_head, &opts);
        assert!(
            term_only_findings.is_empty(),
            "terminal-only Stream without applicationRoles should pass cleanly: {term_only_findings:?}"
        );

        // 3c. H1: terminal.roles NOT subset of applicationRoles when applications is non-empty -> W15 refusal.
        let mut widen_roles_head = valid_head.clone();
        widen_roles_head.streams[0]
            .loaded
            .doc
            .stream
            .application_roles = vec!["operator".to_owned()];
        let widen_findings = validate_declaration_pr(&base, &widen_roles_head, &opts);
        assert!(
            widen_findings
                .iter()
                .any(|f| f.code == "terminal-roles-widen-application-access" && f.rule_ref == "W15"),
            "expected W15 terminal-roles-widen-application-access, got {widen_findings:?}"
        );

        // 4. Missing appDomain -> terminal-without-app-domain.
        let mut no_domain = valid_head.clone();
        no_domain
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = None;
        no_domain.streams[0].loaded.doc.stream.applications.clear();
        no_domain.streams[0]
            .loaded
            .doc
            .stream
            .application_roles
            .clear();
        let no_domain_f = validate_declaration_pr(&base, &no_domain, &opts);
        assert!(
            no_domain_f
                .iter()
                .any(|f| f.code == "terminal-without-app-domain"),
            "expected terminal-without-app-domain, got {no_domain_f:?}"
        );

        // 5. Mutual exclusions: isolatedConfirmationOrigin: true (W5) and pushBroker (W26).
        let mut iso_bad = valid_head.clone();
        iso_bad.streams[0]
            .loaded
            .doc
            .stream
            .isolated_confirmation_origin = true;
        let iso_f = validate_declaration_pr(&base, &iso_bad, &opts);
        assert!(
            iso_f
                .iter()
                .any(|f| f.code == "terminal-forbidden-with-isolated-origin" && f.rule_ref == "W5"),
            "expected W5 terminal-forbidden-with-isolated-origin, got {iso_f:?}"
        );

        let mut pb_bad = valid_head.clone();
        pb_bad.streams[0].loaded.doc.stream.applications.clear();
        pb_bad.streams[0]
            .loaded
            .doc
            .stream
            .application_roles
            .clear();
        pb_bad.streams[0].loaded.doc.stream.runtime = RuntimeKind::Sandboxed;
        pb_bad.streams[0].loaded.doc.stream.model_tokens_per_day = 0;
        pb_bad.streams[0].loaded.doc.stream.push_broker = Some(PushBrokerSpec {
            zero_egress: true,
            ingress_port: 8443,
            allowed_caller_namespace: "adapter-doc".to_owned(),
            allowed_caller_pod_selector: BTreeMap::from([("app".to_owned(), "a".to_owned())]),
            allowed_caller_spiffe_ids: vec!["spiffe://example.org/adapter/doc".to_owned()],
        });
        let pb_f = validate_declaration_pr(&base, &pb_bad, &opts);
        assert!(
            pb_f.iter()
                .any(|f| f.code == "push-broker-forbids-terminal" && f.rule_ref == "W26"),
            "expected W26 push-broker-forbids-terminal, got {pb_f:?}"
        );

        // 6. Collisions with applications[], mcp, and offers[].
        let mut app_svc_coll = valid_head.clone();
        app_svc_coll.streams[0]
            .loaded
            .doc
            .stream
            .terminal
            .as_mut()
            .unwrap()
            .service = "ui-http".to_owned();
        assert!(
            validate_declaration_pr(&base, &app_svc_coll, &opts)
                .iter()
                .any(|f| f.code == "terminal-application-service-collision")
        );

        let mut app_ns_coll = valid_head.clone();
        app_ns_coll.streams[0]
            .loaded
            .doc
            .stream
            .terminal
            .as_mut()
            .unwrap()
            .namespace = "ui-app".to_owned();
        assert!(
            validate_declaration_pr(&base, &app_ns_coll, &opts)
                .iter()
                .any(|f| f.code == "terminal-application-namespace-collision")
        );

        for bad_term_path in ["/", "/api/", "/api/sub/"] {
            let mut path_coll = valid_head.clone();
            path_coll.streams[0].loaded.doc.stream.applications[0].path = "/api/".to_owned();
            path_coll.streams[0]
                .loaded
                .doc
                .stream
                .terminal
                .as_mut()
                .unwrap()
                .path = bad_term_path.to_owned();
            let pf = validate_declaration_pr(&base, &path_coll, &opts);
            assert!(
                pf.iter()
                    .any(|f| f.code == "terminal-application-path-collision"),
                "expected path collision for {bad_term_path}, got {pf:?}"
            );
        }

        let mut mcp_coll = valid_head.clone();
        mcp_coll.streams[0].loaded.doc.stream.mcp = Some(StreamMcpSpec {
            namespace: "terminal-wb".to_owned(),
            service: "terminal-broker".to_owned(),
            port: 8443,
            allowed_scopes: None,
            managed_client: None,
            cloud_connectors: Vec::new(),
        });
        let mcp_f = validate_declaration_pr(&base, &mcp_coll, &opts);
        assert!(
            mcp_f
                .iter()
                .any(|f| f.code == "terminal-mcp-service-collision")
        );
        assert!(
            mcp_f
                .iter()
                .any(|f| f.code == "terminal-mcp-namespace-collision")
        );

        let mut offer_coll = valid_head.clone();
        offer_coll.streams[0]
            .loaded
            .doc
            .stream
            .offers
            .push(OfferSpec {
                namespace: "terminal-wb".to_owned(),
                service: "shared-svc".to_owned(),
                port: 9000,
                output_data_class: None,
            });
        assert!(
            validate_declaration_pr(&base, &offer_coll, &opts)
                .iter()
                .any(|f| f.code == "terminal-offer-collision")
        );

        // 7. Cross-Stream role-group collision (W15) and `<name>-apps` derived client-ID collision.
        let mut two_streams = make_set(
            &[],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
                (
                    "alpha-apps",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
            ],
        );
        two_streams
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        two_streams.streams[0].loaded.doc.stream.terminal = Some(mk_term());
        let client_f = validate_declaration_pr(&base, &two_streams, &opts);
        assert!(
            client_f
                .iter()
                .any(|f| f.code == "stream-apps-client-id-collision"),
            "terminal-only Stream alpha must reserve stream-alpha-apps, got {client_f:?}"
        );

        let mut flat_scheme = make_set(
            &[],
            &[
                (
                    "foo",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
                (
                    "foo-bar",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    false,
                    "small",
                    0,
                ),
            ],
        );
        let inst = &mut flat_scheme.installation.as_mut().unwrap().doc.installation;
        inst.entry.app_domain = Some("apps.example.org".to_owned());
        inst.identity.group_scheme = "{factory}-{stream}-{role}".to_owned();
        let mut t_coll = mk_term();
        t_coll.roles = vec!["bar-admin".to_owned()];
        flat_scheme.streams[0].loaded.doc.stream.terminal = Some(t_coll);
        let grp_f = validate_declaration_pr(&base, &flat_scheme, &opts);
        assert!(
            grp_f
                .iter()
                .any(|f| f.code == "terminal-role-group-collision" && f.rule_ref == "W15"),
            "expected W15 terminal-role-group-collision, got {grp_f:?}"
        );
    }

    #[test]
    fn ws_ux4a_stream_terminal_desktop_validation_and_fail_closed_matrix() {
        use crate::declarations::{
            ApplicationSpec, DesktopCodexMode, DesktopRoutingJudge, DesktopStorageMode,
            DesktopWorkVolumeMode, DesktopWorkVolumeSpec, StreamTerminalDesktopSpec,
            StreamTerminalSpec, validate_stream_value,
        };
        use crate::strict_yaml::parse_strict_yaml_with_spans;

        let mk_stream_yaml = |term_path: &str, desktop_block: &str| {
            format!(
                "\
schema: workspaces/v1
stream:
  name: alpha
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 1000
  offers: []
  reaches: []
  terminal:
    namespace: terminal-wb
    service: terminal-broker
    port: 7681
    path: {term_path}
    roles: [dev]
    desktop:
{desktop_block}  ring: 0
  boardItem: 1
"
            )
        };

        // 1. YAML defaults when `desktop: {}` is present under `stream.terminal`.
        let minimal_desktop_yaml = "\
schema: workspaces/v1
stream:
  name: alpha
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 1000
  offers: []
  reaches: []
  terminal:
    namespace: terminal-wb
    service: terminal-broker
    port: 7681
    roles: [dev]
    desktop: {}
  ring: 0
  boardItem: 1
";
        let (val, spans) = parse_strict_yaml_with_spans(minimal_desktop_yaml).unwrap();
        let (doc_opt, findings) =
            validate_stream_value(&val, &spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            findings.is_empty(),
            "minimal desktop defaults must validate cleanly: {findings:?}"
        );
        let desk = doc_opt
            .unwrap()
            .stream
            .terminal
            .unwrap()
            .desktop
            .expect("desktop must be parsed");
        assert!(!desk.enabled);
        assert_eq!(desk.path, "/desktop/");
        assert_eq!(desk.codex_mode, DesktopCodexMode::Pod);
        assert_eq!(desk.storage_mode, DesktopStorageMode::Ephemeral);
        assert_eq!(desk.routing_judge, DesktopRoutingJudge::TableOnly);
        assert_eq!(desk.work_volume.mode, DesktopWorkVolumeMode::Ephemeral);
        assert_eq!(desk.work_volume.size, None);

        // 2. Full explicit desktop configuration with persistent-per-user workVolume parses cleanly.
        for valid_size in [
            "1Gi", "1.5Gi", "20Gi", "100Gi", "1024Mi", "102400Mi", "2G", "107G",
        ] {
            let full_yaml = mk_stream_yaml(
                "/terminal/",
                &format!(
                    "      enabled: true\n      path: /workstation/\n      codexMode: tab\n      storageMode: browser-cache\n      routingJudge: gateway-systemone\n      workVolume:\n        mode: persistent-per-user\n        size: {valid_size}\n"
                ),
            );
            let (fval, fspans) = parse_strict_yaml_with_spans(&full_yaml).unwrap();
            let (fdoc, ffindings) =
                validate_stream_value(&fval, &fspans, "streams/alpha.yaml", TreeSide::Head);
            assert!(
                ffindings.is_empty(),
                "valid workVolume.size `{valid_size}` must pass: {ffindings:?}"
            );
            let parsed = fdoc.unwrap().stream.terminal.unwrap().desktop.unwrap();
            assert!(parsed.enabled);
            assert_eq!(parsed.path, "/workstation/");
            assert_eq!(parsed.codex_mode, DesktopCodexMode::Tab);
            assert_eq!(parsed.storage_mode, DesktopStorageMode::BrowserCache);
            assert_eq!(parsed.routing_judge, DesktopRoutingJudge::GatewaySystemone);
            assert_eq!(
                parsed.work_volume.mode,
                DesktopWorkVolumeMode::PersistentPerUser
            );
            assert_eq!(parsed.work_volume.size.as_deref(), Some(valid_size));
        }

        // 3. Single-file fail-closed rejections for invalid desktop fields, paths, overlaps, and workVolume bounds.
        let invalid_desktop_cases: &[(&str, &str)] = &[
            ("unknown-key", "      extraKey: true\n"),
            ("root-path", "      enabled: true\n      path: /\n"),
            (
                "oauth2-path",
                "      enabled: true\n      path: /oauth2/desktop/\n",
            ),
            (
                "no-trailing-slash",
                "      enabled: true\n      path: /desktop\n",
            ),
            (
                "traversal-path",
                "      enabled: true\n      path: /desktop/../x/\n",
            ),
            (
                "equal-terminal-path",
                "      enabled: true\n      path: /terminal/\n",
            ),
            (
                "subpath-of-terminal",
                "      enabled: true\n      path: /terminal/desktop/\n",
            ),
            ("bad-codexMode", "      codexMode: hybrid\n"),
            ("bad-storage-mode", "      storageMode: disk\n"),
            ("bad-routing-judge", "      routingJudge: llm\n"),
            (
                "ephemeral-with-size",
                "      workVolume:\n        mode: ephemeral\n        size: 10Gi\n",
            ),
            (
                "persistent-missing-size",
                "      workVolume:\n        mode: persistent-per-user\n",
            ),
            (
                "persistent-below-1Gi",
                "      workVolume:\n        mode: persistent-per-user\n        size: 512Mi\n",
            ),
            (
                "persistent-above-100Gi",
                "      workVolume:\n        mode: persistent-per-user\n        size: 101Gi\n",
            ),
            (
                "persistent-108G-above-100Gi",
                "      workVolume:\n        mode: persistent-per-user\n        size: 108G\n",
            ),
            (
                "persistent-zero",
                "      workVolume:\n        mode: persistent-per-user\n        size: 0Gi\n",
            ),
            (
                "persistent-fractional-100.5Gi",
                "      workVolume:\n        mode: persistent-per-user\n        size: 100.5Gi\n",
            ),
            (
                "workvolume-unknown-key",
                "      workVolume:\n        mode: ephemeral\n        extra: 1\n",
            ),
        ];
        for &(label, block) in invalid_desktop_cases {
            let bad_yaml = mk_stream_yaml("/terminal/", block);
            let (bval, bspans) = parse_strict_yaml_with_spans(&bad_yaml).unwrap();
            let (bdoc, bfindings) =
                validate_stream_value(&bval, &bspans, "streams/alpha.yaml", TreeSide::Head);
            assert!(
                bdoc.is_none() && !bfindings.is_empty(),
                "invalid desktop case `{label}` must fail closed, got doc={bdoc:?} findings={bfindings:?}"
            );
        }

        // 3b. Terminal path `/` with desktop declared MUST fail closed (`terminal-desktop-path-collision`).
        let root_term_yaml = mk_stream_yaml("/", "      enabled: true\n      path: /desktop/\n");
        let (rt_val, rt_spans) = parse_strict_yaml_with_spans(&root_term_yaml).unwrap();
        let (rt_doc, rt_findings) =
            validate_stream_value(&rt_val, &rt_spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            rt_doc.is_none()
                && rt_findings
                    .iter()
                    .any(|f| f.code == "terminal-desktop-path-collision"),
            "terminal.path `/` with desktop must fail closed: {rt_findings:?}"
        );

        // 3c. Desktop path prefixing terminal path (`/d/` vs `/d/term/`) MUST fail closed.
        let parent_desk_yaml = mk_stream_yaml("/d/term/", "      enabled: true\n      path: /d/\n");
        let (pd_val, pd_spans) = parse_strict_yaml_with_spans(&parent_desk_yaml).unwrap();
        let (pd_doc, pd_findings) =
            validate_stream_value(&pd_val, &pd_spans, "streams/alpha.yaml", TreeSide::Head);
        assert!(
            pd_doc.is_none()
                && pd_findings
                    .iter()
                    .any(|f| f.code == "terminal-desktop-path-collision"),
            "desktop.path prefixing terminal.path must fail closed: {pd_findings:?}"
        );

        // 4. Cross-file PR validation matrix.
        let opts = ValidationOptions::default();
        let base = make_set(&[], &[]);
        let mk_desktop = || StreamTerminalDesktopSpec {
            enabled: true,
            path: "/desktop/".to_owned(),
            codex_mode: DesktopCodexMode::Pod,
            storage_mode: DesktopStorageMode::Ephemeral,
            routing_judge: DesktopRoutingJudge::TableOnly,
            work_volume: DesktopWorkVolumeSpec {
                mode: DesktopWorkVolumeMode::PersistentPerUser,
                size: Some("20Gi".to_owned()),
            },
        };
        let mk_term_with_desktop = |desktop: StreamTerminalDesktopSpec| StreamTerminalSpec {
            namespace: "terminal-wb".to_owned(),
            service: "terminal-broker".to_owned(),
            port: 7681,
            path: "/terminal/".to_owned(),
            roles: vec!["dev".to_owned()],
            max_sessions_per_user: 4,
            max_total_sessions: 16,
            warm_pool_size: 3,
            idle_timeout_minutes: 60,
            allow_native_attach: true,
            cockpit_split_pane: true,
            desktop: Some(desktop),
        };

        let mut head = make_set(
            &[],
            &[(
                "alpha",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
                "small",
                0,
            )],
        );
        head.installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .entry
            .app_domain = Some("apps.example.org".to_owned());
        head.streams[0].loaded.doc.stream.application_roles =
            vec!["operator".to_owned(), "dev".to_owned()];
        head.streams[0].loaded.doc.stream.applications = vec![ApplicationSpec {
            namespace: "ui-app".to_owned(),
            service: "ui-http".to_owned(),
            port: 8080,
            path: "/ui/".to_owned(),
        }];
        head.streams[0].loaded.doc.stream.terminal = Some(mk_term_with_desktop(mk_desktop()));
        let ok = validate_declaration_pr(&base, &head, &opts);
        assert!(
            ok.is_empty(),
            "valid non-overlapping app + terminal + desktop must pass: {ok:?}"
        );

        // 4a. Root app `/` may coexist with non-root `/terminal/` and `/desktop/`,
        //     while exact or nested app paths MUST fail closed (`W6`).
        let mut root_app_ok = head.clone();
        root_app_ok.streams[0].loaded.doc.stream.applications[0].path = "/".to_owned();
        assert!(
            validate_declaration_pr(&base, &root_app_ok, &opts).is_empty(),
            "root app `/` alongside non-root `/terminal/` and `/desktop/` must pass"
        );
        for bad_app_path in ["/desktop/", "/desktop/sub/", "/desk/"] {
            let mut app_coll = head.clone();
            if bad_app_path == "/desk/" {
                app_coll.streams[0]
                    .loaded
                    .doc
                    .stream
                    .terminal
                    .as_mut()
                    .unwrap()
                    .desktop
                    .as_mut()
                    .unwrap()
                    .path = "/desk/sub/".to_owned();
            }
            app_coll.streams[0].loaded.doc.stream.applications[0].path = bad_app_path.to_owned();
            let pf = validate_declaration_pr(&base, &app_coll, &opts);
            assert!(
                pf.iter().any(|f| {
                    f.code == "terminal-desktop-application-path-collision" && f.rule_ref == "W6"
                }),
                "expected W6 terminal-desktop-application-path-collision for app path {bad_app_path}, got {pf:?}"
            );
        }

        // 4b. `storageMode: browser-cache` allowed at/below `hostedModelClearance`, refused above (`W10`).
        let mut cache_ok = head.clone();
        cache_ok.streams[0]
            .loaded
            .doc
            .stream
            .terminal
            .as_mut()
            .unwrap()
            .desktop
            .as_mut()
            .unwrap()
            .storage_mode = DesktopStorageMode::BrowserCache;
        cache_ok.streams[0].loaded.doc.stream.data_class = "normal".to_owned();
        assert!(
            validate_declaration_pr(&base, &cache_ok, &opts).is_empty(),
            "browser-cache at hostedModelClearance (`normal`) must pass"
        );
        let mut cache_bad = cache_ok.clone();
        cache_bad.streams[0].loaded.doc.stream.data_class = "restricted".to_owned();
        let cache_f = validate_declaration_pr(&base, &cache_bad, &opts);
        assert!(
            cache_f.iter().any(|f| {
                f.code == "terminal-desktop-browser-cache-exceeds-clearance" && f.rule_ref == "W10"
            }),
            "expected W10 terminal-desktop-browser-cache-exceeds-clearance, got {cache_f:?}"
        );

        // 4c. `routingJudge: gateway-systemone` allowed when `installation.core` is present,
        //     refused fail-closed in standalone mode (`installation.core == None`, `W20`).
        let mut judge_ok = head.clone();
        judge_ok.streams[0]
            .loaded
            .doc
            .stream
            .terminal
            .as_mut()
            .unwrap()
            .desktop
            .as_mut()
            .unwrap()
            .routing_judge = DesktopRoutingJudge::GatewaySystemone;
        let judge_ok_f = validate_declaration_pr(&base, &judge_ok, &opts);
        assert!(
            judge_ok_f.is_empty(),
            "gateway-systemone with installation.core present must pass: {judge_ok_f:?}"
        );

        let mut judge_bad = judge_ok.clone();
        judge_bad
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core = None;
        let judge_f = validate_declaration_pr(&base, &judge_bad, &opts);
        assert!(
            judge_f.iter().any(|f| {
                f.code == "terminal-desktop-routing-judge-requires-core" && f.rule_ref == "W20"
            }),
            "expected W20 terminal-desktop-routing-judge-requires-core, got {judge_f:?}"
        );
    }

    #[test]
    fn core_host_services_validation_and_d19_cross_checks() {
        use crate::declarations::{CoreHostServiceSpec, OfferSpec, ReachSpec};

        let parse_inst = |yaml: &str| {
            let (val, spans) = parse_strict_yaml_with_spans(yaml).unwrap();
            validate_installation_value(&val, &spans, "installation.yaml", TreeSide::Head)
        };

        // 1. Valid YAML parsing with omitted, empty, and full `core.hostServices[]`.
        let (omitted_doc, omitted_f) = parse_inst(sample_installation_yaml());
        assert!(
            omitted_f.is_empty(),
            "omitted hostServices findings: {omitted_f:?}"
        );
        assert!(
            omitted_doc
                .unwrap()
                .installation
                .core
                .unwrap()
                .host_services
                .is_empty()
        );

        let empty_yaml = sample_installation_yaml().replace(
            "    kernelAudience: sample-kernel\n",
            "    kernelAudience: sample-kernel\n    hostServices: []\n",
        );
        let (empty_doc, empty_f) = parse_inst(&empty_yaml);
        assert!(
            empty_f.is_empty(),
            "empty hostServices findings: {empty_f:?}"
        );
        assert!(
            empty_doc
                .unwrap()
                .installation
                .core
                .unwrap()
                .host_services
                .is_empty()
        );

        let with_host_services = sample_installation_yaml().replace(
            "    kernelAudience: sample-kernel\n",
            "    kernelAudience: sample-kernel\n    hostServices:\n      - alias: catalog-api\n        service: platform-mod/catalog-svc\n        port: 8443\n        podLabels:\n          app: catalog-svc\n        streams:\n          - alpha\n        workloadNamespace: apps\n        audience: mod-catalog-api\n",
        );
        let (parsed_doc, parsed_f) = parse_inst(&with_host_services);
        assert!(
            parsed_f.is_empty(),
            "valid hostServices findings: {parsed_f:?}"
        );
        let parsed = parsed_doc.unwrap();
        let host_services = &parsed.installation.core.as_ref().unwrap().host_services;
        assert_eq!(host_services.len(), 1);
        let hs = &host_services[0];
        assert_eq!(hs.alias, "catalog-api");
        assert_eq!(hs.service, "platform-mod/catalog-svc");
        assert_eq!(hs.port, 8443);
        assert_eq!(hs.workload_namespace.as_deref(), Some("apps"));
        assert_eq!(hs.audience.as_deref(), Some("mod-catalog-api"));
        assert!(hs.applies_to_stream("alpha"));
        assert!(!hs.applies_to_stream("beta"));

        // 2. Schema-level failures in `validate_installation_value`.
        for (label, snippet) in [
            (
                "reserved-alias-kernel",
                "      - alias: kernel\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n",
            ),
            (
                "reserved-alias-gateway",
                "      - alias: gateway\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n",
            ),
            (
                "reserved-alias-telemetry",
                "      - alias: telemetry\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n",
            ),
            (
                "duplicate-alias",
                "      - alias: mod-a\n        service: platform-mod/svc-a\n        port: 8443\n        podLabels:\n          app: a\n      - alias: mod-a\n        service: platform-mod/svc-b\n        port: 8444\n        podLabels:\n          app: b\n",
            ),
            (
                "reserved-ns-default",
                "      - alias: mod-a\n        service: default/kubernetes\n        port: 443\n        podLabels:\n          app: kube\n",
            ),
            (
                "reserved-ns-kube-system",
                "      - alias: mod-a\n        service: kube-system/kube-dns\n        port: 53\n        podLabels:\n          app: dns\n",
            ),
            (
                "reserved-ns-kube-public",
                "      - alias: mod-a\n        service: kube-public/svc\n        port: 8443\n        podLabels:\n          app: svc\n",
            ),
            (
                "reserved-ns-stream",
                "      - alias: mod-a\n        service: stream-alpha/app\n        port: 8443\n        podLabels:\n          app: app\n",
            ),
            (
                "reserved-ns-adapter",
                "      - alias: mod-a\n        service: adapter-erp/proxy\n        port: 8443\n        podLabels:\n          app: proxy\n",
            ),
            (
                "reserved-ns-scheduler",
                "      - alias: mod-a\n        service: scheduler-main/worker\n        port: 8443\n        podLabels:\n          app: worker\n",
            ),
            (
                "service-leading-digit-name",
                "      - alias: mod-a\n        service: platform-mod/1catalog\n        port: 8443\n        podLabels:\n          app: svc\n",
            ),
            (
                "audience-stream-prefix",
                "      - alias: mod-a\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n        audience: stream-alpha\n",
            ),
            (
                "audience-forgejo",
                "      - alias: mod-a\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n        audience: forgejo\n",
            ),
            (
                "audience-kc-realm-management",
                "      - alias: mod-a\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n        audience: realm-management\n",
            ),
            (
                "audience-kc-account",
                "      - alias: mod-a\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n        audience: account\n",
            ),
            (
                "audience-equals-kernel",
                "      - alias: mod-a\n        service: platform-mod/svc\n        port: 8443\n        podLabels:\n          app: svc\n        audience: sample-kernel\n",
            ),
            (
                "duplicate-audience",
                "      - alias: mod-a\n        service: platform-mod/svc-a\n        port: 8443\n        podLabels:\n          app: a\n        audience: shared-aud\n      - alias: mod-b\n        service: platform-mod/svc-b\n        port: 8444\n        podLabels:\n          app: b\n        audience: shared-aud\n",
            ),
        ] {
            let bad_yaml = sample_installation_yaml().replace(
                "    kernelAudience: sample-kernel\n",
                &format!("    kernelAudience: sample-kernel\n    hostServices:\n{snippet}"),
            );
            let (doc, f) = parse_inst(&bad_yaml);
            assert!(
                doc.is_none() || !f.is_empty(),
                "expected validation failure for {label}"
            );
            if label == "audience-equals-kernel" {
                assert_eq!(
                    f.iter()
                        .filter(|x| x.code == "host-service-audience-collision")
                        .count(),
                    1,
                    "kernelAudience collision must be reported exactly once: {f:?}"
                );
            }
        }

        // 3. Cross-field validation checks in `validate_declaration_pr`.
        let base_set = make_set(
            &["retired-stream", "alpha-host-colliding"],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    1,
                ),
                (
                    "beta",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    1,
                ),
                (
                    "gamma",
                    Lifecycle::Detached,
                    AccessMode::Gitops,
                    false,
                    "small",
                    1,
                ),
            ],
        );
        let opts = ValidationOptions::default();
        let base_findings = validate_declaration_pr(&base_set, &base_set, &opts);
        assert!(base_findings.is_empty(), "base findings: {base_findings:?}");

        let make_hs = |alias: &str, service: &str, audience: Option<&str>| CoreHostServiceSpec {
            alias: alias.to_owned(),
            service: service.to_owned(),
            port: 8443,
            pod_labels: BTreeMap::from([("app".to_owned(), "mod".to_owned())]),
            streams: None,
            workload_namespace: Some("apps".to_owned()),
            audience: audience.map(str::to_owned),
        };

        // 3a. Valid entry passes cleanly.
        let mut head = base_set.clone();
        head.installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs(
            "catalog-api",
            "platform-mod/catalog",
            Some("mod-catalog-api"),
        )];
        assert!(
            validate_declaration_pr(&base_set, &head, &opts).is_empty(),
            "valid hostService must pass PR validation"
        );

        // 3b. Audience colliding with controller.identityClientId -> D19 refusal.
        let mut bad_ctrl_aud = head.clone();
        bad_ctrl_aud
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs(
            "catalog-api",
            "platform-mod/catalog",
            Some("ctrl-client"),
        )];
        let f_ctrl = validate_declaration_pr(&base_set, &bad_ctrl_aud, &opts);
        assert!(
            f_ctrl
                .iter()
                .any(|f| f.code == "host-service-audience-collision" && f.rule_ref == "D19"),
            "expected D19 host-service-audience-collision for controller client ID, got {f_ctrl:?}"
        );

        // 3c. Service targeting ANY dynamically derived installation system/core/identity/entry/trust namespace
        //     or reserved prefix -> W9 refusal (C1 + L3).
        for bad_svc in [
            "ctrl-sys/webhook",
            "delivery-sys/repo-server",
            "kern-sys/kernel-api",
            "gw-sys/other-svc",
            "obs-sys/otel",
            "trust-sys/spire-server",
            "entry-sys/entry-gw",
            "id-sys/idp-http",
            "kube-system/kube-dns",
            "default/kubernetes",
            "adapter-erp/proxy",
            "scheduler-main/worker",
            "stream-alpha/app",
        ] {
            let mut bad_ns = head.clone();
            bad_ns
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .identity
                .target = IdentityTarget::InCluster {
                service: "id-sys/idp-http".to_owned(),
                pod_selector: BTreeMap::from([("app".to_owned(), "idp".to_owned())]),
            };
            bad_ns
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .core
                .as_mut()
                .unwrap()
                .host_services = vec![make_hs("catalog-api", bad_svc, None)];
            let f_ns = validate_declaration_pr(&base_set, &bad_ns, &opts);
            assert!(
                f_ns.iter()
                    .any(|f| f.code == "host-service-reserved-namespace" && f.rule_ref == "W9"),
                "expected W9 host-service-reserved-namespace for {bad_svc}, got {f_ns:?}"
            );
        }

        // 3d. Audience colliding with connect.clientId -> D19 refusal.
        let mut bad_connect = head.clone();
        bad_connect
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .connect = Some(crate::declarations::ConnectSpec {
            client_id: "portal-connect".to_owned(),
            hostname: None,
            entry_port: None,
            rights_file: None,
            identity_group_url_template: None,
            components: Vec::new(),
        });
        bad_connect
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs(
            "catalog-api",
            "platform-mod/catalog",
            Some("portal-connect"),
        )];
        let f_conn = validate_declaration_pr(&base_set, &bad_connect, &opts);
        assert!(
            f_conn
                .iter()
                .any(|f| f.code == "host-service-audience-collision" && f.rule_ref == "D19"),
            "expected D19 host-service-audience-collision for connect.clientId, got {f_conn:?}"
        );

        // 3e. Audience matching ANY syntactically valid derived MCP resource URI (active, tombstoned,
        //     OR undeclared Stream like `ledger`, H1 parity with controller) -> D19 refusal.
        for bad_mcp_aud in [
            "https://alpha-mcp.apps.sample.example.org/mcp",
            "https://retired-stream-mcp.apps.sample.example.org/mcp",
            "https://ledger-mcp.apps.sample.example.org/mcp",
        ] {
            let mut bad_mcp = head.clone();
            bad_mcp
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .entry
                .app_domain = Some("apps.sample.example.org".to_owned());
            bad_mcp
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .core
                .as_mut()
                .unwrap()
                .host_services = vec![make_hs(
                "catalog-api",
                "platform-mod/catalog",
                Some(bad_mcp_aud),
            )];
            let f_mcp = validate_declaration_pr(&base_set, &bad_mcp, &opts);
            assert!(
                f_mcp.iter().any(|f| {
                    f.code == "host-service-audience-mcp-resource-collision" && f.rule_ref == "D19"
                }),
                "expected D19 host-service-audience-mcp-resource-collision for {bad_mcp_aud}, got {f_mcp:?}"
            );
        }

        // 3f. Alias colliding with a matching Stream's reaches[] `<stream>-<service>` -> U9 refusal (L3).
        let mut bad_reach = head.clone();
        bad_reach.streams[1]
            .loaded
            .doc
            .stream
            .offers
            .push(OfferSpec {
                service: "svc".to_owned(),
                namespace: "apps".to_owned(),
                port: 8080,
                output_data_class: Some("normal".to_owned()),
            });
        bad_reach.streams[0]
            .loaded
            .doc
            .stream
            .reaches
            .push(ReachSpec {
                stream: "beta".to_owned(),
                service: "svc".to_owned(),
                port: 8080,
            });
        bad_reach
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs("beta-svc", "platform-mod/catalog", None)];
        let f_reach = validate_declaration_pr(&base_set, &bad_reach, &opts);
        assert!(
            f_reach
                .iter()
                .any(|f| f.code == "host-service-alias-reach-collision" && f.rule_ref == "U9"),
            "expected U9 host-service-alias-reach-collision, got {f_reach:?}"
        );

        // 3g. M1: `streams[]` must name declared head Streams with `usesKernel: true` and no `pushBroker`.
        for (target_stream, expected_code) in [
            ("unknown-stream", "host-service-unknown-stream"),
            ("retired-stream", "host-service-unknown-stream"),
            ("gamma", "host-service-stream-ineligible"),
        ] {
            let mut bad_streams = head.clone();
            let mut hs = make_hs("catalog-api", "platform-mod/catalog", None);
            hs.streams = Some(vec![target_stream.to_owned()]);
            bad_streams
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .core
                .as_mut()
                .unwrap()
                .host_services = vec![hs];
            let f_st = validate_declaration_pr(&base_set, &bad_streams, &opts);
            assert!(
                f_st.iter()
                    .any(|f| f.code == expected_code && f.rule_ref == "W9"),
                "expected W9 {expected_code} for streams=[{target_stream}], got {f_st:?}"
            );
        }

        // 3h. Option A derived client-ID collisions (full check/serve parity):
        //     - tombstoned Stream `alpha-host-colliding` collides with `alpha` + alias `colliding`
        //     - sibling Stream's derived `-login` (`alpha` + alias `x-login` vs `alpha-host-x`)
        //     - two host clients (`a` + alias `b-host-c` vs `a-host-b` + alias `c`)
        //     - `connect.clientId` in reserved `stream-<name>-host-<alias>` space (even with no hostServices)
        //     - `controller.identityClientId` in reserved `stream-<name>-host-<alias>` space (even with no hostServices)
        //     - tombstoned Stream `t` reserves `stream-t-host-*` against new Stream `t-host-portal`
        //       and `connect.clientId = stream-t-host-portal`
        let mut bad_cid = head.clone();
        bad_cid
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs(
            "colliding",
            "platform-mod/catalog",
            Some("mod-colliding-api"),
        )];
        let f_cid = validate_declaration_pr(&base_set, &bad_cid, &opts);
        assert!(
            f_cid
                .iter()
                .any(|f| f.code == "host-service-client-id-collision" && f.rule_ref == "W15"),
            "expected W15 host-service-client-id-collision, got {f_cid:?}"
        );

        // Sibling derived `-login` collision: `alpha` + alias `x-login` vs Stream `alpha-host-x`.
        let sib_set = make_set(
            &[],
            &[
                (
                    "alpha",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    1,
                ),
                (
                    "alpha-host-x",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    1,
                ),
            ],
        );
        let mut sib_login_head = sib_set.clone();
        sib_login_head
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![make_hs(
            "x-login",
            "platform-mod/catalog",
            Some("mod-x-login"),
        )];
        let f_sib_login = validate_declaration_pr(&sib_set, &sib_login_head, &opts);
        assert!(
            f_sib_login
                .iter()
                .any(|f| f.code == "host-service-client-id-collision" && f.rule_ref == "W15"),
            "expected W15 host-service-client-id-collision vs sibling `-login`, got {f_sib_login:?}"
        );

        // Two host clients colliding: `a` + alias `b-host-c` and `a-host-b` + alias `c`.
        let two_hs_set = make_set(
            &[],
            &[
                ("a", Lifecycle::Active, AccessMode::Gitops, true, "small", 1),
                (
                    "a-host-b",
                    Lifecycle::Active,
                    AccessMode::Gitops,
                    true,
                    "small",
                    1,
                ),
            ],
        );
        let mut two_hs_head = two_hs_set.clone();
        let mut hs1 = make_hs("b-host-c", "platform-mod/one", Some("mod-one"));
        hs1.streams = Some(vec!["a".to_owned()]);
        let mut hs2 = make_hs("c", "platform-mod/two", Some("mod-two"));
        hs2.streams = Some(vec!["a-host-b".to_owned()]);
        two_hs_head
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .core
            .as_mut()
            .unwrap()
            .host_services = vec![hs1, hs2];
        let f_two_hs = validate_declaration_pr(&two_hs_set, &two_hs_head, &opts);
        assert!(
            f_two_hs
                .iter()
                .any(|f| f.code == "host-service-client-id-collision" && f.rule_ref == "W15"),
            "expected W15 host-service-client-id-collision for two colliding host clients, got {f_two_hs:?}"
        );

        // `controller.identityClientId` = `stream-alpha-host-agent` refused even with empty hostServices.
        let mut bad_ctrl = base_set.clone();
        bad_ctrl
            .installation
            .as_mut()
            .unwrap()
            .doc
            .installation
            .controller
            .identity_client_id = "stream-alpha-host-agent".to_owned();
        let f_ctrl = validate_declaration_pr(&base_set, &bad_ctrl, &opts);
        assert!(
            f_ctrl
                .iter()
                .any(|f| f.code == "controller-client-id-collision" && f.rule_ref == "W15"),
            "expected W15 controller-client-id-collision for stream-alpha-host-agent, got {f_ctrl:?}"
        );

        // `connect.clientId` = `stream-alpha-host-portal` (live Stream) and
        // `stream-retired-stream-host-portal` (tombstoned Stream) refused even with empty hostServices.
        for bad_connect_id in [
            "stream-alpha-host-portal",
            "stream-retired-stream-host-portal",
        ] {
            let mut bad_conn = base_set.clone();
            bad_conn
                .installation
                .as_mut()
                .unwrap()
                .doc
                .installation
                .connect = Some(crate::declarations::ConnectSpec {
                client_id: bad_connect_id.to_owned(),
                hostname: None,
                entry_port: None,
                rights_file: None,
                identity_group_url_template: None,
                components: Vec::new(),
            });
            let f_conn = validate_declaration_pr(&base_set, &bad_conn, &opts);
            assert!(
                f_conn
                    .iter()
                    .any(|f| f.code == "connect-client-id-collision" && f.rule_ref == "W15"),
                "expected W15 connect-client-id-collision for {bad_connect_id}, got {f_conn:?}"
            );
        }

        // Tombstoned Stream `t` reserves `stream-t-host-*` against a new Stream `t-host-portal`.
        let tomb_host_base = make_set(&["t"], &[]);
        let tomb_host_head = make_set(
            &["t"],
            &[(
                "t-host-portal",
                Lifecycle::Active,
                AccessMode::Gitops,
                true,
                "small",
                1,
            )],
        );
        let f_tomb_host = validate_declaration_pr(&tomb_host_base, &tomb_host_head, &opts);
        assert!(
            f_tomb_host
                .iter()
                .any(|f| f.code == "host-service-client-id-collision" && f.rule_ref == "W15"),
            "expected W15 host-service-client-id-collision against tombstoned `t`, got {f_tomb_host:?}"
        );
    }
}
