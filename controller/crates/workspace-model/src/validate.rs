//! Deterministic cross-file and PR-diff declaration validator (`SPEC.md` §§4.1–4.3, 4.6, 5.7, 8.4, 10.3, 12).
//!
//! Feature: WS4b, WS-ENT-2
//!
//! Pure offline validation over `base` and `head` declaration snapshots with zero Kubernetes,
//! filesystem, or network dependencies. Enforces `W2`, `W6`, `W10`, `W15`, `W31`, `W34`, `W35`,
//! `W36`, `W38`, `W40`, and `U18`.

use std::collections::{BTreeMap, BTreeSet};

use crate::declarations::{
    CANONICAL_CPU_USAGE_UNIT, CANONICAL_MEMORY_USAGE_UNIT, CANONICAL_OWN_NODE_USAGE_UNIT,
    CANONICAL_STORAGE_USAGE_UNIT, IdentityTarget, InstallationFile, StreamFile, TombstonesFile,
    TreeSide, ValidationFinding,
};
use crate::domain::{AccessMode, Lifecycle, validate_rfc1035_label};
use crate::enterprise::{
    EnterpriseBindingFile, KERNEL_GENERATED_REPO_PATH, KernelGeneratedFile,
    match_group_subject_against_scheme,
};
use crate::quantities::{
    CpuMillicores, ExactBytes, is_ipv4_literal_host, oci_chart_authority, oci_chart_repo_path,
    oci_chart_version, pinned_image_authority, pinned_image_repo_path, pinned_image_tag,
    repo_matches_registry_prefix, spiffe_path, spiffe_trust_domain, url_authority,
    url_has_path_traversal, url_host, url_path_prefix,
};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};
use crate::u18::U18Matrix;
use crate::{MAX_DNS_LABEL_LEN, STREAM_NAMESPACE_PREFIX};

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

/// Full parsed declaration set for one side (`base` or `head`) of a pull request.
#[derive(Debug, Clone, Default)]
pub struct DeclarationSet {
    pub has_installation_file: bool,
    pub installation: Option<LoadedDoc<InstallationFile>>,
    pub has_tombstones_file: bool,
    pub tombstones: Option<LoadedDoc<TombstonesFile>>,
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
    /// True whenever an unknown root file or directory exists on this side (`SPEC.md` §§4.1, 8.4).
    pub has_unknown_root_entries: bool,
}

impl DeclarationSet {
    /// Returns `true` when this tree is a completely empty bootstrap base with no declaration files.
    #[must_use]
    pub fn is_empty_bootstrap(&self) -> bool {
        !self.has_installation_file
            && !self.has_tombstones_file
            && self.present_stream_stems.is_empty()
            && self.streams.is_empty()
            && !self.has_enterprise_entries
            && self.enterprise.is_none()
            && !self.has_kernel_entries
            && self.kernel_generated.is_none()
            && !self.has_unknown_root_entries
    }
}

/// Options governing offline cross-file validation.
#[derive(Debug, Clone, Default)]
pub struct ValidationOptions {
    pub u18_matrix: U18Matrix,
    pub host_k8s_minor: Option<(u64, u64)>,
}

/// Runs all cross-file and `base`-vs-`head` PR validation rules deterministically.
#[must_use]
pub fn validate_declaration_pr(
    base: &DeclarationSet,
    head: &DeclarationSet,
    opts: &ValidationOptions,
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
    sort_findings(&mut findings);
    findings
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
    let controller_client_id = head
        .installation
        .as_ref()
        .map(|inst| inst.doc.installation.controller.identity_client_id.as_str());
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
        if let Some(ctrl_id) = controller_client_id {
            let workload_id = format!("stream-{name}");
            let login_id = format!("stream-{name}-login");
            let kernel_id = format!("stream-{name}-kernel");
            if ctrl_id == workload_id
                || ctrl_id == login_id
                || (has_core && entry.loaded.doc.stream.uses_kernel && ctrl_id == kernel_id)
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
        }
        for (idx, src) in inst.delivery.catalog_sources.iter().enumerate() {
            list.push((
                join_index("/installation/delivery/catalogSources", idx),
                src.as_str(),
                true,
            ));
        }
        list
    };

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
    }
    if let IdentityTarget::InCluster { service, .. } = &inst.identity.target {
        system_namespaces.push(("/installation/identity/service", namespace_prefix(service)));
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
            } else {
                match match_group_subject_against_scheme(&call.subject, &inst.identity.group_scheme)
                {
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

            if call.capability.is_empty()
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

fn namespace_prefix(namespaced: &str) -> &str {
    namespaced.split('/').next().unwrap_or("")
}

fn targets_stream_cluster_service(raw_url: &str) -> bool {
    let Some(host) = url_host(raw_url) else {
        return false;
    };
    let labels: Vec<&str> = host.split('.').collect();
    // Matches both `<svc>.stream-<name>` (in-cluster DNS search-path form) and
    // `<svc>.stream-<name>.svc[.cluster.local]`.
    if labels.len() == 2 && labels[1].starts_with(STREAM_NAMESPACE_PREFIX) {
        return true;
    }
    labels
        .windows(2)
        .any(|w| w[0].starts_with(STREAM_NAMESPACE_PREFIX) && w[1] == "svc")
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
                "schema: workspaces/v1\nstream:\n  name: {name}\n  lifecycle: {lc}\n  size: {size}\n  pool: shared\n  runtime: default\n  access: {acc}\n  usesKernel: {uses_k}\n  dataClass: normal\n  modelTokensPerDay: 1000\n  offers: []\n  reaches: []\n  ring: {ring}\n"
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
}
