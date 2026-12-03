//! Bounded Kani formal safety proofs for `workspace-controller` invariants (`WS7`, `WS8b`, `WS8c`;
//! `SPEC.md` §§4.4, 4.6, 5.5 A7, 5.6, 5.7, 8.1, 8.3, 9, 10.2, 12 `W8`/`W14`/`W15`/`W21`/`W34`/`W37`).
//!
//! Feature: WS7, WS8b, WS8c
//!
//! Run each harness individually under an explicit timeout guard:
//! `timeout 300 cargo kani --manifest-path controller/Cargo.toml -p workspace-controller --harness <name>`
//!
//! Pure state-machine models (`classify_k4_pr_gate`, `BoundedBackfillModel`) are compiled both
//! into the Kani harnesses (under `#[cfg(kani)]`) and directly into `tests/safety_invariants.rs`
//! (via `#[path]`), where every transition cell and buffer operation is bisimulated against
//! production `evaluate_pr_quiesce_gate` and `PendingBucketBuffer`.

use workspace_model::domain::Lifecycle;

/// Deterministic outcome of the `WS8b` `K4` PR quiesce gate (`SPEC.md` §§4.6, 8.3; `W34`/`W36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct K4GateDecision {
    pub requires_stream_open: bool,
    pub admitted: bool,
}

/// Pure `K4` PR quiesce gate classifier over `(base_lc, head_lc, base_uses_kernel,
/// head_uses_kernel, deleted, kernel_reachable, response_valid, drained_and_quiesced)`.
///
/// Verified symbolically by Kani and bisimulated exhaustively cell-by-cell against production
/// `evaluate_pr_quiesce_gate` in `tests/safety_invariants.rs`.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "models every orthogonal input axis of evaluate_pr_quiesce_gate cleanly without heap allocation"
)]
pub const fn classify_k4_pr_gate(
    base_lc: Lifecycle,
    head_lc: Lifecycle,
    base_uses_kernel: bool,
    head_uses_kernel: bool,
    deleted: bool,
    kernel_reachable: bool,
    response_valid: bool,
    drained_and_quiesced: bool,
) -> K4GateDecision {
    if deleted {
        let forbidden_delete = base_uses_kernel && !matches!(base_lc, Lifecycle::Detached);
        return K4GateDecision {
            requires_stream_open: false,
            admitted: !forbidden_delete,
        };
    }

    let disable_during_active_or_drain = base_uses_kernel
        && !head_uses_kernel
        && matches!(base_lc, Lifecycle::Active | Lifecycle::Draining);
    let is_drain_exit = matches!(base_lc, Lifecycle::Draining)
        && matches!(head_lc, Lifecycle::Sleeping | Lifecycle::Detached);
    let enable_during_drain_exit = !base_uses_kernel && head_uses_kernel && is_drain_exit;
    let direct_active_stop = matches!(base_lc, Lifecycle::Active)
        && matches!(head_lc, Lifecycle::Sleeping | Lifecycle::Detached)
        && (base_uses_kernel || head_uses_kernel);

    let requires_stream_open = is_drain_exit && base_uses_kernel;
    let open_ok =
        !requires_stream_open || (kernel_reachable && response_valid && drained_and_quiesced);

    let admitted = !disable_during_active_or_drain
        && !enable_during_drain_exit
        && !direct_active_stop
        && open_ok;

    K4GateDecision {
        requires_stream_open,
        admitted,
    }
}

/// Fixed-capacity bounded backfill queue model mirroring `PendingBucketBuffer`'s exact ordering,
/// monotonic stage retention (`0=AwaitingMetrics < 1=AwaitingStreamTasks < 2=Ready`), and eviction
/// semantics without `std::collections::BTreeMap` node-split symex overhead.
///
/// Verified symbolically by Kani and bisimulated in lock-step against production
/// `PendingBucketBuffer` in `tests/safety_invariants.rs`.
pub struct BoundedBackfillModel<const CAP: usize> {
    cap: usize,
    len: usize,
    keys: [u16; CAP],
    stages: [u8; CAP],
    attempts: [u32; CAP],
    evicted_total: u64,
}

impl<const CAP: usize> BoundedBackfillModel<CAP> {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            len: 0,
            keys: [0; CAP],
            stages: [0; CAP],
            attempts: [0; CAP],
            evicted_total: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn evicted_total(&self) -> u64 {
        self.evicted_total
    }

    #[must_use]
    pub fn find(&self, key: u16) -> Option<usize> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == key {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    #[must_use]
    pub fn stage_of(&self, key: u16) -> Option<u8> {
        self.find(key).map(|idx| self.stages[idx])
    }

    #[must_use]
    pub fn attempts_of(&self, key: u16) -> Option<u32> {
        self.find(key).map(|idx| self.attempts[idx])
    }

    /// Inserts or updates a bucket, returning `(inserted_new, evicted_key)`.
    pub fn upsert(&mut self, key: u16, stage: u8) -> (bool, Option<u16>) {
        if let Some(idx) = self.find(key) {
            if stage > self.stages[idx] {
                self.stages[idx] = stage;
            }
            return (false, None);
        }

        if self.len >= self.cap {
            let mut oldest_idx = 0usize;
            let mut i = 1usize;
            while i < self.len {
                if self.keys[i] < self.keys[oldest_idx] {
                    oldest_idx = i;
                }
                i += 1;
            }
            if key < self.keys[oldest_idx] {
                self.evicted_total = self.evicted_total.saturating_add(1);
                return (false, Some(key));
            }
            let evicted = self.keys[oldest_idx];
            self.evicted_total = self.evicted_total.saturating_add(1);
            self.keys[oldest_idx] = key;
            self.stages[oldest_idx] = stage;
            self.attempts[oldest_idx] = 0;
            return (true, Some(evicted));
        }

        let pos = self.len;
        self.keys[pos] = key;
        self.stages[pos] = stage;
        self.attempts[pos] = 0;
        self.len += 1;
        (true, None)
    }

    pub fn record_deferred_attempt(&mut self, key: u16, stage: Option<u8>) {
        if let Some(idx) = self.find(key) {
            if let Some(next_stage) = stage
                && next_stage >= self.stages[idx]
            {
                self.stages[idx] = next_stage;
            }
            self.attempts[idx] = self.attempts[idx].saturating_add(1);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use std::time::Duration;

    use k8s_openapi::api::core::v1::{Node, PersistentVolumeClaim, Pod, PodSpec, PodStatus};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use k8s_openapi::jiff::Timestamp;
    use workspace_model::domain::{Lifecycle, StreamName};

    use crate::identity::{
        GroupProtectionClass, is_realm_group_membership_sync_permitted,
        is_realm_group_prune_permitted,
    };
    use crate::lifecycle::{
        MAX_POD_GRACE_PERIOD_SECS, MIN_POD_GRACE_PERIOD_SECS, effective_pod_grace_period,
        is_active_control_plane_pod, is_synced_workload_pod,
    };
    use crate::metering::{
        PodMetricSample, PodOwnership, PodTaskDisposition, SECONDS_PER_HOUR, UtcHourBucket,
        classify_pod_task, is_leap_year, node_active_seconds_in_bucket,
        pvc_active_seconds_in_bucket,
    };
    use crate::quiesce::{
        OpenHoldRef, OpenTimerRef, StreamOpenStatus, compute_exponential_backoff,
    };
    use crate::rbac::{
        CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, RBAC_API_GROUP, VirtualRbacGuard,
        WORKSPACE_MEMBERS_OBJECT_NAME, validate_virtual_scope, workspace_members_role_ref,
    };

    use super::{BoundedBackfillModel, classify_k4_pr_gate};

    fn any_lifecycle() -> Lifecycle {
        let idx: u8 = kani::any();
        kani::assume(idx < 4);
        match idx {
            0 => Lifecycle::Active,
            1 => Lifecycle::Draining,
            2 => Lifecycle::Sleeping,
            _ => Lifecycle::Detached,
        }
    }

    // =======================================================================
    // WS7: Structural Data-Preservation & Grace-Period Clamp Proofs
    // =======================================================================

    /// Proves production `effective_pod_grace_period` NEVER panics, NEVER force-deletes (`0`s),
    /// ALWAYS clamps strictly into `1..=30` (`MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS`,
    /// rule `A7`/`W37`), and preserves shorter positive pod grace periods across ALL `Option<i64>`
    /// and `u32`.
    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_ws7_grace_period_strict_clamp() {
        let has_spec: bool = kani::any();
        let has_grace: bool = kani::any();
        let raw_grace: i64 = kani::any();
        let max_grace_secs: u32 = kani::any();

        let pod_without_spec = Pod::default();
        let pod_with_spec = Pod {
            spec: Some(PodSpec {
                termination_grace_period_seconds: if has_grace { Some(raw_grace) } else { None },
                ..PodSpec::default()
            }),
            ..Pod::default()
        };

        let pod_ref = if has_spec {
            &pod_with_spec
        } else {
            &pod_without_spec
        };
        let effective = effective_pod_grace_period(pod_ref, max_grace_secs);

        assert!(effective >= MIN_POD_GRACE_PERIOD_SECS);
        assert!(effective <= MAX_POD_GRACE_PERIOD_SECS);
        assert!(effective >= 1 && effective <= 30);

        let capped_max = max_grace_secs.clamp(MIN_POD_GRACE_PERIOD_SECS, MAX_POD_GRACE_PERIOD_SECS);
        if has_spec && has_grace && raw_grace >= 1 && raw_grace <= i64::from(capped_max) {
            assert!(i64::from(effective) == raw_grace);
        } else {
            assert!(effective == capped_max);
        }

        // Both `Pod` fixtures contain zero heap allocations; skip CBMC walking 60 unreachable
        // `k8s_openapi` drop-glue arms after all assertions have already completed.
        core::mem::forget(pod_without_spec);
        core::mem::forget(pod_with_spec);
    }

    /// Proves production `VirtualRbacGuard::guard_write` NEVER admits any target resource outside
    /// `ClusterRole/workspace-members` and `ClusterRoleBinding/workspace-members`, and proves
    /// `workspace_members_role_ref()` targets ONLY `ClusterRole/workspace-members` (`W8`).
    #[kani::proof]
    #[kani::unwind(28)]
    fn verify_ws7_virtual_rbac_scope_guard() {
        let kind_idx: u8 = kani::any();
        kani::assume(kind_idx < 14);
        let kind: &'static str = match kind_idx {
            0 => CLUSTER_ROLE_KIND,
            1 => CLUSTER_ROLE_BINDING_KIND,
            2 => "Namespace",
            3 => "PersistentVolumeClaim",
            4 => "PersistentVolume",
            5 => "Secret",
            6 => "ConfigMap",
            7 => "Pod",
            8 => "Service",
            9 => "Role",
            10 => "RoleBinding",
            11 => "ServiceAccount",
            12 => "Node",
            _ => "",
        };

        let name_idx: u8 = kani::any();
        kani::assume(name_idx < 8);
        let name: &'static str = match name_idx {
            0 => WORKSPACE_MEMBERS_OBJECT_NAME,
            1 => "cluster-admin",
            2 => "system:masters",
            3 => "workspace-member",
            4 => "workspace-members-extra",
            5 => "WORKSPACE-MEMBERS",
            6 => "default",
            _ => "",
        };

        let guard = VirtualRbacGuard::new(());
        let guarded = guard.guard_write(kind, name);

        let expected_ok = (kind_idx == 0 || kind_idx == 1) && name_idx == 0;
        assert!(guarded.is_ok() == expected_ok);

        // Protected data resources are NEVER admitted.
        if kind_idx == 2 || kind_idx == 3 || kind_idx == 4 {
            assert!(guarded.is_err());
        }

        // Fixed RoleRef targets ONLY `rbac.authorization.k8s.io/ClusterRole/workspace-members`.
        let role_ref = workspace_members_role_ref();
        assert!(role_ref.api_group == RBAC_API_GROUP);
        assert!(role_ref.kind == CLUSTER_ROLE_KIND);
        assert!(role_ref.name == WORKSPACE_MEMBERS_OBJECT_NAME);
        assert!(validate_virtual_scope(&role_ref.kind, &role_ref.name).is_ok());
    }

    /// Proves directly on production `is_synced_workload_pod` and `is_active_control_plane_pod`
    /// for unlabeled host Pods (`labels: None`, avoiding `BTreeMap` symex blowup; labeled Pods and
    /// predicate mutual exclusion are verified exhaustively in `tests/safety_invariants.rs`):
    /// - Any Pod lacking `vcluster.loft.sh/managed-by` is NEVER classified as a synced workload
    ///   pod across all namespace (`None`, matching, foreign), name, and phase combinations (`U3`).
    /// - Control-plane pod detection matches `vc-a-<ordinal>` in matching/`None` namespace iff the
    ///   pod phase is non-terminal (`None`/`Pending`/`Running`), and NEVER matches foreign
    ///   namespaces, foreign releases, or terminal `Succeeded`/`Failed` pods.
    #[kani::proof]
    #[kani::unwind(14)]
    fn verify_ws7_unlabeled_pod_cleanup_predicates() {
        let Ok(stream) = StreamName::parse("a") else {
            kani::assert(false, "`a` is a valid StreamName");
            return;
        };

        let ns_idx: u8 = kani::any();
        kani::assume(ns_idx < 3);
        let name_idx: u8 = kani::any();
        kani::assume(name_idx < 4);
        let phase_idx: u8 = kani::any();
        kani::assume(phase_idx < 5);

        let namespace = match ns_idx {
            0 => None,
            1 => Some(String::from("stream-a")),
            _ => Some(String::from("stream-b")),
        };
        let name = match name_idx {
            0 => None,
            1 => Some(String::from("app-0")),
            2 => Some(String::from("vc-a-0")),
            _ => Some(String::from("vc-b-0")),
        };
        let phase = match phase_idx {
            0 => None,
            1 => Some(String::from("Pending")),
            2 => Some(String::from("Running")),
            3 => Some(String::from("Succeeded")),
            _ => Some(String::from("Failed")),
        };

        let pod = Pod {
            metadata: ObjectMeta {
                name,
                namespace,
                labels: None,
                ..ObjectMeta::default()
            },
            status: Some(PodStatus {
                phase,
                ..PodStatus::default()
            }),
            ..Pod::default()
        };

        // Unlabeled pods are NEVER selected for synced-pod deletion (`U3`).
        assert!(!is_synced_workload_pod(&stream, &pod));

        // Exact characterization of production `is_active_control_plane_pod` for unlabeled pods:
        let is_active_cp = is_active_control_plane_pod(&stream, &pod);
        let ns_in_scope = ns_idx == 0 || ns_idx == 1;
        let cp_name = name_idx == 2;
        let non_terminal = phase_idx <= 2;
        assert!(is_active_cp == (ns_in_scope && cp_name && non_terminal));

        core::mem::forget(pod);
    }

    // =======================================================================
    // WS8b: Fail-Closed K4 Quiesce Gate & Backoff Proofs
    // =======================================================================

    /// Proves directly on production `StreamOpenStatus::is_drained_and_quiesced`,
    /// `StreamOpenStatus::validate`, production `compute_exponential_backoff`, and the shared
    /// `classify_k4_pr_gate` (bisimulated exhaustively against production
    /// `evaluate_pr_quiesce_gate` in `tests/safety_invariants.rs`) that:
    /// - `is_drained_and_quiesced() <=> quiesced && runs.is_empty() && holds.is_empty() && timers.is_empty()`.
    /// - `validate()` rejects any `seq > 2^53 - 1`.
    /// - For `usesKernel == true`, `draining -> sleeping` / `draining -> detached` is admitted
    ///   IFF `kernel_reachable && response_valid && quiesced && runs == 0 && holds == 0 && timers == 0`.
    /// - For `usesKernel == false`, zero `stream-open` call is required.
    /// - Backoff stays bounded within `[initial, max]` and is monotonic without overflow.
    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_ws8b_fail_closed_k4_quiesce_gate_and_backoff() {
        let quiesced: bool = kani::any();
        let has_runs: bool = kani::any();
        let has_holds: bool = kani::any();
        let has_timers: bool = kani::any();
        let seq: u64 = kani::any();

        let runs = if has_runs {
            vec![String::from("r1")]
        } else {
            Vec::new()
        };
        let holds = if has_holds {
            vec![OpenHoldRef {
                hold: String::from("h1"),
                run: String::from("r1"),
            }]
        } else {
            Vec::new()
        };
        let timers = if has_timers {
            vec![OpenTimerRef {
                run: String::from("r1"),
                due: 1,
            }]
        } else {
            Vec::new()
        };

        let status = StreamOpenStatus {
            quiesced,
            runs,
            holds,
            timers,
            seq,
        };
        let drained_and_quiesced = status.is_drained_and_quiesced();
        assert!(drained_and_quiesced == (quiesced && !has_runs && !has_holds && !has_timers));
        let response_valid = status.validate().is_ok();
        assert!(response_valid == (seq <= ((1_u64 << 53) - 1)));

        let base_lc = any_lifecycle();
        let head_lc = any_lifecycle();
        let base_uses_kernel: bool = kani::any();
        let head_uses_kernel: bool = kani::any();
        let deleted: bool = kani::any();
        let kernel_reachable: bool = kani::any();

        let decision = classify_k4_pr_gate(
            base_lc,
            head_lc,
            base_uses_kernel,
            head_uses_kernel,
            deleted,
            kernel_reachable,
            response_valid,
            drained_and_quiesced,
        );

        // When `usesKernel == true` at both base and head, `draining -> sleeping` / `detached`
        // requires `stream-open` and admits IFF kernel is reachable, wire status is valid, and
        // `quiesced && runs.is_empty() && holds.is_empty() && timers.is_empty()`.
        if !deleted
            && base_uses_kernel
            && head_uses_kernel
            && matches!(base_lc, Lifecycle::Draining)
            && matches!(head_lc, Lifecycle::Sleeping | Lifecycle::Detached)
        {
            assert!(decision.requires_stream_open);
            assert!(
                decision.admitted
                    == (kernel_reachable
                        && response_valid
                        && quiesced
                        && !has_runs
                        && !has_holds
                        && !has_timers)
            );
        }

        core::mem::forget(status);

        // When `usesKernel == false` at both base and head, ZERO kernel call is ever required.
        if !base_uses_kernel && !head_uses_kernel {
            assert!(!decision.requires_stream_open);
        }

        // Deleting a `usesKernel: true` Stream while not `detached` is ALWAYS rejected (`W36`).
        if deleted && base_uses_kernel && !matches!(base_lc, Lifecycle::Detached) {
            assert!(!decision.admitted);
        }

        // Bounded monotonic exponential backoff directly on production `compute_exponential_backoff`.
        let initial_ms: u64 = kani::any();
        let max_ms: u64 = kani::any();
        let attempt: u32 = kani::any();
        kani::assume(initial_ms >= 5 && initial_ms <= 600_000);
        kani::assume(max_ms >= initial_ms && max_ms <= 600_000);

        let initial = Duration::from_millis(initial_ms);
        let max = Duration::from_millis(max_ms);
        let wait = compute_exponential_backoff(initial, max, attempt);
        let next_wait = compute_exponential_backoff(initial, max, attempt.saturating_add(1));

        assert!(wait >= initial);
        assert!(wait <= max);
        assert!(next_wait >= wait);
        assert!(next_wait <= max);
    }

    // =======================================================================
    // WS8c: Production Metering Bounds, Parsers & Zero-Eviction Backfill Proofs
    // =======================================================================

    /// Proves exact Gregorian leap-year & UTC calendar validation and 3600s interval invariants
    /// directly on production `is_leap_year`, `UtcHourBucket::new`, `start_unix_secs`, and
    /// `end_unix_secs` over ALL `(year, month, day, hour)` combinations (`WS8c`).
    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_ws8c_utc_hour_bucket_bounds() {
        let year: u16 = kani::any();
        let month: u8 = kani::any();
        let day: u8 = kani::any();
        let hour: u8 = kani::any();

        // Independent inline Gregorian leap-year rule (non-circular check of production `is_leap_year`).
        let expected_leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        assert!(is_leap_year(year) == expected_leap);

        let expected_max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31_u8,
            4 | 6 | 9 | 11 => 30_u8,
            2 => {
                if expected_leap {
                    29_u8
                } else {
                    28_u8
                }
            }
            _ => 0_u8,
        };
        let expected_valid = (1970..=9999).contains(&year)
            && (1..=12).contains(&month)
            && day >= 1
            && day <= expected_max_day
            && hour < 24;

        match UtcHourBucket::new(year, month, day, hour) {
            Ok(bucket) => {
                assert!(expected_valid);
                assert!(bucket.year() == year);
                assert!(bucket.month() == month);
                assert!(bucket.day() == day);
                assert!(bucket.hour() == hour);
                let start = bucket.start_unix_secs();
                let end = bucket.end_unix_secs();
                assert!(start >= 0);
                assert!(end - start == SECONDS_PER_HOUR);
            }
            Err(_) => {
                assert!(!expected_valid);
            }
        }
    }

    /// Proves directly on production `node_active_seconds_in_bucket` and
    /// `pvc_active_seconds_in_bucket` that object lifetime overlap is ALWAYS clamped into
    /// `0..=3600`, returns `0` for disjoint or inverted lifetimes, and matches exact clipped
    /// interval length (`WS8c`).
    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_ws8c_active_seconds_overlap_bounds() {
        let Ok(bucket) = UtcHourBucket::new(2026, 11, 24, 10) else {
            kani::assert(false, "fixed valid UTC hour bucket must construct");
            return;
        };
        let b_start = bucket.start_unix_secs();
        let b_end = bucket.end_unix_secs();

        let has_created: bool = kani::any();
        let has_deleted: bool = kani::any();
        let created_offset: i32 = kani::any();
        let deleted_offset: i32 = kani::any();
        // Cover wide window before, inside, and after the 3600s hour bucket.
        kani::assume((-10_000..=10_000).contains(&created_offset));
        kani::assume((-10_000..=10_000).contains(&deleted_offset));

        let created_ts = if has_created {
            Some(Time(Timestamp::constant(
                b_start + i64::from(created_offset),
                0,
            )))
        } else {
            None
        };
        let deleted_ts = if has_deleted {
            Some(Time(Timestamp::constant(
                b_start + i64::from(deleted_offset),
                0,
            )))
        } else {
            None
        };

        let node = Node {
            metadata: ObjectMeta {
                creation_timestamp: created_ts.clone(),
                deletion_timestamp: deleted_ts.clone(),
                ..ObjectMeta::default()
            },
            ..Node::default()
        };
        let pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                creation_timestamp: created_ts,
                deletion_timestamp: deleted_ts,
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        };

        let node_secs = node_active_seconds_in_bucket(&node, bucket);
        let pvc_secs = pvc_active_seconds_in_bucket(&pvc, bucket);
        assert!(node_secs == pvc_secs);
        assert!(node_secs <= 3_600);

        let eff_start = if has_created {
            (b_start + i64::from(created_offset)).max(b_start)
        } else {
            b_start
        };
        let eff_end = if has_deleted {
            (b_start + i64::from(deleted_offset)).min(b_end)
        } else {
            b_end
        };
        let expected = if eff_end <= eff_start {
            0_u64
        } else {
            (eff_end - eff_start) as u64
        };
        assert!(node_secs == expected);

        core::mem::forget(node);
        core::mem::forget(pvc);
    }

    /// Proves directly on production `classify_pod_task` (anti-spoofing / fail-closed billing,
    /// `W12`, `W14`, `D14`, `D18`) over ALL `(uses_kernel, PodOwnership, task_label)` states in
    /// default host-usage mode (`valid_stream_tasks == None` per `nexus_v2#138`):
    /// - ZERO pods are ever excluded from `betrieb/<stream>`.
    /// - `LayerOwned` and `Unknown` pods ALWAYS count in standing operational usage.
    /// - Synced workload pods in `usesKernel: true` Streams count under `IncludedHostUsageDefault`
    ///   (no warning anomaly) when optional task-lookup filtering is absent.
    #[kani::proof]
    #[kani::unwind(12)]
    fn verify_ws8c_classify_pod_task_standing_attribution() {
        let Ok(stream) = StreamName::parse("a") else {
            kani::assert(false, "`a` is a valid StreamName");
            return;
        };
        let uses_kernel: bool = kani::any();
        let own_idx: u8 = kani::any();
        kani::assume(own_idx < 3);
        let ownership = match own_idx {
            0 => PodOwnership::LayerOwned,
            1 => PodOwnership::SyncedWorkload,
            _ => PodOwnership::Unknown,
        };
        let lbl_idx: u8 = kani::any();
        kani::assume(lbl_idx < 5);
        let task_label = match lbl_idx {
            0 => None,
            1 => Some(String::new()),
            2 => Some(String::from("betrieb")),
            3 => Some(String::from("betrieb/a")),
            _ => Some(String::from("t1")),
        };

        let pod = PodMetricSample {
            pod_name: String::from("p"),
            task_label,
            ownership,
            cpu_millicore_seconds: 1,
            memory_mib_seconds: 1,
        };

        let disp = classify_pod_task(uses_kernel, &stream, &pod, None);

        // Fail-closed invariant: without a verified K3 `stream-tasks` match, NO pod may be excluded.
        assert!(disp.counts_in_standing_task());

        match (uses_kernel, ownership) {
            (_, PodOwnership::LayerOwned) => {
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedLayerOwned { .. }
                ));
            }
            (false, PodOwnership::SyncedWorkload | PodOwnership::Unknown) => {
                assert!(matches!(disp, PodTaskDisposition::IncludedNonKernelStream));
                assert!(!disp.is_warning_anomaly());
            }
            (true, PodOwnership::Unknown) => {
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedUnknownPodMetadata
                ));
                assert!(disp.is_warning_anomaly());
            }
            (true, PodOwnership::SyncedWorkload) => {
                assert!(matches!(disp, PodTaskDisposition::IncludedHostUsageDefault));
                assert!(!disp.is_warning_anomaly());
            }
        }

        core::mem::forget(disp);
        core::mem::forget(pod);
    }

    /// Proves directly on production `classify_pod_task` when optional K3 task-lookup filtering IS
    /// attached (`valid_stream_tasks == Some(&empty_tasks)`) that missing labels, spoofed standing
    /// labels (`"betrieb"`, `"betrieb/a"`), and unverified task labels on synced workload pods in
    /// `usesKernel: true` Streams ALWAYS fail closed into `betrieb/<stream>` with
    /// `is_warning_anomaly() == true`.
    #[kani::proof]
    #[kani::unwind(12)]
    fn verify_ws8c_classify_pod_task_filter_fail_closed() {
        let Ok(stream) = StreamName::parse("a") else {
            kani::assert(false, "`a` is a valid StreamName");
            return;
        };
        let lbl_idx: u8 = kani::any();
        kani::assume(lbl_idx < 5);
        let task_label = match lbl_idx {
            0 => None,
            1 => Some(String::new()),
            2 => Some(String::from("betrieb")),
            3 => Some(String::from("betrieb/a")),
            _ => Some(String::from("t1")),
        };

        let pod = PodMetricSample {
            pod_name: String::from("p"),
            task_label,
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 1,
            memory_mib_seconds: 1,
        };

        let empty_tasks = std::collections::BTreeSet::new();
        let disp = classify_pod_task(true, &stream, &pod, Some(&empty_tasks));

        assert!(disp.counts_in_standing_task());
        assert!(disp.is_warning_anomaly());
        match lbl_idx {
            0 | 1 => {
                assert!(matches!(disp, PodTaskDisposition::IncludedMissingTaskLabel));
            }
            2 | 3 => {
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedStandingTaskLabel { .. }
                ));
            }
            _ => {
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedUnverifiedTaskLabel { .. }
                ));
            }
        }

        core::mem::forget(disp);
        core::mem::forget(pod);
    }

    /// Companion proof on production `classify_pod_task` with a populated K3 task set (`{"t1"}`):
    /// proves that ONLY the verified non-standing task `"t1"` is excluded
    /// (`ExcludedVerifiedApplicationTask`), while `"t2"`, missing labels, and spoofed standing
    /// labels (`"betrieb"`, `"betrieb/a"`) ALWAYS fail closed into `betrieb/<stream>`.
    #[kani::proof]
    #[kani::unwind(12)]
    fn verify_ws8c_classify_pod_task_populated_filter() {
        let Ok(stream) = StreamName::parse("a") else {
            kani::assert(false, "`a` is a valid StreamName");
            return;
        };
        let lbl_idx: u8 = kani::any();
        kani::assume(lbl_idx < 6);
        let task_label = match lbl_idx {
            0 => None,
            1 => Some(String::new()),
            2 => Some(String::from("betrieb")),
            3 => Some(String::from("betrieb/a")),
            4 => Some(String::from("t1")),
            _ => Some(String::from("t2")),
        };

        let pod = PodMetricSample {
            pod_name: String::from("p"),
            task_label,
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 1,
            memory_mib_seconds: 1,
        };

        let mut known_tasks = std::collections::BTreeSet::new();
        known_tasks.insert(String::from("t1"));
        let disp = classify_pod_task(true, &stream, &pod, Some(&known_tasks));

        match lbl_idx {
            0 | 1 => {
                assert!(disp.counts_in_standing_task());
                assert!(disp.is_warning_anomaly());
                assert!(matches!(disp, PodTaskDisposition::IncludedMissingTaskLabel));
            }
            2 | 3 => {
                assert!(disp.counts_in_standing_task());
                assert!(disp.is_warning_anomaly());
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedStandingTaskLabel { .. }
                ));
            }
            4 => {
                assert!(!disp.counts_in_standing_task());
                assert!(!disp.is_warning_anomaly());
                assert!(matches!(
                    disp,
                    PodTaskDisposition::ExcludedVerifiedApplicationTask { .. }
                ));
            }
            _ => {
                assert!(disp.counts_in_standing_task());
                assert!(disp.is_warning_anomaly());
                assert!(matches!(
                    disp,
                    PodTaskDisposition::IncludedUnverifiedTaskLabel { .. }
                ));
            }
        }

        core::mem::forget(disp);
        core::mem::forget(pod);
        core::mem::forget(known_tasks);
    }

    /// Proves zero-eviction within capacity, monotonic payload stage preservation, and strict
    /// memory bound enforcement on the shared `BoundedBackfillModel` (bisimulated in lock-step
    /// against production `PendingBucketBuffer` in `tests/safety_invariants.rs`) (`WS8c`).
    #[kani::proof]
    #[kani::unwind(8)]
    fn verify_ws8c_zero_eviction_bounded_backfill() {
        let cap: usize = kani::any();
        kani::assume((1..=4).contains(&cap));
        let mut queue = BoundedBackfillModel::<4>::new(cap);
        assert!(queue.is_empty());

        let k0: u16 = kani::any();
        let k1: u16 = kani::any();
        let k2: u16 = kani::any();
        let k3: u16 = kani::any();
        let k4: u16 = kani::any();
        kani::assume(k0 != k1 && k0 != k2 && k0 != k3 && k0 != k4);
        kani::assume(k1 != k2 && k1 != k3 && k1 != k4);
        kani::assume(k2 != k3 && k2 != k4);
        kani::assume(k3 != k4);
        let keys = [k0, k1, k2, k3, k4];

        let mut i = 0usize;
        while i < cap {
            let stage: u8 = kani::any();
            kani::assume(stage <= 2);
            let (inserted, evicted) = queue.upsert(keys[i], stage);
            assert!(inserted);
            assert!(evicted.is_none());
            queue.record_deferred_attempt(keys[i], None);
            assert!(queue.find(keys[i]).is_some());
            assert!(queue.attempts_of(keys[i]) == Some(1));
            i += 1;
        }

        // Zero unacknowledged buckets were dropped within capacity.
        assert!(!queue.is_empty());
        assert!(queue.evicted_total() == 0);
        assert!(queue.len() == cap);
        let mut check = 0usize;
        while check < cap {
            assert!(queue.find(keys[check]).is_some());
            check += 1;
        }

        // Advancing an entry to `Ready` (2) and re-upserting `AwaitingMetrics` (0)
        // NEVER downgrades stage and NEVER evicts.
        let (re_ins, re_evict) = queue.upsert(keys[0], 2);
        assert!(!re_ins && re_evict.is_none());
        let (_, downgrade_evict) = queue.upsert(keys[0], 0);
        assert!(downgrade_evict.is_none());
        assert!(queue.stage_of(keys[0]) == Some(2));
        assert!(queue.evicted_total() == 0);

        // Inserting a `(cap + 1)`-th distinct bucket stays strictly bounded at `cap`.
        let (_, overflow_evict) = queue.upsert(keys[cap], 0);
        assert!(overflow_evict.is_some());
        assert!(queue.evicted_total() == 1);
        assert!(queue.len() == cap);
    }

    // =======================================================================
    // D-12 (#218): FGAP v2 Realm Group Pruning & e_auth Membership Sync Guard
    // =======================================================================

    /// Proves production `is_realm_group_prune_permitted` and
    /// `is_realm_group_membership_sync_permitted` NEVER permit deleting or membership-mutating
    /// any protected `B3A` statutory role, `B4` Tier-0 / governance role, platform bootstrap
    /// role, or denied segment (`/forgejo`, `realm-management`), and ALWAYS fail closed on
    /// non-leaf groups, non-canonical paths, parent mismatches, empty desired sets, or
    /// unhealthy `e_auth` snapshots (`SPEC.md` §7.1, `D-12`, `#218`).
    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_d12_realm_group_prune_never_touches_b3a_b4_or_denied() {
        let class_idx: u8 = kani::any();
        kani::assume(class_idx < 5);
        let class = match class_idx {
            0 => GroupProtectionClass::Managed,
            1 => GroupProtectionClass::B3aStatutory,
            2 => GroupProtectionClass::B4Tier0,
            3 => GroupProtectionClass::PlatformBootstrap,
            _ => GroupProtectionClass::DeniedSegment,
        };
        let in_desired_set: bool = kani::any();
        let has_subgroups: bool = kani::any();
        let path_matches_canonical_leaf: bool = kani::any();
        let parent_matches_stream_group: bool = kani::any();
        let prune_enabled: bool = kani::any();
        let desired_source_non_empty: bool = kani::any();
        let e_auth_healthy_and_fresh: bool = kani::any();

        let prune_allowed = is_realm_group_prune_permitted(
            class,
            in_desired_set,
            has_subgroups,
            path_matches_canonical_leaf,
            parent_matches_stream_group,
            prune_enabled,
            desired_source_non_empty,
        );
        let sync_allowed = is_realm_group_membership_sync_permitted(
            class,
            path_matches_canonical_leaf,
            e_auth_healthy_and_fresh,
        );

        // Hard safety invariants: protected classes NEVER pruned and NEVER membership-mutated.
        if class != GroupProtectionClass::Managed {
            assert!(!prune_allowed);
            assert!(!sync_allowed);
        }
        // Fail-closed preconditions for pruning.
        if in_desired_set
            || has_subgroups
            || !path_matches_canonical_leaf
            || !parent_matches_stream_group
            || !prune_enabled
            || !desired_source_non_empty
        {
            assert!(!prune_allowed);
        }
        // Fail-closed preconditions for e_auth membership sync.
        if !path_matches_canonical_leaf || !e_auth_healthy_and_fresh {
            assert!(!sync_allowed);
        }
        // Positive liveness: stale managed non-B3A/non-B4 leaf group IS prunable when all guards hold.
        if class == GroupProtectionClass::Managed
            && !in_desired_set
            && !has_subgroups
            && path_matches_canonical_leaf
            && parent_matches_stream_group
            && prune_enabled
            && desired_source_non_empty
        {
            assert!(prune_allowed);
        }
        // Positive liveness: managed non-B3A/non-B4 canonical leaf IS syncable when e_auth is healthy.
        if class == GroupProtectionClass::Managed
            && path_matches_canonical_leaf
            && e_auth_healthy_and_fresh
        {
            assert!(sync_allowed);
        }
    }
}
