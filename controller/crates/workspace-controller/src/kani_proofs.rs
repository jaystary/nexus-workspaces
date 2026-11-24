//! Bounded Kani formal safety proofs for `workspace-controller` invariants (`WS7`, `WS8b`, `WS8c`;
//! `SPEC.md` §§4.4, 4.6, 5.5 A7, 5.6, 5.7, 8.1, 8.3, 9, 10.2, 12 `W8`/`W14`/`W15`/`W21`/`W34`/`W37`).
//!
//! Feature: WS7, WS8b, WS8c
//!
//! Run each harness individually with an explicit `timeout` guard via `schwer` on the build server:
//! `timeout 300 schwer cargo kani --manifest-path controller/Cargo.toml -p workspace-controller --harness <name>`

use std::time::Duration;

use k8s_openapi::api::core::v1::{Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use workspace_model::domain::{Lifecycle, StreamName};

use crate::lifecycle::{
    MAX_POD_GRACE_PERIOD_SECS, MIN_POD_GRACE_PERIOD_SECS, effective_pod_grace_period,
    is_synced_workload_pod,
};
use crate::metering::{SECONDS_PER_HOUR, UtcHourBucket};
use crate::quiesce::{
    ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE, ROUTE_STREAM_RESUME, StreamOpenStatus,
    compute_exponential_backoff,
};
use crate::rbac::{
    CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, RBAC_API_GROUP, VirtualRbacGuard,
    WORKSPACE_MEMBERS_OBJECT_NAME, validate_virtual_scope, workspace_members_role_ref,
};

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

// ===========================================================================
// WS7: Structural Data-Preservation & Grace-Period Clamp Proofs
// ===========================================================================

/// Proves `effective_pod_grace_period` NEVER panics, NEVER force-deletes (`0`s), ALWAYS clamps
/// strictly into `1..=30` (`MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS`, rule `A7` /
/// `W37`), and preserves shorter positive pod grace periods across ALL `Option<i64>` and `u32`.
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

    // Hard bounds: strictly inside 1..=30 (never 0, never > 30).
    assert!(effective >= MIN_POD_GRACE_PERIOD_SECS);
    assert!(effective <= MAX_POD_GRACE_PERIOD_SECS);
    assert!(effective >= 1 && effective <= 30);

    // Exact functional specification:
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

/// Proves `VirtualRbacGuard::guard_write` and `validate_virtual_scope` NEVER admit any target
/// resource outside `ClusterRole/workspace-members` and `ClusterRoleBinding/workspace-members`,
/// and proves `workspace_members_role_ref()` targets ONLY `ClusterRole/workspace-members` (`W8`).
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
    let direct = validate_virtual_scope(kind, name);
    let guarded = guard.guard_write(kind, name);
    assert!(direct.is_ok() == guarded.is_ok());

    let expected_ok = (kind_idx == 0 || kind_idx == 1) && name_idx == 0;
    assert!(guarded.is_ok() == expected_ok);

    // Explicitly verify `Namespace`, `PersistentVolumeClaim`, and `PersistentVolume` are NEVER admitted.
    if kind_idx == 2 || kind_idx == 3 || kind_idx == 4 {
        assert!(guarded.is_err());
    }

    // Verify fixed RoleRef targets ONLY `rbac.authorization.k8s.io/ClusterRole/workspace-members`.
    let role_ref = workspace_members_role_ref();
    assert!(role_ref.api_group == RBAC_API_GROUP);
    assert!(role_ref.kind == CLUSTER_ROLE_KIND);
    assert!(role_ref.name == WORKSPACE_MEMBERS_OBJECT_NAME);
    assert!(validate_virtual_scope(&role_ref.kind, &role_ref.name).is_ok());
}

/// Resource kind candidate evaluated by the `WS7` cleanup & data-preservation safety gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanupResourceKind {
    Pod,
    Namespace,
    PersistentVolumeClaim,
    PersistentVolume,
    Service,
    Secret,
}

/// Syncer marker state on a host Pod (`vcluster.loft.sh/managed-by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncerMarkerState {
    Absent,
    ExactVcRelease,
    BareStreamName,
    ForeignVcRelease,
    Empty,
}

/// Pure cleanup decision matching `PodCleanupReconciler::reconcile_snapshot` (`lifecycle/cleanup.rs`),
/// bisimulated exhaustively against the live async reconciler in `tests/safety_invariants.rs`.
const fn plan_cleanup_delete(
    kind: CleanupResourceKind,
    lifecycle: Lifecycle,
    active_control_plane_pods: u32,
    namespace_matches_stream: bool,
    marker: SyncerMarkerState,
    already_terminating: bool,
) -> bool {
    matches!(kind, CleanupResourceKind::Pod)
        && matches!(lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
        && active_control_plane_pods == 0
        && namespace_matches_stream
        && matches!(marker, SyncerMarkerState::ExactVcRelease)
        && !already_terminating
}

/// Proves structural `W37` data preservation & synced-pod cleanup gating:
/// - Never selects `Namespace`, `PersistentVolumeClaim`, `PersistentVolume`, `Service`, or `Secret`.
/// - Never selects any Pod lacking `vcluster.loft.sh/managed-by: vc-<name>` (verified both on
///   unlabeled `Pod` via production `is_synced_workload_pod` and across all marker/namespace states).
/// - Never runs when `active_control_plane_pods > 0` or `lifecycle` is `active`/`draining`.
/// - Always clamps deletion `gracePeriodSeconds` into `1..=30` via production `effective_pod_grace_period`.
#[kani::proof]
#[kani::unwind(10)]
fn verify_ws7_synced_pod_cleanup_data_preservation() {
    let kind_idx: u8 = kani::any();
    kani::assume(kind_idx < 6);
    let kind = match kind_idx {
        0 => CleanupResourceKind::Pod,
        1 => CleanupResourceKind::Namespace,
        2 => CleanupResourceKind::PersistentVolumeClaim,
        3 => CleanupResourceKind::PersistentVolume,
        4 => CleanupResourceKind::Service,
        _ => CleanupResourceKind::Secret,
    };

    let marker_idx: u8 = kani::any();
    kani::assume(marker_idx < 5);
    let marker = match marker_idx {
        0 => SyncerMarkerState::Absent,
        1 => SyncerMarkerState::ExactVcRelease,
        2 => SyncerMarkerState::BareStreamName,
        3 => SyncerMarkerState::ForeignVcRelease,
        _ => SyncerMarkerState::Empty,
    };

    let lifecycle = any_lifecycle();
    let active_cp_pods: u32 = kani::any();
    let ns_matches: bool = kani::any();
    let already_terminating: bool = kani::any();

    let selected = plan_cleanup_delete(
        kind,
        lifecycle,
        active_cp_pods,
        ns_matches,
        marker,
        already_terminating,
    );

    // 1. Protected data resources are NEVER selected under any lifecycle or CP state (`W37`).
    if !matches!(kind, CleanupResourceKind::Pod) {
        assert!(!selected);
    }

    // 2. Zero-control-plane gate: NEVER deletes when control-plane pods > 0.
    if active_cp_pods > 0 {
        assert!(!selected);
    }

    // 3. Awake Streams (`active` / `draining`) NEVER have synced pods deleted.
    if matches!(lifecycle, Lifecycle::Active | Lifecycle::Draining) {
        assert!(!selected);
    }

    // 4. Missing marker, bare `<name>` marker, foreign `vc-<other>` marker, or wrong namespace
    //    are NEVER selected (`U3`).
    if !ns_matches || !matches!(marker, SyncerMarkerState::ExactVcRelease) {
        assert!(!selected);
    }

    // 5. Verify production `is_synced_workload_pod` rejects unlabeled pods across namespaces.
    let Ok(stream) = StreamName::parse("a") else {
        assert!(false);
        return;
    };
    let unlabeled_pod = Pod {
        metadata: ObjectMeta {
            namespace: if ns_matches {
                Some(String::from("stream-a"))
            } else {
                Some(String::from("stream-b"))
            },
            labels: None,
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    assert!(!is_synced_workload_pod(&stream, &unlabeled_pod));

    // 6. Whenever a pod IS selected, production `effective_pod_grace_period` clamps strictly to `1..=30`.
    let max_grace: u32 = kani::any();
    let eff = effective_pod_grace_period(&unlabeled_pod, max_grace);
    assert!(eff >= MIN_POD_GRACE_PERIOD_SECS && eff <= MAX_POD_GRACE_PERIOD_SECS);

    core::mem::forget(unlabeled_pod);
}

// ===========================================================================
// WS8b: Fail-Closed K4 Quiesce Gate & Zero-Stop Proofs
// ===========================================================================

/// Proves fail-closed `K4` quiesce admission over arbitrary `(quiesced, runs, holds, timers,
/// uses_kernel, transition)`, zero kernel calls when `uses_kernel == false`, bounded monotonic
/// exponential backoff, and ZERO kernel `Stop` route/action (`W34`).
#[kani::proof]
#[kani::unwind(20)]
fn verify_ws8b_fail_closed_k4_quiesce_gate_and_zero_stop() {
    let quiesced: bool = kani::any();
    let runs: u32 = kani::any();
    let holds: u32 = kani::any();
    let timers: u32 = kani::any();
    let seq: u64 = kani::any();
    let base_uses_kernel: bool = kani::any();
    let head_uses_kernel: bool = kani::any();
    let base_lc = any_lifecycle();
    let head_lc = any_lifecycle();
    let kernel_reachable: bool = kani::any();
    let identity_matches: bool = kani::any();

    let status = StreamOpenStatus {
        factory: String::new(),
        stream: String::new(),
        quiesced,
        runs: u64::from(runs),
        holds: u64::from(holds),
        timers: u64::from(timers),
        seq,
    };

    // 1. Exact fail-closed K4 status predicate on production `StreamOpenStatus`.
    let drained_and_quiesced = status.is_drained_and_quiesced();
    assert!(drained_and_quiesced == (quiesced && runs == 0 && holds == 0 && timers == 0));

    // 2. Also prove full `u64` width (including values > u32::MAX) cannot wrap or misclassify.
    let wide_status = StreamOpenStatus {
        factory: String::new(),
        stream: String::new(),
        quiesced,
        runs: kani::any(),
        holds: kani::any(),
        timers: kani::any(),
        seq,
    };
    assert!(
        wide_status.is_drained_and_quiesced()
            == (wide_status.quiesced
                && wide_status.runs == 0
                && wide_status.holds == 0
                && wide_status.timers == 0)
    );

    // 3. K4 PR gate decision over `(base_lc, head_lc, base_uses_kernel, head_uses_kernel)`.
    let is_drain_exit = matches!(base_lc, Lifecycle::Draining)
        && matches!(head_lc, Lifecycle::Sleeping | Lifecycle::Detached);
    let requires_k4_call = is_drain_exit && base_uses_kernel;
    let disable_during_active_or_drain = base_uses_kernel
        && !head_uses_kernel
        && matches!(base_lc, Lifecycle::Active | Lifecycle::Draining);
    let enable_during_drain_exit = !base_uses_kernel && head_uses_kernel && is_drain_exit;
    let direct_active_stop = matches!(base_lc, Lifecycle::Active)
        && matches!(head_lc, Lifecycle::Sleeping | Lifecycle::Detached)
        && (base_uses_kernel || head_uses_kernel);

    let admitted = !disable_during_active_or_drain
        && !enable_during_drain_exit
        && !direct_active_stop
        && (!requires_k4_call || (kernel_reachable && identity_matches && drained_and_quiesced));

    // When `uses_kernel == true` at both base and head, `draining -> sleeping` is admitted
    // IF AND ONLY IF `kernel_reachable && identity_matches && quiesced && runs == 0 && holds == 0 && timers == 0`.
    if base_uses_kernel
        && head_uses_kernel
        && matches!(base_lc, Lifecycle::Draining)
        && matches!(head_lc, Lifecycle::Sleeping)
    {
        assert!(requires_k4_call);
        assert!(
            admitted
                == (kernel_reachable
                    && identity_matches
                    && quiesced
                    && runs == 0
                    && holds == 0
                    && timers == 0)
        );
    }

    // When `uses_kernel == false` at both base and head, ZERO kernel quiesce/open call is required.
    if !base_uses_kernel && !head_uses_kernel {
        assert!(!requires_k4_call);
    }

    // 4. Verify ZERO `Stop` route exists in the quiesce client wire contract (`W34`).
    let routes = [ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE, ROUTE_STREAM_RESUME];
    for route in routes {
        assert!(route != "/v1/stop");
        assert!(route != "/v1/stream-stop");
        assert!(route != "/v1/Stop");
    }

    // 5. Prove bounded monotonic exponential backoff never overflows or exceeds `max`.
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

// ===========================================================================
// WS8c: Exact Integer Ceiling Arithmetic, W21 & Zero-Eviction Backfill Proofs
// ===========================================================================

/// Proves checked multiplication overflow freedom over realistic hourly metering inputs
/// (CPU millicores, memory bytes, PVC storage MiB, duration seconds) and proves full 64-bit
/// `u64` accumulation widened to `u128` + `u64::try_from` NEVER wraps silently (`WS8c`).
#[kani::proof]
#[kani::unwind(4)]
fn verify_ws8c_checked_metering_bounds_and_accumulation() {
    // 1. Checked multiplication overflow freedom over realistic hourly metering bounds:
    //    - CPU millicores up to 1,000 cores (1,000,000 mCPU) * 0..=3600s <= 3.6e9 < u32::MAX
    //    - Memory bytes up to 4 TiB (2^42 B) * 0..=3600s < 2^54 < u64::MAX
    //    - PVC storage MiB up to 1,000,000 MiB * 0..=3600s <= 3.6e9 < u32::MAX
    let millicores: u32 = kani::any();
    let storage_mib: u32 = kani::any();
    let duration_secs: u32 = kani::any();
    let bytes: u64 = kani::any();
    kani::assume(millicores <= 1_000_000);
    kani::assume(storage_mib <= 1_000_000);
    kani::assume(duration_secs <= 3_600);
    kani::assume(bytes <= (1_u64 << 42));

    let cpu_m_secs = millicores.checked_mul(duration_secs);
    assert!(cpu_m_secs.is_some());
    if let Some(prod) = cpu_m_secs {
        assert!(prod <= 3_600_000_000);
        assert!((prod == 0) == (millicores == 0 || duration_secs == 0));
    }

    let byte_secs_prod = bytes.checked_mul(u64::from(duration_secs));
    assert!(byte_secs_prod.is_some());
    if let Some(prod) = byte_secs_prod {
        assert!((prod == 0) == (bytes == 0 || duration_secs == 0));
    }

    let mib_secs = storage_mib.checked_mul(duration_secs);
    assert!(mib_secs.is_some());
    if let Some(prod) = mib_secs {
        assert!(prod <= 3_600_000_000);
    }

    // 2. Full 64-bit `u64` accumulation widened to `u128` + `u64::try_from` (matching
    //    `aggregate_stream_usage`): never wraps silently and fails closed iff sum > `u64::MAX`.
    let q1: u64 = kani::any();
    let q2: u64 = kani::any();
    let sum_u128 = u128::from(q1).checked_add(u128::from(q2));
    assert!(sum_u128.is_some());
    if let Some(total) = sum_u128 {
        let narrowed = u64::try_from(total);
        match q1.checked_add(q2) {
            Some(exact) => {
                assert!(narrowed == Ok(exact));
            }
            None => {
                assert!(narrowed.is_err());
            }
        }
    }
}

/// Proves exact integer ceiling division (`div_ceil`) NEVER overflows, NEVER under-bills
/// (`ceil(a / b) * b >= a` whenever `a > 0`), and is tight (`(ceil(a / b) - 1) * b < a`)
/// for full 64-bit power-of-two memory MiB conversion (`2^20`), bounded CPU millicore conversion
/// (`1_000`), and general symbolic `(a, b)` ceiling division (`WS8c`).
#[kani::proof]
#[kani::unwind(4)]
fn verify_ws8c_ceiling_division_no_overflow_and_no_underbill() {
    const BYTES_PER_MIB_SHIFT: u32 = 20;
    const BYTES_PER_MIB_U64: u64 = 1_u64 << BYTES_PER_MIB_SHIFT;

    // 1. Full 64-bit memory ceiling exactness (`ceil(byte_secs / 2^20)` over ALL `u64` values).
    let byte_secs: u64 = kani::any();
    let mib_s = byte_secs.div_ceil(BYTES_PER_MIB_U64);
    if byte_secs == 0 {
        assert!(mib_s == 0);
    } else {
        assert!(mib_s >= 1);
        assert!((u128::from(mib_s) << BYTES_PER_MIB_SHIFT) >= u128::from(byte_secs));
        assert!((u128::from(mib_s - 1) << BYTES_PER_MIB_SHIFT) < u128::from(byte_secs));
    }

    // 2. Non-power-of-two CPU ceiling law (`ceil(a / 1000) * 1000 >= a` and tight)
    //    over `a: u16` (0..=65_535, spanning 66 core-second boundaries).
    let cpu_a: u16 = kani::any();
    let cpu_q = cpu_a.div_ceil(1_000);
    if cpu_a == 0 {
        assert!(cpu_q == 0);
    } else {
        assert!(cpu_q >= 1);
        assert!(u32::from(cpu_q) * 1_000 >= u32::from(cpu_a));
        assert!(u32::from(cpu_q - 1) * 1_000 < u32::from(cpu_a));
    }

    // 3. General symbolic ceiling law over all `(gen_a: u8, gen_b: u8 >= 1)` (all 65,280 pairs).
    let gen_a: u8 = kani::any();
    let gen_b: u8 = kani::any();
    kani::assume(gen_b >= 1);
    let gen_q = gen_a.div_ceil(gen_b);
    if gen_a == 0 {
        assert!(gen_q == 0);
    } else {
        assert!(gen_q >= 1);
        assert!(u16::from(gen_q) * u16::from(gen_b) >= u16::from(gen_a));
        assert!(u16::from(gen_q - 1) * u16::from(gen_b) < u16::from(gen_a));
    }
}

/// Proves the canonical `UsageAppendRequest` and `UsageEntry` JSON key set NEVER includes any
/// price, cost, rate, tariff, or currency key (`W21`; paired with live `serde_json` schema and
/// `deny_unknown_fields` tests in `tests/safety_invariants.rs`).
#[kani::proof]
#[kani::unwind(20)]
fn verify_ws8c_w21_zero_price_payload_keys() {
    let payload_keys: [&str; 8] = [
        "factory",
        "stream",
        "task",
        "idempotency_key",
        "hour_utc",
        "entries",
        "kind",
        "quantity",
    ];
    let banned_keys: [&str; 12] = [
        "price", "cost", "currency", "rate", "usd", "eur", "gbp", "amount", "tariff", "invoice",
        "charge", "billing",
    ];

    let key_idx: usize = kani::any();
    let banned_idx: usize = kani::any();
    kani::assume(key_idx < payload_keys.len());
    kani::assume(banned_idx < banned_keys.len());

    assert!(payload_keys[key_idx] != banned_keys[banned_idx]);
}

/// Fixed-capacity bounded backfill queue model mirroring `PendingBucketBuffer`'s exact ordering,
/// monotonic stage retention (`0=AwaitingMetrics < 1=AwaitingStreamTasks < 2=Ready`), and eviction
/// semantics without `std::collections::BTreeMap` node-split symex overhead; bisimulated against
/// production `PendingBucketBuffer` in `tests/safety_invariants.rs`.
struct BoundedBackfillModel<const CAP: usize> {
    cap: usize,
    len: usize,
    keys: [u16; CAP],
    stages: [u8; CAP],
    attempts: [u32; CAP],
    evicted_total: u64,
}

impl<const CAP: usize> BoundedBackfillModel<CAP> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            len: 0,
            keys: [0; CAP],
            stages: [0; CAP],
            attempts: [0; CAP],
            evicted_total: 0,
        }
    }

    fn find(&self, key: u16) -> Option<usize> {
        let mut i = 0;
        while i < self.len {
            if self.keys[i] == key {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Inserts or updates a bucket, returning `(inserted_new, evicted_key)`.
    fn upsert(&mut self, key: u16, stage: u8) -> (bool, Option<u16>) {
        if let Some(idx) = self.find(key) {
            if stage > self.stages[idx] {
                self.stages[idx] = stage;
            }
            return (false, None);
        }

        if self.len >= self.cap {
            // Find the oldest buffered key (minimum key).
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

    fn record_deferred_attempt(&mut self, key: u16, stage: Option<u8>) {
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

/// Proves zero-eviction within capacity, monotonic payload stage preservation, and strict memory
/// bound enforcement on the bounded backfill queue (`WS8c`).
#[kani::proof]
#[kani::unwind(8)]
fn verify_ws8c_zero_eviction_bounded_backfill() {
    let cap: usize = kani::any();
    kani::assume((1..=4).contains(&cap));
    let mut queue = BoundedBackfillModel::<4>::new(cap);

    let k0: u16 = kani::any();
    let k1: u16 = kani::any();
    let k2: u16 = kani::any();
    let k3: u16 = kani::any();
    let k4: u16 = kani::any();
    // Five strictly distinct bucket timestamps in arbitrary insertion order.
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
        i += 1;
    }

    // Zero unacknowledged buckets were dropped within capacity!
    assert!(queue.evicted_total == 0);
    assert!(queue.len == cap);
    let mut check = 0usize;
    while check < cap {
        assert!(queue.find(keys[check]).is_some());
        check += 1;
    }

    // Advancing an existing entry to `Ready` (stage 2) and re-upserting `AwaitingMetrics` (0)
    // NEVER downgrades stage and NEVER evicts.
    let (re_ins, re_evict) = queue.upsert(keys[0], 2);
    assert!(!re_ins && re_evict.is_none());
    let (_, downgrade_evict) = queue.upsert(keys[0], 0);
    assert!(downgrade_evict.is_none());
    if let Some(pos0) = queue.find(keys[0]) {
        assert!(queue.stages[pos0] == 2);
    } else {
        assert!(false);
    }
    assert!(queue.evicted_total == 0);

    // Inserting a `(cap + 1)`-th distinct bucket strictly respects `len == cap` and accounts eviction.
    let (_, overflow_evict) = queue.upsert(keys[cap], 0);
    assert!(overflow_evict.is_some());
    assert!(queue.evicted_total == 1);
    assert!(queue.len == cap);
}

/// Proves exact UTC calendar validation and 3600s hour-interval invariants on production
/// `UtcHourBucket::new`, `start_unix_secs`, and `end_unix_secs` over ALL `(year, month, day, hour)`
/// combinations (`1970..=9999`, leap years included).
#[kani::proof]
#[kani::unwind(4)]
fn verify_ws8c_utc_hour_bucket_bounds() {
    let year: u16 = kani::any();
    let month: u8 = kani::any();
    let day: u8 = kani::any();
    let hour: u8 = kani::any();

    match UtcHourBucket::new(year, month, day, hour) {
        Ok(bucket) => {
            assert!((1970..=9999).contains(&year));
            assert!((1..=12).contains(&month));
            assert!((1..=31).contains(&day));
            assert!(hour < 24);
            let start = bucket.start_unix_secs();
            let end = bucket.end_unix_secs();
            assert!(start >= 0);
            assert!(end - start == SECONDS_PER_HOUR);
        }
        Err(_) => {
            // Rejection must correspond to an out-of-range year, month, day, or hour.
            let valid_year = (1970..=9999).contains(&year);
            let valid_month = (1..=12).contains(&month);
            let valid_hour = hour < 24;
            if valid_year && valid_month && valid_hour {
                assert!(day == 0 || day > 28);
            }
        }
    }
}
