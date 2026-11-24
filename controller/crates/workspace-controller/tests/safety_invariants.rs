//! Exhaustive property-based safety invariant tests for `workspace-controller` (`WS7`, `WS8b`,
//! `WS8c`; `SPEC.md` §§4.4, 4.6, 5.5 A7, 5.6, 5.7, 8.1, 8.3, 9, 10.2, 12 `W8`/`W14`/`W15`/`W21`/`W34`/`W37`).
//!
//! Feature: WS7, WS8b, WS8c

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions and mock harness helpers"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::api::core::v1::{
    PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimStatus, Pod, PodSpec,
    PodStatus, VolumeResourceRequirements,
};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference, Time};
use k8s_openapi::jiff::Timestamp;
use workspace_controller::lifecycle::{
    DeletePodOutcome, HostCleanupStore, LifecycleConfig, LifecycleError, LifecycleStreamDiscovery,
    LifecycleStreamSnapshot, MAX_POD_GRACE_PERIOD_SECS, MIN_POD_GRACE_PERIOD_SECS,
    PodCleanupOutcome, PodCleanupReconciler, VCLUSTER_MANAGED_BY_LABEL_KEY,
    effective_pod_grace_period, is_active_control_plane_pod, is_synced_workload_pod,
    spec_controller_rbac, verify_controller_rbac_spec_w37, verify_rbac_rules_w37,
};
use workspace_controller::metering::{
    Clock, KernelMeteringClient, MeteringConfig, MeteringError, MeteringReconciler,
    MeteringStreamDiscovery, MetricsSource, PendingBucketBuffer, PendingBucketKey, PendingPayload,
    PodMetricSample, PodOwnership, StreamHostMetrics, StreamMeteringTarget, UsageAppendOutcome,
    UsageAppendRequest, UsageEntry, UtcHourBucket, aggregate_stream_usage, parse_k8s_storage_bytes,
    parse_prom_cpu_seconds_to_millicore_seconds, parse_prom_memory_byte_seconds_to_mib_seconds,
    pvc_storage_gib_hours_in_bucket,
};
use workspace_controller::quiesce::{
    FINDING_DELETE_NOT_DETACHED, FINDING_IDENTITY_MISMATCH, FINDING_LIFECYCLE_TRANSITION_FORBIDDEN,
    FINDING_NOT_QUIESCED, FINDING_OPEN_HOLDS, FINDING_OPEN_RUNS, FINDING_OPEN_TIMERS,
    FINDING_UNREACHABLE, FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED,
    FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT, KernelQuiesceClient, QuiesceAck, QuiesceConfig,
    QuiesceError, QuiesceReconciler, QuiesceStreamOutcome, QuiesceStreamSnapshot,
    QuiesceStreamSource, ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE, ROUTE_STREAM_RESUME,
    StreamOpenStatus, compute_exponential_backoff, evaluate_pr_quiesce_gate,
};
use workspace_controller::rbac::{
    CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, RBAC_API_GROUP, RbacError,
    VirtualClusterRbacStore, VirtualRbacConfig, VirtualRbacGuard, WORKSPACE_MEMBERS_OBJECT_NAME,
    build_workspace_members_cluster_role, build_workspace_members_cluster_role_binding,
    validate_virtual_scope, workspace_members_policy_rules, workspace_members_role_ref,
};
use workspace_model::declarations::{StreamSpec, UsageKindSpec, UsageKindsSpec};
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, PoolKind, RuntimeKind, StreamName};

#[allow(
    unexpected_cfgs,
    reason = "imports the exact Kani-verified K4 gate and backfill models for lock-step bisimulation"
)]
#[path = "../src/kani_proofs.rs"]
mod kani_model;

const ALL_LIFECYCLES: [Lifecycle; 4] = [
    Lifecycle::Active,
    Lifecycle::Draining,
    Lifecycle::Sleeping,
    Lifecycle::Detached,
];

/// Minimal deterministic xorshift64 generator (zero external dependencies).
struct Xorshift64(u64);

impl Xorshift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

// ===========================================================================
// WS7: VirtualRbacGuard, Synced-Pod Cleanup & Grace-Period Clamp Proofs
// ===========================================================================

#[derive(Default, Clone)]
struct RecordingVirtualRbacStore {
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl RecordingVirtualRbacStore {
    fn recorded_calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl VirtualClusterRbacStore for RecordingVirtualRbacStore {
    async fn get_cluster_role(&self, name: &str) -> Result<Option<ClusterRole>, RbacError> {
        self.calls
            .lock()
            .unwrap()
            .push(("get:ClusterRole".to_owned(), name.to_owned()));
        Ok(None)
    }

    async fn apply_cluster_role(
        &self,
        name: &str,
        role: &ClusterRole,
        _clear_aggregation_rule: bool,
    ) -> Result<ClusterRole, RbacError> {
        self.calls
            .lock()
            .unwrap()
            .push(("apply:ClusterRole".to_owned(), name.to_owned()));
        Ok(role.clone())
    }

    async fn get_cluster_role_binding(
        &self,
        name: &str,
    ) -> Result<Option<ClusterRoleBinding>, RbacError> {
        self.calls
            .lock()
            .unwrap()
            .push(("get:ClusterRoleBinding".to_owned(), name.to_owned()));
        Ok(None)
    }

    async fn apply_cluster_role_binding(
        &self,
        name: &str,
        binding: &ClusterRoleBinding,
    ) -> Result<ClusterRoleBinding, RbacError> {
        self.calls
            .lock()
            .unwrap()
            .push(("apply:ClusterRoleBinding".to_owned(), name.to_owned()));
        Ok(binding.clone())
    }
}

#[tokio::test]
async fn ws7_virtual_rbac_guard_and_builders_never_target_outside_workspace_members() {
    let store = RecordingVirtualRbacStore::default();
    let guard = VirtualRbacGuard::new(store.clone());

    let all_kinds = [
        CLUSTER_ROLE_KIND,
        CLUSTER_ROLE_BINDING_KIND,
        "Namespace",
        "PersistentVolumeClaim",
        "PersistentVolume",
        "Secret",
        "ConfigMap",
        "Pod",
        "Service",
        "Role",
        "RoleBinding",
        "ServiceAccount",
        "Node",
        "Lease",
        "FlowSchema",
        "NodePool",
        "ClusterSPIFFEID",
        "TLSRoute",
        "",
    ];
    let candidate_names = [
        WORKSPACE_MEMBERS_OBJECT_NAME,
        "cluster-admin",
        "system:masters",
        "view",
        "edit",
        "workspace-member",
        "workspace-members-2",
        " workspace-members",
        "workspace-members ",
        "WORKSPACE-MEMBERS",
        "default",
        "",
    ];

    for kind in all_kinds {
        for name in candidate_names {
            let expected_ok = (kind == CLUSTER_ROLE_KIND || kind == CLUSTER_ROLE_BINDING_KIND)
                && name == WORKSPACE_MEMBERS_OBJECT_NAME;
            assert_eq!(
                validate_virtual_scope(kind, name).is_ok(),
                expected_ok,
                "validate_virtual_scope({kind}, {name})"
            );
            assert_eq!(
                guard.guard_write(kind, name).is_ok(),
                expected_ok,
                "guard_write({kind}, {name})"
            );
        }
    }

    // Single-byte mutations across every byte position of `"workspace-members"` are rejected.
    let base = b"workspace-members";
    for pos in 0..base.len() {
        for replacement in *b"az0-_./ " {
            if replacement == base[pos] {
                continue;
            }
            let mut mutated = *base;
            mutated[pos] = replacement;
            let mutated_name = core::str::from_utf8(&mutated).unwrap();
            assert!(
                guard.guard_write(CLUSTER_ROLE_KIND, mutated_name).is_err(),
                "mutated ClusterRole name `{mutated_name}` must fail closed"
            );
            assert!(
                guard
                    .guard_write(CLUSTER_ROLE_BINDING_KIND, mutated_name)
                    .is_err(),
                "mutated ClusterRoleBinding name `{mutated_name}` must fail closed"
            );
        }
    }

    // Async guard rejects wrong names, namespaced objects, and drifted roleRef BEFORE touching store.
    for bad_name in ["cluster-admin", "other", ""] {
        let bad_role = ClusterRole {
            metadata: ObjectMeta {
                name: Some(bad_name.to_owned()),
                ..ObjectMeta::default()
            },
            ..ClusterRole::default()
        };
        assert!(matches!(
            guard.apply_cluster_role(&bad_role, false).await,
            Err(RbacError::VirtualWriteScopeViolation { .. })
        ));
        assert!(matches!(
            guard.get_cluster_role(bad_name).await,
            Err(RbacError::VirtualWriteScopeViolation { .. })
        ));
        assert!(matches!(
            guard.get_cluster_role_binding(bad_name).await,
            Err(RbacError::VirtualWriteScopeViolation { .. })
        ));
    }

    let namespaced_role = ClusterRole {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            namespace: Some("default".to_owned()),
            ..ObjectMeta::default()
        },
        ..ClusterRole::default()
    };
    assert!(matches!(
        guard.apply_cluster_role(&namespaced_role, false).await,
        Err(RbacError::VirtualWriteScopeViolation { .. })
    ));

    for bad_ref in [
        RoleRef {
            api_group: "wrong.group".to_owned(),
            kind: CLUSTER_ROLE_KIND.to_owned(),
            name: WORKSPACE_MEMBERS_OBJECT_NAME.to_owned(),
        },
        RoleRef {
            api_group: RBAC_API_GROUP.to_owned(),
            kind: "Role".to_owned(),
            name: WORKSPACE_MEMBERS_OBJECT_NAME.to_owned(),
        },
        RoleRef {
            api_group: RBAC_API_GROUP.to_owned(),
            kind: CLUSTER_ROLE_KIND.to_owned(),
            name: "cluster-admin".to_owned(),
        },
    ] {
        let drifted_binding = ClusterRoleBinding {
            metadata: ObjectMeta {
                name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
                ..ObjectMeta::default()
            },
            role_ref: bad_ref,
            subjects: None,
        };
        assert!(matches!(
            guard.apply_cluster_role_binding(&drifted_binding).await,
            Err(RbacError::VirtualWriteScopeViolation { .. })
        ));
    }

    assert!(
        store.recorded_calls().is_empty(),
        "zero rejected operations may ever reach inner VirtualClusterRbacStore"
    );

    // Builders ALWAYS emit valid `ClusterRole/workspace-members` and `ClusterRoleBinding/workspace-members`.
    let rbac_cfg = VirtualRbacConfig::new(
        DnsLabel::parse("inst-alpha", "installationName").unwrap(),
        DnsLabel::parse("fac-alpha", "factory").unwrap(),
        "ws.alpha.example",
        "/{factory}/{stream}/{role}",
        Duration::from_secs(60),
    )
    .unwrap();

    for stream_raw in ["a", "harbor", "stream-max-length-thirty-five-chars"] {
        let stream = StreamName::parse(stream_raw).unwrap();
        for access in [AccessMode::Gitops, AccessMode::Admin] {
            let role = build_workspace_members_cluster_role(&rbac_cfg, &stream, access);
            assert_eq!(
                role.metadata.name.as_deref(),
                Some(WORKSPACE_MEMBERS_OBJECT_NAME)
            );
            assert!(role.metadata.namespace.is_none());
            assert!(role.aggregation_rule.is_none());
            guard.apply_cluster_role(&role, false).await.unwrap();

            let binding = build_workspace_members_cluster_role_binding(&rbac_cfg, &stream, access);
            assert_eq!(
                binding.metadata.name.as_deref(),
                Some(WORKSPACE_MEMBERS_OBJECT_NAME)
            );
            assert!(binding.metadata.namespace.is_none());
            assert_eq!(binding.role_ref, workspace_members_role_ref());
            guard.apply_cluster_role_binding(&binding).await.unwrap();
        }
    }

    // Every single call that reached the store targeted ONLY `workspace-members`.
    for (_, name) in store.recorded_calls() {
        assert_eq!(name, WORKSPACE_MEMBERS_OBJECT_NAME);
    }

    // `gitops` policy rules NEVER include secrets, pod exec/attach/portforward, or mutating verbs.
    let gitops_rules = workspace_members_policy_rules(AccessMode::Gitops);
    assert!(!gitops_rules.is_empty());
    let forbidden_gitops_resources = [
        "secrets",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/proxy",
        "services/proxy",
        "serviceaccounts/token",
        "*",
    ];
    for rule in &gitops_rules {
        assert!(rule.non_resource_urls.is_none());
        for verb in &rule.verbs {
            assert!(
                matches!(verb.as_str(), "get" | "list" | "watch"),
                "gitops ClusterRole must stay strictly read-only, found verb `{verb}`"
            );
        }
        for res in rule.resources.as_deref().unwrap_or(&[]) {
            assert!(
                !forbidden_gitops_resources.contains(&res.as_str()),
                "gitops ClusterRole must not expose `{res}`"
            );
        }
    }
}

#[derive(Clone)]
struct MockCleanupDiscovery {
    snapshot: Arc<Mutex<Option<LifecycleStreamSnapshot>>>,
}

impl LifecycleStreamDiscovery for MockCleanupDiscovery {
    async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self.snapshot.lock().unwrap().iter().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self
            .snapshot
            .lock()
            .unwrap()
            .clone()
            .filter(|s| s.name == *stream))
    }
}

#[derive(Clone, Default)]
struct RecordingCleanupStore {
    pods: Arc<Mutex<Vec<Pod>>>,
    deletes: Arc<Mutex<Vec<(String, String, u32)>>>,
}

impl HostCleanupStore for RecordingCleanupStore {
    async fn list_pods(&self, _namespace: &str) -> Result<Vec<Pod>, LifecycleError> {
        Ok(self.pods.lock().unwrap().clone())
    }

    async fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        _expected_uid: Option<&str>,
    ) -> Result<DeletePodOutcome, LifecycleError> {
        self.deletes.lock().unwrap().push((
            namespace.to_owned(),
            pod_name.to_owned(),
            grace_period_seconds,
        ));
        Ok(DeletePodOutcome::Deleted)
    }
}

fn make_pod(
    name: &str,
    namespace: Option<&str>,
    labels: &[(&str, &str)],
    owner_sts: Option<&str>,
    phase: Option<&str>,
    grace_secs: Option<i64>,
) -> Pod {
    let label_map: BTreeMap<String, String> = labels
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: namespace.map(str::to_owned),
            uid: Some(format!("uid-{name}")),
            labels: if label_map.is_empty() {
                None
            } else {
                Some(label_map)
            },
            owner_references: owner_sts.map(|sts| {
                vec![OwnerReference {
                    kind: "StatefulSet".to_owned(),
                    name: sts.to_owned(),
                    ..OwnerReference::default()
                }]
            }),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            termination_grace_period_seconds: grace_secs,
            ..PodSpec::default()
        }),
        status: phase.map(|p| PodStatus {
            phase: Some(p.to_owned()),
            ..PodStatus::default()
        }),
    }
}

#[tokio::test]
async fn ws7_synced_pod_cleanup_enforces_cp_gate_marker_scoping_and_grace_clamp() {
    // 1. Exhaustive grace-period clamp matrix over boundary values of `Option<i64>` and `u32`.
    let pod_graces = [
        None,
        Some(i64::MIN),
        Some(-100),
        Some(-1),
        Some(0),
        Some(1),
        Some(2),
        Some(15),
        Some(29),
        Some(30),
        Some(31),
        Some(300),
        Some(i64::MAX),
    ];
    let max_graces = [0_u32, 1, 5, 15, 29, 30, 31, 600, u32::MAX];
    for &pod_g in &pod_graces {
        let pod = make_pod("p", Some("stream-harbor"), &[], None, None, pod_g);
        for &max_g in &max_graces {
            let eff = effective_pod_grace_period(&pod, max_g);
            assert!(
                (MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS).contains(&eff),
                "grace period {eff} out of 1..=30 for pod_grace={pod_g:?}, max={max_g}"
            );
            let capped = max_g.clamp(1, 30);
            match pod_g {
                Some(s) if s >= 1 && s <= i64::from(capped) => assert_eq!(i64::from(eff), s),
                _ => assert_eq!(eff, capped),
            }
        }
    }

    // 2. Exhaustive `PodCleanupReconciler` matrix across lifecycles, CP counts/phases, and grace caps.
    let stream = StreamName::parse("harbor").unwrap();
    for lifecycle in ALL_LIFECYCLES {
        for cp_count in 0_usize..=2 {
            for cp_phase in ["Pending", "Running", "Succeeded", "Failed"] {
                for max_grace in [1_u32, 10, 30] {
                    let mut pods = vec![
                        // Valid synced pods with diverse grace periods (zero, negative, short, long, unset).
                        make_pod(
                            "synced-short",
                            Some("stream-harbor"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                            None,
                            Some("Running"),
                            Some(4),
                        ),
                        make_pod(
                            "synced-zero",
                            Some("stream-harbor"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                            None,
                            Some("Running"),
                            Some(0),
                        ),
                        make_pod(
                            "synced-long",
                            Some("stream-harbor"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                            None,
                            Some("Running"),
                            Some(900),
                        ),
                        // Synced pod with `namespace: None` (list-scoped response): MUST be in scope.
                        make_pod(
                            "synced-no-ns",
                            None,
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                            None,
                            Some("Running"),
                            Some(12),
                        ),
                        // Synced pod already terminating (`deletion_timestamp` set): MUST be skipped.
                        {
                            let mut term = make_pod(
                                "synced-terminating",
                                Some("stream-harbor"),
                                &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                                None,
                                Some("Running"),
                                Some(10),
                            );
                            term.metadata.deletion_timestamp =
                                Some(Time(Timestamp::from_second(1_764_000_000).unwrap()));
                            term
                        },
                        // Synced pod missing `metadata.name`: MUST be skipped without panic.
                        {
                            let mut nameless = make_pod(
                                "placeholder",
                                Some("stream-harbor"),
                                &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                                None,
                                Some("Running"),
                                Some(10),
                            );
                            nameless.metadata.name = None;
                            nameless
                        },
                        // Pods that MUST NEVER be deleted:
                        make_pod(
                            "bare-name-pod",
                            Some("stream-harbor"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "harbor")],
                            None,
                            Some("Running"),
                            Some(10),
                        ),
                        make_pod(
                            "foreign-vc-pod",
                            Some("stream-harbor"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-other")],
                            None,
                            Some("Running"),
                            Some(10),
                        ),
                        make_pod(
                            "wrong-ns-pod",
                            Some("stream-other"),
                            &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                            None,
                            Some("Running"),
                            Some(10),
                        ),
                        make_pod(
                            "coredns-0",
                            Some("stream-harbor"),
                            &[("app", "coredns")],
                            None,
                            Some("Running"),
                            Some(10),
                        ),
                    ];
                    for idx in 0..cp_count {
                        pods.push(make_pod(
                            &format!("vc-harbor-{idx}"),
                            Some("stream-harbor"),
                            &[("app", "vcluster"), ("release", "vc-harbor")],
                            Some("vc-harbor"),
                            Some(cp_phase),
                            Some(30),
                        ));
                    }

                    // Verify mutual exclusion on every pod in the fixture.
                    for pod in &pods {
                        assert!(
                            !(is_synced_workload_pod(&stream, pod)
                                && is_active_control_plane_pod(&stream, pod))
                        );
                    }

                    let cfg = LifecycleConfig::new(
                        DnsLabel::parse("inst-a", "installationName").unwrap(),
                        "ws.inst.example",
                        DnsLabel::parse("delivery-sys", "deliveryNamespace").unwrap(),
                        max_grace,
                        Duration::from_secs(30),
                        Duration::from_secs(5),
                    )
                    .unwrap();
                    let snap = LifecycleStreamSnapshot {
                        name: stream.clone(),
                        namespace: stream.namespace(),
                        lifecycle,
                    };
                    let discovery = MockCleanupDiscovery {
                        snapshot: Arc::new(Mutex::new(Some(snap.clone()))),
                    };
                    let store = RecordingCleanupStore {
                        pods: Arc::new(Mutex::new(pods)),
                        deletes: Arc::new(Mutex::new(Vec::new())),
                    };
                    let reconciler = PodCleanupReconciler::new(cfg, discovery, store.clone());
                    let outcome = reconciler.reconcile_snapshot(&snap).await.unwrap();
                    let deletes = store.deletes.lock().unwrap().clone();

                    let has_active_cp = cp_count > 0 && matches!(cp_phase, "Pending" | "Running");
                    match lifecycle {
                        Lifecycle::Active | Lifecycle::Draining => {
                            assert!(matches!(outcome, PodCleanupOutcome::SkippedAwake { .. }));
                            assert!(deletes.is_empty());
                        }
                        Lifecycle::Sleeping | Lifecycle::Detached if has_active_cp => {
                            assert!(matches!(
                                outcome,
                                PodCleanupOutcome::WaitingForControlPlaneStop { .. }
                            ));
                            assert!(
                                deletes.is_empty(),
                                "zero synced pods may be deleted while control-plane pods > 0"
                            );
                        }
                        Lifecycle::Sleeping | Lifecycle::Detached => {
                            assert!(matches!(outcome, PodCleanupOutcome::Cleaned { .. }));
                            let deleted_names: BTreeSet<String> =
                                deletes.iter().map(|(_, p, _)| p.clone()).collect();
                            let expected_names: BTreeSet<String> = [
                                "synced-long".to_owned(),
                                "synced-no-ns".to_owned(),
                                "synced-short".to_owned(),
                                "synced-zero".to_owned(),
                            ]
                            .into_iter()
                            .collect();
                            assert_eq!(deleted_names, expected_names);
                            for (ns, _, grace) in &deletes {
                                assert_eq!(ns, "stream-harbor");
                                assert!(
                                    (1..=30).contains(grace) && *grace <= max_grace,
                                    "delete grace {grace} violated clamp 1..={max_grace}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2b. Wake-race re-check (`cleanup.rs` mid-reconcile discovery): if the Stream wakes back to
    //     `Active` after the initial `Sleeping` snapshot, ZERO synced pods may be deleted.
    {
        let cfg = LifecycleConfig::new(
            DnsLabel::parse("inst-a", "installationName").unwrap(),
            "ws.inst.example",
            DnsLabel::parse("delivery-sys", "deliveryNamespace").unwrap(),
            15,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap();
        let sleeping_snap = LifecycleStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle: Lifecycle::Sleeping,
        };
        let woke_snap = LifecycleStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle: Lifecycle::Active,
        };
        let discovery = MockCleanupDiscovery {
            snapshot: Arc::new(Mutex::new(Some(woke_snap))),
        };
        let store = RecordingCleanupStore {
            pods: Arc::new(Mutex::new(vec![make_pod(
                "synced-race",
                Some("stream-harbor"),
                &[(VCLUSTER_MANAGED_BY_LABEL_KEY, "vc-harbor")],
                None,
                Some("Running"),
                Some(10),
            )])),
            deletes: Arc::new(Mutex::new(Vec::new())),
        };
        let reconciler = PodCleanupReconciler::new(cfg, discovery, store.clone());
        let outcome = reconciler.reconcile_snapshot(&sleeping_snap).await.unwrap();
        assert!(matches!(outcome, PodCleanupOutcome::SkippedAwake { .. }));
        assert!(
            store.deletes.lock().unwrap().is_empty(),
            "wake-race re-check must abort before deleting any synced pod"
        );
    }

    // 3. Exhaustive `W37` RBAC check on normative spec + Cartesian forbidden rules.
    let spec = spec_controller_rbac(&stream, "webhook-hmac");
    verify_controller_rbac_spec_w37(&spec).unwrap();

    for group in ["", "*"] {
        for protected in [
            "namespaces",
            "namespaces/finalize",
            "persistentvolumeclaims",
            "persistentvolumes",
            "*",
        ] {
            for verb in ["delete", "deletecollection", "*"] {
                let rule = PolicyRule {
                    api_groups: Some(vec![group.to_owned()]),
                    resources: Some(vec![protected.to_owned()]),
                    verbs: vec![verb.to_owned()],
                    ..PolicyRule::default()
                };
                assert!(matches!(
                    verify_rbac_rules_w37(&[rule]),
                    Err(LifecycleError::ForbiddenRbacVerb { .. })
                ));
            }
        }
    }
    for esc_verb in ["bind", "escalate", "impersonate"] {
        let rule = PolicyRule {
            api_groups: Some(vec!["".to_owned()]),
            resources: Some(vec!["pods".to_owned()]),
            verbs: vec![esc_verb.to_owned()],
            ..PolicyRule::default()
        };
        assert!(matches!(
            verify_rbac_rules_w37(&[rule]),
            Err(LifecycleError::ForbiddenRbacVerb { .. })
        ));
    }
}

// ===========================================================================
// WS8b: Fail-Closed K4 Quiesce Gate & Zero-Stop Proofs
// ===========================================================================

#[derive(Clone)]
struct RecordingQuiesceClient {
    open_response: Arc<Mutex<Result<StreamOpenStatus, QuiesceError>>>,
    open_calls: Arc<Mutex<usize>>,
    quiesce_calls: Arc<Mutex<usize>>,
    resume_calls: Arc<Mutex<usize>>,
}

impl RecordingQuiesceClient {
    fn with_open(resp: Result<StreamOpenStatus, QuiesceError>) -> Self {
        Self {
            open_response: Arc::new(Mutex::new(resp)),
            open_calls: Arc::new(Mutex::new(0)),
            quiesce_calls: Arc::new(Mutex::new(0)),
            resume_calls: Arc::new(Mutex::new(0)),
        }
    }

    fn counts(&self) -> (usize, usize, usize) {
        (
            *self.open_calls.lock().unwrap(),
            *self.quiesce_calls.lock().unwrap(),
            *self.resume_calls.lock().unwrap(),
        )
    }
}

impl KernelQuiesceClient for RecordingQuiesceClient {
    async fn stream_open(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        *self.open_calls.lock().unwrap() += 1;
        self.open_response.lock().unwrap().clone()
    }

    async fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        *self.quiesce_calls.lock().unwrap() += 1;
        Ok(QuiesceAck {
            factory: factory.to_owned(),
            stream: stream.to_owned(),
            quiesced: true,
            seq: 1,
        })
    }

    async fn stream_resume(&self, factory: &str, stream: &str) -> Result<QuiesceAck, QuiesceError> {
        *self.resume_calls.lock().unwrap() += 1;
        Ok(QuiesceAck {
            factory: factory.to_owned(),
            stream: stream.to_owned(),
            quiesced: false,
            seq: 2,
        })
    }
}

fn make_stream_spec(name: &str, lifecycle: Lifecycle, uses_kernel: bool) -> StreamSpec {
    StreamSpec {
        name: name.to_owned(),
        lifecycle,
        size: "small".to_owned(),
        pool: PoolKind::Shared,
        runtime: RuntimeKind::Default,
        access: AccessMode::Gitops,
        uses_kernel,
        data_class: "normal".to_owned(),
        model_tokens_per_day: 1_000,
        delivery: None,
        offers: Vec::new(),
        reaches: Vec::new(),
        ring: 0,
    }
}

#[tokio::test]
async fn ws8b_exhaustive_k4_quiesce_gate_and_non_kernel_zero_calls() {
    let factory = "fac-prop";
    let stream = "alpha";

    // 1. `usesKernel: false` at BOTH base and head NEVER invokes any kernel API across all 16 transitions.
    for base_lc in ALL_LIFECYCLES {
        for head_lc in ALL_LIFECYCLES {
            let client = RecordingQuiesceClient::with_open(Err(QuiesceError::KernelUnavailable {
                operation: "stream_open",
                status_code: Some(503),
            }));
            let base =
                BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, base_lc, false))]);
            let head =
                BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, head_lc, false))]);
            let report = evaluate_pr_quiesce_gate(factory, &base, &head, &client).await;
            assert!(
                report.is_ok(),
                "non-kernel transition {base_lc} -> {head_lc} must pass K4 gate without kernel calls: {report:?}"
            );
            assert_eq!(
                client.counts(),
                (0, 0, 0),
                "non-kernel transition {base_lc} -> {head_lc} must make ZERO kernel calls"
            );
        }
    }

    // 2. For `usesKernel: true`, `draining -> sleeping` and `draining -> detached` admit IFF
    //    `quiesced == true && runs == 0 && holds == 0 && timers == 0` with matching identity.
    for target_lc in [Lifecycle::Sleeping, Lifecycle::Detached] {
        let base = BTreeMap::from([(
            stream.to_owned(),
            make_stream_spec(stream, Lifecycle::Draining, true),
        )]);
        let head = BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, target_lc, true))]);

        for quiesced in [false, true] {
            for runs in [0_u64, 1, 5, u64::MAX] {
                for holds in [0_u64, 1, 3] {
                    for timers in [0_u64, 1, 2] {
                        let status = StreamOpenStatus {
                            factory: factory.to_owned(),
                            stream: stream.to_owned(),
                            quiesced,
                            runs,
                            holds,
                            timers,
                            seq: 42,
                        };
                        let client = RecordingQuiesceClient::with_open(Ok(status));
                        let report = evaluate_pr_quiesce_gate(factory, &base, &head, &client).await;

                        let expected_ok = quiesced && runs == 0 && holds == 0 && timers == 0;
                        assert_eq!(
                            report.is_ok(),
                            expected_ok,
                            "draining->{target_lc} (quiesced={quiesced}, runs={runs}, holds={holds}, timers={timers})"
                        );
                        assert_eq!(
                            client.counts(),
                            (1, 0, 0),
                            "K4 gate must invoke ONLY read-only stream_open once"
                        );
                        if !quiesced {
                            assert!(
                                report
                                    .findings
                                    .iter()
                                    .any(|f| f.code == FINDING_NOT_QUIESCED)
                            );
                        }
                        if runs > 0 {
                            assert!(report.findings.iter().any(|f| f.code == FINDING_OPEN_RUNS));
                        }
                        if holds > 0 {
                            assert!(report.findings.iter().any(|f| f.code == FINDING_OPEN_HOLDS));
                        }
                        if timers > 0 {
                            assert!(
                                report
                                    .findings
                                    .iter()
                                    .any(|f| f.code == FINDING_OPEN_TIMERS)
                            );
                        }
                    }
                }
            }
        }

        // Identity mismatch and every kernel error MUST fail closed.
        let wrong_id = StreamOpenStatus {
            factory: "other-fac".to_owned(),
            stream: stream.to_owned(),
            quiesced: true,
            runs: 0,
            holds: 0,
            timers: 0,
            seq: 1,
        };
        let mismatched_report = evaluate_pr_quiesce_gate(
            factory,
            &base,
            &head,
            &RecordingQuiesceClient::with_open(Ok(wrong_id)),
        )
        .await;
        assert!(!mismatched_report.is_ok());
        assert!(
            mismatched_report
                .findings
                .iter()
                .any(|f| f.code == FINDING_IDENTITY_MISMATCH)
        );

        for err in [
            QuiesceError::Timeout {
                operation: "stream_open",
            },
            QuiesceError::Transport {
                operation: "stream_open",
            },
            QuiesceError::KernelUnavailable {
                operation: "stream_open",
                status_code: Some(503),
            },
            QuiesceError::MalformedResponse {
                operation: "stream_open",
            },
        ] {
            let err_report = evaluate_pr_quiesce_gate(
                factory,
                &base,
                &head,
                &RecordingQuiesceClient::with_open(Err(err)),
            )
            .await;
            assert!(!err_report.is_ok());
            assert!(
                err_report
                    .findings
                    .iter()
                    .any(|f| f.code == FINDING_UNREACHABLE)
            );
        }
    }

    // 3. Defense-in-depth W34 bypasses are always rejected.
    let ok_client = RecordingQuiesceClient::with_open(Ok(StreamOpenStatus {
        factory: factory.to_owned(),
        stream: stream.to_owned(),
        quiesced: true,
        runs: 0,
        holds: 0,
        timers: 0,
        seq: 1,
    }));

    // Direct `active -> sleeping` with `usesKernel: true`.
    let active_to_sleep = evaluate_pr_quiesce_gate(
        factory,
        &BTreeMap::from([(
            stream.to_owned(),
            make_stream_spec(stream, Lifecycle::Active, true),
        )]),
        &BTreeMap::from([(
            stream.to_owned(),
            make_stream_spec(stream, Lifecycle::Sleeping, true),
        )]),
        &ok_client,
    )
    .await;
    assert!(
        active_to_sleep
            .findings
            .iter()
            .any(|f| f.code == FINDING_LIFECYCLE_TRANSITION_FORBIDDEN)
    );

    // Disabling `usesKernel` while `active` or `draining`.
    for lc in [Lifecycle::Active, Lifecycle::Draining] {
        let disable_rep = evaluate_pr_quiesce_gate(
            factory,
            &BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, lc, true))]),
            &BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, lc, false))]),
            &ok_client,
        )
        .await;
        assert!(
            disable_rep
                .findings
                .iter()
                .any(|f| f.code == FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED)
        );
    }

    // Enabling `usesKernel` while leaving `draining -> sleeping`.
    let enable_exit = evaluate_pr_quiesce_gate(
        factory,
        &BTreeMap::from([(
            stream.to_owned(),
            make_stream_spec(stream, Lifecycle::Draining, false),
        )]),
        &BTreeMap::from([(
            stream.to_owned(),
            make_stream_spec(stream, Lifecycle::Sleeping, true),
        )]),
        &ok_client,
    )
    .await;
    assert!(
        enable_exit
            .findings
            .iter()
            .any(|f| f.code == FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT)
    );

    // 4. Exhaustive cell-by-cell bisimulation of production `evaluate_pr_quiesce_gate` against
    //    the exact Kani-verified `kani_model::classify_k4_pr_gate` across ALL 64
    //    `(base_lc, head_lc, base_k, head_k)` cells * 4 kernel states + ALL 8 deletion cells.
    //    Also proves kernel Streams on non-drain-exit transitions make ZERO `stream_open` calls
    //    and deleting a kernel Stream while not `detached` fails closed (`FINDING_DELETE_NOT_DETACHED`).
    for base_lc in ALL_LIFECYCLES {
        for head_lc in ALL_LIFECYCLES {
            for base_k in [false, true] {
                for head_k in [false, true] {
                    let base = BTreeMap::from([(
                        stream.to_owned(),
                        make_stream_spec(stream, base_lc, base_k),
                    )]);
                    let head = BTreeMap::from([(
                        stream.to_owned(),
                        make_stream_spec(stream, head_lc, head_k),
                    )]);

                    let scenarios: [(bool, bool, bool, Result<StreamOpenStatus, QuiesceError>); 4] = [
                        (
                            true,
                            true,
                            true,
                            Ok(StreamOpenStatus {
                                factory: factory.to_owned(),
                                stream: stream.to_owned(),
                                quiesced: true,
                                runs: 0,
                                holds: 0,
                                timers: 0,
                                seq: 1,
                            }),
                        ),
                        (
                            true,
                            true,
                            false,
                            Ok(StreamOpenStatus {
                                factory: factory.to_owned(),
                                stream: stream.to_owned(),
                                quiesced: true,
                                runs: 1,
                                holds: 0,
                                timers: 0,
                                seq: 1,
                            }),
                        ),
                        (
                            true,
                            false,
                            true,
                            Ok(StreamOpenStatus {
                                factory: "other-fac".to_owned(),
                                stream: stream.to_owned(),
                                quiesced: true,
                                runs: 0,
                                holds: 0,
                                timers: 0,
                                seq: 1,
                            }),
                        ),
                        (
                            false,
                            false,
                            false,
                            Err(QuiesceError::KernelUnavailable {
                                operation: "stream_open",
                                status_code: Some(503),
                            }),
                        ),
                    ];

                    for (reachable, id_ok, drained, resp) in scenarios {
                        let client = RecordingQuiesceClient::with_open(resp);
                        let report = evaluate_pr_quiesce_gate(factory, &base, &head, &client).await;
                        let model = kani_model::classify_k4_pr_gate(
                            base_lc, head_lc, base_k, head_k, false, reachable, id_ok, drained,
                        );
                        let (open_calls, quiesce_calls, resume_calls) = client.counts();

                        assert_eq!(
                            report.is_ok(),
                            model.admitted,
                            "K4 gate diverged from Kani model on ({base_lc}, k={base_k}) -> ({head_lc}, k={head_k}), reachable={reachable}, id_ok={id_ok}, drained={drained}: {report:?}"
                        );
                        assert_eq!(
                            open_calls > 0,
                            model.requires_stream_open,
                            "stream_open call mismatch on ({base_lc}, k={base_k}) -> ({head_lc}, k={head_k})"
                        );
                        assert_eq!(
                            (quiesce_calls, resume_calls),
                            (0, 0),
                            "PR gate must never call mutating quiesce/resume endpoints"
                        );
                    }
                }
            }
        }
    }

    // All 8 Stream deletion cells `(base_lc, base_k)` bisimulated against `classify_k4_pr_gate`.
    let empty_head: BTreeMap<String, StreamSpec> = BTreeMap::new();
    for base_lc in ALL_LIFECYCLES {
        for base_k in [false, true] {
            let base =
                BTreeMap::from([(stream.to_owned(), make_stream_spec(stream, base_lc, base_k))]);
            let client = RecordingQuiesceClient::with_open(Err(QuiesceError::KernelUnavailable {
                operation: "stream_open",
                status_code: Some(503),
            }));
            let report = evaluate_pr_quiesce_gate(factory, &base, &empty_head, &client).await;
            let model = kani_model::classify_k4_pr_gate(
                base_lc,
                Lifecycle::Detached,
                base_k,
                false,
                true,
                false,
                false,
                false,
            );
            assert_eq!(report.is_ok(), model.admitted);
            assert_eq!(client.counts(), (0, 0, 0));
            if base_k && base_lc != Lifecycle::Detached {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|f| f.code == FINDING_DELETE_NOT_DETACHED)
                );
            }
        }
    }
}

#[derive(Clone, Default)]
struct DummyQuiesceSource;

impl QuiesceStreamSource for DummyQuiesceSource {
    async fn list_streams(&self) -> Result<Vec<QuiesceStreamSnapshot>, QuiesceError> {
        Ok(Vec::new())
    }

    async fn get_stream(
        &self,
        _stream: &StreamName,
    ) -> Result<Option<QuiesceStreamSnapshot>, QuiesceError> {
        Ok(None)
    }
}

#[tokio::test]
async fn ws8b_quiesce_reconciler_and_module_emits_zero_stop_actions() {
    let cfg = QuiesceConfig::new(
        DnsLabel::parse("inst-q", "installationName").unwrap(),
        DnsLabel::parse("fac-q", "factory").unwrap(),
        "ws.q.example",
        "http://127.0.0.1:18443",
        Duration::from_secs(2),
        Duration::from_secs(30),
        Duration::from_millis(50),
        Duration::from_secs(5),
    )
    .unwrap();
    let stream = StreamName::parse("alpha").unwrap();

    // Non-kernel Streams NEVER trigger any kernel call across all 4 lifecycles.
    for lifecycle in ALL_LIFECYCLES {
        let client = RecordingQuiesceClient::with_open(Ok(StreamOpenStatus {
            factory: "fac-q".to_owned(),
            stream: "alpha".to_owned(),
            quiesced: false,
            runs: 0,
            holds: 0,
            timers: 0,
            seq: 1,
        }));
        let reconciler = QuiesceReconciler::new(cfg.clone(), DummyQuiesceSource, client.clone());
        let snap = QuiesceStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle,
            uses_kernel: false,
        };
        let out = reconciler.reconcile_snapshot(&snap).await.unwrap();
        assert!(matches!(out, QuiesceStreamOutcome::SkippedNonKernel { .. }));
        assert_eq!(client.counts(), (0, 0, 0));
    }

    // Kernel Streams across all 4 lifecycles ONLY call stream_open / stream_quiesce / stream_resume.
    for lifecycle in ALL_LIFECYCLES {
        for observed_quiesced in [false, true] {
            let client = RecordingQuiesceClient::with_open(Ok(StreamOpenStatus {
                factory: "fac-q".to_owned(),
                stream: "alpha".to_owned(),
                quiesced: observed_quiesced,
                runs: 0,
                holds: 0,
                timers: 0,
                seq: 7,
            }));
            let reconciler =
                QuiesceReconciler::new(cfg.clone(), DummyQuiesceSource, client.clone());
            let snap = QuiesceStreamSnapshot {
                name: stream.clone(),
                namespace: stream.namespace(),
                lifecycle,
                uses_kernel: true,
            };
            let out = reconciler.reconcile_snapshot(&snap).await.unwrap();
            match lifecycle {
                Lifecycle::Draining => {
                    assert!(matches!(out, QuiesceStreamOutcome::Quiesced { .. }));
                }
                Lifecycle::Active => {
                    assert!(matches!(out, QuiesceStreamOutcome::Resumed { .. }));
                }
                Lifecycle::Sleeping | Lifecycle::Detached => {
                    if observed_quiesced {
                        assert!(matches!(out, QuiesceStreamOutcome::QuiesceHeld { .. }));
                    } else {
                        assert!(matches!(out, QuiesceStreamOutcome::Quiesced { .. }));
                    }
                    assert_eq!(
                        client.counts().2,
                        0,
                        "stopped Stream must never call resume"
                    );
                }
            }
        }
    }

    // Exponential backoff is bounded and monotonic across all shifts.
    for initial_ms in [5_u64, 50, 1_000] {
        for max_ms in [initial_ms, 5_000, 600_000] {
            let init = Duration::from_millis(initial_ms);
            let max = Duration::from_millis(max_ms);
            let mut prev = init;
            for attempt in [0_u32, 1, 2, 5, 10, 16, 32, u32::MAX] {
                let cur = compute_exponential_backoff(init, max, attempt);
                assert!(cur >= prev && cur <= max);
                prev = cur;
            }
        }
    }

    // Structural contract check (`W34`):
    // 1. `KernelQuiesceClient` (implemented above by `RecordingQuiesceClient`) exposes ONLY
    //    `stream_open`, `stream_quiesce`, and `stream_resume` (compile-time zero-Stop trait).
    // 2. Exhaustive non-wildcard match over `QuiesceStreamOutcome` proves at compile time that no
    //    kernel `Stop` outcome variant exists in the reconciler.
    // 3. Every exported wire route constant is strictly non-Stop.
    let assert_non_stop_outcome = |out: &QuiesceStreamOutcome| match out {
        QuiesceStreamOutcome::SkippedNonKernel { .. }
        | QuiesceStreamOutcome::Quiesced { .. }
        | QuiesceStreamOutcome::Resumed { .. }
        | QuiesceStreamOutcome::QuiesceHeld { .. }
        | QuiesceStreamOutcome::ResumeHeld { .. }
        | QuiesceStreamOutcome::StreamAbsent { .. } => {}
    };
    assert_non_stop_outcome(&QuiesceStreamOutcome::StreamAbsent { stream });
    for route in [ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE, ROUTE_STREAM_RESUME] {
        assert!(!route.to_ascii_lowercase().contains("stop"));
    }
}

// ===========================================================================
// WS8c: Exact Integer Ceiling Arithmetic, W21 Zero-Price & Zero-Eviction Backfill
// ===========================================================================

fn make_pvc_with_lifetime(size: &str, created: i64, deleted: Option<i64>) -> PersistentVolumeClaim {
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some("pvc-prop".to_owned()),
            creation_timestamp: Some(Time(Timestamp::from_second(created).unwrap())),
            deletion_timestamp: deleted.map(|d| Time(Timestamp::from_second(d).unwrap())),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            resources: Some(VolumeResourceRequirements {
                requests: Some(BTreeMap::from([(
                    "storage".to_owned(),
                    Quantity(size.to_owned()),
                )])),
                ..VolumeResourceRequirements::default()
            }),
            ..PersistentVolumeClaimSpec::default()
        }),
        status: Some(PersistentVolumeClaimStatus {
            capacity: Some(BTreeMap::from([(
                "storage".to_owned(),
                Quantity(size.to_owned()),
            )])),
            ..PersistentVolumeClaimStatus::default()
        }),
    }
}

#[test]
fn ws8c_exact_integer_ceiling_arithmetic_never_overflows_or_underbills() {
    let mut rng = Xorshift64::new(0x5EED_8C01_9999_u64);

    // 1. CPU millicore-seconds exact ceiling over sub-second AND multi-second Prometheus values.
    for micros in 0_u64..=1_500 {
        let raw = format!("0.{micros:06}");
        let mcpu_s = parse_prom_cpu_seconds_to_millicore_seconds(&raw).unwrap();
        let expected = micros.div_ceil(1_000);
        assert_eq!(mcpu_s, expected, "CPU ceiling mismatch for `{raw}`");
        if micros > 0 {
            assert!(u128::from(mcpu_s) * 1_000 >= u128::from(micros));
            assert!(u128::from(mcpu_s - 1) * 1_000 < u128::from(micros));
        }
    }
    for whole in [0_u64, 1, 2, 10, 60, 3_600, 100_000] {
        for frac in [0_u64, 1, 999, 1_000, 1_001, 500_000, 999_999] {
            let total_micros = u128::from(whole) * 1_000_000 + u128::from(frac);
            let raw = format!("{whole}.{frac:06}");
            let mcpu_s = parse_prom_cpu_seconds_to_millicore_seconds(&raw).unwrap();
            let expected = u64::try_from(total_micros.div_ceil(1_000)).unwrap();
            assert_eq!(mcpu_s, expected, "CPU ceiling mismatch for `{raw}`");
            if total_micros > 0 {
                assert!(u128::from(mcpu_s) * 1_000 >= total_micros);
                assert!(u128::from(mcpu_s - 1) * 1_000 < total_micros);
            }
        }
    }

    // 2. Memory byte-seconds -> MiB-seconds exact ceiling over boundary + randomized values.
    const MIB: u128 = 1_u128 << 20;
    let mut mem_samples: Vec<u128> = vec![
        0,
        1,
        MIB - 1,
        MIB,
        MIB + 1,
        2 * MIB - 1,
        2 * MIB,
        2 * MIB + 1,
        1024 * MIB + 17,
        u128::from(u64::MAX),
    ];
    for _ in 0..512 {
        mem_samples.push(u128::from(rng.next_u64()));
    }
    for byte_secs in mem_samples {
        let raw = byte_secs.to_string();
        let mib_s = parse_prom_memory_byte_seconds_to_mib_seconds(&raw).unwrap();
        let expected = u64::try_from(byte_secs.div_ceil(MIB)).unwrap();
        assert_eq!(mib_s, expected);
        if byte_secs > 0 {
            assert!(u128::from(mib_s) * MIB >= byte_secs);
            assert!(u128::from(mib_s - 1) * MIB < byte_secs);
        }

        // Adding a tiny positive fractional tail to an exact multiple bumps ceiling by exactly +1.
        if byte_secs > 0 && byte_secs.is_multiple_of(MIB) {
            let plus_eps = format!("{byte_secs}.000001");
            let bumped = parse_prom_memory_byte_seconds_to_mib_seconds(&plus_eps).unwrap();
            assert_eq!(bumped, mib_s + 1);
        }
    }

    // 3. PVC storage GiB-hours ceiling over active durations 0..=3600s and multiple byte sizes.
    const GIB_SECS: u128 = (1_u128 << 30) * 3_600;
    let bucket = UtcHourBucket::new(2026, 11, 24, 10).unwrap();
    let start = bucket.start_unix_secs();
    for size in ["1Ki", "512Mi", "1Gi", "10Gi", "100Gi", "1Ti"] {
        let exact_bytes = parse_k8s_storage_bytes(size).unwrap();
        for active_secs in [0_i64, 1, 60, 1_799, 1_800, 1_801, 3_599, 3_600] {
            let pvc = make_pvc_with_lifetime(size, start, Some(start + active_secs));
            let gib_h = pvc_storage_gib_hours_in_bucket(&pvc, bucket).unwrap();
            let numer = exact_bytes * u128::try_from(active_secs).unwrap();
            let expected = u64::try_from(numer.div_ceil(GIB_SECS)).unwrap();
            assert_eq!(gib_h, expected, "PVC {size} for {active_secs}s");
            if numer > 0 {
                assert!(u128::from(gib_h) * GIB_SECS >= numer);
                assert!(u128::from(gib_h - 1) * GIB_SECS < numer);
            }
        }
    }

    // 4. `aggregate_stream_usage` checked overflow detection & zero silent wrap.
    let stream = StreamName::parse("alpha").unwrap();
    let kinds = UsageKindsSpec {
        cpu: UsageKindSpec {
            name: "host_cpu".to_owned(),
            unit: "mcpu-s".to_owned(),
        },
        memory: UsageKindSpec {
            name: "host_mem".to_owned(),
            unit: "mib-s".to_owned(),
        },
        storage: UsageKindSpec {
            name: "host_vol".to_owned(),
            unit: "gib-h".to_owned(),
        },
        own_node: UsageKindSpec {
            name: "host_node".to_owned(),
            unit: "node-s".to_owned(),
        },
    };
    let target = StreamMeteringTarget {
        namespace: stream.namespace(),
        stream,
        lifecycle: Lifecycle::Active,
        pool: PoolKind::Own,
        uses_kernel: false,
    };
    for (a, b) in [
        (u64::MAX, 1_u64),
        (u64::MAX - 5, 6),
        (u64::MAX / 2 + 1, u64::MAX / 2 + 1),
    ] {
        let overflow_metrics = StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "p1".to_owned(),
                    task_label: None,
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: a,
                    memory_mib_seconds: 0,
                },
                PodMetricSample {
                    pod_name: "p2".to_owned(),
                    task_label: None,
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: b,
                    memory_mib_seconds: 0,
                },
            ],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        };
        assert!(matches!(
            aggregate_stream_usage(&target, &overflow_metrics, &kinds, None),
            Err(MeteringError::QuantityOverflow { category: "cpu" })
        ));
    }

    // Invalid Prometheus values fail closed.
    for bad in [
        "-1", "-0.001", "NaN", "Inf", "+Inf", "-Inf", "", "abc", "1e9999",
    ] {
        assert!(parse_prom_cpu_seconds_to_millicore_seconds(bad).is_err());
        assert!(parse_prom_memory_byte_seconds_to_mib_seconds(bad).is_err());
    }
}

fn collect_all_json_keys<'a>(val: &'a serde_json::Value, out: &mut BTreeSet<&'a str>) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.as_str());
                collect_all_json_keys(v, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_all_json_keys(item, out);
            }
        }
        _ => {}
    }
}

#[test]
fn ws8c_serialized_metering_payloads_never_contain_price_or_currency_keys_w21() {
    let allowed_root_keys: BTreeSet<&str> = [
        "factory",
        "stream",
        "task",
        "idempotency_key",
        "hour_utc",
        "entries",
    ]
    .into_iter()
    .collect();
    let allowed_entry_keys: BTreeSet<&str> = ["kind", "quantity"].into_iter().collect();
    let forbidden_w21_tokens = [
        "price", "cost", "rate", "currency", "usd", "eur", "gbp", "amount", "tariff", "invoice",
        "charge", "money", "fee", "billing", "subtotal",
    ];

    let vocabularies = [
        ("host_cpu", "host_mem", "host_vol", "host_node"),
        ("compute.cpu", "compute.ram", "disk.pvc", "pool.dedicated"),
        ("k-cpu-s", "k-mib-s", "k-gib-h", "k-node-s"),
    ];

    let bucket = UtcHourBucket::new(2026, 11, 24, 14).unwrap();
    for (i, &(k_cpu, k_mem, k_vol, k_node)) in vocabularies.iter().enumerate() {
        let stream = StreamName::parse(&format!("stream-{i}")).unwrap();
        let req = UsageAppendRequest::new(
            format!("factory-{i}"),
            stream,
            bucket,
            vec![
                UsageEntry {
                    kind: k_cpu.to_owned(),
                    quantity: 1,
                },
                UsageEntry {
                    kind: k_mem.to_owned(),
                    quantity: 3_600,
                },
                UsageEntry {
                    kind: k_vol.to_owned(),
                    quantity: 42,
                },
                UsageEntry {
                    kind: k_node.to_owned(),
                    quantity: u64::MAX,
                },
            ],
        )
        .unwrap();

        let json_val = serde_json::to_value(&req).unwrap();
        let obj = json_val.as_object().unwrap();
        let root_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(root_keys, allowed_root_keys);

        let entries = obj.get("entries").unwrap().as_array().unwrap();
        assert_eq!(entries.len(), 4);
        for item in entries {
            let entry_obj = item.as_object().unwrap();
            let entry_keys: BTreeSet<&str> = entry_obj.keys().map(String::as_str).collect();
            assert_eq!(entry_keys, allowed_entry_keys);
            let qty = entry_obj.get("quantity").unwrap();
            assert!(qty.is_u64() && qty.as_u64().unwrap() > 0);
        }

        let mut all_keys = BTreeSet::new();
        collect_all_json_keys(&json_val, &mut all_keys);
        for key in all_keys {
            let lower = key.to_ascii_lowercase();
            for banned in forbidden_w21_tokens {
                assert!(
                    !lower.contains(banned),
                    "W21 violation: serialized metering key `{key}` contains `{banned}`"
                );
            }
        }
    }

    // Deserialization rejects any attempt to smuggle price/currency fields (`deny_unknown_fields`).
    for forbidden_field in ["price", "cost", "currency", "rate", "usd"] {
        let smuggled_req = format!(
            r#"{{"factory":"f","stream":"alpha","task":"betrieb/alpha","idempotency_key":"host-usage/alpha/2026-11-24T14Z","hour_utc":"2026-11-24T14Z","entries":[{{"kind":"cpu","quantity":10}}],"{forbidden_field}":1}}"#
        );
        assert!(serde_json::from_str::<UsageAppendRequest>(&smuggled_req).is_err());

        let smuggled_entry = format!(r#"{{"kind":"cpu","quantity":10,"{forbidden_field}":"EUR"}}"#);
        assert!(serde_json::from_str::<UsageEntry>(&smuggled_entry).is_err());
    }
}

struct FixedClock(i64);

impl Clock for FixedClock {
    fn now_unix_secs(&self) -> i64 {
        self.0
    }
}

#[derive(Clone)]
struct StaticMeteringDiscovery(Vec<StreamMeteringTarget>);

impl MeteringStreamDiscovery for StaticMeteringDiscovery {
    async fn list_streams(&self) -> Result<Vec<StreamMeteringTarget>, MeteringError> {
        Ok(self.0.clone())
    }
}

#[derive(Clone)]
struct ConstantMetricsSource;

impl MetricsSource for ConstantMetricsSource {
    async fn collect_stream_metrics(
        &self,
        _target: &StreamMeteringTarget,
        _bucket: UtcHourBucket,
    ) -> Result<StreamHostMetrics, MeteringError> {
        Ok(StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-cp-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 100,
                memory_mib_seconds: 256,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        })
    }
}

#[derive(Clone, Default)]
struct RecordingMeteringKernel {
    booked_keys: Arc<Mutex<Vec<String>>>,
}

impl KernelMeteringClient for RecordingMeteringKernel {
    async fn stream_tasks(
        &self,
        _factory: &str,
        _stream: &StreamName,
        _bucket: UtcHourBucket,
    ) -> Result<BTreeSet<String>, MeteringError> {
        Ok(BTreeSet::new())
    }

    async fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> Result<UsageAppendOutcome, MeteringError> {
        self.booked_keys
            .lock()
            .unwrap()
            .push(request.idempotency_key.clone());
        Ok(UsageAppendOutcome::Accepted)
    }
}

#[tokio::test]
async fn ws8c_bounded_backfill_never_drops_unacknowledged_buckets_within_capacity() {
    let mut rng = Xorshift64::new(0xBADC_0FFE_8C02_u64);
    let stream = StreamName::parse("alpha").unwrap();
    let target = StreamMeteringTarget {
        stream: stream.clone(),
        namespace: stream.namespace(),
        lifecycle: Lifecycle::Active,
        pool: PoolKind::Shared,
        uses_kernel: false,
    };

    // 1. Lock-step bisimulation between production `PendingBucketBuffer` and the exact Kani-verified
    //    `kani_model::BoundedBackfillModel` across capacities 1..=16, shuffled insertion orders,
    //    outage retries (`None` and `Some(Ready)` stage upgrades), downgrade resistance,
    //    older-than-oldest arrival rejection, and newer-bucket overflow eviction.
    for cap in 1_usize..=16 {
        let mut buf = PendingBucketBuffer::new(cap).unwrap();
        let mut model = kani_model::BoundedBackfillModel::<16>::new(cap);
        assert_eq!(buf.is_empty(), model.is_empty());

        // Use hours `1..=cap` so hour `0` is strictly older than every buffered key and hour
        // `cap + 1` (<= 17) is strictly newer than every buffered key.
        let mut pairs: Vec<(u16, PendingBucketKey)> = (1..=cap)
            .map(|h| {
                let bucket = UtcHourBucket::new(2026, 11, 24, u8::try_from(h).unwrap()).unwrap();
                (
                    u16::try_from(h).unwrap(),
                    PendingBucketKey::new(bucket, stream.clone()),
                )
            })
            .collect();

        // Deterministic Fisher-Yates shuffle.
        for i in (1..pairs.len()).rev() {
            let j = usize::try_from(rng.next_u64() % u64::try_from(i + 1).unwrap()).unwrap();
            pairs.swap(i, j);
        }

        for (hour_id, key) in &pairs {
            let out = buf.upsert(
                key.clone(),
                PendingPayload::AwaitingMetrics {
                    target: target.clone(),
                },
            );
            let (m_ins, m_evict) = model.upsert(*hour_id, 0);
            assert_eq!(out.inserted_new, m_ins);
            assert_eq!(out.evicted.is_some(), m_evict.is_some());
            assert!(out.inserted_new);
            assert!(
                out.evicted.is_none(),
                "zero eviction permitted within capacity {cap}"
            );

            buf.record_deferred_attempt(key, None);
            model.record_deferred_attempt(*hour_id, None);
            assert_eq!(buf.len(), model.len());
            assert_eq!(buf.evicted_total(), model.evicted_total());
        }

        assert_eq!(buf.len(), cap);
        assert_eq!(buf.evicted_total(), 0);
        for (hour_id, key) in &pairs {
            let entry = buf
                .get(key)
                .expect("every unacknowledged bucket must remain buffered");
            assert_eq!(entry.idempotency_key, key.idempotency_key());
            assert_eq!(entry.attempts, 1);
            assert_eq!(model.attempts_of(*hour_id), Some(1));
            assert_eq!(model.stage_of(*hour_id), Some(0));
        }

        // Advance one entry to `Ready` (2) via `record_deferred_attempt(..., Some(Ready))` and
        // prove both `upsert(..., Ready)` and `upsert(..., AwaitingMetrics)` preserve stage & zero eviction.
        let (sample_id, sample_key) = &pairs[0];
        let ready_req = UsageAppendRequest::new(
            "fac-buf",
            stream.clone(),
            sample_key.bucket,
            vec![UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 10,
            }],
        )
        .unwrap();
        buf.record_deferred_attempt(sample_key, Some(PendingPayload::Ready(ready_req.clone())));
        model.record_deferred_attempt(*sample_id, Some(2));
        assert_eq!(buf.get(sample_key).unwrap().attempts, 2);
        assert_eq!(model.attempts_of(*sample_id), Some(2));
        assert_eq!(
            buf.get(sample_key).unwrap().payload,
            PendingPayload::Ready(ready_req.clone())
        );
        assert_eq!(model.stage_of(*sample_id), Some(2));

        let adv = buf.upsert(sample_key.clone(), PendingPayload::Ready(ready_req.clone()));
        let (m_adv_ins, m_adv_evict) = model.upsert(*sample_id, 2);
        assert_eq!(adv.inserted_new, m_adv_ins);
        assert_eq!(adv.evicted.is_some(), m_adv_evict.is_some());
        assert!(!adv.inserted_new && adv.evicted.is_none());

        let downgrade_attempt = buf.upsert(
            sample_key.clone(),
            PendingPayload::AwaitingMetrics {
                target: target.clone(),
            },
        );
        let (m_dg_ins, m_dg_evict) = model.upsert(*sample_id, 0);
        assert_eq!(downgrade_attempt.inserted_new, m_dg_ins);
        assert_eq!(downgrade_attempt.evicted.is_some(), m_dg_evict.is_some());
        assert!(downgrade_attempt.evicted.is_none());
        assert_eq!(
            buf.get(sample_key).unwrap().payload,
            PendingPayload::Ready(ready_req)
        );
        assert_eq!(model.stage_of(*sample_id), Some(2));

        // Incoming bucket strictly older than oldest buffered key (hour 0 < hour 1) is rejected on
        // arrival without disturbing any newer buffered entry (`buffer.rs` older-than-oldest path).
        let older_bucket = UtcHourBucket::new(2026, 11, 24, 0).unwrap();
        let older_key = PendingBucketKey::new(older_bucket, stream.clone());
        let older_out = buf.upsert(
            older_key.clone(),
            PendingPayload::AwaitingMetrics {
                target: target.clone(),
            },
        );
        let (m_old_ins, m_old_evict) = model.upsert(0, 0);
        assert_eq!(older_out.inserted_new, m_old_ins);
        assert!(!older_out.inserted_new);
        assert_eq!(
            older_out
                .evicted
                .as_ref()
                .map(|e| u16::from(e.bucket.hour())),
            m_old_evict
        );
        assert_eq!(m_old_evict, Some(0));
        assert!(buf.get(&older_key).is_none());
        assert_eq!(buf.len(), model.len());
        assert_eq!(buf.len(), cap);
        assert_eq!(buf.evicted_total(), model.evicted_total());
        assert_eq!(buf.evicted_total(), 1);

        // Inserting one newer bucket beyond `cap` (hour `cap + 1`) evicts oldest buffered key
        // (hour 1) while staying strictly bounded at `cap` in both.
        let extra_id = u16::try_from(cap + 1).unwrap();
        let extra_bucket =
            UtcHourBucket::new(2026, 11, 24, u8::try_from(cap + 1).unwrap()).unwrap();
        let extra_key = PendingBucketKey::new(extra_bucket, stream.clone());
        let overflow = buf.upsert(
            extra_key,
            PendingPayload::AwaitingMetrics {
                target: target.clone(),
            },
        );
        let (m_ov_ins, m_ov_evict) = model.upsert(extra_id, 0);
        assert_eq!(overflow.inserted_new, m_ov_ins);
        assert!(overflow.inserted_new);
        assert_eq!(
            overflow
                .evicted
                .as_ref()
                .map(|e| u16::from(e.bucket.hour())),
            m_ov_evict
        );
        assert_eq!(m_ov_evict, Some(1));
        assert_eq!(buf.len(), model.len());
        assert_eq!(buf.len(), cap);
        assert_eq!(buf.evicted_total(), model.evicted_total());
        assert_eq!(buf.evicted_total(), 2);
    }

    // 2. End-to-end startup backfill: 12 Streams * 24 hours = 288 buckets on buffer cap 16 -> 0 evictions.
    let targets: Vec<StreamMeteringTarget> = (0..12)
        .map(|i| {
            let s = StreamName::parse(&format!("s{i:02}")).unwrap();
            StreamMeteringTarget {
                namespace: s.namespace(),
                stream: s,
                lifecycle: Lifecycle::Active,
                pool: PoolKind::Shared,
                uses_kernel: false,
            }
        })
        .collect();
    let cfg = MeteringConfig::new(
        DnsLabel::parse("inst-bf", "installationName").unwrap(),
        DnsLabel::parse("fac-bf", "factory").unwrap(),
        "ws.bf.example",
        "http://127.0.0.1:18443",
        "http://127.0.0.1:19090/api/v1/query",
        UsageKindsSpec {
            cpu: UsageKindSpec {
                name: "host_cpu".to_owned(),
                unit: "mcpu-s".to_owned(),
            },
            memory: UsageKindSpec {
                name: "host_mem".to_owned(),
                unit: "mib-s".to_owned(),
            },
            storage: UsageKindSpec {
                name: "host_vol".to_owned(),
                unit: "gib-h".to_owned(),
            },
            own_node: UsageKindSpec {
                name: "host_node".to_owned(),
                unit: "node-s".to_owned(),
            },
        },
        Duration::from_secs(60),
        24,
        16, // < 12 * 24 = 288, yet >= 12 streams per hour!
        Duration::from_secs(5),
    )
    .unwrap()
    .with_settle_delay(Duration::from_secs(0))
    .unwrap();

    let kernel = RecordingMeteringKernel::default();
    let now_ts: Timestamp = "2026-11-24T12:15:00Z".parse().unwrap();
    let mut reconciler = MeteringReconciler::new(
        cfg,
        StaticMeteringDiscovery(targets),
        ConstantMetricsSource,
        kernel.clone(),
        FixedClock(now_ts.as_second()),
    )
    .unwrap();

    let report = reconciler.reconcile_startup_backfill().await.unwrap();
    assert_eq!(report.evicted_on_enqueue, 0);
    assert_eq!(report.pending_remaining, 0);
    assert_eq!(report.accepted, 12 * 24);
    assert_eq!(kernel.booked_keys.lock().unwrap().len(), 12 * 24);
}

#[test]
fn ws8c_utc_hour_bucket_calendar_round_trip_and_boundaries() {
    let is_leap = |y: u16| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);

    for year in 1970_u16..=2100 {
        let feb29 = UtcHourBucket::new(year, 2, 29, 0);
        assert_eq!(feb29.is_ok(), is_leap(year), "leap year check for {year}");

        for (month, day) in [(1, 1), (2, 28), (3, 1), (4, 30), (12, 31)] {
            for hour in [0_u8, 12, 23] {
                let b = UtcHourBucket::new(year, month, day, hour).unwrap();
                assert_eq!(b.end_unix_secs() - b.start_unix_secs(), 3_600);
                assert_eq!(
                    UtcHourBucket::from_unix_secs(b.start_unix_secs()).unwrap(),
                    b
                );
                assert_eq!(
                    UtcHourBucket::from_unix_secs(b.end_unix_secs() - 1).unwrap(),
                    b
                );
                let next = b.next_hour().unwrap();
                assert_eq!(
                    UtcHourBucket::from_unix_secs(b.end_unix_secs()).unwrap(),
                    next
                );
                assert_eq!(next.prev_hour().unwrap(), b);
                assert_eq!(
                    UtcHourBucket::parse_utc_hour(&b.format_utc_hour()).unwrap(),
                    b
                );
            }
        }
        if let Ok(b) = feb29 {
            assert_eq!(
                UtcHourBucket::from_unix_secs(b.start_unix_secs()).unwrap(),
                b
            );
            assert_eq!(b.next_hour().unwrap().prev_hour().unwrap(), b);
        }
    }

    // Epoch floor and 4-digit year ceiling fail closed.
    assert!(UtcHourBucket::from_unix_secs(-1).is_err());
    let epoch = UtcHourBucket::new(1970, 1, 1, 0).unwrap();
    assert_eq!(epoch.start_unix_secs(), 0);
    assert!(epoch.prev_hour().is_err());

    let max_bucket = UtcHourBucket::new(9999, 12, 31, 23).unwrap();
    assert_eq!(
        UtcHourBucket::from_unix_secs(max_bucket.start_unix_secs()).unwrap(),
        max_bucket
    );
    assert!(max_bucket.next_hour().is_err());
}
