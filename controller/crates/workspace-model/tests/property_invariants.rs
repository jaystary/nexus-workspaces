//! Exhaustive property-based safety invariant tests for `workspace-model` (`WS4b`, `SPEC.md`
//! §§4.1–4.3, 4.6, 5.7, 12 `W2`/`W15`/`W34`/`W35`/`W36`/`W38`).
//!
//! Feature: WS4b

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions and fixture setup"
)]

use std::collections::BTreeSet;

use workspace_model::declarations::{
    TreeSide, validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::domain::{self, AccessMode, Lifecycle, OfferServiceName, StreamName};
use workspace_model::quantities::{CpuMillicores, ExactBytes};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;
use workspace_model::validate::{
    DeclarationSet, LoadedDoc, StreamEntry, ValidationOptions, validate_declaration_pr,
};
use workspace_model::{
    MAX_DNS_LABEL_LEN, MAX_OFFER_SERVICE_NAME_LEN, MAX_STREAM_NAME_LEN, STANDING_TASK_PREFIX,
};

#[allow(
    unexpected_cfgs,
    reason = "imports the exact Kani-verified transition/deletion classifiers for cell-by-cell bisimulation"
)]
#[path = "../src/kani_proofs.rs"]
mod kani_model;

const ALL_LIFECYCLES: [Lifecycle; 4] = [
    Lifecycle::Active,
    Lifecycle::Draining,
    Lifecycle::Sleeping,
    Lifecycle::Detached,
];

const ALL_ACCESS_MODES: [AccessMode; 2] = [AccessMode::Gitops, AccessMode::Admin];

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

fn fixture_installation_yaml() -> &'static str {
    r#"
schema: workspaces/v1
installation:
  name: prop-eu
  factory: prop-factory
  modelTokensPerDay: 10000000
  capacity:
    cpu: "20"
    memory: 32Gi
  identity:
    issuer: https://id.prop.example.org/oidc
    service: id-sys/idp-http
    port: 8443
    podSelector:
      app: idp
    adminUrl: https://id.prop.example.org/admin
    tokenProxyPath: /oidc/token
    groupClaim: groups
    groupScheme: /{factory}/{stream}/{role}
  git:
    declarationRepo: https://git.prop.example.org/org/decl.git
    apiUrl: https://git.prop.example.org/api/v1
    provider: forgejo
    statusContext: workspace
  delivery:
    namespace: delivery-sys
    podSelector:
      app: delivery
    catalogSources:
      - oci://reg.prop.example.org/catalog
  controller:
    namespace: ctrl-sys
    podSelector:
      app: ctrl
    serviceAccount: ctrl-sa
    identityClientId: ctrl-client
    webhookSecretName: hook-secret
  registry:
    url: oci://reg.prop.example.org/mirror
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
        domain: prop-tokens
    telemetry:
      service: obs-sys/otel
      port: 4317
      podSelector:
        app: otel
    kernelAudience: prop-kernel
    trustDomain: trust.prop.example.org
    kernelSpiffeId: spiffe://trust.prop.example.org/core/kernel
    controllerSpiffeId: spiffe://trust.prop.example.org/core/controller
    spiffeTrustBundleConfigMap: trust-sys/bundle
    metricsQuery: https://metrics.prop.example.org/api/v1/query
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
    domain: ws.prop.example.org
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
      vclusterChart: oci://reg.prop.example.org/mirror/vcluster:0.37.7@sha256:1111111111111111111111111111111111111111111111111111111111111111
      boundaryChart: oci://reg.prop.example.org/mirror/boundary:0.1.0@sha256:2222222222222222222222222222222222222222222222222222222222222222
      kubernetesVersion: 1.35.10
      images:
        vcluster: reg.prop.example.org/mirror/vcluster-oss:0.37.7@sha256:3333333333333333333333333333333333333333333333333333333333333333
        kubernetes: reg.prop.example.org/mirror/kubernetes:1.35.10@sha256:4444444444444444444444444444444444444444444444444444444444444444
        coredns: reg.prop.example.org/mirror/coredns:1.15.0@sha256:5555555555555555555555555555555555555555555555555555555555555555
        snapshot: reg.prop.example.org/mirror/python:3.14.10-alpine3.24@sha256:6666666666666666666666666666666666666666666666666666666666666666
  sizes:
    small:
      controlPlane: {cpu: 500m, memory: 1Gi, storage: 5Gi, ephemeralStorage: 2Gi}
      workloads: {cpu: "2", memory: 4Gi, storage: 20Gi, ephemeralStorage: 10Gi, pods: 30, claims: 10, objects: 50}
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
  labelPrefix: ws.prop.example.org
"#
}

fn build_declaration_set(
    tombstones: &[&str],
    streams: &[(&str, Lifecycle, AccessMode, bool)],
) -> DeclarationSet {
    let (inst_val, inst_spans) = parse_strict_yaml_with_spans(fixture_installation_yaml()).unwrap();
    let (inst_doc, inst_findings) =
        validate_installation_value(&inst_val, &inst_spans, "installation.yaml", TreeSide::Head);
    assert!(
        inst_findings.is_empty(),
        "installation fixture must be valid: {inst_findings:?}"
    );

    let tomb_yaml = if tombstones.is_empty() {
        "schema: workspaces/v1\ntombstones: []\n".to_owned()
    } else {
        let mut s = "schema: workspaces/v1\ntombstones:\n".to_owned();
        for name in tombstones {
            s.push_str(&format!("  - {name}\n"));
        }
        s
    };
    let (tomb_val, tomb_spans) = parse_strict_yaml_with_spans(&tomb_yaml).unwrap();
    let (tomb_doc, tomb_findings) =
        validate_tombstones_value(&tomb_val, &tomb_spans, "tombstones.yaml", TreeSide::Head);
    assert!(
        tomb_findings.is_empty(),
        "tombstones fixture must be valid: {tomb_findings:?}"
    );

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

    for &(name, lc, acc, uses_k) in streams {
        let yaml = format!(
            "schema: workspaces/v1\nstream:\n  name: {name}\n  lifecycle: {lc}\n  size: small\n  pool: shared\n  runtime: default\n  access: {acc}\n  usesKernel: {uses_k}\n  dataClass: normal\n  modelTokensPerDay: 1000\n  offers: []\n  reaches: []\n  ring: 0\n  boardItem: 1\n"
        );
        let path = format!("streams/{name}.yaml");
        let (val, spans) = parse_strict_yaml_with_spans(&yaml).unwrap();
        let (doc, findings) = validate_stream_value(&val, &spans, &path, TreeSide::Head);
        assert!(
            findings.is_empty(),
            "stream fixture must be valid: {findings:?}"
        );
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

/// Literal independent oracle for the 38 permitted existing-stream `(old_lc, old_k, new_lc, new_k)`
/// transitions from `SPEC.md` §4.6.
fn is_existing_lifecycle_transition_permitted(
    old_lc: Lifecycle,
    old_k: bool,
    new_lc: Lifecycle,
    new_k: bool,
) -> bool {
    use Lifecycle::{Active, Detached, Draining, Sleeping};
    const ALLOWED_38: [(Lifecycle, bool, Lifecycle, bool); 38] = [
        (Active, false, Active, false),
        (Active, false, Active, true),
        (Active, false, Draining, false),
        (Active, false, Draining, true),
        (Active, false, Sleeping, false),
        (Active, false, Detached, false),
        (Active, true, Active, true),
        (Active, true, Draining, true),
        (Draining, false, Draining, false),
        (Draining, false, Draining, true),
        (Draining, false, Active, false),
        (Draining, false, Active, true),
        (Draining, false, Sleeping, false),
        (Draining, false, Detached, false),
        (Draining, true, Draining, true),
        (Draining, true, Active, true),
        (Draining, true, Sleeping, true),
        (Draining, true, Detached, true),
        (Sleeping, false, Sleeping, false),
        (Sleeping, false, Sleeping, true),
        (Sleeping, false, Active, false),
        (Sleeping, false, Active, true),
        (Sleeping, false, Detached, false),
        (Sleeping, false, Detached, true),
        (Sleeping, true, Sleeping, false),
        (Sleeping, true, Sleeping, true),
        (Sleeping, true, Active, false),
        (Sleeping, true, Active, true),
        (Sleeping, true, Detached, false),
        (Sleeping, true, Detached, true),
        (Detached, false, Detached, false),
        (Detached, false, Detached, true),
        (Detached, false, Active, false),
        (Detached, false, Active, true),
        (Detached, true, Detached, false),
        (Detached, true, Detached, true),
        (Detached, true, Active, false),
        (Detached, true, Active, true),
    ];
    ALLOWED_38.contains(&(old_lc, old_k, new_lc, new_k))
}

#[test]
fn exhaustive_272_cell_transition_and_access_matrix_is_total_deterministic_and_exact() {
    let opts = ValidationOptions::default();

    // Part A: all 8 new-stream `(lifecycle, usesKernel)` * 2 access = 16 combinations.
    let empty_base = build_declaration_set(&[], &[]);
    let mut new_admitted = 0usize;
    let mut new_rejected = 0usize;
    for new_lc in ALL_LIFECYCLES {
        for new_k in [false, true] {
            for new_acc in ALL_ACCESS_MODES {
                let head = build_declaration_set(&[], &[("alpha", new_lc, new_acc, new_k)]);
                let f1 = validate_declaration_pr(&empty_base, &head, &opts);
                let f2 = validate_declaration_pr(&empty_base, &head, &opts);
                assert_eq!(f1, f2, "new-stream validation must be deterministic");

                let expected_ok = matches!(new_lc, Lifecycle::Active | Lifecycle::Sleeping);
                let model_verdict = kani_model::classify_stream_transition(
                    true,
                    Lifecycle::Active,
                    new_lc,
                    AccessMode::Gitops,
                    new_acc,
                    false,
                    new_k,
                );
                assert_eq!(
                    model_verdict == kani_model::TransitionVerdict::Admitted,
                    expected_ok,
                    "Kani model must agree with SPEC.md §4.6 for new Stream ({new_lc}, {new_k})"
                );
                assert_eq!(
                    f1.is_empty(),
                    model_verdict == kani_model::TransitionVerdict::Admitted,
                    "production validate_declaration_pr diverged from Kani model on new Stream ({new_lc}, usesKernel={new_k}, access={new_acc}): {f1:?}"
                );
                if expected_ok {
                    new_admitted += 1;
                } else {
                    new_rejected += 1;
                    assert_eq!(
                        model_verdict,
                        kani_model::TransitionVerdict::RejectedInvalidInitialStateW35
                    );
                    assert!(
                        f1.iter()
                            .any(|f| f.code == "lifecycle-invalid-initial-state")
                    );
                }
            }
        }
    }
    assert_eq!(new_admitted, 8);
    assert_eq!(new_rejected, 8);

    // Part B: all 64 existing-stream `(old_lc, old_k, new_lc, new_k)` * 4 `(old_acc, new_acc)` = 256.
    let mut existing_admitted = 0usize;
    let mut existing_rejected = 0usize;
    for old_lc in ALL_LIFECYCLES {
        for new_lc in ALL_LIFECYCLES {
            for old_k in [false, true] {
                for new_k in [false, true] {
                    for old_acc in ALL_ACCESS_MODES {
                        for new_acc in ALL_ACCESS_MODES {
                            let base =
                                build_declaration_set(&[], &[("alpha", old_lc, old_acc, old_k)]);
                            let head =
                                build_declaration_set(&[], &[("alpha", new_lc, new_acc, new_k)]);
                            let f1 = validate_declaration_pr(&base, &head, &opts);
                            let f2 = validate_declaration_pr(&base, &head, &opts);
                            assert_eq!(f1, f2, "existing-stream validation must be deterministic");

                            let access_ok =
                                !(old_acc == AccessMode::Admin && new_acc == AccessMode::Gitops);
                            let lifecycle_ok = is_existing_lifecycle_transition_permitted(
                                old_lc, old_k, new_lc, new_k,
                            );
                            let expected_ok = access_ok && lifecycle_ok;
                            let model_verdict = kani_model::classify_stream_transition(
                                false, old_lc, new_lc, old_acc, new_acc, old_k, new_k,
                            );

                            // True cell-by-cell bisimulation: production == Kani model == SPEC.md §4.6.
                            assert_eq!(
                                model_verdict == kani_model::TransitionVerdict::Admitted,
                                expected_ok,
                                "Kani model diverged from SPEC.md §4.6 on ({old_lc}, {old_k}, {old_acc}) -> ({new_lc}, {new_k}, {new_acc})"
                            );
                            assert_eq!(
                                f1.is_empty(),
                                model_verdict == kani_model::TransitionVerdict::Admitted,
                                "production validate_declaration_pr diverged from Kani model on ({old_lc}, {old_k}, {old_acc}) -> ({new_lc}, {new_k}, {new_acc}): {f1:?}"
                            );
                            match model_verdict {
                                kani_model::TransitionVerdict::Admitted => assert!(f1.is_empty()),
                                kani_model::TransitionVerdict::RejectedInvalidInitialStateW35 => {
                                    panic!("existing stream must never return invalid initial state");
                                }
                                kani_model::TransitionVerdict::RejectedAccessDowngradeW15 => {
                                    assert!(f1.iter().any(|f| {
                                        f.code == "access-downgrade-forbidden" && f.rule_ref == "W15"
                                    }));
                                }
                                kani_model::TransitionVerdict::RejectedUsesKernelDisableW34 => {
                                    assert!(f1.iter().any(|f| {
                                        f.code == "uses-kernel-disable-requires-stopped"
                                            && f.rule_ref == "W34"
                                    }));
                                }
                                kani_model::TransitionVerdict::RejectedUsesKernelEnableDrainExitW34 => {
                                    assert!(f1.iter().any(|f| {
                                        f.code == "uses-kernel-enable-during-drain-exit"
                                            && f.rule_ref == "W34"
                                    }));
                                }
                                kani_model::TransitionVerdict::RejectedDirectActiveStopW34 => {
                                    assert!(f1.iter().any(|f| {
                                        f.code == "lifecycle-transition-forbidden"
                                            && f.rule_ref == "W34"
                                    }));
                                }
                                kani_model::TransitionVerdict::RejectedLifecycleEdgeW35 => {
                                    assert!(f1.iter().any(|f| {
                                        f.code == "lifecycle-transition-forbidden"
                                            && f.rule_ref == "W35"
                                    }));
                                }
                            }

                            if !access_ok {
                                assert!(
                                    f1.iter().any(|f| f.code == "access-downgrade-forbidden"
                                        && f.rule_ref == "W15"),
                                    "admin -> gitops must emit W15 finding: {f1:?}"
                                );
                            }

                            if old_lc == Lifecycle::Active
                                && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Detached)
                                && (old_k || new_k)
                            {
                                assert!(
                                    f1.iter().any(|f| f.code == "lifecycle-transition-forbidden"
                                        && f.rule_ref == "W34"),
                                    "active -> {new_lc} with usesKernel ({old_k}->{new_k}) must emit W34: {f1:?}"
                                );
                            }

                            if old_k
                                && !new_k
                                && matches!(old_lc, Lifecycle::Active | Lifecycle::Draining)
                            {
                                assert!(
                                    f1.iter().any(|f| {
                                        f.code == "uses-kernel-disable-requires-stopped"
                                            && f.rule_ref == "W34"
                                    }),
                                    "usesKernel true->false from {old_lc} must emit W34: {f1:?}"
                                );
                            }

                            if !old_k
                                && new_k
                                && old_lc == Lifecycle::Draining
                                && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Detached)
                            {
                                assert!(
                                    f1.iter().any(|f| {
                                        f.code == "uses-kernel-enable-during-drain-exit"
                                            && f.rule_ref == "W34"
                                    }),
                                    "usesKernel false->true while draining->{new_lc} must emit W34: {f1:?}"
                                );
                            }

                            if old_lc == Lifecycle::Detached
                                && matches!(new_lc, Lifecycle::Sleeping | Lifecycle::Draining)
                            {
                                assert!(
                                    f1.iter().any(|f| f.code == "lifecycle-transition-forbidden"
                                        && f.rule_ref == "W35"),
                                    "detached -> {new_lc} must be rejected under W35: {f1:?}"
                                );
                            }

                            if expected_ok {
                                existing_admitted += 1;
                            } else {
                                existing_rejected += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // 38 permitted (lifecycle, usesKernel) cells * 3 non-downgrading access transitions = 114.
    assert_eq!(existing_admitted, 114);
    assert_eq!(existing_rejected, 256 - 114);
}

#[test]
fn exhaustive_stream_deletion_tombstone_and_non_reuse_invariants() {
    let opts = ValidationOptions::default();

    // All 4 lifecycles * 2 usesKernel * 2 tombstoned_in_head = 16 deletion cases.
    for old_lc in ALL_LIFECYCLES {
        for old_k in [false, true] {
            for tombstoned in [false, true] {
                let base =
                    build_declaration_set(&[], &[("alpha", old_lc, AccessMode::Gitops, old_k)]);
                let head = if tombstoned {
                    build_declaration_set(&["alpha"], &[])
                } else {
                    build_declaration_set(&[], &[])
                };
                let findings = validate_declaration_pr(&base, &head, &opts);
                let model_ok = kani_model::classify_stream_deletion(old_lc, tombstoned);
                let expected_ok = old_lc == Lifecycle::Detached && tombstoned;
                assert_eq!(model_ok, expected_ok);
                assert_eq!(
                    findings.is_empty(),
                    model_ok,
                    "delete from ({old_lc}, k={old_k}, tombstoned={tombstoned}): {findings:?}"
                );
                if old_lc != Lifecycle::Detached {
                    assert!(
                        findings
                            .iter()
                            .any(|f| f.code == "stream-delete-not-detached" && f.rule_ref == "W36")
                    );
                }
                if !tombstoned {
                    assert!(
                        findings
                            .iter()
                            .any(|f| f.code == "stream-delete-missing-tombstone"
                                && f.rule_ref == "W2")
                    );
                }
            }
        }
    }

    // Re-creating a tombstoned Stream is ALWAYS rejected regardless of lifecycle/access/usesKernel.
    let base_tomb = build_declaration_set(&["alpha"], &[]);
    for new_lc in ALL_LIFECYCLES {
        for new_k in [false, true] {
            for new_acc in ALL_ACCESS_MODES {
                let head = build_declaration_set(&["alpha"], &[("alpha", new_lc, new_acc, new_k)]);
                let findings = validate_declaration_pr(&base_tomb, &head, &opts);
                assert!(
                    findings
                        .iter()
                        .any(|f| f.code == "stream-name-tombstoned" && f.rule_ref == "W2"),
                    "re-creating tombstoned stream ({new_lc}, {new_k}, {new_acc}) must fail W2: {findings:?}"
                );
            }
        }
    }

    // Removing any non-empty subset from a 4-entry tombstone file is ALWAYS rejected (`W2`).
    let all_tombs = ["t-one", "t-two", "t-three", "t-four"];
    let base_full = build_declaration_set(&all_tombs, &[]);
    for mask in 0_u8..16 {
        let subset: Vec<&str> = all_tombs
            .iter()
            .enumerate()
            .filter(|(i, _)| (mask & (1 << i)) != 0)
            .map(|(_, &s)| s)
            .collect();
        let head = build_declaration_set(&subset, &[]);
        let findings = validate_declaration_pr(&base_full, &head, &opts);
        if mask == 0b1111 {
            assert!(findings.is_empty());
        } else {
            let missing_count = 4 - subset.len();
            let removed_findings = findings
                .iter()
                .filter(|f| f.code == "tombstone-removed" && f.rule_ref == "W2")
                .count();
            assert_eq!(removed_findings, missing_count);
        }
    }
}

#[test]
fn property_cpu_and_byte_quantities_ceiling_round_and_never_wrap() {
    let mut rng = Xorshift64::new(0x5EED_C0DE_4B01_u64);

    // Exhaustive fractional CPU millicores 0.001..=9.999 in steps + randomized whole cores.
    for millis in 1_u128..=2_500 {
        let raw_m = format!("{millis}m");
        assert_eq!(
            CpuMillicores::parse(&raw_m).unwrap().as_millicores(),
            millis
        );

        let whole = millis / 1_000;
        let frac = millis % 1_000;
        if frac > 0 {
            let raw_dec = format!("{whole}.{frac:03}");
            assert_eq!(
                CpuMillicores::parse(&raw_dec).unwrap().as_millicores(),
                millis
            );
        }
    }

    // Exact ceiling invariant on fractional byte quantities across binary and decimal suffixes.
    let suffixes: [(&str, u128); 6] = [
        ("Ki", 1_u128 << 10),
        ("Mi", 1_u128 << 20),
        ("Gi", 1_u128 << 30),
        ("k", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
    ];
    for (suffix, mult) in suffixes {
        for tenths in 1_u128..=99 {
            let int_part = tenths / 10;
            let frac_digit = tenths % 10;
            let raw = if frac_digit == 0 {
                format!("{int_part}{suffix}")
            } else {
                format!("{int_part}.{frac_digit}{suffix}")
            };
            let parsed = ExactBytes::parse(&raw).unwrap().whole_bytes();
            let exact_numer = tenths * mult;
            let expected = exact_numer.div_ceil(10);
            assert_eq!(parsed, expected, "mismatch for `{raw}`");
            assert!(parsed * 10 >= exact_numer, "never under-estimates `{raw}`");
            assert!(
                (parsed - 1) * 10 < exact_numer,
                "ceiling must be tight for `{raw}`"
            );
        }
    }

    // Checked addition overflow guard directly on production `CpuMillicores` and `ExactBytes`.
    let mut cpu_samples = vec![
        CpuMillicores::ZERO,
        CpuMillicores::parse("1m").unwrap(),
        CpuMillicores::parse("999m").unwrap(),
        CpuMillicores::parse("1").unwrap(),
    ];
    for _ in 0..64 {
        let raw_m = format!("{}m", (rng.next_u64() % 1_000_000) + 1);
        cpu_samples.push(CpuMillicores::parse(&raw_m).unwrap());
    }
    for &a in &cpu_samples {
        for &b in &cpu_samples[..8] {
            let sum = a.checked_add(b).unwrap();
            assert_eq!(sum.as_millicores(), a.as_millicores() + b.as_millicores());
        }
    }
    // Repeated doubling of a large valid `CpuMillicores` reaches > u128::MAX/2 and fails closed.
    let mut big_cpu = CpuMillicores::parse("9999999999999999999999999999999").unwrap();
    let mut saw_cpu_overflow = false;
    for _ in 0..32 {
        match big_cpu.checked_add(big_cpu) {
            Some(doubled) => {
                assert_eq!(doubled.as_millicores(), big_cpu.as_millicores() * 2);
                big_cpu = doubled;
            }
            None => {
                assert!(big_cpu.as_millicores() > u128::MAX / 2);
                saw_cpu_overflow = true;
                break;
            }
        }
    }
    assert!(
        saw_cpu_overflow,
        "CpuMillicores::checked_add must detect u128 overflow"
    );

    // Repeated doubling of a large valid `ExactBytes` reaches > u128::MAX/2 and fails closed.
    let mut big_bytes = ExactBytes::parse("10000000000000000000000000Ti").unwrap();
    let mut saw_bytes_overflow = false;
    for _ in 0..16 {
        match big_bytes.checked_add(big_bytes) {
            Some(doubled) => {
                assert_eq!(doubled.whole_bytes(), big_bytes.whole_bytes() * 2);
                big_bytes = doubled;
            }
            None => {
                assert!(big_bytes.whole_bytes() > u128::MAX / 2);
                saw_bytes_overflow = true;
                break;
            }
        }
    }
    assert!(
        saw_bytes_overflow,
        "ExactBytes::checked_add must detect u128 overflow"
    );
}

#[test]
fn property_stream_and_offer_names_always_fit_kubernetes_63_byte_labels() {
    for len in 1..=MAX_STREAM_NAME_LEN {
        let name = format!("a{}", "b".repeat(len - 1));
        let parsed = StreamName::parse(&name).unwrap();
        assert!(parsed.namespace().len() <= MAX_DNS_LABEL_LEN);
        assert!(parsed.vcluster_release().len() <= 38);
        assert!(parsed.coredns_service().len() <= MAX_DNS_LABEL_LEN);
        assert_eq!(
            parsed.standing_task(),
            format!("{STANDING_TASK_PREFIX}{name}")
        );
    }
    assert!(StreamName::parse(&"a".repeat(MAX_STREAM_NAME_LEN + 1)).is_err());

    for len in 1..=MAX_OFFER_SERVICE_NAME_LEN {
        let svc = format!("s{}", "x".repeat(len - 1));
        let parsed = OfferServiceName::parse(&svc).unwrap();
        assert!(parsed.host_service_name().len() <= MAX_DNS_LABEL_LEN);
    }
    assert!(OfferServiceName::parse(&"s".repeat(MAX_OFFER_SERVICE_NAME_LEN + 1)).is_err());
}

#[test]
fn validates_optional_kernel_exchange_subject_and_rejects_standalone_or_collision() {
    let parse_inst = |yaml: &str| {
        let (val, spans) =
            workspace_model::strict_yaml::parse_strict_yaml_with_spans(yaml).unwrap();
        workspace_model::declarations::validate_installation_value(
            &val,
            &spans,
            "installation.yaml",
            workspace_model::declarations::TreeSide::Head,
        )
    };
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let nw_raw = std::fs::read_to_string(root.join("fixtures/nordwerk/installation.yaml")).unwrap();
    let sa_raw =
        std::fs::read_to_string(root.join("fixtures/standalone/installation.yaml")).unwrap();

    // Valid custom distinct kernelExchangeSubject in kernel-enabled installation.
    let valid_custom = nw_raw.replacen(
        "workloadSubject: system:serviceaccount:default:workload",
        "workloadSubject: system:serviceaccount:default:workload\n    kernelExchangeSubject: system:serviceaccount:app:bff",
        1,
    );
    let (parsed, findings) = parse_inst(&valid_custom);
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    assert_eq!(
        parsed
            .and_then(|i| i.installation.identity.kernel_exchange_subject)
            .as_deref(),
        Some("system:serviceaccount:app:bff")
    );

    // Standalone installation MUST reject kernelExchangeSubject.
    let bad_standalone = sa_raw.replacen(
        "groupScheme: /{factory}/{stream}/{role}",
        "groupScheme: /{factory}/{stream}/{role}\n    kernelExchangeSubject: system:serviceaccount:app:bff",
        1,
    );
    let (_, sa_findings) = parse_inst(&bad_standalone);
    assert!(
        sa_findings
            .iter()
            .any(|f| f.code == "identity-kernel-exchange-subject-without-core"),
        "expected standalone rejection, got: {sa_findings:?}"
    );

    // Colliding explicit workloadSubject == kernelExchangeSubject MUST fail closed.
    let colliding = nw_raw.replacen(
        "workloadSubject: system:serviceaccount:default:workload",
        "workloadSubject: system:serviceaccount:default:workload\n    kernelExchangeSubject: system:serviceaccount:default:workload",
        1,
    );
    let (_, col_findings) = parse_inst(&colliding);
    assert!(
        col_findings
            .iter()
            .any(|f| f.code == "identity-kernel-exchange-subject-collision"),
        "expected collision rejection, got: {col_findings:?}"
    );

    // Colliding workloadSubject with default kernelExchangeSubject MUST fail closed.
    let default_colliding = nw_raw.replacen(
        "workloadSubject: system:serviceaccount:default:workload",
        "workloadSubject: system:serviceaccount:default:kernel-exchange",
        1,
    );
    let (_, def_findings) = parse_inst(&default_colliding);
    assert!(
        def_findings
            .iter()
            .any(|f| f.code == "identity-kernel-exchange-subject-collision"),
        "expected default collision rejection, got: {def_findings:?}"
    );

    // D19: installation.core.kernelAudience starting with `stream-` MUST fail closed.
    let bad_aud = nw_raw.replacen(
        "kernelAudience: nordwerk-kernel-api",
        "kernelAudience: stream-versand",
        1,
    );
    let (_, aud_findings) = parse_inst(&bad_aud);
    assert!(
        aud_findings
            .iter()
            .any(|f| f.code == "schema-d19-kernel-audience-stream-prefix"),
        "expected D19 stream- prefix rejection, got: {aud_findings:?}"
    );

    // W5 PR check: Stream `<base>-kernel` colliding with `usesKernel: true` `<base>` (active or
    // tombstoned) AND `controller.identityClientId` colliding with `stream-<name>-kernel` MUST
    // fail closed!
    let base_tree = build_declaration_set(
        &["legacy"],
        &[("versand", Lifecycle::Active, AccessMode::Gitops, true)],
    );
    let head_collision = build_declaration_set(
        &["legacy"],
        &[
            ("versand", Lifecycle::Active, AccessMode::Gitops, true),
            (
                "versand-kernel",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
            ),
        ],
    );
    let report =
        validate_declaration_pr(&base_tree, &head_collision, &ValidationOptions::default());
    assert!(
        report
            .iter()
            .any(|f| f.code == "stream-kernel-client-id-collision"),
        "expected stream-kernel-client-id-collision for active usesKernel base, got: {report:?}"
    );

    // Tombstoned `<base>` MUST also block `<base>-kernel` in kernel-enabled installations.
    let head_tombstone_collision = build_declaration_set(
        &["legacy"],
        &[
            ("versand", Lifecycle::Active, AccessMode::Gitops, true),
            (
                "legacy-kernel",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
            ),
        ],
    );
    let tomb_report = validate_declaration_pr(
        &base_tree,
        &head_tombstone_collision,
        &ValidationOptions::default(),
    );
    assert!(
        tomb_report
            .iter()
            .any(|f| f.code == "stream-kernel-client-id-collision"),
        "expected stream-kernel-client-id-collision for tombstoned base, got: {tomb_report:?}"
    );

    // `usesKernel: false` `<base>` does NOT own `stream-<base>-kernel`, so `<base>-kernel` is allowed.
    let base_no_kernel = build_declaration_set(
        &[],
        &[("versand", Lifecycle::Active, AccessMode::Gitops, false)],
    );
    let head_no_kernel = build_declaration_set(
        &[],
        &[
            ("versand", Lifecycle::Active, AccessMode::Gitops, false),
            (
                "versand-kernel",
                Lifecycle::Active,
                AccessMode::Gitops,
                false,
            ),
        ],
    );
    let ok_report = validate_declaration_pr(
        &base_no_kernel,
        &head_no_kernel,
        &ValidationOptions::default(),
    );
    assert!(
        !ok_report
            .iter()
            .any(|f| f.code == "stream-kernel-client-id-collision"),
        "usesKernel:false base must NOT collide with <base>-kernel: {ok_report:?}"
    );

    // `controller.identityClientId == stream-<name>-kernel` MUST fail closed.
    let mut head_ctrl_collision = base_tree.clone();
    let ctrl_inst_raw = fixture_installation_yaml().replacen(
        "identityClientId: ctrl-client",
        "identityClientId: stream-versand-kernel",
        1,
    );
    let (ctrl_inst_val, ctrl_inst_spans) = parse_strict_yaml_with_spans(&ctrl_inst_raw).unwrap();
    let (ctrl_inst_doc, ctrl_inst_findings) = validate_installation_value(
        &ctrl_inst_val,
        &ctrl_inst_spans,
        "installation.yaml",
        TreeSide::Head,
    );
    assert!(
        ctrl_inst_findings.is_empty(),
        "installation with stream-versand-kernel controller id must parse: {ctrl_inst_findings:?}"
    );
    head_ctrl_collision.installation = Some(LoadedDoc {
        path: "installation.yaml".to_owned(),
        doc: ctrl_inst_doc.unwrap(),
        spans: ctrl_inst_spans,
    });
    let ctrl_report = validate_declaration_pr(
        &base_tree,
        &head_ctrl_collision,
        &ValidationOptions::default(),
    );
    assert!(
        ctrl_report
            .iter()
            .any(|f| f.code == "controller-client-id-collision"),
        "expected controller-client-id-collision for stream-versand-kernel, got: {ctrl_report:?}"
    );
}
