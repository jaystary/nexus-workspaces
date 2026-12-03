//! Offline unit & check tests for Phase 3A: dedicated non-stream schedulers (`#150`, `WS-ENT-3`),
//! internal kernel model gateway `model-gateway-internal:9443`, and zero-egress sandboxed
//! push-broker isolation (`#151`, `WS-ENT-4`).
//!
//! Feature: WS-ENT-3, WS-ENT-4

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests unwrap fixture construction and assertions directly"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use workspace_controller::budget::{
    BudgetClusterOps, BudgetConfig, BudgetError, BudgetGatewayConfig, BudgetGitOps,
    BudgetQuiesceOps, BudgetReconciler, BudgetStatusCache, BudgetStreamInfo, GatewayBudgetMode,
    SuspendQuotaRecord, budget_internal_gateway_policy_name,
    build_internal_gateway_budget_policy_manifest,
};
use workspace_controller::check::{CheckStatus, run_check, run_render_scheduler_overlay};
use workspace_controller::cli::{CheckArgs, OutputFormat, RenderSchedulerOverlayArgs};
use workspace_controller::git::adapter::DeclarationTreeSnapshot;
use workspace_model::adapter::validate_adapter_yaml_value;
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::{
    TreeSide, validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::enterprise::{
    KERNEL_GENERATED_REPO_PATH, validate_enterprise_binding_value, validate_kernel_generated_value,
};
use workspace_model::scheduler::{
    InboundPolicyDenial, SchedulerDatabaseTarget, evaluate_inbound_caller_policy,
    evaluate_project_caller_policy, render_scheduler_layer2_overlay, scheduler_namespace,
    scheduler_spiffe_id, validate_scheduler_yaml_value,
};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;
use workspace_model::validate::{
    DeclarationSet, LoadedAdapterSlot, LoadedDoc, LoadedSchedulerSlot, StreamEntry,
    ValidationOptions, validate_declaration_pr,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("resolve repo root")
}

fn load_nordwerk_base() -> (serde_json::Value, serde_json::Value, serde_json::Value) {
    let dir = repo_root().join("fixtures/nordwerk");
    let inst_raw = std::fs::read_to_string(dir.join("installation.yaml")).unwrap();
    let tomb_raw = std::fs::read_to_string(dir.join("tombstones.yaml")).unwrap();
    let stream_raw = std::fs::read_to_string(dir.join("streams/lagerplanung.yaml")).unwrap();
    let (inst_val, _) = parse_strict_yaml_with_spans(&inst_raw).unwrap();
    let (tomb_val, _) = parse_strict_yaml_with_spans(&tomb_raw).unwrap();
    let (mut stream_val, _) = parse_strict_yaml_with_spans(&stream_raw).unwrap();
    stream_val["stream"]["reaches"] = json!([]);
    (inst_val, tomb_val, stream_val)
}

fn validate_set(
    inst_val: &serde_json::Value,
    tomb_val: &serde_json::Value,
    streams: &[(&str, serde_json::Value)],
    enterprise: Option<(&str, serde_json::Value)>,
    kernel_gen: Option<serde_json::Value>,
) -> (
    DeclarationSet,
    Vec<workspace_model::declarations::ValidationFinding>,
) {
    let mut findings = Vec::new();
    let inst_yaml = serde_json::to_string_pretty(inst_val).unwrap();
    let (iv, ispans) = parse_strict_yaml_with_spans(&inst_yaml).unwrap();
    let (inst_doc, inst_f) =
        validate_installation_value(&iv, &ispans, "installation.yaml", TreeSide::Head);
    findings.extend(inst_f);

    let tomb_yaml = serde_json::to_string_pretty(tomb_val).unwrap();
    let (tv, tspans) = parse_strict_yaml_with_spans(&tomb_yaml).unwrap();
    let (tomb_doc, tomb_f) =
        validate_tombstones_value(&tv, &tspans, "tombstones.yaml", TreeSide::Head);
    findings.extend(tomb_f);

    let mut set = DeclarationSet {
        has_installation_file: true,
        installation: inst_doc.map(|doc| LoadedDoc {
            path: "installation.yaml".to_owned(),
            doc,
            spans: ispans,
        }),
        has_tombstones_file: true,
        tombstones: tomb_doc.map(|doc| LoadedDoc {
            path: "tombstones.yaml".to_owned(),
            doc,
            spans: tspans,
        }),
        ..Default::default()
    };

    for (stem, sval) in streams {
        let sy = serde_json::to_string_pretty(sval).unwrap();
        let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
        let path = format!("streams/{stem}.yaml");
        let (sdoc, sf) = validate_stream_value(&sv, &sspans, &path, TreeSide::Head);
        findings.extend(sf);
        set.present_stream_stems.insert((*stem).to_owned());
        if let Some(doc) = sdoc {
            set.streams.push(StreamEntry {
                file_stem: (*stem).to_owned(),
                loaded: LoadedDoc {
                    path,
                    doc,
                    spans: sspans,
                },
            });
        }
    }

    if let Some((ent_path, eval)) = enterprise {
        let ey = serde_json::to_string_pretty(&eval).unwrap();
        let (ev, espans) = parse_strict_yaml_with_spans(&ey).unwrap();
        let stem = ent_path
            .strip_prefix("enterprise/")
            .and_then(|s| s.strip_suffix(".yaml"))
            .unwrap();
        let (edoc, ef) =
            validate_enterprise_binding_value(stem, &ev, &espans, ent_path, TreeSide::Head);
        findings.extend(ef);
        set.has_enterprise_entries = true;
        set.enterprise = edoc.map(|doc| LoadedDoc {
            path: ent_path.to_owned(),
            doc,
            spans: espans,
        });
    }

    if let Some(kval) = kernel_gen {
        let ky = serde_json::to_string_pretty(&kval).unwrap();
        let (kv, kspans) = parse_strict_yaml_with_spans(&ky).unwrap();
        let (kdoc, kf) = validate_kernel_generated_value(
            &kv,
            &kspans,
            KERNEL_GENERATED_REPO_PATH,
            TreeSide::Head,
        );
        findings.extend(kf);
        set.has_kernel_entries = true;
        set.kernel_generated = kdoc.map(|doc| LoadedDoc {
            path: KERNEL_GENERATED_REPO_PATH.to_owned(),
            doc,
            spans: kspans,
        });
    }

    (set, findings)
}

fn core_node_selector_disjoint_from_pools(inst: &serde_json::Value) -> serde_json::Value {
    let mut sel = serde_json::Map::new();
    for pool in ["shared", "controlPlane"] {
        if let Some(obj) = inst["installation"]["pools"][pool]["nodeSelector"].as_object()
            && let Some(k) = obj.keys().next()
        {
            sel.insert(k.clone(), json!("core-system"));
        }
    }
    serde_json::Value::Object(sel)
}

fn attach_scheduler_prereqs(inst: &mut serde_json::Value) {
    let reg = inst["installation"]["registry"]["url"]
        .as_str()
        .unwrap()
        .trim_end_matches('/')
        .to_owned();
    let reg_host = reg
        .trim_start_matches("https://")
        .trim_start_matches("oci://");
    let core_sel = core_node_selector_disjoint_from_pools(inst);
    inst["installation"]["core"]["adapters"] = json!({
        "adapterChart": format!("oci://{reg_host}/charts/adapter:0.1.0@sha256:{}", "a".repeat(64)),
        "spiffeHelperImage": format!("{reg_host}/spiffe-helper:0.12.3@sha256:{}", "b".repeat(64)),
        "podSecurityVersion": "v1.35",
        "declared": [
            {"name": "schema-pg-adapter", "port": 8443}
        ],
        "nodeSelector": core_sel
    });
    inst["installation"]["core"]["schedulerRuntime"] = json!({
        "schedulerChart": format!("oci://{reg_host}/charts/scheduler:0.1.0@sha256:{}", "c".repeat(64)),
        "spiffeHelperImage": format!("{reg_host}/spiffe-helper:0.12.3@sha256:{}", "b".repeat(64)),
        "podSecurityVersion": "v1.35",
        "nodeSelector": core_sel
    });
}

fn sample_adapter_yaml(inst: &serde_json::Value, name: &str, port: u16) -> serde_json::Value {
    let reg = inst["installation"]["registry"]["url"]
        .as_str()
        .unwrap()
        .trim_end_matches('/');
    let reg_host = reg
        .trim_start_matches("https://")
        .trim_start_matches("oci://");
    json!({
        "schema": "workspaces/v1",
        "adapter": {
            "name": name,
            "lifecycle": "disabled",
            "kind": "reference-pg",
            "image": format!("{reg_host}/reference-adapter:1.0.0@sha256:{}", "d".repeat(64)),
            "port": port,
            "replicas": 2,
            "resources": {
                "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
                "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"}
            },
            "schema": "state_schema",
            "databaseImage": format!("{reg_host}/postgres:17.11@sha256:{}", "e".repeat(64)),
            "databaseTarget": {
                "service": format!("adapter-{name}/postgres"),
                "port": 5432
            },
            "databaseSecret": {"name": "adapter-db", "key": "dsn", "passwordKey": "password"},
            "databaseTlsSecret": {"name": "adapter-db-tls"},
            "databaseCaConfigMap": {"name": "adapter-db-ca", "key": "ca.pem"}
        }
    })
}

fn sample_scheduler_yaml(inst: &serde_json::Value, name: &str) -> serde_json::Value {
    let reg = inst["installation"]["registry"]["url"]
        .as_str()
        .unwrap()
        .trim_end_matches('/');
    let reg_host = reg
        .trim_start_matches("https://")
        .trim_start_matches("oci://");
    json!({
        "schema": "workspaces/v1",
        "scheduler": {
            "name": name,
            "image": format!("{reg_host}/scheduler-runner:1.0.0@sha256:{}", "f".repeat(64)),
            "replicas": 1,
            "runAsUser": 65532,
            "intervalSeconds": 60,
            "resources": {
                "requests": {"cpu": "25m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                "limits": {"cpu": "200m", "memory": "128Mi", "ephemeralStorage": "64Mi"}
            }
        }
    })
}

fn attach_scheduler_slot(head: &mut DeclarationSet, inst: &serde_json::Value, name: &str) {
    let sval = sample_scheduler_yaml(inst, name);
    let sy = serde_json::to_string_pretty(&sval).unwrap();
    let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
    let path = format!("schedulers/{name}/scheduler.yaml");
    let (sdoc, sf) = validate_scheduler_yaml_value(name, &sv, &sspans, &path, TreeSide::Head);
    assert!(sf.is_empty(), "unexpected scheduler parse findings: {sf:?}");
    head.has_schedulers_entries = true;
    head.present_scheduler_dirs.insert(name.to_owned());
    head.schedulers.insert(
        name.to_owned(),
        LoadedSchedulerSlot {
            has_scheduler_yaml: true,
            scheduler_yaml: sdoc.map(|doc| LoadedDoc {
                path,
                doc,
                spans: sspans,
            }),
        },
    );
}

#[test]
fn scheduler_passes_w2_check_renders_layer2_overlay_and_enforces_inbound_policy() {
    let (mut inst, tomb, stream) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst);
    let adapter_val = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);
    inst["installation"]["core"]["schedulers"] = json!([
        {
            "name": "schedule-ticker",
            "lifecycle": "active",
            "bindings": ["leistungsanfrage-bestand"],
            "startCapabilities": ["fristen-pruefen"],
            "adapters": [
                {"name": "schema-pg-adapter", "port": 8443}
            ]
        },
        {
            "name": "dormant-ticker",
            "lifecycle": "disabled",
            "bindings": ["dormant-binding"],
            "startCapabilities": ["fristen-pruefen"],
            "adapters": [
                {"name": "schema-pg-adapter", "port": 8443}
            ]
        }
    ]);

    let enterprise = json!({
        "schema": "enterprise/v1",
        "enterprise": {
            "capabilities": {
                "fristen-pruefen": {"stream": "lagerplanung"}
            },
            "roles": {
                "pruefer": {"stream": "lagerplanung"}
            },
            "accounts": [],
            "adapters": {}
        }
    });

    let (mut head, parse_findings) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    let ay = serde_json::to_string_pretty(&adapter_val).unwrap();
    let (av, aspans) = parse_strict_yaml_with_spans(&ay).unwrap();
    let (adoc, af) = validate_adapter_yaml_value(
        "schema-pg-adapter",
        &av,
        &aspans,
        "adapters/schema-pg-adapter/adapter.yaml",
        TreeSide::Head,
    );
    assert!(af.is_empty(), "unexpected adapter parse findings: {af:?}");
    head.adapters.insert(
        "schema-pg-adapter".to_owned(),
        LoadedAdapterSlot {
            has_adapter_yaml: true,
            adapter_yaml: adoc.map(|doc| LoadedDoc {
                path: "adapters/schema-pg-adapter/adapter.yaml".to_owned(),
                doc,
                spans: aspans,
            }),
            has_binding_json: false,
            binding_json: None,
            has_keys_json: false,
            keys_json: None,
        },
    );
    attach_scheduler_slot(&mut head, &inst, "schedule-ticker");
    attach_scheduler_slot(&mut head, &inst, "dormant-ticker");
    assert!(
        parse_findings.is_empty(),
        "expected zero parse findings, got {parse_findings:?}"
    );
    let pr_findings = validate_declaration_pr(
        &DeclarationSet::default(),
        &head,
        &ValidationOptions::default(),
    );
    assert!(
        pr_findings.is_empty(),
        "expected zero PR validation findings, got {pr_findings:?}"
    );

    // Removing an active scheduler directly without transitioning to `disabled` first MUST fail closed!
    let mut removed_inst = inst.clone();
    removed_inst["installation"]["core"]["schedulers"] = json!([
        {
            "name": "dormant-ticker",
            "lifecycle": "disabled",
            "bindings": ["dormant-binding"],
            "startCapabilities": ["fristen-pruefen"],
            "adapters": [{"name": "schema-pg-adapter", "port": 8443}]
        }
    ]);
    let (mut head_removed, _) = validate_set(
        &removed_inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    attach_scheduler_slot(&mut head_removed, &removed_inst, "dormant-ticker");
    let remove_active_f =
        validate_declaration_pr(&head, &head_removed, &ValidationOptions::default());
    assert!(
        remove_active_f
            .iter()
            .any(|f| f.code == "active-scheduler-removal-requires-disabled"),
        "expected active-scheduler-removal-requires-disabled, got {remove_active_f:?}"
    );
    // Removing a `disabled` scheduler (dormant-ticker) while keeping `schedule-ticker` MUST pass!
    let mut keep_active_only = inst.clone();
    keep_active_only["installation"]["core"]["schedulers"] = json!([
        {
            "name": "schedule-ticker",
            "lifecycle": "active",
            "bindings": ["leistungsanfrage-bestand"],
            "startCapabilities": ["fristen-pruefen"],
            "adapters": [{"name": "schema-pg-adapter", "port": 8443}]
        }
    ]);
    let (mut head_keep_active, _) = validate_set(
        &keep_active_only,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    attach_scheduler_slot(&mut head_keep_active, &keep_active_only, "schedule-ticker");
    let remove_disabled_f =
        validate_declaration_pr(&head, &head_keep_active, &ValidationOptions::default());
    assert!(
        !remove_disabled_f
            .iter()
            .any(|f| f.code == "active-scheduler-removal-requires-disabled"),
        "removing disabled scheduler should not trigger active removal guard: {remove_disabled_f:?}"
    );

    let core = head
        .installation
        .as_ref()
        .unwrap()
        .doc
        .installation
        .core
        .as_ref()
        .unwrap();
    let td = &core.trust_domain;
    assert_eq!(
        scheduler_namespace("schedule-ticker"),
        "scheduler-schedule-ticker"
    );
    let ticker_spiffe = scheduler_spiffe_id(td, "schedule-ticker");
    assert_eq!(
        ticker_spiffe,
        format!("spiffe://{td}/scheduler/schedule-ticker")
    );

    // Layer-2 overlay emits BOTH installationCalls (`inbound`) and installationAuthority.start[]
    // for active schedulers, and omits disabled schedulers.
    let overlay = render_scheduler_layer2_overlay(core);
    assert_eq!(overlay.installation_calls.len(), 1);
    assert_eq!(overlay.installation_calls[0].subject, ticker_spiffe);
    assert_eq!(overlay.installation_calls[0].call, "inbound");
    assert_eq!(overlay.installation_calls[0].capability, "");
    assert_eq!(
        overlay.installation_calls[0].object_type,
        "leistungsanfrage-bestand"
    );

    assert_eq!(overlay.installation_authority.start.len(), 1);
    assert_eq!(
        overlay.installation_authority.start[0].subject,
        ticker_spiffe
    );
    assert_eq!(
        overlay.installation_authority.start[0].capability,
        "fristen-pruefen"
    );
    // Exact nexus_v2 kernel/deploy/values.schema.json parity: ONLY `subject`, `capability`
    // (optional `role`), strictly NO `kind` key (`additionalProperties: false`).
    let overlay_json = serde_json::to_value(&overlay).unwrap();
    let row_obj = overlay_json["installationAuthority"]["start"][0]
        .as_object()
        .unwrap();
    let row_keys: BTreeSet<&str> = row_obj.keys().map(String::as_str).collect();
    assert_eq!(
        row_keys,
        BTreeSet::from(["capability", "subject"]),
        "installationAuthority.start[] must strictly match nexus_v2 schema without `kind`"
    );

    // Offline CLI `render-scheduler-overlay` emits exact active overlay and revokes on disable.
    let tmp_dir = std::env::temp_dir().join(format!("ws-p3-sched-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(tmp_dir.join("streams")).unwrap();
    std::fs::create_dir_all(tmp_dir.join("enterprise")).unwrap();
    std::fs::create_dir_all(tmp_dir.join("adapters/schema-pg-adapter")).unwrap();
    std::fs::create_dir_all(tmp_dir.join("schedulers/schedule-ticker")).unwrap();
    std::fs::create_dir_all(tmp_dir.join("schedulers/dormant-ticker")).unwrap();
    std::fs::write(
        tmp_dir.join("installation.yaml"),
        serde_json::to_string_pretty(&inst).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("tombstones.yaml"),
        serde_json::to_string_pretty(&tomb).unwrap(),
    )
    .unwrap();
    // include both an active Stream AND a `draining` Stream so `render-scheduler-overlay`
    // proves current-state snapshot validation never rejects existing `draining`/`detached` Streams!
    let mut draining_stream = stream.clone();
    draining_stream["stream"]["name"] = json!("altbestand");
    draining_stream["stream"]["lifecycle"] = json!("draining");
    draining_stream["stream"]["offers"] = json!([]);
    draining_stream["stream"]["reaches"] = json!([]);
    std::fs::write(
        tmp_dir.join("streams/lagerplanung.yaml"),
        serde_json::to_string_pretty(&stream).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("streams/altbestand.yaml"),
        serde_json::to_string_pretty(&draining_stream).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("enterprise/nordwerk.yaml"),
        serde_json::to_string_pretty(&enterprise).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("adapters/schema-pg-adapter/adapter.yaml"),
        serde_json::to_string_pretty(&adapter_val).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("schedulers/schedule-ticker/scheduler.yaml"),
        serde_json::to_string_pretty(&sample_scheduler_yaml(&inst, "schedule-ticker")).unwrap(),
    )
    .unwrap();
    std::fs::write(
        tmp_dir.join("schedulers/dormant-ticker/scheduler.yaml"),
        serde_json::to_string_pretty(&sample_scheduler_yaml(&inst, "dormant-ticker")).unwrap(),
    )
    .unwrap();
    // Offline `workspace-controller check` admits `schedulers/<name>/scheduler.yaml` cleanly!
    let check_rep = run_check(&CheckArgs {
        base: tmp_dir.clone(),
        head: tmp_dir.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })
    .unwrap();
    assert_eq!(
        check_rep.status,
        CheckStatus::Ok,
        "expected check to admit schedulers/, got {:?}",
        check_rep.findings
    );
    // Also verify DeclarationTreeSnapshot::with_scheduler_files helper constructs valid snapshot!
    let snap = DeclarationTreeSnapshot::from_files(
        Some(serde_json::to_string_pretty(&inst).unwrap()),
        Some(serde_json::to_string_pretty(&tomb).unwrap()),
        [(
            "lagerplanung.yaml".to_owned(),
            serde_json::to_string_pretty(&stream).unwrap(),
        )],
    )
    .with_scheduler_files(
        "schedule-ticker",
        [(
            "scheduler.yaml".to_owned(),
            serde_json::to_string_pretty(&sample_scheduler_yaml(&inst, "schedule-ticker")).unwrap(),
        )],
    );
    assert_eq!(snap.schedulers_entries.len(), 1);

    let cli_overlay = run_render_scheduler_overlay(&RenderSchedulerOverlayArgs {
        head: tmp_dir.clone(),
    })
    .unwrap()
    .expect("valid declaration tree with draining Stream renders scheduler overlay");
    assert_eq!(cli_overlay, overlay);

    // Transition schedule-ticker -> disabled revokes Layer-2 grants cleanly.
    let mut disabled_inst = inst.clone();
    disabled_inst["installation"]["core"]["schedulers"][0]["lifecycle"] = json!("disabled");
    std::fs::write(
        tmp_dir.join("installation.yaml"),
        serde_json::to_string_pretty(&disabled_inst).unwrap(),
    )
    .unwrap();
    let revoked = run_render_scheduler_overlay(&RenderSchedulerOverlayArgs {
        head: tmp_dir.clone(),
    })
    .unwrap()
    .expect("disabled scheduler renders empty overlay");
    assert!(revoked.installation_calls.is_empty());
    assert!(revoked.installation_authority.start.is_empty());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // POST /v1/inbound policy check: active schedule-ticker passes; Stream pod fails closed with
    // `403 stream-denied`; disabled/foreign/undeclared callers fail closed with `403 forbidden`.
    assert_eq!(
        evaluate_inbound_caller_policy(
            core,
            &ticker_spiffe,
            "leistungsanfrage-bestand",
            "fristen-pruefen"
        ),
        Ok(())
    );
    let stream_caller = format!("spiffe://{td}/stream/lagerplanung");
    let stream_err = evaluate_inbound_caller_policy(
        core,
        &stream_caller,
        "leistungsanfrage-bestand",
        "fristen-pruefen",
    )
    .unwrap_err();
    assert_eq!(stream_err, InboundPolicyDenial::StreamDenied);
    assert_eq!(stream_err.http_status(), 403);
    assert_eq!(stream_err.code(), "stream-denied");

    assert_eq!(
        evaluate_inbound_caller_policy(
            core,
            &scheduler_spiffe_id(td, "dormant-ticker"),
            "dormant-binding",
            "fristen-pruefen"
        ),
        Err(InboundPolicyDenial::Forbidden)
    );
    assert_eq!(
        evaluate_inbound_caller_policy(core, &ticker_spiffe, "other-binding", "fristen-pruefen"),
        Err(InboundPolicyDenial::Forbidden)
    );
    assert_eq!(
        evaluate_inbound_caller_policy(
            core,
            "spiffe://foreign.example.net/scheduler/schedule-ticker",
            "leistungsanfrage-bestand",
            "fristen-pruefen"
        ),
        Err(InboundPolicyDenial::Forbidden)
    );
}

#[test]
fn declarations_calls_and_authority_still_reject_scheduler_spiffe_ids() {
    let (inst, tomb, stream) = load_nordwerk_base();
    let td = inst["installation"]["core"]["trustDomain"]
        .as_str()
        .unwrap();
    let ticker_spiffe = format!("spiffe://{td}/scheduler/schedule-ticker");

    let enterprise = json!({
        "schema": "enterprise/v1",
        "enterprise": {
            "capabilities": {"fristen-pruefen": {"stream": "lagerplanung"}},
            "roles": {},
            "accounts": [],
            "adapters": {}
        }
    });

    // 1. declarations.calls with spiffe:// scheduler subject MUST fail closed.
    let kgen_calls_spiffe = json!({
        "declarations": {
            "authority": {
                "capabilities": ["fristen-pruefen"],
                "rows": [],
                "limits": [],
                "accounts": [],
                "groups": [],
                "exceptions": [],
                "longest_term": 365,
                "units": []
            },
            "calls": [
                {
                    "subject": ticker_spiffe,
                    "call": "inbound",
                    "capability": "",
                    "object_type": "leistungsanfrage-bestand"
                }
            ]
        }
    });
    let (_set, findings) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        Some(kgen_calls_spiffe),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == "kernel-call-spiffe-subject-forbidden"),
        "expected kernel-call-spiffe-subject-forbidden, got {findings:?}"
    );

    // 2. declarations.authority.rows with spiffe:// scheduler subject MUST fail closed.
    let kgen_auth_spiffe = json!({
        "declarations": {
            "authority": {
                "capabilities": ["fristen-pruefen"],
                "rows": [
                    {
                        "subject": format!("spiffe://{td}/scheduler/schedule-ticker"),
                        "capability": "fristen-pruefen",
                        "kind": "start"
                    }
                ],
                "limits": [],
                "accounts": [],
                "groups": [],
                "exceptions": [],
                "longest_term": 365,
                "units": []
            },
            "calls": []
        }
    });
    let (head_auth, parse_f) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream)],
        Some(("enterprise/nordwerk.yaml", enterprise)),
        Some(kgen_auth_spiffe),
    );
    let mut all_f = parse_f;
    all_f.extend(validate_declaration_pr(
        &DeclarationSet::default(),
        &head_auth,
        &ValidationOptions::default(),
    ));
    assert!(
        all_f
            .iter()
            .any(|f| { f.code.contains("spiffe") || f.code == "authority-row-invalid-subject" }),
        "expected authority spiffe refusal, got {all_f:?}"
    );
}

#[test]
fn scheduler_cross_file_validation_refuses_unknown_adapter_port_capability_and_prefix() {
    let (mut inst, tomb, stream) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst);
    inst["installation"]["core"]["schedulers"] = json!([
        {
            "name": "schedule-ticker",
            "bindings": ["leistungsanfrage-bestand"],
            "startCapabilities": ["undeclared-cap"],
            "adapters": [
                {"name": "missing-adapter", "port": 8443},
                {"name": "schema-pg-adapter", "port": 9443}
            ]
        }
    ]);
    let enterprise = json!({
        "schema": "enterprise/v1",
        "enterprise": {
            "capabilities": {"fristen-pruefen": {"stream": "lagerplanung"}},
            "roles": {},
            "accounts": [],
            "adapters": {}
        }
    });

    let (head, parse_f) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    assert!(parse_f.is_empty(), "unexpected parse findings: {parse_f:?}");
    let findings = validate_declaration_pr(
        &DeclarationSet::default(),
        &head,
        &ValidationOptions::default(),
    );
    let codes: Vec<&str> = findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"scheduler-unknown-adapter"), "{codes:?}");
    assert!(
        codes.contains(&"scheduler-adapter-port-mismatch"),
        "{codes:?}"
    );
    assert!(codes.contains(&"scheduler-unknown-capability"), "{codes:?}");

    // M2: Omitting installation.core.adapters completely MUST STILL fail closed on scheduler adapters[]!
    let mut no_adapters_inst = inst.clone();
    no_adapters_inst["installation"]["core"]
        .as_object_mut()
        .unwrap()
        .remove("adapters");
    no_adapters_inst["installation"]["core"]["schedulers"][0]["startCapabilities"] =
        json!(["fristen-pruefen"]);
    let (na_head, na_pf) = validate_set(
        &no_adapters_inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    assert!(na_pf.is_empty(), "{na_pf:?}");
    let na_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &na_head,
        &ValidationOptions::default(),
    );
    assert!(
        na_f.iter().any(|f| f.code == "scheduler-unknown-adapter"),
        "omitted core.adapters must fail closed on scheduler adapters[], got {na_f:?}"
    );

    // EKS parity: superset/equal nodeSelector against pools.shared MUST fail, while
    // EKS `{"eks.amazonaws.com/nodegroup": "system-ondemand"}` (zero `<labelPrefix>/pool` label,
    // enforced disjoint at runtime via required nodeAffinity DoesNotExist/NotIn) is admitted!
    let mut bad_sel_inst = inst.clone();
    let mut overlap_sel = inst["installation"]["pools"]["shared"]["nodeSelector"]
        .as_object()
        .unwrap()
        .clone();
    overlap_sel.insert("extra".to_owned(), json!("v"));
    bad_sel_inst["installation"]["core"]["schedulerRuntime"]["nodeSelector"] =
        serde_json::Value::Object(overlap_sel);
    bad_sel_inst["installation"]["core"]["schedulers"][0]["startCapabilities"] =
        json!(["fristen-pruefen"]);
    bad_sel_inst["installation"]["core"]["schedulers"][0]["adapters"] =
        json!([{"name": "schema-pg-adapter", "port": 8443}]);
    let (bs_head, bs_pf) = validate_set(
        &bad_sel_inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    assert!(bs_pf.is_empty(), "{bs_pf:?}");
    let bs_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &bs_head,
        &ValidationOptions::default(),
    );
    assert!(
        bs_f.iter()
            .any(|f| f.code == "scheduler-node-selector-not-disjoint"),
        "superset of pools.shared.nodeSelector must fail disjointness check, got {bs_f:?}"
    );

    let mut eks_sel_inst = bad_sel_inst;
    eks_sel_inst["installation"]["core"]["schedulerRuntime"]["nodeSelector"] =
        json!({"eks.amazonaws.com/nodegroup": "system-ondemand"});
    let (eks_head, eks_pf) = validate_set(
        &eks_sel_inst,
        &tomb,
        &[("lagerplanung", stream)],
        Some(("enterprise/nordwerk.yaml", enterprise)),
        None,
    );
    assert!(eks_pf.is_empty(), "{eks_pf:?}");
    let eks_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &eks_head,
        &ValidationOptions::default(),
    );
    assert!(
        !eks_f
            .iter()
            .any(|f| f.code == "scheduler-node-selector-not-disjoint"),
        "EKS system-ondemand nodeSelector must be admitted cleanly, got {eks_f:?}"
    );

    // Reserved scheduler-* namespace & /scheduler/* SPIFFE prefix on kernelSpiffeId fail closed.
    let (mut inst2, tomb2, stream2) = load_nordwerk_base();
    let td = inst2["installation"]["core"]["trustDomain"]
        .as_str()
        .unwrap()
        .to_owned();
    inst2["installation"]["controller"]["namespace"] = json!("scheduler-ctrl");
    inst2["installation"]["core"]["kernelSpiffeId"] =
        json!(format!("spiffe://{td}/scheduler/impersonator"));
    let (head2, parse_f2) = validate_set(&inst2, &tomb2, &[("lagerplanung", stream2)], None, None);
    assert!(parse_f2.is_empty(), "{parse_f2:?}");
    let f2 = validate_declaration_pr(
        &DeclarationSet::default(),
        &head2,
        &ValidationOptions::default(),
    );
    let codes2: Vec<&str> = f2.iter().map(|f| f.code.as_str()).collect();
    assert!(
        codes2.contains(&"reserved-scheduler-namespace-collision"),
        "{codes2:?}"
    );
    assert!(
        codes2.contains(&"spiffe-scheduler-prefix-forbidden"),
        "{codes2:?}"
    );
}

#[test]
fn internal_gateway_config_and_budget_policy_enforcement_for_kernel_attributed_calls() {
    let (mut inst, tomb, stream) = load_nordwerk_base();
    inst["installation"]["core"]["gateway"]["internalGatewayName"] =
        json!("model-gateway-internal");
    inst["installation"]["core"]["gateway"]["internalPort"] = json!(9443);
    inst["installation"]["core"]["gateway"]["internalMaxRequestBytes"] = json!(8_388_608);
    inst["installation"]["core"]["gateway"]["internalAccessLogCollector"] =
        json!("http://otel-collector.obs-sys.svc.cluster.local:4321/v1/logs");

    let (head, parse_f) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        None,
        None,
    );
    assert!(parse_f.is_empty(), "{parse_f:?}");
    let pr_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &head,
        &ValidationOptions::default(),
    );
    assert!(pr_f.is_empty(), "{pr_f:?}");

    // Reject buffer > 8 MiB and gatewayName collision.
    let mut bad_buf = inst.clone();
    bad_buf["installation"]["core"]["gateway"]["internalMaxRequestBytes"] = json!(8_388_609);
    let (_, bad_buf_f) = validate_set(
        &bad_buf,
        &tomb,
        &[("lagerplanung", stream.clone())],
        None,
        None,
    );
    assert!(
        bad_buf_f.iter().any(|f| f.code == "schema-out-of-range"),
        "{bad_buf_f:?}"
    );

    let mut bad_coll = inst.clone();
    let ext_gw = bad_coll["installation"]["core"]["gateway"]["gatewayName"].clone();
    bad_coll["installation"]["core"]["gateway"]["internalGatewayName"] = ext_gw;
    let (bad_head, _) = validate_set(&bad_coll, &tomb, &[("lagerplanung", stream)], None, None);
    let coll_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &bad_head,
        &ValidationOptions::default(),
    );
    assert!(
        coll_f
            .iter()
            .any(|f| f.code == "internal-gateway-name-collision"),
        "{coll_f:?}"
    );

    // BudgetConfig wires WORKSPACE_CONTROLLER_BUDGET_INTERNAL_GATEWAY_NAME + kernel SPIFFE ID.
    let mut env = BTreeMap::new();
    env.insert("WORKSPACE_CONTROLLER_BUDGETS_REQUIRED", "true");
    env.insert("WORKSPACE_CONTROLLER_INSTALLATION_NAME", "nordwerk-eu");
    env.insert("WORKSPACE_CONTROLLER_FACTORY_NAME", "nordwerk");
    env.insert("WORKSPACE_CONTROLLER_LABEL_PREFIX", "ws.nordwerk.example");
    env.insert("WORKSPACE_CONTROLLER_BOARD_REPO", "nordwerk/board");
    env.insert("WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE", "core-gateway");
    env.insert(
        "WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN",
        "nordwerk.example.org",
    );
    env.insert(
        "WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY",
        "50000000",
    );
    env.insert(
        "WORKSPACE_CONTROLLER_BUDGET_INTERNAL_GATEWAY_NAME",
        "model-gateway-internal",
    );
    env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID",
        "spiffe://nordwerk.example.org/core/nexus-kernel",
    );

    let ctrl_cfg = ControllerConfig::from_yaml_and_env(None, |k| match k {
        "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
        "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET" => Some("unit-hmac-secret".to_owned()),
        _ => None,
    })
    .unwrap();
    let parsed = BudgetConfig::from_controller_config_and_env(&ctrl_cfg, |k| {
        env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap()
    .expect("budget config enabled");
    let gw = parsed.gateway.as_ref().expect("gateway config present");
    assert_eq!(
        gw.internal_kernel_spiffe_id.as_deref(),
        Some("spiffe://nordwerk.example.org/core/nexus-kernel")
    );

    // Verify 429 suspension policy and ProjectedTokenCap policy on internal kernel-attributed route.
    let alpha = StreamName::parse("lagerplanung").unwrap();
    assert_eq!(
        budget_internal_gateway_policy_name(&alpha),
        "workspace-budget-internal-lagerplanung"
    );
    let pol_429 = build_internal_gateway_budget_policy_manifest(
        &alpha,
        "nordwerk-eu",
        "ws.nordwerk.example",
        gw,
        "spiffe://nordwerk.example.org/core/nexus-kernel",
        true,
        GatewayBudgetMode::Suspended429,
    );
    assert_eq!(
        pol_429["metadata"]["name"],
        "workspace-budget-internal-lagerplanung"
    );
    assert_eq!(
        pol_429["spec"]["targetRefs"][0]["name"],
        "workspace-internal-lagerplanung-models"
    );
    assert_eq!(pol_429["spec"]["traffic"]["directResponse"]["status"], 429);
    assert!(
        pol_429["spec"]["traffic"]["directResponse"]["body"]
            .as_str()
            .unwrap()
            .contains("epic_budget_exceeded")
    );
    assert_eq!(
        pol_429["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"][0],
        "has(source.spiffeId) && source.spiffeId == 'spiffe://nordwerk.example.org/core/nexus-kernel'"
    );

    let pol_cap = build_internal_gateway_budget_policy_manifest(
        &alpha,
        "nordwerk-eu",
        "ws.nordwerk.example",
        &BudgetGatewayConfig {
            gateway_namespace: DnsLabel::parse("core-gateway", "gw").unwrap(),
            trust_domain: "nordwerk.example.org".to_owned(),
            rls_service_name: "ratelimit".to_owned(),
            rls_service_port: 8081,
            rls_domain: "workspace-models".to_owned(),
            installation_tokens_per_day: 50_000_000,
            internal_kernel_spiffe_id: Some(
                "spiffe://nordwerk.example.org/core/nexus-kernel".to_owned(),
            ),
        },
        "spiffe://nordwerk.example.org/core/nexus-kernel",
        false,
        GatewayBudgetMode::ProjectedTokenCap(25_000),
    );
    // When hosted_models_allowed == false, only self-hosted-models is targeted (never collides with 403 hosted-deny).
    assert_eq!(pol_cap["spec"]["targetRefs"].as_array().unwrap().len(), 1);
    assert_eq!(
        pol_cap["spec"]["targetRefs"][0]["sectionName"],
        "self-hosted-models"
    );
    assert_eq!(
        pol_cap["spec"]["traffic"]["rateLimit"]["global"]["failureMode"],
        "FailClosed"
    );
    assert_eq!(
        pol_cap["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][0]["limitOverride"],
        "{\"unit\":\"day\",\"requestsPerUnit\":25000}"
    );
    // Internal ProjectedTokenCap preserves ALL FOUR x-agw-verified-* response echo
    // headers reading gateway-owned `metadata['agw_verified_*']` (surviving backend header strip!).
    let echo_map: BTreeMap<&str, &str> =
        pol_cap["spec"]["traffic"]["transformation"]["response"]["set"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h["name"].as_str().unwrap(), h["value"].as_str().unwrap()))
            .collect();
    assert_eq!(echo_map.len(), 4);
    assert_eq!(
        echo_map.get("x-agw-verified-epic"),
        Some(&"'agw_verified_epic' in metadata ? metadata['agw_verified_epic'] : ''")
    );
    assert_eq!(
        echo_map.get("x-agw-verified-task"),
        Some(&"'agw_verified_task' in metadata ? metadata['agw_verified_task'] : ''")
    );
    assert_eq!(
        echo_map.get("x-agw-verified-data-class"),
        Some(&"'agw_verified_data_class' in metadata ? metadata['agw_verified_data_class'] : ''")
    );

    // Cross-stream internal policy name collision guard is active when internalGatewayName
    // is configured, and does NOT fire when internalGatewayName is omitted.
    let (_, _, base_stream) = load_nordwerk_base();
    let mut s1 = base_stream.clone();
    s1["stream"]["name"] = json!("internal-stream-foo");
    let mut s2 = base_stream;
    s2["stream"]["name"] = json!("foo-hosted-deny");
    let (coll_set, coll_pf) = validate_set(
        &inst,
        &tomb,
        &[
            ("internal-stream-foo", s1.clone()),
            ("foo-hosted-deny", s2.clone()),
        ],
        None,
        None,
    );
    assert!(coll_pf.is_empty(), "{coll_pf:?}");
    let cf = validate_declaration_pr(
        &DeclarationSet::default(),
        &coll_set,
        &ValidationOptions::default(),
    );
    assert!(
        cf.iter().any(|f| f.code == "stream-object-name-collision"),
        "expected internal policy name collision guard when internalGatewayName set, got {cf:?}"
    );
    let mut inst_no_int = inst.clone();
    inst_no_int["installation"]["core"]["gateway"]
        .as_object_mut()
        .unwrap()
        .remove("internalGatewayName");
    let (no_int_set, _) = validate_set(
        &inst_no_int,
        &tomb,
        &[("internal-stream-foo", s1), ("foo-hosted-deny", s2)],
        None,
        None,
    );
    let no_int_cf = validate_declaration_pr(
        &DeclarationSet::default(),
        &no_int_set,
        &ValidationOptions::default(),
    );
    assert!(
        !no_int_cf
            .iter()
            .any(|f| f.code == "stream-object-name-collision"),
        "internal-stream-* collision check must be gated on internalGatewayName: {no_int_cf:?}"
    );
}

#[derive(Default)]
struct Phase3FakeClusterState {
    streams: Vec<BudgetStreamInfo>,
    spend_json: Option<String>,
    quotas: BTreeMap<StreamName, SuspendQuotaRecord>,
    ext_policies: BTreeMap<StreamName, GatewayBudgetMode>,
    int_policies: BTreeMap<StreamName, GatewayBudgetMode>,
    fail_delete_gateway: bool,
    fail_apply_internal_gateway: bool,
    fail_apply_suspend_quota: bool,
    pods_deleted_calls: Vec<StreamName>,
}

#[derive(Clone, Default)]
struct Phase3FakeCluster(Arc<Mutex<Phase3FakeClusterState>>);

impl BudgetClusterOps for Phase3FakeCluster {
    async fn list_streams(&self) -> Result<Vec<BudgetStreamInfo>, BudgetError> {
        Ok(self.0.lock().unwrap().streams.clone())
    }
    async fn read_spend_config_map(
        &self,
        _ns: &str,
        _name: &str,
    ) -> Result<Option<String>, BudgetError> {
        Ok(self.0.lock().unwrap().spend_json.clone())
    }
    async fn get_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> Result<Option<SuspendQuotaRecord>, BudgetError> {
        Ok(self.0.lock().unwrap().quotas.get(stream).cloned())
    }
    async fn apply_suspend_quota(
        &self,
        stream: &StreamName,
        record: &SuspendQuotaRecord,
    ) -> Result<(), BudgetError> {
        let mut st = self.0.lock().unwrap();
        if st.fail_apply_suspend_quota {
            return Err(BudgetError::ClusterFailed {
                operation: "apply_suspend_quota",
                detail: "simulated suspend quota write failure".to_owned(),
            });
        }
        st.quotas.insert(stream.clone(), record.clone());
        Ok(())
    }
    async fn delete_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        Ok(self.0.lock().unwrap().quotas.remove(stream).is_some())
    }
    async fn delete_synced_workload_pods(
        &self,
        stream: &StreamName,
        _grace: i64,
    ) -> Result<usize, BudgetError> {
        self.0
            .lock()
            .unwrap()
            .pods_deleted_calls
            .push(stream.clone());
        Ok(1)
    }
    async fn apply_gateway_budget_policy(
        &self,
        stream: &StreamName,
        _hosted: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        self.0
            .lock()
            .unwrap()
            .ext_policies
            .insert(stream.clone(), mode);
        Ok(())
    }
    async fn delete_gateway_budget_policy(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        let mut st = self.0.lock().unwrap();
        if st.fail_delete_gateway {
            return Err(BudgetError::ClusterFailed {
                operation: "delete_gateway_budget_policy",
                detail: "simulated api failure".to_owned(),
            });
        }
        Ok(st.ext_policies.remove(stream).is_some())
    }
    async fn apply_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
        _hosted: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        let mut st = self.0.lock().unwrap();
        if st.fail_apply_internal_gateway {
            return Err(BudgetError::ClusterFailed {
                operation: "apply_internal_gateway_budget_policy",
                detail: "simulated internal gateway apply failure".to_owned(),
            });
        }
        st.int_policies.insert(stream.clone(), mode);
        Ok(())
    }
    async fn delete_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
    ) -> Result<bool, BudgetError> {
        let mut st = self.0.lock().unwrap();
        if st.fail_delete_gateway {
            return Err(BudgetError::ClusterFailed {
                operation: "delete_internal_gateway_budget_policy",
                detail: "simulated api failure".to_owned(),
            });
        }
        Ok(st.int_policies.remove(stream).is_some())
    }
}

#[derive(Clone)]
struct Phase3FakeGit(Arc<Mutex<Option<String>>>);

impl BudgetGitOps for Phase3FakeGit {
    async fn fetch_budgets_yaml(&self, _branch: &str) -> Result<Option<String>, BudgetError> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn list_epic_comment_bodies(
        &self,
        _repo: &str,
        _item: u64,
    ) -> Result<Vec<String>, BudgetError> {
        Ok(Vec::new())
    }
    async fn post_epic_comment(
        &self,
        _repo: &str,
        _item: u64,
        _body: &str,
    ) -> Result<(), BudgetError> {
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Phase3FakeQuiesce(Arc<Mutex<Vec<String>>>);

impl BudgetQuiesceOps for Phase3FakeQuiesce {
    async fn stream_quiesce(&self, _factory: &str, stream: &str) -> Result<(), BudgetError> {
        self.0.lock().unwrap().push(stream.to_owned());
        Ok(())
    }
    async fn stream_open_drained(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<bool, BudgetError> {
        Ok(true)
    }
    async fn stream_resume(&self, _factory: &str, _stream: &str) -> Result<(), BudgetError> {
        Ok(())
    }
}

#[tokio::test]
async fn budget_reconciler_internal_gateway_sleeping_non_kernel_push_broker_disable_and_errors() {
    let s_active_k = StreamName::parse("active-kern").unwrap();
    let s_sleep_k = StreamName::parse("sleep-kern").unwrap();
    let s_active_nok = StreamName::parse("active-nokern").unwrap();
    let s_pb = StreamName::parse("doc-reader").unwrap();

    let cluster = Phase3FakeCluster::default();
    {
        let mut st = cluster.0.lock().unwrap();
        st.streams = vec![
            BudgetStreamInfo {
                name: s_active_k.clone(),
                namespace: s_active_k.namespace(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(12),
                model_tokens_per_day: Some(100_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: s_sleep_k.clone(),
                namespace: s_sleep_k.namespace(),
                lifecycle: Lifecycle::Sleeping,
                uses_kernel: true,
                board_item: Some(12),
                model_tokens_per_day: Some(100_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: s_active_nok.clone(),
                namespace: s_active_nok.namespace(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(12),
                model_tokens_per_day: Some(100_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: s_pb.clone(),
                namespace: s_pb.namespace(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(12),
                model_tokens_per_day: Some(0),
                hosted_models_allowed: false,
                is_push_broker: true,
            },
        ];
        // Pre-seed stale policies on non-kernel and pushBroker Streams to verify cleanup!
        st.ext_policies
            .insert(s_pb.clone(), GatewayBudgetMode::Suspended429);
        st.int_policies
            .insert(s_active_nok.clone(), GatewayBudgetMode::Suspended429);
        st.int_policies
            .insert(s_pb.clone(), GatewayBudgetMode::Suspended429);
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "epics": [
                    {
                        "boardRepo": "org/board",
                        "boardItem": 12,
                        "totalCents": 11000,
                        "computeCents": 8000,
                        "volumesCents": 0,
                        "snapshotsCents": 0,
                        "modelCents": 3000,
                        "inputTokens": 1000,
                        "cachedInputTokens": 0,
                        "outputTokens": 500,
                        "complete": true,
                        "refusedCalls": 0
                    }
                ]
            })
            .to_string(),
        );
    }

    let budgets_yaml = r#"schema: workspaces/v1
budgets:
  singleWriter: declarations
  monthReset: utc-calendar-month
  carryOver: false
  currency: EUR
  thresholds:
    warnPercent: 80
    suspendPercent: 100
  epics:
    - boardItem: 12
      allocationKey: ops
      monthlyBudgetCents: 10000
"#;
    let git = Phase3FakeGit(Arc::new(Mutex::new(Some(budgets_yaml.to_owned()))));
    let cache = BudgetStatusCache::default();
    let make_cfg = |internal_enabled: bool, required: bool| BudgetConfig {
        installation_name: DnsLabel::parse("nordwerk-eu", "inst").unwrap(),
        factory_name: "nordwerk".to_owned(),
        label_prefix: "ws.nordwerk.example".to_owned(),
        required,
        spend_cm_namespace: DnsLabel::parse("obs-sys", "ns").unwrap(),
        spend_cm_name: "epic-spend".to_owned(),
        default_board_repo: "org/board".to_owned(),
        declaration_branch: "main".to_owned(),
        reconcile_interval: Duration::from_secs(60),
        spend_max_age: Duration::from_secs(48 * 3600),
        pod_grace_period_secs: 30,
        gateway: Some(BudgetGatewayConfig {
            gateway_namespace: DnsLabel::parse("core-gateway", "gw").unwrap(),
            trust_domain: "nordwerk.example.org".to_owned(),
            rls_service_name: "ratelimit".to_owned(),
            rls_service_port: 8081,
            rls_domain: "workspace-models".to_owned(),
            installation_tokens_per_day: 50_000_000,
            internal_kernel_spiffe_id: internal_enabled
                .then(|| "spiffe://nordwerk.example.org/core/nexus-kernel".to_owned()),
        }),
    };

    let now_secs = 1_795_694_400_i64; // 2026-11-26T12:00:00Z
    let quiesce_mock = Phase3FakeQuiesce::default();
    let reconciler = BudgetReconciler::new(
        make_cfg(true, true),
        cluster.clone(),
        git.clone(),
        quiesce_mock.clone(),
        cache.clone(),
    );
    reconciler.reconcile_once(now_secs).await.unwrap();

    {
        let st = cluster.0.lock().unwrap();
        // Active kernel Stream: BOTH external + internal 429 applied.
        assert_eq!(
            st.ext_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        assert_eq!(
            st.int_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        // Sleeping kernel Stream: ONLY internal 429 applied (ZERO external policy or pod quota!).
        assert_eq!(st.ext_policies.get(&s_sleep_k), None);
        assert_eq!(st.quotas.get(&s_sleep_k), None);
        assert_eq!(
            st.int_policies.get(&s_sleep_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        // Non-kernel Stream: external 429 applied, stale internal policy cleaned up!
        assert_eq!(
            st.ext_policies.get(&s_active_nok),
            Some(&GatewayBudgetMode::Suspended429)
        );
        assert_eq!(st.int_policies.get(&s_active_nok), None);
        // PushBroker Stream: ZERO external AND ZERO internal policy (both stale policies deleted)!
        assert_eq!(st.ext_policies.get(&s_pb), None);
        assert_eq!(st.int_policies.get(&s_pb), None);
    }

    // Disabling internalGatewayName MUST clean up existing workspace-budget-internal-* policies
    // (including on sleeping Streams) without stranding orphans!
    let disabled_reconciler = BudgetReconciler::new(
        make_cfg(false, false),
        cluster.clone(),
        git.clone(),
        quiesce_mock.clone(),
        cache.clone(),
    );
    disabled_reconciler.reconcile_once(now_secs).await.unwrap();
    {
        let st = cluster.0.lock().unwrap();
        assert!(
            st.int_policies.is_empty(),
            "disabling internalGatewayName must delete existing internal budget policies, remaining: {:?}",
            st.int_policies
        );
    }

    // Sleeping `usesKernel` Stream with a pre-existing suspend quota MUST still repair/apply
    // internal `429` in BOTH `ModelBlocked` and unliftable `Warning`/`Ok`/`Stale`!
    {
        let mut st = cluster.0.lock().unwrap();
        st.int_policies.clear();
        st.quotas.insert(
            s_sleep_k.clone(),
            SuspendQuotaRecord {
                month: "2026-11".to_owned(),
                epic: "org/board#12".to_owned(),
                epic_cap_cents: 10_000,
                allocation_cap_cents: None,
                budget_quiesced: false,
            },
        );
        // Incomplete spend -> ModelBlocked
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": false,
                "refusedCalls": 1,
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 5000,
                    "computeCents": 4000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 1000,
                    "inputTokens": 100,
                    "cachedInputTokens": 0,
                    "outputTokens": 50,
                    "complete": false,
                    "refusedCalls": 1
                }]
            })
            .to_string(),
        );
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    assert_eq!(
        cluster.0.lock().unwrap().int_policies.get(&s_sleep_k),
        Some(&GatewayBudgetMode::Suspended429),
        "ModelBlocked sleeping Stream with existing quota must repair internal 429"
    );

    // Internal gateway apply error during `suspend_stream` MUST NOT block compute suspension
    // (external 429 + suspend quota + pod deletion still execute!).
    {
        let mut st = cluster.0.lock().unwrap();
        st.ext_policies.clear();
        st.quotas.clear();
        st.pods_deleted_calls.clear();
        st.fail_apply_internal_gateway = true;
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 11000,
                    "computeCents": 8000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 3000,
                    "inputTokens": 1000,
                    "cachedInputTokens": 0,
                    "outputTokens": 500,
                    "complete": true,
                    "refusedCalls": 0
                }]
            })
            .to_string(),
        );
    }
    let _ = reconciler.reconcile_once(now_secs).await.unwrap();
    {
        let mut st = cluster.0.lock().unwrap();
        assert_eq!(
            st.ext_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        assert!(
            st.quotas.contains_key(&s_active_k),
            "suspend quota must still be applied even when internal gateway policy fails"
        );
        assert!(
            st.pods_deleted_calls.contains(&s_active_k),
            "workload pods must still be deleted even when internal gateway policy fails"
        );
        st.fail_apply_internal_gateway = false;
    }

    // Stale/missing spend snapshot with pre-existing suspend quotas MUST repair drifted/missing
    // internal `429` policies on BOTH active and sleeping `usesKernel` Streams!
    {
        let mut st = cluster.0.lock().unwrap();
        st.int_policies.clear();
        st.ext_policies.clear();
        st.quotas.clear();
        let rec = SuspendQuotaRecord {
            month: "2026-11".to_owned(),
            epic: "org/board#12".to_owned(),
            epic_cap_cents: 10_000,
            allocation_cap_cents: None,
            budget_quiesced: true,
        };
        st.quotas.insert(s_active_k.clone(), rec.clone());
        st.quotas.insert(s_sleep_k.clone(), rec);
        st.spend_json = None; // missing/stale spend snapshot
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    {
        let st = cluster.0.lock().unwrap();
        assert_eq!(
            st.int_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429),
            "stale snapshot must repair internal 429 on suspended active usesKernel Stream"
        );
        assert_eq!(
            st.int_policies.get(&s_sleep_k),
            Some(&GatewayBudgetMode::Suspended429),
            "stale snapshot must repair internal 429 on suspended sleeping usesKernel Stream"
        );
    }

    // Unliftable quota in `Ok` state MUST repair internal `429` on an ACTIVE `usesKernel`
    // Stream (e.g., after policy drift or post-suspension `internalGatewayName` enablement)!
    {
        let mut st = cluster.0.lock().unwrap();
        st.int_policies.clear();
        st.ext_policies.clear();
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 1000,
                    "computeCents": 800,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 200,
                    "inputTokens": 100,
                    "cachedInputTokens": 0,
                    "outputTokens": 50,
                    "complete": true,
                    "refusedCalls": 0
                }]
            })
            .to_string(),
        );
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    assert_eq!(
        cluster.0.lock().unwrap().int_policies.get(&s_active_k),
        Some(&GatewayBudgetMode::Suspended429),
        "unliftable quota in Ok state must repair internal 429 on active usesKernel Stream"
    );

    // Failed `apply_suspend_quota` during `suspend_stream` MUST NOT call `stream_quiesce` or
    // `delete_synced_workload_pods` (so concurrent QuiesceReconciler can never resume mid-drain
    // without a durable quota marker), while still applying gateway 429 policies fail-closed!
    {
        let mut st = cluster.0.lock().unwrap();
        st.quotas.clear();
        st.ext_policies.clear();
        st.int_policies.clear();
        st.pods_deleted_calls.clear();
        st.fail_apply_suspend_quota = true;
        quiesce_mock.0.lock().unwrap().clear();
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 11000,
                    "computeCents": 8000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 3000,
                    "inputTokens": 1000,
                    "cachedInputTokens": 0,
                    "outputTokens": 500,
                    "complete": true,
                    "refusedCalls": 0
                }]
            })
            .to_string(),
        );
    }
    let s_mf4 = reconciler.reconcile_once(now_secs).await.unwrap();
    assert!(
        s_mf4.stream_errors > 0,
        "failed quota write must record stream_errors"
    );
    {
        let mut st = cluster.0.lock().unwrap();
        assert_eq!(
            st.ext_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        assert_eq!(
            st.int_policies.get(&s_active_k),
            Some(&GatewayBudgetMode::Suspended429)
        );
        assert!(
            !st.pods_deleted_calls.contains(&s_active_k),
            "failed apply_suspend_quota must NOT delete workload pods"
        );
        assert!(
            quiesce_mock.0.lock().unwrap().is_empty(),
            "failed apply_suspend_quota must NOT call stream_quiesce"
        );
        st.fail_apply_suspend_quota = false;
    }

    // Stale external `workspace-budget-stream-*` on a `pushBroker` Stream MUST be cleaned up
    // even when the Stream is `Sleeping` (without touching pods) OR during a stale spend snapshot!
    {
        let mut st = cluster.0.lock().unwrap();
        st.streams[3].lifecycle = Lifecycle::Sleeping;
        st.ext_policies
            .insert(s_pb.clone(), GatewayBudgetMode::Suspended429);
        st.quotas.clear();
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 11000,
                    "computeCents": 8000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 3000,
                    "inputTokens": 1000,
                    "cachedInputTokens": 0,
                    "outputTokens": 500,
                    "complete": true,
                    "refusedCalls": 0
                }]
            })
            .to_string(),
        );
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    assert_eq!(
        cluster.0.lock().unwrap().ext_policies.get(&s_pb),
        None,
        "Sleeping pushBroker Stream must still clean up stale external gateway budget policy"
    );
    {
        let mut st = cluster.0.lock().unwrap();
        st.streams[3].lifecycle = Lifecycle::Active;
        st.ext_policies
            .insert(s_pb.clone(), GatewayBudgetMode::Suspended429);
        st.spend_json = None; // stale/missing spend snapshot
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    assert_eq!(
        cluster.0.lock().unwrap().ext_policies.get(&s_pb),
        None,
        "Stale spend snapshot must still clean up stale external gateway budget policy on pushBroker Stream"
    );

    // Stale spend snapshot MUST still clean up stale internal budget policies when disabled!
    {
        let mut st = cluster.0.lock().unwrap();
        st.int_policies
            .insert(s_active_k.clone(), GatewayBudgetMode::Suspended429);
        st.spend_json = None; // missing/stale spend snapshot
    }
    disabled_reconciler.reconcile_once(now_secs).await.unwrap();
    assert!(
        cluster.0.lock().unwrap().int_policies.is_empty(),
        "stale spend snapshot must still clean up disabled internal gateway budget policies"
    );

    // Absent `budgets.yaml` (when `required == false`) MUST still clean up stale external
    // `workspace-budget-stream-*` on a `Sleeping` `pushBroker` Stream!
    {
        let mut st = cluster.0.lock().unwrap();
        st.streams[3].lifecycle = Lifecycle::Sleeping;
        st.ext_policies
            .insert(s_pb.clone(), GatewayBudgetMode::Suspended429);
    }
    let absent_git = Phase3FakeGit(Arc::new(Mutex::new(None)));
    let absent_reconciler = BudgetReconciler::new(
        make_cfg(true, false),
        cluster.clone(),
        absent_git,
        quiesce_mock.clone(),
        BudgetStatusCache::default(),
    );
    absent_reconciler.reconcile_once(now_secs).await.unwrap();
    assert_eq!(
        cluster.0.lock().unwrap().ext_policies.get(&s_pb),
        None,
        "absent budgets.yaml must still clean up stale external gateway budget policy on Sleeping pushBroker Stream"
    );
    cluster.0.lock().unwrap().streams[3].lifecycle = Lifecycle::Active;

    // Sleeping `usesKernel` non-pushBroker Streams MUST be counted in epic/allocation
    // token-share divisors so remaining budget is never double-allocated across active + sleeping!
    {
        let mut st = cluster.0.lock().unwrap();
        st.quotas.clear();
        st.ext_policies.clear();
        st.int_policies.clear();
        // Remaining = 10000 - 9999 = 1 cent (0.01 EUR); with 3 eligible streams (active_k, sleep_k,
        // active_nok) vs 2, projected cap must divide by 3 (excluding pushBroker s_pb!).
        st.spend_json = Some(
            json!({
                "schema": "workspace-epic-spend/v1",
                "installation": "nordwerk-eu",
                "month": "2026-11",
                "asOf": "2026-11-26T12:00:00Z",
                "checkedAt": "2026-11-26T12:00:00Z",
                "throughDate": "2026-11-25",
                "currency": "EUR",
                "provisional": true,
                "complete": true,
                "refusedCalls": 0,
                "priceTable": {
                    "currency": "EUR",
                    "models": {
                        "deepseek-v4-pro": {
                            "inputNano": 1000,
                            "cachedInputNano": 100,
                            "outputNano": 100000,
                            "source": "declared-peak",
                            "date": "2026-11-04"
                        }
                    }
                },
                "epics": [{
                    "boardRepo": "org/board",
                    "boardItem": 12,
                    "totalCents": 9994,
                    "computeCents": 9000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 994,
                    "inputTokens": 100,
                    "cachedInputTokens": 0,
                    "outputTokens": 50,
                    "complete": true,
                    "refusedCalls": 0
                }]
            })
            .to_string(),
        );
    }
    reconciler.reconcile_once(now_secs).await.unwrap();
    let cap_with_sleeping = match cluster.0.lock().unwrap().int_policies.get(&s_active_k) {
        Some(GatewayBudgetMode::ProjectedTokenCap(cap)) => *cap,
        other => panic!("expected ProjectedTokenCap on active_k, got {other:?}"),
    };
    let cap_on_sleeping = match cluster.0.lock().unwrap().int_policies.get(&s_sleep_k) {
        Some(GatewayBudgetMode::ProjectedTokenCap(cap)) => *cap,
        other => panic!("expected ProjectedTokenCap on sleep_k, got {other:?}"),
    };
    assert_eq!(cap_with_sleeping, cap_on_sleeping);
    // Remaining 6 cents / 3 eligible streams = 2 cents each (not 6 / 2 = 3 cents!).
    // At 100_000 nano-EUR/token (0.0001 EUR/token = 0.01 cents/token), 2 cents = 200 tokens
    // whereas 3 cents would have been 300 tokens!
    assert!(
        cap_with_sleeping <= 200,
        "sleeping usesKernel Stream must be counted in epic divisor (expected <=200, got {cap_with_sleeping})"
    );

    // Removing optional budgets.yaml when delete fails MUST return Err and preserve status_cache!
    *git.0.lock().unwrap() = None;
    cluster.0.lock().unwrap().fail_delete_gateway = true;
    assert!(
        disabled_reconciler.reconcile_once(now_secs).await.is_err(),
        "delete error during optional budgets.yaml removal must not be swallowed"
    );
    assert!(
        cache.get(&s_active_k).is_some(),
        "status_cache must not be wiped when optional budgets.yaml cleanup fails"
    );
}

#[test]
fn push_broker_dokument_leser_validates_kata_zero_egress_and_rejects_weakened_profiles() {
    let (inst, tomb, base_stream) = load_nordwerk_base();
    let td = inst["installation"]["core"]["trustDomain"]
        .as_str()
        .unwrap();

    let mut doc_reader = base_stream;
    doc_reader["stream"]["name"] = json!("dokument-leser");
    doc_reader["stream"]["runtime"] = json!("sandboxed");
    doc_reader["stream"]["pool"] = json!("own");
    doc_reader["stream"]["usesKernel"] = json!(false);
    doc_reader["stream"]["modelTokensPerDay"] = json!(0);
    doc_reader["stream"]["offers"] = json!([]);
    doc_reader["stream"]["reaches"] = json!([]);
    doc_reader["stream"]["pushBroker"] = json!({
        "zeroEgress": true,
        "ingressPort": 8443,
        "allowedCallerNamespace": "adapter-doc-broker",
        "allowedCallerPodSelector": {
            "app.kubernetes.io/name": "binding-adapter",
            "app.kubernetes.io/instance": "doc-broker"
        },
        "allowedCallerSpiffeIds": [
            format!("spiffe://{td}/adapter/doc-broker")
        ]
    });

    let (head, parse_f) = validate_set(
        &inst,
        &tomb,
        &[("dokument-leser", doc_reader.clone())],
        None,
        None,
    );
    assert!(parse_f.is_empty(), "{parse_f:?}");
    let pr_f = validate_declaration_pr(
        &DeclarationSet::default(),
        &head,
        &ValidationOptions::default(),
    );
    assert!(pr_f.is_empty(), "{pr_f:?}");

    // Negative checks: non-sandboxed runtime, usesKernel=true, non-zero tokens, stream caller SPIFFE,
    // foreign trust domain, and stream-* caller namespace MUST all fail closed.
    let mut bad_rt = doc_reader.clone();
    bad_rt["stream"]["runtime"] = json!("default");
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_rt)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-requires-sandboxed-runtime"),
        "{f:?}"
    );

    let mut bad_kern = doc_reader.clone();
    bad_kern["stream"]["usesKernel"] = json!(true);
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_kern)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-forbids-kernel-egress"),
        "{f:?}"
    );

    let mut bad_tok = doc_reader.clone();
    bad_tok["stream"]["modelTokensPerDay"] = json!(1000);
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_tok)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-requires-zero-model-tokens"),
        "{f:?}"
    );

    let mut bad_stream_caller = doc_reader.clone();
    bad_stream_caller["stream"]["pushBroker"]["allowedCallerSpiffeIds"] =
        json!([format!("spiffe://{td}/stream/lagerplanung")]);
    let (h, _) = validate_set(
        &inst,
        &tomb,
        &[("dokument-leser", bad_stream_caller)],
        None,
        None,
    );
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-stream-caller-spiffe-forbidden"),
        "{f:?}"
    );

    let mut bad_foreign = doc_reader.clone();
    bad_foreign["stream"]["pushBroker"]["allowedCallerSpiffeIds"] =
        json!(["spiffe://evil.example.net/adapter/doc-broker"]);
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_foreign)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-foreign-trust-domain"),
        "{f:?}"
    );

    let mut bad_offers = doc_reader.clone();
    bad_offers["stream"]["offers"] = json!([
        {"namespace": "default", "service": "doc", "port": 8443}
    ]);
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_offers)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter().any(|x| x.code == "push-broker-forbids-offers"),
        "{f:?}"
    );

    let mut bad_sel_k8s = doc_reader.clone();
    bad_sel_k8s["stream"]["pushBroker"]["allowedCallerPodSelector"] = json!({
        "io.kubernetes.pod.namespace": "evil"
    });
    let (h, _) = validate_set(&inst, &tomb, &[("dokument-leser", bad_sel_k8s)], None, None);
    let f = validate_declaration_pr(
        &DeclarationSet::default(),
        &h,
        &ValidationOptions::default(),
    );
    assert!(
        f.iter()
            .any(|x| x.code == "push-broker-reserved-selector-key"),
        "{f:?}"
    );

    let mut bad_ns = doc_reader;
    bad_ns["stream"]["pushBroker"]["allowedCallerNamespace"] = json!("stream-evil");
    let (_, pf) = validate_set(&inst, &tomb, &[("dokument-leser", bad_ns)], None, None);
    assert!(
        pf.iter()
            .any(|x| x.code == "push-broker-forbids-stream-caller"),
        "{pf:?}"
    );
}

#[test]
fn scheduler_overlay_enforces_512kib_configmap_safety_ceiling() {
    let (mut inst, tomb, _) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst);
    inst["installation"]["core"]["schedulers"] = json!([{
        "name": "s-one",
        "lifecycle": "active",
        "bindings": ["b1"],
        "startCapabilities": ["c1"],
        "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
    }]);

    // Schema bounds: >32 schedulers or >16 bindings are rejected cleanly.
    let mut too_many = inst.clone();
    too_many["installation"]["core"]["schedulers"] = json!(
        (0..33)
            .map(|i| json!({
                "name": format!("sched-{i:02}"),
                "lifecycle": "active",
                "bindings": ["b1"],
                "startCapabilities": ["c1"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            }))
            .collect::<Vec<_>>()
    );
    let (_, parse_findings) = validate_set(&too_many, &tomb, &[], None, None);
    assert!(
        parse_findings
            .iter()
            .any(|f| f.code == "schema-out-of-range"),
        "{parse_findings:?}"
    );

    // Direct model-level defense-in-depth ceiling (>512 KiB rendered overlay fails closed).
    let (mut head_set, _) = validate_set(&inst, &tomb, &[], None, None);
    let core = head_set
        .installation
        .as_mut()
        .unwrap()
        .doc
        .installation
        .core
        .as_mut()
        .unwrap();
    core.schedulers = (0..64)
        .map(|i| workspace_model::scheduler::CoreSchedulerSpec {
            name: format!("s{i:02}-{}", "a".repeat(41)),
            lifecycle: workspace_model::scheduler::SchedulerLifecycle::Active,
            bindings: (0..48)
                .map(|j| format!("b{j:02}-{}", "b".repeat(59)))
                .collect(),
            read_bindings: vec![],
            start_capabilities: (0..48)
                .map(|j| format!("c{j:02}-{}", "c".repeat(59)))
                .collect(),
            project_capabilities: vec![],
            view_object_types: None,
            adapters: vec![workspace_model::scheduler::SchedulerAdapterTarget {
                name: "schema-pg-adapter".to_owned(),
                port: 8443,
            }],
        })
        .collect();
    let findings = validate_declaration_pr(&head_set, &head_set, &ValidationOptions::default());
    assert!(
        findings
            .iter()
            .any(|f| f.code == "scheduler-kernel-overlay-too-large"),
        "expected scheduler-kernel-overlay-too-large, got: {findings:?}"
    );
}

#[test]
fn scheduler_runtime_retire_order_and_quantity_parity() {
    let (mut inst_base, tomb, _) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst_base);
    inst_base["installation"]["core"]["schedulers"] = json!([{
        "name": "retire-ticker",
        "lifecycle": "disabled",
        "bindings": ["b1"],
        "startCapabilities": ["c1"],
        "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
    }]);
    let (mut base_set, base_f) = validate_set(&inst_base, &tomb, &[], None, None);
    assert!(base_f.is_empty(), "{base_f:?}");
    attach_scheduler_slot(&mut base_set, &inst_base, "retire-ticker");

    // Removing `schedulerRuntime` in the SAME PR as removing the last disabled scheduler MUST fail closed!
    let mut inst_bad_retire = inst_base.clone();
    inst_bad_retire["installation"]["core"]
        .as_object_mut()
        .unwrap()
        .remove("schedulers");
    inst_bad_retire["installation"]["core"]
        .as_object_mut()
        .unwrap()
        .remove("schedulerRuntime");
    let (head_bad, _) = validate_set(&inst_bad_retire, &tomb, &[], None, None);
    let f_bad = validate_declaration_pr(&base_set, &head_bad, &ValidationOptions::default());
    assert!(
        f_bad
            .iter()
            .any(|f| f.code == "scheduler-runtime-removal-requires-empty-schedulers"),
        "expected scheduler-runtime-removal-requires-empty-schedulers, got: {f_bad:?}"
    );

    // Step 1 of 2-step retire: remove last disabled scheduler while retaining `schedulerRuntime` -> PASS.
    let mut inst_step1 = inst_base.clone();
    inst_step1["installation"]["core"]["schedulers"] = json!([]);
    let (head_step1, s1_pf) = validate_set(&inst_step1, &tomb, &[], None, None);
    assert!(s1_pf.is_empty(), "{s1_pf:?}");
    let f_step1 = validate_declaration_pr(&base_set, &head_step1, &ValidationOptions::default());
    assert!(
        !f_step1.iter().any(|f| f.code.contains("scheduler")),
        "step-1 retire (schedulers: [] with schedulerRuntime retained) must pass: {f_step1:?}"
    );

    // Step 2 of 2-step retire: once `base.core.schedulers` is empty, removing `schedulerRuntime` -> PASS.
    let f_step2 = validate_declaration_pr(&head_step1, &head_bad, &ValidationOptions::default());
    assert!(
        !f_step2.iter().any(|f| f.code.contains("scheduler")),
        "step-2 retire (removing schedulerRuntime after empty schedulers) must pass: {f_step2:?}"
    );

    // Scheduler quantity parity across JSON Schema, Rust, and Helm (`0.5` CPU & `1Ki` memory
    // admitted; `1.0001` CPU rejected).
    let mut ok_sched = sample_scheduler_yaml(&inst_base, "retire-ticker");
    ok_sched["scheduler"]["resources"]["requests"]["cpu"] = json!("0.5");
    ok_sched["scheduler"]["resources"]["limits"]["cpu"] = json!("1");
    ok_sched["scheduler"]["resources"]["requests"]["memory"] = json!("1Ki");
    ok_sched["scheduler"]["resources"]["limits"]["memory"] = json!("64Mi");
    let ok_yaml = serde_json::to_string_pretty(&ok_sched).unwrap();
    let (ov, ospans) = parse_strict_yaml_with_spans(&ok_yaml).unwrap();
    let (odoc, of) = validate_scheduler_yaml_value(
        "retire-ticker",
        &ov,
        &ospans,
        "schedulers/retire-ticker/scheduler.yaml",
        TreeSide::Head,
    );
    assert!(odoc.is_some() && of.is_empty(), "expected ok: {of:?}");

    let mut bad_sched = ok_sched.clone();
    bad_sched["scheduler"]["resources"]["requests"]["cpu"] = json!("1.0001");
    let bad_yaml = serde_json::to_string_pretty(&bad_sched).unwrap();
    let (bv, bspans) = parse_strict_yaml_with_spans(&bad_yaml).unwrap();
    let (bdoc, bf) = validate_scheduler_yaml_value(
        "retire-ticker",
        &bv,
        &bspans,
        "schedulers/retire-ticker/scheduler.yaml",
        TreeSide::Head,
    );
    assert!(
        bdoc.is_none() && bf.iter().any(|f| f.code == "invalid-quantity"),
        "expected 1.0001 rejection: {bf:?}"
    );

    // Reject int64-overflowing quantities (`4Ei`, `9999999999999999m`, `2000Gi`), fractional
    // byte suffixes (`1.0005k`/`1.0001k`), and `requests > limits`.
    for (label, req_cpu, lim_cpu, req_mem, lim_mem, expected_code) in [
        (
            "4Ei-overflow",
            "100m",
            "200m",
            "64Mi",
            "4Ei",
            "invalid-quantity",
        ),
        (
            "2000Gi-over-1TiB",
            "100m",
            "200m",
            "64Mi",
            "2000Gi",
            "invalid-quantity",
        ),
        (
            "cpu-overflow",
            "100m",
            "9999999999999999m",
            "64Mi",
            "128Mi",
            "invalid-quantity",
        ),
        (
            "sub-byte-decimal-k",
            "100m",
            "200m",
            "1.0005k",
            "1.0001k",
            "invalid-quantity",
        ),
        (
            "requests-exceed-limits",
            "500m",
            "200m",
            "64Mi",
            "128Mi",
            "scheduler-requests-exceed-limits",
        ),
    ] {
        let mut s = ok_sched.clone();
        s["scheduler"]["resources"]["requests"]["cpu"] = json!(req_cpu);
        s["scheduler"]["resources"]["limits"]["cpu"] = json!(lim_cpu);
        s["scheduler"]["resources"]["requests"]["memory"] = json!(req_mem);
        s["scheduler"]["resources"]["limits"]["memory"] = json!(lim_mem);
        let y = serde_json::to_string_pretty(&s).unwrap();
        let (v, sp) = parse_strict_yaml_with_spans(&y).unwrap();
        let (doc, f) = validate_scheduler_yaml_value(
            "retire-ticker",
            &v,
            &sp,
            "schedulers/retire-ticker/scheduler.yaml",
            TreeSide::Head,
        );
        assert!(
            doc.is_none() && f.iter().any(|x| x.code == expected_code),
            "quantity case `{label}` expected `{expected_code}`, got doc={doc:?} findings={f:?}"
        );
    }
}

#[tokio::test]
async fn scheduler_runtime_removal_triggers_live_prune_pre_gate_hook_and_reporter() {
    use workspace_controller::gate::client::{
        AuthorityGateRequest, CodeGateRequest, CodeGateResponse, KernelGateClient, KernelGateError,
        PublishResponse,
    };
    use workspace_controller::gate::pipeline::{PrGatePipeline, PreGateHook};
    use workspace_controller::git::adapter::{
        CommitStatusWrite, GitAdapter, GitError, GitSha, PullRequestMetadata, StatusContext,
        TreeEntryContent, TreeEntryKind, TreeFileEntry,
    };
    use workspace_controller::lifecycle::{
        DetachedPruneInspection, DetachedPruneInspector, DetachedPruneReporter, LifecycleError,
        LifecycleStreamDiscovery, LifecycleStreamSnapshot, ObjectRef, SchedulerRuntimePruneReport,
    };

    struct FakeSchedulerPruneInspector(Vec<ObjectRef>);
    impl DetachedPruneInspector for FakeSchedulerPruneInspector {
        async fn inspect_stream(
            &self,
            _stream: &StreamName,
        ) -> Result<DetachedPruneInspection, LifecycleError> {
            Ok(DetachedPruneInspection::default())
        }
        async fn inspect_scheduler_runtime(
            &self,
        ) -> Result<SchedulerRuntimePruneReport, LifecycleError> {
            Ok(SchedulerRuntimePruneReport {
                ready_for_deletion: self.0.is_empty(),
                remaining_objects: self.0.clone(),
            })
        }
    }
    struct DummyDiscovery;
    impl LifecycleStreamDiscovery for DummyDiscovery {
        async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
            Ok(Vec::new())
        }
        async fn get_stream(
            &self,
            _name: &StreamName,
        ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
            Ok(None)
        }
    }

    // Reporter blocks when live Application/scheduler-*, ClusterSPIFFEID/workspace-scheduler-*, or Pod remains.
    let blocked_reporter = DetachedPruneReporter::new(
        DummyDiscovery,
        FakeSchedulerPruneInspector(vec![
            ObjectRef::namespaced("Application", "argocd", "scheduler-retire-ticker"),
            ObjectRef::cluster("ClusterSPIFFEID", "workspace-scheduler-retire-ticker"),
            ObjectRef::namespaced("Pod", "scheduler-retire-ticker", "scheduler-0"),
        ]),
    );
    let rep_blocked = blocked_reporter
        .report_scheduler_runtime_deletion()
        .await
        .unwrap();
    assert!(!rep_blocked.ready_for_deletion);
    assert_eq!(rep_blocked.remaining_objects.len(), 3);

    let clean_reporter =
        DetachedPruneReporter::new(DummyDiscovery, FakeSchedulerPruneInspector(Vec::new()));
    let rep_clean = clean_reporter
        .report_scheduler_runtime_deletion()
        .await
        .unwrap();
    assert!(rep_clean.ready_for_deletion);
    assert!(rep_clean.remaining_objects.is_empty());

    // PrGatePipeline invokes `check_scheduler_prune` whenever `base` has `schedulerRuntime` and `head` removes it.
    let nordwerk_dir = repo_root().join("fixtures/nordwerk");
    let head_inst_raw = std::fs::read_to_string(nordwerk_dir.join("installation.yaml")).unwrap();
    let tomb_raw = std::fs::read_to_string(nordwerk_dir.join("tombstones.yaml")).unwrap();
    let sched_runtime_block = format!(
        "  core:\n    schedulerRuntime:\n      schedulerChart: oci://registry.nordwerk.example.org/charts/scheduler:0.1.0@sha256:{}\n      spiffeHelperImage: registry.nordwerk.example.org/spiffe-helper:0.12.3@sha256:{}\n      podSecurityVersion: v1.35\n      nodeSelector:\n        nw.example.org/pool: core-system\n    schedulers: []\n",
        "c".repeat(64),
        "b".repeat(64),
    );
    let base_inst_raw = head_inst_raw.replacen("  core:\n", &sched_runtime_block, 1);
    assert_ne!(base_inst_raw, head_inst_raw);

    let mut streams_entries = Vec::new();
    let mut stream_files: Vec<_> = std::fs::read_dir(nordwerk_dir.join("streams"))
        .unwrap()
        .map(|e| e.unwrap())
        .collect();
    stream_files.sort_by_key(|e| e.file_name());
    for entry in stream_files {
        let name = entry.file_name().to_string_lossy().into_owned();
        let body = std::fs::read_to_string(entry.path()).unwrap();
        streams_entries.push(TreeFileEntry {
            name,
            kind: TreeEntryKind::File,
            content: TreeEntryContent::Utf8(body),
        });
    }

    let make_tree = |inst_yaml: String| DeclarationTreeSnapshot {
        root_entries: vec![
            TreeFileEntry {
                name: "installation.yaml".to_owned(),
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8(inst_yaml),
            },
            TreeFileEntry {
                name: "tombstones.yaml".to_owned(),
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8(tomb_raw.clone()),
            },
            TreeFileEntry::directory("streams"),
        ],
        streams_entries: streams_entries.clone(),
        enterprise_entries: Vec::new(),
        kernel_entries: Vec::new(),
        adapters_entries: Vec::new(),
        schedulers_entries: Vec::new(),
    };

    #[derive(Clone)]
    struct FakeGit {
        base_tree: DeclarationTreeSnapshot,
        head_tree: DeclarationTreeSnapshot,
    }
    impl GitAdapter for FakeGit {
        fn status_context(&self) -> &StatusContext {
            static CTX: std::sync::OnceLock<StatusContext> = std::sync::OnceLock::new();
            CTX.get_or_init(|| StatusContext::parse("workspace").unwrap())
        }
        fn declaration_repo(&self) -> &str {
            "https://git.nordwerk.example.org/nordwerk/declarations.git"
        }
        async fn fetch_pull_request_metadata(
            &self,
            pr_number: u64,
        ) -> Result<PullRequestMetadata, GitError> {
            let base_sha = GitSha::parse(&"a".repeat(40), "base").unwrap();
            let head_sha = GitSha::parse(&"b".repeat(40), "head").unwrap();
            Ok(PullRequestMetadata {
                pr_number,
                repository: self.declaration_repo().to_owned(),
                base_branch: "main".to_owned(),
                base_sha: base_sha.clone(),
                head_sha,
                merge_base: Some(base_sha),
                body: None,
            })
        }
        async fn fetch_pull_request_trees(
            &self,
            _base_sha: &GitSha,
            _head_sha: &GitSha,
        ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
            Ok((self.base_tree.clone(), self.head_tree.clone()))
        }
        async fn list_open_pull_requests_for_base(
            &self,
            _base_branch: &str,
        ) -> Result<Vec<u64>, GitError> {
            Ok(Vec::new())
        }
        async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
            Ok(Vec::new())
        }
        async fn fetch_board_issue(
            &self,
            _repo: &str,
            _number: u64,
        ) -> Result<Option<workspace_controller::git::BoardIssue>, GitError> {
            Ok(Some(workspace_controller::git::BoardIssue {
                is_pull_request: false,
                closed: false,
                labels: vec!["kind/task".to_owned()],
            }))
        }
        async fn publish_commit_status(
            &self,
            _sha: &GitSha,
            _status: &CommitStatusWrite,
        ) -> Result<(), GitError> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct CountingKernel(Arc<Mutex<usize>>);
    impl KernelGateClient for CountingKernel {
        async fn evaluate_code_gate(
            &self,
            _req: &CodeGateRequest,
        ) -> Result<CodeGateResponse, KernelGateError> {
            *self.0.lock().unwrap() += 1;
            Ok(CodeGateResponse {
                open: true,
                class: 3,
                results: Vec::new(),
                chain: "evidenz/nordwerk-eu".to_owned(),
                chain_seq: 1,
                key: format!("sha256:{}", "1".repeat(64)),
                digest: format!("sha256:{}", "2".repeat(64)),
                sig: "3".repeat(128),
            })
        }
        async fn publish_blob(&self, _raw: &[u8]) -> Result<PublishResponse, KernelGateError> {
            panic!("unexpected authority publish on scheduler-runtime removal PR");
        }
        async fn evaluate_authority_gate(
            &self,
            _req: &AuthorityGateRequest,
        ) -> Result<CodeGateResponse, KernelGateError> {
            panic!("unexpected authority gate on scheduler-runtime removal PR");
        }
    }

    struct MockSchedulerPruneHook {
        ready: bool,
        called: Arc<Mutex<usize>>,
    }
    impl PreGateHook for MockSchedulerPruneHook {
        async fn check_detached_prune(&self, _s: &[StreamName]) -> Result<bool, String> {
            Ok(true)
        }
        async fn check_quiesce_ready(&self, _s: &[StreamName]) -> Result<bool, String> {
            Ok(true)
        }
        async fn check_scheduler_prune(&self) -> Result<bool, String> {
            *self.called.lock().unwrap() += 1;
            Ok(self.ready)
        }
    }

    let git = FakeGit {
        base_tree: make_tree(base_inst_raw),
        head_tree: make_tree(head_inst_raw),
    };

    // Blocked when live scheduler objects still exist -> gate closed, kernel Gate NOT called.
    let k_blocked = CountingKernel::default();
    let calls_blocked = Arc::new(Mutex::new(0usize));
    let p_blocked = PrGatePipeline::with_hook_and_options(
        git.clone(),
        k_blocked.clone(),
        MockSchedulerPruneHook {
            ready: false,
            called: Arc::clone(&calls_blocked),
        },
        ValidationOptions::default(),
    );
    let out_blocked = p_blocked.evaluate_pull_request(42).await.unwrap();
    assert!(
        out_blocked.check_report.findings.is_empty(),
        "unexpected check findings: {:#?}",
        out_blocked.check_report.findings
    );
    assert_eq!(*calls_blocked.lock().unwrap(), 1);
    assert!(!out_blocked.scheduler_prune_ready);
    assert!(!out_blocked.gate_open);
    assert_eq!(*k_blocked.0.lock().unwrap(), 0);

    // Admitted once live scheduler objects are gone -> gate opens cleanly!
    let k_ok = CountingKernel::default();
    let calls_ok = Arc::new(Mutex::new(0usize));
    let p_ok = PrGatePipeline::with_hook_and_options(
        git,
        k_ok.clone(),
        MockSchedulerPruneHook {
            ready: true,
            called: Arc::clone(&calls_ok),
        },
        ValidationOptions::default(),
    );
    let out_ok = p_ok.evaluate_pull_request(43).await.unwrap();
    assert_eq!(*calls_ok.lock().unwrap(), 1);
    assert!(out_ok.scheduler_prune_ready);
    assert!(out_ok.gate_open);
    assert_eq!(*k_ok.0.lock().unwrap(), 1);
}

#[tokio::test]
async fn kube_scheduler_prune_inspector_fails_closed_on_404_unless_allow_missing_crds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use workspace_controller::lifecycle::{
        DetachedPruneInspector, KubeDetachedPruneInspector, LifecycleConfig,
    };

    // Mock Kubernetes API server whose Application and ClusterSPIFFEID routes can selectively return 404.
    let app_404 = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let spiffe_404 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app_404_srv = Arc::clone(&app_404);
    let spiffe_404_srv = Arc::clone(&spiffe_404);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let a404 = Arc::clone(&app_404_srv);
            let s404 = Arc::clone(&spiffe_404_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (status, body) = if path.contains("/apis/argoproj.io/v1alpha1/")
                    && path.contains("/applications")
                {
                    if a404.load(std::sync::atomic::Ordering::Relaxed) {
                        (
                            "404 Not Found",
                            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"applications not found"}"#,
                        )
                    } else {
                        (
                            "200 OK",
                            r#"{"apiVersion":"argoproj.io/v1alpha1","kind":"ApplicationList","items":[]}"#,
                        )
                    }
                } else if path.contains("/apis/spire.spiffe.io/v1alpha1/clusterspiffeids") {
                    if s404.load(std::sync::atomic::Ordering::Relaxed) {
                        (
                            "404 Not Found",
                            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"clusterspiffeids not found"}"#,
                        )
                    } else {
                        (
                            "200 OK",
                            r#"{"apiVersion":"spire.spiffe.io/v1alpha1","kind":"ClusterSPIFFEIDList","items":[]}"#,
                        )
                    }
                } else if path.starts_with("/api/v1/namespaces") {
                    (
                        "200 OK",
                        r#"{"apiVersion":"v1","kind":"NamespaceList","items":[]}"#,
                    )
                } else {
                    (
                        "404 Not Found",
                        r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"unknown"}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let uri: http::Uri = format!("http://127.0.0.1:{port}").parse().unwrap();
    let client = kube::Client::try_from(kube::Config::new(uri)).unwrap();
    let strict_cfg = LifecycleConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        "ws.nordwerk.example.org",
        DnsLabel::parse("argocd-sys", "deliveryNamespace").unwrap(),
        10,
        Duration::from_secs(5),
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(!strict_cfg.allow_missing_crds());
    let strict_inspector = KubeDetachedPruneInspector::new(client.clone(), strict_cfg.clone());

    // 1. Default production config (`allow_missing_crds == false`) MUST fail closed (Err) on Application 404.
    let err_app = strict_inspector
        .inspect_scheduler_runtime()
        .await
        .expect_err("Application 404 must fail closed when allow_missing_crds is false");
    assert!(!err_app.code().is_empty());

    // 2. Default production config MUST also fail closed (Err) on ClusterSPIFFEID 404.
    app_404.store(false, std::sync::atomic::Ordering::Relaxed);
    spiffe_404.store(true, std::sync::atomic::Ordering::Relaxed);
    let err_spiffe = strict_inspector
        .inspect_scheduler_runtime()
        .await
        .expect_err("ClusterSPIFFEID 404 must fail closed when allow_missing_crds is false");
    assert!(!err_spiffe.code().is_empty());

    // 3. Explicit `allow_missing_crds == true` tolerates missing CRDs and returns ready when no scheduler pods exist.
    app_404.store(true, std::sync::atomic::Ordering::Relaxed);
    let permissive_cfg = strict_cfg.with_allow_missing_crds(true);
    let permissive_inspector = KubeDetachedPruneInspector::new(client, permissive_cfg);
    let ok_rep = permissive_inspector
        .inspect_scheduler_runtime()
        .await
        .expect("allow_missing_crds == true should tolerate missing CRDs");
    assert!(ok_rep.ready_for_deletion);
    assert!(ok_rep.remaining_objects.is_empty());

    srv.abort();
}

#[test]
fn adapter_extra_callers_forbid_scheduler_namespace_and_spiffe_path() {
    let (mut inst, tomb, stream) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst);
    let td = inst["installation"]["core"]["trustDomain"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. `adapter.extraCallers[].namespace` starting with `scheduler-` is rejected by both adapter-doc and cross-file validation.
    let mut bad_ns_ad = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);
    bad_ns_ad["adapter"]["extraCallers"] = json!([{
        "namespace": "scheduler-schedule-ticker",
        "podSelector": {"app.kubernetes.io/name": "scheduler"}
    }]);
    let sy = serde_json::to_string_pretty(&bad_ns_ad).unwrap();
    let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
    let (_doc, ad_findings) = validate_adapter_yaml_value(
        "schema-pg-adapter",
        &sv,
        &sspans,
        "adapters/schema-pg-adapter/adapter.yaml",
        TreeSide::Head,
    );
    assert!(
        ad_findings
            .iter()
            .any(|f| f.code == "adapter-extra-caller-forbidden-namespace"),
        "expected adapter-extra-caller-forbidden-namespace for scheduler-* namespace, got {ad_findings:?}"
    );

    // 2. `adapter.extraCallers[].spiffeId` under `/stream`, `/adapter`, or `/scheduler` (case-insensitive)
    //    is rejected directly by standalone `validate_adapter_yaml_value`, while sibling `/scheduler-ops` is admitted!
    let mut sibling_ad = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);
    sibling_ad["adapter"]["extraCallers"] = json!([{
        "namespace": "host-ops",
        "podSelector": {"app": "runner"},
        "spiffeId": format!("spiffe://{td}/scheduler-ops/worker")
    }]);
    let sib_y = serde_json::to_string_pretty(&sibling_ad).unwrap();
    let (sib_v, sib_spans) = parse_strict_yaml_with_spans(&sib_y).unwrap();
    let (sib_doc, sib_f) = validate_adapter_yaml_value(
        "schema-pg-adapter",
        &sib_v,
        &sib_spans,
        "adapters/schema-pg-adapter/adapter.yaml",
        TreeSide::Head,
    );
    assert!(
        sib_doc.is_some() && sib_f.is_empty(),
        "sibling /scheduler-ops SPIFFE path must be admitted: {sib_f:?}"
    );

    for bad_sid in [
        format!("spiffe://{td}/scheduler"),
        format!("spiffe://{td}/scheduler/schedule-ticker"),
        format!("spiffe://{td}/ScHeDuLeR/schedule-ticker"),
        format!("spiffe://{td}/StReAm/versand"),
        format!("spiffe://{td}/AdApTeR/foo"),
    ] {
        let mut bad_sid_ad = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);
        bad_sid_ad["adapter"]["extraCallers"] = json!([{
            "namespace": "host-ops",
            "podSelector": {"app": "runner"},
            "spiffeId": bad_sid
        }]);
        let ay = serde_json::to_string_pretty(&bad_sid_ad).unwrap();
        let (av, aspans) = parse_strict_yaml_with_spans(&ay).unwrap();
        let (_adoc, af) = validate_adapter_yaml_value(
            "schema-pg-adapter",
            &av,
            &aspans,
            "adapters/schema-pg-adapter/adapter.yaml",
            TreeSide::Head,
        );
        assert!(
            af.iter()
                .any(|f| f.code == "adapter-extra-caller-reserved-spiffe-id"),
            "standalone validate_adapter_yaml_value must reject {bad_sid} with adapter-extra-caller-reserved-spiffe-id, got {af:?}"
        );
    }

    // 3. Cross-file validation also rejects `kernelSpiffeId` / `controllerSpiffeId` in `extraCallers[].spiffeId`.
    let mut k_sid_ad = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);
    k_sid_ad["adapter"]["extraCallers"] = json!([{
        "namespace": "host-ops",
        "podSelector": {"app": "runner"},
        "spiffeId": inst["installation"]["core"]["kernelSpiffeId"]
    }]);
    let (mut head, hf) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        None,
        None,
    );
    assert!(hf.is_empty(), "{hf:?}");
    let ay = serde_json::to_string_pretty(&k_sid_ad).unwrap();
    let (av, aspans) = parse_strict_yaml_with_spans(&ay).unwrap();
    let (adoc, af) = validate_adapter_yaml_value(
        "schema-pg-adapter",
        &av,
        &aspans,
        "adapters/schema-pg-adapter/adapter.yaml",
        TreeSide::Head,
    );
    assert!(af.is_empty(), "{af:?}");
    head.has_adapters_entries = true;
    head.present_adapter_dirs
        .insert("schema-pg-adapter".to_owned());
    head.adapters.insert(
        "schema-pg-adapter".to_owned(),
        LoadedAdapterSlot {
            has_adapter_yaml: true,
            adapter_yaml: adoc.map(|doc| LoadedDoc {
                path: "adapters/schema-pg-adapter/adapter.yaml".to_owned(),
                doc,
                spans: aspans,
            }),
            has_binding_json: false,
            binding_json: None,
            has_keys_json: false,
            keys_json: None,
        },
    );
    let findings = validate_declaration_pr(&head, &head, &ValidationOptions::default());
    assert!(
        findings
            .iter()
            .any(|f| f.code == "adapter-extra-caller-reserved-spiffe-id"),
        "expected adapter-extra-caller-reserved-spiffe-id for kernelSpiffeId, got {findings:?}"
    );
}

#[test]
fn scheduler_runtime_wiring_read_bindings_project_calls_schedules_cm_and_pg_database() {
    let (mut inst, tomb, stream) = load_nordwerk_base();
    attach_scheduler_prereqs(&mut inst);
    let td = inst["installation"]["core"]["trustDomain"]
        .as_str()
        .unwrap()
        .to_owned();
    let adapter_val = sample_adapter_yaml(&inst, "schema-pg-adapter", 8443);

    inst["installation"]["core"]["schedulers"] = json!([
        {
            "name": "ci-ticker",
            "lifecycle": "active",
            "bindings": ["z-inbound", "a-inbound"],
            "readBindings": ["z-read", "a-read"],
            "startCapabilities": ["cap-z", "cap-a"],
            "projectCapabilities": ["proj-z", "proj-a"],
            "adapters": [
                {"name": "schema-pg-adapter", "port": 8443}
            ]
        },
        {
            "name": "dormant-ticker",
            "lifecycle": "disabled",
            "bindings": ["dormant-b"],
            "readBindings": ["dormant-r"],
            "startCapabilities": ["cap-a"],
            "projectCapabilities": ["proj-a"],
            "adapters": [
                {"name": "schema-pg-adapter", "port": 8443}
            ]
        }
    ]);

    let enterprise = json!({
        "schema": "enterprise/v1",
        "enterprise": {
            "capabilities": {
                "cap-a": {"stream": "lagerplanung"},
                "cap-z": {"stream": "lagerplanung"},
                "proj-a": {"stream": "lagerplanung"},
                "proj-z": {"stream": "lagerplanung"}
            },
            "roles": {
                "operator": {"stream": "lagerplanung"}
            },
            "accounts": [],
            "adapters": {}
        }
    });

    let (mut head, parse_findings) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    assert!(
        parse_findings.is_empty(),
        "parse findings: {parse_findings:?}"
    );

    let ay = serde_json::to_string_pretty(&adapter_val).unwrap();
    let (av, aspans) = parse_strict_yaml_with_spans(&ay).unwrap();
    let (adoc, af) = validate_adapter_yaml_value(
        "schema-pg-adapter",
        &av,
        &aspans,
        "adapters/schema-pg-adapter/adapter.yaml",
        TreeSide::Head,
    );
    assert!(af.is_empty(), "{af:?}");
    head.has_adapters_entries = true;
    head.present_adapter_dirs
        .insert("schema-pg-adapter".to_owned());
    head.adapters.insert(
        "schema-pg-adapter".to_owned(),
        LoadedAdapterSlot {
            has_adapter_yaml: true,
            adapter_yaml: adoc.map(|doc| LoadedDoc {
                path: "adapters/schema-pg-adapter/adapter.yaml".to_owned(),
                doc,
                spans: aspans,
            }),
            has_binding_json: false,
            binding_json: None,
            has_keys_json: false,
            keys_json: None,
        },
    );

    // Attach ci-ticker with schedulesBundleConfigMap + external VPC PG + caConfigMap,
    // and dormant-ticker with in-cluster K8s Service PG target.
    let mut ci_sched_val = sample_scheduler_yaml(&inst, "ci-ticker");
    ci_sched_val["scheduler"]["replicas"] = json!(2);
    ci_sched_val["scheduler"]["schedulesBundleConfigMap"] = json!({
        "name": "ci-schedules-bundle",
        "key": "schedules.json"
    });
    ci_sched_val["scheduler"]["database"] = json!({
        "secret": {"name": "ci-ticker-pg-db", "key": "dsn"},
        "caConfigMap": {"name": "ci-ticker-pg-ca", "key": "ca.crt"},
        "target": {
            "host": "scheduler-pg.internal.example.invalid",
            "port": 5432,
            "cidrs": ["10.42.0.0/24", "fd00:1234::/48"]
        }
    });
    let mut dormant_sched_val = sample_scheduler_yaml(&inst, "dormant-ticker");
    dormant_sched_val["scheduler"]["database"] = json!({
        "secret": {"name": "dormant-ticker-pg-db", "key": "dsn"},
        "target": {
            "service": "ops-db/scheduler-pg",
            "port": 5432,
            "podSelector": {"app.kubernetes.io/name": "scheduler-pg"}
        }
    });

    for (sname, sval) in [
        ("ci-ticker", &ci_sched_val),
        ("dormant-ticker", &dormant_sched_val),
    ] {
        let sy = serde_json::to_string_pretty(sval).unwrap();
        let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
        let path = format!("schedulers/{sname}/scheduler.yaml");
        let (sdoc, sf) = validate_scheduler_yaml_value(sname, &sv, &sspans, &path, TreeSide::Head);
        assert!(sf.is_empty(), "scheduler {sname} parse findings: {sf:?}");
        head.has_schedulers_entries = true;
        head.present_scheduler_dirs.insert(sname.to_owned());
        head.schedulers.insert(
            sname.to_owned(),
            LoadedSchedulerSlot {
                has_scheduler_yaml: true,
                scheduler_yaml: sdoc.map(|doc| LoadedDoc {
                    path,
                    doc,
                    spans: sspans,
                }),
            },
        );
    }

    let ci_parsed = &head.schedulers["ci-ticker"]
        .scheduler_yaml
        .as_ref()
        .unwrap()
        .doc
        .scheduler;
    assert_eq!(
        ci_parsed
            .schedules_bundle_config_map
            .as_ref()
            .map(|c| (c.name.as_str(), c.key.as_str())),
        Some(("ci-schedules-bundle", "schedules.json"))
    );
    assert!(matches!(
        ci_parsed.database.as_ref().map(|d| &d.target),
        Some(SchedulerDatabaseTarget::External { port: 5432, .. })
    ));
    let dormant_parsed = &head.schedulers["dormant-ticker"]
        .scheduler_yaml
        .as_ref()
        .unwrap()
        .doc
        .scheduler;
    assert!(matches!(
        dormant_parsed.database.as_ref().map(|d| &d.target),
        Some(SchedulerDatabaseTarget::InCluster { port: 5432, .. })
    ));

    let findings = validate_declaration_pr(&head, &head, &ValidationOptions::default());
    assert!(
        findings.is_empty(),
        "expected clean check, got {findings:?}"
    );

    // Deterministic sorted Layer-2 overlay emits sorted call:"inbound" + call:"project" for active only!
    let core = head
        .installation
        .as_ref()
        .unwrap()
        .doc
        .installation
        .core
        .as_ref()
        .unwrap();
    let overlay = render_scheduler_layer2_overlay(core);
    let ticker_spiffe = scheduler_spiffe_id(&td, "ci-ticker");
    let expected_calls = json!([
        {"subject": ticker_spiffe, "call": "inbound", "capability": "", "object_type": "a-inbound"},
        {"subject": ticker_spiffe, "call": "inbound", "capability": "", "object_type": "z-inbound"},
        {"subject": ticker_spiffe, "call": "project", "capability": "proj-a", "object_type": ""},
        {"subject": ticker_spiffe, "call": "project", "capability": "proj-z", "object_type": ""},
    ]);
    assert_eq!(
        serde_json::to_value(&overlay.installation_calls).unwrap(),
        expected_calls
    );

    // Least-privilege call: "project" policy evaluation: active passes for declared projectCapabilities,
    // fails closed for undeclared capability (even if in startCapabilities), disabled/foreign fail closed,
    // and Stream SVID fails closed with 403 stream-denied!
    assert_eq!(
        evaluate_project_caller_policy(core, &ticker_spiffe, "proj-a"),
        Ok(())
    );
    assert_eq!(
        evaluate_project_caller_policy(core, &ticker_spiffe, "cap-a"),
        Err(InboundPolicyDenial::Forbidden)
    );
    assert_eq!(
        evaluate_project_caller_policy(core, &scheduler_spiffe_id(&td, "dormant-ticker"), "proj-a"),
        Err(InboundPolicyDenial::Forbidden)
    );
    assert_eq!(
        evaluate_project_caller_policy(
            core,
            &format!("spiffe://{td}/stream/lagerplanung"),
            "proj-a"
        ),
        Err(InboundPolicyDenial::StreamDenied)
    );
    assert_eq!(
        evaluate_project_caller_policy(
            core,
            "spiffe://foreign.example.net/scheduler/ci-ticker",
            "proj-a"
        ),
        Err(InboundPolicyDenial::Forbidden)
    );

    // Undeclared projectCapability in enterprise.capabilities MUST fail closed!
    let mut bad_ent = enterprise.clone();
    bad_ent["enterprise"]["capabilities"]
        .as_object_mut()
        .unwrap()
        .remove("proj-z");
    let (mut bad_head, _) = validate_set(
        &inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", bad_ent)),
        None,
    );
    bad_head.has_adapters_entries = true;
    bad_head.present_adapter_dirs = head.present_adapter_dirs.clone();
    bad_head.adapters = head.adapters.clone();
    bad_head.has_schedulers_entries = true;
    bad_head.present_scheduler_dirs = head.present_scheduler_dirs.clone();
    bad_head.schedulers = head.schedulers.clone();
    let cap_findings = validate_declaration_pr(&bad_head, &bad_head, &ValidationOptions::default());
    assert!(
        cap_findings
            .iter()
            .any(|f| f.code == "scheduler-unknown-capability" && f.message.contains("proj-z")),
        "expected scheduler-unknown-capability for proj-z, got {cap_findings:?}"
    );

    // Cross-file forbidden namespace check: targeting ANY critical platform namespace
    // (controller, delivery, kernel, gateway, telemetry, SPIRE, DNS, entry.gateway,
    // entry.dataPlaneNamespace, credentialGateway, or identity) MUST fail closed!
    let mut plat_inst = inst.clone();
    plat_inst["installation"]["host"]["dns"]["namespace"] = json!("dns-system");
    plat_inst["installation"]["core"]["adapters"]["credentialGateway"] = json!({
        "service": "cred-gw/credential-gateway",
        "port": 9443,
        "podSelector": {"app.kubernetes.io/name": "credential-gateway"},
        "gatewayName": "cred-gw"
    });
    let (mut plat_head, plat_pf) = validate_set(
        &plat_inst,
        &tomb,
        &[("lagerplanung", stream.clone())],
        Some(("enterprise/nordwerk.yaml", enterprise.clone())),
        None,
    );
    assert!(plat_pf.is_empty(), "plat_inst parse findings: {plat_pf:?}");
    plat_head.has_adapters_entries = true;
    plat_head.present_adapter_dirs = head.present_adapter_dirs.clone();
    plat_head.adapters = head.adapters.clone();
    plat_head.has_schedulers_entries = true;
    plat_head.present_scheduler_dirs = head.present_scheduler_dirs.clone();
    plat_head.schedulers = head.schedulers.clone();

    let first_seg = |v: &serde_json::Value| -> String {
        v.as_str().unwrap().split('/').next().unwrap().to_owned()
    };
    let forbidden_platform_namespaces = [
        (
            "controller",
            plat_inst["installation"]["controller"]["namespace"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
        (
            "delivery",
            plat_inst["installation"]["delivery"]["namespace"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
        (
            "entry.gateway",
            first_seg(&plat_inst["installation"]["entry"]["gateway"]),
        ),
        (
            "entry.dataPlaneNamespace",
            plat_inst["installation"]["entry"]["dataPlaneNamespace"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
        ("host.dns", "dns-system".to_owned()),
        (
            "core.kernel",
            first_seg(&plat_inst["installation"]["core"]["kernel"]["service"]),
        ),
        (
            "core.gateway",
            first_seg(&plat_inst["installation"]["core"]["gateway"]["service"]),
        ),
        (
            "core.telemetry",
            first_seg(&plat_inst["installation"]["core"]["telemetry"]["service"]),
        ),
        (
            "core.spire",
            first_seg(&plat_inst["installation"]["core"]["spiffeTrustBundleConfigMap"]),
        ),
        ("core.credentialGateway", "cred-gw".to_owned()),
    ];
    for (ns_role, bad_ns) in &forbidden_platform_namespaces {
        let mut bad_db_sched = dormant_sched_val.clone();
        bad_db_sched["scheduler"]["database"]["target"]["service"] = json!(format!("{bad_ns}/pg"));
        let sy = serde_json::to_string_pretty(&bad_db_sched).unwrap();
        let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
        let (sdoc, sf) = validate_scheduler_yaml_value(
            "dormant-ticker",
            &sv,
            &sspans,
            "schedulers/dormant-ticker/scheduler.yaml",
            TreeSide::Head,
        );
        assert!(
            sf.is_empty(),
            "single-file parse should pass for {ns_role} ({bad_ns}): {sf:?}"
        );
        let mut ns_head = plat_head.clone();
        ns_head.schedulers.insert(
            "dormant-ticker".to_owned(),
            LoadedSchedulerSlot {
                has_scheduler_yaml: true,
                scheduler_yaml: sdoc.map(|doc| LoadedDoc {
                    path: "schedulers/dormant-ticker/scheduler.yaml".to_owned(),
                    doc,
                    spans: sspans,
                }),
            },
        );
        let ns_findings =
            validate_declaration_pr(&ns_head, &ns_head, &ValidationOptions::default());
        assert!(
            ns_findings
                .iter()
                .any(|f| f.code == "scheduler-database-forbidden-namespace"),
            "expected scheduler-database-forbidden-namespace for {ns_role} ({bad_ns}), got {ns_findings:?}"
        );
    }

    // Negative single-file scheduler.yaml validation checks.
    let bad_cases: [(&str, serde_json::Value, &str); 9] = [
        (
            "reserved-bundle-cm",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["schedulesBundleConfigMap"]["name"] = json!("scheduler-config");
                v
            },
            "scheduler-reserved-configmap",
        ),
        (
            "cm-collision",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["caConfigMap"]["name"] = json!("ci-schedules-bundle");
                v
            },
            "scheduler-configmap-collision",
        ),
        (
            "secret-missing-suffix",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["secret"]["name"] = json!("plain-secret");
                v
            },
            "scheduler-database-secret-name",
        ),
        (
            "plaintext-dsn-field",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["dsn"] = json!("postgres://u:p@h/db");
                v
            },
            "schema-unknown-property",
        ),
        (
            "public-cidr",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["target"]["cidrs"] = json!(["8.8.8.0/24"]);
                v
            },
            "scheduler-database-invalid-cidr",
        ),
        (
            "non-canonical-cidr",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["target"]["cidrs"] = json!(["10.42.0.1/24"]);
                v
            },
            "scheduler-database-invalid-cidr",
        ),
        (
            "mixed-target-modes",
            {
                let mut v = ci_sched_val.clone();
                v["scheduler"]["database"]["target"]["service"] = json!("ops-db/pg");
                v
            },
            "scheduler-database-target-mode",
        ),
        (
            "stream-namespace-target",
            {
                let mut v = dormant_sched_val.clone();
                v["scheduler"]["database"]["target"]["service"] = json!("stream-alpha/pg");
                v
            },
            "scheduler-database-forbidden-namespace",
        ),
        (
            "reserved-selector-key",
            {
                let mut v = dormant_sched_val.clone();
                v["scheduler"]["database"]["target"]["podSelector"] =
                    json!({"io.cilium.k8s.policy.cluster": "default"});
                v
            },
            "scheduler-database-reserved-selector-key",
        ),
    ];
    for (label, bad_val, expected_code) in bad_cases {
        let sname = bad_val["scheduler"]["name"].as_str().unwrap().to_owned();
        let sy = serde_json::to_string_pretty(&bad_val).unwrap();
        let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
        let (doc, f) = validate_scheduler_yaml_value(
            &sname,
            &sv,
            &sspans,
            &format!("schedulers/{sname}/scheduler.yaml"),
            TreeSide::Head,
        );
        assert!(doc.is_none(), "case {label} should fail closed");
        assert!(
            f.iter().any(|x| x.code == expected_code),
            "case {label}: expected {expected_code}, got {f:?}"
        );
    }
}

#[test]
fn scheduler_view_object_types_single_writer_overlay_and_kernel_parity() {
    let (inst_base, tomb, _stream_base) = load_nordwerk_base();
    let mut inst_with_vot = inst_base.clone();
    attach_scheduler_prereqs(&mut inst_with_vot);
    inst_with_vot["installation"]["core"]["schedulers"] = json!([
        {
            "name": "stock-ticker",
            "lifecycle": "active",
            "bindings": ["state-events"],
            "startCapabilities": ["check-deadlines"],
            "viewObjectTypes": ["ex:Contract", "ex:Asset"],
            "adapters": [{"name": "schema-pg-adapter", "port": 8443}]
        }
    ]);
    let sched_no_vot = sample_scheduler_yaml(&inst_base, "stock-ticker");
    let adapter_val = sample_adapter_yaml(&inst_base, "schema-pg-adapter", 8443);

    let build_set = |inst_v: &serde_json::Value,
                     sched_v: &serde_json::Value,
                     kgen_v: Option<serde_json::Value>| {
        let (mut set, pf) = validate_set(inst_v, &tomb, &[], None, kgen_v);
        assert!(pf.is_empty(), "base parse failed: {pf:?}");

        let ay = serde_json::to_string_pretty(&adapter_val).unwrap();
        let (av, aspans) = parse_strict_yaml_with_spans(&ay).unwrap();
        let (adoc, af) = validate_adapter_yaml_value(
            "schema-pg-adapter",
            &av,
            &aspans,
            "adapters/schema-pg-adapter/adapter.yaml",
            TreeSide::Head,
        );
        assert!(af.is_empty(), "adapter parse failed: {af:?}");
        set.has_adapters_entries = true;
        set.adapters.insert(
            "schema-pg-adapter".to_owned(),
            LoadedAdapterSlot {
                has_adapter_yaml: true,
                adapter_yaml: adoc.map(|doc| LoadedDoc {
                    path: "adapters/schema-pg-adapter/adapter.yaml".to_owned(),
                    doc,
                    spans: aspans,
                }),
                has_binding_json: false,
                binding_json: None,
                has_keys_json: false,
                keys_json: None,
            },
        );

        let sy = serde_json::to_string_pretty(sched_v).unwrap();
        let (sv, sspans) = parse_strict_yaml_with_spans(&sy).unwrap();
        let (sdoc, sf) = validate_scheduler_yaml_value(
            "stock-ticker",
            &sv,
            &sspans,
            "schedulers/stock-ticker/scheduler.yaml",
            TreeSide::Head,
        );
        assert!(sf.is_empty(), "scheduler parse failed: {sf:?}");
        set.has_schedulers_entries = true;
        set.schedulers.insert(
            "stock-ticker".to_owned(),
            LoadedSchedulerSlot {
                has_scheduler_yaml: true,
                scheduler_yaml: sdoc.map(|doc| LoadedDoc {
                    path: "schedulers/stock-ticker/scheduler.yaml".to_owned(),
                    doc,
                    spans: sspans,
                }),
            },
        );
        set
    };

    // 1. Positive: viewObjectTypes declared on installation.core.schedulers[] -> Layer-2 overlay emits sorted call:"view".
    let set_inst_vot = build_set(&inst_with_vot, &sched_no_vot, None);
    let f1 = validate_declaration_pr(&set_inst_vot, &set_inst_vot, &ValidationOptions::default());
    assert!(
        !f1.iter().any(|f| f.code.contains("scheduler")),
        "expected no scheduler findings for installation-sourced viewObjectTypes, got {f1:?}"
    );
    let inst_doc = &set_inst_vot.installation.as_ref().unwrap().doc;
    let core_doc = inst_doc.installation.core.as_ref().unwrap();
    let overlay = render_scheduler_layer2_overlay(core_doc);
    let view_calls: Vec<_> = overlay
        .installation_calls
        .iter()
        .filter(|c| c.call == "view")
        .collect();
    assert_eq!(view_calls.len(), 2);
    assert_eq!(view_calls[0].object_type, "ex:Asset");
    assert_eq!(view_calls[1].object_type, "ex:Contract");

    // 2. Negative: viewObjectTypes is strictly forbidden in schedulers/<name>/scheduler.yaml (W6 single writer).
    let mut sched_with_vot = sched_no_vot.clone();
    sched_with_vot["scheduler"]["viewObjectTypes"] = json!(["ex:Contract", "ex:Asset"]);
    let sy_bad = serde_json::to_string_pretty(&sched_with_vot).unwrap();
    let (sv_bad, sspans_bad) = parse_strict_yaml_with_spans(&sy_bad).unwrap();
    let (sdoc_bad, sf_bad) = validate_scheduler_yaml_value(
        "stock-ticker",
        &sv_bad,
        &sspans_bad,
        "schedulers/stock-ticker/scheduler.yaml",
        TreeSide::Head,
    );
    assert!(
        sdoc_bad.is_none() && sf_bad.iter().any(|f| f.code == "schema-unknown-property"),
        "scheduler.yaml viewObjectTypes must fail closed with schema-unknown-property, got {sf_bad:?}"
    );

    // 3. Cross-file kernel object-view parity: matching over:"object" views (including stockOnly: true) pass,
    //    undeclared objectType fails closed!
    let kgen_val = json!({
        "declarations": {
            "authority": {
                "capabilities": [],
                "rows": []
            },
            "views": [
                {
                    "view": "stock-contract",
                    "over": "object",
                    "objectType": "ex:Contract",
                    "fields": ["id"],
                    "stockOnly": true
                },
                {
                    "view": "stock-asset",
                    "over": "object",
                    "objectType": "ex:Asset",
                    "fields": ["id"],
                    "stockOnly": true
                }
            ]
        }
    });

    let set_kgen_ok = build_set(&inst_with_vot, &sched_no_vot, Some(kgen_val.clone()));
    let f_kgen_ok =
        validate_declaration_pr(&set_kgen_ok, &set_kgen_ok, &ValidationOptions::default());
    assert!(
        !f_kgen_ok.iter().any(|f| f.code.contains("scheduler")),
        "expected valid kernel object-view parity to pass, got {f_kgen_ok:?}"
    );

    let mut inst_ghost_vot = inst_with_vot.clone();
    inst_ghost_vot["installation"]["core"]["schedulers"][0]["viewObjectTypes"] =
        json!(["ex:Ghost"]);
    let set_inst_ghost = build_set(&inst_ghost_vot, &sched_no_vot, Some(kgen_val));
    let f_ig = validate_declaration_pr(
        &set_inst_ghost,
        &set_inst_ghost,
        &ValidationOptions::default(),
    );
    assert!(
        f_ig.iter()
            .any(|f| f.code == "scheduler-unknown-view-object-type"),
        "expected scheduler-unknown-view-object-type from installation.yaml, got {f_ig:?}"
    );

    // 4. Single-file installation.yaml negative validation for viewObjectTypes.
    let too_many_vots: Vec<String> = (0..17).map(|i| format!("ex:T{i:02}")).collect();
    for (label, bad_vots) in [
        ("missing-colon", json!(["Contract"])),
        ("invalid-char", json!(["ex:Bad Type"])),
        ("duplicate", json!(["ex:Asset", "ex:Asset"])),
        ("too-many-17", json!(too_many_vots)),
        ("too-long-97", json!([format!("ex:{}", "A".repeat(94))])),
        ("non-string", json!([42])),
        ("null", json!(null)),
    ] {
        let mut bad_inst = inst_with_vot.clone();
        bad_inst["installation"]["core"]["schedulers"][0]["viewObjectTypes"] = bad_vots;
        let iy = serde_json::to_string_pretty(&bad_inst).unwrap();
        let (iv, ispans) = parse_strict_yaml_with_spans(&iy).unwrap();
        let (doc, f) =
            validate_installation_value(&iv, &ispans, "installation.yaml", TreeSide::Head);
        assert!(
            doc.is_none() && !f.is_empty(),
            "invalid installation.yaml viewObjectTypes case `{label}` must fail closed"
        );
    }
}
