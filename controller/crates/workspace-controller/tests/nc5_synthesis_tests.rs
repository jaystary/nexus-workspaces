//! Offline verification for Path-A NC-5 standing Kata synthesis Streams and air-gapped
//! push-broker OCR worker (`#166`, `SPEC.md` §8.7 `WS-NC-5`, `W59`–`W65`).
//!
//! Feature: WS-NC-5
//!
//! Covers:
//! 1. `workspace-controller check` passes cleanly on `fixtures/nc5-synthesis/` (`synth-normal`,
//!    `synth-vertraulich`, `ocr-worker` with `pushBroker`, `budgets.yaml`) using the unchanged
//!    `schemas/stream.schema.json`.
//! 2. Fail-closed validation refusals when `ocr-worker` weakens `pushBroker` (`usesKernel: true`,
//!    `modelTokensPerDay > 0`, `runtime: standard`) or omits an epic budget in `budgets.yaml`.
//! 3. `BudgetReconciler` (`W62`/`W63`) halts synthesis `batch/v1` Job workload pods on
//!    `synth-normal` (`boardItem: 41`) and `synth-vertraulich` (`boardItem: 42`) when their shared
//!    `ALLOC-NC5-SYNTH` monthly budget hits 100%, applies `ResourceQuota/workspace-budget-suspend`
//!    (`PriorityClass In [workspace-workload]`, `pods: 0`) + `429` gateway policy + K5/K4 quiesce,
//!    never mutates `streams/*.yaml` or control-plane/PVCs, and leaves `ocr-worker` (`boardItem: 43`)
//!    unaffected.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers and assertions"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use workspace_controller::budget::{
    BUDGET_SUSPEND_QUOTA_NAME, BudgetClusterOps, BudgetConfig, BudgetError, BudgetGatewayConfig,
    BudgetGitOps, BudgetQuiesceOps, BudgetReconciler, BudgetStatusCache, BudgetStreamInfo,
    GatewayBudgetMode, SuspendQuotaRecord, build_suspend_quota_manifest,
};
use workspace_controller::check::{CheckStatus, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_model::budgets::{
    BudgetCurrency, BudgetState, DEFAULT_SPEND_MAX_AGE_SECS, parse_rfc3339_utc_epoch_secs,
};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn copy_nc5_declarations(dst: &Path) {
    let src = repo_root().join("fixtures/nc5-synthesis");
    fs::create_dir_all(dst.join("streams")).expect("mkdir streams");
    for file in ["installation.yaml", "tombstones.yaml", "budgets.yaml"] {
        fs::copy(src.join(file), dst.join(file)).expect("copy root yaml");
    }
    for entry in fs::read_dir(src.join("streams")).expect("read streams") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            fs::copy(&path, dst.join("streams").join(path.file_name().unwrap()))
                .expect("copy stream yaml");
        }
    }
}

#[test]
fn nc5_synthesis_fixture_passes_check_and_refuses_weakened_push_broker_or_missing_budget() {
    let root = temp_dir("ws-nc5-check");
    let base = root.join("base");
    let head = root.join("head");
    copy_nc5_declarations(&base);
    copy_nc5_declarations(&head);

    // 1. Clean PR passes.
    let ok = run_check(&CheckArgs {
        base: base.clone(),
        head: head.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })
    .expect("run_check");
    assert_eq!(ok.status, CheckStatus::Ok, "findings: {:?}", ok.findings);

    // 2. Bootstrap PR (empty base -> full NC-5 head) passes.
    let empty_base = root.join("empty-base");
    fs::create_dir_all(&empty_base).expect("mkdir empty-base");
    let boot = run_check(&CheckArgs {
        base: empty_base,
        head: head.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })
    .expect("bootstrap run_check");
    assert_eq!(
        boot.status,
        CheckStatus::Ok,
        "findings: {:?}",
        boot.findings
    );

    // 3. Negative: weakening ocr-worker `usesKernel: false` -> `true`, `modelTokensPerDay: 0` -> `1`,
    //    or `runtime: sandboxed` -> `default` all fail closed with pushBroker validation findings.
    for (case, from, to, expected_code) in [
        (
            "bad-kernel",
            "usesKernel: false",
            "usesKernel: true",
            "push-broker-forbids-kernel-egress",
        ),
        (
            "bad-tokens",
            "modelTokensPerDay: 0",
            "modelTokensPerDay: 1",
            "push-broker-requires-zero-model-tokens",
        ),
        (
            "bad-runtime",
            "runtime: sandboxed",
            "runtime: default",
            "push-broker-requires-sandboxed-runtime",
        ),
    ] {
        let bad_dir = root.join(case);
        copy_nc5_declarations(&bad_dir);
        let ocr_p = bad_dir.join("streams/ocr-worker.yaml");
        fs::write(
            &ocr_p,
            fs::read_to_string(&ocr_p).unwrap().replace(from, to),
        )
        .unwrap();
        let res = run_check(&CheckArgs {
            base: base.clone(),
            head: bad_dir,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .expect("negative pushBroker check");
        assert_eq!(res.status, CheckStatus::Failed, "{case} must fail closed");
        assert!(
            res.findings.iter().any(|f| f.code == expected_code),
            "{case}: expected `{expected_code}`, got {:?}",
            res.findings
        );
    }

    // 4. Negative: removing `boardItem: 42` (`synth-vertraulich`) from budgets.yaml fails closed.
    let bad_budget = root.join("bad-budget");
    copy_nc5_declarations(&bad_budget);
    let bpath = bad_budget.join("budgets.yaml");
    fs::write(
        &bpath,
        fs::read_to_string(&bpath).unwrap().replace(
            "    - boardItem: 42\n      allocationKey: ALLOC-NC5-SYNTH\n      monthlyBudgetCents: 150000\n",
            "",
        ),
    )
    .unwrap();
    let res_budget = run_check(&CheckArgs {
        base,
        head: bad_budget,
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    })
    .expect("bad_budget check");
    assert_eq!(res_budget.status, CheckStatus::Failed);
    assert!(
        res_budget
            .findings
            .iter()
            .any(|f| f.code == "epic-budget-missing"),
        "expected epic-budget-missing, got {:?}",
        res_budget.findings
    );

    let _ = fs::remove_dir_all(&root);
}

#[derive(Default)]
struct Nc5MockClusterState {
    streams: Vec<BudgetStreamInfo>,
    spend_cm_json: Option<String>,
    suspend_quotas: BTreeMap<String, SuspendQuotaRecord>,
    gateway_policies: BTreeMap<String, (bool, GatewayBudgetMode)>,
    internal_gateway_policies: BTreeMap<String, (bool, GatewayBudgetMode)>,
    /// Simulated active synthesis `batch/v1` Job workload pods in each Stream namespace.
    synced_job_pods: BTreeMap<String, usize>,
    deleted_pod_calls: Vec<(String, i64)>,
}

struct Nc5MockCluster {
    state: Arc<Mutex<Nc5MockClusterState>>,
}

impl BudgetClusterOps for Nc5MockCluster {
    async fn list_streams(&self) -> Result<Vec<BudgetStreamInfo>, BudgetError> {
        Ok(self.state.lock().unwrap().streams.clone())
    }

    async fn read_spend_config_map(
        &self,
        _namespace: &str,
        _name: &str,
    ) -> Result<Option<String>, BudgetError> {
        Ok(self.state.lock().unwrap().spend_cm_json.clone())
    }

    async fn get_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> Result<Option<SuspendQuotaRecord>, BudgetError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .suspend_quotas
            .get(stream.as_str())
            .cloned())
    }

    async fn apply_suspend_quota(
        &self,
        stream: &StreamName,
        record: &SuspendQuotaRecord,
    ) -> Result<(), BudgetError> {
        let manifest = build_suspend_quota_manifest(
            stream,
            "ws.eichenwerk.example.org",
            "eichenwerk-eu",
            record,
        );
        assert_eq!(manifest["metadata"]["name"], BUDGET_SUSPEND_QUOTA_NAME);
        assert_eq!(manifest["spec"]["hard"]["pods"], "0");
        self.state
            .lock()
            .unwrap()
            .suspend_quotas
            .insert(stream.as_str().to_owned(), record.clone());
        Ok(())
    }

    async fn delete_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .suspend_quotas
            .remove(stream.as_str())
            .is_some())
    }

    async fn delete_synced_workload_pods(
        &self,
        stream: &StreamName,
        grace_period_secs: i64,
    ) -> Result<usize, BudgetError> {
        let mut st = self.state.lock().unwrap();
        st.deleted_pod_calls
            .push((stream.as_str().to_owned(), grace_period_secs));
        Ok(st.synced_job_pods.remove(stream.as_str()).unwrap_or(0))
    }

    async fn apply_gateway_budget_policy(
        &self,
        stream: &StreamName,
        hosted_models_allowed: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        self.state
            .lock()
            .unwrap()
            .gateway_policies
            .insert(stream.as_str().to_owned(), (hosted_models_allowed, mode));
        Ok(())
    }

    async fn delete_gateway_budget_policy(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .gateway_policies
            .remove(stream.as_str())
            .is_some())
    }

    async fn apply_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
        hosted_models_allowed: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        self.state
            .lock()
            .unwrap()
            .internal_gateway_policies
            .insert(stream.as_str().to_owned(), (hosted_models_allowed, mode));
        Ok(())
    }

    async fn delete_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
    ) -> Result<bool, BudgetError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .internal_gateway_policies
            .remove(stream.as_str())
            .is_some())
    }
}

#[derive(Default)]
struct Nc5MockGitState {
    budgets_yaml: Option<String>,
    comments: BTreeMap<(String, u64), Vec<String>>,
}

struct Nc5MockGit {
    state: Arc<Mutex<Nc5MockGitState>>,
}

impl BudgetGitOps for Nc5MockGit {
    async fn fetch_budgets_yaml(&self, _branch: &str) -> Result<Option<String>, BudgetError> {
        Ok(self.state.lock().unwrap().budgets_yaml.clone())
    }

    async fn list_epic_comment_bodies(
        &self,
        board_repo: &str,
        board_item: u64,
    ) -> Result<Vec<String>, BudgetError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .comments
            .get(&(board_repo.to_owned(), board_item))
            .cloned()
            .unwrap_or_default())
    }

    async fn post_epic_comment(
        &self,
        board_repo: &str,
        board_item: u64,
        body: &str,
    ) -> Result<(), BudgetError> {
        self.state
            .lock()
            .unwrap()
            .comments
            .entry((board_repo.to_owned(), board_item))
            .or_default()
            .push(body.to_owned());
        Ok(())
    }
}

#[derive(Default)]
struct Nc5MockQuiesceState {
    drained: bool,
    quiesced_streams: Vec<String>,
    resumed_streams: Vec<String>,
}

struct Nc5MockQuiesce {
    state: Arc<Mutex<Nc5MockQuiesceState>>,
}

impl BudgetQuiesceOps for Nc5MockQuiesce {
    async fn stream_quiesce(&self, _factory: &str, stream: &str) -> Result<(), BudgetError> {
        self.state
            .lock()
            .unwrap()
            .quiesced_streams
            .push(stream.to_owned());
        Ok(())
    }

    async fn stream_open_drained(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<bool, BudgetError> {
        Ok(self.state.lock().unwrap().drained)
    }

    async fn stream_resume(&self, _factory: &str, stream: &str) -> Result<(), BudgetError> {
        self.state
            .lock()
            .unwrap()
            .resumed_streams
            .push(stream.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn budget_reconciler_halts_nc5_synthesis_jobs_on_shared_allocation_exhaustion() {
    let fixture_dir = repo_root().join("fixtures/nc5-synthesis");
    let budgets_yaml = fs::read_to_string(fixture_dir.join("budgets.yaml")).unwrap();

    let synth_normal = StreamName::parse("synth-normal").unwrap();
    let synth_vert = StreamName::parse("synth-vertraulich").unwrap();
    let ocr_worker = StreamName::parse("ocr-worker").unwrap();

    // Shared ALLOC-NC5-SYNTH cap is 250000 cents (2500 EUR):
    // epic 41 = 110000 (< 120000 individual) + epic 42 = 140000 (< 150000 individual) => 250000 == 100% shared cap!
    // epic 43 (ocr-worker, ALLOC-NC5-OCR cap 80000) = 15000 => 18.75% OK.
    let mtd_json = serde_json::json!({
        "schema": "workspace-epic-spend/v1",
        "installation": "eichenwerk-eu",
        "month": "2026-11",
        "asOf": "2026-11-28T05:00:00Z",
        "checkedAt": "2026-11-28T05:00:00Z",
        "throughDate": "2026-11-27",
        "currency": "EUR",
        "provisional": true,
        "complete": true,
        "refusedCalls": 0,
        "epics": [
            {
                "boardRepo": "eichenwerk/declarations",
                "boardItem": 41,
                "totalCents": 110_000,
                "computeCents": 50_000,
                "volumesCents": 0,
                "snapshotsCents": 0,
                "modelCents": 60_000,
                "inputTokens": 100_000,
                "cachedInputTokens": 0,
                "outputTokens": 50_000,
                "complete": true,
                "refusedCalls": 0
            },
            {
                "boardRepo": "eichenwerk/declarations",
                "boardItem": 42,
                "totalCents": 140_000,
                "computeCents": 60_000,
                "volumesCents": 0,
                "snapshotsCents": 0,
                "modelCents": 80_000,
                "inputTokens": 150_000,
                "cachedInputTokens": 0,
                "outputTokens": 70_000,
                "complete": true,
                "refusedCalls": 0
            },
            {
                "boardRepo": "eichenwerk/declarations",
                "boardItem": 43,
                "totalCents": 15_000,
                "computeCents": 15_000,
                "volumesCents": 0,
                "snapshotsCents": 0,
                "modelCents": 0,
                "inputTokens": 0,
                "cachedInputTokens": 0,
                "outputTokens": 0,
                "complete": true,
                "refusedCalls": 0
            }
        ]
    })
    .to_string();

    let cluster_state = Arc::new(Mutex::new(Nc5MockClusterState {
        streams: vec![
            BudgetStreamInfo {
                name: synth_normal.clone(),
                namespace: "stream-synth-normal".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(41),
                model_tokens_per_day: Some(5_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: synth_vert.clone(),
                namespace: "stream-synth-vertraulich".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(42),
                model_tokens_per_day: Some(5_000_000),
                hosted_models_allowed: false,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: ocr_worker.clone(),
                namespace: "stream-ocr-worker".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(43),
                model_tokens_per_day: Some(0),
                hosted_models_allowed: false,
                is_push_broker: true,
            },
        ],
        spend_cm_json: Some(mtd_json),
        synced_job_pods: BTreeMap::from([
            ("synth-normal".to_owned(), 2),
            ("synth-vertraulich".to_owned(), 2),
            ("ocr-worker".to_owned(), 2),
        ]),
        ..Default::default()
    }));

    let git_state = Arc::new(Mutex::new(Nc5MockGitState {
        budgets_yaml: Some(budgets_yaml),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(Nc5MockQuiesceState {
        drained: true,
        ..Default::default()
    }));
    let cache = BudgetStatusCache::new();
    let cfg = BudgetConfig {
        installation_name: DnsLabel::parse("eichenwerk-eu", "inst").unwrap(),
        factory_name: "eichenwerk".to_owned(),
        label_prefix: "ws.eichenwerk.example.org".to_owned(),
        required: true,
        spend_cm_namespace: DnsLabel::parse("kosten", "ns").unwrap(),
        spend_cm_name: "workspace-epic-spend".to_owned(),
        default_board_repo: "eichenwerk/declarations".to_owned(),
        declaration_branch: "main".to_owned(),
        reconcile_interval: Duration::from_secs(60),
        spend_max_age: Duration::from_secs(DEFAULT_SPEND_MAX_AGE_SECS),
        pod_grace_period_secs: 30,
        gateway: Some(BudgetGatewayConfig {
            gateway_namespace: DnsLabel::parse("edge-gw", "gw").unwrap(),
            trust_domain: "trust.eichenwerk.example.org".to_owned(),
            rls_service_name: "ew-token-rls".to_owned(),
            rls_service_port: 8081,
            rls_domain: "ew-tokens".to_owned(),
            installation_tokens_per_day: 20_000_000,
            internal_kernel_spiffe_id: Some(
                "spiffe://trust.eichenwerk.example.org/core/kernel".to_owned(),
            ),
        }),
    };

    let reconciler = BudgetReconciler::new(
        cfg,
        Nc5MockCluster {
            state: Arc::clone(&cluster_state),
        },
        Nc5MockGit {
            state: Arc::clone(&git_state),
        },
        Nc5MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );
    let now = parse_rfc3339_utc_epoch_secs("2026-11-28T06:00:00Z").unwrap();
    let outcome = reconciler.reconcile_once(now).await.unwrap();
    assert_eq!(outcome.streams_evaluated, 3);
    assert_eq!(outcome.streams_suspended, 2);
    assert_eq!(outcome.pods_deleted, 4);

    // 1. Both synth-normal and synth-vertraulich are suspended (W62/W63) with suspend quota,
    //    429 external & internal gateway policies, K5 quiesce, and synthesis Job workload pods deleted.
    {
        let st = cluster_state.lock().unwrap();
        for (sname, hosted) in [(&synth_normal, true), (&synth_vert, false)] {
            assert!(
                st.suspend_quotas.contains_key(sname.as_str()),
                "{sname} must have workspace-budget-suspend ResourceQuota"
            );
            assert_eq!(
                st.gateway_policies.get(sname.as_str()),
                Some(&(hosted, GatewayBudgetMode::Suspended429)),
                "{sname} must enforce 429 on model-gateway preserving hosted_models_allowed={hosted}"
            );
            assert_eq!(
                st.internal_gateway_policies.get(sname.as_str()),
                Some(&(hosted, GatewayBudgetMode::Suspended429)),
                "{sname} must enforce 429 on model-gateway-internal"
            );
            assert!(
                !st.synced_job_pods.contains_key(sname.as_str()),
                "{sname} synthesis Job workload pods must be terminated"
            );
            let card = cache.get(sname).expect("card");
            assert_eq!(card.state, BudgetState::Suspended);
            assert_eq!(card.currency, Some(BudgetCurrency::Eur));
        }

        // 2. ocr-worker (epic 43, separate ALLOC-NC5-OCR) remains healthy and untouched.
        assert!(!st.suspend_quotas.contains_key("ocr-worker"));
        assert!(!st.gateway_policies.contains_key("ocr-worker"));
        assert!(!st.internal_gateway_policies.contains_key("ocr-worker"));
        assert_eq!(st.synced_job_pods.get("ocr-worker"), Some(&2));
    }
    assert_eq!(cache.get(&ocr_worker).unwrap().state, BudgetState::Ok);
    {
        let qs = quiesce_state.lock().unwrap();
        assert!(qs.quiesced_streams.iter().any(|s| s == "synth-normal"));
        assert!(qs.quiesced_streams.iter().any(|s| s == "synth-vertraulich"));
        assert!(!qs.quiesced_streams.iter().any(|s| s == "ocr-worker"));
    }

    // 3. BudgetReconciler posted idempotent suspension comments on epics 41 and 42 (not 43).
    {
        let gs = git_state.lock().unwrap();
        assert_eq!(
            gs.comments
                .get(&("eichenwerk/declarations".to_owned(), 41))
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            gs.comments
                .get(&("eichenwerk/declarations".to_owned(), 42))
                .map(Vec::len),
            Some(1)
        );
        assert!(
            !gs.comments
                .contains_key(&("eichenwerk/declarations".to_owned(), 43))
        );
    }
}
