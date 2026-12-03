//! End-to-end offline verification of monthly epic budgets & enforcement (`#137`, `SPEC.md` §§4.3,
//! 4.6, 5.6, 5.8, 9.5 B10, 9.8; `W59`–`W65`).
//!
//! Feature: WS-COST-6
//!
//! Covers:
//! 1. `workspace-controller check` CLI parity on root `budgets.yaml`:
//!    - valid budget file passes,
//!    - missing `budgets.yaml` when `installation.budgets.required: true` -> `budgets-file-missing`,
//!    - Stream without epic budget -> `epic-budget-missing`,
//!    - missing `allocationKey` / invalid currency / `budgets.yml` -> refused fail-closed,
//!    - `singleWriter: enterprise` without `installation.core` -> `budgets-enterprise-requires-core`,
//!    - budget raise without approval -> `budget-raise-approval-missing`,
//!    - self-approval (`requestedBy == approvedBy`) -> `budget-raise-self-approval`,
//!    - reused merge-base approval -> `budget-raise-approval-reused`,
//!    - fresh four-eyes approval (`requestedBy != approvedBy`, distinct from merge base) -> passes,
//!    - shared `allocations[]` cap raise also enforces fresh four-eyes approval.
//! 2. `PrGatePipeline` integration:
//!    - when `installation.budgets.required: true`, Stream naming a `taskLabel` issue fails with
//!      `board-item-not-epic` (`W60`), including when enabling `budgets.required: true` on an
//!      existing task-bound Stream;
//!    - Stream naming an `epicLabel` issue passes and emits `"budgets.yaml"` in
//!      `CodeGateRequest.objects` (`stream = installation.name`, `task = betrieb`).
//! 3. Leader-gated `BudgetReconciler` (deterministic mocks for K8s, Forgejo, and K5/K4 quiesce):
//!    - 79% spend -> zero comments, zero quota, zero suspension, connect cache shows `ok`;
//!    - 80% spend -> posts ONE impersonal comment containing
//!      `<!-- workspace-budget-warning:<inst>:<month>:<item> -->` with zero person names; second
//!      tick AND a brand-new `BudgetReconciler` instance (restart/failover) post ZERO duplicates;
//!    - 100% spend -> applies `AgentgatewayPolicy/workspace-budget-stream-<name>` (`429`), applies
//!      `ResourceQuota/workspace-budget-suspend` (`PriorityClass In [workspace-workload]`, `pods: 0`),
//!      calls K5 `stream-quiesce` + K4 `stream-open` (`drained == false` holds pod deletion; once
//!      `drained == true`, deletes synced workload pods while never touching control plane or PVCs),
//!      never wakes/deletes `sleeping` Streams, never edits `streams/<name>.yaml`;
//!    - shared `allocationKey` cap in `budgets.allocations[]` suspends epic even when individual
//!      epic spend is below 100%;
//!    - intra-month token-cap projection between daily statements tightens gateway token cap via
//!      `mtd.priceTable` and removes override when remaining budget fits;
//!    - four-eyes-approved budget raise auto-lifts suspension (calls K5 `stream-resume`, deletes
//!      suspend quota & 429 policy);
//!    - UTC calendar-month turn (`"2026-12"` vs `"2026-11"` `mtd.json`) resets spend to 0 and
//!      auto-lifts suspension;
//!    - planted spend statement for another epic leaves unaffected Streams untouched;
//!    - planted spend statement for a foreign installation fails closed with zero cluster/Git mutations.
//! 4. `ConnectServer` HTTP integration with `BudgetStatusCache`:
//!    - serves `GET /` showing epic `#17`, opaque `allocationKey`, monthly budget & MTD spend,
//!      provisional label, `budget: warning` / `budget: suspended` chips & notices, escaped XSS,
//!      zero `<script>`, and zero person names.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers and assertions"
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use workspace_controller::budget::{
    BUDGET_SUSPEND_QUOTA_NAME, BudgetClusterOps, BudgetConfig, BudgetError, BudgetGatewayConfig,
    BudgetGitOps, BudgetQuiesceOps, BudgetReconciler, BudgetStatusCache, BudgetStreamInfo,
    GatewayBudgetMode, StreamBudgetCard, SuspendQuotaRecord, budget_gateway_policy_name,
    build_gateway_budget_policy_manifest, build_suspend_quota_manifest, incomplete_comment_marker,
    stale_comment_marker, suspended_comment_marker, warning_comment_marker,
};
use workspace_controller::check::{CheckStatus, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::connect::server::ConnectServer;
use workspace_controller::connect::{
    ConnectConfig, ConnectError, ConnectStreamRecord, ConnectStreamStore,
};
use workspace_controller::gate::client::{
    AuthorityGateRequest, CodeGateRequest, CodeGateResponse, KernelGateClient, KernelGateError,
    PublishResponse,
};
use workspace_controller::gate::pipeline::PrGatePipeline;
use workspace_controller::git::adapter::{
    BoardIssue, CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot, GitAdapter,
    GitError, GitSha, PullRequestMetadata, StatusContext,
};
use workspace_model::budgets::{
    BudgetCurrency, BudgetState, DEFAULT_SPEND_MAX_AGE_SECS, parse_rfc3339_utc_epoch_secs,
};
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};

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

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "contracts" | "zentrale-swap" | "expected" | "names.txt"
        ) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if src_path.is_dir() {
            copy_tree(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).expect("copy file");
        }
    }
}

fn append_budgets_config(inst_path: &Path) {
    let orig = fs::read_to_string(inst_path).expect("read installation.yaml");
    let block = "\n  budgets:\n    required: true\n    spendConfigMap:\n      namespace: kosten\n      name: workspace-epic-spend\n";
    fs::write(inst_path, format!("{orig}{block}")).expect("write installation.yaml");
}

fn rewrite_stream_board_item(orig: &str, item: u64) -> String {
    if orig.contains("boardItem:") {
        let updated: String = orig
            .lines()
            .map(|l| {
                if l.trim_start().starts_with("boardItem:") {
                    format!("  boardItem: {item}")
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("{updated}\n")
    } else {
        format!("{orig}\n  boardItem: {item}\n")
    }
}

fn set_stream_board_item(stream_path: &Path, item: u64) {
    let orig = fs::read_to_string(stream_path).expect("read stream yaml");
    fs::write(stream_path, rewrite_stream_board_item(&orig, item)).expect("write stream yaml");
}

fn sample_budgets_yaml(
    single_writer: &str,
    epic_cents: u64,
    alloc_cents: Option<u64>,
    raise_block: Option<&str>,
) -> String {
    let alloc_section = match alloc_cents {
        Some(cap) => format!(
            "  allocations:\n    - allocationKey: \"ALLOC-17\"\n      monthlyBudgetCents: {cap}\n"
        ),
        None => String::new(),
    };
    let raise_section = raise_block.unwrap_or("");
    format!(
        concat!(
            "schema: workspaces/v1\n",
            "budgets:\n",
            "  singleWriter: {sw}\n",
            "  monthReset: utc-calendar-month\n",
            "  carryOver: false\n",
            "  currency: EUR\n",
            "  thresholds:\n",
            "    warnPercent: 80\n",
            "    suspendPercent: 100\n",
            "{alloc}",
            "  epics:\n",
            "    - boardItem: 17\n",
            "      allocationKey: \"ALLOC-17\"\n",
            "      monthlyBudgetCents: {cents}\n",
            "{raise}",
            "    - boardItem: 18\n",
            "      allocationKey: \"ALLOC-18\"\n",
            "      monthlyBudgetCents: 200000\n",
        ),
        sw = single_writer,
        alloc = alloc_section,
        cents = epic_cents,
        raise = raise_section,
    )
}

#[test]
fn check_cli_enforces_budgets_schema_presence_and_four_eyes_raise_rules() {
    let fixtures = repo_root().join("fixtures");

    // 1. Standalone with `singleWriter: enterprise` in `budgets.yaml` -> `budgets-enterprise-requires-core`.
    {
        let root = temp_dir("ws-budget-ent-standalone");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("standalone"), &base);
        copy_tree(&fixtures.join("standalone"), &head);
        append_budgets_config(&head.join("installation.yaml"));
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Failed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "budgets-enterprise-requires-core"),
            "findings: {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 2. Nordwerk with `budgets.required: true` and missing `budgets.yaml` -> `budgets-file-missing`.
    {
        let root = temp_dir("ws-budget-missing-file");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        append_budgets_config(&head.join("installation.yaml"));
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Failed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "budgets-file-missing"),
            "findings: {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 3. `budgets.yml` extension refused fail-closed.
    {
        let root = temp_dir("ws-budget-yml-refused");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        fs::write(
            head.join("budgets.yml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Failed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "unexpected-declaration-file"),
            "findings: {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 4. Stream referencing epic #99 absent from `budgets.yaml` -> `epic-budget-missing`.
    {
        let root = temp_dir("ws-budget-epic-missing");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        append_budgets_config(&head.join("installation.yaml"));
        for entry in fs::read_dir(head.join("streams")).unwrap() {
            let p = entry.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("yaml") {
                set_stream_board_item(&p, 99);
            }
        }
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Failed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "epic-budget-missing"),
            "findings: {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 5. Valid budgets.yaml + raise without approval / self-approval / reused approval / fresh four-eyes raise.
    {
        let root = temp_dir("ws-budget-raise-rules");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        append_budgets_config(&base.join("installation.yaml"));
        append_budgets_config(&head.join("installation.yaml"));
        for dir in [&base, &head] {
            for entry in fs::read_dir(dir.join("streams")).unwrap() {
                let p = entry.unwrap().path();
                if p.extension().and_then(|s| s.to_str()) == Some("yaml") {
                    set_stream_board_item(&p, 17);
                }
            }
        }

        let initial_raise = "      raiseApproval:\n        requestedBy: \"acct-lead\"\n        approvedBy: \"acct-finance\"\n        approvedAt: \"2026-11-05\"\n        reason: \"initial allocation\"\n";
        fs::write(
            base.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, Some(300_000), Some(initial_raise)),
        )
        .unwrap();

        // 5a. Raise without `raiseApproval` -> `budget-raise-approval-missing`.
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 150_000, Some(300_000), None),
        )
        .unwrap();
        let rep_no_raise = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_no_raise.status, CheckStatus::Failed);
        assert!(
            rep_no_raise
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "findings: {:?}",
            rep_no_raise.findings
        );

        // 5b. Self-approval (`requestedBy == approvedBy`) -> `budget-raise-self-approval`.
        let self_raise = "      raiseApproval:\n        requestedBy: \"acct-lead\"\n        approvedBy: \"acct-lead\"\n        approvedAt: \"2026-11-15\"\n        reason: \"self raise\"\n";
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 150_000, Some(300_000), Some(self_raise)),
        )
        .unwrap();
        let rep_self = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_self.status, CheckStatus::Failed);
        assert!(
            rep_self
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-self-approval"),
            "findings: {:?}",
            rep_self.findings
        );

        // 5c. Reused merge-base `raiseApproval` -> `budget-raise-approval-reused`.
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 150_000, Some(300_000), Some(initial_raise)),
        )
        .unwrap();
        let rep_reused = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_reused.status, CheckStatus::Failed);
        assert!(
            rep_reused
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-reused"),
            "findings: {:?}",
            rep_reused.findings
        );

        // 5d. Fresh four-eyes `raiseApproval` -> passes!
        let fresh_raise = "      raiseApproval:\n        requestedBy: \"acct-lead\"\n        approvedBy: \"acct-finance\"\n        approvedAt: \"2026-11-20\"\n        reason: \"approved month-end burst\"\n";
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 150_000, Some(300_000), Some(fresh_raise)),
        )
        .unwrap();
        let rep_ok = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(
            rep_ok.status,
            CheckStatus::Ok,
            "expected pass, got {:?}",
            rep_ok.findings
        );

        // 5e. Q-WS4 bypasses without fresh `raiseApproval` must all fail closed (`W61`):
        //     removing `allocations[]`, changing `allocationKey` off a capped allocation,
        //     changing `budgets.currency`, and raising `thresholds.suspendPercent`.
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        let rep_rm_alloc = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_rm_alloc.status, CheckStatus::Failed);
        assert!(
            rep_rm_alloc
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "removing allocations[] must fail closed: {:?}",
            rep_rm_alloc.findings
        );

        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, Some(300_000), None).replace(
                "allocationKey: \"ALLOC-17\"\n      monthlyBudgetCents: 100000",
                "allocationKey: \"ALLOC-OTHER\"\n      monthlyBudgetCents: 100000",
            ),
        )
        .unwrap();
        let rep_key_change = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_key_change.status, CheckStatus::Failed);
        assert!(
            rep_key_change
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "changing allocationKey off capped allocation must fail closed: {:?}",
            rep_key_change.findings
        );

        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, Some(300_000), None)
                .replace("currency: EUR", "currency: USD"),
        )
        .unwrap();
        let rep_curr = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_curr.status, CheckStatus::Failed);
        assert!(
            rep_curr
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "changing budgets.currency without raiseApproval must fail closed: {:?}",
            rep_curr.findings
        );

        fs::write(
            base.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, Some(300_000), Some(initial_raise))
                .replace("suspendPercent: 100", "suspendPercent: 95"),
        )
        .unwrap();
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, Some(300_000), None),
        )
        .unwrap();
        let rep_susp_pct = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(rep_susp_pct.status, CheckStatus::Failed);
        assert!(
            rep_susp_pct
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "raising suspendPercent without raiseApproval must fail closed: {:?}",
            rep_susp_pct.findings
        );
        let _ = fs::remove_dir_all(&root);
    }
}

// ---------------------------------------------------------------------------
// PrGatePipeline mock tests (`W60` board-item-not-epic + `"budgets.yaml"` Gate key)
// ---------------------------------------------------------------------------

struct StubGit {
    status_ctx: StatusContext,
    repo_url: String,
    meta: PullRequestMetadata,
    base_tree: DeclarationTreeSnapshot,
    head_tree: DeclarationTreeSnapshot,
    issues: BTreeMap<(String, u64), BoardIssue>,
    statuses: Mutex<Vec<CommitStatusWrite>>,
}

impl GitAdapter for StubGit {
    fn status_context(&self) -> &StatusContext {
        &self.status_ctx
    }

    fn declaration_repo(&self) -> &str {
        &self.repo_url
    }

    async fn fetch_pull_request_metadata(
        &self,
        _pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        Ok(self.meta.clone())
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
        Ok(vec![self.meta.pr_number])
    }

    async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
        Ok(vec![self.meta.pr_number])
    }

    async fn fetch_board_issue(
        &self,
        repo: &str,
        number: u64,
    ) -> Result<Option<BoardIssue>, GitError> {
        Ok(self.issues.get(&(repo.to_owned(), number)).cloned())
    }

    async fn publish_commit_status(
        &self,
        _sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> Result<(), GitError> {
        self.statuses.lock().unwrap().push(status.clone());
        Ok(())
    }
}

struct StubKernelGate {
    code_requests: Mutex<Vec<CodeGateRequest>>,
}

impl KernelGateClient for StubKernelGate {
    async fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        self.code_requests.lock().unwrap().push(request.clone());
        Ok(CodeGateResponse {
            open: true,
            class: 2,
            results: Vec::new(),
            chain: "gate".to_owned(),
            chain_seq: 1,
            key: "k-1".to_owned(),
            digest: format!("sha256:{}", "a".repeat(64)),
            sig: "0".repeat(128),
        })
    }

    async fn publish_blob(&self, _raw_bytes: &[u8]) -> Result<PublishResponse, KernelGateError> {
        Ok(PublishResponse {
            digest: format!("sha256:{}", "b".repeat(64)),
        })
    }

    async fn evaluate_authority_gate(
        &self,
        _request: &AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        Ok(CodeGateResponse {
            open: true,
            class: 3,
            results: Vec::new(),
            chain: "gate".to_owned(),
            chain_seq: 2,
            key: "k-2".to_owned(),
            digest: format!("sha256:{}", "c".repeat(64)),
            sig: "0".repeat(128),
        })
    }
}

#[tokio::test]
async fn pr_gate_enforces_board_item_not_epic_and_emits_budgets_yaml_gate_object() {
    let fixtures = repo_root().join("fixtures").join("nordwerk");
    let base_inst_orig = fs::read_to_string(fixtures.join("installation.yaml")).unwrap();
    let base_tomb = fs::read_to_string(fixtures.join("tombstones.yaml")).unwrap();
    let stream_orig = fs::read_to_string(fixtures.join("streams").join("versand.yaml")).unwrap();

    let inst_with_board_and_budgets = format!(
        "{base_inst_orig}\n  board:\n    repo: nordwerk/board\n    epicLabel: epic\n    taskLabel: task\n  budgets:\n    required: true\n"
    );
    let stream_with_item_17 = rewrite_stream_board_item(&stream_orig, 17);
    let base_sha = GitSha::parse(&"1".repeat(40), "base_sha").unwrap();
    let head_sha = GitSha::parse(&"2".repeat(40), "head_sha").unwrap();

    let meta = PullRequestMetadata {
        pr_number: 55,
        repository: "nordwerk/declarations".to_owned(),
        base_branch: "main".to_owned(),
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        merge_base: Some(base_sha.clone()),
        body: None,
    };

    // Case 1: Stream binds to issue #17 carrying ONLY `task` label (not `epic`) when
    // `installation.budgets.required: true` -> refused with `board-item-not-epic` (`W60`),
    // never reaching Kernel Gate.
    {
        let mut issues = BTreeMap::new();
        issues.insert(
            ("nordwerk/board".to_owned(), 17),
            BoardIssue {
                is_pull_request: false,
                closed: false,
                labels: vec!["task".to_owned()],
            },
        );
        let base_tree = DeclarationTreeSnapshot::from_files(
            Some(base_inst_orig.clone()),
            Some(base_tomb.clone()),
            vec![("versand.yaml".to_owned(), stream_with_item_17.clone())],
        );
        let head_tree = DeclarationTreeSnapshot::from_files(
            Some(inst_with_board_and_budgets.clone()),
            Some(base_tomb.clone()),
            vec![("versand.yaml".to_owned(), stream_with_item_17.clone())],
        )
        .with_budgets_file(sample_budgets_yaml("enterprise", 100_000, None, None));

        let git = StubGit {
            status_ctx: StatusContext::parse("workspace").unwrap(),
            repo_url: "https://git.nordwerk.example.org/nordwerk/declarations".to_owned(),
            meta: meta.clone(),
            base_tree,
            head_tree,
            issues,
            statuses: Mutex::new(Vec::new()),
        };
        let kernel = StubKernelGate {
            code_requests: Mutex::new(Vec::new()),
        };
        let pipeline = PrGatePipeline::new(git, kernel);
        let outcome = pipeline.evaluate_pull_request(55).await.unwrap();
        assert_eq!(outcome.check_report.status, CheckStatus::Failed);
        assert_eq!(outcome.gate_status, CommitStatusState::Failure);
        assert!(
            outcome
                .check_report
                .findings
                .iter()
                .any(|f| f.code == "board-item-not-epic"),
            "expected board-item-not-epic, got {:?}",
            outcome.check_report.findings
        );
        assert!(
            pipeline
                .kernel()
                .unwrap()
                .code_requests
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    // Case 2: Issue #17 carries `epic` label AND `budgets.yaml` changes -> check passes and
    // CodeGateRequest.objects contains `"budgets.yaml"` (`stream = installation.name`, `task = betrieb`).
    {
        let mut issues = BTreeMap::new();
        issues.insert(
            ("nordwerk/board".to_owned(), 17),
            BoardIssue {
                is_pull_request: false,
                closed: false,
                labels: vec!["epic".to_owned()],
            },
        );
        let base_tree = DeclarationTreeSnapshot::from_files(
            Some(inst_with_board_and_budgets.clone()),
            Some(base_tomb.clone()),
            vec![("versand.yaml".to_owned(), stream_with_item_17.clone())],
        )
        .with_budgets_file(sample_budgets_yaml("enterprise", 100_000, None, None));

        let fresh_raise = "      raiseApproval:\n        requestedBy: \"acct-a\"\n        approvedBy: \"acct-b\"\n        approvedAt: \"2026-11-26\"\n        reason: \"month burst\"\n";
        let head_tree = DeclarationTreeSnapshot::from_files(
            Some(inst_with_board_and_budgets),
            Some(base_tomb),
            vec![("versand.yaml".to_owned(), stream_with_item_17)],
        )
        .with_budgets_file(sample_budgets_yaml(
            "enterprise",
            150_000,
            None,
            Some(fresh_raise),
        ));

        let git = StubGit {
            status_ctx: StatusContext::parse("workspace").unwrap(),
            repo_url: "https://git.nordwerk.example.org/nordwerk/declarations".to_owned(),
            meta,
            base_tree,
            head_tree,
            issues,
            statuses: Mutex::new(Vec::new()),
        };
        let kernel = StubKernelGate {
            code_requests: Mutex::new(Vec::new()),
        };
        let pipeline = PrGatePipeline::new(git, kernel);
        let outcome = pipeline.evaluate_pull_request(55).await.unwrap();
        assert_eq!(
            outcome.check_report.status,
            CheckStatus::Ok,
            "findings: {:?}",
            outcome.check_report.findings
        );
        assert_eq!(outcome.gate_status, CommitStatusState::Success);
        let reqs = pipeline.kernel().unwrap().code_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].objects.contains(&"budgets.yaml".to_owned()),
            "objects: {:?}",
            reqs[0].objects
        );
        assert_eq!(reqs[0].task, "betrieb");
    }
}

// ---------------------------------------------------------------------------
// BudgetReconciler deterministic mock tests (`W61`–`W65`)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockClusterState {
    streams: Vec<BudgetStreamInfo>,
    spend_cm_json: Option<String>,
    suspend_quotas: BTreeMap<String, SuspendQuotaRecord>,
    gateway_policies: BTreeMap<String, (bool, GatewayBudgetMode)>,
    internal_gateway_policies: BTreeMap<String, (bool, GatewayBudgetMode)>,
    synced_pods: BTreeMap<String, usize>,
    deleted_pod_calls: Vec<(String, i64)>,
    fail_stream: Option<String>,
}

struct MockCluster {
    state: Arc<Mutex<MockClusterState>>,
}

impl BudgetClusterOps for MockCluster {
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
        let st = self.state.lock().unwrap();
        if st.fail_stream.as_deref() == Some(stream.as_str()) {
            return Err(BudgetError::ClusterFailed {
                operation: "get_suspend_quota",
                detail: "injected per-stream fault".to_owned(),
            });
        }
        Ok(st.suspend_quotas.get(stream.as_str()).cloned())
    }

    async fn apply_suspend_quota(
        &self,
        stream: &StreamName,
        record: &SuspendQuotaRecord,
    ) -> Result<(), BudgetError> {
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
        let count = st.synced_pods.remove(stream.as_str()).unwrap_or(0);
        Ok(count)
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
struct MockGitState {
    budgets_yaml: Option<String>,
    comments: BTreeMap<(String, u64), Vec<String>>,
}

struct MockGit {
    state: Arc<Mutex<MockGitState>>,
}

impl BudgetGitOps for MockGit {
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
struct MockQuiesceState {
    drained: bool,
    quiesced_streams: Vec<String>,
    resumed_streams: Vec<String>,
}

struct MockQuiesce {
    state: Arc<Mutex<MockQuiesceState>>,
}

impl BudgetQuiesceOps for MockQuiesce {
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

fn test_budget_config() -> BudgetConfig {
    BudgetConfig {
        installation_name: DnsLabel::parse("nordwerk-eu", "inst").unwrap(),
        factory_name: "nordwerk".to_owned(),
        label_prefix: "ws.nordwerk.example".to_owned(),
        required: true,
        spend_cm_namespace: DnsLabel::parse("kosten", "ns").unwrap(),
        spend_cm_name: "workspace-epic-spend".to_owned(),
        default_board_repo: "nordwerk/board".to_owned(),
        declaration_branch: "main".to_owned(),
        reconcile_interval: Duration::from_secs(60),
        spend_max_age: Duration::from_secs(DEFAULT_SPEND_MAX_AGE_SECS),
        pod_grace_period_secs: 30,
        gateway: Some(BudgetGatewayConfig {
            gateway_namespace: DnsLabel::parse("ws-core", "gw").unwrap(),
            trust_domain: "nordwerk.example.org".to_owned(),
            rls_service_name: "ratelimit".to_owned(),
            rls_service_port: 8081,
            rls_domain: "workspace-models".to_owned(),
            installation_tokens_per_day: 50_000_000,
            internal_kernel_spiffe_id: None,
        }),
    }
}

fn spend_json_at(
    installation: &str,
    month: &str,
    as_of: &str,
    epic17_total: i64,
    epic18_total: i64,
) -> String {
    serde_json::json!({
        "schema": "workspace-epic-spend/v1",
        "installation": installation,
        "month": month,
        "asOf": as_of,
        "checkedAt": as_of,
        "throughDate": format!("{month}-25"),
        "currency": "EUR",
        "provisional": true,
        "complete": true,
        "refusedCalls": 0,
        "priceTable": {
            "currency": "EUR",
            "models": {
                "deepseek-v4-pro": {
                    "inputNano": 1320,
                    "cachedInputNano": 44,
                    "outputNano": 3960,
                    "source": "declared-peak",
                    "date": "2026-11-04"
                }
            }
        },
        "epics": [
            {
                "boardRepo": "nordwerk/board",
                "boardItem": 17,
                "totalCents": epic17_total,
                "computeCents": epic17_total / 2,
                "volumesCents": 0,
                "snapshotsCents": 0,
                "modelCents": epic17_total - (epic17_total / 2),
                "inputTokens": 1000,
                "cachedInputTokens": 0,
                "outputTokens": 500,
                "complete": true,
                "refusedCalls": 0
            },
            {
                "boardRepo": "nordwerk/board",
                "boardItem": 18,
                "totalCents": epic18_total,
                "computeCents": epic18_total,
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
    .to_string()
}

fn spend_json(installation: &str, month: &str, epic17_total: i64, epic18_total: i64) -> String {
    spend_json_at(
        installation,
        month,
        "2026-11-26T08:00:00Z",
        epic17_total,
        epic18_total,
    )
}

#[tokio::test]
async fn reconciler_enforces_79_80_idempotent_100_quiesce_projection_lift_and_month_reset() {
    let cluster_state = Arc::new(Mutex::new(MockClusterState {
        streams: vec![
            BudgetStreamInfo {
                name: StreamName::parse("alpha").unwrap(),
                namespace: "stream-alpha".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: StreamName::parse("sleeper").unwrap(),
                namespace: "stream-sleeper".to_owned(),
                lifecycle: Lifecycle::Sleeping,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: StreamName::parse("beta").unwrap(),
                namespace: "stream-beta".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(18),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: false,
                is_push_broker: false,
            },
        ],
        spend_cm_json: Some(spend_json("nordwerk-eu", "2026-11", 79_000, 10_000)),
        synced_pods: BTreeMap::from([("alpha".to_owned(), 3), ("beta".to_owned(), 2)]),
        ..Default::default()
    }));
    let git_state = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("enterprise", 100_000, None, None)),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: false,
        ..Default::default()
    }));
    let cache = BudgetStatusCache::new();

    let rec = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );

    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T09:00:00Z").unwrap();
    let now_dec01 = parse_rfc3339_utc_epoch_secs("2026-12-01T00:05:00Z").unwrap();

    // 1. 79% spend -> zero warning comment, zero suspension; alpha stays `Ok`, beta unaffected.
    let s79 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s79.warnings_posted, 0);
    assert_eq!(s79.streams_suspended, 0);
    assert!(git_state.lock().unwrap().comments.is_empty());
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Ok
    );
    // Remaining EUR 210.00 buys > 10M tokens/day at peak rate -> no tighter projection needed.
    assert!(
        !cluster_state
            .lock()
            .unwrap()
            .gateway_policies
            .contains_key("alpha")
    );

    // 2. 80% spend -> posts ONE impersonal warning comment with dedupe marker; second tick AND
    //    brand-new reconciler instance (simulating controller restart/failover) post ZERO duplicates.
    cluster_state.lock().unwrap().spend_cm_json =
        Some(spend_json("nordwerk-eu", "2026-11", 80_000, 10_000));
    let s80a = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s80a.warnings_posted, 1);
    assert_eq!(s80a.streams_suspended, 0);

    let marker = warning_comment_marker("nordwerk-eu", "2026-11", 17);
    {
        let comments = &git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 17)];
        assert_eq!(comments.len(), 1);
        assert!(comments[0].contains(&marker));
        assert!(comments[0].contains("ALLOC-17"));
        assert!(!comments[0].contains("PspElement"));
        assert!(!comments[0].contains("Kostenstelle"));
    }

    // Second tick on same instance -> zero duplicate comments.
    let s80b = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s80b.warnings_posted, 0);

    // Brand-new reconciler instance (simulated restart/failover) -> still zero duplicate comments!
    let rec_restarted = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );
    let s80c = rec_restarted.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s80c.warnings_posted, 0);
    assert_eq!(
        git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 17)].len(),
        1
    );

    // 3. 99% spend (remaining 1000 cents = 10 EUR; at 3960 nano-USD/tok -> ~2.5M tokens < 10M/day)
    //    projects tighter gateway token cap via `AgentgatewayPolicy` (`W64`).
    cluster_state.lock().unwrap().spend_cm_json =
        Some(spend_json("nordwerk-eu", "2026-11", 99_000, 10_000));
    let s99 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s99.token_caps_projected, 1);
    match cluster_state.lock().unwrap().gateway_policies.get("alpha") {
        Some((true, GatewayBudgetMode::ProjectedTokenCap(cap))) => {
            assert!(*cap > 0 && *cap < 10_000_000, "projected cap: {cap}");
        }
        other => panic!("expected ProjectedTokenCap, got {other:?}"),
    }

    // 4. 100% spend -> applies 429 policy + suspend quota + calls K5 `stream-quiesce`, but HOLDS
    //    pod deletion while K4 `stream-open` reports `drained == false` (`W63`).
    //    `sleeper` stays asleep (never quiesced, never quota'd, never pod-deleted);
    //    `beta` (epic #18) is completely unaffected!
    cluster_state.lock().unwrap().spend_cm_json =
        Some(spend_json("nordwerk-eu", "2026-11", 100_000, 10_000));
    let s100_wait = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s100_wait.streams_waiting_drain, 1);
    assert_eq!(s100_wait.pods_deleted, 0);
    {
        let st = cluster_state.lock().unwrap();
        assert!(st.suspend_quotas.contains_key("alpha"));
        assert!(!st.suspend_quotas.contains_key("sleeper"));
        assert!(!st.suspend_quotas.contains_key("beta"));
        assert_eq!(
            st.gateway_policies.get("alpha"),
            Some(&(true, GatewayBudgetMode::Suspended429))
        );
        assert!(!st.gateway_policies.contains_key("beta"));
        assert!(st.deleted_pod_calls.is_empty());
    }
    assert!(
        git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 17)]
            .iter()
            .any(|c| c.contains(&suspended_comment_marker("nordwerk-eu", "2026-11", 17)))
    );
    assert_eq!(
        quiesce_state.lock().unwrap().quiesced_streams,
        vec!["alpha"]
    );

    // Once K4 `stream-open` reports `drained == true`, synced workload pods are deleted (grace <= 30s).
    quiesce_state.lock().unwrap().drained = true;
    let s100_done = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s100_done.streams_suspended, 1);
    assert_eq!(s100_done.pods_deleted, 3);
    assert_eq!(
        cluster_state.lock().unwrap().deleted_pod_calls,
        vec![("alpha".to_owned(), 30)]
    );

    // 5. Four-eyes-approved budget raise (100_000 -> 250_000) lifts suspension automatically:
    //    calls K5 `stream-resume`, deletes `workspace-budget-suspend`, removes 429 policy.
    let fresh_raise = "      raiseApproval:\n        requestedBy: \"acct-lead\"\n        approvedBy: \"acct-fin\"\n        approvedAt: \"2026-11-26\"\n        reason: \"raised\"\n";
    git_state.lock().unwrap().budgets_yaml = Some(sample_budgets_yaml(
        "enterprise",
        250_000,
        None,
        Some(fresh_raise),
    ));
    let s_lift = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_lift.streams_lifted, 1);
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());
    assert!(
        !cluster_state
            .lock()
            .unwrap()
            .gateway_policies
            .contains_key("alpha")
    );
    assert_eq!(quiesce_state.lock().unwrap().resumed_streams, vec!["alpha"]);

    // 6. Shared `allocationKey` ceiling (100_000) suspends epic #17 even when individual epic cap
    //    (250_000) is only 40% used!
    git_state.lock().unwrap().budgets_yaml = Some(sample_budgets_yaml(
        "enterprise",
        250_000,
        Some(100_000),
        Some(fresh_raise),
    ));
    let s_alloc_susp = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_alloc_susp.streams_suspended, 1);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );

    // 7. UTC calendar-month turn (`2026-12-01T00:05:00Z` with fresh `2026-11` snapshot from
    //    `2026-11-30T23:55:00Z`) resets effective spend to 0 (`carryOver: false`) and lifts
    //    suspension automatically!
    cluster_state.lock().unwrap().spend_cm_json = Some(spend_json_at(
        "nordwerk-eu",
        "2026-11",
        "2026-11-30T23:55:00Z",
        100_000,
        10_000,
    ));
    let s_new_month = rec.reconcile_once(now_dec01).await.unwrap();
    assert_eq!(s_new_month.streams_lifted, 1);
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .spent_cents,
        Some(0)
    );

    // 8. R4: Foreign installation `mtd.json` logs a warning, flags `spend_snapshot_invalid`,
    //    and enters `Stale` cleanly with ZERO enforcement mutations (no stops, no lifts) plus an
    //    idempotent stale alert comment!
    cluster_state.lock().unwrap().spend_cm_json = Some(spend_json_at(
        "other-installation",
        "2026-12",
        "2026-12-01T00:04:00Z",
        999_999,
        999_999,
    ));
    let s_foreign = rec.reconcile_once(now_dec01).await.unwrap();
    assert!(s_foreign.spend_snapshot_invalid);
    assert_eq!(s_foreign.streams_suspended, 0);
    assert_eq!(s_foreign.streams_lifted, 0);
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Stale
    );
    assert!(
        git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 17)]
            .iter()
            .any(|c| c.contains(&stale_comment_marker("nordwerk-eu", "2026-12", 17)))
    );
}

#[tokio::test]
async fn reconciler_fails_closed_on_missing_stale_or_unbudgeted_and_standby_refreshes_readonly() {
    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T09:00:00Z").unwrap();
    let now_dec01 = parse_rfc3339_utc_epoch_secs("2026-12-01T00:05:00Z").unwrap();

    let cluster_state = Arc::new(Mutex::new(MockClusterState {
        streams: vec![BudgetStreamInfo {
            name: StreamName::parse("alpha").unwrap(),
            namespace: "stream-alpha".to_owned(),
            lifecycle: Lifecycle::Active,
            uses_kernel: true,
            board_item: Some(17),
            model_tokens_per_day: Some(10_000_000),
            hosted_models_allowed: true,
            is_push_broker: false,
        }],
        spend_cm_json: Some(spend_json("nordwerk-eu", "2026-11", 100_000, 0)),
        synced_pods: BTreeMap::from([("alpha".to_owned(), 1)]),
        ..Default::default()
    }));
    let git_state = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("enterprise", 100_000, None, None)),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: true,
        ..Default::default()
    }));
    let cache = BudgetStatusCache::new();
    let rec = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );

    // First suspend alpha at 100% spend.
    let s1 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s1.streams_suspended, 1);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );

    // M4a + Q-WS1: Deleting `workspace-epic-spend` ConfigMap MUST NOT lift active suspension or
    // clear `Suspended` state on the Connect Page, and posts an idempotent stale alert comment!
    cluster_state.lock().unwrap().spend_cm_json = None;
    let s_missing_cm = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_missing_cm.streams_lifted, 0);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );
    assert_eq!(
        cluster_state.lock().unwrap().gateway_policies.get("alpha"),
        Some(&(true, GatewayBudgetMode::Suspended429))
    );
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Suspended
    );
    assert!(
        git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 17)]
            .iter()
            .any(|c| c.contains(&stale_comment_marker("nordwerk-eu", "2026-11", 17)))
    );

    // M4b: Stale `mtd.json` (>48h old) on UTC month turn MUST NOT auto-lift suspension!
    cluster_state.lock().unwrap().spend_cm_json = Some(spend_json_at(
        "nordwerk-eu",
        "2026-11",
        "2026-11-26T08:00:00Z",
        100_000,
        0,
    ));
    let s_stale_turn = rec.reconcile_once(now_dec01).await.unwrap();
    assert_eq!(s_stale_turn.streams_lifted, 0);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Suspended
    );

    // M4c: Snapshot 2 months behind (`2026-10` when now is `2026-12`) even with recent `asOf`
    // MUST NOT auto-lift suspension!
    cluster_state.lock().unwrap().spend_cm_json = Some(spend_json_at(
        "nordwerk-eu",
        "2026-10",
        "2026-11-30T23:55:00Z",
        100_000,
        0,
    ));
    let s_two_months_stale = rec.reconcile_once(now_dec01).await.unwrap();
    assert_eq!(s_two_months_stale.streams_lifted, 0);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );

    // M4d: Missing `budgets.yaml` while `required == true` fails closed AND preserves `status_cache`!
    let saved_yaml = git_state.lock().unwrap().budgets_yaml.take();
    let err_missing_yaml = rec.reconcile_once(now_nov26).await.unwrap_err();
    assert_eq!(err_missing_yaml.code(), "budget-declaration-invalid");
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("alpha")
    );
    assert_eq!(
        cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Suspended
    );
    git_state.lock().unwrap().budgets_yaml = saved_yaml;

    // M5: Standby replica read-only cache observer populates its own `BudgetStatusCache` with
    // `Suspended` and performs ZERO mutations (no quiesce/resume/pod/comment calls)!
    let standby_cache = BudgetStatusCache::new();
    let standby_quiesce = Arc::new(Mutex::new(MockQuiesceState::default()));
    let standby_rec = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&standby_quiesce),
        },
        standby_cache.clone(),
    );
    let refreshed = standby_rec
        .refresh_status_cache_readonly(now_dec01)
        .await
        .unwrap();
    assert_eq!(refreshed, 1);
    assert_eq!(
        standby_cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Suspended
    );
    assert!(standby_quiesce.lock().unwrap().quiesced_streams.is_empty());
    assert!(standby_quiesce.lock().unwrap().resumed_streams.is_empty());

    // M4e + M12 + S5:
    // - `orphan` (unbudgeted) fails closed under `required == true` AND lifts when `required == false`;
    // - M12: an injected fault on `alpha` does NOT prevent `beta` from being evaluated and enforced;
    // - S5: detaching `orphan` cleans up its gateway policy and suspend quota cleanly!
    cluster_state
        .lock()
        .unwrap()
        .streams
        .push(BudgetStreamInfo {
            name: StreamName::parse("beta").unwrap(),
            namespace: "stream-beta".to_owned(),
            lifecycle: Lifecycle::Active,
            uses_kernel: false,
            board_item: Some(18),
            model_tokens_per_day: Some(1_000_000),
            hosted_models_allowed: false,
            is_push_broker: false,
        });
    cluster_state
        .lock()
        .unwrap()
        .streams
        .push(BudgetStreamInfo {
            name: StreamName::parse("orphan").unwrap(),
            namespace: "stream-orphan".to_owned(),
            lifecycle: Lifecycle::Active,
            uses_kernel: false,
            board_item: Some(999),
            model_tokens_per_day: Some(1_000_000),
            hosted_models_allowed: true,
            is_push_broker: false,
        });
    cluster_state
        .lock()
        .unwrap()
        .synced_pods
        .insert("orphan".to_owned(), 2);
    cluster_state.lock().unwrap().spend_cm_json =
        Some(spend_json("nordwerk-eu", "2026-11", 10_000, 10_000));
    cluster_state.lock().unwrap().fail_stream = Some("alpha".to_owned());
    let s_isolated = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_isolated.stream_errors, 1);
    assert_eq!(s_isolated.streams_suspended, 1);
    assert!(
        cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("orphan")
    );
    assert_eq!(
        cache
            .get(&StreamName::parse("beta").unwrap())
            .unwrap()
            .state,
        BudgetState::Ok
    );
    cluster_state.lock().unwrap().fail_stream = None;

    // Q-WS2 (`complete: false` / `refusedCalls > 0`): fails closed on model calls ONLY (`429`),
    // keeps non-model workload pods running, posts idempotent incomplete alert comment!
    cluster_state.lock().unwrap().spend_cm_json = Some(
        serde_json::json!({
            "schema": "workspace-epic-spend/v1",
            "installation": "nordwerk-eu",
            "month": "2026-11",
            "asOf": "2026-11-26T08:00:00Z",
            "checkedAt": "2026-11-26T08:00:00Z",
            "throughDate": "2026-11-25",
            "currency": "EUR",
            "provisional": true,
            "complete": false,
            "refusedCalls": 2,
            "epics": [
                {
                    "boardRepo": "nordwerk/board",
                    "boardItem": 18,
                    "totalCents": 10_000,
                    "computeCents": 10_000,
                    "volumesCents": 0,
                    "snapshotsCents": 0,
                    "modelCents": 0,
                    "inputTokens": 0,
                    "cachedInputTokens": 0,
                    "outputTokens": 0,
                    "complete": false,
                    "refusedCalls": 2
                }
            ]
        })
        .to_string(),
    );
    let s_qws2 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_qws2.model_blocked_streams, 1);
    assert!(
        !cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("beta"),
        "Q-WS2 must keep non-model workload pods running on incomplete spend"
    );
    assert_eq!(
        cluster_state.lock().unwrap().gateway_policies.get("beta"),
        Some(&(false, GatewayBudgetMode::IncompleteSpend429))
    );
    assert_eq!(
        cache
            .get(&StreamName::parse("beta").unwrap())
            .unwrap()
            .state,
        BudgetState::ModelBlocked
    );
    assert!(
        git_state.lock().unwrap().comments[&("nordwerk/board".to_owned(), 18)]
            .iter()
            .any(|c| c.contains(&incomplete_comment_marker("nordwerk-eu", "2026-11", 18)))
    );

    // S5: detaching `orphan` removes its gateway policy and suspend quota cleanly.
    for s in &mut cluster_state.lock().unwrap().streams {
        if s.name.as_str() == "orphan" {
            s.lifecycle = Lifecycle::Detached;
        }
    }
    let s_det = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_det.detached_cleaned, 1);
    assert!(
        !cluster_state
            .lock()
            .unwrap()
            .suspend_quotas
            .contains_key("orphan")
    );
    assert!(
        !cluster_state
            .lock()
            .unwrap()
            .gateway_policies
            .contains_key("orphan")
    );
}

#[test]
fn rendered_suspend_quota_and_gateway_budget_policy_manifests_match_spec() {
    let alpha = StreamName::parse("alpha").unwrap();
    let rec = SuspendQuotaRecord {
        month: "2026-11".to_owned(),
        epic: "nordwerk/board#17".to_owned(),
        epic_cap_cents: 100_000,
        allocation_cap_cents: Some(150_000),
        budget_quiesced: true,
    };
    let quota = build_suspend_quota_manifest(&alpha, "nordwerk-eu", "ws.nordwerk.example", &rec);
    assert_eq!(quota["kind"], "ResourceQuota");
    assert_eq!(quota["metadata"]["name"], BUDGET_SUSPEND_QUOTA_NAME);
    assert_eq!(quota["metadata"]["namespace"], "stream-alpha");
    assert_eq!(
        quota["metadata"]["annotations"]["ws.nordwerk.example/budget-suspend-month"],
        "2026-11"
    );
    assert_eq!(
        quota["metadata"]["annotations"]["ws.nordwerk.example/budget-suspend-epic"],
        "nordwerk/board#17"
    );
    assert_eq!(
        quota["metadata"]["annotations"]["ws.nordwerk.example/budget-suspend-cap-cents"],
        "100000"
    );
    assert_eq!(
        quota["metadata"]["annotations"]["ws.nordwerk.example/budget-suspend-allocation-cap-cents"],
        "150000"
    );
    assert_eq!(
        quota["metadata"]["annotations"]["ws.nordwerk.example/budget-suspend-quiesced"],
        "true"
    );
    assert_eq!(quota["spec"]["hard"]["pods"], "0");
    assert_eq!(
        quota["spec"]["scopeSelector"]["matchExpressions"][0]["values"][0],
        "workspace-workload"
    );

    let gw = BudgetGatewayConfig {
        gateway_namespace: DnsLabel::parse("ws-core", "gw").unwrap(),
        trust_domain: "nordwerk.example.org".to_owned(),
        rls_service_name: "ratelimit".to_owned(),
        rls_service_port: 8081,
        rls_domain: "workspace-models".to_owned(),
        installation_tokens_per_day: 50_000_000,
        internal_kernel_spiffe_id: None,
    };
    assert_eq!(
        budget_gateway_policy_name(&alpha),
        "workspace-budget-stream-alpha"
    );
    let pol_429 = build_gateway_budget_policy_manifest(
        &alpha,
        "nordwerk-eu",
        "ws.nordwerk.example",
        &gw,
        true,
        GatewayBudgetMode::Suspended429,
    );
    assert_eq!(pol_429["kind"], "AgentgatewayPolicy");
    assert_eq!(pol_429["metadata"]["name"], "workspace-budget-stream-alpha");
    assert_eq!(pol_429["metadata"]["namespace"], "ws-core");
    assert_eq!(
        pol_429["spec"]["targetRefs"],
        serde_json::json!([
            {
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": "workspace-stream-alpha-models",
                "sectionName": "hosted-models"
            },
            {
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": "workspace-stream-alpha-models",
                "sectionName": "self-hosted-models"
            }
        ])
    );
    assert_eq!(pol_429["spec"]["traffic"]["directResponse"]["status"], 429);

    // Restricted Stream (`hosted_models_allowed == false`): targets ONLY `self-hosted-models` so
    // `workspace-<name>-hosted-deny` retains sole rule-level ownership of `hosted-models` (`SPEC.md` §9.8).
    let pol_restricted = build_gateway_budget_policy_manifest(
        &alpha,
        "nordwerk-eu",
        "ws.nordwerk.example",
        &gw,
        false,
        GatewayBudgetMode::IncompleteSpend429,
    );
    assert_eq!(
        pol_restricted["spec"]["targetRefs"],
        serde_json::json!([
            {
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": "workspace-stream-alpha-models",
                "sectionName": "self-hosted-models"
            }
        ])
    );
    assert!(
        pol_restricted["spec"]["traffic"]["directResponse"]["body"]
            .as_str()
            .unwrap()
            .contains("epic_spend_incomplete")
    );

    let pol_cap = build_gateway_budget_policy_manifest(
        &alpha,
        "nordwerk-eu",
        "ws.nordwerk.example",
        &gw,
        true,
        GatewayBudgetMode::ProjectedTokenCap(250_000),
    );
    assert_eq!(
        pol_cap["spec"]["traffic"]["transformation"]["response"]["set"][0]["name"],
        "x-agw-verified-stream"
    );
    let descs = pol_cap["spec"]["traffic"]["rateLimit"]["global"]["descriptors"]
        .as_array()
        .unwrap();
    assert_eq!(descs.len(), 2);
    assert_eq!(descs[0]["entries"][0]["name"], "stream");
    assert_eq!(
        descs[0]["limitOverride"],
        "{\"unit\":\"day\",\"requestsPerUnit\":250000}"
    );
    assert_eq!(descs[1]["entries"][0]["name"], "installation");
    assert_eq!(descs[1]["entries"][0]["expression"], "'all'");
    assert_eq!(
        descs[1]["limitOverride"],
        "{\"unit\":\"day\",\"requestsPerUnit\":50000000}"
    );
}

struct SingleStreamConnectStore(ConnectStreamRecord);

impl ConnectStreamStore for SingleStreamConnectStore {
    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<ConnectStreamRecord>, ConnectError> {
        Ok((self.0.name == *stream).then(|| self.0.clone()))
    }

    async fn get_stream_public_ca_b64(
        &self,
        _stream: &StreamName,
    ) -> Result<Option<String>, ConnectError> {
        Ok(None)
    }
}

#[tokio::test]
async fn connect_server_displays_budget_status_without_person_names_or_js() {
    let sn = StreamName::parse("alpha").unwrap();
    let rec = ConnectStreamRecord {
        namespace: sn.namespace(),
        name: sn.clone(),
        lifecycle: Lifecycle::Active,
        access: AccessMode::Gitops,
        runtime: None,
        uses_kernel: true,
        applications: Vec::new(),
        application_roles: Vec::new(),
        terminal: None,
    };
    let cache = BudgetStatusCache::new();
    cache.insert(
        sn,
        StreamBudgetCard {
            board_item: 17,
            allocation_key: "ALLOC-17-<script>x</script>".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(100_000),
            spent_cents: Some(84_000),
            provisional: true,
            state: BudgetState::Warning,
        },
    );

    let cfg = ConnectConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DnsLabel::parse("nordwerk-eu", "inst").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example",
        "/{factory}/{stream}/{role}",
        "https://id.nordwerk.example.org/realms/nordwerk",
        "streams.nordwerk.example.org",
        443,
        None,
        "https://git.nordwerk.example.org/nordwerk/declarations",
        "forgejo",
        None,
        None,
        None,
    )
    .unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start_with_budget_cache(
        cfg,
        Arc::new(SingleStreamConnectStore(rec)),
        cache,
        stop_rx,
    )
    .await
    .unwrap();

    let mut tcp = TcpStream::connect(server.local_addr()).await.unwrap();
    tcp.write_all(
        b"GET / HTTP/1.1\r\nHost: connect.streams.nordwerk.example.org\r\nX-Forwarded-User: u-17\r\nX-Forwarded-Groups: /nordwerk/alpha/gitops\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let body = String::from_utf8(raw).unwrap();

    assert!(body.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(body.contains("budget: warning"));
    assert!(body.contains("#17"));
    assert!(body.contains("ALLOC-17-&lt;script&gt;x&lt;/script&gt;"));
    assert!(body.contains("EUR 840.00 / EUR 1000.00"));
    assert!(body.contains("(provisional)"));
    assert!(!body.contains("<script"));

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn reconciler_day1_month_turn_refreshed_annotations_and_optional_detached_cleanup() {
    use workspace_model::config::ControllerConfig;

    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T09:00:00Z").unwrap();
    let now_dec01 = parse_rfc3339_utc_epoch_secs("2026-12-01T00:05:00Z").unwrap();

    // S12a: `BudgetConfig::from_controller_config_and_env` fails closed when gateway namespace is
    // configured without `WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY`.
    let ctrl_cfg = ControllerConfig::from_yaml_and_env(None, |k| match k {
        "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
        "WORKSPACE_CONTROLLER_INSTALLATION_NAME" => Some("nordwerk-eu".to_owned()),
        _ => None,
    })
    .unwrap();
    let missing_cap_err = BudgetConfig::from_controller_config_and_env(&ctrl_cfg, |k| match k {
        "WORKSPACE_CONTROLLER_BUDGETS_REQUIRED" => Some("true".to_owned()),
        "WORKSPACE_CONTROLLER_FACTORY_NAME" => Some("nordwerk".to_owned()),
        "WORKSPACE_CONTROLLER_LABEL_PREFIX" => Some("ws.nordwerk.example".to_owned()),
        "WORKSPACE_CONTROLLER_BOARD_REPO" => Some("nordwerk/board".to_owned()),
        "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE" => Some("ws-core".to_owned()),
        "WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN" => Some("nordwerk.example.org".to_owned()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(missing_cap_err.code(), "budget-config-invalid");
    let valid_cfg = BudgetConfig::from_controller_config_and_env(&ctrl_cfg, |k| match k {
        "WORKSPACE_CONTROLLER_BUDGETS_REQUIRED" => Some("true".to_owned()),
        "WORKSPACE_CONTROLLER_FACTORY_NAME" => Some("nordwerk".to_owned()),
        "WORKSPACE_CONTROLLER_LABEL_PREFIX" => Some("ws.nordwerk.example".to_owned()),
        "WORKSPACE_CONTROLLER_BOARD_REPO" => Some("nordwerk/board".to_owned()),
        "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE" => Some("ws-core".to_owned()),
        "WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN" => Some("nordwerk.example.org".to_owned()),
        "WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY" => Some("50000000".to_owned()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        valid_cfg
            .gateway
            .as_ref()
            .unwrap()
            .installation_tokens_per_day,
        50_000_000
    );

    // S10 + M14:
    // - `alpha` (epic #17) starts suspended at 100% (100_000 / 100_000), then receives a partial
    //   raise to 105_000 while spend rises to 110_000 (still >= 100%) -> suspend quota annotations
    //   MUST refresh `effective_cap_cents` to 105_000 while preserving `budget_quiesced == true`.
    // - `beta` (epic #18, cap 200_000) is at 99.5% (199_000 / 200_000) -> receives a
    //   `ProjectedTokenCap` policy without pod suspension.
    // - On UTC Day-1 (`2026-12-01T00:05:00Z`) when the publisher emits a fresh Day-1 snapshot
    //   (`month: "2026-12"`, `throughDate: null`, `epics: []`), BOTH `alpha` (quota + 429 policy)
    //   AND `beta` (stale Nov projected token-cap policy) MUST have their gateway policies deleted!
    let cluster_state = Arc::new(Mutex::new(MockClusterState {
        streams: vec![
            BudgetStreamInfo {
                name: StreamName::parse("alpha").unwrap(),
                namespace: "stream-alpha".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: StreamName::parse("beta").unwrap(),
                namespace: "stream-beta".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(18),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
        ],
        spend_cm_json: Some(spend_json("nordwerk-eu", "2026-11", 100_000, 199_000)),
        synced_pods: BTreeMap::from([("alpha".to_owned(), 1)]),
        ..Default::default()
    }));
    let git_state = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("enterprise", 100_000, None, None)),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: true,
        ..Default::default()
    }));
    let cache = BudgetStatusCache::new();
    let rec = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );

    let s1 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s1.streams_suspended, 1);
    assert_eq!(s1.token_caps_projected, 1);
    {
        let st = cluster_state.lock().unwrap();
        let q = st.suspend_quotas.get("alpha").unwrap();
        assert_eq!(q.epic_cap_cents, 100_000);
        assert_eq!(q.allocation_cap_cents, None);
        assert!(q.budget_quiesced);
        assert_eq!(
            st.gateway_policies.get("alpha"),
            Some(&(true, GatewayBudgetMode::Suspended429))
        );
        assert!(matches!(
            st.gateway_policies.get("beta"),
            Some(&(true, GatewayBudgetMode::ProjectedTokenCap(_)))
        ));
    }

    // S10 / R5: partial budget raise (still >= 100%) updates `epic_cap_cents` on suspend quota.
    let partial_raise = "      raiseApproval:\n        requestedBy: \"acct-lead\"\n        approvedBy: \"acct-fin\"\n        approvedAt: \"2026-11-26\"\n        reason: \"partial\"\n";
    git_state.lock().unwrap().budgets_yaml = Some(sample_budgets_yaml(
        "enterprise",
        105_000,
        None,
        Some(partial_raise),
    ));
    cluster_state.lock().unwrap().spend_cm_json =
        Some(spend_json("nordwerk-eu", "2026-11", 110_000, 199_000));
    let _ = rec.reconcile_once(now_nov26).await.unwrap();
    {
        let st = cluster_state.lock().unwrap();
        let q = st.suspend_quotas.get("alpha").unwrap();
        assert_eq!(q.month, "2026-11");
        assert_eq!(q.epic, "nordwerk/board#17");
        assert_eq!(q.epic_cap_cents, 105_000);
        assert!(q.budget_quiesced);
    }

    // R5: transient omission of epic #17 from `budgets.yaml` under `required == true` MUST
    // preserve the existing suspend quota metadata instead of overwriting it with cap 0!
    git_state.lock().unwrap().budgets_yaml = Some(
        concat!(
            "schema: workspaces/v1\n",
            "budgets:\n",
            "  singleWriter: enterprise\n",
            "  monthReset: utc-calendar-month\n",
            "  carryOver: false\n",
            "  currency: EUR\n",
            "  epics:\n",
            "    - boardItem: 18\n",
            "      allocationKey: \"ALLOC-18\"\n",
            "      monthlyBudgetCents: 200000\n",
        )
        .to_owned(),
    );
    let _ = rec.reconcile_once(now_nov26).await.unwrap();
    {
        let st = cluster_state.lock().unwrap();
        let q = st.suspend_quotas.get("alpha").unwrap();
        assert_eq!(q.epic, "nordwerk/board#17");
        assert_eq!(q.epic_cap_cents, 105_000);
        assert!(q.budget_quiesced);
    }
    git_state.lock().unwrap().budgets_yaml = Some(sample_budgets_yaml(
        "enterprise",
        105_000,
        None,
        Some(partial_raise),
    ));

    // M14: fresh Day-1 snapshot (`month == "2026-12"`, `throughDate: null`, `epics: []`) lifts
    // `alpha`'s suspend quota AND deletes BOTH `alpha`'s 429 policy and `beta`'s Nov token-cap policy!
    cluster_state.lock().unwrap().spend_cm_json = Some(
        serde_json::json!({
            "schema": "workspace-epic-spend/v1",
            "installation": "nordwerk-eu",
            "month": "2026-12",
            "asOf": "2026-12-01T00:02:00Z",
            "checkedAt": "2026-12-01T00:02:00Z",
            "throughDate": null,
            "currency": "EUR",
            "provisional": true,
            "complete": true,
            "refusedCalls": 0,
            "epics": []
        })
        .to_string(),
    );
    let s_day1 = rec.reconcile_once(now_dec01).await.unwrap();
    assert_eq!(s_day1.streams_lifted, 1);
    {
        let st = cluster_state.lock().unwrap();
        assert!(st.suspend_quotas.is_empty());
        assert!(
            !st.gateway_policies.contains_key("alpha"),
            "M14: Day-1 month turn must delete alpha's 429 gateway budget policy"
        );
        assert!(
            !st.gateway_policies.contains_key("beta"),
            "M14: Day-1 month turn must delete beta's stale projected token-cap policy"
        );
    }
    assert_eq!(quiesce_state.lock().unwrap().resumed_streams, vec!["alpha"]);

    // S12b: when `budgets.yaml` is removed while `required == false`, Detached Streams still get
    // their lingering suspend quota and gateway budget policy deleted without calling K5 resume,
    // while Sleeping Streams remain untouched.
    let mut opt_cfg = test_budget_config();
    opt_cfg.required = false;
    let opt_cluster = Arc::new(Mutex::new(MockClusterState {
        streams: vec![
            BudgetStreamInfo {
                name: StreamName::parse("det").unwrap(),
                namespace: "stream-det".to_owned(),
                lifecycle: Lifecycle::Detached,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: StreamName::parse("zzz").unwrap(),
                namespace: "stream-zzz".to_owned(),
                lifecycle: Lifecycle::Sleeping,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
        ],
        suspend_quotas: BTreeMap::from([
            (
                "det".to_owned(),
                SuspendQuotaRecord {
                    month: "2026-11".to_owned(),
                    epic: "nordwerk/board#17".to_owned(),
                    epic_cap_cents: 100_000,
                    allocation_cap_cents: None,
                    budget_quiesced: true,
                },
            ),
            (
                "zzz".to_owned(),
                SuspendQuotaRecord {
                    month: "2026-11".to_owned(),
                    epic: "nordwerk/board#17".to_owned(),
                    epic_cap_cents: 100_000,
                    allocation_cap_cents: None,
                    budget_quiesced: true,
                },
            ),
        ]),
        gateway_policies: BTreeMap::from([
            ("det".to_owned(), (true, GatewayBudgetMode::Suspended429)),
            ("zzz".to_owned(), (true, GatewayBudgetMode::Suspended429)),
        ]),
        ..Default::default()
    }));
    let opt_git = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: None,
        comments: BTreeMap::new(),
    }));
    let opt_quiesce = Arc::new(Mutex::new(MockQuiesceState::default()));
    let opt_rec = BudgetReconciler::new(
        opt_cfg,
        MockCluster {
            state: Arc::clone(&opt_cluster),
        },
        MockGit {
            state: Arc::clone(&opt_git),
        },
        MockQuiesce {
            state: Arc::clone(&opt_quiesce),
        },
        BudgetStatusCache::new(),
    );
    let s_opt = opt_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_opt.detached_cleaned, 1);
    assert!(opt_quiesce.lock().unwrap().resumed_streams.is_empty());
    {
        let st = opt_cluster.lock().unwrap();
        assert!(!st.suspend_quotas.contains_key("det"));
        assert!(!st.gateway_policies.contains_key("det"));
        assert!(st.suspend_quotas.contains_key("zzz"));
        assert!(st.gateway_policies.contains_key("zzz"));
    }

    // S9: `workspace-controller check` refuses Stream pair `foo-hosted-deny` and
    // `budget-stream-foo` (and tombstone counterparts) with `stream-object-name-collision`.
    {
        let fixtures = repo_root().join("fixtures");
        let root = temp_dir("ws-budget-name-collision");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        let template_stream = fs::read_to_string(head.join("streams/lagerplanung.yaml")).unwrap();
        let make_stream = |stream_name: &str| {
            template_stream
                .replace("name: lagerplanung", &format!("name: {stream_name}"))
                .replace("stream-lagerplanung", &format!("stream-{stream_name}"))
        };
        fs::write(
            head.join("streams/foo-hosted-deny.yaml"),
            make_stream("foo-hosted-deny"),
        )
        .unwrap();
        fs::write(
            head.join("streams/budget-stream-foo.yaml"),
            make_stream("budget-stream-foo"),
        )
        .unwrap();
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Failed);
        assert!(
            report.findings.iter().any(|f| {
                f.code == "stream-object-name-collision"
                    && f.message
                        .contains("workspace-budget-stream-foo-hosted-deny")
            }),
            "expected budget-stream collision finding, got: {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // R6: Epic (cap 50k) suspended by shared allocation (cap 100k) MUST lift when ONLY the shared
    // allocation cap is raised to 200k (while epic cap stays 50k), AND standby read-only observer
    // handles invalid `mtd.json` cleanly by surfacing `Stale`/`Suspended` without returning Err!
    {
        let shared_budgets = |alloc_cap: u64| {
            format!(
                concat!(
                    "schema: workspaces/v1\n",
                    "budgets:\n",
                    "  singleWriter: enterprise\n",
                    "  monthReset: utc-calendar-month\n",
                    "  carryOver: false\n",
                    "  currency: EUR\n",
                    "  allocations:\n",
                    "    - allocationKey: \"ALLOC-SHARED\"\n",
                    "      monthlyBudgetCents: {alloc_cap}\n",
                    "  epics:\n",
                    "    - boardItem: 17\n",
                    "      allocationKey: \"ALLOC-SHARED\"\n",
                    "      monthlyBudgetCents: 50000\n",
                    "    - boardItem: 18\n",
                    "      allocationKey: \"ALLOC-SHARED\"\n",
                    "      monthlyBudgetCents: 80000\n",
                ),
                alloc_cap = alloc_cap
            )
        };
        let r6_cluster = Arc::new(Mutex::new(MockClusterState {
            streams: vec![
                BudgetStreamInfo {
                    name: StreamName::parse("alpha").unwrap(),
                    namespace: "stream-alpha".to_owned(),
                    lifecycle: Lifecycle::Active,
                    uses_kernel: true,
                    board_item: Some(17),
                    model_tokens_per_day: Some(10_000_000),
                    hosted_models_allowed: true,
                    is_push_broker: false,
                },
                BudgetStreamInfo {
                    name: StreamName::parse("beta").unwrap(),
                    namespace: "stream-beta".to_owned(),
                    lifecycle: Lifecycle::Active,
                    uses_kernel: false,
                    board_item: Some(18),
                    model_tokens_per_day: Some(10_000_000),
                    hosted_models_allowed: true,
                    is_push_broker: false,
                },
            ],
            // Real `publish.py` golden JSON payload shape (`workspace-epic-spend/v1`):
            spend_cm_json: Some(
                serde_json::json!({
                    "schema": "workspace-epic-spend/v1",
                    "installation": "nordwerk-eu",
                    "factory": "nordwerk",
                    "month": "2026-11",
                    "currency": "EUR",
                    "asOf": "2026-11-26T08:00:00Z",
                    "checkedAt": "2026-11-26T08:05:00+00:00",
                    "throughDate": "2026-11-25",
                    "billThrough": "2026-11-25",
                    "provisional": true,
                    "snapshotId": "sha256:abcdef123456",
                    "complete": true,
                    "refusedCalls": 0,
                    "computeCents": 80_000,
                    "volumesCents": 10_000,
                    "snapshotsCents": 0,
                    "modelCents": 10_000,
                    "totalCents": 100_000,
                    "inputTokens": 2_000_000,
                    "cachedInputTokens": 0,
                    "outputTokens": 500_000,
                    "exchangeRate": {
                        "from": "USD",
                        "to": "EUR",
                        "rate": "0.920000",
                        "source": "ecb-daily",
                        "date": "2026-11-25"
                    },
                    "priceTable": {
                        "currency": "EUR",
                        "models": {
                            "deepseek-v4-pro": {
                                "inputNano": 1320,
                                "cachedInputNano": 44,
                                "outputNano": 3960,
                                "source": "deepseek-api",
                                "date": "2026-11-04"
                            }
                        }
                    },
                    "providerComparison": {"varianceCents": 0},
                    "epics": [
                        {
                            "boardRepo": "nordwerk/board",
                            "boardItem": 17,
                            "workspaces": ["alpha"],
                            "totalCents": 40_000,
                            "computeCents": 30_000,
                            "volumesCents": 5_000,
                            "snapshotsCents": 0,
                            "modelCents": 5_000,
                            "inputTokens": 1_000_000,
                            "cachedInputTokens": 0,
                            "outputTokens": 250_000,
                            "complete": true,
                            "refusedCalls": 0
                        },
                        {
                            "boardRepo": "nordwerk/board",
                            "boardItem": 18,
                            "workspaces": ["beta"],
                            "totalCents": 60_000,
                            "computeCents": 50_000,
                            "volumesCents": 5_000,
                            "snapshotsCents": 0,
                            "modelCents": 5_000,
                            "inputTokens": 1_000_000,
                            "cachedInputTokens": 0,
                            "outputTokens": 250_000,
                            "complete": true,
                            "refusedCalls": 0
                        }
                    ]
                })
                .to_string(),
            ),
            synced_pods: BTreeMap::from([("alpha".to_owned(), 1), ("beta".to_owned(), 1)]),
            ..Default::default()
        }));
        let r6_git = Arc::new(Mutex::new(MockGitState {
            budgets_yaml: Some(shared_budgets(100_000)),
            comments: BTreeMap::new(),
        }));
        let r6_quiesce = Arc::new(Mutex::new(MockQuiesceState {
            drained: true,
            ..Default::default()
        }));
        let r6_cache = BudgetStatusCache::new();
        let r6_rec = BudgetReconciler::new(
            test_budget_config(),
            MockCluster {
                state: Arc::clone(&r6_cluster),
            },
            MockGit {
                state: Arc::clone(&r6_git),
            },
            MockQuiesce {
                state: Arc::clone(&r6_quiesce),
            },
            r6_cache.clone(),
        );
        let s_susp = r6_rec.reconcile_once(now_nov26).await.unwrap();
        assert_eq!(s_susp.streams_suspended, 2);
        {
            let st = r6_cluster.lock().unwrap();
            let qa = st.suspend_quotas.get("alpha").unwrap();
            assert_eq!(qa.epic_cap_cents, 50_000);
            assert_eq!(qa.allocation_cap_cents, Some(100_000));
        }
        // R4: malformed `mtd.json` keeps active suspension AND standby read-only observer returns Ok!
        let saved_mtd = r6_cluster.lock().unwrap().spend_cm_json.clone();
        r6_cluster.lock().unwrap().spend_cm_json = Some("{not-valid-json".to_owned());
        let s_bad = r6_rec.reconcile_once(now_nov26).await.unwrap();
        assert!(s_bad.spend_snapshot_invalid);
        assert_eq!(s_bad.streams_lifted, 0);
        let standby_cache = BudgetStatusCache::new();
        let standby_rec = BudgetReconciler::new(
            test_budget_config(),
            MockCluster {
                state: Arc::clone(&r6_cluster),
            },
            MockGit {
                state: Arc::clone(&r6_git),
            },
            MockQuiesce {
                state: Arc::clone(&r6_quiesce),
            },
            standby_cache.clone(),
        );
        assert_eq!(
            standby_rec
                .refresh_status_cache_readonly(now_nov26)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            standby_cache
                .get(&StreamName::parse("alpha").unwrap())
                .unwrap()
                .state,
            BudgetState::Suspended
        );
        r6_cluster.lock().unwrap().spend_cm_json = saved_mtd;

        // R6: Raise ONLY `ALLOC-SHARED` from 100k -> 101k (remaining shared = 1k split across 2
        // active Streams = 500 cents each, strictly tighter than epic #17's 10k remaining!).
        // Both `alpha` and `beta` MUST lift AND project tighter shared-divided token caps!
        r6_git.lock().unwrap().budgets_yaml = Some(shared_budgets(101_000));
        let s_lift = r6_rec.reconcile_once(now_nov26).await.unwrap();
        assert_eq!(s_lift.streams_lifted, 2);
        assert_eq!(s_lift.token_caps_projected, 2);
        {
            let st = r6_cluster.lock().unwrap();
            assert!(st.suspend_quotas.is_empty());
            // 500 cents at 3960 nano/tok => floor(500 * 10_000_000 / 3960) = 1_262_626 tokens.
            assert_eq!(
                st.gateway_policies.get("alpha"),
                Some(&(true, GatewayBudgetMode::ProjectedTokenCap(1_262_626)))
            );
            assert_eq!(
                st.gateway_policies.get("beta"),
                Some(&(true, GatewayBudgetMode::ProjectedTokenCap(1_262_626)))
            );
        }
    }

    // R7 + issuer/appDomain collision checks in `workspace-controller check`:
    {
        let fixtures = repo_root().join("fixtures");
        let root = temp_dir("ws-r7-and-issuer-overlap");
        let base = root.join("base");
        let head = root.join("head");
        copy_tree(&fixtures.join("nordwerk"), &base);
        copy_tree(&fixtures.join("nordwerk"), &head);
        append_budgets_config(&base.join("installation.yaml"));
        append_budgets_config(&head.join("installation.yaml"));
        for dir in [&base, &head] {
            for entry in fs::read_dir(dir.join("streams")).unwrap() {
                set_stream_board_item(&entry.unwrap().path(), 17);
            }
        }
        fs::write(
            base.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        // Change `installation.board.repo` AND raise epic #17 without `raiseApproval` -> refused!
        let head_inst = fs::read_to_string(head.join("installation.yaml")).unwrap();
        fs::write(
            head.join("installation.yaml"),
            format!("{head_inst}\n  board:\n    repo: nordwerk/other-board\n"),
        )
        .unwrap();
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 250_000, None, None),
        )
        .unwrap();
        let report_r7 = run_check(&CheckArgs {
            base: base.clone(),
            head: head.clone(),
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report_r7.status, CheckStatus::Failed);
        assert!(
            report_r7
                .findings
                .iter()
                .any(|f| f.code == "budget-raise-approval-missing"),
            "R7: changing installation.board.repo must not bypass W61: {:?}",
            report_r7.findings
        );

        // Issuer host under `entry.appDomain` must be refused (`issuer-overlaps-app-domain`).
        let issuer_inst = fs::read_to_string(base.join("installation.yaml"))
            .unwrap()
            .replace(
                "https://id.nordwerk.example.org/realms/nordwerk",
                "https://id.apps.nordwerk.example.org/realms/nordwerk",
            );
        fs::write(
            head.join("installation.yaml"),
            issuer_inst.replace(
                "  entry:\n",
                "  entry:\n    appDomain: apps.nordwerk.example.org\n",
            ),
        )
        .unwrap();
        fs::write(
            head.join("budgets.yaml"),
            sample_budgets_yaml("enterprise", 100_000, None, None),
        )
        .unwrap();
        let report_issuer = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report_issuer.status, CheckStatus::Failed);
        assert!(
            report_issuer
                .findings
                .iter()
                .any(|f| f.code == "issuer-overlaps-app-domain"),
            "expected issuer-overlaps-app-domain, got: {:?}",
            report_issuer.findings
        );
        let _ = fs::remove_dir_all(&root);
    }
}

/// End-to-end coupled `BudgetReconciler` + `QuiesceReconciler` proof (`#148`):
/// a `usesKernel: true` Stream whose declaration stays `lifecycle: active` (`W6`) remains quiesced
/// across repeated `QuiesceReconciler` ticks (including leader failover with an empty
/// `BudgetStatusCache`) while budget suspension holds, then resumes cleanly once lifted.
#[tokio::test]
async fn coupled_budget_and_quiesce_reconcilers_never_oscillate_during_suspension() {
    use std::path::PathBuf;
    use workspace_controller::budget::KernelClientBudgetQuiesceOps;
    use workspace_controller::gate::mtls::SpiffeMtlsConfig;
    use workspace_controller::kernel_transport::KernelTransportConfig;
    use workspace_controller::quiesce::{
        KernelQuiesceClient, QuiesceAck, QuiesceConfig, QuiesceError, QuiesceReconciler,
        QuiesceStreamOutcome, QuiesceStreamSnapshot, QuiesceStreamSource, StreamOpenStatus,
    };

    #[derive(Default)]
    struct SharedKernelState {
        quiesced: bool,
        seq: u64,
        quiesce_calls: usize,
        resume_calls: usize,
        open_calls: usize,
    }

    #[derive(Clone, Default)]
    struct SharedKernelClient {
        state: Arc<Mutex<SharedKernelState>>,
    }

    impl KernelQuiesceClient for SharedKernelClient {
        async fn stream_quiesce(
            &self,
            _factory: &str,
            stream: &str,
        ) -> Result<QuiesceAck, QuiesceError> {
            let mut st = self.state.lock().unwrap();
            st.quiesce_calls += 1;
            st.quiesced = true;
            st.seq += 1;
            Ok(QuiesceAck {
                chain: format!("betrieb/{stream}"),
                chain_seq: st.seq,
            })
        }

        async fn stream_resume(
            &self,
            _factory: &str,
            stream: &str,
        ) -> Result<QuiesceAck, QuiesceError> {
            let mut st = self.state.lock().unwrap();
            st.resume_calls += 1;
            st.quiesced = false;
            st.seq += 1;
            Ok(QuiesceAck {
                chain: format!("betrieb/{stream}"),
                chain_seq: st.seq,
            })
        }

        async fn stream_open(
            &self,
            _factory: &str,
            _stream: &str,
        ) -> Result<StreamOpenStatus, QuiesceError> {
            let mut st = self.state.lock().unwrap();
            st.open_calls += 1;
            Ok(StreamOpenStatus {
                quiesced: st.quiesced,
                runs: Vec::new(),
                holds: Vec::new(),
                timers: Vec::new(),
                seq: st.seq,
            })
        }
    }

    #[derive(Clone)]
    struct CoupledQuiesceSource {
        cluster: Arc<Mutex<MockClusterState>>,
        budget_cache: Option<BudgetStatusCache>,
    }

    impl QuiesceStreamSource for CoupledQuiesceSource {
        async fn list_streams(&self) -> Result<Vec<QuiesceStreamSnapshot>, QuiesceError> {
            let st = self.cluster.lock().unwrap();
            Ok(st
                .streams
                .iter()
                .map(|s| QuiesceStreamSnapshot {
                    name: s.name.clone(),
                    namespace: s.namespace.clone(),
                    lifecycle: s.lifecycle,
                    uses_kernel: s.uses_kernel,
                })
                .collect())
        }

        async fn get_stream(
            &self,
            stream: &StreamName,
        ) -> Result<Option<QuiesceStreamSnapshot>, QuiesceError> {
            let st = self.cluster.lock().unwrap();
            Ok(st
                .streams
                .iter()
                .find(|s| s.name == *stream)
                .map(|s| QuiesceStreamSnapshot {
                    name: s.name.clone(),
                    namespace: s.namespace.clone(),
                    lifecycle: s.lifecycle,
                    uses_kernel: s.uses_kernel,
                }))
        }

        async fn is_budget_suspended(&self, stream: &StreamName) -> Result<bool, QuiesceError> {
            if self.budget_cache.as_ref().is_some_and(|c| {
                c.get(stream)
                    .is_some_and(|card| card.state == BudgetState::Suspended)
            }) {
                return Ok(true);
            }
            Ok(self
                .cluster
                .lock()
                .unwrap()
                .suspend_quotas
                .contains_key(stream.as_str()))
        }
    }

    let cluster = Arc::new(Mutex::new(MockClusterState::default()));
    {
        let mut st = cluster.lock().unwrap();
        st.streams.push(BudgetStreamInfo {
            name: StreamName::parse("alpha").unwrap(),
            namespace: "stream-alpha".to_owned(),
            lifecycle: Lifecycle::Active,
            uses_kernel: true,
            is_push_broker: false,
            board_item: Some(17),
            model_tokens_per_day: Some(10_000_000),
            hosted_models_allowed: true,
        });
        st.synced_pods.insert("alpha".to_owned(), 2);
        st.spend_cm_json = Some(spend_json_at(
            "nordwerk-eu",
            "2026-11",
            "2026-11-26T12:00:00Z",
            100_000,
            0,
        ));
    }

    let git = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("declarations", 100_000, None, None)),
        ..Default::default()
    }));
    let kernel = SharedKernelClient::default();
    let budget_cache = BudgetStatusCache::new();
    let budget_reconciler = BudgetReconciler::new(
        test_budget_config(),
        MockCluster {
            state: Arc::clone(&cluster),
        },
        MockGit {
            state: Arc::clone(&git),
        },
        KernelClientBudgetQuiesceOps::new(kernel.clone()),
        budget_cache.clone(),
    );

    let spiffe = SpiffeMtlsConfig::new(
        PathBuf::from("svid.pem"),
        PathBuf::from("svid.key"),
        PathBuf::from("bundle.pem"),
        "spiffe://nordwerk.example.org/core/workspace-controller",
        "spiffe://nordwerk.example.org/core/kernel",
    )
    .unwrap();
    let qcfg = QuiesceConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example",
        KernelTransportConfig::spiffe_mtls(
            "https://127.0.0.1:18443",
            spiffe,
            Duration::from_secs(2),
        )
        .unwrap(),
        Duration::from_secs(30),
        Duration::from_millis(50),
        Duration::from_secs(5),
    )
    .unwrap();
    let quiesce_reconciler = QuiesceReconciler::new(
        qcfg.clone(),
        CoupledQuiesceSource {
            cluster: Arc::clone(&cluster),
            budget_cache: Some(budget_cache.clone()),
        },
        kernel.clone(),
    );

    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T12:05:00Z").unwrap();

    // 1. Before suspension, `QuiesceReconciler` marks active `alpha` as resumed.
    let q0 = quiesce_reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        q0.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { .. }]
    ));
    assert!(!kernel.state.lock().unwrap().quiesced);
    assert_eq!(kernel.state.lock().unwrap().resume_calls, 1);

    // 2. Spend is 100% -> `BudgetReconciler` creates suspend quota + calls `stream_quiesce`.
    let s1 = budget_reconciler.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s1.streams_suspended, 1);
    assert!(kernel.state.lock().unwrap().quiesced);
    assert_eq!(kernel.state.lock().unwrap().quiesce_calls, 1);
    assert_eq!(
        budget_cache
            .get(&StreamName::parse("alpha").unwrap())
            .unwrap()
            .state,
        BudgetState::Suspended
    );

    // 3. Repeated `QuiesceReconciler` ticks keep `alpha` quiesced with ZERO `stream_resume` calls.
    for _ in 0..3 {
        let q = quiesce_reconciler.reconcile_all().await.unwrap();
        assert!(matches!(
            q.outcomes.as_slice(),
            [QuiesceStreamOutcome::SkippedBudgetSuspended {
                lifecycle: Lifecycle::Active,
                ..
            }]
        ));
    }
    assert!(kernel.state.lock().unwrap().quiesced);
    assert_eq!(kernel.state.lock().unwrap().resume_calls, 1);

    // 4. Fresh failover `QuiesceReconciler` with an EMPTY `BudgetStatusCache` reads durable
    //    `workspace-budget-suspend` quota and ALSO stays quiesced with ZERO `stream_resume` calls.
    let failover_quiesce = QuiesceReconciler::new(
        qcfg,
        CoupledQuiesceSource {
            cluster: Arc::clone(&cluster),
            budget_cache: Some(BudgetStatusCache::new()),
        },
        kernel.clone(),
    );
    let q_failover = failover_quiesce.reconcile_all().await.unwrap();
    assert!(matches!(
        q_failover.outcomes.as_slice(),
        [QuiesceStreamOutcome::SkippedBudgetSuspended { .. }]
    ));
    assert!(kernel.state.lock().unwrap().quiesced);
    assert_eq!(kernel.state.lock().unwrap().resume_calls, 1);

    // 5. Four-eyes budget raise lifts suspension -> `BudgetReconciler` resumes & deletes quota,
    //    and subsequent `QuiesceReconciler` ticks converge cleanly to resumed state.
    let raise_block = concat!(
        "      raiseApproval:\n",
        "        requestedBy: \"acct-finops-1\"\n",
        "        approvedBy: \"acct-lead-2\"\n",
        "        approvedAt: \"2026-11-26\"\n",
        "        reason: \"Approved month-end capacity raise\"\n",
    );
    git.lock().unwrap().budgets_yaml = Some(sample_budgets_yaml(
        "declarations",
        200_000,
        None,
        Some(raise_block),
    ));
    let s2 = budget_reconciler.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s2.streams_lifted, 1);
    assert!(!kernel.state.lock().unwrap().quiesced);
    assert!(cluster.lock().unwrap().suspend_quotas.is_empty());

    let q_after_lift = quiesce_reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        q_after_lift.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed {
            lifecycle: Lifecycle::Active,
            ..
        }]
    ));
    let q_steady = quiesce_reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        q_steady.outcomes.as_slice(),
        [QuiesceStreamOutcome::ResumeHeld {
            lifecycle: Lifecycle::Active,
            ..
        }]
    ));
    assert!(!kernel.state.lock().unwrap().quiesced);
}

/// Barrier-synchronized concurrent race test (`#148` M2): proves `StreamQuiesceLocks` strictly
/// serializes `BudgetReconciler::suspend_stream` (`apply_suspend_quota` + `stream_quiesce`)
/// against concurrent `QuiesceReconciler::reconcile_active` (`is_budget_suspended` +
/// `stream_resume`) across BOTH cold-leader (`prev == None`) and mid-suspend interleavings, and
/// confirms authoritative durable `ResourceQuota` lookup ignores stale positive cache entries.
#[tokio::test]
async fn concurrent_budget_suspend_and_quiesce_active_never_leave_suspended_stream_unquiesced() {
    use std::path::PathBuf;
    use tokio::sync::Notify;
    use workspace_controller::budget::KernelClientBudgetQuiesceOps;
    use workspace_controller::gate::mtls::SpiffeMtlsConfig;
    use workspace_controller::kernel_transport::KernelTransportConfig;
    use workspace_controller::quiesce::{
        KernelQuiesceClient, QuiesceAck, QuiesceConfig, QuiesceError, QuiesceReconciler,
        QuiesceStreamOutcome, QuiesceStreamSnapshot, QuiesceStreamSource, StreamOpenStatus,
        StreamQuiesceLocks,
    };

    #[derive(Default)]
    struct TracedKernelState {
        quiesced: bool,
        seq: u64,
        events: Vec<&'static str>,
    }

    #[derive(Clone)]
    struct TracedKernelClient {
        state: Arc<Mutex<TracedKernelState>>,
        before_quiesce_notify: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    impl KernelQuiesceClient for TracedKernelClient {
        async fn stream_quiesce(
            &self,
            _factory: &str,
            stream: &str,
        ) -> Result<QuiesceAck, QuiesceError> {
            if let Some((entered, proceed)) = &self.before_quiesce_notify {
                entered.notify_one();
                proceed.notified().await;
            }
            let mut st = self.state.lock().unwrap();
            st.events.push("budget:stream_quiesce");
            st.quiesced = true;
            st.seq += 1;
            Ok(QuiesceAck {
                chain: format!("betrieb/{stream}"),
                chain_seq: st.seq,
            })
        }

        async fn stream_resume(
            &self,
            _factory: &str,
            stream: &str,
        ) -> Result<QuiesceAck, QuiesceError> {
            let mut st = self.state.lock().unwrap();
            st.events.push("quiesce:stream_resume");
            st.quiesced = false;
            st.seq += 1;
            Ok(QuiesceAck {
                chain: format!("betrieb/{stream}"),
                chain_seq: st.seq,
            })
        }

        async fn stream_open(
            &self,
            _factory: &str,
            _stream: &str,
        ) -> Result<StreamOpenStatus, QuiesceError> {
            let st = self.state.lock().unwrap();
            Ok(StreamOpenStatus {
                quiesced: st.quiesced,
                runs: Vec::new(),
                holds: Vec::new(),
                timers: Vec::new(),
                seq: st.seq,
            })
        }
    }

    #[derive(Clone)]
    struct BarrierQuiesceSource {
        cluster: Arc<Mutex<MockClusterState>>,
        events: Arc<Mutex<TracedKernelState>>,
        list_streams_notify: Option<Arc<Notify>>,
        pause_after_check_false: Option<(Arc<Notify>, Arc<Notify>)>,
    }

    impl QuiesceStreamSource for BarrierQuiesceSource {
        async fn list_streams(&self) -> Result<Vec<QuiesceStreamSnapshot>, QuiesceError> {
            let snapshots = {
                let st = self.cluster.lock().unwrap();
                st.streams
                    .iter()
                    .map(|s| QuiesceStreamSnapshot {
                        name: s.name.clone(),
                        namespace: s.namespace.clone(),
                        lifecycle: s.lifecycle,
                        uses_kernel: s.uses_kernel,
                    })
                    .collect()
            };
            if let Some(n) = &self.list_streams_notify {
                n.notify_one();
            }
            Ok(snapshots)
        }

        async fn get_stream(
            &self,
            stream: &StreamName,
        ) -> Result<Option<QuiesceStreamSnapshot>, QuiesceError> {
            let st = self.cluster.lock().unwrap();
            Ok(st
                .streams
                .iter()
                .find(|s| s.name == *stream)
                .map(|s| QuiesceStreamSnapshot {
                    name: s.name.clone(),
                    namespace: s.namespace.clone(),
                    lifecycle: s.lifecycle,
                    uses_kernel: s.uses_kernel,
                }))
        }

        async fn is_budget_suspended(&self, stream: &StreamName) -> Result<bool, QuiesceError> {
            let suspended = self
                .cluster
                .lock()
                .unwrap()
                .suspend_quotas
                .contains_key(stream.as_str());
            self.events.lock().unwrap().events.push(if suspended {
                "quiesce:check_true"
            } else {
                "quiesce:check_false"
            });
            if !suspended && let Some((entered, proceed)) = &self.pause_after_check_false {
                entered.notify_one();
                proceed.notified().await;
            }
            Ok(suspended)
        }
    }

    struct TracingCluster {
        inner: MockCluster,
        events: Arc<Mutex<TracedKernelState>>,
        before_suspend_notify: Option<Arc<Notify>>,
    }

    impl BudgetClusterOps for TracingCluster {
        async fn list_streams(&self) -> Result<Vec<BudgetStreamInfo>, BudgetError> {
            self.inner.list_streams().await
        }
        async fn read_spend_config_map(
            &self,
            namespace: &str,
            name: &str,
        ) -> Result<Option<String>, BudgetError> {
            self.inner.read_spend_config_map(namespace, name).await
        }
        async fn get_suspend_quota(
            &self,
            stream: &StreamName,
        ) -> Result<Option<SuspendQuotaRecord>, BudgetError> {
            let res = self.inner.get_suspend_quota(stream).await;
            if let Some(n) = &self.before_suspend_notify {
                n.notify_one();
            }
            res
        }
        async fn apply_suspend_quota(
            &self,
            stream: &StreamName,
            record: &SuspendQuotaRecord,
        ) -> Result<(), BudgetError> {
            self.events
                .lock()
                .unwrap()
                .events
                .push("budget:apply_suspend_quota");
            self.inner.apply_suspend_quota(stream, record).await
        }
        async fn delete_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
            self.inner.delete_suspend_quota(stream).await
        }
        async fn delete_synced_workload_pods(
            &self,
            stream: &StreamName,
            grace_period_secs: i64,
        ) -> Result<usize, BudgetError> {
            self.inner
                .delete_synced_workload_pods(stream, grace_period_secs)
                .await
        }
        async fn apply_gateway_budget_policy(
            &self,
            stream: &StreamName,
            hosted_models_allowed: bool,
            mode: GatewayBudgetMode,
        ) -> Result<(), BudgetError> {
            self.inner
                .apply_gateway_budget_policy(stream, hosted_models_allowed, mode)
                .await
        }
        async fn delete_gateway_budget_policy(
            &self,
            stream: &StreamName,
        ) -> Result<bool, BudgetError> {
            self.inner.delete_gateway_budget_policy(stream).await
        }
    }

    let make_qcfg = || {
        let spiffe = SpiffeMtlsConfig::new(
            PathBuf::from("svid.pem"),
            PathBuf::from("svid.key"),
            PathBuf::from("bundle.pem"),
            "spiffe://nordwerk.example.org/core/workspace-controller",
            "spiffe://nordwerk.example.org/core/kernel",
        )
        .unwrap();
        QuiesceConfig::new(
            DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
            DnsLabel::parse("nordwerk", "factory").unwrap(),
            "ws.nordwerk.example",
            KernelTransportConfig::spiffe_mtls(
                "https://127.0.0.1:18443",
                spiffe,
                Duration::from_secs(2),
            )
            .unwrap(),
            Duration::from_secs(30),
            Duration::from_millis(50),
            Duration::from_secs(5),
        )
        .unwrap()
    };

    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T12:05:00Z").unwrap();

    // Ordering B (cold-leader race): `QuiesceReconciler::reconcile_active` (`prev == None`)
    // observes `is_budget_suspended == false` and pauses BEFORE calling `stream_resume` while
    // `BudgetReconciler::suspend_stream` runs concurrently. With shared `StreamQuiesceLocks`,
    // `BudgetReconciler` blocks until `stream_resume` finishes, then persists the suspend quota
    // and calls `stream_quiesce` — leaving the Stream strictly quiesced when its quota exists!
    {
        let cluster = Arc::new(Mutex::new(MockClusterState::default()));
        {
            let mut st = cluster.lock().unwrap();
            st.streams.push(BudgetStreamInfo {
                name: StreamName::parse("alpha").unwrap(),
                namespace: "stream-alpha".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                is_push_broker: false,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
            });
            st.spend_cm_json = Some(spend_json_at(
                "nordwerk-eu",
                "2026-11",
                "2026-11-26T12:00:00Z",
                100_000,
                0,
            ));
        }
        let git = Arc::new(Mutex::new(MockGitState {
            budgets_yaml: Some(sample_budgets_yaml("declarations", 100_000, None, None)),
            ..Default::default()
        }));
        let kernel_state = Arc::new(Mutex::new(TracedKernelState::default()));
        let kernel = TracedKernelClient {
            state: Arc::clone(&kernel_state),
            before_quiesce_notify: None,
        };
        let locks = StreamQuiesceLocks::new();
        let quiesce_checked = Arc::new(Notify::new());
        let allow_quiesce_resume = Arc::new(Notify::new());
        let budget_ready = Arc::new(Notify::new());

        let budget_rec = Arc::new(
            BudgetReconciler::new(
                test_budget_config(),
                TracingCluster {
                    inner: MockCluster {
                        state: Arc::clone(&cluster),
                    },
                    events: Arc::clone(&kernel_state),
                    before_suspend_notify: Some(Arc::clone(&budget_ready)),
                },
                MockGit {
                    state: Arc::clone(&git),
                },
                KernelClientBudgetQuiesceOps::new(kernel.clone()),
                BudgetStatusCache::new(),
            )
            .with_stream_locks(locks.clone()),
        );
        let quiesce_rec = Arc::new(
            QuiesceReconciler::new(
                make_qcfg(),
                BarrierQuiesceSource {
                    cluster: Arc::clone(&cluster),
                    events: Arc::clone(&kernel_state),
                    list_streams_notify: None,
                    pause_after_check_false: Some((
                        Arc::clone(&quiesce_checked),
                        Arc::clone(&allow_quiesce_resume),
                    )),
                },
                kernel,
            )
            .with_stream_locks(locks),
        );

        let q_rec = Arc::clone(&quiesce_rec);
        let q_task = tokio::spawn(async move { q_rec.reconcile_all().await.unwrap() });
        quiesce_checked.notified().await;

        let b_rec = Arc::clone(&budget_rec);
        let b_task = tokio::spawn(async move { b_rec.reconcile_once(now_nov26).await.unwrap() });
        // Wait until `BudgetReconciler` has read `get_suspend_quota` and is entering `suspend_stream`.
        budget_ready.notified().await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // `BudgetReconciler` must still be blocked on `StreamQuiesceLocks` (zero quota written yet).
        assert!(
            cluster.lock().unwrap().suspend_quotas.is_empty(),
            "BudgetReconciler must wait on StreamQuiesceLocks while cold-leader reconcile_active holds it"
        );

        allow_quiesce_resume.notify_one();
        let (q_rep, b_rep) = tokio::join!(q_task, b_task);
        let _ = q_rep.unwrap();
        assert_eq!(b_rep.unwrap().streams_suspended, 1);

        let st = kernel_state.lock().unwrap();
        assert_eq!(
            st.events,
            vec![
                "quiesce:check_false",
                "quiesce:stream_resume",
                "budget:apply_suspend_quota",
                "budget:stream_quiesce",
            ],
            "cold-leader reconcile_active and suspend_stream must strictly serialize"
        );
        assert!(
            st.quiesced,
            "suspended Stream must remain quiesced after concurrent cold-leader tick"
        );
        assert!(cluster.lock().unwrap().suspend_quotas.contains_key("alpha"));
    }

    // Ordering A (mid-suspend race): `BudgetReconciler::suspend_stream` applies the suspend quota
    // and pauses BEFORE `stream_quiesce` while `QuiesceReconciler::reconcile_active` starts
    // concurrently. `QuiesceReconciler` waits on `StreamQuiesceLocks`, then observes the quota
    // and suppresses `stream_resume` cleanly.
    {
        let cluster = Arc::new(Mutex::new(MockClusterState::default()));
        {
            let mut st = cluster.lock().unwrap();
            st.streams.push(BudgetStreamInfo {
                name: StreamName::parse("alpha").unwrap(),
                namespace: "stream-alpha".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                is_push_broker: false,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
            });
            st.spend_cm_json = Some(spend_json_at(
                "nordwerk-eu",
                "2026-11",
                "2026-11-26T12:00:00Z",
                100_000,
                0,
            ));
        }
        let git = Arc::new(Mutex::new(MockGitState {
            budgets_yaml: Some(sample_budgets_yaml("declarations", 100_000, None, None)),
            ..Default::default()
        }));
        let kernel_state = Arc::new(Mutex::new(TracedKernelState::default()));
        let before_quiesce_entered = Arc::new(Notify::new());
        let allow_budget_quiesce = Arc::new(Notify::new());
        let kernel = TracedKernelClient {
            state: Arc::clone(&kernel_state),
            before_quiesce_notify: Some((
                Arc::clone(&before_quiesce_entered),
                Arc::clone(&allow_budget_quiesce),
            )),
        };
        let locks = StreamQuiesceLocks::new();

        let budget_rec = Arc::new(
            BudgetReconciler::new(
                test_budget_config(),
                TracingCluster {
                    inner: MockCluster {
                        state: Arc::clone(&cluster),
                    },
                    events: Arc::clone(&kernel_state),
                    before_suspend_notify: None,
                },
                MockGit {
                    state: Arc::clone(&git),
                },
                KernelClientBudgetQuiesceOps::new(kernel.clone()),
                BudgetStatusCache::new(),
            )
            .with_stream_locks(locks.clone()),
        );
        let quiesce_listed = Arc::new(Notify::new());
        let quiesce_rec = Arc::new(
            QuiesceReconciler::new(
                make_qcfg(),
                BarrierQuiesceSource {
                    cluster: Arc::clone(&cluster),
                    events: Arc::clone(&kernel_state),
                    list_streams_notify: Some(Arc::clone(&quiesce_listed)),
                    pause_after_check_false: None,
                },
                kernel,
            )
            .with_stream_locks(locks),
        );

        let b_rec = Arc::clone(&budget_rec);
        let b_task = tokio::spawn(async move { b_rec.reconcile_once(now_nov26).await.unwrap() });
        before_quiesce_entered.notified().await;

        let q_rec = Arc::clone(&quiesce_rec);
        let q_task = tokio::spawn(async move { q_rec.reconcile_all().await.unwrap() });
        // Deterministically wait until `QuiesceReconciler` finished `list_streams` and is entering
        // `reconcile_active` -> `lock_stream("alpha")`, and verify it has NOT reached
        // `is_budget_suspended` while `BudgetReconciler` holds `StreamQuiesceLocks`.
        quiesce_listed.notified().await;
        tokio::task::yield_now().await;
        assert_eq!(
            kernel_state.lock().unwrap().events,
            vec!["budget:apply_suspend_quota"],
            "QuiesceReconciler must stay blocked on StreamQuiesceLocks until stream_quiesce completes"
        );
        allow_budget_quiesce.notify_one();

        let (b_rep, q_rep) = tokio::join!(b_task, q_task);
        assert_eq!(b_rep.unwrap().streams_suspended, 1);
        assert!(matches!(
            q_rep.unwrap().outcomes.as_slice(),
            [QuiesceStreamOutcome::SkippedBudgetSuspended {
                lifecycle: Lifecycle::Active,
                ..
            }]
        ));
        let st = kernel_state.lock().unwrap();
        assert_eq!(
            st.events,
            vec![
                "budget:apply_suspend_quota",
                "budget:stream_quiesce",
                "quiesce:check_true",
            ]
        );
        assert!(st.quiesced);
    }
}

/// Regression proof (`#148` M3): when `budgets.yaml` is removed (`required: false`) and
/// `delete_suspend_quota` fails inside `lift_suspension`, `reconcile_once` MUST propagate the
/// error, MUST NOT delete the gateway budget policy or wipe the failed Stream's `status_cache`
/// entry, and MUST converge cleanly on the next tick once quota deletion succeeds.
#[tokio::test]
async fn budgets_absent_cleanup_propagates_quota_delete_failure_and_recovers_on_retry() {
    struct FailDeleteCluster {
        inner: MockCluster,
        fail_delete_quota: Arc<std::sync::atomic::AtomicBool>,
    }

    impl BudgetClusterOps for FailDeleteCluster {
        async fn list_streams(&self) -> Result<Vec<BudgetStreamInfo>, BudgetError> {
            self.inner.list_streams().await
        }
        async fn read_spend_config_map(
            &self,
            namespace: &str,
            name: &str,
        ) -> Result<Option<String>, BudgetError> {
            self.inner.read_spend_config_map(namespace, name).await
        }
        async fn get_suspend_quota(
            &self,
            stream: &StreamName,
        ) -> Result<Option<SuspendQuotaRecord>, BudgetError> {
            self.inner.get_suspend_quota(stream).await
        }
        async fn apply_suspend_quota(
            &self,
            stream: &StreamName,
            record: &SuspendQuotaRecord,
        ) -> Result<(), BudgetError> {
            self.inner.apply_suspend_quota(stream, record).await
        }
        async fn delete_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
            if self
                .fail_delete_quota
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(BudgetError::ClusterFailed {
                    operation: "delete_suspend_quota",
                    detail: "simulated transient API failure".to_owned(),
                });
            }
            self.inner.delete_suspend_quota(stream).await
        }
        async fn delete_synced_workload_pods(
            &self,
            stream: &StreamName,
            grace_period_secs: i64,
        ) -> Result<usize, BudgetError> {
            self.inner
                .delete_synced_workload_pods(stream, grace_period_secs)
                .await
        }
        async fn apply_gateway_budget_policy(
            &self,
            stream: &StreamName,
            hosted_models_allowed: bool,
            mode: GatewayBudgetMode,
        ) -> Result<(), BudgetError> {
            self.inner
                .apply_gateway_budget_policy(stream, hosted_models_allowed, mode)
                .await
        }
        async fn delete_gateway_budget_policy(
            &self,
            stream: &StreamName,
        ) -> Result<bool, BudgetError> {
            self.inner.delete_gateway_budget_policy(stream).await
        }
    }

    let cluster = Arc::new(Mutex::new(MockClusterState::default()));
    {
        let mut st = cluster.lock().unwrap();
        st.streams.push(BudgetStreamInfo {
            name: StreamName::parse("alpha").unwrap(),
            namespace: "stream-alpha".to_owned(),
            lifecycle: Lifecycle::Active,
            uses_kernel: true,
            is_push_broker: false,
            board_item: Some(17),
            model_tokens_per_day: Some(10_000_000),
            hosted_models_allowed: true,
        });
        st.spend_cm_json = Some(spend_json_at(
            "nordwerk-eu",
            "2026-11",
            "2026-11-26T12:00:00Z",
            100_000,
            0,
        ));
    }
    let git = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("declarations", 100_000, None, None)),
        ..Default::default()
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: true,
        ..Default::default()
    }));
    let fail_delete_quota = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cache = BudgetStatusCache::new();

    let mut cfg = test_budget_config();
    cfg.required = false;
    let rec = BudgetReconciler::new(
        cfg,
        FailDeleteCluster {
            inner: MockCluster {
                state: Arc::clone(&cluster),
            },
            fail_delete_quota: Arc::clone(&fail_delete_quota),
        },
        MockGit {
            state: Arc::clone(&git),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cache.clone(),
    );

    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T12:05:00Z").unwrap();
    let alpha = StreamName::parse("alpha").unwrap();

    // 1. Suspend `alpha` while budgets.yaml is active.
    let s1 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s1.streams_suspended, 1);
    assert!(cluster.lock().unwrap().suspend_quotas.contains_key("alpha"));
    assert!(
        cluster
            .lock()
            .unwrap()
            .gateway_policies
            .contains_key("alpha")
    );
    assert_eq!(cache.get(&alpha).unwrap().state, BudgetState::Suspended);

    // 2. Remove `budgets.yaml` while `delete_suspend_quota` fails -> MUST return Err, keep
    //    `gateway_policies`, keep `suspend_quotas`, and preserve `status_cache` for `alpha`.
    git.lock().unwrap().budgets_yaml = None;
    fail_delete_quota.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = rec.reconcile_once(now_nov26).await.unwrap_err();
    assert_eq!(err.code(), "budget-cluster-failed");
    assert!(
        cluster.lock().unwrap().suspend_quotas.contains_key("alpha"),
        "quota remains persisted when delete fails"
    );
    assert!(
        cluster
            .lock()
            .unwrap()
            .gateway_policies
            .contains_key("alpha"),
        "gateway policy must not be deleted when lift_suspension failed"
    );
    assert_eq!(
        cache.get(&alpha).unwrap().state,
        BudgetState::Suspended,
        "status_cache must preserve failed Stream instead of wiping it"
    );

    // 2b. Standby `refresh_status_cache_readonly` while `budgets.yaml` is absent and the
    //     suspend quota still exists MUST upgrade a lagging `Ok` card to `Suspended` AND
    //     synthesize a `Suspended` card on a cold standby cache (`SF1`/`SF2`).
    let mut lagging_card = cache.get(&alpha).unwrap();
    lagging_card.state = BudgetState::Ok;
    cache.insert(alpha.clone(), lagging_card);
    let standby_preserved = rec.refresh_status_cache_readonly(now_nov26).await.unwrap();
    assert_eq!(standby_preserved, 1);
    assert_eq!(
        cache.get(&alpha).unwrap().state,
        BudgetState::Suspended,
        "standby read-only refresh must force Suspended state while suspend quota remains persisted"
    );

    let cold_cache = BudgetStatusCache::new();
    let cold_rec = BudgetReconciler::new(
        {
            let mut c = test_budget_config();
            c.required = false;
            c
        },
        MockCluster {
            state: Arc::clone(&cluster),
        },
        MockGit {
            state: Arc::clone(&git),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        cold_cache.clone(),
    );
    let cold_count = cold_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(cold_count, 1);
    let synth = cold_cache.get(&alpha).unwrap();
    assert_eq!(synth.state, BudgetState::Suspended);
    assert_eq!(synth.board_item, 17);
    assert_eq!(synth.currency, None);
    assert_eq!(synth.monthly_budget_cents, None);
    assert_eq!(synth.spent_cents, None);

    // 2c. Detached stream whose absence cleanup fails MUST also preserve its cached card (SF2).
    cluster.lock().unwrap().streams[0].lifecycle = Lifecycle::Detached;
    let err_det = rec.reconcile_once(now_nov26).await.unwrap_err();
    assert_eq!(err_det.code(), "budget-cluster-failed");
    assert_eq!(
        cache.get(&alpha).unwrap().state,
        BudgetState::Suspended,
        "failed detached stream absence cleanup must preserve cached card"
    );
    cluster.lock().unwrap().streams[0].lifecycle = Lifecycle::Active;

    // 3. Retry once quota deletion recovers -> succeeds cleanly, removes quota + gateway policy + cache.
    fail_delete_quota.store(false, std::sync::atomic::Ordering::SeqCst);
    let s2 = rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s2.streams_lifted, 1);
    assert_eq!(s2.stream_errors, 0);
    assert!(cluster.lock().unwrap().suspend_quotas.is_empty());
    assert!(cache.get(&alpha).is_none());
    let standby_cleared = rec.refresh_status_cache_readonly(now_nov26).await.unwrap();
    assert_eq!(standby_cleared, 0);
    assert!(cluster.lock().unwrap().gateway_policies.is_empty());
    assert!(cache.get(&alpha).is_none());
}

/// Regression proof (`#160` Item 1, `SPEC.md` §9.8 fail-closed exception):
/// When a stale (>48h old) valid `mtd.json` for the **current** UTC month already records
/// `>= suspendPercent` spend and no prior `workspace-budget-suspend` quota exists:
/// - Both leader and standby resolve `BudgetState::Suspended`;
/// - Leader suspends active Streams fail-closed (creates quota, enforces external + internal
///   `Suspended429`, quiesces K5, deletes synced pods) and enforces internal `Suspended429` on
///   sleeping `usesKernel` Streams without waking them;
/// - In the exact same stale snapshot, a sibling epic below `suspendPercent` (`85%`) stays in
///   `BudgetState::Stale` with zero pod stops, zero quota creation, and zero new gateway policies;
/// - A stale prior-month snapshot (`2026-10` evaluated in `2026-11`) resets spend to `0` and
///   stays in `BudgetState::Stale` without creating any new suspension.
#[tokio::test]
async fn stale_current_month_exceeded_snapshot_suspends_fail_closed_without_prior_quota() {
    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T09:00:00Z").unwrap();
    let stale_nov23 = "2026-11-23T08:00:00Z"; // > 48h old, still current month `2026-11`

    let mut cfg = test_budget_config();
    cfg.gateway.as_mut().unwrap().internal_kernel_spiffe_id =
        Some("spiffe://nordwerk.example.org/core/kernel".to_owned());

    let alpha = StreamName::parse("alpha").unwrap();
    let zzz = StreamName::parse("zzz").unwrap();
    let beta = StreamName::parse("beta").unwrap();

    let cluster_state = Arc::new(Mutex::new(MockClusterState {
        streams: vec![
            BudgetStreamInfo {
                name: alpha.clone(),
                namespace: "stream-alpha".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: zzz.clone(),
                namespace: "stream-zzz".to_owned(),
                lifecycle: Lifecycle::Sleeping,
                uses_kernel: true,
                board_item: Some(17),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
            BudgetStreamInfo {
                name: beta.clone(),
                namespace: "stream-beta".to_owned(),
                lifecycle: Lifecycle::Active,
                uses_kernel: false,
                board_item: Some(18),
                model_tokens_per_day: Some(10_000_000),
                hosted_models_allowed: true,
                is_push_broker: false,
            },
        ],
        // Epic 17 is at 100% (100_000/100_000); Epic 18 is at 85% (85_000/100_000).
        // Zero prior `suspend_quotas` exist!
        spend_cm_json: Some(spend_json_at(
            "nordwerk-eu",
            "2026-11",
            stale_nov23,
            100_000,
            85_000,
        )),
        synced_pods: BTreeMap::from([("alpha".to_owned(), 2), ("beta".to_owned(), 1)]),
        ..Default::default()
    }));
    let git_state = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("enterprise", 100_000, None, None)),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: true,
        ..Default::default()
    }));

    // Check standby FIRST while `suspend_quotas` is completely empty!
    let standby_cache = BudgetStatusCache::new();
    let standby_rec = BudgetReconciler::new(
        cfg.clone(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        standby_cache.clone(),
    );
    let refreshed_before = standby_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(refreshed_before, 3);
    assert_eq!(
        standby_cache.get(&alpha).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(
        standby_cache.get(&zzz).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(standby_cache.get(&beta).unwrap().state, BudgetState::Stale);
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());

    // Now run leader reconcile: `alpha` MUST suspend fail-closed, `zzz` stays asleep with
    // internal `Suspended429`, and `beta` (< 100%) stays `Stale` with zero pod stops.
    let leader_cache = BudgetStatusCache::new();
    let leader_rec = BudgetReconciler::new(
        cfg.clone(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        leader_cache.clone(),
    );
    let summary = leader_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(summary.streams_suspended, 1);
    assert_eq!(summary.pods_deleted, 2);
    assert_eq!(summary.warnings_posted, 2);
    {
        let gs = git_state.lock().unwrap();
        let epic17_comments = gs
            .comments
            .get(&("nordwerk/board".to_owned(), 17))
            .expect("epic 17 suspended comment");
        assert_eq!(epic17_comments.len(), 1);
        assert!(
            epic17_comments[0].contains(&suspended_comment_marker("nordwerk-eu", "2026-11", 17)),
            "epic 17 must receive idempotent suspended marker comment: {:?}",
            epic17_comments
        );
        let epic18_comments = gs
            .comments
            .get(&("nordwerk/board".to_owned(), 18))
            .expect("epic 18 stale comment");
        assert_eq!(epic18_comments.len(), 1);
        assert!(
            epic18_comments[0].contains(&stale_comment_marker("nordwerk-eu", "2026-11", 18)),
            "epic 18 must receive idempotent stale marker comment: {:?}",
            epic18_comments
        );
    }
    assert_eq!(
        leader_cache.get(&alpha).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(
        leader_cache.get(&zzz).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(leader_cache.get(&beta).unwrap().state, BudgetState::Stale);
    {
        let st = cluster_state.lock().unwrap();
        assert!(st.suspend_quotas.contains_key("alpha"));
        assert!(!st.suspend_quotas.contains_key("zzz"));
        assert!(!st.suspend_quotas.contains_key("beta"));
        assert_eq!(
            st.gateway_policies.get("alpha"),
            Some(&(true, GatewayBudgetMode::Suspended429))
        );
        assert_eq!(
            st.internal_gateway_policies.get("alpha"),
            Some(&(true, GatewayBudgetMode::Suspended429))
        );
        assert!(!st.gateway_policies.contains_key("zzz"));
        assert_eq!(
            st.internal_gateway_policies.get("zzz"),
            Some(&(true, GatewayBudgetMode::Suspended429))
        );
        assert!(!st.gateway_policies.contains_key("beta"));
        assert_eq!(st.synced_pods.get("beta"), Some(&1));
    }
    assert_eq!(
        quiesce_state.lock().unwrap().quiesced_streams,
        vec!["alpha"]
    );

    // Contrast: stale prior-month snapshot (`2026-10` evaluated in `2026-11`) with `100%` spend
    // and NO existing suspension quota resets spend to `0` -> BOTH leader and standby resolve
    // `Stale` with zero new suspension.
    {
        let mut st = cluster_state.lock().unwrap();
        st.suspend_quotas.clear();
        st.gateway_policies.clear();
        st.internal_gateway_policies.clear();
        st.synced_pods.insert("alpha".to_owned(), 2);
        st.spend_cm_json = Some(spend_json_at(
            "nordwerk-eu",
            "2026-10",
            "2026-10-31T23:00:00Z",
            100_000,
            100_000,
        ));
    }
    quiesce_state.lock().unwrap().quiesced_streams.clear();
    let prior_summary = leader_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(prior_summary.streams_suspended, 0);
    assert_eq!(prior_summary.pods_deleted, 0);
    assert!(cluster_state.lock().unwrap().suspend_quotas.is_empty());
    assert_eq!(leader_cache.get(&alpha).unwrap().state, BudgetState::Stale);
    standby_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(standby_cache.get(&alpha).unwrap().state, BudgetState::Stale);
}

/// Regression proof (`#160` Item 3):
/// When a `Sleeping` Stream has an existing `workspace-budget-suspend` quota and fresh evaluation
/// yields `BudgetState::ModelBlocked`:
/// 1. While `can_lift_suspension == false`, BOTH leader and standby resolve `BudgetState::Suspended`
///    and internal gateway stays `Suspended429`;
/// 2. Once `can_lift_suspension == true` (e.g. epic cap raised in `budgets.yaml`), BOTH leader and
///    standby resolve `BudgetState::ModelBlocked`; leader keeps the `Sleeping` Stream asleep
///    (quota preserved, zero K5 `stream_resume`, external gateway policy untouched) while switching
///    internal gateway enforcement to `IncompleteSpend429`;
/// 3. Once the Stream later wakes to `Lifecycle::Active`, leader lifts the prior suspend quota,
///    resumes K5, and enforces `IncompleteSpend429` on both external and internal gateways.
#[tokio::test]
async fn sleeping_stream_with_lift_eligible_quota_and_fresh_model_blocked_aligns_leader_and_standby()
 {
    let now_nov26 = parse_rfc3339_utc_epoch_secs("2026-11-26T09:00:00Z").unwrap();
    let zzz = StreamName::parse("zzz").unwrap();

    let mut cfg = test_budget_config();
    cfg.gateway.as_mut().unwrap().internal_kernel_spiffe_id =
        Some("spiffe://nordwerk.example.org/core/kernel".to_owned());

    let incomplete_mtd = serde_json::json!({
        "schema": "workspace-epic-spend/v1",
        "installation": "nordwerk-eu",
        "month": "2026-11",
        "asOf": "2026-11-26T08:30:00Z",
        "checkedAt": "2026-11-26T08:30:00Z",
        "throughDate": "2026-11-25",
        "currency": "EUR",
        "provisional": true,
        "complete": false,
        "refusedCalls": 1,
        "epics": [
            {
                "boardRepo": "nordwerk/board",
                "boardItem": 17,
                "totalCents": 50_000,
                "computeCents": 50_000,
                "volumesCents": 0,
                "snapshotsCents": 0,
                "modelCents": 0,
                "inputTokens": 0,
                "cachedInputTokens": 0,
                "outputTokens": 0,
                "complete": false,
                "refusedCalls": 1
            }
        ]
    })
    .to_string();

    let cluster_state = Arc::new(Mutex::new(MockClusterState {
        streams: vec![BudgetStreamInfo {
            name: zzz.clone(),
            namespace: "stream-zzz".to_owned(),
            lifecycle: Lifecycle::Sleeping,
            uses_kernel: true,
            board_item: Some(17),
            model_tokens_per_day: Some(10_000_000),
            hosted_models_allowed: true,
            is_push_broker: false,
        }],
        spend_cm_json: Some(incomplete_mtd),
        suspend_quotas: BTreeMap::from([(
            "zzz".to_owned(),
            SuspendQuotaRecord {
                month: "2026-11".to_owned(),
                epic: "nordwerk/board#17".to_owned(),
                epic_cap_cents: 100_000,
                allocation_cap_cents: None,
                budget_quiesced: true,
            },
        )]),
        gateway_policies: BTreeMap::from([(
            "zzz".to_owned(),
            (true, GatewayBudgetMode::Suspended429),
        )]),
        internal_gateway_policies: BTreeMap::from([(
            "zzz".to_owned(),
            (true, GatewayBudgetMode::Suspended429),
        )]),
        ..Default::default()
    }));
    // Step 1: cap unchanged (`100_000`) -> `can_lift_suspension == false`.
    let git_state = Arc::new(Mutex::new(MockGitState {
        budgets_yaml: Some(sample_budgets_yaml("enterprise", 100_000, None, None)),
        comments: BTreeMap::new(),
    }));
    let quiesce_state = Arc::new(Mutex::new(MockQuiesceState {
        drained: true,
        ..Default::default()
    }));

    let leader_cache = BudgetStatusCache::new();
    let standby_cache = BudgetStatusCache::new();
    let leader_rec = BudgetReconciler::new(
        cfg.clone(),
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        leader_cache.clone(),
    );
    let standby_rec = BudgetReconciler::new(
        cfg,
        MockCluster {
            state: Arc::clone(&cluster_state),
        },
        MockGit {
            state: Arc::clone(&git_state),
        },
        MockQuiesce {
            state: Arc::clone(&quiesce_state),
        },
        standby_cache.clone(),
    );

    let s_unliftable = leader_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_unliftable.streams_lifted, 0);
    assert_eq!(s_unliftable.model_blocked_streams, 0);
    standby_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(
        leader_cache.get(&zzz).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(
        standby_cache.get(&zzz).unwrap().state,
        BudgetState::Suspended
    );
    assert_eq!(
        cluster_state
            .lock()
            .unwrap()
            .internal_gateway_policies
            .get("zzz"),
        Some(&(true, GatewayBudgetMode::Suspended429))
    );

    // Step 2: cap raised (`100_000 -> 200_000`) -> `can_lift_suspension == true` while `Sleeping`.
    git_state.lock().unwrap().budgets_yaml =
        Some(sample_budgets_yaml("enterprise", 200_000, None, None));
    let s_liftable_sleep = leader_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_liftable_sleep.streams_lifted, 0);
    assert_eq!(s_liftable_sleep.streams_suspended, 0);
    assert_eq!(s_liftable_sleep.model_blocked_streams, 1);
    standby_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(
        leader_cache.get(&zzz).unwrap().state,
        BudgetState::ModelBlocked,
        "leader must align with standby on Sleeping + lift-eligible quota + fresh ModelBlocked"
    );
    assert_eq!(
        standby_cache.get(&zzz).unwrap().state,
        BudgetState::ModelBlocked
    );
    {
        let st = cluster_state.lock().unwrap();
        assert!(
            st.suspend_quotas.contains_key("zzz"),
            "Sleeping Stream must keep suspend quota untouched until wake"
        );
        assert_eq!(
            st.gateway_policies.get("zzz"),
            Some(&(true, GatewayBudgetMode::Suspended429)),
            "Sleeping Stream external gateway policy must remain untouched"
        );
        assert_eq!(
            st.internal_gateway_policies.get("zzz"),
            Some(&(true, GatewayBudgetMode::IncompleteSpend429)),
            "Sleeping usesKernel Stream internal gateway policy must switch to IncompleteSpend429"
        );
    }
    assert!(quiesce_state.lock().unwrap().quiesced_streams.is_empty());
    assert!(quiesce_state.lock().unwrap().resumed_streams.is_empty());

    // Step 3: Stream wakes (`Active`) while still `ModelBlocked` -> quota lifts, K5 resumes,
    // and both external & internal gateways enforce `IncompleteSpend429`.
    cluster_state.lock().unwrap().streams[0].lifecycle = Lifecycle::Active;
    let s_awake = leader_rec.reconcile_once(now_nov26).await.unwrap();
    assert_eq!(s_awake.streams_lifted, 1);
    assert_eq!(s_awake.model_blocked_streams, 1);
    standby_rec
        .refresh_status_cache_readonly(now_nov26)
        .await
        .unwrap();
    assert_eq!(
        leader_cache.get(&zzz).unwrap().state,
        BudgetState::ModelBlocked
    );
    assert_eq!(
        standby_cache.get(&zzz).unwrap().state,
        BudgetState::ModelBlocked
    );
    {
        let st = cluster_state.lock().unwrap();
        assert!(!st.suspend_quotas.contains_key("zzz"));
        assert_eq!(
            st.gateway_policies.get("zzz"),
            Some(&(true, GatewayBudgetMode::IncompleteSpend429))
        );
        assert_eq!(
            st.internal_gateway_policies.get("zzz"),
            Some(&(true, GatewayBudgetMode::IncompleteSpend429))
        );
    }
    assert_eq!(quiesce_state.lock().unwrap().resumed_streams, vec!["zzz"]);
}
