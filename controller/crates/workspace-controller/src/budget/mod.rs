//! Leader-gated monthly epic budget reconciler (`SPEC.md` §§4.6, 5.6, 5.8, 9.5 B10, 9.8; `#137`).
//!
//! Feature: WS-COST-6
//!
//! Enforces monthly epic money caps derived strictly from:
//! 1. Root `budgets.yaml` (`workspaces/v1`) read from `git.declarationRepo`'s default branch; and
//! 2. The installation base's MTD spend ConfigMap (`workspace-epic-spend/v1`, key `mtd.json`)
//!    read via the controller's existing read-only ClusterRole (zero cloud credentials, zero CRDs).
//!
//! Guarantees:
//! - Never edits `streams/<name>.yaml` (`W6`) and never wakes `sleeping` or `detached` Streams.
//! - Fails closed on foreign installation `mtd.json`, currency mismatch, malformed payloads, or
//!   invalid `budgets.yaml` (making zero cluster or Forgejo mutations).
//! - At `< warnPercent` (e.g. 79%): no warning comment, no suspension.
//! - At `>= warnPercent` and `< suspendPercent` (e.g. 80%): posts exactly ONE idempotent Forgejo
//!   issue comment containing `<!-- workspace-budget-warning:<installation>:<YYYY-MM>:<boardItem> -->`
//!   with zero person names (checked against existing comment bodies on every tick/restart).
//! - At `>= suspendPercent` (e.g. 100%): applies `AgentgatewayPolicy/workspace-stream-<name>-budget`
//!   (`429`), applies `ResourceQuota/workspace-budget-suspend` (`PriorityClass In [workspace-workload]`,
//!   `pods: "0"`), calls K5 `stream-quiesce` + K4 `stream-open` drain check for `usesKernel: true`
//!   Streams before removing synced workload pods (`vcluster.loft.sh/managed-by: vc-<name>`) within
//!   rule A7's grace period (preserving control plane, CoreDNS, PVCs, and virtual state, `W37`).
//! - Between statements: projects remaining monthly budget into a conservative tighter gateway token
//!   cap override via `mtd.priceTable`, and lifts suspension automatically on budget raise or UTC
//!   calendar-month turn (`carryOver: false`).

use core::fmt;
use core::future::Future;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, ResourceQuota};
use kube::Api;
use kube::api::{DeleteParams, ListParams, Patch, PatchParams};
use kube::core::{ApiResource, DynamicObject, GroupVersionKind};
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::budgets::{
    BUDGETS_REPO_PATH, BudgetCurrency, BudgetState, DEFAULT_SPEND_CONFIGMAP_NAME,
    DEFAULT_SPEND_CONFIGMAP_NAMESPACE, EpicBudgetEvaluation, SPEND_CONFIGMAP_KEY,
    compute_projected_token_cap, evaluate_epic_budget, parse_and_validate_epic_spend_json,
    validate_budgets_value,
};
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::TreeSide;
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::quantities::{is_board_repo, is_dns_subdomain, is_trust_domain};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;

use crate::delivery::adapter::validate_dns_subdomain;
use crate::gate::GitTokenSourceConfig;
use crate::git::adapter::{GitAdapter, GitTokenFileProvider, parse_repo_owner_and_name};
use crate::git::forgejo::{ForgejoGitAdapter, OidcClientAssertionTokenProvider};
use crate::quiesce::{HttpKernelQuiesceClient, KernelQuiesceClient, QuiesceConfig};

/// Fixed host `ResourceQuota` name applied by the budget reconciler inside `stream-<name>`.
pub const BUDGET_SUSPEND_QUOTA_NAME: &str = "workspace-budget-suspend";

/// Default periodic reconciliation interval for the budget loop (60 s).
pub const DEFAULT_BUDGET_RECONCILE_SECS: u64 = 60;

/// Default declaration repository branch from which root `budgets.yaml` is read.
pub const DEFAULT_BUDGET_DECLARATION_BRANCH: &str = "main";

/// Default rule-A7-compliant pod deletion grace period (30 s, bounded 1..=30).
pub const DEFAULT_BUDGET_POD_GRACE_SECS: i64 = 30;

/// Typed errors emitted by the budget enforcement subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    GitFailed {
        operation: &'static str,
        detail: String,
    },
    InvalidBudgetsDeclaration {
        detail: String,
    },
    InvalidSpendSnapshot {
        detail: String,
    },
    ClusterFailed {
        operation: &'static str,
        detail: String,
    },
    QuiesceFailed {
        operation: &'static str,
        detail: String,
    },
}

impl BudgetError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "budget-config-invalid",
            Self::GitFailed { .. } => "budget-git-failed",
            Self::InvalidBudgetsDeclaration { .. } => "budget-declaration-invalid",
            Self::InvalidSpendSnapshot { .. } => "budget-spend-snapshot-invalid",
            Self::ClusterFailed { .. } => "budget-cluster-failed",
            Self::QuiesceFailed { .. } => "budget-quiesce-failed",
        }
    }

    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::InvalidBudgetsDeclaration { .. }
            | Self::InvalidSpendSnapshot { .. } => ErrorClass::Invalid,
            Self::GitFailed { .. } | Self::ClusterFailed { .. } | Self::QuiesceFailed { .. } => {
                ErrorClass::Unavailable
            }
        }
    }
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid budget configuration `{field}`: {reason}")
            }
            Self::GitFailed { operation, detail } => {
                write!(f, "budget Git operation `{operation}` failed: {detail}")
            }
            Self::InvalidBudgetsDeclaration { detail } => {
                write!(f, "invalid root budgets.yaml declaration: {detail}")
            }
            Self::InvalidSpendSnapshot { detail } => {
                write!(f, "invalid mtd.json spend snapshot: {detail}")
            }
            Self::ClusterFailed { operation, detail } => {
                write!(f, "budget cluster operation `{operation}` failed: {detail}")
            }
            Self::QuiesceFailed { operation, detail } => {
                write!(
                    f,
                    "budget kernel quiesce operation `{operation}` failed: {detail}"
                )
            }
        }
    }
}

impl core::error::Error for BudgetError {}

/// Read-only budget summary rendered on each accessible Stream card of the Connect page
/// (`SPEC.md` §§5.8, 9.8, `W65`). Carries zero person names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBudgetCard {
    pub board_item: u64,
    pub allocation_key: String,
    pub currency: BudgetCurrency,
    pub month: String,
    pub monthly_budget_cents: u64,
    pub spent_cents: u64,
    pub provisional: bool,
    pub state: BudgetState,
}

impl From<&EpicBudgetEvaluation> for StreamBudgetCard {
    fn from(eval: &EpicBudgetEvaluation) -> Self {
        Self {
            board_item: eval.board_item,
            allocation_key: eval.allocation_key.clone(),
            currency: eval.currency,
            month: eval.month.clone(),
            monthly_budget_cents: eval.monthly_budget_cents,
            spent_cents: eval.spent_cents,
            provisional: eval.provisional,
            state: eval.state,
        }
    }
}

/// Thread-safe in-memory cache populated by [`BudgetReconciler`] and read by [`crate::connect::server::ConnectServer`].
#[derive(Debug, Clone, Default)]
pub struct BudgetStatusCache {
    inner: Arc<RwLock<BTreeMap<StreamName, StreamBudgetCard>>>,
}

impl BudgetStatusCache {
    /// Creates an empty budget status cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the latest cached budget summary for `stream`, if present.
    #[must_use]
    pub fn get(&self, stream: &StreamName) -> Option<StreamBudgetCard> {
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(stream).cloned()
    }

    /// Replaces the entire cache snapshot atomically.
    pub fn replace_all(&self, snapshot: BTreeMap<StreamName, StreamBudgetCard>) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = snapshot;
    }

    /// Inserts or updates a single Stream budget card (useful in connect-page tests).
    pub fn insert(&self, stream: StreamName, card: StreamBudgetCard) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(stream, card);
    }
}

/// Optional gateway coordinates for `AgentgatewayPolicy/workspace-stream-<name>-budget` overrides
/// (populated when `installation.core` is present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetGatewayConfig {
    pub gateway_namespace: DnsLabel,
    pub trust_domain: String,
    pub rls_service_name: String,
    pub rls_service_port: u16,
    pub rls_domain: String,
}

/// Validated runtime configuration for [`BudgetReconciler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetConfig {
    pub installation_name: DnsLabel,
    pub factory_name: String,
    pub label_prefix: String,
    pub required: bool,
    pub spend_cm_namespace: DnsLabel,
    pub spend_cm_name: String,
    pub default_board_repo: String,
    pub declaration_branch: String,
    pub reconcile_interval: Duration,
    pub pod_grace_period_secs: i64,
    pub gateway: Option<BudgetGatewayConfig>,
}

impl BudgetConfig {
    /// Parses [`BudgetConfig`] from [`ControllerConfig`] and environment variables.
    ///
    /// Returns `Ok(None)` when none of the budget enforcement env vars are set (dormant default,
    /// preserving zero drift on existing standalone and kernel deployments).
    pub fn from_controller_config_and_env<F>(
        config: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, BudgetError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| {
            env_lookup(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let raw_required = non_empty("WORKSPACE_CONTROLLER_BUDGETS_REQUIRED");
        let raw_cm_ns = non_empty("WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAMESPACE");
        let raw_cm_name = non_empty("WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAME");
        if raw_required.is_none() && raw_cm_ns.is_none() && raw_cm_name.is_none() {
            return Ok(None);
        }

        let required = match raw_required.as_deref() {
            Some("true" | "1") => true,
            Some("false" | "0") | None => false,
            Some(_) => {
                return Err(BudgetError::InvalidConfig {
                    field: "budgetsRequired",
                    reason: "WORKSPACE_CONTROLLER_BUDGETS_REQUIRED must be `true` or `false`",
                });
            }
        };

        let installation_name = match config.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    BudgetError::InvalidConfig {
                        field: "installationName",
                        reason: "WORKSPACE_CONTROLLER_INSTALLATION_NAME is required when budgets are enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    BudgetError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid DNS label",
                    }
                })?
            }
        };

        let factory_name =
            non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME").ok_or(BudgetError::InvalidConfig {
                field: "factoryName",
                reason: "WORKSPACE_CONTROLLER_FACTORY_NAME is required when budgets are enabled",
            })?;

        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(BudgetError::InvalidConfig {
                field: "labelPrefix",
                reason: "WORKSPACE_CONTROLLER_LABEL_PREFIX is required when budgets are enabled",
            })?;
        validate_dns_subdomain(&label_prefix).map_err(|reason| BudgetError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        let spend_cm_ns_raw =
            raw_cm_ns.unwrap_or_else(|| DEFAULT_SPEND_CONFIGMAP_NAMESPACE.to_owned());
        let spend_cm_namespace = DnsLabel::parse(&spend_cm_ns_raw, "spendConfigMapNamespace")
            .map_err(|_| BudgetError::InvalidConfig {
                field: "spendConfigMapNamespace",
                reason: "must be a valid DNS label",
            })?;

        let spend_cm_name = raw_cm_name.unwrap_or_else(|| DEFAULT_SPEND_CONFIGMAP_NAME.to_owned());
        if !is_dns_subdomain(&spend_cm_name) {
            return Err(BudgetError::InvalidConfig {
                field: "spendConfigMapName",
                reason: "must be a valid DNS subdomain",
            });
        }

        let default_board_repo = match non_empty("WORKSPACE_CONTROLLER_BOARD_REPO") {
            Some(repo) => {
                if !is_board_repo(&repo) {
                    return Err(BudgetError::InvalidConfig {
                        field: "boardRepo",
                        reason: "WORKSPACE_CONTROLLER_BOARD_REPO must be `owner/name`",
                    });
                }
                repo
            }
            None => {
                let decl_repo = non_empty("WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO").ok_or(
                    BudgetError::InvalidConfig {
                        field: "boardRepo",
                        reason: "WORKSPACE_CONTROLLER_BOARD_REPO or WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO is required",
                    },
                )?;
                let (owner, name) = parse_repo_owner_and_name(&decl_repo).map_err(|_| {
                    BudgetError::InvalidConfig {
                        field: "boardRepo",
                        reason: "failed to derive default board repo from declaration repo URL",
                    }
                })?;
                format!("{owner}/{name}")
            }
        };

        let declaration_branch = non_empty("WORKSPACE_CONTROLLER_BUDGET_BRANCH")
            .unwrap_or_else(|| DEFAULT_BUDGET_DECLARATION_BRANCH.to_owned());

        let reconcile_secs = match non_empty("WORKSPACE_CONTROLLER_BUDGET_RECONCILE_SECS") {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| BudgetError::InvalidConfig {
                    field: "reconcileIntervalSecs",
                    reason: "must be an integer between 5 and 3600",
                })?;
                if !(5..=3600).contains(&secs) {
                    return Err(BudgetError::InvalidConfig {
                        field: "reconcileIntervalSecs",
                        reason: "must be between 5 and 3600 seconds",
                    });
                }
                secs
            }
            None => DEFAULT_BUDGET_RECONCILE_SECS,
        };

        let pod_grace_period_secs = match non_empty("WORKSPACE_CONTROLLER_BUDGET_POD_GRACE_SECS") {
            Some(raw) => {
                let secs = raw.parse::<i64>().map_err(|_| BudgetError::InvalidConfig {
                    field: "podGracePeriodSecs",
                    reason: "must be an integer between 1 and 30 (rule A7)",
                })?;
                if !(1..=30).contains(&secs) {
                    return Err(BudgetError::InvalidConfig {
                        field: "podGracePeriodSecs",
                        reason: "must be between 1 and 30 seconds (rule A7)",
                    });
                }
                secs
            }
            None => DEFAULT_BUDGET_POD_GRACE_SECS,
        };

        let gateway = match non_empty("WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE") {
            Some(gw_ns_raw) => {
                let gateway_namespace =
                    DnsLabel::parse(&gw_ns_raw, "gatewayNamespace").map_err(|_| {
                        BudgetError::InvalidConfig {
                            field: "gatewayNamespace",
                            reason: "must be a valid DNS label",
                        }
                    })?;
                let trust_domain = non_empty("WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN")
                    .or_else(|| {
                        non_empty("WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID").and_then(|sid| {
                            workspace_model::quantities::spiffe_trust_domain(&sid)
                                .map(str::to_owned)
                        })
                    })
                    .ok_or(BudgetError::InvalidConfig {
                        field: "trustDomain",
                        reason: "trust domain required for gateway budget policies",
                    })?;
                if !is_trust_domain(&trust_domain) {
                    return Err(BudgetError::InvalidConfig {
                        field: "trustDomain",
                        reason: "invalid SPIFFE trust domain",
                    });
                }
                let rls_service_name = non_empty("WORKSPACE_CONTROLLER_BUDGET_RLS_NAME")
                    .unwrap_or_else(|| "ratelimit".to_owned());
                let rls_service_port = match non_empty("WORKSPACE_CONTROLLER_BUDGET_RLS_PORT") {
                    Some(raw) => raw.parse::<u16>().map_err(|_| BudgetError::InvalidConfig {
                        field: "rlsPort",
                        reason: "must be a valid TCP port (1..=65535)",
                    })?,
                    None => 8081,
                };
                if rls_service_port == 0 {
                    return Err(BudgetError::InvalidConfig {
                        field: "rlsPort",
                        reason: "must be >= 1",
                    });
                }
                let rls_domain = non_empty("WORKSPACE_CONTROLLER_BUDGET_RLS_DOMAIN")
                    .unwrap_or_else(|| "workspace-models".to_owned());
                Some(BudgetGatewayConfig {
                    gateway_namespace,
                    trust_domain,
                    rls_service_name,
                    rls_service_port,
                    rls_domain,
                })
            }
            None => None,
        };

        Ok(Some(Self {
            installation_name,
            factory_name,
            label_prefix,
            required,
            spend_cm_namespace,
            spend_cm_name,
            default_board_repo,
            declaration_branch,
            reconcile_interval: Duration::from_secs(reconcile_secs),
            pod_grace_period_secs,
            gateway,
        }))
    }
}

/// Host Stream metadata observed by [`BudgetClusterOps::list_streams`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetStreamInfo {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
    pub uses_kernel: bool,
    pub board_item: Option<u64>,
    pub model_tokens_per_day: Option<u64>,
}

/// Enforcement mode applied to `AgentgatewayPolicy/workspace-stream-<name>-budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayBudgetMode {
    /// Immediate `429 Too Many Requests` (`epic_budget_exceeded`).
    Suspended429,
    /// Tighter intra-month daily token cap projected from remaining monthly budget (`W64`).
    ProjectedTokenCap(u32),
}

/// Cluster operations required by [`BudgetReconciler`].
pub trait BudgetClusterOps: Send + Sync {
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<BudgetStreamInfo>, BudgetError>> + Send;

    fn read_spend_config_map(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl Future<Output = Result<Option<String>, BudgetError>> + Send;

    fn has_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send;

    fn apply_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;

    fn delete_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send;

    fn delete_synced_workload_pods(
        &self,
        stream: &StreamName,
        grace_period_secs: i64,
    ) -> impl Future<Output = Result<usize, BudgetError>> + Send;

    fn apply_gateway_budget_policy(
        &self,
        stream: &StreamName,
        mode: GatewayBudgetMode,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;

    fn delete_gateway_budget_policy(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send;
}

/// Git/Forgejo operations required by [`BudgetReconciler`].
pub trait BudgetGitOps: Send + Sync {
    fn fetch_budgets_yaml(
        &self,
        branch: &str,
    ) -> impl Future<Output = Result<Option<String>, BudgetError>> + Send;

    fn list_epic_comment_bodies(
        &self,
        board_repo: &str,
        board_item: u64,
    ) -> impl Future<Output = Result<Vec<String>, BudgetError>> + Send;

    fn post_epic_comment(
        &self,
        board_repo: &str,
        board_item: u64,
        body: &str,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;
}

/// Kernel K5/K4 quiesce operations used when budget-suspending or resuming `usesKernel: true` Streams.
pub trait BudgetQuiesceOps: Send + Sync {
    fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;

    fn stream_open_drained(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send;

    fn stream_resume(
        &self,
        factory: &str,
        stream: &str,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;
}

/// No-op quiesce adapter for standalone installations (never called for `usesKernel: false` Streams;
/// fails closed if ever called unexpectedly for a `usesKernel: true` Stream).
#[derive(Debug, Clone, Copy, Default)]
pub struct StandaloneBudgetQuiesceOps;

impl BudgetQuiesceOps for StandaloneBudgetQuiesceOps {
    async fn stream_quiesce(&self, _factory: &str, _stream: &str) -> Result<(), BudgetError> {
        Err(BudgetError::QuiesceFailed {
            operation: "stream-quiesce",
            detail: "kernel quiesce client is not configured".to_owned(),
        })
    }

    async fn stream_open_drained(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<bool, BudgetError> {
        Err(BudgetError::QuiesceFailed {
            operation: "stream-open",
            detail: "kernel quiesce client is not configured".to_owned(),
        })
    }

    async fn stream_resume(&self, _factory: &str, _stream: &str) -> Result<(), BudgetError> {
        Err(BudgetError::QuiesceFailed {
            operation: "stream-resume",
            detail: "kernel quiesce client is not configured".to_owned(),
        })
    }
}

/// Adapter exposing any [`KernelQuiesceClient`] as [`BudgetQuiesceOps`].
pub struct KernelClientBudgetQuiesceOps<Q> {
    client: Q,
}

impl<Q> KernelClientBudgetQuiesceOps<Q> {
    #[must_use]
    pub const fn new(client: Q) -> Self {
        Self { client }
    }
}

impl<Q: KernelQuiesceClient> BudgetQuiesceOps for KernelClientBudgetQuiesceOps<Q> {
    async fn stream_quiesce(&self, factory: &str, stream: &str) -> Result<(), BudgetError> {
        self.client
            .stream_quiesce(factory, stream)
            .await
            .map(|_| ())
            .map_err(|err| BudgetError::QuiesceFailed {
                operation: "stream-quiesce",
                detail: err.code().to_owned(),
            })
    }

    async fn stream_open_drained(&self, factory: &str, stream: &str) -> Result<bool, BudgetError> {
        let status = self
            .client
            .stream_open(factory, stream)
            .await
            .map_err(|err| BudgetError::QuiesceFailed {
                operation: "stream-open",
                detail: err.code().to_owned(),
            })?;
        status
            .validate()
            .map_err(|err| BudgetError::QuiesceFailed {
                operation: "stream-open",
                detail: err.code().to_owned(),
            })?;
        Ok(status.is_drained_and_quiesced())
    }

    async fn stream_resume(&self, factory: &str, stream: &str) -> Result<(), BudgetError> {
        self.client
            .stream_resume(factory, stream)
            .await
            .map(|_| ())
            .map_err(|err| BudgetError::QuiesceFailed {
                operation: "stream-resume",
                detail: err.code().to_owned(),
            })
    }
}

/// Adapter exposing any [`GitAdapter`] as [`BudgetGitOps`].
pub struct GitAdapterBudgetOps<G> {
    git: G,
}

impl<G> GitAdapterBudgetOps<G> {
    #[must_use]
    pub const fn new(git: G) -> Self {
        Self { git }
    }
}

impl<G: GitAdapter> BudgetGitOps for GitAdapterBudgetOps<G> {
    async fn fetch_budgets_yaml(&self, branch: &str) -> Result<Option<String>, BudgetError> {
        self.git
            .fetch_branch_file(branch, BUDGETS_REPO_PATH)
            .await
            .map_err(|err| BudgetError::GitFailed {
                operation: "fetch_budgets_yaml",
                detail: err.code().to_owned(),
            })
    }

    async fn list_epic_comment_bodies(
        &self,
        board_repo: &str,
        board_item: u64,
    ) -> Result<Vec<String>, BudgetError> {
        self.git
            .list_issue_comment_bodies(board_repo, board_item)
            .await
            .map_err(|err| BudgetError::GitFailed {
                operation: "list_issue_comment_bodies",
                detail: err.code().to_owned(),
            })
    }

    async fn post_epic_comment(
        &self,
        board_repo: &str,
        board_item: u64,
        body: &str,
    ) -> Result<(), BudgetError> {
        self.git
            .create_issue_comment(board_repo, board_item, body)
            .await
            .map_err(|err| BudgetError::GitFailed {
                operation: "create_issue_comment",
                detail: err.code().to_owned(),
            })
    }
}

/// Returns the deterministic HTML deduplication marker embedded in 80 % warning comments (`W62`).
#[must_use]
pub fn warning_comment_marker(installation: &str, month: &str, board_item: u64) -> String {
    format!("<!-- workspace-budget-warning:{installation}:{month}:{board_item} -->")
}

/// Formats the strictly impersonal 80 % warning comment posted on a Forgejo epic (`W62`).
///
/// Contains zero person names, emails, or account identifiers.
#[must_use]
pub fn format_warning_comment(
    installation: &str,
    eval: &EpicBudgetEvaluation,
    warn_percent: u8,
) -> String {
    let marker = warning_comment_marker(installation, &eval.month, eval.board_item);
    let spent = eval.currency.format_cents(eval.spent_cents);
    let budget = eval.currency.format_cents(eval.monthly_budget_cents);
    let prov = if eval.provisional {
        " (provisional)"
    } else {
        ""
    };
    format!(
        "Budget warning for epic #{} (allocation `{}`): month-to-date spend {}{} reached the {}% threshold of monthly budget {} for {}.\n\nWorkspaces bound to this epic will be suspended automatically at 100% unless the monthly budget is raised via a four-eyes-approved pull request on `budgets.yaml`.\n\n{}",
        eval.board_item, eval.allocation_key, spent, prov, warn_percent, budget, eval.month, marker
    )
}

/// Builds the host `ResourceQuota/workspace-budget-suspend` JSON manifest (`SPEC.md` §§4.6, 9.8).
#[must_use]
pub fn build_suspend_quota_manifest(
    stream: &StreamName,
    installation_name: &str,
    label_prefix: &str,
) -> serde_json::Value {
    json!({
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": {
            "name": BUDGET_SUSPEND_QUOTA_NAME,
            "namespace": stream.namespace(),
            "labels": {
                "app.kubernetes.io/managed-by": "workspace-controller",
                "app.kubernetes.io/component": "budget-suspension",
                format!("{label_prefix}/installation"): installation_name,
                format!("{label_prefix}/stream"): stream.as_str(),
            }
        },
        "spec": {
            "hard": {
                "pods": "0"
            },
            "scopeSelector": {
                "matchExpressions": [
                    {
                        "scopeName": "PriorityClass",
                        "operator": "In",
                        "values": ["workspace-workload"]
                    }
                ]
            }
        }
    })
}

/// Builds the `AgentgatewayPolicy/workspace-stream-<name>-budget` manifest (`SPEC.md` §§4.6, 9.8).
#[must_use]
pub fn build_gateway_budget_policy_manifest(
    stream: &StreamName,
    installation_name: &str,
    label_prefix: &str,
    gw: &BudgetGatewayConfig,
    mode: GatewayBudgetMode,
) -> serde_json::Value {
    let policy_name = format!("workspace-stream-{}-budget", stream.as_str());
    let route_name = format!("workspace-stream-{}-models", stream.as_str());
    let ns = stream.namespace();
    let spiffe_id = format!("spiffe://{}/stream/{}", gw.trust_domain, stream.as_str());
    let spiffe_auth_expr = format!(
        "has(source.spiffeId) && source.spiffeId == '{spiffe_id}' && (!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == '{ns}')"
    );
    let stream_cel = format!("'{}'", stream.as_str());

    let traffic = match mode {
        GatewayBudgetMode::Suspended429 | GatewayBudgetMode::ProjectedTokenCap(0) => {
            let reason = if matches!(mode, GatewayBudgetMode::Suspended429) {
                "epic_budget_exceeded"
            } else {
                "epic_budget_projected_exhausted"
            };
            let body = json!({
                "error": reason,
                "attributedStream": stream.as_str(),
            })
            .to_string();
            json!({
                "authorization": {
                    "action": "Require",
                    "policy": {
                        "matchExpressions": [spiffe_auth_expr]
                    }
                },
                "directResponse": {
                    "status": 429,
                    "headers": [
                        {"name": "content-type", "value": "'application/json'"},
                        {"name": "x-agw-verified-stream", "value": stream_cel}
                    ],
                    "body": body
                }
            })
        }
        GatewayBudgetMode::ProjectedTokenCap(cap) => {
            let limit_override = format!("{{\"unit\":\"day\",\"requestsPerUnit\":{cap}}}");
            json!({
                "authorization": {
                    "action": "Require",
                    "policy": {
                        "matchExpressions": [spiffe_auth_expr]
                    }
                },
                "rateLimit": {
                    "global": {
                        "domain": gw.rls_domain,
                        "failureMode": "FailClosed",
                        "backendRef": {
                            "group": "",
                            "kind": "Service",
                            "name": gw.rls_service_name,
                            "port": gw.rls_service_port
                        },
                        "descriptors": [
                            {
                                "unit": "Tokens",
                                "entries": [
                                    {
                                        "name": "stream-budget",
                                        "expression": stream_cel
                                    }
                                ],
                                "limitOverride": limit_override
                            }
                        ]
                    }
                }
            })
        }
    };

    json!({
        "apiVersion": "agentgateway.dev/v1alpha1",
        "kind": "AgentgatewayPolicy",
        "metadata": {
            "name": policy_name,
            "namespace": gw.gateway_namespace.as_str(),
            "labels": {
                "app.kubernetes.io/managed-by": "workspace-controller",
                "app.kubernetes.io/component": "budget-enforcement",
                format!("{label_prefix}/installation"): installation_name,
                format!("{label_prefix}/stream"): stream.as_str(),
            }
        },
        "spec": {
            "targetRefs": [
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "name": route_name
                }
            ],
            "traffic": traffic
        }
    })
}

/// Summary of actions taken during one [`BudgetReconciler::reconcile_once`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetReconcileSummary {
    pub streams_evaluated: usize,
    pub warnings_posted: usize,
    pub streams_suspended: usize,
    pub streams_waiting_drain: usize,
    pub streams_lifted: usize,
    pub token_caps_projected: usize,
    pub pods_deleted: usize,
}

/// Deterministic leader-gated monthly epic budget reconciler (`SPEC.md` §§4.6, 9.8).
pub struct BudgetReconciler<C, G, Q> {
    config: BudgetConfig,
    cluster: C,
    git: G,
    quiesce: Q,
    status_cache: BudgetStatusCache,
}

impl<C, G, Q> BudgetReconciler<C, G, Q>
where
    C: BudgetClusterOps,
    G: BudgetGitOps,
    Q: BudgetQuiesceOps,
{
    #[must_use]
    pub const fn new(
        config: BudgetConfig,
        cluster: C,
        git: G,
        quiesce: Q,
        status_cache: BudgetStatusCache,
    ) -> Self {
        Self {
            config,
            cluster,
            git,
            quiesce,
            status_cache,
        }
    }

    /// Borrows the shared connect-page budget status cache.
    #[must_use]
    pub const fn status_cache(&self) -> &BudgetStatusCache {
        &self.status_cache
    }

    /// Executes one complete deterministic reconciliation pass for UTC calendar month `now_utc_month` (`YYYY-MM`).
    pub async fn reconcile_once(
        &self,
        now_utc_month: &str,
    ) -> Result<BudgetReconcileSummary, BudgetError> {
        let Some(raw_budgets) = self
            .git
            .fetch_budgets_yaml(&self.config.declaration_branch)
            .await?
        else {
            self.status_cache.replace_all(BTreeMap::new());
            return Ok(BudgetReconcileSummary::default());
        };

        let (parsed_val, spans) = parse_strict_yaml_with_spans(&raw_budgets).map_err(|err| {
            BudgetError::InvalidBudgetsDeclaration {
                detail: err.to_string(),
            }
        })?;
        let (budgets_doc, findings) =
            validate_budgets_value(&parsed_val, &spans, BUDGETS_REPO_PATH, TreeSide::Head);
        let Some(budgets_doc) = budgets_doc else {
            let first = findings
                .first()
                .map_or("validation failed", |f| f.code.as_str());
            return Err(BudgetError::InvalidBudgetsDeclaration {
                detail: format!("budgets.yaml failed validation: {first}"),
            });
        };
        let budgets = &budgets_doc.budgets;

        let spend_snapshot = match self
            .cluster
            .read_spend_config_map(
                self.config.spend_cm_namespace.as_str(),
                &self.config.spend_cm_name,
            )
            .await?
        {
            Some(raw_json) => Some(
                parse_and_validate_epic_spend_json(
                    &raw_json,
                    self.config.installation_name.as_str(),
                    budgets.currency,
                )
                .map_err(|detail| BudgetError::InvalidSpendSnapshot { detail })?,
            ),
            None => None,
        };

        let streams = self.cluster.list_streams().await?;
        let mut summary = BudgetReconcileSummary::default();
        let mut next_cache: BTreeMap<StreamName, StreamBudgetCard> = BTreeMap::new();
        let mut warned_epics_checked: BTreeSet<(String, u64)> = BTreeSet::new();

        for stream in &streams {
            if stream.lifecycle == Lifecycle::Detached {
                continue;
            }
            let Some(board_item) = stream.board_item else {
                continue;
            };
            let Some(eval) = evaluate_epic_budget(
                budgets,
                &self.config.default_board_repo,
                spend_snapshot.as_ref(),
                now_utc_month,
                &self.config.default_board_repo,
                board_item,
            ) else {
                continue;
            };

            summary.streams_evaluated = summary.streams_evaluated.saturating_add(1);
            next_cache.insert(stream.name.clone(), StreamBudgetCard::from(&eval));

            match eval.state {
                BudgetState::Suspended => {
                    // Sleeping Streams stay asleep (`W33`, `W63`): never wake or mutate pods.
                    if stream.lifecycle == Lifecycle::Sleeping {
                        continue;
                    }
                    if self.config.gateway.is_some() {
                        self.cluster
                            .apply_gateway_budget_policy(
                                &stream.name,
                                GatewayBudgetMode::Suspended429,
                            )
                            .await?;
                    }
                    self.cluster.apply_suspend_quota(&stream.name).await?;

                    let ready_to_delete_pods = if stream.uses_kernel {
                        self.quiesce
                            .stream_quiesce(&self.config.factory_name, stream.name.as_str())
                            .await?;
                        self.quiesce
                            .stream_open_drained(&self.config.factory_name, stream.name.as_str())
                            .await?
                    } else {
                        true
                    };

                    if ready_to_delete_pods {
                        let deleted = self
                            .cluster
                            .delete_synced_workload_pods(
                                &stream.name,
                                self.config.pod_grace_period_secs,
                            )
                            .await?;
                        summary.pods_deleted = summary.pods_deleted.saturating_add(deleted);
                        summary.streams_suspended = summary.streams_suspended.saturating_add(1);
                    } else {
                        summary.streams_waiting_drain =
                            summary.streams_waiting_drain.saturating_add(1);
                    }
                }
                BudgetState::Warning | BudgetState::Ok => {
                    if eval.state == BudgetState::Warning {
                        let epic_key = (eval.board_repo.clone(), eval.board_item);
                        if warned_epics_checked.insert(epic_key) {
                            let marker = warning_comment_marker(
                                self.config.installation_name.as_str(),
                                &eval.month,
                                eval.board_item,
                            );
                            let existing_bodies = self
                                .git
                                .list_epic_comment_bodies(&eval.board_repo, eval.board_item)
                                .await?;
                            if !existing_bodies.iter().any(|body| body.contains(&marker)) {
                                let comment = format_warning_comment(
                                    self.config.installation_name.as_str(),
                                    &eval,
                                    budgets.thresholds.warn_percent,
                                );
                                self.git
                                    .post_epic_comment(&eval.board_repo, eval.board_item, &comment)
                                    .await?;
                                summary.warnings_posted = summary.warnings_posted.saturating_add(1);
                            }
                        }
                    }

                    // Sleeping Streams stay asleep (`W33`, `W63`): never resume or lift onto active.
                    if stream.lifecycle == Lifecycle::Sleeping {
                        continue;
                    }

                    // Lift prior suspension atomically: resume K5 before deleting quota so any
                    // transient kernel error leaves the quota in place for retry on the next tick.
                    let was_suspended = self.cluster.has_suspend_quota(&stream.name).await?;
                    if was_suspended {
                        if stream.uses_kernel && stream.lifecycle == Lifecycle::Active {
                            self.quiesce
                                .stream_resume(&self.config.factory_name, stream.name.as_str())
                                .await?;
                        }
                        let _ = self.cluster.delete_suspend_quota(&stream.name).await?;
                        summary.streams_lifted = summary.streams_lifted.saturating_add(1);
                    }

                    // Intra-month gateway token-cap projection between daily statements (`W64`).
                    if self.config.gateway.is_some() {
                        let active_price_table = spend_snapshot
                            .as_ref()
                            .filter(|s| s.month == now_utc_month)
                            .and_then(|s| s.price_table.as_ref());
                        let projected = active_price_table.and_then(|pt| {
                            stream.model_tokens_per_day.and_then(|daily_cap| {
                                compute_projected_token_cap(
                                    eval.effective_remaining_cents,
                                    daily_cap,
                                    pt,
                                )
                            })
                        });
                        match projected {
                            Some(cap) => {
                                self.cluster
                                    .apply_gateway_budget_policy(
                                        &stream.name,
                                        GatewayBudgetMode::ProjectedTokenCap(cap),
                                    )
                                    .await?;
                                summary.token_caps_projected =
                                    summary.token_caps_projected.saturating_add(1);
                            }
                            None => {
                                let _ = self
                                    .cluster
                                    .delete_gateway_budget_policy(&stream.name)
                                    .await?;
                            }
                        }
                    }
                }
            }
        }

        self.status_cache.replace_all(next_cache);
        Ok(summary)
    }
}

/// Production Kubernetes implementation of [`BudgetClusterOps`].
#[derive(Clone)]
pub struct KubeBudgetClusterOps {
    client: kube::Client,
    config: BudgetConfig,
}

impl KubeBudgetClusterOps {
    #[must_use]
    pub const fn new(client: kube::Client, config: BudgetConfig) -> Self {
        Self { client, config }
    }

    fn agw_policy_api(&self, gateway_ns: &str) -> Api<DynamicObject> {
        let gvk = GroupVersionKind::gvk("agentgateway.dev", "v1alpha1", "AgentgatewayPolicy");
        let ar = ApiResource::from_gvk(&gvk);
        Api::namespaced_with(self.client.clone(), gateway_ns, &ar)
    }
}

impl BudgetClusterOps for KubeBudgetClusterOps {
    async fn list_streams(&self) -> Result<Vec<BudgetStreamInfo>, BudgetError> {
        let namespaces: Api<Namespace> = Api::all(self.client.clone());
        let stream_key = format!("{}/stream", self.config.label_prefix);
        let inst_key = format!("{}/installation", self.config.label_prefix);
        let lifecycle_key = format!("{}/lifecycle", self.config.label_prefix);
        let uses_kernel_key = format!("{}/uses-kernel", self.config.label_prefix);
        let board_item_key = format!("{}/board-item", self.config.label_prefix);
        let tokens_ann_key = format!("{}/model-tokens-per-day", self.config.label_prefix);

        let selector = format!("{inst_key}={}, {stream_key}", self.config.installation_name);
        let list = namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "list_streams",
                detail: err.to_string(),
            })?;

        let mut out = Vec::new();
        for ns in list.items {
            if ns.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let Some(ns_name) = ns.metadata.name.as_deref() else {
                continue;
            };
            let Some(labels) = ns.metadata.labels.as_ref() else {
                continue;
            };
            if labels.get(&inst_key).map(String::as_str)
                != Some(self.config.installation_name.as_str())
            {
                continue;
            }
            let Some(raw_stream) = labels.get(&stream_key) else {
                continue;
            };
            let Ok(stream_name) = StreamName::parse(raw_stream) else {
                continue;
            };
            if ns_name != stream_name.namespace() {
                continue;
            }
            let Some(lifecycle) = labels
                .get(&lifecycle_key)
                .and_then(|v| Lifecycle::from_str(v).ok())
            else {
                continue;
            };
            let uses_kernel = labels.get(&uses_kernel_key).map(String::as_str) == Some("true");
            let board_item = labels
                .get(&board_item_key)
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&n| n >= 1);
            let model_tokens_per_day = ns
                .metadata
                .annotations
                .as_ref()
                .and_then(|anns| anns.get(&tokens_ann_key))
                .and_then(|v| v.parse::<u64>().ok());

            out.push(BudgetStreamInfo {
                name: stream_name,
                namespace: ns_name.to_owned(),
                lifecycle,
                uses_kernel,
                board_item,
                model_tokens_per_day,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn read_spend_config_map(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<String>, BudgetError> {
        let cms: Api<ConfigMap> = Api::namespaced(self.client.clone(), namespace);
        let maybe_cm = cms
            .get_opt(name)
            .await
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "read_spend_config_map",
                detail: err.to_string(),
            })?;
        Ok(maybe_cm
            .and_then(|cm| cm.data)
            .and_then(|mut data| data.remove(SPEND_CONFIGMAP_KEY)))
    }

    async fn has_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        let quotas: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &stream.namespace());
        quotas
            .get_opt(BUDGET_SUSPEND_QUOTA_NAME)
            .await
            .map(|opt| opt.is_some())
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "has_suspend_quota",
                detail: err.to_string(),
            })
    }

    async fn apply_suspend_quota(&self, stream: &StreamName) -> Result<(), BudgetError> {
        let quotas: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &stream.namespace());
        let manifest = build_suspend_quota_manifest(
            stream,
            self.config.installation_name.as_str(),
            &self.config.label_prefix,
        );
        quotas
            .patch(
                BUDGET_SUSPEND_QUOTA_NAME,
                &PatchParams::apply("workspace-controller-budget").force(),
                &Patch::Apply(&manifest),
            )
            .await
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "apply_suspend_quota",
                detail: err.to_string(),
            })?;
        Ok(())
    }

    async fn delete_suspend_quota(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        let quotas: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &stream.namespace());
        match quotas
            .delete(BUDGET_SUSPEND_QUOTA_NAME, &DeleteParams::default())
            .await
        {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(resp)) if resp.code == 404 => Ok(false),
            Err(err) => Err(BudgetError::ClusterFailed {
                operation: "delete_suspend_quota",
                detail: err.to_string(),
            }),
        }
    }

    async fn delete_synced_workload_pods(
        &self,
        stream: &StreamName,
        grace_period_secs: i64,
    ) -> Result<usize, BudgetError> {
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &stream.namespace());
        let marker = format!("vcluster.loft.sh/managed-by=vc-{}", stream.as_str());
        let list = pods
            .list(&ListParams::default().labels(&marker))
            .await
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "list_synced_workload_pods",
                detail: err.to_string(),
            })?;
        let bounded_grace = grace_period_secs.clamp(1, 30);
        let dp = DeleteParams {
            grace_period_seconds: Some(u32::try_from(bounded_grace).unwrap_or(30)),
            ..DeleteParams::default()
        };
        let mut deleted = 0usize;
        for pod in list.items {
            if pod.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let Some(name) = pod.metadata.name.as_deref() else {
                continue;
            };
            match pods.delete(name, &dp).await {
                Ok(_) => deleted = deleted.saturating_add(1),
                Err(kube::Error::Api(resp)) if resp.code == 404 => {}
                Err(err) => {
                    return Err(BudgetError::ClusterFailed {
                        operation: "delete_synced_workload_pod",
                        detail: err.to_string(),
                    });
                }
            }
        }
        Ok(deleted)
    }

    async fn apply_gateway_budget_policy(
        &self,
        stream: &StreamName,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(());
        };
        let api = self.agw_policy_api(gw.gateway_namespace.as_str());
        let policy_name = format!("workspace-stream-{}-budget", stream.as_str());
        let manifest = build_gateway_budget_policy_manifest(
            stream,
            self.config.installation_name.as_str(),
            &self.config.label_prefix,
            gw,
            mode,
        );
        api.patch(
            &policy_name,
            &PatchParams::apply("workspace-controller-budget").force(),
            &Patch::Apply(&manifest),
        )
        .await
        .map_err(|err| BudgetError::ClusterFailed {
            operation: "apply_gateway_budget_policy",
            detail: err.to_string(),
        })?;
        Ok(())
    }

    async fn delete_gateway_budget_policy(&self, stream: &StreamName) -> Result<bool, BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(false);
        };
        let api = self.agw_policy_api(gw.gateway_namespace.as_str());
        let policy_name = format!("workspace-stream-{}-budget", stream.as_str());
        match api.delete(&policy_name, &DeleteParams::default()).await {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(resp)) if resp.code == 404 => Ok(false),
            Err(err) => Err(BudgetError::ClusterFailed {
                operation: "delete_gateway_budget_policy",
                detail: err.to_string(),
            }),
        }
    }
}

/// Returns the current UTC calendar month formatted as `YYYY-MM`.
#[must_use]
pub fn current_utc_month() -> String {
    let ts = k8s_openapi::jiff::Timestamp::now();
    let zdt = ts.to_zoned(k8s_openapi::jiff::tz::TimeZone::UTC);
    format!("{:04}-{:02}", zdt.year(), zdt.month())
}

/// Spawns the leader-gated in-cluster monthly epic budget reconciler loop.
pub fn spawn_kube_budget_reconciler(
    client: kube::Client,
    budget_cfg: BudgetConfig,
    git_gate_cfg: &crate::gate::GitGateRuntimeConfig,
    quiesce_cfg: Option<&QuiesceConfig>,
    status_cache: BudgetStatusCache,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, BudgetError> {
    let forgejo_cfg = git_gate_cfg.forgejo.clone();
    let cluster = KubeBudgetClusterOps::new(client, budget_cfg.clone());
    let interval = budget_cfg.reconcile_interval;

    let maybe_quiesce_client = match quiesce_cfg {
        Some(qcfg) => Some(
            HttpKernelQuiesceClient::from_transport_config(qcfg.kernel_transport()).map_err(
                |err| BudgetError::InvalidConfig {
                    field: "quiesceKernelTransport",
                    reason: err.code(),
                },
            )?,
        ),
        None => None,
    };

    match &git_gate_cfg.token_source {
        GitTokenSourceConfig::TokenFile(git_token_path) => {
            let git = ForgejoGitAdapter::new(
                forgejo_cfg,
                GitTokenFileProvider::new(git_token_path.clone()),
            );
            let git_ops = GitAdapterBudgetOps::new(git);
            match maybe_quiesce_client {
                Some(qclient) => {
                    let rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        KernelClientBudgetQuiesceOps::new(qclient),
                        status_cache,
                    );
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
                None => {
                    let rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        StandaloneBudgetQuiesceOps,
                        status_cache,
                    );
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
            }
        }
        GitTokenSourceConfig::OidcClientAssertion {
            token_endpoint,
            client_id,
            scope,
            sa_token_file,
            ca_bundle_path,
        } => {
            let provider = OidcClientAssertionTokenProvider::new(
                token_endpoint,
                client_id.clone(),
                scope.clone(),
                sa_token_file.clone(),
                ca_bundle_path.clone(),
                false,
            )
            .map_err(|err| BudgetError::InvalidConfig {
                field: "oidcTokenEndpoint",
                reason: err.code(),
            })?;
            let git = ForgejoGitAdapter::new(forgejo_cfg, provider);
            let git_ops = GitAdapterBudgetOps::new(git);
            match maybe_quiesce_client {
                Some(qclient) => {
                    let rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        KernelClientBudgetQuiesceOps::new(qclient),
                        status_cache,
                    );
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
                None => {
                    let rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        StandaloneBudgetQuiesceOps,
                        status_cache,
                    );
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
            }
        }
    }
}

async fn run_budget_loop<C, G, Q>(
    reconciler: BudgetReconciler<C, G, Q>,
    interval: Duration,
    stop_rx: &mut watch::Receiver<bool>,
) where
    C: BudgetClusterOps,
    G: BudgetGitOps,
    Q: BudgetQuiesceOps,
{
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let month = current_utc_month();
        match reconciler.reconcile_once(&month).await {
            Ok(summary) => {
                tracing::info!(
                    event = "budget_reconcile_completed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    month = %month,
                    streams_evaluated = summary.streams_evaluated,
                    warnings_posted = summary.warnings_posted,
                    streams_suspended = summary.streams_suspended,
                    streams_waiting_drain = summary.streams_waiting_drain,
                    streams_lifted = summary.streams_lifted,
                    token_caps_projected = summary.token_caps_projected,
                    pods_deleted = summary.pods_deleted,
                );
            }
            Err(err) => {
                tracing::warn!(
                    event = "budget_reconcile_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    month = %month,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
            }
        }
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(interval) => {}
        }
    }
}
