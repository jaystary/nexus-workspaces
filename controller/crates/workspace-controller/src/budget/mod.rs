//! Leader-gated monthly epic budget reconciler (`SPEC.md` §§4.6, 5.6, 5.8, 8.7, 9.5 B10, 9.8; `#137`, `#151`).
//!
//! Feature: WS-COST-6, WS-ENT-4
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
//! - At `>= suspendPercent` (e.g. 100%): applies `AgentgatewayPolicy/workspace-budget-stream-<name>`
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
    DEFAULT_SPEND_CONFIGMAP_NAMESPACE, DEFAULT_SPEND_MAX_AGE_SECS, EpicBudgetEvaluation,
    SPEND_CONFIGMAP_KEY, compute_projected_token_cap, evaluate_epic_budget,
    parse_and_validate_epic_spend_json, spend_snapshot_freshness, utc_month_from_epoch_secs,
    validate_budgets_value,
};
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::TreeSide;
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::quantities::{
    is_board_repo, is_dns_subdomain, is_spiffe_id, is_trust_domain, spiffe_trust_domain,
};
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
    pub currency: Option<BudgetCurrency>,
    pub month: String,
    pub monthly_budget_cents: Option<u64>,
    pub spent_cents: Option<u64>,
    pub provisional: bool,
    pub state: BudgetState,
}

impl From<&EpicBudgetEvaluation> for StreamBudgetCard {
    fn from(eval: &EpicBudgetEvaluation) -> Self {
        Self {
            board_item: eval.board_item,
            allocation_key: eval.allocation_key.clone(),
            currency: Some(eval.currency),
            month: eval.month.clone(),
            monthly_budget_cents: Some(eval.monthly_budget_cents),
            spent_cents: Some(eval.spent_cents),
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

/// Optional gateway coordinates for `AgentgatewayPolicy/workspace-budget-stream-<name>` overrides
/// (populated when `installation.core` is present).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetGatewayConfig {
    pub gateway_namespace: DnsLabel,
    pub trust_domain: String,
    pub rls_service_name: String,
    pub rls_service_port: u16,
    pub rls_domain: String,
    /// Installation-wide daily model token cap (`installation.modelTokensPerDay`), always preserved
    /// alongside the projected per-Stream descriptor when rule-level overrides replace the
    /// route-level `rateLimit` block (`SPEC.md` §9.8).
    pub installation_tokens_per_day: u32,
    /// Optional kernel SPIFFE ID enabling paired `AgentgatewayPolicy/workspace-budget-internal-<stream>`
    /// enforcement on `model-gateway-internal:9443` (`SPEC.md` §8.7, `WS-ENT-4`).
    pub internal_kernel_spiffe_id: Option<String>,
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
    pub spend_max_age: Duration,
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

        let spend_max_age_secs = match non_empty("WORKSPACE_CONTROLLER_BUDGET_SPEND_MAX_AGE_SECS") {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| BudgetError::InvalidConfig {
                    field: "spendMaxAgeSecs",
                    reason: "must be an integer between 60 and 604800",
                })?;
                if !(60..=604_800).contains(&secs) {
                    return Err(BudgetError::InvalidConfig {
                        field: "spendMaxAgeSecs",
                        reason: "must be between 60 and 604800 seconds",
                    });
                }
                secs
            }
            None => DEFAULT_SPEND_MAX_AGE_SECS,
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
                let raw_inst_tokens =
                    non_empty("WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY").ok_or(
                        BudgetError::InvalidConfig {
                            field: "installationTokensPerDay",
                            reason: "WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY is required when WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE is set",
                        },
                    )?;
                let installation_tokens_per_day =
                    raw_inst_tokens
                        .parse::<u32>()
                        .map_err(|_| BudgetError::InvalidConfig {
                            field: "installationTokensPerDay",
                            reason: "must be an integer between 0 and 4294967295",
                        })?;
                let internal_kernel_spiffe_id = match non_empty(
                    "WORKSPACE_CONTROLLER_BUDGET_INTERNAL_GATEWAY_NAME",
                ) {
                    Some(_) => {
                        let ksid = non_empty("WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID").ok_or(
                            BudgetError::InvalidConfig {
                                field: "internalKernelSpiffeId",
                                reason: "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID is required when WORKSPACE_CONTROLLER_BUDGET_INTERNAL_GATEWAY_NAME is set",
                            },
                        )?;
                        if !is_spiffe_id(&ksid)
                            || spiffe_trust_domain(&ksid) != Some(trust_domain.as_str())
                        {
                            return Err(BudgetError::InvalidConfig {
                                field: "internalKernelSpiffeId",
                                reason: "must be a valid SPIFFE ID under trustDomain",
                            });
                        }
                        Some(ksid)
                    }
                    None => None,
                };
                Some(BudgetGatewayConfig {
                    gateway_namespace,
                    trust_domain,
                    rls_service_name,
                    rls_service_port,
                    rls_domain,
                    installation_tokens_per_day,
                    internal_kernel_spiffe_id,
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
            spend_max_age: Duration::from_secs(spend_max_age_secs),
            pod_grace_period_secs,
            gateway,
        }))
    }
}

/// Returns the deterministic non-colliding `AgentgatewayPolicy` name for a Stream's budget
/// enforcement policy (`SPEC.md` §§4.4, 9.8).
#[must_use]
pub fn budget_gateway_policy_name(stream: &StreamName) -> String {
    format!("workspace-budget-stream-{}", stream.as_str())
}

/// Returns the deterministic non-colliding `AgentgatewayPolicy` name for a Stream's internal
/// `kernel-mtls` gateway budget enforcement policy (`SPEC.md` §§8.7, 9.8).
#[must_use]
pub fn budget_internal_gateway_policy_name(stream: &StreamName) -> String {
    format!("workspace-budget-internal-{}", stream.as_str())
}

/// Metadata recorded as annotations on `ResourceQuota/workspace-budget-suspend` when suspending a
/// Stream, enforcing the clean lift invariant (`SPEC.md` §9.8) and budget-owned quiesce tracking (`SPEC.md` §9.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendQuotaRecord {
    pub month: String,
    pub epic: String,
    pub epic_cap_cents: u64,
    pub allocation_cap_cents: Option<u64>,
    pub budget_quiesced: bool,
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
    /// Whether `stream.dataClass <= installation.hostedModelClearance` (mirrored from
    /// `<labelPrefix>/hosted-models-allowed` on `Namespace/stream-<name>`, defaulting fail-closed
    /// to `false` when absent).
    pub hosted_models_allowed: bool,
    /// Whether this Stream runs the zero-egress push-broker isolation profile
    /// (`<labelPrefix>/isolation-profile: zero-egress-push-broker`, `SPEC.md` §8.7), which renders
    /// zero external or internal model-gateway routes.
    pub is_push_broker: bool,
}

/// Enforcement mode applied to `AgentgatewayPolicy/workspace-budget-stream-<name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayBudgetMode {
    /// Immediate `429 Too Many Requests` (`epic_budget_exceeded`).
    Suspended429,
    /// Immediate `429 Too Many Requests` (`epic_spend_incomplete`, model calls only,
    /// workload pods keep running).
    IncompleteSpend429,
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

    fn get_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<SuspendQuotaRecord>, BudgetError>> + Send;

    fn apply_suspend_quota(
        &self,
        stream: &StreamName,
        record: &SuspendQuotaRecord,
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
        hosted_models_allowed: bool,
        mode: GatewayBudgetMode,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send;

    fn delete_gateway_budget_policy(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send;

    fn apply_internal_gateway_budget_policy(
        &self,
        _stream: &StreamName,
        _hosted_models_allowed: bool,
        _mode: GatewayBudgetMode,
    ) -> impl Future<Output = Result<(), BudgetError>> + Send {
        async { Ok(()) }
    }

    fn delete_internal_gateway_budget_policy(
        &self,
        _stream: &StreamName,
    ) -> impl Future<Output = Result<bool, BudgetError>> + Send {
        async { Ok(false) }
    }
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

/// Returns the deterministic HTML deduplication marker embedded in 100 % suspension comments (`SPEC.md` §9.8).
#[must_use]
pub fn suspended_comment_marker(installation: &str, month: &str, board_item: u64) -> String {
    format!("<!-- workspace-budget-suspended:{installation}:{month}:{board_item} -->")
}

/// Returns the deterministic HTML deduplication marker embedded in incomplete-spend (`429`) comments (`SPEC.md` §9.8).
#[must_use]
pub fn incomplete_comment_marker(installation: &str, month: &str, board_item: u64) -> String {
    format!("<!-- workspace-budget-incomplete:{installation}:{month}:{board_item} -->")
}

/// Returns the deterministic HTML deduplication marker embedded in stale-spend alerts (`SPEC.md` §9.8).
#[must_use]
pub fn stale_comment_marker(installation: &str, month: &str, board_item: u64) -> String {
    format!("<!-- workspace-budget-stale:{installation}:{month}:{board_item} -->")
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

/// Formats the strictly impersonal 100 % suspension comment posted on a Forgejo epic (`SPEC.md` §9.8).
#[must_use]
pub fn format_suspended_comment(installation: &str, eval: &EpicBudgetEvaluation) -> String {
    let marker = suspended_comment_marker(installation, &eval.month, eval.board_item);
    let spent = eval.currency.format_cents(eval.spent_cents);
    let budget = eval.currency.format_cents(eval.monthly_budget_cents);
    format!(
        "Budget suspension active for epic #{} (allocation `{}`): month-to-date spend {} reached the monthly ceiling {} for {}.\n\nActive workspaces bound to this epic are suspended (gateway model calls return 429 and workload pods are paused while control planes and volumes remain intact) until the monthly budget is raised via a four-eyes-approved pull request on `budgets.yaml` or the UTC calendar month resets.\n\n{}",
        eval.board_item, eval.allocation_key, spent, budget, eval.month, marker
    )
}

/// Formats the strictly impersonal model-calls-paused comment posted when an epic (or a sibling
/// epic sharing its `allocationKey`) reports `complete: false` / `refusedCalls > 0` (`SPEC.md` §9.8).
#[must_use]
pub fn format_incomplete_comment(installation: &str, eval: &EpicBudgetEvaluation) -> String {
    let marker = incomplete_comment_marker(installation, &eval.month, eval.board_item);
    format!(
        "Budget model-call pause active for epic #{} (allocation `{}`) in {}: the ledger reported unpriced or refused model usage calls (`complete: false`) for this epic or a sibling epic sharing this allocation.\n\nGateway model routes return 429 fail-closed while non-model workload pods remain running and four-eyes budget raises stay permitted; model access resumes automatically once the price table or metering records are corrected or the UTC calendar month resets.\n\n{}",
        eval.board_item, eval.allocation_key, eval.month, marker
    )
}

/// Formats the strictly impersonal stale-spend alert comment posted when `mtd.json` is older than
/// the freshness window (`SPEC.md` §9.8).
#[must_use]
pub fn format_stale_comment(installation: &str, eval: &EpicBudgetEvaluation) -> String {
    let marker = stale_comment_marker(installation, &eval.month, eval.board_item);
    format!(
        "Budget telemetry stale for epic #{} (allocation `{}`) in {}: the installation spend snapshot is missing or older than the freshness window.\n\nExisting limits and suspensions are held fail-closed without new automatic pod stops until a fresh spend snapshot is published.\n\n{}",
        eval.board_item, eval.allocation_key, eval.month, marker
    )
}

/// Builds the host `ResourceQuota/workspace-budget-suspend` JSON manifest (`SPEC.md` §§4.6, 9.8).
#[must_use]
pub fn build_suspend_quota_manifest(
    stream: &StreamName,
    installation_name: &str,
    label_prefix: &str,
    record: &SuspendQuotaRecord,
) -> serde_json::Value {
    let mut annotations = serde_json::Map::new();
    annotations.insert(
        format!("{label_prefix}/budget-suspend-month"),
        serde_json::Value::String(record.month.clone()),
    );
    annotations.insert(
        format!("{label_prefix}/budget-suspend-epic"),
        serde_json::Value::String(record.epic.clone()),
    );
    annotations.insert(
        format!("{label_prefix}/budget-suspend-cap-cents"),
        serde_json::Value::String(record.epic_cap_cents.to_string()),
    );
    if let Some(alloc_cap) = record.allocation_cap_cents {
        annotations.insert(
            format!("{label_prefix}/budget-suspend-allocation-cap-cents"),
            serde_json::Value::String(alloc_cap.to_string()),
        );
    }
    annotations.insert(
        format!("{label_prefix}/budget-suspend-quiesced"),
        serde_json::Value::String(if record.budget_quiesced {
            "true".to_owned()
        } else {
            "false".to_owned()
        }),
    );

    json!({
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": {
            "name": BUDGET_SUSPEND_QUOTA_NAME,
            "namespace": stream.namespace(),
            "annotations": serde_json::Value::Object(annotations),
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

/// Builds the `AgentgatewayPolicy/workspace-budget-stream-<name>` manifest (`SPEC.md` §§4.4, 4.6, 9.8).
#[must_use]
pub fn build_gateway_budget_policy_manifest(
    stream: &StreamName,
    installation_name: &str,
    label_prefix: &str,
    gw: &BudgetGatewayConfig,
    hosted_models_allowed: bool,
    mode: GatewayBudgetMode,
) -> serde_json::Value {
    let policy_name = budget_gateway_policy_name(stream);
    let route_name = format!("workspace-stream-{}-models", stream.as_str());
    let ns = stream.namespace();
    let spiffe_id = format!("spiffe://{}/stream/{}", gw.trust_domain, stream.as_str());
    let spiffe_auth_expr = format!(
        "has(source.spiffeId) && source.spiffeId == '{spiffe_id}' && (!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == '{ns}')"
    );
    let stream_cel = format!("'{}'", stream.as_str());

    let traffic = match (mode, gw.installation_tokens_per_day) {
        (GatewayBudgetMode::Suspended429, _)
        | (GatewayBudgetMode::IncompleteSpend429, _)
        | (GatewayBudgetMode::ProjectedTokenCap(0), _)
        | (GatewayBudgetMode::ProjectedTokenCap(_), 0) => {
            let reason = match mode {
                GatewayBudgetMode::Suspended429 => "epic_budget_exceeded",
                GatewayBudgetMode::IncompleteSpend429 => "epic_spend_incomplete",
                GatewayBudgetMode::ProjectedTokenCap(0) => "epic_budget_projected_exhausted",
                GatewayBudgetMode::ProjectedTokenCap(_) => "daily_token_cap_zero",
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
        (GatewayBudgetMode::ProjectedTokenCap(cap), inst_tokens) => {
            let limit_override = format!("{{\"unit\":\"day\",\"requestsPerUnit\":{cap}}}");
            let inst_override = format!("{{\"unit\":\"day\",\"requestsPerUnit\":{inst_tokens}}}");
            let descriptors = vec![
                json!({
                    "unit": "Tokens",
                    "entries": [
                        {
                            "name": "stream",
                            "expression": stream_cel
                        }
                    ],
                    "limitOverride": limit_override
                }),
                json!({
                    "unit": "Tokens",
                    "entries": [
                        {
                            "name": "installation",
                            "expression": "'all'"
                        }
                    ],
                    "limitOverride": inst_override
                }),
            ];
            json!({
                "authorization": {
                    "action": "Require",
                    "policy": {
                        "matchExpressions": [spiffe_auth_expr]
                    }
                },
                "transformation": {
                    "response": {
                        "set": [
                            {
                                "name": "x-agw-verified-stream",
                                "value": stream_cel
                            }
                        ]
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
                        "descriptors": descriptors
                    }
                }
            })
        }
    };

    // Attach strictly to rule-level `sectionName`s where this policy owns precedence (`SPEC.md` §9.8):
    // always `self-hosted-models`, plus `hosted-models` ONLY when hosted models are allowed (when
    // denied, `workspace-<name>-hosted-deny` owns `hosted-models` with `403` and zero `backendRefs`).
    let mut target_refs = Vec::with_capacity(2);
    if hosted_models_allowed {
        target_refs.push(json!({
            "group": "gateway.networking.k8s.io",
            "kind": "HTTPRoute",
            "name": route_name,
            "sectionName": "hosted-models"
        }));
    }
    target_refs.push(json!({
        "group": "gateway.networking.k8s.io",
        "kind": "HTTPRoute",
        "name": route_name,
        "sectionName": "self-hosted-models"
    }));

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
            "targetRefs": target_refs,
            "traffic": traffic
        }
    })
}

/// Builds the internal `kernel-mtls` `AgentgatewayPolicy/workspace-budget-internal-<name>`
/// manifest enforcing `429` or projected token caps on kernel-attributed calls (`SPEC.md` §§8.7, 9.8).
#[must_use]
pub fn build_internal_gateway_budget_policy_manifest(
    stream: &StreamName,
    installation_name: &str,
    label_prefix: &str,
    gw: &BudgetGatewayConfig,
    kernel_spiffe_id: &str,
    hosted_models_allowed: bool,
    mode: GatewayBudgetMode,
) -> serde_json::Value {
    let policy_name = budget_internal_gateway_policy_name(stream);
    let route_name = format!("workspace-internal-{}-models", stream.as_str());
    let spiffe_auth_expr =
        format!("has(source.spiffeId) && source.spiffeId == '{kernel_spiffe_id}'");
    let stream_cel = format!("'{}'", stream.as_str());

    let traffic = match (mode, gw.installation_tokens_per_day) {
        (GatewayBudgetMode::Suspended429, _)
        | (GatewayBudgetMode::IncompleteSpend429, _)
        | (GatewayBudgetMode::ProjectedTokenCap(0), _)
        | (GatewayBudgetMode::ProjectedTokenCap(_), 0) => {
            let reason = match mode {
                GatewayBudgetMode::Suspended429 => "epic_budget_exceeded",
                GatewayBudgetMode::IncompleteSpend429 => "epic_spend_incomplete",
                GatewayBudgetMode::ProjectedTokenCap(0) => "epic_budget_projected_exhausted",
                GatewayBudgetMode::ProjectedTokenCap(_) => "daily_token_cap_zero",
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
        (GatewayBudgetMode::ProjectedTokenCap(cap), inst_tokens) => {
            let limit_override = format!("{{\"unit\":\"day\",\"requestsPerUnit\":{cap}}}");
            let inst_override = format!("{{\"unit\":\"day\",\"requestsPerUnit\":{inst_tokens}}}");
            let descriptors = vec![
                json!({
                    "unit": "Tokens",
                    "entries": [
                        {
                            "name": "stream",
                            "expression": stream_cel
                        }
                    ],
                    "limitOverride": limit_override
                }),
                json!({
                    "unit": "Tokens",
                    "entries": [
                        {
                            "name": "installation",
                            "expression": "'all'"
                        }
                    ],
                    "limitOverride": inst_override
                }),
            ];
            json!({
                "authorization": {
                    "action": "Require",
                    "policy": {
                        "matchExpressions": [spiffe_auth_expr]
                    }
                },
                "transformation": {
                    "response": {
                        "set": [
                            {
                                "name": "x-agw-verified-stream",
                                "value": stream_cel
                            },
                            {
                                "name": "x-agw-verified-epic",
                                "value": "'agw_verified_epic' in metadata ? metadata['agw_verified_epic'] : ''"
                            },
                            {
                                "name": "x-agw-verified-task",
                                "value": "'agw_verified_task' in metadata ? metadata['agw_verified_task'] : ''"
                            },
                            {
                                "name": "x-agw-verified-data-class",
                                "value": "'agw_verified_data_class' in metadata ? metadata['agw_verified_data_class'] : ''"
                            }
                        ]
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
                        "descriptors": descriptors
                    }
                }
            })
        }
    };

    let mut target_refs = Vec::with_capacity(2);
    if hosted_models_allowed {
        target_refs.push(json!({
            "group": "gateway.networking.k8s.io",
            "kind": "HTTPRoute",
            "name": route_name,
            "sectionName": "hosted-models"
        }));
    }
    target_refs.push(json!({
        "group": "gateway.networking.k8s.io",
        "kind": "HTTPRoute",
        "name": route_name,
        "sectionName": "self-hosted-models"
    }));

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
            "targetRefs": target_refs,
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
    pub model_blocked_streams: usize,
    pub token_caps_projected: usize,
    pub pods_deleted: usize,
    pub detached_cleaned: usize,
    pub stream_errors: usize,
    pub spend_snapshot_invalid: bool,
}

fn can_lift_suspension(
    quota: &SuspendQuotaRecord,
    now_utc_month: &str,
    current_epic_key: &str,
    current_epic_cap_cents: u64,
    current_allocation_cap_cents: Option<u64>,
    spend_fresh_for_month_turn: bool,
    spend_fresh_current_month: bool,
) -> bool {
    // 1. Fresh UTC calendar month turn (`carryOver: false`).
    if !quota.month.is_empty() && quota.month != now_utc_month && spend_fresh_for_month_turn {
        return true;
    }
    // 2. Stream switched to a different epic with fresh current-month telemetry confirming it is below cap.
    if !quota.epic.is_empty() && quota.epic != current_epic_key && spend_fresh_current_month {
        return true;
    }
    // 3. Declared epic monthly budget cap increased with fresh current-month telemetry.
    if current_epic_cap_cents > quota.epic_cap_cents && spend_fresh_current_month {
        return true;
    }
    // 4. Shared `allocations[]` monthly ceiling increased (or was removed with four-eyes approval)
    //    with fresh current-month telemetry confirming state is below suspension.
    let alloc_cap_raised = match (quota.allocation_cap_cents, current_allocation_cap_cents) {
        (Some(old_alloc), Some(new_alloc)) => new_alloc > old_alloc,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if alloc_cap_raised && spend_fresh_current_month {
        return true;
    }
    false
}

/// Resolves the effective operational budget state for one Stream from its pure epic evaluation,
/// snapshot freshness flags, and any durable `workspace-budget-suspend` quota (`SPEC.md` §9.8).
#[must_use]
pub fn resolve_stream_budget_state(
    eval: &EpicBudgetEvaluation,
    now_utc_month: &str,
    fresh_for_month_turn: bool,
    fresh_current_month: bool,
    existing_quota: Option<&SuspendQuotaRecord>,
) -> BudgetState {
    let current_epic_key = format!("{}#{}", eval.board_repo, eval.board_item);
    if let Some(quota) = existing_quota {
        if !can_lift_suspension(
            quota,
            now_utc_month,
            &current_epic_key,
            eval.monthly_budget_cents,
            eval.allocation_cap_cents,
            fresh_for_month_turn,
            fresh_current_month,
        ) {
            return BudgetState::Suspended;
        }
    } else if !fresh_for_month_turn && eval.state < BudgetState::Suspended {
        return BudgetState::Stale;
    }
    eval.state
}

/// Deterministic leader-gated monthly epic budget reconciler (`SPEC.md` §§4.6, 9.8).
pub struct BudgetReconciler<C, G, Q> {
    config: BudgetConfig,
    cluster: C,
    git: G,
    quiesce: Q,
    status_cache: BudgetStatusCache,
    stream_locks: Option<crate::quiesce::StreamQuiesceLocks>,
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
            stream_locks: None,
        }
    }

    /// Attaches a shared [`crate::quiesce::StreamQuiesceLocks`] registry to serialize per-Stream
    /// budget suspend/lift transitions against concurrent
    /// [`crate::quiesce::QuiesceReconciler::reconcile_active`] ticks (`#148`, `SPEC.md` §9.8).
    #[must_use]
    pub fn with_stream_locks(mut self, stream_locks: crate::quiesce::StreamQuiesceLocks) -> Self {
        self.stream_locks = Some(stream_locks);
        self
    }

    /// Borrows the shared connect-page budget status cache.
    #[must_use]
    pub const fn status_cache(&self) -> &BudgetStatusCache {
        &self.status_cache
    }

    fn spend_freshness(
        &self,
        spend_snapshot: Option<&workspace_model::budgets::EpicSpendSnapshot>,
        now_utc_secs: i64,
        now_utc_month: &str,
    ) -> (bool, bool) {
        spend_snapshot_freshness(
            spend_snapshot,
            now_utc_secs,
            now_utc_month,
            self.config.spend_max_age.as_secs(),
        )
    }

    async fn post_comment_best_effort(
        &self,
        board_repo: &str,
        board_item: u64,
        marker: &str,
        body: &str,
        checked: &mut BTreeSet<(String, u64, String)>,
    ) -> bool {
        let dedupe_key = (board_repo.to_owned(), board_item, marker.to_owned());
        if !checked.insert(dedupe_key) {
            return false;
        }
        let existing_bodies = match self
            .git
            .list_epic_comment_bodies(board_repo, board_item)
            .await
        {
            Ok(bodies) => bodies,
            Err(err) => {
                tracing::warn!(
                    event = "budget_epic_comment_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    board_repo = %board_repo,
                    board_item,
                    error_code = err.code(),
                    detail = %err,
                );
                return false;
            }
        };
        if existing_bodies.iter().any(|b| b.contains(marker)) {
            return false;
        }
        match self
            .git
            .post_epic_comment(board_repo, board_item, body)
            .await
        {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(
                    event = "budget_epic_comment_post_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    board_repo = %board_repo,
                    board_item,
                    error_code = err.code(),
                    detail = %err,
                );
                false
            }
        }
    }

    async fn apply_stream_gateway_policies(
        &self,
        stream: &BudgetStreamInfo,
        mode: GatewayBudgetMode,
    ) -> Result<bool, BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(false);
        };
        let mut applied_any = false;
        let mut first_err: Option<BudgetError> = None;
        // External gateway (`workspace-budget-stream-<stream>`): never created for zero-egress
        // pushBroker Streams (always cleaned up if stale, even when Sleeping, without touching
        // compute/pods), and otherwise never mutated on Sleeping Streams (`W33`, `W63`).
        if stream.is_push_broker {
            if let Err(err) = self
                .cluster
                .delete_gateway_budget_policy(&stream.name)
                .await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        } else if stream.lifecycle != Lifecycle::Sleeping {
            match self
                .cluster
                .apply_gateway_budget_policy(&stream.name, stream.hosted_models_allowed, mode)
                .await
            {
                Ok(()) => applied_any = true,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        // Internal kernel gateway (`workspace-budget-internal-<stream>`): enforced independently
        // ONLY for `usesKernel: true` non-pushBroker Streams (including `Sleeping` Streams whose
        // C2 internal HTTPRoute remains active). Cleans up stale internal policies otherwise.
        if gw.internal_kernel_spiffe_id.is_some() && stream.uses_kernel && !stream.is_push_broker {
            match self
                .cluster
                .apply_internal_gateway_budget_policy(
                    &stream.name,
                    stream.hosted_models_allowed,
                    mode,
                )
                .await
            {
                Ok(()) => applied_any = true,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        } else if let Err(err) = self
            .cluster
            .delete_internal_gateway_budget_policy(&stream.name)
            .await
            && first_err.is_none()
        {
            first_err = Some(err);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(applied_any)
    }

    async fn delete_stream_gateway_policies(
        &self,
        stream: &BudgetStreamInfo,
        include_external_when_sleeping: bool,
    ) -> Result<bool, BudgetError> {
        if self.config.gateway.is_none() {
            return Ok(false);
        }
        let mut deleted_any = false;
        let mut first_err: Option<BudgetError> = None;
        if include_external_when_sleeping
            || stream.lifecycle != Lifecycle::Sleeping
            || stream.is_push_broker
        {
            match self
                .cluster
                .delete_gateway_budget_policy(&stream.name)
                .await
            {
                Ok(deleted) => deleted_any |= deleted,
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        match self
            .cluster
            .delete_internal_gateway_budget_policy(&stream.name)
            .await
        {
            Ok(deleted) => deleted_any |= deleted,
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(deleted_any)
    }

    async fn suspend_stream(
        &self,
        stream: &BudgetStreamInfo,
        record: &SuspendQuotaRecord,
        summary: &mut BudgetReconcileSummary,
    ) -> Result<(), BudgetError> {
        let mut first_err: Option<BudgetError> = None;
        if let Err(err) = self
            .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
            .await
        {
            first_err = Some(err);
        }
        let mut persisted_record = record.clone();
        // Preserve existing budget-owned quiesce flag once set; otherwise set it ONLY when this
        // stream is `active` and `usesKernel` (if already `draining`, lifecycle owns quiesce so
        // lift must never resume it).
        persisted_record.budget_quiesced =
            record.budget_quiesced || (stream.uses_kernel && stream.lifecycle == Lifecycle::Active);
        // Serialize durable `ResourceQuota/workspace-budget-suspend` creation + `stream_quiesce`
        // against concurrent `QuiesceReconciler::reconcile_active` ticks (`#148`, `SPEC.md` §9.8).
        // Gateway write failures remain decoupled (`first_err`), but `apply_suspend_quota` MUST
        // succeed before quiescing or deleting pods so `QuiesceReconciler` can never observe a
        // missing durable quota marker and resume the Stream mid-drain.
        let (quota_ok, quiesce_ok) = {
            let _stream_guard = match &self.stream_locks {
                Some(locks) => Some(locks.lock_stream(&stream.name).await),
                None => None,
            };
            match self
                .cluster
                .apply_suspend_quota(&stream.name, &persisted_record)
                .await
            {
                Ok(()) => {
                    if stream.uses_kernel {
                        match self
                            .quiesce
                            .stream_quiesce(&self.config.factory_name, stream.name.as_str())
                            .await
                        {
                            Ok(()) => (true, true),
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                                (true, false)
                            }
                        }
                    } else {
                        (true, true)
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    (false, false)
                }
            }
        };

        let ready_to_delete_pods = if !quota_ok {
            None
        } else if stream.uses_kernel {
            if quiesce_ok {
                match self
                    .quiesce
                    .stream_open_drained(&self.config.factory_name, stream.name.as_str())
                    .await
                {
                    Ok(drained) => Some(drained),
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        None
                    }
                }
            } else {
                None
            }
        } else {
            Some(true)
        };

        match ready_to_delete_pods {
            Some(true) => match self
                .cluster
                .delete_synced_workload_pods(&stream.name, self.config.pod_grace_period_secs)
                .await
            {
                Ok(deleted) => {
                    summary.pods_deleted = summary.pods_deleted.saturating_add(deleted);
                    summary.streams_suspended = summary.streams_suspended.saturating_add(1);
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            },
            Some(false) => {
                summary.streams_waiting_drain = summary.streams_waiting_drain.saturating_add(1);
            }
            None => {}
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    async fn lift_suspension(
        &self,
        stream: &BudgetStreamInfo,
        quota: &SuspendQuotaRecord,
        summary: &mut BudgetReconcileSummary,
    ) -> Result<(), BudgetError> {
        // Lift prior suspension atomically under the shared per-Stream lock: resume K5 ONLY when
        // budget-enforcement owned the quiesce (`quota.budget_quiesced`) and the Stream is
        // `active`, then delete the durable suspend quota (`#148`, `SPEC.md` §9.8).
        let _stream_guard = match &self.stream_locks {
            Some(locks) => Some(locks.lock_stream(&stream.name).await),
            None => None,
        };
        if quota.budget_quiesced && stream.uses_kernel && stream.lifecycle == Lifecycle::Active {
            self.quiesce
                .stream_resume(&self.config.factory_name, stream.name.as_str())
                .await?;
        }
        let _ = self.cluster.delete_suspend_quota(&stream.name).await?;
        summary.streams_lifted = summary.streams_lifted.saturating_add(1);
        Ok(())
    }

    /// Executes a strictly read-only refresh of [`BudgetStatusCache`] (zero cluster, Git, or
    /// kernel mutations) so standby HA replicas serving the Connect Page display identical budget
    /// status to the active leader (`SPEC.md` §9.8).
    pub async fn refresh_status_cache_readonly(
        &self,
        now_utc_secs: i64,
    ) -> Result<usize, BudgetError> {
        let now_utc_month = utc_month_from_epoch_secs(now_utc_secs);
        let Some(raw_budgets) = self
            .git
            .fetch_budgets_yaml(&self.config.declaration_branch)
            .await?
        else {
            if self.config.required {
                return Err(BudgetError::InvalidBudgetsDeclaration {
                    detail: "budgets.yaml is missing while installation.budgets.required is true"
                        .to_owned(),
                });
            }
            let streams = self.cluster.list_streams().await?;
            let mut preserved_cache = BTreeMap::new();
            for stream in &streams {
                if stream.lifecycle == Lifecycle::Sleeping {
                    continue;
                }
                match self.cluster.get_suspend_quota(&stream.name).await {
                    Ok(Some(quota)) => {
                        let card = match self.status_cache.get(&stream.name) {
                            Some(mut existing) => {
                                existing.state = BudgetState::Suspended;
                                existing
                            }
                            None => {
                                let board_item = stream
                                    .board_item
                                    .or_else(|| {
                                        quota
                                            .epic
                                            .rsplit_once('#')
                                            .and_then(|(_, num)| num.parse::<u64>().ok())
                                    })
                                    .unwrap_or(0);
                                StreamBudgetCard {
                                    board_item,
                                    allocation_key: String::new(),
                                    currency: None,
                                    month: quota.month,
                                    monthly_budget_cents: None,
                                    spent_cents: None,
                                    provisional: true,
                                    state: BudgetState::Suspended,
                                }
                            }
                        };
                        preserved_cache.insert(stream.name.clone(), card);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if let Some(card) = self.status_cache.get(&stream.name) {
                            preserved_cache.insert(stream.name.clone(), card);
                        }
                        tracing::warn!(
                            event = "budget_readonly_absence_check_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            stream = stream.name.as_str(),
                            error_code = err.code(),
                            detail = %err,
                        );
                    }
                }
            }
            let preserved_count = preserved_cache.len();
            self.status_cache.replace_all(preserved_cache);
            return Ok(preserved_count);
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
            Some(raw_json) => match parse_and_validate_epic_spend_json(
                &raw_json,
                self.config.installation_name.as_str(),
                budgets.currency,
            ) {
                Ok(snap) => Some(snap),
                Err(detail) => {
                    tracing::warn!(
                        event = "budget_spend_snapshot_invalid",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        month = %now_utc_month,
                        error_code = "budget-spend-snapshot-invalid",
                        detail = %detail,
                    );
                    None
                }
            },
            None => None,
        };
        let (fresh_for_month_turn, fresh_current_month) =
            self.spend_freshness(spend_snapshot.as_ref(), now_utc_secs, &now_utc_month);

        let streams = self.cluster.list_streams().await?;
        let mut next_cache: BTreeMap<StreamName, StreamBudgetCard> = BTreeMap::new();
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
                &now_utc_month,
                &self.config.default_board_repo,
                board_item,
            ) else {
                continue;
            };
            let mut card = StreamBudgetCard::from(&eval);
            let existing_quota = self
                .cluster
                .get_suspend_quota(&stream.name)
                .await
                .unwrap_or(None);
            card.state = resolve_stream_budget_state(
                &eval,
                &now_utc_month,
                fresh_for_month_turn,
                fresh_current_month,
                existing_quota.as_ref(),
            );
            next_cache.insert(stream.name.clone(), card);
        }
        let count = next_cache.len();
        self.status_cache.replace_all(next_cache);
        Ok(count)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "per-stream error-isolated reconciliation helper"
    )]
    async fn reconcile_one_stream(
        &self,
        stream: &BudgetStreamInfo,
        budgets: &workspace_model::budgets::BudgetsSpec,
        spend_snapshot: Option<&workspace_model::budgets::EpicSpendSnapshot>,
        spend_snapshot_invalid: bool,
        now_utc_month: &str,
        fresh_for_month_turn: bool,
        fresh_current_month: bool,
        active_streams_per_epic: &BTreeMap<u64, u64>,
        active_streams_per_allocation: &BTreeMap<String, u64>,
        comments_checked: &mut BTreeSet<(String, u64, String)>,
        next_cache: &mut BTreeMap<StreamName, StreamBudgetCard>,
        summary: &mut BudgetReconcileSummary,
    ) -> Result<(), BudgetError> {
        // S5: clean up any lingering budget policy or suspend quota on detached Streams so
        // detached-prune completes cleanly without touching kernel quiesce.
        if stream.lifecycle == Lifecycle::Detached {
            let mut cleaned = false;
            if self.delete_stream_gateway_policies(stream, true).await? {
                cleaned = true;
            }
            if self.cluster.delete_suspend_quota(&stream.name).await? {
                cleaned = true;
            }
            if cleaned {
                summary.detached_cleaned = summary.detached_cleaned.saturating_add(1);
            }
            return Ok(());
        }

        let maybe_eval = stream.board_item.and_then(|board_item| {
            evaluate_epic_budget(
                budgets,
                &self.config.default_board_repo,
                spend_snapshot,
                now_utc_month,
                &self.config.default_board_repo,
                board_item,
            )
        });
        let Some(eval) = maybe_eval else {
            // Unbudgeted Stream (missing `boardItem` or epic omitted from `budgets.yaml`):
            // fail closed under `required: true` (preserving any prior suspend quota so a
            // transient omission cannot overwrite its recorded cap with `0`), or lift any
            // stranded suspension when `required: false` (`SPEC.md` §9.8).
            if stream.lifecycle != Lifecycle::Sleeping {
                if self.config.required {
                    let rec = self
                        .cluster
                        .get_suspend_quota(&stream.name)
                        .await?
                        .unwrap_or(SuspendQuotaRecord {
                            month: now_utc_month.to_owned(),
                            epic: "unbudgeted".to_owned(),
                            epic_cap_cents: 0,
                            allocation_cap_cents: None,
                            budget_quiesced: false,
                        });
                    self.suspend_stream(stream, &rec, summary).await?;
                } else {
                    if let Some(quota) = self.cluster.get_suspend_quota(&stream.name).await? {
                        self.lift_suspension(stream, &quota, summary).await?;
                    }
                    let _ = self.delete_stream_gateway_policies(stream, false).await?;
                }
            } else if self.config.required {
                let _ = self
                    .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
                    .await?;
            } else {
                let _ = self.delete_stream_gateway_policies(stream, false).await?;
            }
            return Ok(());
        };

        summary.streams_evaluated = summary.streams_evaluated.saturating_add(1);
        let mut card = StreamBudgetCard::from(&eval);
        let current_epic_key = format!("{}#{}", eval.board_repo, eval.board_item);
        let existing_quota = self.cluster.get_suspend_quota(&stream.name).await?;

        // Q-WS1 / R4: Stale (`mtd.json` absent, invalid/malformed, older than 48h, or >1 UTC
        // month behind). Never auto-stop healthy Streams on publisher outage, never lift existing
        // stops, hold existing gateway policies, display `stale` (or `suspended`) on Connect Page,
        // and post one best-effort idempotent alert comment when stale or invalid telemetry is
        // observed.
        if !fresh_for_month_turn {
            if eval.state == BudgetState::Suspended {
                if stream.lifecycle != Lifecycle::Sleeping {
                    // Current-month snapshot ALREADY exceeded 100% -> keep fail-closed suspension
                    // and stamp refreshed metadata while preserving budget-owned quiesce ownership.
                    next_cache.insert(stream.name.clone(), card);
                    let rec = SuspendQuotaRecord {
                        month: now_utc_month.to_owned(),
                        epic: current_epic_key,
                        epic_cap_cents: eval.monthly_budget_cents,
                        allocation_cap_cents: eval.allocation_cap_cents,
                        budget_quiesced: existing_quota.as_ref().is_some_and(|q| q.budget_quiesced),
                    };
                    self.suspend_stream(stream, &rec, summary).await?;
                    return Ok(());
                }
                next_cache.insert(stream.name.clone(), card);
                let _ = self
                    .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
                    .await?;
                return Ok(());
            }
            let was_suspended = existing_quota.is_some();
            card.state = if was_suspended {
                BudgetState::Suspended
            } else {
                BudgetState::Stale
            };
            next_cache.insert(stream.name.clone(), card);
            if spend_snapshot.is_some() || spend_snapshot_invalid || was_suspended {
                let marker = stale_comment_marker(
                    self.config.installation_name.as_str(),
                    now_utc_month,
                    eval.board_item,
                );
                let body = format_stale_comment(self.config.installation_name.as_str(), &eval);
                if self
                    .post_comment_best_effort(
                        &eval.board_repo,
                        eval.board_item,
                        &marker,
                        &body,
                        comments_checked,
                    )
                    .await
                {
                    summary.warnings_posted = summary.warnings_posted.saturating_add(1);
                }
            }
            // When the Stream is already suspended (`existing_quota.is_some()`), repair/enforce
            // `Suspended429` policies even during a stale/missing spend snapshot (which also
            // cleans up ineligible/disabled internal policies). Otherwise clean up stale internal
            // gateway policies if internal gateway was disabled or this Stream no longer qualifies.
            if was_suspended {
                let _ = self
                    .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
                    .await?;
            } else if self.config.gateway.is_some() {
                if stream.is_push_broker {
                    let _ = self
                        .cluster
                        .delete_gateway_budget_policy(&stream.name)
                        .await?;
                }
                if !stream.uses_kernel
                    || stream.is_push_broker
                    || self
                        .config
                        .gateway
                        .as_ref()
                        .is_none_or(|g| g.internal_kernel_spiffe_id.is_none())
                {
                    let _ = self
                        .cluster
                        .delete_internal_gateway_budget_policy(&stream.name)
                        .await?;
                }
            }
            return Ok(());
        }

        match eval.state {
            BudgetState::Suspended => {
                next_cache.insert(stream.name.clone(), card);
                // S7c: notify epic on `<80% -> >=100%` jumps as well (best-effort, idempotent).
                let marker = suspended_comment_marker(
                    self.config.installation_name.as_str(),
                    &eval.month,
                    eval.board_item,
                );
                let body = format_suspended_comment(self.config.installation_name.as_str(), &eval);
                if self
                    .post_comment_best_effort(
                        &eval.board_repo,
                        eval.board_item,
                        &marker,
                        &body,
                        comments_checked,
                    )
                    .await
                {
                    summary.warnings_posted = summary.warnings_posted.saturating_add(1);
                }
                // Sleeping Streams stay asleep (`W33`, `W63`): never wake or mutate pods, but
                // still enforce `429` on `model-gateway-internal` when `usesKernel` is true.
                if stream.lifecycle == Lifecycle::Sleeping {
                    let _ = self
                        .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
                        .await?;
                    return Ok(());
                }
                let rec = SuspendQuotaRecord {
                    month: now_utc_month.to_owned(),
                    epic: current_epic_key,
                    epic_cap_cents: eval.monthly_budget_cents,
                    allocation_cap_cents: eval.allocation_cap_cents,
                    budget_quiesced: existing_quota.as_ref().is_some_and(|q| q.budget_quiesced),
                };
                self.suspend_stream(stream, &rec, summary).await?;
            }
            BudgetState::ModelBlocked => {
                // Q-WS2 (`complete: false` / `refusedCalls > 0`): fail closed on MODEL CALLS ONLY
                // (`429`), keep non-model workload pods running, and still allow clean-invariant
                // lifting of a prior 100%-spend pod suspension if a budget raise cleared it.
                // If a prior pod suspension cannot be lifted yet, finish any pending pod drain.
                let still_pod_suspended = if let Some(ref quota) = existing_quota {
                    if stream.lifecycle != Lifecycle::Sleeping
                        && can_lift_suspension(
                            quota,
                            now_utc_month,
                            &current_epic_key,
                            eval.monthly_budget_cents,
                            eval.allocation_cap_cents,
                            fresh_for_month_turn,
                            fresh_current_month,
                        )
                    {
                        self.lift_suspension(stream, quota, summary).await?;
                        false
                    } else {
                        if stream.lifecycle == Lifecycle::Sleeping {
                            // Sleeping `usesKernel` Streams stay asleep (`W33`, `W63`), but still
                            // repair/enforce internal `429` on `model-gateway-internal`.
                            let _ = self
                                .apply_stream_gateway_policies(
                                    stream,
                                    GatewayBudgetMode::Suspended429,
                                )
                                .await?;
                        } else {
                            self.suspend_stream(stream, quota, summary).await?;
                        }
                        true
                    }
                } else {
                    false
                };
                if still_pod_suspended {
                    card.state = BudgetState::Suspended;
                }
                next_cache.insert(stream.name.clone(), card);

                let marker = incomplete_comment_marker(
                    self.config.installation_name.as_str(),
                    &eval.month,
                    eval.board_item,
                );
                let body = format_incomplete_comment(self.config.installation_name.as_str(), &eval);
                if self
                    .post_comment_best_effort(
                        &eval.board_repo,
                        eval.board_item,
                        &marker,
                        &body,
                        comments_checked,
                    )
                    .await
                {
                    summary.warnings_posted = summary.warnings_posted.saturating_add(1);
                }
                if !still_pod_suspended
                    && self.config.gateway.is_some()
                    && self
                        .apply_stream_gateway_policies(
                            stream,
                            GatewayBudgetMode::IncompleteSpend429,
                        )
                        .await?
                {
                    summary.model_blocked_streams = summary.model_blocked_streams.saturating_add(1);
                }
            }
            BudgetState::Warning | BudgetState::Ok | BudgetState::Stale => {
                if let Some(ref quota) = existing_quota
                    && !can_lift_suspension(
                        quota,
                        now_utc_month,
                        &current_epic_key,
                        eval.monthly_budget_cents,
                        eval.allocation_cap_cents,
                        fresh_for_month_turn,
                        fresh_current_month,
                    )
                {
                    card.state = BudgetState::Suspended;
                    next_cache.insert(stream.name.clone(), card);
                    // Repair/enforce `Suspended429` policies across BOTH sleeping and active/draining
                    // Streams with an unliftable suspend quota (handles policy drift or enabling
                    // `internalGatewayName` after suspension; `SPEC.md` §8.7).
                    let _ = self
                        .apply_stream_gateway_policies(stream, GatewayBudgetMode::Suspended429)
                        .await?;
                    return Ok(());
                }
                next_cache.insert(stream.name.clone(), card);

                if eval.state == BudgetState::Warning {
                    let marker = warning_comment_marker(
                        self.config.installation_name.as_str(),
                        &eval.month,
                        eval.board_item,
                    );
                    let body = format_warning_comment(
                        self.config.installation_name.as_str(),
                        &eval,
                        budgets.thresholds.warn_percent,
                    );
                    if self
                        .post_comment_best_effort(
                            &eval.board_repo,
                            eval.board_item,
                            &marker,
                            &body,
                            comments_checked,
                        )
                        .await
                    {
                        summary.warnings_posted = summary.warnings_posted.saturating_add(1);
                    }
                }

                // Sleeping Streams stay asleep (`W33`, `W63`): never resume or lift onto active,
                // while still updating or clearing `workspace-budget-internal-<stream>` on
                // `usesKernel` Streams whose C2 route remains active.
                let lifted_this_tick = if stream.lifecycle == Lifecycle::Sleeping {
                    false
                } else if let Some(ref quota) = existing_quota {
                    self.lift_suspension(stream, quota, summary).await?;
                    true
                } else {
                    false
                };

                // Intra-month gateway token-cap projection between daily statements (`W64`),
                // dividing remaining budget conservatively across the epic's active/draining
                // Streams — or across all active/draining Streams sharing the same capped
                // `allocationKey` when the shared allocation ceiling is tighter (`SPEC.md` §9.8).
                if self.config.gateway.is_some() {
                    let month_turned = spend_snapshot.is_some_and(|s| s.month != now_utc_month);
                    let fresh_day1 = spend_snapshot
                        .is_some_and(|s| s.month == now_utc_month && s.through_date.is_none());
                    let active_price_table = if fresh_current_month {
                        spend_snapshot.and_then(|s| s.price_table.as_ref())
                    } else {
                        None
                    };
                    let epic_share = active_streams_per_epic
                        .get(&eval.board_item)
                        .copied()
                        .unwrap_or(1)
                        .max(1);
                    let active_share_divisor = if eval.shared_remaining_tighter {
                        active_streams_per_allocation
                            .get(&eval.allocation_key)
                            .copied()
                            .unwrap_or(epic_share)
                            .max(epic_share)
                    } else {
                        epic_share
                    };
                    let remaining_share_cents =
                        eval.effective_remaining_cents / active_share_divisor;
                    let projected = active_price_table.and_then(|pt| {
                        stream.model_tokens_per_day.and_then(|daily_cap| {
                            compute_projected_token_cap(remaining_share_cents, daily_cap, pt)
                        })
                    });
                    match projected {
                        Some(cap) => {
                            if self
                                .apply_stream_gateway_policies(
                                    stream,
                                    GatewayBudgetMode::ProjectedTokenCap(cap),
                                )
                                .await?
                            {
                                summary.token_caps_projected =
                                    summary.token_caps_projected.saturating_add(1);
                            }
                        }
                        None if fresh_current_month
                            || month_turned
                            || lifted_this_tick
                            || fresh_day1 =>
                        {
                            let _ = self.delete_stream_gateway_policies(stream, false).await?;
                        }
                        None => {
                            // Even without a fresh price table, clean up stale internal policies if
                            // internal gateway was disabled or the Stream no longer qualifies.
                            if !stream.uses_kernel
                                || stream.is_push_broker
                                || self
                                    .config
                                    .gateway
                                    .as_ref()
                                    .is_none_or(|g| g.internal_kernel_spiffe_id.is_none())
                            {
                                let _ = self
                                    .cluster
                                    .delete_internal_gateway_budget_policy(&stream.name)
                                    .await?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Executes one complete deterministic reconciliation pass at Unix UTC timestamp `now_utc_secs`.
    pub async fn reconcile_once(
        &self,
        now_utc_secs: i64,
    ) -> Result<BudgetReconcileSummary, BudgetError> {
        let now_utc_month = utc_month_from_epoch_secs(now_utc_secs);
        let Some(raw_budgets) = self
            .git
            .fetch_budgets_yaml(&self.config.declaration_branch)
            .await?
        else {
            if self.config.required {
                // Fail closed: keep existing suspensions and cached cards intact when budgets.yaml
                // disappears while `installation.budgets.required == true` (`SPEC.md` §9.8).
                return Err(BudgetError::InvalidBudgetsDeclaration {
                    detail: "budgets.yaml is missing while installation.budgets.required is true"
                        .to_owned(),
                });
            }
            let streams = self.cluster.list_streams().await?;
            let mut summary = BudgetReconcileSummary::default();
            let mut preserved_cache = BTreeMap::new();
            let mut first_err: Option<BudgetError> = None;
            for stream in &streams {
                if stream.lifecycle == Lifecycle::Sleeping {
                    if let Err(err) = self.delete_stream_gateway_policies(stream, false).await {
                        summary.stream_errors = summary.stream_errors.saturating_add(1);
                        if let Some(card) = self.status_cache.get(&stream.name) {
                            preserved_cache.insert(stream.name.clone(), card);
                        }
                        tracing::warn!(
                            event = "budget_absence_cleanup_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            stream = stream.name.as_str(),
                            stage = "delete_gateway_budget_policy",
                            error_code = err.code(),
                            detail = %err,
                        );
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                    continue;
                }
                if stream.lifecycle == Lifecycle::Detached {
                    let mut cleaned = false;
                    let mut stream_failed = false;
                    match self.delete_stream_gateway_policies(stream, true).await {
                        Ok(true) => cleaned = true,
                        Ok(false) => {}
                        Err(err) => {
                            stream_failed = true;
                            summary.stream_errors = summary.stream_errors.saturating_add(1);
                            tracing::warn!(
                                event = "budget_absence_cleanup_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                stream = stream.name.as_str(),
                                stage = "delete_gateway_budget_policy",
                                error_code = err.code(),
                                detail = %err,
                            );
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                    match self.cluster.delete_suspend_quota(&stream.name).await {
                        Ok(true) => cleaned = true,
                        Ok(false) => {}
                        Err(err) => {
                            stream_failed = true;
                            summary.stream_errors = summary.stream_errors.saturating_add(1);
                            tracing::warn!(
                                event = "budget_absence_cleanup_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                stream = stream.name.as_str(),
                                stage = "delete_suspend_quota",
                                error_code = err.code(),
                                detail = %err,
                            );
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                    if stream_failed {
                        if let Some(card) = self.status_cache.get(&stream.name) {
                            preserved_cache.insert(stream.name.clone(), card);
                        }
                    } else if cleaned {
                        summary.detached_cleaned = summary.detached_cleaned.saturating_add(1);
                    }
                    continue;
                }
                let quota = match self.cluster.get_suspend_quota(&stream.name).await {
                    Ok(q) => q,
                    Err(err) => {
                        summary.stream_errors = summary.stream_errors.saturating_add(1);
                        if let Some(card) = self.status_cache.get(&stream.name) {
                            preserved_cache.insert(stream.name.clone(), card);
                        }
                        tracing::warn!(
                            event = "budget_absence_cleanup_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            stream = stream.name.as_str(),
                            stage = "get_suspend_quota",
                            error_code = err.code(),
                            detail = %err,
                        );
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                };
                if let Some(ref quota) = quota
                    && let Err(err) = self.lift_suspension(stream, quota, &mut summary).await
                {
                    summary.stream_errors = summary.stream_errors.saturating_add(1);
                    if let Some(card) = self.status_cache.get(&stream.name) {
                        preserved_cache.insert(stream.name.clone(), card);
                    }
                    tracing::warn!(
                        event = "budget_absence_cleanup_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        stream = stream.name.as_str(),
                        stage = "lift_suspension",
                        error_code = err.code(),
                        detail = %err,
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    continue;
                }
                if let Err(err) = self.delete_stream_gateway_policies(stream, false).await {
                    summary.stream_errors = summary.stream_errors.saturating_add(1);
                    if let Some(card) = self.status_cache.get(&stream.name) {
                        preserved_cache.insert(stream.name.clone(), card);
                    }
                    tracing::warn!(
                        event = "budget_absence_cleanup_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        stream = stream.name.as_str(),
                        stage = "delete_gateway_budget_policy",
                        error_code = err.code(),
                        detail = %err,
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            self.status_cache.replace_all(preserved_cache);
            if let Some(err) = first_err {
                return Err(err);
            }
            return Ok(summary);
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

        let mut spend_snapshot_invalid = false;
        let spend_snapshot = match self
            .cluster
            .read_spend_config_map(
                self.config.spend_cm_namespace.as_str(),
                &self.config.spend_cm_name,
            )
            .await?
        {
            Some(raw_json) => match parse_and_validate_epic_spend_json(
                &raw_json,
                self.config.installation_name.as_str(),
                budgets.currency,
            ) {
                Ok(snap) => Some(snap),
                Err(detail) => {
                    spend_snapshot_invalid = true;
                    tracing::warn!(
                        event = "budget_spend_snapshot_invalid",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        month = %now_utc_month,
                        error_code = "budget-spend-snapshot-invalid",
                        detail = %detail,
                    );
                    None
                }
            },
            None => None,
        };
        let (fresh_for_month_turn, fresh_current_month) =
            self.spend_freshness(spend_snapshot.as_ref(), now_utc_secs, &now_utc_month);

        let streams = self.cluster.list_streams().await?;
        let internal_gw_enabled = self
            .config
            .gateway
            .as_ref()
            .is_some_and(|g| g.internal_kernel_spiffe_id.is_some());
        let mut active_streams_per_epic: BTreeMap<u64, u64> = BTreeMap::new();
        let mut active_streams_per_allocation: BTreeMap<String, u64> = BTreeMap::new();
        for stream in &streams {
            let can_spend_via_gateway = !stream.is_push_broker
                && (matches!(stream.lifecycle, Lifecycle::Active | Lifecycle::Draining)
                    || (internal_gw_enabled
                        && stream.lifecycle == Lifecycle::Sleeping
                        && stream.uses_kernel));
            if can_spend_via_gateway && let Some(item) = stream.board_item {
                let entry = active_streams_per_epic.entry(item).or_insert(0);
                *entry = entry.saturating_add(1);
                if let Some(epic_entry) = budgets.epics.iter().find(|e| {
                    e.board_item == item
                        && e.board_repo
                            .as_deref()
                            .unwrap_or(&self.config.default_board_repo)
                            == self.config.default_board_repo
                }) {
                    let alloc_entry = active_streams_per_allocation
                        .entry(epic_entry.allocation_key.clone())
                        .or_insert(0);
                    *alloc_entry = alloc_entry.saturating_add(1);
                }
            }
        }

        let mut summary = BudgetReconcileSummary {
            spend_snapshot_invalid,
            ..Default::default()
        };
        let mut next_cache: BTreeMap<StreamName, StreamBudgetCard> = BTreeMap::new();
        let mut comments_checked: BTreeSet<(String, u64, String)> = BTreeSet::new();

        // M12: isolate per-Stream errors so one Stream's transient failure never aborts
        // enforcement, lifting, or cache updates for sibling Streams.
        for stream in &streams {
            if let Err(err) = self
                .reconcile_one_stream(
                    stream,
                    budgets,
                    spend_snapshot.as_ref(),
                    spend_snapshot_invalid,
                    &now_utc_month,
                    fresh_for_month_turn,
                    fresh_current_month,
                    &active_streams_per_epic,
                    &active_streams_per_allocation,
                    &mut comments_checked,
                    &mut next_cache,
                    &mut summary,
                )
                .await
            {
                summary.stream_errors = summary.stream_errors.saturating_add(1);
                tracing::warn!(
                    event = "budget_stream_reconcile_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %stream.name,
                    month = %now_utc_month,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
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
        let isolation_profile_key = format!("{}/isolation-profile", self.config.label_prefix);
        let tokens_ann_key = format!("{}/model-tokens-per-day", self.config.label_prefix);
        let hosted_ann_key = format!("{}/hosted-models-allowed", self.config.label_prefix);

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
            let hosted_models_allowed = ns
                .metadata
                .annotations
                .as_ref()
                .and_then(|anns| anns.get(&hosted_ann_key))
                .is_some_and(|v| v == "true");

            let is_push_broker = labels.get(&isolation_profile_key).map(String::as_str)
                == Some("zero-egress-push-broker");

            out.push(BudgetStreamInfo {
                name: stream_name,
                namespace: ns_name.to_owned(),
                lifecycle,
                uses_kernel,
                board_item,
                model_tokens_per_day,
                hosted_models_allowed,
                is_push_broker,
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

    async fn get_suspend_quota(
        &self,
        stream: &StreamName,
    ) -> Result<Option<SuspendQuotaRecord>, BudgetError> {
        let quotas: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &stream.namespace());
        let maybe_quota = quotas
            .get_opt(BUDGET_SUSPEND_QUOTA_NAME)
            .await
            .map_err(|err| BudgetError::ClusterFailed {
                operation: "get_suspend_quota",
                detail: err.to_string(),
            })?;
        let Some(quota) = maybe_quota else {
            return Ok(None);
        };
        let anns = quota.metadata.annotations.as_ref();
        let month_key = format!("{}/budget-suspend-month", self.config.label_prefix);
        let epic_key = format!("{}/budget-suspend-epic", self.config.label_prefix);
        let cap_key = format!("{}/budget-suspend-cap-cents", self.config.label_prefix);
        let alloc_cap_key = format!(
            "{}/budget-suspend-allocation-cap-cents",
            self.config.label_prefix
        );
        let quiesced_key = format!("{}/budget-suspend-quiesced", self.config.label_prefix);
        let allocation_cap_cents = anns.and_then(|a| a.get(&alloc_cap_key)).map(|v| {
            // Fail closed on unparseable annotation so corrupted metadata cannot trigger a false lift.
            v.parse::<u64>().unwrap_or(u64::MAX)
        });
        Ok(Some(SuspendQuotaRecord {
            month: anns
                .and_then(|a| a.get(&month_key))
                .cloned()
                .unwrap_or_default(),
            epic: anns
                .and_then(|a| a.get(&epic_key))
                .cloned()
                .unwrap_or_default(),
            epic_cap_cents: anns
                .and_then(|a| a.get(&cap_key))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(u64::MAX),
            allocation_cap_cents,
            budget_quiesced: anns
                .and_then(|a| a.get(&quiesced_key))
                .is_some_and(|v| v == "true"),
        }))
    }

    async fn apply_suspend_quota(
        &self,
        stream: &StreamName,
        record: &SuspendQuotaRecord,
    ) -> Result<(), BudgetError> {
        let quotas: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &stream.namespace());
        let manifest = build_suspend_quota_manifest(
            stream,
            self.config.installation_name.as_str(),
            &self.config.label_prefix,
            record,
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
        hosted_models_allowed: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(());
        };
        let api = self.agw_policy_api(gw.gateway_namespace.as_str());
        let policy_name = budget_gateway_policy_name(stream);
        let manifest = build_gateway_budget_policy_manifest(
            stream,
            self.config.installation_name.as_str(),
            &self.config.label_prefix,
            gw,
            hosted_models_allowed,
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
        self.delete_owned_agw_policy(
            gw.gateway_namespace.as_str(),
            &budget_gateway_policy_name(stream),
        )
        .await
    }

    async fn apply_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
        hosted_models_allowed: bool,
        mode: GatewayBudgetMode,
    ) -> Result<(), BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(());
        };
        let Some(ref kernel_spiffe_id) = gw.internal_kernel_spiffe_id else {
            return Ok(());
        };
        let api = self.agw_policy_api(gw.gateway_namespace.as_str());
        let internal_name = budget_internal_gateway_policy_name(stream);
        let internal_manifest = build_internal_gateway_budget_policy_manifest(
            stream,
            self.config.installation_name.as_str(),
            &self.config.label_prefix,
            gw,
            kernel_spiffe_id,
            hosted_models_allowed,
            mode,
        );
        api.patch(
            &internal_name,
            &PatchParams::apply("workspace-controller-budget").force(),
            &Patch::Apply(&internal_manifest),
        )
        .await
        .map_err(|err| BudgetError::ClusterFailed {
            operation: "apply_internal_gateway_budget_policy",
            detail: err.to_string(),
        })?;
        Ok(())
    }

    async fn delete_internal_gateway_budget_policy(
        &self,
        stream: &StreamName,
    ) -> Result<bool, BudgetError> {
        let Some(ref gw) = self.config.gateway else {
            return Ok(false);
        };
        // Always attempt owned deletion even if `internalGatewayName` was later disabled so no
        // `workspace-budget-internal-<stream>` orphans remain stranded (`SPEC.md` §8.7).
        self.delete_owned_agw_policy(
            gw.gateway_namespace.as_str(),
            &budget_internal_gateway_policy_name(stream),
        )
        .await
    }
}

impl KubeBudgetClusterOps {
    async fn delete_owned_agw_policy(
        &self,
        gateway_namespace: &str,
        policy_name: &str,
    ) -> Result<bool, BudgetError> {
        let api = self.agw_policy_api(gateway_namespace);
        // M9 label guard: verify ownership labels before deleting so we never touch any policy
        // outside `app.kubernetes.io/component: budget-enforcement`.
        let existing =
            api.get_opt(policy_name)
                .await
                .map_err(|err| BudgetError::ClusterFailed {
                    operation: "get_gateway_budget_policy",
                    detail: err.to_string(),
                })?;
        let Some(obj) = existing else {
            return Ok(false);
        };
        let labels = obj.metadata.labels.as_ref();
        let owned = labels
            .and_then(|l| l.get("app.kubernetes.io/component"))
            .map(String::as_str)
            == Some("budget-enforcement")
            && labels
                .and_then(|l| l.get("app.kubernetes.io/managed-by"))
                .map(String::as_str)
                == Some("workspace-controller");
        if !owned {
            return Err(BudgetError::ClusterFailed {
                operation: "delete_gateway_budget_policy",
                detail: format!(
                    "refusing to delete `{policy_name}` without budget-enforcement ownership labels"
                ),
            });
        }
        match api.delete(policy_name, &DeleteParams::default()).await {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(resp)) if resp.code == 404 => Ok(false),
            Err(err) => Err(BudgetError::ClusterFailed {
                operation: "delete_gateway_budget_policy",
                detail: err.to_string(),
            }),
        }
    }
}

/// Returns the current Unix UTC timestamp in seconds.
#[must_use]
pub fn current_utc_epoch_secs() -> i64 {
    k8s_openapi::jiff::Timestamp::now().as_second()
}

/// Returns the current UTC calendar month formatted as `YYYY-MM`.
#[must_use]
pub fn current_utc_month() -> String {
    utc_month_from_epoch_secs(current_utc_epoch_secs())
}

/// Spawns the read-only [`BudgetStatusCache`] observer loop so HA standby replicas serving the
/// Connect Page refresh budget cards without performing any cluster, Git, or kernel mutations
/// (`SPEC.md` §9.8).
pub fn spawn_kube_budget_cache_observer(
    client: kube::Client,
    budget_cfg: BudgetConfig,
    git_gate_cfg: &crate::gate::GitGateRuntimeConfig,
    status_cache: BudgetStatusCache,
    is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, BudgetError> {
    let forgejo_cfg = git_gate_cfg.forgejo.clone();
    let cluster = KubeBudgetClusterOps::new(client, budget_cfg.clone());
    let interval = budget_cfg.reconcile_interval;

    match &git_gate_cfg.token_source {
        GitTokenSourceConfig::TokenFile(git_token_path) => {
            let git = ForgejoGitAdapter::new(
                forgejo_cfg,
                GitTokenFileProvider::new(git_token_path.clone()),
            );
            let rec = BudgetReconciler::new(
                budget_cfg,
                cluster,
                GitAdapterBudgetOps::new(git),
                StandaloneBudgetQuiesceOps,
                status_cache,
            );
            Ok(tokio::spawn(async move {
                run_budget_cache_observer_loop(rec, interval, is_leader, &mut stop_rx).await;
            }))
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
            let rec = BudgetReconciler::new(
                budget_cfg,
                cluster,
                GitAdapterBudgetOps::new(git),
                StandaloneBudgetQuiesceOps,
                status_cache,
            );
            Ok(tokio::spawn(async move {
                run_budget_cache_observer_loop(rec, interval, is_leader, &mut stop_rx).await;
            }))
        }
    }
}

/// Spawns the leader-gated in-cluster monthly epic budget reconciler loop.
pub fn spawn_kube_budget_reconciler(
    client: kube::Client,
    budget_cfg: BudgetConfig,
    git_gate_cfg: &crate::gate::GitGateRuntimeConfig,
    quiesce_cfg: Option<&QuiesceConfig>,
    status_cache: BudgetStatusCache,
    stop_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, BudgetError> {
    spawn_kube_budget_reconciler_with_locks(
        client,
        budget_cfg,
        git_gate_cfg,
        quiesce_cfg,
        status_cache,
        None,
        stop_rx,
    )
}

/// Spawns the leader-gated in-cluster monthly epic budget reconciler loop with optional shared
/// per-Stream [`crate::quiesce::StreamQuiesceLocks`] serialization against
/// [`crate::quiesce::QuiesceReconciler`] (`#148`, `SPEC.md` §9.8).
pub fn spawn_kube_budget_reconciler_with_locks(
    client: kube::Client,
    budget_cfg: BudgetConfig,
    git_gate_cfg: &crate::gate::GitGateRuntimeConfig,
    quiesce_cfg: Option<&QuiesceConfig>,
    status_cache: BudgetStatusCache,
    stream_locks: Option<crate::quiesce::StreamQuiesceLocks>,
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
                    let mut rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        KernelClientBudgetQuiesceOps::new(qclient),
                        status_cache,
                    );
                    if let Some(locks) = stream_locks {
                        rec = rec.with_stream_locks(locks);
                    }
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
                None => {
                    let mut rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        StandaloneBudgetQuiesceOps,
                        status_cache,
                    );
                    if let Some(locks) = stream_locks {
                        rec = rec.with_stream_locks(locks);
                    }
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
                    let mut rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        KernelClientBudgetQuiesceOps::new(qclient),
                        status_cache,
                    );
                    if let Some(locks) = stream_locks {
                        rec = rec.with_stream_locks(locks);
                    }
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
                None => {
                    let mut rec = BudgetReconciler::new(
                        budget_cfg,
                        cluster,
                        git_ops,
                        StandaloneBudgetQuiesceOps,
                        status_cache,
                    );
                    if let Some(locks) = stream_locks {
                        rec = rec.with_stream_locks(locks);
                    }
                    Ok(tokio::spawn(async move {
                        run_budget_loop(rec, interval, &mut stop_rx).await;
                    }))
                }
            }
        }
    }
}

async fn run_budget_cache_observer_loop<C, G, Q>(
    reconciler: BudgetReconciler<C, G, Q>,
    interval: Duration,
    is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    stop_rx: &mut watch::Receiver<bool>,
) where
    C: BudgetClusterOps,
    G: BudgetGitOps,
    Q: BudgetQuiesceOps,
{
    let mut initial = true;
    loop {
        if *stop_rx.borrow() {
            break;
        }
        // Populate once on startup before leader election settles, and continue refreshing strictly
        // on standby replicas (`!is_leader()`). Active leaders populate `status_cache` inside the
        // leader-gated `run_budget_loop`.
        if initial || !is_leader() {
            initial = false;
            let now_secs = current_utc_epoch_secs();
            let month = utc_month_from_epoch_secs(now_secs);
            match reconciler.refresh_status_cache_readonly(now_secs).await {
                Ok(cards) => {
                    tracing::debug!(
                        event = "budget_cache_readonly_refreshed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        month = %month,
                        cards,
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        event = "budget_cache_readonly_refresh_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        month = %month,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                }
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
        let now_secs = current_utc_epoch_secs();
        let month = utc_month_from_epoch_secs(now_secs);
        match reconciler.reconcile_once(now_secs).await {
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
                    model_blocked_streams = summary.model_blocked_streams,
                    token_caps_projected = summary.token_caps_projected,
                    pods_deleted = summary.pods_deleted,
                    detached_cleaned = summary.detached_cleaned,
                    stream_errors = summary.stream_errors,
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
