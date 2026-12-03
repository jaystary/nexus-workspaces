//! Feature: WS8a
//!
//! Forgejo HTTP/HTTPS adapter implementing [`GitAdapter`] (`SPEC.md` §7.2, `U24`, `W18`) and
//! RFC 7523 short-lived OIDC token exchange provider.
//!
//! Security properties:
//! - Enforces `https://` for `git.apiUrl` in production (`schemas/contracts/git.schema.json`
//!   `remoteScheme: "https"`); plain `http://` is permitted ONLY on loopback hosts when explicitly
//!   opted in for local offline tests.
//! - Authenticates every request with a short-lived non-static bearer token from [`TokenProvider`]
//!   (zero static PATs, `U24`) and rejects tokens containing control characters.
//! - Uses non-recursive Git tree fetches (root tree plus `streams/`, `enterprise/`, `kernel/`,
//!   `adapters/`, and direct `adapters/<adapter>/` subtrees) so large unrelated directories never
//!   trigger Forgejo tree truncation, and deduplicates identical blobs between `base` and `head`
//!   by `(blob SHA, byte limit)`.
//! - Enforces strict response byte limits (1 MiB per declaration YAML/binding file, 256 KiB per
//!   adapter `keys.json`, 4 MiB per tree/PR API response), fails closed on truncated trees or
//!   pagination-cap overflow, and never logs bearer tokens, assertions, or `Authorization` headers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use workspace_model::adapter::{
    ADAPTER_BINDING_FILENAME, ADAPTER_KEYS_FILENAME, ADAPTER_YAML_FILENAME,
    MAX_ADAPTER_KEYS_FILE_BYTES,
};
use workspace_model::error::Redacted;
use workspace_model::quantities::{is_adapter_name, is_board_repo};

use crate::check::{MAX_DECLARATION_FILE_BYTES, MAX_KERNEL_GENERATED_FILE_BYTES};
use crate::gate::mtls::{
    Http1Error, Http1Response, build_http1_request, build_https_client_config_from_ca_bundle,
    http1_roundtrip_plain, http1_roundtrip_tls,
};
use crate::git::adapter::{
    AdapterDirSnapshot, BoardIssue, CommitStatusWrite, DeclarationTreeSnapshot, FileTokenProvider,
    GitAdapter, GitError, GitSha, ParsedHttpUrl, PullRequestMetadata, StatusContext, TokenProvider,
    TreeEntryContent, TreeEntryKind, TreeFileEntry, parse_repo_owner_and_name,
};

/// Default outbound Git API HTTP timeout.
pub const DEFAULT_GIT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum permitted response body size for Git JSON API responses (4 MiB).
pub const MAX_GIT_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum pagination depth when listing open PRs targeting a base branch.
///
/// Reaching this cap while pages are still non-empty fails closed with an error rather than
/// silently skipping open PRs.
const MAX_OPEN_PR_PAGES: usize = 50;

/// Requested page size when querying open PRs on Forgejo (servers may enforce a lower cap).
const OPEN_PR_PAGE_LIMIT: usize = 50;

/// Configuration for [`ForgejoGitAdapter`] (`SPEC.md` §§4.2, 7.2, `W7`, `W18`).
#[derive(Clone)]
pub struct ForgejoConfig {
    pub api_url: ParsedHttpUrl,
    pub declaration_repo: String,
    pub owner: String,
    pub repo: String,
    pub status_context: StatusContext,
    pub request_timeout: Duration,
    pub tls_config: Option<Arc<ClientConfig>>,
}

impl ForgejoConfig {
    /// Builds and validates a production [`ForgejoConfig`] requiring `https://` for `api_url`.
    pub fn new(
        api_url: &str,
        declaration_repo: &str,
        status_context: StatusContext,
        ca_bundle_path: Option<PathBuf>,
    ) -> Result<Self, GitError> {
        Self::new_with_options(
            api_url,
            declaration_repo,
            status_context,
            ca_bundle_path,
            false,
            DEFAULT_GIT_HTTP_TIMEOUT,
        )
    }

    /// Builds a [`ForgejoConfig`] with explicit loopback-HTTP test opt-in and timeout.
    ///
    /// Non-loopback plain `http://` URLs are ALWAYS rejected regardless of `allow_loopback_http`.
    pub fn new_with_options(
        api_url: &str,
        declaration_repo: &str,
        status_context: StatusContext,
        ca_bundle_path: Option<PathBuf>,
        allow_loopback_http: bool,
        request_timeout: Duration,
    ) -> Result<Self, GitError> {
        if request_timeout.is_zero() {
            return Err(GitError::InvalidConfig {
                field: "gitRequestTimeout",
                reason: "must be greater than zero",
            });
        }
        let parsed_api = ParsedHttpUrl::parse(api_url, "apiUrl", allow_loopback_http)?;
        let _parsed_repo =
            ParsedHttpUrl::parse(declaration_repo, "declarationRepo", allow_loopback_http)?;
        let (owner, repo) = parse_repo_owner_and_name(declaration_repo)?;

        let tls_config = if parsed_api.is_https {
            let ca_path = ca_bundle_path
                .unwrap_or_else(|| PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));
            let cfg = build_https_client_config_from_ca_bundle(&ca_path).map_err(|_| {
                GitError::InvalidConfig {
                    field: "gitCaBundlePath",
                    reason: "failed to load PEM CA trust bundle for HTTPS Git API",
                }
            })?;
            Some(cfg)
        } else {
            None
        };

        Ok(Self {
            api_url: parsed_api,
            declaration_repo: declaration_repo.trim().to_owned(),
            owner,
            repo,
            status_context,
            request_timeout,
            tls_config,
        })
    }

    /// Attaches a pre-built `rustls::ClientConfig` (e.g. custom CA trust roots in HTTPS tests).
    #[must_use]
    pub fn with_tls_config(mut self, tls_config: Arc<ClientConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }
}

/// Forgejo HTTP/HTTPS implementation of [`GitAdapter`] (`SPEC.md` §7.2, `U24`, `W18`).
pub struct ForgejoGitAdapter<T> {
    config: ForgejoConfig,
    token_provider: T,
}

impl<T: TokenProvider> ForgejoGitAdapter<T> {
    /// Constructs a new [`ForgejoGitAdapter`] backed by a non-static OIDC [`TokenProvider`].
    #[must_use]
    pub const fn new(config: ForgejoConfig, token_provider: T) -> Self {
        Self {
            config,
            token_provider,
        }
    }

    /// Borrows the adapter configuration.
    #[must_use]
    pub const fn config(&self) -> &ForgejoConfig {
        &self.config
    }

    async fn send_request(
        &self,
        operation: &'static str,
        method: &str,
        relative_path_and_query: &str,
        json_body: Option<&[u8]>,
        max_response_bytes: usize,
    ) -> Result<Http1Response, GitError> {
        let token = self.token_provider.fetch_bearer_token().await?;
        let token_str = token.expose();
        if token_str.is_empty() || token_str.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::TokenUnavailable {
                reason: "token provider returned empty or control-character token",
            });
        }

        let auth_header_value = format!("Bearer {token_str}");
        let mut headers = vec![
            ("Authorization", auth_header_value.as_str()),
            ("Accept", "application/json"),
            ("User-Agent", "workspace-controller/ws8a"),
        ];
        if json_body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }

        let full_path = format!(
            "{}{}",
            self.config.api_url.base_path, relative_path_and_query
        );
        let host_header = self.config.api_url.host_header();
        let raw_req = build_http1_request(method, &full_path, &host_header, &headers, json_body)
            .map_err(|err| map_http1_err(operation, err))?;
        let connect_addr = self.config.api_url.connect_addr();

        let response = if self.config.api_url.is_https {
            let tls_cfg = self
                .config
                .tls_config
                .as_ref()
                .ok_or(GitError::InvalidConfig {
                    field: "gitTlsConfig",
                    reason: "HTTPS Git API requires a configured TLS root store",
                })?;
            let server_name =
                ServerName::try_from(self.config.api_url.host.clone()).map_err(|_| {
                    GitError::InvalidUrl {
                        field: "apiUrl",
                        reason: "host is not a valid TLS ServerName",
                    }
                })?;
            http1_roundtrip_tls(
                &connect_addr,
                Arc::clone(tls_cfg),
                server_name,
                &raw_req,
                self.config.request_timeout,
                max_response_bytes,
            )
            .await
        } else {
            http1_roundtrip_plain(
                &connect_addr,
                &raw_req,
                self.config.request_timeout,
                max_response_bytes,
            )
            .await
        };

        response.map_err(|err| map_http1_err(operation, err))
    }

    async fn fetch_single_level_tree(
        &self,
        tree_ref: &str,
    ) -> Result<Vec<ForgejoGitTreeEntry>, GitError> {
        let tree_path = format!(
            "/repos/{}/{}/git/trees/{tree_ref}",
            self.config.owner, self.config.repo
        );
        let resp = self
            .send_request(
                "get_git_tree",
                "GET",
                &tree_path,
                None,
                MAX_GIT_JSON_RESPONSE_BYTES,
            )
            .await?;
        if resp.status_code != 200 {
            return Err(GitError::HttpStatus {
                operation: "get_git_tree",
                status_code: resp.status_code,
            });
        }

        let mut parsed: ForgejoGitTreeResponse =
            serde_json::from_slice(&resp.body).map_err(|_| GitError::MalformedResponse {
                operation: "get_git_tree",
                reason: "invalid JSON in Git tree response",
            })?;
        if parsed.truncated.unwrap_or(false)
            || parsed
                .total_count
                .is_some_and(|total| total > parsed.tree.len())
        {
            return Err(GitError::MalformedResponse {
                operation: "get_git_tree",
                reason: "Git tree response truncated; refusing incomplete declaration validation",
            });
        }
        parsed.tree.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(parsed.tree)
    }

    async fn fetch_declaration_tree(
        &self,
        commit_sha: &GitSha,
        blob_cache: &mut BTreeMap<(String, u64), TreeEntryContent>,
    ) -> Result<DeclarationTreeSnapshot, GitError> {
        if commit_sha.is_null_sha() {
            return Ok(DeclarationTreeSnapshot::default());
        }

        // Non-recursive root tree fetch so unrelated large directories cannot trigger truncation.
        // Unconditionally records every non-dot root entry so standalone and kernel-enabled modes
        // both enforce exact root hygiene (`SPEC.md` §§4.1, 8.4, 8.5).
        let root_items = self.fetch_single_level_tree(commit_sha.as_str()).await?;

        let mut root_entries = Vec::new();
        let mut streams_entries = Vec::new();
        let mut enterprise_entries = Vec::new();
        let mut kernel_entries = Vec::new();
        let mut adapters_entries = Vec::new();
        let mut schedulers_entries = Vec::new();
        let mut seen_root_names = BTreeSet::new();
        let mut streams_tree_sha: Option<GitSha> = None;
        let mut enterprise_tree_sha: Option<GitSha> = None;
        let mut kernel_tree_sha: Option<GitSha> = None;
        let mut adapters_tree_sha: Option<GitSha> = None;
        let mut schedulers_tree_sha: Option<GitSha> = None;

        for item in root_items {
            validate_tree_entry_name(&item.path)?;
            if !seen_root_names.insert(item.path.clone()) {
                continue;
            }
            if item.path.starts_with('.') {
                continue;
            }
            let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());

            match item.path.as_str() {
                "installation.yaml" | "tombstones.yaml" | "budgets.yaml" => {
                    if kind != TreeEntryKind::File {
                        root_entries.push(TreeFileEntry {
                            name: item.path,
                            kind,
                            content: TreeEntryContent::None,
                        });
                    } else if item.size.is_some_and(|sz| sz > MAX_DECLARATION_FILE_BYTES) {
                        root_entries.push(TreeFileEntry {
                            name: item.path,
                            kind: TreeEntryKind::File,
                            content: TreeEntryContent::TooLarge,
                        });
                    } else {
                        let content = self
                            .fetch_cached_raw_file(
                                commit_sha,
                                &item.path,
                                item.sha.as_deref(),
                                MAX_DECLARATION_FILE_BYTES,
                                blob_cache,
                            )
                            .await?;
                        root_entries.push(TreeFileEntry {
                            name: item.path,
                            kind: TreeEntryKind::File,
                            content,
                        });
                    }
                }
                "streams" => {
                    root_entries.push(TreeFileEntry {
                        name: "streams".to_owned(),
                        kind,
                        content: TreeEntryContent::None,
                    });
                    if kind == TreeEntryKind::Directory {
                        let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                            operation: "get_git_tree",
                            reason: "streams directory tree entry missing SHA",
                        })?;
                        streams_tree_sha = Some(GitSha::parse(raw_sha, "streams.tree.sha")?);
                    }
                }
                "enterprise" => {
                    root_entries.push(TreeFileEntry {
                        name: "enterprise".to_owned(),
                        kind,
                        content: TreeEntryContent::None,
                    });
                    if kind == TreeEntryKind::Directory {
                        let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                            operation: "get_git_tree",
                            reason: "enterprise directory tree entry missing SHA",
                        })?;
                        enterprise_tree_sha = Some(GitSha::parse(raw_sha, "enterprise.tree.sha")?);
                    }
                }
                "kernel" => {
                    root_entries.push(TreeFileEntry {
                        name: "kernel".to_owned(),
                        kind,
                        content: TreeEntryContent::None,
                    });
                    if kind == TreeEntryKind::Directory {
                        let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                            operation: "get_git_tree",
                            reason: "kernel directory tree entry missing SHA",
                        })?;
                        kernel_tree_sha = Some(GitSha::parse(raw_sha, "kernel.tree.sha")?);
                    }
                }
                "adapters" => {
                    root_entries.push(TreeFileEntry {
                        name: "adapters".to_owned(),
                        kind,
                        content: TreeEntryContent::None,
                    });
                    if kind == TreeEntryKind::Directory {
                        let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                            operation: "get_git_tree",
                            reason: "adapters directory tree entry missing SHA",
                        })?;
                        adapters_tree_sha = Some(GitSha::parse(raw_sha, "adapters.tree.sha")?);
                    }
                }
                "schedulers" => {
                    root_entries.push(TreeFileEntry {
                        name: "schedulers".to_owned(),
                        kind,
                        content: TreeEntryContent::None,
                    });
                    if kind == TreeEntryKind::Directory {
                        let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                            operation: "get_git_tree",
                            reason: "schedulers directory tree entry missing SHA",
                        })?;
                        schedulers_tree_sha = Some(GitSha::parse(raw_sha, "schedulers.tree.sha")?);
                    }
                }
                _ => {
                    // Record every unknown root entry (including `installation.yml`,
                    // `tombstones.yml`, `bff/`, `sources.json`, symlinks, submodules) so
                    // validation refuses it fail-closed (`SPEC.md` §§4.1, 8.4, 8.5).
                    root_entries.push(TreeFileEntry {
                        name: item.path,
                        kind,
                        content: TreeEntryContent::None,
                    });
                }
            }
        }

        // Non-recursive direct-child tree fetches for `streams/`, `enterprise/`, `kernel/`, and
        // `adapters/` (+ direct `adapters/<adapter>/` subtrees).
        if let Some(sub_sha) = streams_tree_sha {
            let stream_items = self.fetch_single_level_tree(sub_sha.as_str()).await?;
            let mut seen_stream_names = BTreeSet::new();
            for item in stream_items {
                validate_tree_entry_name(&item.path)?;
                if !seen_stream_names.insert(item.path.clone()) {
                    continue;
                }
                let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());
                if kind != TreeEntryKind::File {
                    streams_entries.push(TreeFileEntry {
                        name: item.path,
                        kind,
                        content: TreeEntryContent::None,
                    });
                } else if item.path.starts_with('.') || !item.path.ends_with(".yaml") {
                    streams_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::None,
                    });
                } else if item.size.is_some_and(|sz| sz > MAX_DECLARATION_FILE_BYTES) {
                    streams_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::TooLarge,
                    });
                } else {
                    let full_repo_path = format!("streams/{}", item.path);
                    let content = self
                        .fetch_cached_raw_file(
                            commit_sha,
                            &full_repo_path,
                            item.sha.as_deref(),
                            MAX_DECLARATION_FILE_BYTES,
                            blob_cache,
                        )
                        .await?;
                    streams_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content,
                    });
                }
            }
        }

        if let Some(sub_sha) = enterprise_tree_sha {
            let ent_items = self.fetch_single_level_tree(sub_sha.as_str()).await?;
            let mut seen_ent_names = BTreeSet::new();
            let mut regular_yaml_fetched = 0usize;
            for item in ent_items {
                validate_tree_entry_name(&item.path)?;
                if !seen_ent_names.insert(item.path.clone()) {
                    continue;
                }
                let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());
                if kind != TreeEntryKind::File
                    || item.path.starts_with('.')
                    || !item.path.ends_with(".yaml")
                {
                    enterprise_entries.push(TreeFileEntry {
                        name: item.path,
                        kind,
                        content: TreeEntryContent::None,
                    });
                } else if regular_yaml_fetched >= 1 {
                    // Only 0..=1 enterprise YAML is admitted; record extras without wasting blob reads.
                    enterprise_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::None,
                    });
                } else if item.size.is_some_and(|sz| sz > MAX_DECLARATION_FILE_BYTES) {
                    regular_yaml_fetched += 1;
                    enterprise_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::TooLarge,
                    });
                } else {
                    regular_yaml_fetched += 1;
                    let full_repo_path = format!("enterprise/{}", item.path);
                    let content = self
                        .fetch_cached_raw_file(
                            commit_sha,
                            &full_repo_path,
                            item.sha.as_deref(),
                            MAX_DECLARATION_FILE_BYTES,
                            blob_cache,
                        )
                        .await?;
                    enterprise_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content,
                    });
                }
            }
        }

        if let Some(sub_sha) = kernel_tree_sha {
            let kern_items = self.fetch_single_level_tree(sub_sha.as_str()).await?;
            let mut seen_kern_names = BTreeSet::new();
            for item in kern_items {
                validate_tree_entry_name(&item.path)?;
                if !seen_kern_names.insert(item.path.clone()) {
                    continue;
                }
                let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());
                if kind != TreeEntryKind::File
                    || item.path != workspace_model::enterprise::KERNEL_GENERATED_FILENAME
                {
                    kernel_entries.push(TreeFileEntry {
                        name: item.path,
                        kind,
                        content: TreeEntryContent::None,
                    });
                } else if item
                    .size
                    .is_some_and(|sz| sz > MAX_KERNEL_GENERATED_FILE_BYTES)
                {
                    kernel_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content: TreeEntryContent::TooLarge,
                    });
                } else {
                    let full_repo_path = format!("kernel/{}", item.path);
                    let content = self
                        .fetch_cached_raw_file(
                            commit_sha,
                            &full_repo_path,
                            item.sha.as_deref(),
                            MAX_KERNEL_GENERATED_FILE_BYTES,
                            blob_cache,
                        )
                        .await?;
                    kernel_entries.push(TreeFileEntry {
                        name: item.path,
                        kind: TreeEntryKind::File,
                        content,
                    });
                }
            }
        }

        if let Some(sub_sha) = adapters_tree_sha {
            let adapter_items = self.fetch_single_level_tree(sub_sha.as_str()).await?;
            let mut seen_adapter_names = BTreeSet::new();
            for item in adapter_items {
                validate_tree_entry_name(&item.path)?;
                if !seen_adapter_names.insert(item.path.clone()) {
                    continue;
                }
                let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());
                let dir_entry = TreeFileEntry {
                    name: item.path.clone(),
                    kind,
                    content: TreeEntryContent::None,
                };
                let mut children = Vec::new();
                if kind == TreeEntryKind::Directory
                    && !item.path.starts_with('.')
                    && is_adapter_name(&item.path)
                {
                    let raw_sha = item.sha.as_deref().ok_or(GitError::MalformedResponse {
                        operation: "get_git_tree",
                        reason: "adapter subdirectory tree entry missing SHA",
                    })?;
                    let dir_sha = GitSha::parse(raw_sha, "adapters.subdir.tree.sha")?;
                    let child_items = self.fetch_single_level_tree(dir_sha.as_str()).await?;
                    let mut seen_child_names = BTreeSet::new();
                    for child in child_items {
                        validate_tree_entry_name(&child.path)?;
                        if !seen_child_names.insert(child.path.clone()) {
                            continue;
                        }
                        let child_kind = classify_git_tree_kind(
                            child.mode.as_deref(),
                            child.entry_type.as_deref(),
                        );
                        if child_kind != TreeEntryKind::File {
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: child_kind,
                                content: TreeEntryContent::None,
                            });
                            continue;
                        }
                        let max_bytes = match child.path.as_str() {
                            ADAPTER_YAML_FILENAME | ADAPTER_BINDING_FILENAME => {
                                Some(MAX_DECLARATION_FILE_BYTES)
                            }
                            ADAPTER_KEYS_FILENAME => Some(MAX_ADAPTER_KEYS_FILE_BYTES),
                            _ => None,
                        };
                        let Some(limit) = max_bytes else {
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: TreeEntryKind::File,
                                content: TreeEntryContent::None,
                            });
                            continue;
                        };
                        if child.size.is_some_and(|sz| sz > limit) {
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: TreeEntryKind::File,
                                content: TreeEntryContent::TooLarge,
                            });
                        } else {
                            let full_repo_path = format!("adapters/{}/{}", item.path, child.path);
                            let content = self
                                .fetch_cached_raw_file(
                                    commit_sha,
                                    &full_repo_path,
                                    child.sha.as_deref(),
                                    limit,
                                    blob_cache,
                                )
                                .await?;
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: TreeEntryKind::File,
                                content,
                            });
                        }
                    }
                }
                adapters_entries.push(AdapterDirSnapshot {
                    entry: dir_entry,
                    children,
                });
            }
        }

        if let Some(schedulers_sha) = schedulers_tree_sha {
            let sched_items = self
                .fetch_single_level_tree(schedulers_sha.as_str())
                .await?;
            let mut seen_scheds = BTreeSet::new();
            for item in sched_items {
                validate_tree_entry_name(&item.path)?;
                if !seen_scheds.insert(item.path.clone()) {
                    continue;
                }
                let kind = classify_git_tree_kind(item.mode.as_deref(), item.entry_type.as_deref());
                let dir_entry = TreeFileEntry {
                    name: item.path.clone(),
                    kind,
                    content: TreeEntryContent::None,
                };
                let mut children = Vec::new();
                if kind == TreeEntryKind::Directory
                    && !item.path.starts_with('.')
                    && let Some(sub_sha) = item.sha.as_deref()
                {
                    let sub_sha = GitSha::parse(sub_sha, "schedulers.child.sha")?;
                    let sub_items = self.fetch_single_level_tree(sub_sha.as_str()).await?;
                    let mut seen_sub = BTreeSet::new();
                    for child in sub_items {
                        validate_tree_entry_name(&child.path)?;
                        if !seen_sub.insert(child.path.clone()) {
                            continue;
                        }
                        let ckind = classify_git_tree_kind(
                            child.mode.as_deref(),
                            child.entry_type.as_deref(),
                        );
                        if ckind != TreeEntryKind::File
                            || child.path != workspace_model::scheduler::SCHEDULER_YAML_FILENAME
                        {
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: ckind,
                                content: TreeEntryContent::None,
                            });
                            continue;
                        }
                        if child.size.is_some_and(|sz| sz > MAX_DECLARATION_FILE_BYTES) {
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: TreeEntryKind::File,
                                content: TreeEntryContent::TooLarge,
                            });
                        } else {
                            let full_repo_path = format!("schedulers/{}/{}", item.path, child.path);
                            let content = self
                                .fetch_cached_raw_file(
                                    commit_sha,
                                    &full_repo_path,
                                    child.sha.as_deref(),
                                    MAX_DECLARATION_FILE_BYTES,
                                    blob_cache,
                                )
                                .await?;
                            children.push(TreeFileEntry {
                                name: child.path,
                                kind: TreeEntryKind::File,
                                content,
                            });
                        }
                    }
                }
                schedulers_entries.push(AdapterDirSnapshot {
                    entry: dir_entry,
                    children,
                });
            }
        }

        Ok(DeclarationTreeSnapshot {
            root_entries,
            streams_entries,
            enterprise_entries,
            kernel_entries,
            adapters_entries,
            schedulers_entries,
        })
    }

    async fn fetch_cached_raw_file(
        &self,
        commit_sha: &GitSha,
        repo_path: &str,
        blob_sha: Option<&str>,
        max_bytes: u64,
        blob_cache: &mut BTreeMap<(String, u64), TreeEntryContent>,
    ) -> Result<TreeEntryContent, GitError> {
        let valid_blob_key = blob_sha
            .and_then(|s| GitSha::parse(s, "blob.sha").ok())
            .map(|sha| (sha.as_str().to_owned(), max_bytes));
        if let Some(ref key) = valid_blob_key
            && let Some(cached) = blob_cache.get(key)
        {
            return Ok(cached.clone());
        }

        let content = self
            .fetch_raw_declaration_file(commit_sha, repo_path, max_bytes)
            .await?;
        if let Some(key) = valid_blob_key {
            blob_cache.insert(key, content.clone());
        }
        Ok(content)
    }

    async fn list_open_pull_requests_filtered(
        &self,
        base_branch: Option<&str>,
    ) -> Result<Vec<u64>, GitError> {
        let mut matching = BTreeSet::new();
        let mut exhausted = false;
        // Paginate until the server returns an empty page so server-side MAX_RESPONSE_ITEMS caps
        // below OPEN_PR_PAGE_LIMIT never truncate open PR lists. Fail closed if MAX_OPEN_PR_PAGES
        // is reached with non-empty pages still arriving.
        for page in 1..=MAX_OPEN_PR_PAGES {
            let path = format!(
                "/repos/{}/{}/pulls?state=open&limit={OPEN_PR_PAGE_LIMIT}&page={page}",
                self.config.owner, self.config.repo
            );
            let resp = self
                .send_request(
                    "list_open_pulls",
                    "GET",
                    &path,
                    None,
                    MAX_GIT_JSON_RESPONSE_BYTES,
                )
                .await?;
            if resp.status_code != 200 {
                return Err(GitError::HttpStatus {
                    operation: "list_open_pulls",
                    status_code: resp.status_code,
                });
            }
            let items: Vec<ForgejoPullRequestListItem> = serde_json::from_slice(&resp.body)
                .map_err(|_| GitError::MalformedResponse {
                    operation: "list_open_pulls",
                    reason: "invalid JSON array in open pull requests response",
                })?;
            if items.is_empty() {
                exhausted = true;
                break;
            }
            for item in items {
                if item.number >= 1 && base_branch.is_none_or(|branch| item.base.git_ref == branch)
                {
                    matching.insert(item.number);
                }
            }
        }
        if !exhausted {
            return Err(GitError::MalformedResponse {
                operation: "list_open_pulls",
                reason: "open pull request listing exceeded pagination cap; failing closed",
            });
        }
        Ok(matching.into_iter().collect())
    }

    async fn fetch_raw_declaration_file(
        &self,
        sha: &GitSha,
        repo_path: &str,
        max_bytes: u64,
    ) -> Result<TreeEntryContent, GitError> {
        let encoded_path = percent_encode_repo_path(repo_path);
        let raw_url_path = format!(
            "/repos/{}/{}/raw/{encoded_path}?ref={}",
            self.config.owner,
            self.config.repo,
            sha.as_str()
        );
        let max_bytes_usize = usize::try_from(max_bytes).unwrap_or(1024 * 1024);
        match self
            .send_request("get_raw_file", "GET", &raw_url_path, None, max_bytes_usize)
            .await
        {
            Ok(resp) if resp.status_code == 200 => match String::from_utf8(resp.body) {
                Ok(text) => Ok(TreeEntryContent::Utf8(text)),
                Err(_) => Ok(TreeEntryContent::InvalidUtf8),
            },
            Ok(resp) => Err(GitError::HttpStatus {
                operation: "get_raw_file",
                status_code: resp.status_code,
            }),
            Err(GitError::ResponseTooLarge { .. }) => Ok(TreeEntryContent::TooLarge),
            Err(err) => Err(err),
        }
    }
}

fn validate_tree_entry_name(name: &str) -> Result<(), GitError> {
    if name.is_empty()
        || name.contains('/')
        || name == "."
        || name == ".."
        || name.bytes().any(|b| b.is_ascii_control())
    {
        return Err(GitError::MalformedResponse {
            operation: "get_git_tree",
            reason: "Git tree returned unsafe or non-canonical entry name",
        });
    }
    Ok(())
}

fn classify_git_tree_kind(mode: Option<&str>, entry_type: Option<&str>) -> TreeEntryKind {
    if mode == Some("120000") {
        TreeEntryKind::Symlink
    } else if mode == Some("160000") || entry_type == Some("commit") {
        TreeEntryKind::Submodule
    } else if entry_type == Some("tree") || mode == Some("040000") {
        TreeEntryKind::Directory
    } else {
        TreeEntryKind::File
    }
}

impl<T: TokenProvider> GitAdapter for ForgejoGitAdapter<T> {
    fn status_context(&self) -> &StatusContext {
        &self.config.status_context
    }

    fn declaration_repo(&self) -> &str {
        &self.config.declaration_repo
    }

    async fn fetch_pull_request_metadata(
        &self,
        pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        if pr_number == 0 {
            return Err(GitError::InvalidConfig {
                field: "pullRequestNumber",
                reason: "pull request number must be >= 1",
            });
        }

        let pr_path = format!(
            "/repos/{}/{}/pulls/{pr_number}",
            self.config.owner, self.config.repo
        );
        let resp = self
            .send_request(
                "get_pull_request",
                "GET",
                &pr_path,
                None,
                MAX_GIT_JSON_RESPONSE_BYTES,
            )
            .await?;
        if resp.status_code != 200 {
            return Err(GitError::HttpStatus {
                operation: "get_pull_request",
                status_code: resp.status_code,
            });
        }

        let pr: ForgejoPullRequestResponse =
            serde_json::from_slice(&resp.body).map_err(|_| GitError::MalformedResponse {
                operation: "get_pull_request",
                reason: "invalid JSON in pull request response",
            })?;

        let base_sha = GitSha::parse(&pr.base.sha, "base.sha")?;
        let head_sha = GitSha::parse(&pr.head.sha, "head.sha")?;
        let merge_base = match pr.merge_base.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(GitSha::parse(raw, "merge_base")?),
            _ => None,
        };
        let base_branch = pr.base.git_ref.trim().to_owned();
        if base_branch.is_empty() || base_branch.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::MalformedResponse {
                operation: "get_pull_request",
                reason: "pull request base.ref is empty or invalid",
            });
        }

        Ok(PullRequestMetadata {
            pr_number,
            repository: self.config.declaration_repo.clone(),
            base_branch,
            base_sha,
            head_sha,
            merge_base,
            body: pr.body,
        })
    }

    async fn fetch_pull_request_trees(
        &self,
        base_sha: &GitSha,
        head_sha: &GitSha,
    ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
        let mut blob_cache = BTreeMap::new();
        let base_tree = self
            .fetch_declaration_tree(base_sha, &mut blob_cache)
            .await?;
        let head_tree = self
            .fetch_declaration_tree(head_sha, &mut blob_cache)
            .await?;
        Ok((base_tree, head_tree))
    }

    async fn list_open_pull_requests_for_base(
        &self,
        base_branch: &str,
    ) -> Result<Vec<u64>, GitError> {
        if base_branch.is_empty() || base_branch.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::InvalidConfig {
                field: "baseBranch",
                reason: "base branch must be non-empty printable UTF-8",
            });
        }
        self.list_open_pull_requests_filtered(Some(base_branch))
            .await
    }

    async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
        self.list_open_pull_requests_filtered(None).await
    }

    async fn fetch_board_issue(
        &self,
        repo: &str,
        number: u64,
    ) -> Result<Option<BoardIssue>, GitError> {
        if !is_board_repo(repo) || number == 0 {
            return Err(GitError::InvalidConfig {
                field: "board",
                reason: "board repository must be `owner/name` and the issue number >= 1",
            });
        }
        let resp = self
            .send_request(
                "get_board_issue",
                "GET",
                &format!("/repos/{repo}/issues/{number}"),
                None,
                MAX_GIT_JSON_RESPONSE_BYTES,
            )
            .await?;
        match resp.status_code {
            200 => {}
            404 => return Ok(None),
            status_code => {
                return Err(GitError::HttpStatus {
                    operation: "get_board_issue",
                    status_code,
                });
            }
        }
        let issue: ForgejoIssueResponse =
            serde_json::from_slice(&resp.body).map_err(|_| GitError::MalformedResponse {
                operation: "get_board_issue",
                reason: "invalid JSON in issue response",
            })?;
        let closed = match issue.state.as_str() {
            "open" => false,
            "closed" => true,
            _ => {
                return Err(GitError::MalformedResponse {
                    operation: "get_board_issue",
                    reason: "issue `state` is neither `open` nor `closed`",
                });
            }
        };
        Ok(Some(BoardIssue {
            is_pull_request: issue.pull_request.is_some(),
            closed,
            labels: issue.labels.into_iter().map(|l| l.name).collect(),
        }))
    }

    async fn publish_commit_status(
        &self,
        sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> Result<(), GitError> {
        let path = format!(
            "/repos/{}/{}/statuses/{}",
            self.config.owner,
            self.config.repo,
            sha.as_str()
        );
        let payload = ForgejoCreateStatusBody {
            state: status.state.as_str(),
            context: &status.context,
            description: &status.description,
            target_url: status.target_url.as_deref(),
        };
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| GitError::MalformedResponse {
            operation: "create_commit_status",
            reason: "failed to serialize commit status payload",
        })?;

        let resp = self
            .send_request(
                "create_commit_status",
                "POST",
                &path,
                Some(&body_bytes),
                MAX_GIT_JSON_RESPONSE_BYTES,
            )
            .await?;
        if !matches!(resp.status_code, 200 | 201) {
            return Err(GitError::HttpStatus {
                operation: "create_commit_status",
                status_code: resp.status_code,
            });
        }
        Ok(())
    }

    async fn fetch_branch_file(
        &self,
        branch: &str,
        repo_path: &str,
    ) -> Result<Option<String>, GitError> {
        if branch.is_empty()
            || branch.bytes().any(|b| b.is_ascii_control() || b == b' ')
            || repo_path.is_empty()
            || repo_path.contains("..")
            || repo_path.bytes().any(|b| b.is_ascii_control())
        {
            return Err(GitError::InvalidConfig {
                field: "branchFile",
                reason: "invalid branch or repository file path",
            });
        }
        let encoded_path = percent_encode_repo_path(repo_path);
        let encoded_branch = percent_encode_repo_path(branch);
        let url_path = format!(
            "/repos/{}/{}/raw/{encoded_path}?ref={encoded_branch}",
            self.config.owner, self.config.repo
        );
        let limit_u64 = if repo_path == workspace_model::enterprise::KERNEL_GENERATED_REPO_PATH {
            MAX_KERNEL_GENERATED_FILE_BYTES
        } else {
            MAX_DECLARATION_FILE_BYTES
        };
        let max_bytes = usize::try_from(limit_u64).unwrap_or(1024 * 1024);
        let resp = self
            .send_request("get_branch_raw_file", "GET", &url_path, None, max_bytes)
            .await?;
        match resp.status_code {
            200 => {
                String::from_utf8(resp.body)
                    .map(Some)
                    .map_err(|_| GitError::MalformedResponse {
                        operation: "get_branch_raw_file",
                        reason: "raw declaration file is not valid UTF-8",
                    })
            }
            404 => Ok(None),
            status_code => Err(GitError::HttpStatus {
                operation: "get_branch_raw_file",
                status_code,
            }),
        }
    }

    async fn list_issue_comment_bodies(
        &self,
        repo: &str,
        number: u64,
    ) -> Result<Vec<String>, GitError> {
        if !is_board_repo(repo) || number == 0 {
            return Err(GitError::InvalidConfig {
                field: "board",
                reason: "board repository must be `owner/name` and the issue number >= 1",
            });
        }
        let mut bodies = Vec::new();
        for page in 1..=MAX_OPEN_PR_PAGES {
            let path = format!(
                "/repos/{repo}/issues/{number}/comments?limit={OPEN_PR_PAGE_LIMIT}&page={page}"
            );
            let resp = self
                .send_request(
                    "list_issue_comments",
                    "GET",
                    &path,
                    None,
                    MAX_GIT_JSON_RESPONSE_BYTES,
                )
                .await?;
            if resp.status_code != 200 {
                return Err(GitError::HttpStatus {
                    operation: "list_issue_comments",
                    status_code: resp.status_code,
                });
            }
            let items: Vec<ForgejoIssueCommentBodyOnly> = serde_json::from_slice(&resp.body)
                .map_err(|_| GitError::MalformedResponse {
                    operation: "list_issue_comments",
                    reason: "invalid JSON array in issue comments response",
                })?;
            if items.is_empty() {
                break;
            }
            let page_len = items.len();
            for item in items {
                bodies.push(item.body);
            }
            if page_len < OPEN_PR_PAGE_LIMIT {
                break;
            }
        }
        Ok(bodies)
    }

    async fn create_issue_comment(
        &self,
        repo: &str,
        number: u64,
        body: &str,
    ) -> Result<(), GitError> {
        if !is_board_repo(repo) || number == 0 {
            return Err(GitError::InvalidConfig {
                field: "board",
                reason: "board repository must be `owner/name` and the issue number >= 1",
            });
        }
        let payload = ForgejoCreateIssueCommentBody { body };
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| GitError::MalformedResponse {
            operation: "create_issue_comment",
            reason: "failed to serialize issue comment body",
        })?;
        let resp = self
            .send_request(
                "create_issue_comment",
                "POST",
                &format!("/repos/{repo}/issues/{number}/comments"),
                Some(&body_bytes),
                MAX_GIT_JSON_RESPONSE_BYTES,
            )
            .await?;
        if !matches!(resp.status_code, 200 | 201) {
            return Err(GitError::HttpStatus {
                operation: "create_issue_comment",
                status_code: resp.status_code,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct ForgejoIssueCommentBodyOnly {
    #[serde(default)]
    body: String,
}

#[derive(Debug, Serialize)]
struct ForgejoCreateIssueCommentBody<'a> {
    body: &'a str,
}

/// RFC 7523 short-lived OIDC token provider exchanging the controller's projected Kubernetes
/// ServiceAccount JWT (`controller.serviceAccount`) for a short-lived Git access token (`SPEC.md`
/// §§7.1, 7.2, `U24`).
///
/// Serializes token refresh under a singleflight mutex, caches the short-lived access token in
/// memory only until `expires_in - 30s` (capped at 15 minutes), never writes it to disk, never
/// uses a static client secret or static PAT, and never logs the token or assertion.
pub struct OidcClientAssertionTokenProvider {
    token_endpoint: ParsedHttpUrl,
    client_id: String,
    scope: Option<String>,
    assertion_source: FileTokenProvider,
    tls_config: Option<Arc<ClientConfig>>,
    timeout: Duration,
    reject_kc_admin_scope: bool,
    cached: Mutex<Option<CachedAccessToken>>,
}

struct CachedAccessToken {
    token: Redacted<String>,
    refresh_at: Instant,
}

impl OidcClientAssertionTokenProvider {
    /// Creates an RFC 7523 client-assertion [`TokenProvider`] targeting `token_endpoint` for Git /
    /// Forgejo API calls (strictly refusing `kc-admin-api` / `realm-management` scopes).
    pub fn new(
        token_endpoint: &str,
        client_id: impl Into<String>,
        scope: Option<String>,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
        allow_loopback_http: bool,
    ) -> Result<Self, GitError> {
        Self::build(
            token_endpoint,
            client_id,
            scope,
            sa_token_path,
            ca_bundle_path,
            allow_loopback_http,
            true,
        )
    }

    /// Creates an internal RFC 7523 client-assertion [`TokenProvider`] strictly scoped to
    /// `kc-admin-api` for read-only Keycloak Admin API queries (never passed to Git/Forgejo).
    pub(crate) fn new_keycloak_admin(
        token_endpoint: &str,
        client_id: impl Into<String>,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
        allow_loopback_http: bool,
    ) -> Result<Self, GitError> {
        Self::build(
            token_endpoint,
            client_id,
            Some("kc-admin-api".to_owned()),
            sa_token_path,
            ca_bundle_path,
            allow_loopback_http,
            false,
        )
    }

    /// Overrides the per-request HTTP timeout for token exchange (clamped to `>= 100ms`).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(100));
        self
    }

    fn build(
        token_endpoint: &str,
        client_id: impl Into<String>,
        scope: Option<String>,
        sa_token_path: PathBuf,
        ca_bundle_path: Option<PathBuf>,
        allow_loopback_http: bool,
        reject_kc_admin_scope: bool,
    ) -> Result<Self, GitError> {
        let parsed =
            ParsedHttpUrl::parse(token_endpoint, "oidcTokenEndpoint", allow_loopback_http)?;
        let client_id = client_id.into();
        if client_id.trim().is_empty() || client_id.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::InvalidConfig {
                field: "identityClientId",
                reason: "must be non-empty printable UTF-8",
            });
        }
        let tls_config = if parsed.is_https {
            let ca_path = ca_bundle_path
                .unwrap_or_else(|| PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));
            Some(
                build_https_client_config_from_ca_bundle(&ca_path).map_err(|_| {
                    GitError::InvalidConfig {
                        field: "oidcCaBundlePath",
                        reason: "failed to load PEM CA trust bundle for OIDC token endpoint",
                    }
                })?,
            )
        } else {
            None
        };
        Ok(Self {
            token_endpoint: parsed,
            client_id: client_id.trim().to_owned(),
            scope,
            assertion_source: FileTokenProvider::new(sa_token_path),
            tls_config,
            timeout: DEFAULT_GIT_HTTP_TIMEOUT,
            reject_kc_admin_scope,
            cached: Mutex::new(None),
        })
    }
}

// Intentionally does NOT derive `Debug` so raw `access_token` can never be formatted.
#[derive(Deserialize)]
struct OidcTokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

impl TokenProvider for OidcClientAssertionTokenProvider {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        // Hold the mutex across refresh to coalesce concurrent callers (singleflight).
        let mut guard = self.cached.lock().await;
        if let Some(ref entry) = *guard
            && Instant::now() < entry.refresh_at
        {
            return Ok(entry.token.clone());
        }

        let assertion = self.assertion_source.fetch_bearer_token().await?;
        let mut form = format!(
            "grant_type=client_credentials&client_id={}&client_assertion_type={}&client_assertion={}",
            percent_encode_form(&self.client_id),
            percent_encode_form("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            percent_encode_form(assertion.expose()),
        );
        if let Some(ref scope) = self.scope {
            form.push_str("&scope=");
            form.push_str(&percent_encode_form(scope));
        }

        let path = if self.token_endpoint.base_path.is_empty() {
            "/"
        } else {
            self.token_endpoint.base_path.as_str()
        };
        let host = self.token_endpoint.host_header();
        let headers = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ];
        let raw_req = build_http1_request("POST", path, &host, &headers, Some(form.as_bytes()))
            .map_err(|_| GitError::TokenUnavailable {
                reason: "failed to format OIDC token exchange HTTP request",
            })?;
        let connect_addr = self.token_endpoint.connect_addr();

        let resp = if self.token_endpoint.is_https {
            let tls_cfg = self.tls_config.as_ref().ok_or(GitError::TokenUnavailable {
                reason: "OIDC TLS trust store not configured",
            })?;
            let server_name =
                ServerName::try_from(self.token_endpoint.host.clone()).map_err(|_| {
                    GitError::TokenUnavailable {
                        reason: "invalid OIDC endpoint TLS ServerName",
                    }
                })?;
            http1_roundtrip_tls(
                &connect_addr,
                Arc::clone(tls_cfg),
                server_name,
                &raw_req,
                self.timeout,
                256 * 1024,
            )
            .await
        } else {
            http1_roundtrip_plain(&connect_addr, &raw_req, self.timeout, 256 * 1024).await
        }
        .map_err(|_| GitError::TokenUnavailable {
            reason: "OIDC token exchange request failed",
        })?;

        if resp.status_code != 200 {
            return Err(GitError::TokenUnavailable {
                reason: "OIDC token endpoint rejected client assertion",
            });
        }

        let parsed: OidcTokenResponse =
            serde_json::from_slice(&resp.body).map_err(|_| GitError::TokenUnavailable {
                reason: "OIDC token endpoint returned malformed JSON",
            })?;
        let trimmed = parsed.access_token.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(GitError::TokenUnavailable {
                reason: "OIDC token endpoint returned invalid access_token",
            });
        }
        let (jwt_iat, jwt_exp) = if self.reject_kc_admin_scope {
            crate::git::adapter::validate_exchanged_git_jwt_bounds(trimmed)?
        } else {
            crate::git::adapter::validate_short_lived_jwt_bounds(trimmed)?
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| GitError::TokenUnavailable {
                reason: "system clock precedes UNIX epoch while validating exchanged Git JWT",
            })?
            .as_secs();
        if jwt_exp <= now_unix {
            return Err(GitError::TokenUnavailable {
                reason: "exchanged Git JWT is already expired (`exp <= now`)",
            });
        }

        // Cap cache lifetime strictly to short-lived tokens (<= 15 minutes per SPEC.md §7.1),
        // clamped against both the JWT's own `exp - iat` and remaining `exp - now`, with a
        // 30-second early-refresh safety margin.
        let jwt_declared_ttl = jwt_exp.saturating_sub(jwt_iat);
        let remaining_jwt_ttl = jwt_exp.saturating_sub(now_unix);
        let ttl_secs = parsed
            .expires_in
            .unwrap_or(300)
            .min(jwt_declared_ttl)
            .min(remaining_jwt_ttl)
            .min(900);
        let refresh_after = ttl_secs.saturating_sub(30);
        let redacted = Redacted::new(trimmed.to_owned());

        if refresh_after > 0 {
            *guard = Some(CachedAccessToken {
                token: redacted.clone(),
                refresh_at: Instant::now() + Duration::from_secs(refresh_after),
            });
        }

        Ok(redacted)
    }
}

#[derive(Debug, Deserialize)]
struct ForgejoPullRequestResponse {
    base: ForgejoGitRef,
    head: ForgejoHeadRef,
    merge_base: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

/// The fields of `GET /repos/{owner}/{repo}/issues/{index}` the board rule reads (U28).
#[derive(Debug, Deserialize)]
struct ForgejoIssueResponse {
    state: String,
    #[serde(default)]
    labels: Vec<ForgejoLabel>,
    /// `null` for an issue, an object for a pull request.
    #[serde(default)]
    pull_request: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ForgejoLabel {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ForgejoHeadRef {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct ForgejoPullRequestListItem {
    number: u64,
    base: ForgejoGitRefNameOnly,
}

#[derive(Debug, Deserialize)]
struct ForgejoGitRef {
    #[serde(rename = "ref")]
    git_ref: String,
    sha: String,
}

#[derive(Debug, Deserialize)]
struct ForgejoGitRefNameOnly {
    #[serde(rename = "ref")]
    git_ref: String,
}

#[derive(Debug, Deserialize)]
struct ForgejoGitTreeResponse {
    tree: Vec<ForgejoGitTreeEntry>,
    truncated: Option<bool>,
    total_count: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ForgejoGitTreeEntry {
    path: String,
    mode: Option<String>,
    #[serde(rename = "type")]
    entry_type: Option<String>,
    sha: Option<String>,
    size: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ForgejoCreateStatusBody<'a> {
    state: &'a str,
    context: &'a str,
    description: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_url: Option<&'a str>,
}

fn map_http1_err(operation: &'static str, err: Http1Error) -> GitError {
    match err {
        Http1Error::ConnectFailed => GitError::HttpTransport {
            operation,
            detail: "connection failed",
        },
        Http1Error::TlsHandshakeFailed => GitError::HttpTransport {
            operation,
            detail: "TLS handshake failed",
        },
        Http1Error::Timeout => GitError::HttpTransport {
            operation,
            detail: "request timed out",
        },
        Http1Error::Io => GitError::HttpTransport {
            operation,
            detail: "I/O error",
        },
        Http1Error::ResponseTooLarge { limit_bytes } => GitError::ResponseTooLarge {
            operation,
            limit_bytes,
        },
        Http1Error::MalformedResponse(reason) => GitError::MalformedResponse { operation, reason },
    }
}

fn percent_encode_repo_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

fn percent_encode_form(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_preserves_safe_repo_paths() {
        assert_eq!(
            percent_encode_repo_path("streams/alpha-1.yaml"),
            "streams/alpha-1.yaml"
        );
        assert_eq!(
            percent_encode_repo_path("streams/space name.yaml"),
            "streams/space%20name.yaml"
        );
        assert_eq!(
            percent_encode_form("urn:ietf:params:oauth:jwt-bearer"),
            "urn%3Aietf%3Aparams%3Aoauth%3Ajwt-bearer"
        );
    }

    #[test]
    fn forgejo_config_refuses_non_loopback_http() {
        let ctx = StatusContext::parse("ws-check").unwrap();
        assert!(
            ForgejoConfig::new_with_options(
                "http://git.example.org/api/v1",
                "https://git.example.org/org/declarations.git",
                ctx.clone(),
                None,
                true,
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(
            ForgejoConfig::new_with_options(
                "http://127.0.0.1:9000/api/v1",
                "http://127.0.0.1:9000/org/declarations.git",
                ctx,
                None,
                true,
                Duration::from_secs(5),
            )
            .is_ok()
        );
    }
}
