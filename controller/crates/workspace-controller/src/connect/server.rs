//! Bounded, strictly read-only HTTP/1.1 connect server (`SPEC.md` §§5.8, 5.10, `WS-UX-1`, `WS-UX-3a`, `WS-UX-4a`).
//!
//! Feature: WS-UX-1, WS-COST-6, WS-UX-3a, WS-UX-4a
//!
//! Binds strictly to pod loopback (`127.0.0.1:<connect.controllerPort>`, default `8082`) so only
//! the co-located `oauth2-proxy` sidecar container inside the same pod network namespace can
//! reach it. Serves:
//! - `GET` / `HEAD /`: dark-v3 HTML connect page listing ONLY Streams authorized by the caller's
//!   verified `X-Forwarded-Groups` claim (via targeted namespace `GET` per candidate Stream; zero
//!   cluster-wide Namespace `list` and zero per-Stream Secret CA reads on index load), with
//!   copy-ready connect commands, kubeconfig download links, and per-Stream Keycloak group &
//!   declaration-repo `main` rights links.
//! - `GET` / `HEAD /kubeconfig/<stream>`: downloadable zero-secret `kubectl oidc-login` kubeconfig
//!   YAML (`Content-Disposition: attachment; filename="nexus-<stream>.kubeconfig"`), re-checking
//!   group authorization fail-closed, returning `404 Not Found` for unauthorized, detached, or
//!   unknown Streams so Stream existence is never leaked, and returning `503 Service Unavailable`
//!   while the Stream's public CA Secret is not yet ready.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::{AccessMode, StreamName};

use crate::budget::BudgetStatusCache;
use crate::connect::authz::{
    extract_caller_identity, is_stream_app_authorized, is_stream_authorized,
    is_stream_terminal_authorized, match_stream_from_group_token, render_stream_group,
};
use crate::connect::html::{
    CONNECT_HTML_CSP, ConnectPageView, StreamConnectCard, render_connect_page_html,
};
use crate::connect::kubeconfig::{
    contains_forbidden_secret_marker, render_stream_kubeconfig_yaml, stream_connect_command,
    stream_entry_host, stream_kubeconfig_filename, stream_login_client_id, stream_server_url,
};
use crate::connect::links::{
    AppLaunchLink, DesktopLaunchLink, TerminalLaunchLink, build_account_console_url,
    build_app_launch_url, build_desktop_launch_url, build_identity_group_url,
    build_rights_file_link, build_sign_out_url,
};
use crate::connect::store::ConnectStreamStore;
use crate::connect::{ConnectConfig, ConnectError};
use crate::git::webhook::{ParsedHttpHead, ReadRequestError, read_bounded_http_request_head};

/// Maximum permitted HTTP header section size on connect requests (`32 KiB`).
const MAX_CONNECT_HEADER_BYTES: usize = 32 * 1024;

/// Bounded per-connection socket read/write timeout.
const CONNECT_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded per-request handler timeout (targeted Kubernetes lookups + render).
const CONNECT_HANDLER_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum wait for a concurrency permit before shedding load with `503`.
const CONNECT_PERMIT_WAIT: Duration = Duration::from_millis(250);

/// Maximum concurrent connect page requests served simultaneously.
const MAX_CONCURRENT_CONNECT_REQUESTS: usize = 64;

/// Maximum concurrent targeted namespace `GET` lookups per index page load.
const MAX_CONCURRENT_STREAM_LOOKUPS: usize = 8;

/// Running read-only connect HTTP listener handle.
pub struct ConnectServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl ConnectServer {
    /// Binds loopback `config.listen_addr()` and spawns the read-only connect HTTP accept loop.
    pub async fn start<S>(
        config: ConnectConfig,
        store: Arc<S>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, ConnectError>
    where
        S: ConnectStreamStore + 'static,
    {
        Self::start_with_budget_cache(config, store, BudgetStatusCache::new(), shutdown_rx).await
    }

    /// Binds loopback `config.listen_addr()` with a shared read-only [`BudgetStatusCache`]
    /// displaying per-Stream epic budget status on the connect page (`SPEC.md` §§5.8, 9.8, `W65`).
    pub async fn start_with_budget_cache<S>(
        config: ConnectConfig,
        store: Arc<S>,
        budget_cache: BudgetStatusCache,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, ConnectError>
    where
        S: ConnectStreamStore + 'static,
    {
        if !config.listen_addr().ip().is_loopback() {
            return Err(ConnectError::InvalidConfig {
                field: "connectListenAddr",
                reason: "must bind a loopback address (127.0.0.1 or [::1]) so only the co-located oauth2-proxy sidecar can reach the connect listener",
            });
        }

        let listener = TcpListener::bind(config.listen_addr())
            .await
            .map_err(|_| ConnectError::BindFailed)?;
        let local_addr = listener
            .local_addr()
            .map_err(|_| ConnectError::BindFailed)?;
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECT_REQUESTS));
        let shared_cfg = Arc::new(config);

        tracing::info!(
            event = "connect_server_listening",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            listen_addr = %local_addr,
            connect_hostname = %shared_cfg.connect_hostname(),
        );

        let task = tokio::spawn(async move {
            let mut active = tokio::task::JoinSet::new();
            loop {
                while active.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let permit_sem = Arc::clone(&sem);
                                let cfg = Arc::clone(&shared_cfg);
                                let st = Arc::clone(&store);
                                let bc = budget_cache.clone();
                                active.spawn(async move {
                                    handle_connect_connection(stream, &cfg, st.as_ref(), &bc, permit_sem)
                                        .await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
            while active.join_next().await.is_some() {}
            tracing::info!(
                event = "connect_server_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
        });

        Ok(Self { local_addr, task })
    }

    /// Returns the actual bound socket address (useful when binding `127.0.0.1:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Awaits clean drain of the accept loop and active requests within `timeout`.
    pub async fn join(self, timeout: Duration) {
        let mut handle = self.task;
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    content_disposition: Option<String>,
    body: Vec<u8>,
    head_only: bool,
}

impl HttpResponse {
    fn plain(status: u16, reason: &'static str, msg: &str, head_only: bool) -> Self {
        Self {
            status,
            reason,
            content_type: "text/plain; charset=utf-8",
            content_disposition: None,
            body: msg.as_bytes().to_vec(),
            head_only,
        }
    }

    fn html(body: String, head_only: bool) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            content_disposition: None,
            body: body.into_bytes(),
            head_only,
        }
    }

    fn kubeconfig(filename: &str, yaml: String, head_only: bool) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "application/yaml; charset=utf-8",
            content_disposition: Some(format!("attachment; filename=\"{filename}\"")),
            body: yaml.into_bytes(),
            head_only,
        }
    }
}

async fn handle_connect_connection<S: ConnectStreamStore>(
    mut stream: TcpStream,
    config: &ConnectConfig,
    store: &S,
    budget_cache: &BudgetStatusCache,
    sem: Arc<Semaphore>,
) {
    let permit = match tokio::time::timeout(CONNECT_PERMIT_WAIT, sem.acquire_owned()).await {
        Ok(Ok(p)) => p,
        _ => {
            write_http_response(
                &mut stream,
                &HttpResponse::plain(503, "Service Unavailable", "overloaded\n", false),
            )
            .await;
            return;
        }
    };
    let _permit = permit;

    let req = match tokio::time::timeout(
        CONNECT_IO_TIMEOUT,
        read_bounded_http_request_head(&mut stream, MAX_CONNECT_HEADER_BYTES),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(ReadRequestError::HeaderTooLarge)) => {
            write_http_response(
                &mut stream,
                &HttpResponse::plain(
                    431,
                    "Request Header Fields Too Large",
                    "request headers too large\n",
                    false,
                ),
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::BadRequest(_) | ReadRequestError::PayloadTooLarge)) => {
            write_http_response(
                &mut stream,
                &HttpResponse::plain(400, "Bad Request", "bad request\n", false),
            )
            .await;
            return;
        }
        Ok(Err(ReadRequestError::Io)) | Err(_) => return,
    };

    // Reject request smuggling or body-bearing GET/HEAD requests on this strictly read-only endpoint.
    if req.is_chunked
        || ((req.method == "GET" || req.method == "HEAD")
            && req.content_length.is_some_and(|len| len > 0))
    {
        write_http_response(
            &mut stream,
            &HttpResponse::plain(400, "Bad Request", "bad request\n", false),
        )
        .await;
        return;
    }

    let response = match tokio::time::timeout(
        CONNECT_HANDLER_TIMEOUT,
        route_connect_request(config, store, budget_cache, &req),
    )
    .await
    {
        Ok(resp) => resp,
        Err(_) => HttpResponse::plain(
            504,
            "Gateway Timeout",
            "connect request timed out\n",
            req.method == "HEAD",
        ),
    };

    write_http_response(&mut stream, &response).await;
}

async fn route_connect_request<S: ConnectStreamStore>(
    config: &ConnectConfig,
    store: &S,
    budget_cache: &BudgetStatusCache,
    req: &ParsedHttpHead,
) -> HttpResponse {
    let head_only = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => {
            return HttpResponse::plain(
                405,
                "Method Not Allowed",
                "only GET and HEAD are allowed on this read-only connect endpoint\n",
                false,
            );
        }
    };

    // Fail closed on missing/duplicate/malformed forwarded identity headers on EVERY route.
    let caller = match extract_caller_identity(
        &req.headers,
        config.group_scheme(),
        config.factory_name().as_str(),
    ) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                event = "connect_request_rejected",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
                http_status = err.http_status(),
            );
            return match err.http_status() {
                401 => HttpResponse::plain(
                    401,
                    "Unauthorized",
                    "authentication required via oauth2-proxy\n",
                    head_only,
                ),
                _ => HttpResponse::plain(
                    400,
                    "Bad Request",
                    "malformed forwarded identity headers\n",
                    head_only,
                ),
            };
        }
    };

    if req.path == "/" {
        return handle_index(config, store, budget_cache, &caller, head_only).await;
    }

    if let Some(raw_stream) = req.path.strip_prefix("/kubeconfig/") {
        return handle_kubeconfig_download(config, store, &caller, raw_stream, head_only).await;
    }

    HttpResponse::plain(404, "Not Found", "not found\n", head_only)
}

async fn handle_index<S: ConnectStreamStore>(
    config: &ConnectConfig,
    store: &S,
    budget_cache: &BudgetStatusCache,
    caller: &crate::connect::authz::CallerIdentity,
    head_only: bool,
) -> HttpResponse {
    // Query ONLY the candidate `stream-<name>` namespaces named by the caller's verified groups
    // (zero cluster-wide Namespace list, zero per-Stream Secret CA reads on index load).
    let candidate_streams: Vec<StreamName> = caller.candidate_streams.iter().cloned().collect();
    let mut authorized_streams = Vec::with_capacity(candidate_streams.len());

    for chunk in candidate_streams.chunks(MAX_CONCURRENT_STREAM_LOOKUPS) {
        let fetched = join_all(chunk.iter().map(|stream| store.get_stream(stream))).await;
        for result in fetched {
            match result {
                Ok(Some(rec)) => {
                    let has_kubectl = is_stream_authorized(
                        config.group_scheme(),
                        config.factory_name().as_str(),
                        caller,
                        &rec.name,
                        rec.lifecycle,
                        rec.access,
                    );
                    let has_apps = config.app_domain().is_some()
                        && !rec.applications.is_empty()
                        && is_stream_app_authorized(
                            config.group_scheme(),
                            config.factory_name().as_str(),
                            caller,
                            &rec.name,
                            rec.lifecycle,
                            &rec.application_roles,
                        );
                    let has_terminal = config.app_domain().is_some()
                        && rec.terminal.as_ref().is_some_and(|term| {
                            is_stream_terminal_authorized(
                                config.group_scheme(),
                                config.factory_name().as_str(),
                                caller,
                                &rec.name,
                                rec.lifecycle,
                                &term.roles,
                            )
                        });
                    if has_kubectl || has_apps || has_terminal {
                        authorized_streams.push((rec, has_kubectl, has_apps, has_terminal));
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(
                        event = "connect_get_stream_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        detail = %err,
                    );
                    return HttpResponse::plain(
                        503,
                        "Service Unavailable",
                        "stream inventory temporarily unavailable\n",
                        head_only,
                    );
                }
            }
        }
    }

    let authorized_names: std::collections::BTreeSet<StreamName> = authorized_streams
        .iter()
        .map(|(rec, _, _, _)| rec.name.clone())
        .collect();
    let caller_groups: Vec<String> = caller
        .groups
        .iter()
        .filter(|token| {
            match_stream_from_group_token(
                config.group_scheme(),
                config.factory_name().as_str(),
                token,
            )
            .is_some_and(|stream| authorized_names.contains(&stream))
        })
        .cloned()
        .collect();

    let mut cards = Vec::with_capacity(authorized_streams.len());
    for (rec, has_kubectl, has_apps, has_terminal) in authorized_streams {
        let access_group = render_stream_group(
            config.group_scheme(),
            config.factory_name().as_str(),
            &rec.name,
            rec.access.as_str(),
        );
        let identity_group_url = if has_kubectl {
            build_identity_group_url(
                config.identity_issuer(),
                config.identity_group_url_template(),
                config.factory_name().as_str(),
                &rec.name,
                rec.access,
                &access_group,
            )
        } else {
            None
        };
        let rights_file_link = if has_kubectl {
            build_rights_file_link(
                config.git_declaration_repo(),
                config.git_provider(),
                &rec.name,
                rec.uses_kernel,
                config.rights_file(),
            )
        } else {
            None
        };
        let app_host = if (has_apps || has_terminal)
            && let Some(app_domain) = config.app_domain()
        {
            Some(format!("{}.{app_domain}", rec.name.as_str()))
        } else {
            None
        };
        let applications = if has_apps && let Some(app_domain) = config.app_domain() {
            rec.applications
                .iter()
                .filter_map(|app| {
                    let url = build_app_launch_url(
                        &rec.name,
                        app_domain,
                        config.entry_port(),
                        &app.path,
                    )?;
                    Some(AppLaunchLink {
                        service: app.service.clone(),
                        path: app.path.clone(),
                        url,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let terminal = if has_terminal
            && let Some(app_domain) = config.app_domain()
            && let Some(ref term) = rec.terminal
        {
            build_app_launch_url(&rec.name, app_domain, config.entry_port(), &term.path).map(
                |url| TerminalLaunchLink {
                    service: term.service.clone(),
                    path: term.path.clone(),
                    url,
                    allow_native_attach: term.allow_native_attach,
                    cockpit_split_pane: term.cockpit_split_pane,
                },
            )
        } else {
            None
        };
        let desktop = if has_terminal
            && let Some(app_domain) = config.app_domain()
            && let Some(ref term) = rec.terminal
            && let Some(ref desk) = term.desktop
            && desk.enabled
            && !workspace_model::declarations::is_desktop_path_overlapping_terminal(
                &term.path, &desk.path,
            ) {
            build_desktop_launch_url(&rec.name, app_domain, config.entry_port(), &desk.path).map(
                |url| DesktopLaunchLink {
                    service: term.service.clone(),
                    path: desk.path.clone(),
                    url,
                    codex_mode: desk.codex_mode,
                    storage_mode: desk.storage_mode,
                    routing_judge: desk.routing_judge,
                    work_volume_mode: desk.work_volume_mode,
                    work_volume_size: desk.work_volume_size.clone(),
                },
            )
        } else {
            None
        };
        cards.push(StreamConnectCard {
            name: rec.name.as_str().to_owned(),
            lifecycle: rec.lifecycle,
            access: rec.access,
            runtime: rec.runtime,
            has_kubectl_access: has_kubectl,
            uses_kernel: rec.uses_kernel,
            entry_host: stream_entry_host(&rec.name, config.entry_domain()),
            app_host,
            server_url: stream_server_url(&rec.name, config.entry_domain(), config.entry_port()),
            login_client_id: stream_login_client_id(&rec.name),
            access_group,
            connect_command: stream_connect_command(&rec.name),
            kubeconfig_filename: stream_kubeconfig_filename(&rec.name),
            kubeconfig_path: format!("/kubeconfig/{}", rec.name.as_str()),
            identity_group_url,
            rights_file_link,
            applications,
            terminal,
            desktop,
            budget: budget_cache.get(&rec.name),
        });
    }

    let components = if caller_groups.is_empty() {
        Vec::new()
    } else {
        config.components().to_vec()
    };

    let view = ConnectPageView {
        installation_name: config.installation_name().as_str().to_owned(),
        factory_name: config.factory_name().as_str().to_owned(),
        connect_hostname: config.connect_hostname().to_owned(),
        identity_issuer: config.identity_issuer().to_owned(),
        caller_display_name: caller.display_name.clone(),
        caller_user: caller.user.clone(),
        caller_groups,
        account_console_url: build_account_console_url(config.identity_issuer()),
        sign_out_url: build_sign_out_url(
            config.identity_issuer(),
            config.connect_client_id(),
            config.connect_hostname(),
            config.entry_port(),
        ),
        has_custom_identity_ca: config.identity_ca_b64().is_some(),
        streams: cards,
        components,
    };
    let html = render_connect_page_html(&view);
    if contains_forbidden_secret_marker(&html) {
        tracing::error!(
            event = "connect_html_secret_guard_tripped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
        return HttpResponse::plain(
            500,
            "Internal Server Error",
            "connect page refused by output safety guard\n",
            head_only,
        );
    }
    HttpResponse::html(html, head_only)
}

async fn handle_kubeconfig_download<S: ConnectStreamStore>(
    config: &ConnectConfig,
    store: &S,
    caller: &crate::connect::authz::CallerIdentity,
    raw_stream: &str,
    head_only: bool,
) -> HttpResponse {
    // Reject slashes, path traversal, uppercase, or malformed names fail-closed with 404.
    let Ok(stream_name) = StreamName::parse(raw_stream) else {
        return HttpResponse::plain(404, "Not Found", "not found\n", head_only);
    };

    // Pre-check caller group eligibility BEFORE querying Kubernetes (MEDIUM-3): prevents
    // unprivileged callers from driving arbitrary apiserver GET traffic or probing existence.
    let admin_group = render_stream_group(
        config.group_scheme(),
        config.factory_name().as_str(),
        &stream_name,
        AccessMode::Admin.as_str(),
    );
    let gitops_group = render_stream_group(
        config.group_scheme(),
        config.factory_name().as_str(),
        &stream_name,
        AccessMode::Gitops.as_str(),
    );
    if !caller.groups.contains(&admin_group) && !caller.groups.contains(&gitops_group) {
        return HttpResponse::plain(404, "Not Found", "not found\n", head_only);
    }

    let record = match store.get_stream(&stream_name).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return HttpResponse::plain(404, "Not Found", "not found\n", head_only),
        Err(err) => {
            tracing::error!(
                event = "connect_get_stream_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream_name,
                error_code = err.code(),
                detail = %err,
            );
            return HttpResponse::plain(
                503,
                "Service Unavailable",
                "stream lookup temporarily unavailable\n",
                head_only,
            );
        }
    };

    // Fail-closed authorization re-check; returns generic 404 to prevent Stream existence leakage.
    if !is_stream_authorized(
        config.group_scheme(),
        config.factory_name().as_str(),
        caller,
        &record.name,
        record.lifecycle,
        record.access,
    ) {
        return HttpResponse::plain(404, "Not Found", "not found\n", head_only);
    }

    let virtual_ca_b64 = match store.get_stream_public_ca_b64(&record.name).await {
        Ok(Some(ca)) => ca,
        Ok(None) => {
            return HttpResponse::plain(
                503,
                "Service Unavailable",
                "stream public CA is not yet available\n",
                head_only,
            );
        }
        Err(err) => {
            tracing::error!(
                event = "connect_stream_ca_read_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %record.name,
                error_code = err.code(),
                detail = %err,
            );
            return HttpResponse::plain(
                503,
                "Service Unavailable",
                "stream public CA unavailable\n",
                head_only,
            );
        }
    };

    let yaml = match render_stream_kubeconfig_yaml(
        &record.name,
        config.entry_domain(),
        config.entry_port(),
        config.identity_issuer(),
        &virtual_ca_b64,
        config.identity_ca_b64(),
    ) {
        Ok(y) => y,
        Err(err) => {
            tracing::error!(
                event = "connect_kubeconfig_render_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %record.name,
                error_code = err.code(),
                detail = %err,
            );
            return HttpResponse::plain(
                500,
                "Internal Server Error",
                "unable to render stream kubeconfig\n",
                head_only,
            );
        }
    };

    let filename = stream_kubeconfig_filename(&record.name);
    HttpResponse::kubeconfig(&filename, yaml, head_only)
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        CONNECT_HTML_CSP,
    );
    if resp.status == 405 {
        head.push_str("Allow: GET, HEAD\r\n");
    }
    if let Some(ref disp) = resp.content_disposition {
        head.push_str("Content-Disposition: ");
        head.push_str(disp);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");

    let _ = tokio::time::timeout(CONNECT_IO_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        if !resp.head_only {
            stream.write_all(&resp.body).await?;
        }
        stream.shutdown().await
    })
    .await;
}
