//! End-to-end integration tests for active Forgejo leaver push-reconciler (`SPEC.md` §7.2,
//! `D-05`, `#217`).
//!
//! Feature: WS8a

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests panic on setup failure"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use workspace_controller::gate::{FailClosedPreGateHook, PrGatePipeline};
use workspace_controller::git::{
    DeclarationAuthorityAccessSource, DeclarationTreeSnapshot, ENV_REVOCATION_AUTH_SOURCE_ID,
    ENV_REVOCATION_CONFIRMATION_DELAY_MS, ENV_REVOCATION_DECLARATION_BRANCH,
    ENV_REVOCATION_ENABLED, ENV_REVOCATION_INTERVAL_SECS, ENV_REVOCATION_KEYCLOAK_GROUP_PATH,
    ENV_REVOCATION_MANAGED_TEAMS, ENV_REVOCATION_OIDC_SCOPE, ENV_REVOCATION_ORG,
    ENV_REVOCATION_SOURCE, ENV_REVOCATION_TOKEN_FILE, ForgejoAdminHttpClient, ForgejoConfig,
    ForgejoGitAdapter, ForgejoRevocationAuthConfig, ForgejoRevocationConfig,
    ForgejoRevocationError, ForgejoRevocationReconciler, ForgejoRevocationRuntimeConfig,
    ForgejoRevocationSourceConfig, ForgejoRevocationTriggerHub, GitAdapter, GitError, GitSha,
    KeycloakGroupAccessSource, PreparedForgejoRevocationRuntime, PullRequestMetadata,
    StatusContext, TokenProvider, WebhookHandler, WebhookTrigger, pseudonymize_subject,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::serve::ServeSubsystemsConfig;
use workspace_model::config::{ControllerConfig, LogLevel};
use workspace_model::error::Redacted;
use workspace_model::validate::ValidationOptions;

const EXPECTED_FORGEJO_TOKEN: &str = "revocation-admin-test-bearer-secret-9911";
const EXPECTED_KC_ADMIN_TOKEN: &str = "kc-admin-test-bearer-secret-4422";
const ACTING_BOT_USERNAME: &str = "workspace-revoker-bot";
const OIDC_AUTH_SOURCE_ID: u64 = 2;

#[derive(Clone)]
struct StaticBearerProvider(String);

impl TokenProvider for StaticBearerProvider {
    async fn fetch_bearer_token(&self) -> Result<Redacted<String>, GitError> {
        Ok(Redacted::new(self.0.clone()))
    }
}

#[derive(Clone)]
struct MockForgejoUser {
    login: String,
    email: String,
    source_id: u64,
    login_name: String,
    is_admin: bool,
    active: bool,
    prohibit_login: bool,
    /// `(id, secret_sha1)`
    pats: Vec<(u64, String)>,
    /// `(id, public_key)`
    ssh_keys: Vec<(u64, String)>,
}

#[derive(Default)]
struct MockForgejoState {
    expected_token: String,
    acting_user: String,
    /// `org -> Vec<(team_id, team_name)>`
    teams: BTreeMap<String, Vec<(u64, String)>>,
    /// `team_id -> BTreeSet<username>`
    team_members: BTreeMap<u64, BTreeSet<String>>,
    /// `username -> MockForgejoUser`
    users: BTreeMap<String, MockForgejoUser>,
    /// `(branch, path) -> raw file content` (for `declaration-authority` mode)
    branch_files: BTreeMap<(String, String), String>,
    /// Optional page size cap for pagination testing.
    forced_page_cap: Option<usize>,
    /// Remaining transient 503 failures to inject on `DELETE /admin/users/{u}/tokens/{id}`.
    fail_next_pat_delete_503: BTreeMap<(String, u64), usize>,
    /// Ordered destructive API mutations recorded for safety-order assertions.
    mutation_log: Vec<String>,
    /// Count of requests hitting the Basic-auth-only `/users/{u}/tokens` route (must stay 0).
    basic_only_token_route_hits: usize,
    /// Count of `DELETE /teams/{id}/members/{u}` calls targeting non-members (must stay 0).
    non_member_team_delete_hits: usize,
    /// Count of `GET /user` calls (deterministic leader startup pass readiness marker).
    get_authenticated_user_calls: usize,
}

impl MockForgejoState {
    fn new() -> Self {
        Self {
            expected_token: EXPECTED_FORGEJO_TOKEN.to_owned(),
            acting_user: ACTING_BOT_USERNAME.to_owned(),
            ..Self::default()
        }
    }

    fn add_oidc_user(&mut self, login: &str, pats: Vec<(u64, &str)>, ssh_keys: Vec<(u64, &str)>) {
        self.add_oidc_user_with_sub(login, &format!("oidc-sub-{login}"), pats, ssh_keys);
    }

    fn add_oidc_user_with_sub(
        &mut self,
        login: &str,
        sub: &str,
        pats: Vec<(u64, &str)>,
        ssh_keys: Vec<(u64, &str)>,
    ) {
        self.users.insert(
            login.to_owned(),
            MockForgejoUser {
                login: login.to_owned(),
                email: format!("{login}@example.invalid"),
                source_id: OIDC_AUTH_SOURCE_ID,
                login_name: sub.to_owned(),
                is_admin: false,
                active: true,
                prohibit_login: false,
                pats: pats
                    .into_iter()
                    .map(|(id, sha1)| (id, sha1.to_owned()))
                    .collect(),
                ssh_keys: ssh_keys
                    .into_iter()
                    .map(|(id, k)| (id, k.to_owned()))
                    .collect(),
            },
        );
    }
}

#[derive(Clone)]
struct MockKeycloakMember {
    id: String,
    username: String,
    enabled: bool,
}

impl MockKeycloakMember {
    fn active(username: &str) -> Self {
        Self {
            id: format!("oidc-sub-{username}"),
            username: username.to_owned(),
            enabled: true,
        }
    }

    fn disabled(username: &str) -> Self {
        Self {
            id: format!("oidc-sub-{username}"),
            username: username.to_owned(),
            enabled: false,
        }
    }

    fn with_sub(id: &str, username: &str, enabled: bool) -> Self {
        Self {
            id: id.to_owned(),
            username: username.to_owned(),
            enabled,
        }
    }
}

struct MockKeycloakState {
    groups: BTreeMap<String, String>,
    /// `group_id -> Vec<MockKeycloakMember>`
    members: BTreeMap<String, Vec<MockKeycloakMember>>,
    fail_with_503: bool,
    forced_page_cap: Option<usize>,
}

impl MockKeycloakState {
    fn new(group_path: &str, group_id: &str) -> Self {
        let mut groups = BTreeMap::new();
        groups.insert(group_path.to_owned(), group_id.to_owned());
        Self {
            groups,
            members: BTreeMap::new(),
            fail_with_503: false,
            forced_page_cap: None,
        }
    }
}

async fn spawn_mock_forgejo(state: Arc<Mutex<MockForgejoState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock forgejo");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_forgejo_conn(stream, st).await;
            });
        }
    });
    format!("http://{addr}/api/v1")
}

async fn spawn_mock_keycloak(state: Arc<Mutex<MockKeycloakState>>) -> (String, String) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock keycloak");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_keycloak_conn(stream, st).await;
            });
        }
    });
    (
        format!("http://{addr}/admin/realms/main"),
        format!("http://{addr}/realms/main/protocol/openid-connect/token"),
    )
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> io::Result<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[(header_end + 4)..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((method, target, headers, body))
}

async fn write_http_response(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        401 => "Unauthorized",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await
}

fn parse_query(target: &str) -> (&str, BTreeMap<String, String>) {
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    (path, map)
}

fn paginate<T: Clone>(items: &[T], page: usize, limit: usize, forced_cap: Option<usize>) -> Vec<T> {
    let eff_limit = forced_cap.map_or(limit, |cap| cap.min(limit));
    let start = page.saturating_sub(1).saturating_mul(eff_limit);
    if start >= items.len() {
        return Vec::new();
    }
    let end = (start + eff_limit).min(items.len());
    items[start..end].to_vec()
}

fn serialize_forgejo_user(u: &MockForgejoUser) -> Value {
    json!({
        "login": u.login,
        "email": u.email,
        "source_id": u.source_id,
        "login_name": u.login_name,
        "is_admin": u.is_admin,
        "active": u.active,
        "prohibit_login": u.prohibit_login,
    })
}

async fn handle_forgejo_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockForgejoState>>,
) -> io::Result<()> {
    let (method, target, headers, body) = read_http_request(&mut stream).await?;
    let (path, query) = parse_query(&target);
    let auth = headers.get("authorization").cloned().unwrap_or_default();

    let (status, resp_body) = {
        let mut st = state.lock().expect("lock forgejo");
        if auth != format!("Bearer {}", st.expected_token) {
            (401, r#"{"message":"unauthorized"}"#.to_owned())
        } else {
            let rel = path.strip_prefix("/api/v1").unwrap_or(path);
            let segs: Vec<&str> = rel.trim_start_matches('/').split('/').collect();
            let page: usize = query.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
            let limit: usize = query
                .get("limit")
                .and_then(|v| v.parse().ok())
                .unwrap_or(50);

            match (method.as_str(), segs.as_slice()) {
                // GET /user -> acting bot username
                ("GET", ["user"]) => {
                    st.get_authenticated_user_calls += 1;
                    (200, json!({"login": st.acting_user}).to_string())
                }

                // GET /admin/users -> paginated Forgejo user universe
                ("GET", ["admin", "users"]) => {
                    let all: Vec<Value> = st.users.values().map(serialize_forgejo_user).collect();
                    let sliced = paginate(&all, page, limit, st.forced_page_cap);
                    (200, Value::Array(sliced).to_string())
                }

                // Forgejo v17.0.1 rejects Bearer auth on /users/{u}/tokens[/{id}] (Basic-only!)
                (_, ["users", _, "tokens"]) | (_, ["users", _, "tokens", _]) => {
                    st.basic_only_token_route_hits += 1;
                    (
                        401,
                        r#"{"message":"basic auth required on /users/{u}/tokens"}"#.to_owned(),
                    )
                }

                // GET /orgs/{org}/teams
                ("GET", ["orgs", org, "teams"]) => {
                    let all: Vec<Value> = st
                        .teams
                        .get(*org)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(id, name)| json!({"id": id, "name": name}))
                        .collect();
                    let sliced = paginate(&all, page, limit, st.forced_page_cap);
                    (200, Value::Array(sliced).to_string())
                }

                // GET /teams/{id}/members
                ("GET", ["teams", id_str, "members"]) => {
                    let id: u64 = id_str.parse().unwrap_or(0);
                    let all: Vec<Value> = st
                        .team_members
                        .get(&id)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .enumerate()
                        .map(|(i, login)| json!({"id": (i + 1) as u64, "login": login}))
                        .collect();
                    let sliced = paginate(&all, page, limit, st.forced_page_cap);
                    (200, Value::Array(sliced).to_string())
                }

                // DELETE /teams/{id}/members/{u} -> Forgejo v17.0.1 returns 204 even for non-members!
                ("DELETE", ["teams", id_str, "members", user]) => {
                    let id: u64 = id_str.parse().unwrap_or(0);
                    let was_member = st
                        .team_members
                        .get_mut(&id)
                        .is_some_and(|set| set.remove(*user));
                    if !was_member {
                        st.non_member_team_delete_hits += 1;
                    }
                    st.mutation_log.push(format!("remove_team:{id}:{user}"));
                    (204, String::new())
                }

                // GET /users/{u}
                ("GET", ["users", user]) => match st.users.get(*user) {
                    Some(u) => (200, serialize_forgejo_user(u).to_string()),
                    None => (404, r#"{"message":"not found"}"#.to_owned()),
                },

                // PATCH /admin/users/{u} -> Forgejo v17.0.1: source_id & login_name optional,
                // must not be sent asymmetrically, and omitting both preserves existing auth source.
                ("PATCH", ["admin", "users", user]) => {
                    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let has_source_id = parsed.get("source_id").is_some();
                    let has_login_name = parsed.get("login_name").is_some();
                    if has_source_id != has_login_name {
                        (
                            422,
                            r#"{"message":"source_id and login_name must be sent together"}"#
                                .to_owned(),
                        )
                    } else if parsed.get("email").is_some() {
                        (422, r#"{"message":"email must not be echoed"}"#.to_owned())
                    } else if let Some(u) = st.users.get_mut(*user) {
                        if let Some(a) = parsed.get("active").and_then(Value::as_bool) {
                            u.active = a;
                        }
                        if let Some(p) = parsed.get("prohibit_login").and_then(Value::as_bool) {
                            u.prohibit_login = p;
                        }
                        let resp_json = json!({"login": u.login, "active": u.active}).to_string();
                        st.mutation_log.push(format!("suspend:{user}"));
                        (200, resp_json)
                    } else {
                        (404, r#"{"message":"not found"}"#.to_owned())
                    }
                }

                // GET /admin/users/{u}/tokens (Bearer-compatible admin route in Forgejo v17.0.1!)
                ("GET", ["admin", "users", user, "tokens"]) => match st.users.get(*user) {
                    Some(u) => {
                        let all: Vec<Value> = u
                            .pats
                            .iter()
                            .map(|(id, sha1)| json!({"id": id, "name": "pat", "sha1": sha1}))
                            .collect();
                        let sliced = paginate(&all, page, limit, st.forced_page_cap);
                        (200, Value::Array(sliced).to_string())
                    }
                    None => (404, r#"{"message":"not found"}"#.to_owned()),
                },

                // DELETE /admin/users/{u}/tokens/{id}
                ("DELETE", ["admin", "users", user, "tokens", id_str]) => {
                    let id: u64 = id_str.parse().unwrap_or(0);
                    let key = ((*user).to_owned(), id);
                    if let Some(rem) = st.fail_next_pat_delete_503.get_mut(&key)
                        && *rem > 0
                    {
                        *rem -= 1;
                        (503, r#"{"message":"transient error"}"#.to_owned())
                    } else if let Some(u) = st.users.get_mut(*user) {
                        let before = u.pats.len();
                        u.pats.retain(|(pid, _)| *pid != id);
                        if u.pats.len() < before {
                            st.mutation_log.push(format!("delete_pat:{user}:{id}"));
                            (204, String::new())
                        } else {
                            (404, r#"{"message":"not found"}"#.to_owned())
                        }
                    } else {
                        (404, r#"{"message":"not found"}"#.to_owned())
                    }
                }

                // GET /users/{u}/keys
                ("GET", ["users", user, "keys"]) => match st.users.get(*user) {
                    Some(u) => {
                        let all: Vec<Value> = u
                            .ssh_keys
                            .iter()
                            .map(|(id, pubkey)| json!({"id": id, "key": pubkey}))
                            .collect();
                        let sliced = paginate(&all, page, limit, st.forced_page_cap);
                        (200, Value::Array(sliced).to_string())
                    }
                    None => (404, r#"{"message":"not found"}"#.to_owned()),
                },

                // DELETE /admin/users/{u}/keys/{id}
                ("DELETE", ["admin", "users", user, "keys", id_str]) => {
                    let id: u64 = id_str.parse().unwrap_or(0);
                    if let Some(u) = st.users.get_mut(*user) {
                        let before = u.ssh_keys.len();
                        u.ssh_keys.retain(|(kid, _)| *kid != id);
                        if u.ssh_keys.len() < before {
                            st.mutation_log.push(format!("delete_ssh:{user}:{id}"));
                            (204, String::new())
                        } else {
                            (404, r#"{"message":"not found"}"#.to_owned())
                        }
                    } else {
                        (404, r#"{"message":"not found"}"#.to_owned())
                    }
                }

                // GET /repos/{owner}/{repo}/raw/{path...}?ref={branch} (for declaration-authority)
                ("GET", ["repos", _owner, _repo, "raw", rest @ ..]) => {
                    let branch = query
                        .get("ref")
                        .cloned()
                        .unwrap_or_else(|| "main".to_owned());
                    let repo_path = rest.join("/");
                    match st.branch_files.get(&(branch, repo_path)) {
                        Some(raw) => (200, raw.clone()),
                        None => (404, r#"{"message":"not found"}"#.to_owned()),
                    }
                }

                _ => (404, r#"{"message":"unhandled mock route"}"#.to_owned()),
            }
        }
    };

    write_http_response(&mut stream, status, &resp_body).await
}

fn make_short_lived_jwt(scope: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let header = encode_b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = encode_b64url(
        json!({
            "iss": "https://id.example.invalid/realms/main",
            "sub": "workspace-controller",
            "iat": now.saturating_sub(5),
            "exp": now + 300,
            "scope": scope,
        })
        .to_string()
        .as_bytes(),
    );
    let sig = encode_b64url(b"mock-signature-bytes");
    format!("{header}.{payload}.{sig}")
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3f) as usize])
        } else {
            '='
        });
    }
    out
}

fn encode_b64url(input: &[u8]) -> String {
    encode_b64(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

async fn handle_keycloak_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockKeycloakState>>,
) -> io::Result<()> {
    let (method, target, headers, body) = read_http_request(&mut stream).await?;
    let (path, query) = parse_query(&target);

    if method == "POST" && path == "/realms/main/protocol/openid-connect/token" {
        let form = String::from_utf8_lossy(&body);
        if !form.contains("scope=kc-admin-api") {
            return write_http_response(&mut stream, 400, r#"{"error":"invalid_scope"}"#).await;
        }
        let jwt = make_short_lived_jwt("kc-admin-api");
        let resp = json!({
            "access_token": jwt,
            "token_type": "Bearer",
            "expires_in": 300,
        })
        .to_string();
        return write_http_response(&mut stream, 200, &resp).await;
    }

    let auth = headers.get("authorization").cloned().unwrap_or_default();
    if !auth.starts_with("Bearer ") {
        return write_http_response(&mut stream, 401, r#"{"error":"unauthorized"}"#).await;
    }

    let (status, resp_body) = {
        let st = state.lock().expect("lock keycloak");
        if st.fail_with_503 {
            (503, r#"{"error":"service_unavailable"}"#.to_owned())
        } else {
            let rel = path.strip_prefix("/admin/realms/main").unwrap_or(path);
            if let Some(group_sub) = rel.strip_prefix("/group-by-path/") {
                let wanted = format!("/{group_sub}");
                match st.groups.get(&wanted) {
                    Some(id) => (200, json!({"id": id, "path": wanted}).to_string()),
                    None => (404, r#"{"error":"not_found"}"#.to_owned()),
                }
            } else if let Some(rest) = rel.strip_prefix("/groups/")
                && let Some(gid) = rest.strip_suffix("/members")
            {
                let first: usize = query.get("first").and_then(|v| v.parse().ok()).unwrap_or(0);
                let max: usize = query.get("max").and_then(|v| v.parse().ok()).unwrap_or(100);
                let eff_max = st.forced_page_cap.map_or(max, |cap| cap.min(max));
                let all = st.members.get(gid).cloned().unwrap_or_default();
                let slice = if first >= all.len() {
                    Vec::new()
                } else {
                    all[first..(first + eff_max).min(all.len())].to_vec()
                };
                let arr: Vec<Value> = slice
                    .into_iter()
                    .map(|m| json!({"id": m.id, "username": m.username, "enabled": m.enabled}))
                    .collect();
                (200, Value::Array(arr).to_string())
            } else {
                (404, r#"{"error":"not_found"}"#.to_owned())
            }
        }
    };

    write_http_response(&mut stream, status, &resp_body).await
}

fn write_temp_file(prefix: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ws-revocation-test-{prefix}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("token");
    std::fs::write(&path, contents).expect("write");
    path
}

async fn wait_until<F>(timeout: Duration, mut pred: F) -> Duration
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    loop {
        if pred() {
            return start.elapsed();
        }
        assert!(
            start.elapsed() < timeout,
            "condition not satisfied within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

type SharedLogBuf = Arc<Mutex<Vec<u8>>>;
type ThreadLogMap = Mutex<HashMap<ThreadId, SharedLogBuf>>;

struct ThreadRoutedLogSink;

struct ThreadRoutedLogWriter {
    buf: Option<SharedLogBuf>,
}

fn thread_log_buffers() -> &'static ThreadLogMap {
    static BUFFERS: OnceLock<ThreadLogMap> = OnceLock::new();
    BUFFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn install_global_test_json_subscriber() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let subscriber = build_json_subscriber(LogLevel::Info, ThreadRoutedLogSink);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

impl Write for ThreadRoutedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(ref target) = self.buf {
            target.lock().expect("log lock").extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadRoutedLogSink {
    type Writer = ThreadRoutedLogWriter;
    fn make_writer(&'a self) -> Self::Writer {
        let tid = thread::current().id();
        let buf = thread_log_buffers()
            .lock()
            .expect("log map")
            .get(&tid)
            .cloned();
        ThreadRoutedLogWriter { buf }
    }
}

struct ThreadLogCaptureGuard {
    tid: ThreadId,
}

impl Drop for ThreadLogCaptureGuard {
    fn drop(&mut self) {
        thread_log_buffers()
            .lock()
            .expect("log map")
            .remove(&self.tid);
    }
}

fn capture_thread_json_logs(buf: SharedLogBuf) -> ThreadLogCaptureGuard {
    install_global_test_json_subscriber();
    let tid = thread::current().id();
    thread_log_buffers()
        .lock()
        .expect("log map")
        .insert(tid, buf);
    ThreadLogCaptureGuard { tid }
}

#[tokio::test]
async fn leaver_push_revocation_removes_pats_ssh_suspend_teams_in_safe_order_within_ten_seconds() {
    let pat_secret_1 = "pat-secret-deadbeef-alpha";
    let pat_secret_2 = "pat-secret-cafebabe-beta";
    let ssh_pub_1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyOne bob@laptop";
    let ssh_pub_2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyTwo bob@work";

    let fg_state = Arc::new(Mutex::new(MockForgejoState::new()));
    {
        let mut st = fg_state.lock().expect("lock");
        // Mixed-case team name `"Platform"` proves case-insensitive team matching.
        st.teams.insert(
            "acme".to_owned(),
            vec![(10, "Platform".to_owned()), (20, "developers".to_owned())],
        );
        // bob.leaver is ONLY in `developers` (NOT in `Platform`), so `DELETE /teams/10/...` must NEVER fire!
        st.team_members
            .insert(10, BTreeSet::from(["alice.active".to_owned()]));
        st.team_members.insert(
            20,
            BTreeSet::from(["alice.active".to_owned(), "bob.leaver".to_owned()]),
        );
        st.add_oidc_user(
            "alice.active",
            vec![(1, "alice-pat-sha")],
            vec![(1, "ssh-ed25519 alice")],
        );
        st.add_oidc_user(
            "bob.leaver",
            vec![(101, pat_secret_1), (102, pat_secret_2)],
            vec![(201, ssh_pub_1), (202, ssh_pub_2)],
        );
    }
    let forgejo_url = spawn_mock_forgejo(Arc::clone(&fg_state)).await;

    let kc_state = Arc::new(Mutex::new(MockKeycloakState::new("/forgejo", "grp-1")));
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::active("alice.active"),
            MockKeycloakMember::active("bob.leaver"),
        ],
    );
    let (kc_admin_url, kc_token_url) = spawn_mock_keycloak(Arc::clone(&kc_state)).await;
    let sa_path = write_temp_file("push-sa", &make_short_lived_jwt("openid"));

    let admin = ForgejoAdminHttpClient::new(
        &forgejo_url,
        None,
        true,
        StaticBearerProvider(EXPECTED_FORGEJO_TOKEN.to_owned()),
    )
    .expect("admin client")
    .with_request_timeout(Duration::from_secs(2));
    let source = KeycloakGroupAccessSource::new(
        &kc_admin_url,
        &kc_token_url,
        "workspace-controller",
        sa_path,
        None,
        "/forgejo",
        true,
    )
    .expect("kc source");
    let config = ForgejoRevocationConfig::new(
        "acme",
        vec!["platform".to_owned(), "developers".to_owned()],
        OIDC_AUTH_SOURCE_ID,
    )
    .expect("cfg")
    .with_reconcile_interval(Duration::from_secs(6))
    .expect("interval")
    .with_confirmation_delay(Duration::from_millis(80))
    .expect("confirm")
    .with_retry_backoff(Duration::from_millis(100), Duration::from_secs(1))
    .expect("backoff");

    let log_buf: SharedLogBuf = Arc::new(Mutex::new(Vec::new()));
    let _log_guard = capture_thread_json_logs(Arc::clone(&log_buf));

    let hub = ForgejoRevocationTriggerHub::new();
    let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(16);
    let _guard = hub.attach(trigger_tx);
    let (cancel_tx, cancel_rx) = watch::channel(false);

    let mut reconciler = ForgejoRevocationReconciler::new(config, admin, source);
    let loop_handle = tokio::spawn(async move {
        reconciler.run_until_cancelled(trigger_rx, cancel_rx).await;
    });

    // Wait deterministically until the initial startup pass finishes (zero fixed sleeps).
    let _ = wait_until(Duration::from_secs(3), || {
        String::from_utf8_lossy(&log_buf.lock().expect("log lock"))
            .contains("forgejo_revocation_pass_complete")
    })
    .await;

    // Remove bob.leaver from Keycloak /forgejo group and push targeted RevokeUser trigger!
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![MockKeycloakMember::active("alice.active")],
    );
    assert!(hub.trigger_revoke_user("bob.leaver", "push-leaver-removed"));

    let elapsed = wait_until(Duration::from_secs(5), || {
        let st = fg_state.lock().expect("lock");
        let bob = st.users.get("bob.leaver").expect("bob");
        !bob.active
            && bob.prohibit_login
            && bob.pats.is_empty()
            && bob.ssh_keys.is_empty()
            && !st.team_members[&20].contains("bob.leaver")
    })
    .await;
    assert!(
        elapsed <= Duration::from_secs(10),
        "leaver revocation must complete within <= 10s, took {elapsed:?}"
    );

    let _ = cancel_tx.send(true);
    let _ = loop_handle.await;

    // Verify exact Forgejo v17.0.1 safety invariants and mutation order!
    let st = fg_state.lock().expect("lock");
    assert_eq!(
        st.basic_only_token_route_hits, 0,
        "must never call Basic-only /users/{{u}}/tokens"
    );
    assert_eq!(
        st.non_member_team_delete_hits, 0,
        "must never delete user from non-member team"
    );

    // Crash/failover-safe order: PATs -> SSH keys -> suspend -> team removal LAST!
    assert_eq!(st.mutation_log.len(), 6);
    assert!(st.mutation_log[0].starts_with("delete_pat:bob.leaver:"));
    assert!(st.mutation_log[1].starts_with("delete_pat:bob.leaver:"));
    assert!(st.mutation_log[2].starts_with("delete_ssh:bob.leaver:"));
    assert!(st.mutation_log[3].starts_with("delete_ssh:bob.leaver:"));
    assert_eq!(st.mutation_log[4], "suspend:bob.leaver");
    assert_eq!(st.mutation_log[5], "remove_team:20:bob.leaver");

    // Active user alice.active is completely untouched!
    let alice = st.users.get("alice.active").expect("alice");
    assert!(alice.active && !alice.prohibit_login);
    assert_eq!(alice.pats.len(), 1);
    assert_eq!(alice.ssh_keys.len(), 1);
    assert!(st.team_members[&10].contains("alice.active"));
    assert!(st.team_members[&20].contains("alice.active"));

    // Audit log hygiene (`D26`): ZERO usernames, emails, PAT secrets, SSH keys, or Bearer tokens!
    let logs = String::from_utf8(log_buf.lock().expect("log lock").clone()).expect("utf8");
    for forbidden in [
        "bob.leaver",
        "bob.leaver@example.invalid",
        "alice.active",
        pat_secret_1,
        pat_secret_2,
        ssh_pub_1,
        ssh_pub_2,
        EXPECTED_FORGEJO_TOKEN,
        EXPECTED_KC_ADMIN_TOKEN,
    ] {
        assert!(
            !logs.contains(forbidden),
            "audit logs must NEVER leak `{forbidden}`"
        );
    }
    let expected_hash = pseudonymize_subject("bob.leaver");
    assert!(logs.contains("forgejo_leaver_revoked"));
    assert!(logs.contains(&expected_hash));
    assert!(logs.contains("\"pats_revoked\":2"));
    assert!(logs.contains("\"ssh_keys_revoked\":2"));
    assert!(logs.contains("\"teams_removed_count\":1"));
}

#[tokio::test]
async fn blast_radius_guards_elapsed_confirm_ineligible_exclusion_and_oidc_sub_join() {
    let fg_state = Arc::new(Mutex::new(MockForgejoState::new()));
    {
        let mut st = fg_state.lock().expect("lock");
        st.teams
            .insert("acme".to_owned(), vec![(10, "developers".to_owned())]);
        // Put 6 ineligible accounts (> max_revocations_per_pass = 2!) + real OIDC accounts in `developers`!
        st.team_members.insert(
            10,
            BTreeSet::from([
                "alice".to_owned(),
                "renamed.forgejo".to_owned(),
                "email.mapped".to_owned(),
                "real.leaver".to_owned(),
                "local-1".to_owned(),
                "local-2".to_owned(),
                "foreign-1".to_owned(),
                "foreign-2".to_owned(),
                "site-admin-1".to_owned(),
                ACTING_BOT_USERNAME.to_owned(),
            ]),
        );
        st.add_oidc_user("alice", vec![(1, "p1")], vec![(1, "k1")]);
        // Forgejo login differs from renamed Keycloak username, but `login_name` matches Keycloak `id`!
        st.add_oidc_user_with_sub("renamed.forgejo", "sub-renamed-42", vec![(2, "p2")], vec![]);
        // Keycloak user whose username is email-style (`user@example.invalid`), matched via `id`!
        st.add_oidc_user_with_sub("email.mapped", "sub-email-77", vec![(3, "p3")], vec![]);
        // Genuine OIDC leaver who MUST still be revoked despite 6 ineligible accounts in team!
        st.add_oidc_user("real.leaver", vec![(4, "p4")], vec![(4, "k4")]);
        // Controller's own acting bot account (auto-protected via GET /user even with empty protected_usernames!)
        st.add_oidc_user(ACTING_BOT_USERNAME, vec![(5, "p5")], vec![(5, "k5")]);
        // 5 additional local / foreign / site-admin accounts (> cap = 2!)
        for local in ["local-1", "local-2"] {
            st.users.insert(
                local.to_owned(),
                MockForgejoUser {
                    login: local.to_owned(),
                    email: format!("{local}@example.invalid"),
                    source_id: 0,
                    login_name: String::new(),
                    is_admin: false,
                    active: true,
                    prohibit_login: false,
                    pats: vec![(10, "lp".to_owned())],
                    ssh_keys: vec![],
                },
            );
        }
        for foreign in ["foreign-1", "foreign-2"] {
            st.users.insert(
                foreign.to_owned(),
                MockForgejoUser {
                    login: foreign.to_owned(),
                    email: format!("{foreign}@example.invalid"),
                    source_id: 99,
                    login_name: format!("foreign-sub-{foreign}"),
                    is_admin: false,
                    active: true,
                    prohibit_login: false,
                    pats: vec![(11, "fp".to_owned())],
                    ssh_keys: vec![],
                },
            );
        }
        st.users.insert(
            "site-admin-1".to_owned(),
            MockForgejoUser {
                login: "site-admin-1".to_owned(),
                email: "admin@example.invalid".to_owned(),
                source_id: OIDC_AUTH_SOURCE_ID,
                login_name: "admin-sub".to_owned(),
                is_admin: true,
                active: true,
                prohibit_login: false,
                pats: vec![(12, "ap".to_owned())],
                ssh_keys: vec![],
            },
        );
    }
    let forgejo_url = spawn_mock_forgejo(Arc::clone(&fg_state)).await;

    let kc_state = Arc::new(Mutex::new(MockKeycloakState::new("/forgejo", "grp-1")));
    let (kc_admin_url, kc_token_url) = spawn_mock_keycloak(Arc::clone(&kc_state)).await;
    let sa_path = write_temp_file("guards-sa", &make_short_lived_jwt("openid"));

    let admin = ForgejoAdminHttpClient::new(
        &forgejo_url,
        None,
        true,
        StaticBearerProvider(EXPECTED_FORGEJO_TOKEN.to_owned()),
    )
    .expect("admin");
    let source = KeycloakGroupAccessSource::new(
        &kc_admin_url,
        &kc_token_url,
        "workspace-controller",
        sa_path,
        None,
        "/forgejo",
        true,
    )
    .expect("kc");
    let config =
        ForgejoRevocationConfig::new("acme", vec!["developers".to_owned()], OIDC_AUTH_SOURCE_ID)
            .expect("cfg")
            .with_max_revocations_per_pass(2)
            .expect("cap")
            .with_confirmation_delay(Duration::from_millis(120))
            .expect("confirm");
    let mut reconciler = ForgejoRevocationReconciler::new(config, admin, source);

    // 1. Empty authorized set -> fail closed with EmptyAuthorizedSet and ZERO mutations!
    kc_state
        .lock()
        .expect("lock")
        .members
        .insert("grp-1".to_owned(), vec![]);
    let err = reconciler
        .reconcile_once("empty-test")
        .await
        .expect_err("empty set must fail closed");
    assert_eq!(err, ForgejoRevocationError::EmptyAuthorizedSet);
    assert!(!err.is_retryable());
    assert!(fg_state.lock().expect("lock").mutation_log.is_empty());

    // 2. Blast-radius cap exceeded over ELIGIBLE OIDC candidates (cap=2, 4 eligible candidates:
    //    alice, renamed.forgejo, email.mapped, real.leaver — note the 6 ineligible accounts are NOT counted!).
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![MockKeycloakMember::active("keeper")],
    );
    let err = reconciler
        .reconcile_once("cap-test")
        .await
        .expect_err("cap exceeded must fail closed");
    assert_eq!(
        err,
        ForgejoRevocationError::RevocationCapExceeded {
            candidate_count: 4,
            max_allowed: 2
        }
    );
    assert!(!err.is_retryable());
    assert!(fg_state.lock().expect("lock").mutation_log.is_empty());

    // 3. Dual OIDC `sub` matching + email-style Keycloak username tolerance + ineligible exclusion:
    //    Authorize `alice`, renamed `new.kc.name` (`sub-renamed-42`), and email-style
    //    `person@example.invalid` (`sub-email-77`).
    //    Only `real.leaver` (1 <= cap 2) is an eligible candidate despite 6 ineligible team members!
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::active("alice"),
            MockKeycloakMember::with_sub("sub-renamed-42", "new.kc.name", true),
            MockKeycloakMember::with_sub("sub-email-77", "person@example.invalid", true),
        ],
    );

    // Pass 1 records first_seen_at for `real.leaver`.
    let p1 = reconciler.reconcile_once("confirm-p1").await.expect("p1");
    assert_eq!(p1.awaiting_confirmation, 1);
    assert!(p1.revoked_users.is_empty());

    // Immediate back-to-back Pass 1b (< confirmation_delay 120ms) MUST NOT revoke yet (`R2 SHOULD-FIX 1`)!
    let p1b = reconciler
        .reconcile_once("confirm-too-early")
        .await
        .expect("p1b");
    assert_eq!(p1b.awaiting_confirmation, 1);
    assert!(p1b.revoked_users.is_empty());
    assert!(fg_state.lock().expect("lock").mutation_log.is_empty());

    // Wait >= confirmation_delay and run Pass 2 -> ONLY `real.leaver` is revoked;
    // renamed user, email-username user, acting bot, and all 5 local/foreign/site-admin accounts stay untouched!
    tokio::time::sleep(Duration::from_millis(130)).await;
    let p2 = reconciler.reconcile_once("confirm-p2").await.expect("p2");
    assert_eq!(p2.revoked_users.len(), 1);
    assert_eq!(p2.revoked_users[0].username, "real.leaver");
    assert_eq!(p2.failed_users.len(), 0);

    {
        let st = fg_state.lock().expect("lock");
        assert!(!st.users["real.leaver"].active);
        assert!(st.users["real.leaver"].pats.is_empty());
        assert!(st.users["real.leaver"].ssh_keys.is_empty());
        assert!(!st.team_members[&10].contains("real.leaver"));
        // Renamed, email-style, acting bot, local, foreign, site-admin are ALL untouched!
        for protected in [
            "alice",
            "renamed.forgejo",
            "email.mapped",
            ACTING_BOT_USERNAME,
            "local-1",
            "local-2",
            "foreign-1",
            "foreign-2",
            "site-admin-1",
        ] {
            assert!(
                st.users[protected].active,
                "account `{protected}` must remain active and untouched"
            );
        }
    }

    // 4. Two-pass pagination churn survival: remove `alice` on pass A, restore `alice` before pass B!
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::with_sub("sub-renamed-42", "new.kc.name", true),
            MockKeycloakMember::with_sub("sub-email-77", "person@example.invalid", true),
        ],
    );
    let churn1 = reconciler.reconcile_once("churn-1").await.expect("churn1");
    assert_eq!(churn1.awaiting_confirmation, 1);
    tokio::time::sleep(Duration::from_millis(130)).await;
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::active("alice"),
            MockKeycloakMember::with_sub("sub-renamed-42", "new.kc.name", true),
            MockKeycloakMember::with_sub("sub-email-77", "person@example.invalid", true),
        ],
    );
    let churn2 = reconciler.reconcile_once("churn-2").await.expect("churn2");
    assert_eq!(churn2.awaiting_confirmation, 0);
    assert!(churn2.revoked_users.is_empty());
    assert!(fg_state.lock().expect("lock").users["alice"].active);
}

#[tokio::test]
async fn leader_failover_mid_revocation_recovers_both_team_and_non_team_leavers() {
    let fg_state = Arc::new(Mutex::new(MockForgejoState::new()));
    {
        let mut st = fg_state.lock().expect("lock");
        st.teams
            .insert("acme".to_owned(), vec![(10, "developers".to_owned())]);
        // `carol.team` is in `developers`; `nonteam.patonly` is in NO managed team at all (`R2 MUST-FIX 1`)!
        st.team_members.insert(
            10,
            BTreeSet::from(["alice".to_owned(), "carol.team".to_owned()]),
        );
        st.add_oidc_user("alice", vec![], vec![]);
        st.add_oidc_user(
            "carol.team",
            vec![(1, "pat-1"), (2, "pat-2")],
            vec![(11, "ssh-1")],
        );
        st.add_oidc_user(
            "nonteam.patonly",
            vec![(21, "nt-pat-1"), (22, "nt-pat-2")],
            vec![(31, "nt-ssh-1")],
        );
        // Inject transient 503 on PAT #2 for BOTH users on Leader 1!
        st.fail_next_pat_delete_503
            .insert(("carol.team".to_owned(), 2), 1);
        st.fail_next_pat_delete_503
            .insert(("nonteam.patonly".to_owned(), 22), 1);
    }
    let forgejo_url = spawn_mock_forgejo(Arc::clone(&fg_state)).await;

    let kc_state = Arc::new(Mutex::new(MockKeycloakState::new("/forgejo", "grp-1")));
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![MockKeycloakMember::active("alice")],
    );
    let (kc_admin_url, kc_token_url) = spawn_mock_keycloak(Arc::clone(&kc_state)).await;
    let sa_path = write_temp_file("failover-sa", &make_short_lived_jwt("openid"));

    let make_reconciler = || {
        let admin = ForgejoAdminHttpClient::new(
            &forgejo_url,
            None,
            true,
            StaticBearerProvider(EXPECTED_FORGEJO_TOKEN.to_owned()),
        )
        .expect("admin");
        let source = KeycloakGroupAccessSource::new(
            &kc_admin_url,
            &kc_token_url,
            "workspace-controller",
            sa_path.clone(),
            None,
            "/forgejo",
            true,
        )
        .expect("kc");
        let cfg = ForgejoRevocationConfig::new(
            "acme",
            vec!["developers".to_owned()],
            OIDC_AUTH_SOURCE_ID,
        )
        .expect("cfg")
        .with_confirmation_delay(Duration::from_millis(50))
        .expect("confirm");
        ForgejoRevocationReconciler::new(cfg, admin, source)
    };

    // Leader 1 runs pass 1, waits confirmation_delay, and hits transient 503 on PAT #2 for BOTH users!
    let mut leader1 = make_reconciler();
    let p1 = leader1.reconcile_once("l1-p1").await.expect("l1-p1");
    assert_eq!(p1.awaiting_confirmation, 2);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let p2 = leader1.reconcile_once("l1-p2").await.expect("l1-p2");
    assert!(p2.retryable_failure);
    assert_eq!(p2.pending_retries, 2);

    // Crucial failover invariant: BOTH users MUST stay `active: true` (durable GET /admin/users
    // marker) AND `carol.team` MUST stay in team 10 until ALL PAT + SSH deletions succeed!
    {
        let st = fg_state.lock().expect("lock");
        assert!(st.users["carol.team"].active);
        assert_eq!(st.users["carol.team"].pats.len(), 1);
        assert!(st.users["carol.team"].ssh_keys.is_empty());
        assert!(st.team_members[&10].contains("carol.team"));
        assert!(st.users["nonteam.patonly"].active);
        assert_eq!(st.users["nonteam.patonly"].pats.len(), 1);
        assert!(st.users["nonteam.patonly"].ssh_keys.is_empty());
    }

    // Leader 1 crashes! Brand-new Leader 2 starts with ZERO in-memory state (`last_authorized`,
    // `pending_revocations`, `candidate_first_seen` all empty!).
    drop(leader1);
    let mut leader2 = make_reconciler();
    let l2_p1 = leader2.reconcile_once("l2-p1").await.expect("l2-p1");
    assert_eq!(l2_p1.awaiting_confirmation, 2);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let l2_p2 = leader2.reconcile_once("l2-p2").await.expect("l2-p2");
    assert_eq!(l2_p2.revoked_users.len(), 2);
    assert!(!l2_p2.retryable_failure);

    let st = fg_state.lock().expect("lock");
    for login in ["carol.team", "nonteam.patonly"] {
        let u = &st.users[login];
        assert!(!u.active && u.prohibit_login, "{login} must be suspended");
        assert!(u.pats.is_empty(), "{login} PATs must be wiped");
        assert!(u.ssh_keys.is_empty(), "{login} SSH keys must be wiped");
    }
    assert!(!st.team_members[&10].contains("carol.team"));
}

#[tokio::test]
async fn periodic_fallback_disabled_user_pat_only_leaver_and_pagination_over_page_cap() {
    let fg_state = Arc::new(Mutex::new(MockForgejoState::new()));
    {
        let mut st = fg_state.lock().expect("lock");
        st.forced_page_cap = Some(3); // Force multi-page pagination across 7 PATs & 7 SSH keys!
        st.teams
            .insert("acme".to_owned(), vec![(10, "developers".to_owned())]);
        st.team_members.insert(
            10,
            BTreeSet::from(["alice".to_owned(), "disabled.user".to_owned()]),
        );
        st.add_oidc_user("alice", vec![], vec![]);
        st.add_oidc_user(
            "disabled.user",
            (1..=7).map(|i| (i, "pat-secret")).collect(),
            (1..=7).map(|i| (i, "ssh-ed25519 key")).collect(),
        );
        // pat.only is NOT in any team at all!
        st.add_oidc_user(
            "pat.only",
            vec![(99, "pat-only-secret")],
            vec![(88, "ssh-pat-only")],
        );
    }
    let forgejo_url = spawn_mock_forgejo(Arc::clone(&fg_state)).await;

    let kc_state = Arc::new(Mutex::new(MockKeycloakState::new("/forgejo", "grp-1")));
    kc_state.lock().expect("lock").forced_page_cap = Some(2);
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::active("alice"),
            MockKeycloakMember::active("disabled.user"),
            MockKeycloakMember::active("pat.only"),
        ],
    );
    let (kc_admin_url, kc_token_url) = spawn_mock_keycloak(Arc::clone(&kc_state)).await;
    let sa_path = write_temp_file("periodic-sa", &make_short_lived_jwt("openid"));

    let admin = ForgejoAdminHttpClient::new(
        &forgejo_url,
        None,
        true,
        StaticBearerProvider(EXPECTED_FORGEJO_TOKEN.to_owned()),
    )
    .expect("admin");
    let source = KeycloakGroupAccessSource::new(
        &kc_admin_url,
        &kc_token_url,
        "workspace-controller",
        sa_path,
        None,
        "/forgejo",
        true,
    )
    .expect("kc");
    let cfg =
        ForgejoRevocationConfig::new("acme", vec!["developers".to_owned()], OIDC_AUTH_SOURCE_ID)
            .expect("cfg")
            .with_reconcile_interval(Duration::from_millis(250))
            .expect("interval")
            .with_confirmation_delay(Duration::from_millis(80))
            .expect("confirm");

    let mut reconciler = ForgejoRevocationReconciler::new(cfg, admin, source);
    let init = reconciler.reconcile_once("init").await.expect("init");
    assert_eq!(init.authorized_count, 3);
    assert!(init.revoked_users.is_empty());

    // Simulate Keycloak 503 outage -> fail closed with ZERO mutations!
    kc_state.lock().expect("lock").fail_with_503 = true;
    assert!(reconciler.reconcile_once("outage").await.is_err());
    assert!(fg_state.lock().expect("lock").mutation_log.is_empty());
    kc_state.lock().expect("lock").fail_with_503 = false;

    // Disable `disabled.user` (still in group with enabled=false) and remove `pat.only`!
    kc_state.lock().expect("lock").members.insert(
        "grp-1".to_owned(),
        vec![
            MockKeycloakMember::active("alice"),
            MockKeycloakMember::disabled("disabled.user"),
        ],
    );

    let (_tx, rx) = tokio::sync::mpsc::channel(8);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        reconciler.run_until_cancelled(rx, cancel_rx).await;
    });

    let elapsed = wait_until(Duration::from_secs(5), || {
        let st = fg_state.lock().expect("lock");
        let dis = &st.users["disabled.user"];
        let po = &st.users["pat.only"];
        !dis.active
            && dis.pats.is_empty()
            && dis.ssh_keys.is_empty()
            && !st.team_members[&10].contains("disabled.user")
            && !po.active
            && po.pats.is_empty()
            && po.ssh_keys.is_empty()
    })
    .await;
    assert!(elapsed <= Duration::from_secs(10));

    let _ = cancel_tx.send(true);
    let _ = handle.await;
}

struct NoopPushGitAdapter {
    ctx: StatusContext,
}

impl NoopPushGitAdapter {
    fn new() -> Self {
        Self {
            ctx: StatusContext::parse("workspace").expect("ctx"),
        }
    }
}

impl GitAdapter for NoopPushGitAdapter {
    fn status_context(&self) -> &StatusContext {
        &self.ctx
    }
    fn declaration_repo(&self) -> &str {
        "https://git.example.invalid/acme/declarations"
    }
    async fn fetch_pull_request_metadata(
        &self,
        _pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        Err(GitError::InvalidConfig {
            field: "noop",
            reason: "unused in push test",
        })
    }
    async fn fetch_pull_request_trees(
        &self,
        _base_sha: &GitSha,
        _head_sha: &GitSha,
    ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
        Ok((
            DeclarationTreeSnapshot::default(),
            DeclarationTreeSnapshot::default(),
        ))
    }
    async fn list_open_pull_requests_for_base(&self, _branch: &str) -> Result<Vec<u64>, GitError> {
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
        Ok(None)
    }
    async fn publish_commit_status(
        &self,
        _sha: &GitSha,
        _status: &workspace_controller::git::CommitStatusWrite,
    ) -> Result<(), GitError> {
        Ok(())
    }
}

#[tokio::test]
async fn webhook_base_branch_push_triggers_live_leader_reconciler_via_hub_and_declaration_authority()
 {
    let fg_state = Arc::new(Mutex::new(MockForgejoState::new()));
    let initial_yaml = r#"
declarations:
  authority:
    accounts:
      - id: acct-alice
        forge: alice
        memberships: []
      - id: acct-dave
        forge: dave.leaver
        memberships: []
"#;
    let after_leaver_yaml = r#"
declarations:
  authority:
    accounts:
      - id: acct-alice
        forge: alice
        memberships: []
"#;
    {
        let mut st = fg_state.lock().expect("lock");
        st.teams
            .insert("acme".to_owned(), vec![(10, "developers".to_owned())]);
        st.team_members.insert(
            10,
            BTreeSet::from(["alice".to_owned(), "dave.leaver".to_owned()]),
        );
        st.add_oidc_user("alice", vec![], vec![]);
        st.add_oidc_user(
            "dave.leaver",
            vec![(301, "dave-pat-secret")],
            vec![(401, "ssh-ed25519 dave-key")],
        );
        st.branch_files.insert(
            (
                "main".to_owned(),
                "kernel/enterprise.generated.yaml".to_owned(),
            ),
            initial_yaml.to_owned(),
        );
    }
    let forgejo_url = spawn_mock_forgejo(Arc::clone(&fg_state)).await;
    let repo_url = format!(
        "{}/acme/declarations",
        forgejo_url.trim_end_matches("/api/v1")
    );
    let token_path = write_temp_file("rev-admin-tok", EXPECTED_FORGEJO_TOKEN);

    // 1. Eager startup build + real leader-term spawn with a LONG periodic interval (8s) so ONLY
    //    the webhook push can complete revocation in < 3s!
    let runtime_cfg = ForgejoRevocationRuntimeConfig {
        git_api_url: forgejo_url.clone(),
        git_ca_bundle_path: None,
        admin_auth: ForgejoRevocationAuthConfig::TokenFile(token_path.clone()),
        reconciler: ForgejoRevocationConfig::new(
            "acme",
            vec!["developers".to_owned()],
            OIDC_AUTH_SOURCE_ID,
        )
        .expect("cfg")
        .with_reconcile_interval(Duration::from_secs(8))
        .expect("interval")
        .with_confirmation_delay(Duration::from_millis(80))
        .expect("confirm"),
        source: ForgejoRevocationSourceConfig::DeclarationAuthority {
            declaration_repo: repo_url.clone(),
            branch: "main".to_owned(),
            status_context: "workspace".to_owned(),
            git_auth: ForgejoRevocationAuthConfig::TokenFile(token_path.clone()),
        },
        allow_loopback_http: true,
    };
    let prepared = PreparedForgejoRevocationRuntime::build(runtime_cfg).expect("eager build");

    let hub = ForgejoRevocationTriggerHub::new();
    // Standby (unattached) trigger returns false without panicking.
    assert!(!hub.is_attached());
    assert!(!hub.trigger_reconcile_now("standby-test"));

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let leader_handle = prepared.spawn_leader_term(hub.clone(), cancel_rx);

    // Wait cleanly for attach AND startup pass completion WITHOUT sending any synthetic trigger (`R2 NIT 5`)!
    wait_until(Duration::from_secs(3), || {
        hub.is_attached() && fg_state.lock().expect("lock").get_authenticated_user_calls >= 1
    })
    .await;

    // 2. Wire real `PrGatePipeline` webhook handler to the exact same `ForgejoRevocationTriggerHub`!
    let pipeline = PrGatePipeline::new_standalone(
        NoopPushGitAdapter::new(),
        FailClosedPreGateHook,
        ValidationOptions::default(),
    )
    .with_forgejo_revocation_hub(hub.clone());

    // Update declaration repo to remove `dave.leaver`, then deliver an authenticated BaseBranchPush!
    fg_state.lock().expect("lock").branch_files.insert(
        (
            "main".to_owned(),
            "kernel/enterprise.generated.yaml".to_owned(),
        ),
        after_leaver_yaml.to_owned(),
    );
    let outcome = pipeline
        .handle_trigger(WebhookTrigger::BaseBranchPush {
            branch: "main".to_owned(),
            delivery_id: Some("deliv-1".to_owned()),
        })
        .await;
    assert_eq!(outcome.http_status, 200);

    // Must revoke in << 8s periodic interval (proving real push webhook fired immediately!).
    let elapsed = wait_until(Duration::from_secs(3), || {
        let st = fg_state.lock().expect("lock");
        let dave = &st.users["dave.leaver"];
        !dave.active
            && dave.prohibit_login
            && dave.pats.is_empty()
            && dave.ssh_keys.is_empty()
            && !st.team_members[&10].contains("dave.leaver")
    })
    .await;
    assert!(
        elapsed < Duration::from_secs(3),
        "push webhook must trigger revocation well before the 8s periodic tick, took {elapsed:?}"
    );

    let _ = cancel_tx.send(true);
    let _ = leader_handle.await;

    // 3. Verify `DeclarationAuthorityAccessSource` directly against `ForgejoGitAdapter`.
    let fg_cfg = ForgejoConfig::new_with_options(
        &forgejo_url,
        &repo_url,
        StatusContext::parse("workspace").expect("ctx"),
        None,
        true,
        Duration::from_secs(2),
    )
    .expect("fg cfg");
    let adapter = ForgejoGitAdapter::new(
        fg_cfg,
        StaticBearerProvider(EXPECTED_FORGEJO_TOKEN.to_owned()),
    );
    let decl_src = DeclarationAuthorityAccessSource::new(adapter, "main").expect("src");
    let authorized =
        workspace_controller::git::ForgejoAccessSource::list_authorized_identities(&decl_src)
            .await
            .expect("read");
    assert_eq!(authorized.usernames, BTreeSet::from(["alice".to_owned()]));

    // 4. Verify `ServeSubsystemsConfig` parses valid env vars and `PreparedForgejoRevocationRuntime`
    //    fails closed eagerly at startup on an unreadable CA bundle!
    let ctrl_cfg = ControllerConfig::from_yaml_and_env(None, |k| match k {
        "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
        "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
        _ => None,
    })
    .expect("ctrl cfg");
    let subsystems =
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl_cfg, |k| match k {
            ENV_REVOCATION_ENABLED => Some("true".to_owned()),
            ENV_REVOCATION_SOURCE => Some("keycloak-group".to_owned()),
            ENV_REVOCATION_KEYCLOAK_GROUP_PATH => Some("/forgejo".to_owned()),
            ENV_REVOCATION_ORG => Some("acme".to_owned()),
            ENV_REVOCATION_MANAGED_TEAMS => Some("developers".to_owned()),
            ENV_REVOCATION_AUTH_SOURCE_ID => Some("2".to_owned()),
            ENV_REVOCATION_INTERVAL_SECS => Some("4".to_owned()),
            ENV_REVOCATION_CONFIRMATION_DELAY_MS => Some("500".to_owned()),
            ENV_REVOCATION_OIDC_SCOPE => Some("forgejo-revocation-admin".to_owned()),
            "WORKSPACE_CONTROLLER_OIDC_SCOPE" => Some("forgejo-api".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                Some("https://git.example.invalid/api/v1".to_owned())
            }
            "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE" => Some("/nonexistent/ca.pem".to_owned()),
            "WORKSPACE_CONTROLLER_LABEL_PREFIX" => Some("workspace.example.invalid".to_owned()),
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN" => Some("streams.example.invalid".to_owned()),
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL" => {
                Some("https://id.example.invalid/admin/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER" => {
                Some("https://id.example.invalid/realms/main".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("workspace-controller".to_owned()),
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/secrets/token".to_owned()),
            _ => None,
        })
        .expect("subsystems parse");
    assert!(subsystems.has_leader_reconcilers());
    assert!(
        subsystems
            .enabled_subsystem_names()
            .contains(&"forgejo-revocation")
    );
    let rev_cfg = subsystems.forgejo_revocation.expect("rev cfg");
    assert!(
        PreparedForgejoRevocationRuntime::build(rev_cfg).is_err(),
        "eager startup build must fail closed on missing CA bundle before leader election"
    );

    // Also confirm declaration-authority env parsing works with dedicated token file.
    let decl_subsystems =
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl_cfg, |k| match k {
            ENV_REVOCATION_ENABLED => Some("true".to_owned()),
            ENV_REVOCATION_SOURCE => Some("declaration-authority".to_owned()),
            ENV_REVOCATION_DECLARATION_BRANCH => Some("main".to_owned()),
            ENV_REVOCATION_ORG => Some("acme".to_owned()),
            ENV_REVOCATION_MANAGED_TEAMS => Some("developers".to_owned()),
            ENV_REVOCATION_AUTH_SOURCE_ID => Some("2".to_owned()),
            ENV_REVOCATION_TOKEN_FILE => {
                Some("/var/run/nexus/forgejo-revocation-token/token".to_owned())
            }
            "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                Some("https://git.example.invalid/api/v1".to_owned())
            }
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                Some("https://git.example.invalid/acme/declarations".to_owned())
            }
            _ => None,
        })
        .expect("decl subsystems");
    assert!(decl_subsystems.forgejo_revocation.is_some());
}
