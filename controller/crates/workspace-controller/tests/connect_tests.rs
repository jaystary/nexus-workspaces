//! Feature: WS-UX-1, WS-UX-3a, WS-UX-4a
//!
//! Offline integration test suite for the self-service read-only Stream connect page
//! (`SPEC.md` §5.8, `D19`, `W7`, `W15`, `W31`, owner decision 2026-11-25).
//!
//! Proofs covered:
//! 1. Strict group isolation on `GET /` and `GET /kubeconfig/<stream>` (zero cross-Stream leakage,
//!    detached Streams always refused with `404`).
//! 2. Zero static tokens, private keys, client certificates, client secrets, or JWTs in BOTH HTML
//!    responses and downloaded kubeconfig YAML — even when the underlying `vc-<name>-access` Secret
//!    contains all of those.
//! 3. Valid downloadable `kubectl oidc-login` kubeconfig YAML (`server`, `tls-server-name`, public
//!    virtual cluster CA, `stream-<name>-login` PKCE `S256` exec args, optional private issuer CA).
//! 4. Owner's 2026-11-25 two links per Stream (Keycloak 26 realm groups console + Forgejo `main`
//!    rights file for both standalone `streams/<name>.yaml` and kernel `enterprise/<name>.yaml`)
//!    with zero member listings.
//! 5. Strict HTML XSS escaping, CSP/no-store/nosniff/X-Frame-Options/Referrer-Policy security
//!    headers, `401`/`400`/`404`/`405`/`431`/`503` fail-closed handling, and `HEAD` support.
//! 6. Standalone & kernel `ServeSubsystemsConfig` env loading and `workspace-controller check`
//!    cross-field declaration validation for `installation.connect`.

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
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use workspace_controller::check::{CheckStatus, run_check};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::connect::server::ConnectServer;
use workspace_controller::connect::{
    CONNECT_HTML_CSP, ConnectComponentLink, ConnectConfig, ConnectError, ConnectStreamRecord,
    ConnectStreamStore, MAX_CONNECT_COMPONENTS_JSON_BYTES, contains_forbidden_secret_marker,
    extract_public_ca_b64_from_access_secret, parse_connect_components_json,
};
use workspace_controller::gate::client::encode_standard_base64;
use workspace_controller::rbac::KUBECONFIG_SECRET_KEY;
use workspace_controller::serve::ServeSubsystemsConfig;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};
use workspace_model::strict_yaml::parse_strict_yaml;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn sample_valid_cert_pem(chain_copies: usize) -> String {
    // Synthetic self-signed X.509 certificate PEM ("Test Internal CA", Example).
    const CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUExel+ntbpzNpVhh9sgrZTpmszqIwCgYIKoZIzj0EAwIw
LTEZMBcGA1UEAwwQVGVzdCBJbnRlcm5hbCBDQTEQMA4GA1UECgwHRXhhbXBsZTAe
Fw0yNjExMjQyMTExNDdaFw0zNjExMjEyMTExNDdaMC0xGTAXBgNVBAMMEFRlc3Qg
SW50ZXJuYWwgQ0ExEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASmuPJvKoXmpoEVANXMJwtxvAkzrcjVRDa2fBIS3uU+TxHmQXYJxf+r
qVfa7tJV2tBoIzQTPbsOCjG7bx27hkcSo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUO/Oq4X5vv5qM9yHR8wnZrrpiqRkwCgYI
KoZIzj0EAwIDSAAwRQIhAIS+vYcZoZkfUzeO+Y6hOW/Bq8TTjqMGQXEj5TGtyfPX
AiBxrNxUCO3Glx6iPwD/3li9HoZ+R75Y24Ijm/G+HCBhoQ==
-----END CERTIFICATE-----
";
    CERT.repeat(chain_copies.max(1))
}

/// Builds a realistic `vc-<stream>-access` Secret containing BOTH a public CA AND sensitive client
/// credentials / bearer token / JWT to prove the connect store extracts ONLY the public CA.
fn build_mock_access_secret(stream: &str, ca_pem: &str, poison_token: &str) -> Secret {
    let ca_b64 = encode_standard_base64(ca_pem.as_bytes());
    let pk_hdr = ["-----BEGIN ", "PRIVATE", " KEY-----"].concat();
    let pk_ftr = ["-----END ", "PRIVATE", " KEY-----"].concat();
    let fake_key_b64 = encode_standard_base64(format!("{pk_hdr}\nMIIBVQ==\n{pk_ftr}\n").as_bytes());
    let fake_client_cert_b64 = encode_standard_base64(ca_pem.as_bytes());
    let kubeconfig = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: vc-{stream}\nclusters:\n  - name: vc-{stream}\n    cluster:\n      server: https://vc-{stream}.stream-{stream}.svc:443\n      certificate-authority-data: {ca_b64}\ncontexts:\n  - name: vc-{stream}\n    context:\n      cluster: vc-{stream}\n      user: vc-{stream}\nusers:\n  - name: vc-{stream}\n    user:\n      client-certificate-data: {fake_client_cert_b64}\n      client-key-data: {fake_key_b64}\n      token: {poison_token}\n"
    );
    let mut data = BTreeMap::new();
    data.insert(
        KUBECONFIG_SECRET_KEY.to_owned(),
        ByteString(kubeconfig.into_bytes()),
    );
    Secret {
        metadata: ObjectMeta {
            name: Some(format!("vc-{stream}-access")),
            namespace: Some(format!("stream-{stream}")),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..Secret::default()
    }
}

struct MockConnectStore {
    streams: Vec<ConnectStreamRecord>,
    secrets: BTreeMap<String, Secret>,
    fail_get: bool,
    get_stream_calls: AtomicU64,
    get_ca_calls: AtomicU64,
}

impl ConnectStreamStore for MockConnectStore {
    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<ConnectStreamRecord>, ConnectError> {
        self.get_stream_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_get {
            return Err(ConnectError::StoreUnavailable {
                operation: "get_stream_namespace",
                status_code: Some(503),
            });
        }
        Ok(self.streams.iter().find(|r| r.name == *stream).cloned())
    }

    async fn get_stream_public_ca_b64(
        &self,
        stream: &StreamName,
    ) -> Result<Option<String>, ConnectError> {
        self.get_ca_calls.fetch_add(1, Ordering::Relaxed);
        let Some(secret) = self.secrets.get(stream.as_str()) else {
            return Ok(None);
        };
        let ca = extract_public_ca_b64_from_access_secret(stream, secret)?;
        Ok(Some(ca))
    }
}

struct RawHttpReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn send_raw_http(addr: SocketAddr, raw_request: &str) -> RawHttpReply {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    // Server may reject oversized headers (431) and close early before full write completes.
    let _ = tcp.write_all(raw_request.as_bytes()).await;
    let mut buf = Vec::new();
    let _ = tcp.read_to_end(&mut buf).await;
    let text = String::from_utf8(buf).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    RawHttpReply {
        status,
        headers,
        body: body.to_owned(),
    }
}

fn assert_security_headers(reply: &RawHttpReply) {
    assert_eq!(
        reply.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert_eq!(
        reply.headers.get("pragma").map(String::as_str),
        Some("no-cache")
    );
    assert_eq!(
        reply
            .headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        reply.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        reply.headers.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(
        reply
            .headers
            .get("content-security-policy")
            .map(String::as_str),
        Some(CONNECT_HTML_CSP)
    );
}

fn assert_zero_secrets_or_jwts(payload: &str, extra_poison_strings: &[&str]) {
    assert!(
        !contains_forbidden_secret_marker(payload),
        "payload tripped forbidden secret marker check:\n{payload}"
    );
    let pk_hdr = ["-----BEGIN ", "PRIVATE", " KEY-----"].concat();
    for forbidden in [
        pk_hdr.as_str(),
        "client-key-data",
        "client-certificate-data",
        "client_secret",
        "access_token",
        "id_token",
        "refresh_token",
        "token:",
        "eyJ",
    ] {
        assert!(
            !payload.contains(forbidden),
            "forbidden secret/token marker `{forbidden}` found in payload"
        );
    }
    for poison in extra_poison_strings {
        assert!(
            !payload.contains(poison),
            "secret poison value `{poison}` leaked into payload"
        );
    }
}

fn sample_record(
    name: &str,
    lifecycle: Lifecycle,
    access: AccessMode,
    uses_kernel: bool,
) -> ConnectStreamRecord {
    let sn = StreamName::parse(name).unwrap();
    ConnectStreamRecord {
        namespace: sn.namespace(),
        name: sn,
        lifecycle,
        access,
        runtime: None,
        uses_kernel,
        applications: Vec::new(),
        application_roles: Vec::new(),
        terminal: None,
    }
}

fn loopback_config(
    rights_file: Option<&str>,
    identity_ca_pem: Option<&str>,
    entry_port: u16,
) -> ConnectConfig {
    ConnectConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DnsLabel::parse("kestrel-eu", "installation").unwrap(),
        DnsLabel::parse("kestrel", "factory").unwrap(),
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
        "https://id.kestrel.example.org/realms/kestrel",
        "streams.kestrel.example.org",
        entry_port,
        None,
        "https://git.kestrel.example.org/kestrel/declarations.git",
        "forgejo",
        rights_file.map(str::to_owned),
        None,
        identity_ca_pem,
    )
    .unwrap()
}

#[tokio::test]
async fn connect_server_enforces_group_isolation_zero_secrets_valid_kubeconfig_and_two_links() {
    let ca_orchard = sample_valid_cert_pem(1);
    let ca_cedar = sample_valid_cert_pem(2);
    let ca_birch = sample_valid_cert_pem(1);
    let ca_idp = sample_valid_cert_pem(2);
    let poison_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwb2lzb24tb3JjaGFyZCJ9.c2lnbmF0dXJlOTk5";
    let poison_bearer = "super-secret-vcluster-admin-bearer-token-987654321";

    let mut secrets = BTreeMap::new();
    secrets.insert(
        "orchard".to_owned(),
        build_mock_access_secret("orchard", &ca_orchard, poison_jwt),
    );
    secrets.insert(
        "cedar".to_owned(),
        build_mock_access_secret("cedar", &ca_cedar, poison_bearer),
    );
    secrets.insert(
        "birch".to_owned(),
        build_mock_access_secret("birch", &ca_birch, poison_bearer),
    );
    // `linden` intentionally has no access Secret yet -> index still renders its download link
    // without probing Secrets (Fix 4), and `/kubeconfig/linden` returns `503` on demand.

    let store = Arc::new(MockConnectStore {
        streams: vec![
            sample_record("orchard", Lifecycle::Active, AccessMode::Gitops, false),
            sample_record("cedar", Lifecycle::Sleeping, AccessMode::Admin, true),
            sample_record("birch", Lifecycle::Draining, AccessMode::Gitops, false),
            sample_record(
                "detached-one",
                Lifecycle::Detached,
                AccessMode::Admin,
                false,
            ),
            sample_record("linden", Lifecycle::Active, AccessMode::Admin, false),
        ],
        secrets,
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });

    let cfg = loopback_config(Some("enterprise/kestrel.yaml"), Some(&ca_idp), 443);
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start(cfg, Arc::clone(&store), stop_rx)
        .await
        .unwrap();
    let addr = server.local_addr();

    // 1. User A belongs ONLY to orchard (gitops), cedar (admin), detached-one (admin), and linden (admin).
    //    User A does NOT belong to birch (Group B).
    let req_user_a = "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-a\r\n\
         X-Forwarded-Preferred-Username: ada.example\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops,/kestrel/cedar/admin,/kestrel/detached-one/admin,/kestrel/linden/admin\r\n\r\n";
    let page_a = send_raw_http(addr, req_user_a).await;
    assert_eq!(page_a.status, 200);
    assert_security_headers(&page_a);
    assert_zero_secrets_or_jwts(&page_a.body, &[poison_jwt, poison_bearer]);
    // Fix 4: index `GET /` MUST perform ZERO Secret CA reads!
    assert_eq!(store.get_ca_calls.load(Ordering::Relaxed), 0);

    // Authorized non-detached Streams appear with expected states, tiers, hosts, commands, and links.
    assert!(
        page_a
            .body
            .contains("<title>kestrel-eu &middot; Connect</title>")
    );
    assert!(page_a.body.contains("data-stream=\"orchard\""));
    assert!(page_a.body.contains("data-stream=\"cedar\""));
    assert!(page_a.body.contains("data-stream=\"linden\""));
    assert!(page_a.body.contains("orchard.streams.kestrel.example.org"));
    assert!(page_a.body.contains("cedar.streams.kestrel.example.org"));
    assert!(page_a.body.contains("stream-orchard-login"));
    assert!(page_a.body.contains("stream-cedar-login"));
    assert!(
        page_a
            .body
            .contains("kubectl --kubeconfig ./nexus-orchard.kubeconfig get namespaces")
    );
    assert!(
        page_a
            .body
            .contains("kubectl --kubeconfig ./nexus-cedar.kubeconfig get namespaces")
    );
    assert!(page_a.body.contains("href=\"/kubeconfig/orchard\""));
    assert!(page_a.body.contains("href=\"/kubeconfig/cedar\""));
    assert!(page_a.body.contains("href=\"/kubeconfig/linden\""));
    assert!(!page_a.body.contains("Kubeconfig CA pending"));
    assert!(!page_a.body.contains("(D19)"));
    assert!(!page_a.body.contains("Workspace Layer"));

    // Owner's 2026-11-25 two links per Stream:
    // (a) Keycloak 26 realm admin console groups link.
    assert!(
        page_a
            .body
            .contains("https://id.kestrel.example.org/admin/kestrel/console/#/kestrel/groups")
    );
    // (b) Rights file at `main`: standalone Stream links to `streams/orchard.yaml`,
    //     kernel Stream (`usesKernel: true`) links to `enterprise/kestrel.yaml`.
    assert!(page_a.body.contains(
        "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/streams/orchard.yaml"
    ));
    assert!(page_a.body.contains(
        "https://git.kestrel.example.org/kestrel/declarations/src/branch/main/enterprise/kestrel.yaml"
    ));

    // ZERO leakage of Group B's Stream (`birch`) or detached Stream (`detached-one`)!
    assert!(!page_a.body.contains("birch"));
    assert!(!page_a.body.contains("detached-one"));
    // Lists NO members of any group (only shows the signed-in caller in the top pill).
    assert!(!page_a.body.contains("member-list"));
    assert!(!page_a.body.contains("Members:"));

    // 2. User A downloads valid zero-secret kubeconfig for `orchard`.
    let kc_orchard_req = "GET /kubeconfig/orchard HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-a\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops,/kestrel/cedar/admin\r\n\r\n";
    let kc_orchard = send_raw_http(addr, kc_orchard_req).await;
    assert_eq!(kc_orchard.status, 200);
    assert_security_headers(&kc_orchard);
    assert_eq!(
        kc_orchard
            .headers
            .get("content-disposition")
            .map(String::as_str),
        Some("attachment; filename=\"nexus-orchard.kubeconfig\"")
    );
    assert_zero_secrets_or_jwts(&kc_orchard.body, &[poison_jwt, poison_bearer]);

    let parsed = parse_strict_yaml(&kc_orchard.body).unwrap();
    assert_eq!(parsed["apiVersion"], "v1");
    assert_eq!(parsed["kind"], "Config");
    assert_eq!(parsed["current-context"], "nexus-orchard");
    let cluster = &parsed["clusters"][0]["cluster"];
    assert_eq!(
        cluster["server"],
        "https://orchard.streams.kestrel.example.org"
    );
    assert_eq!(
        cluster["tls-server-name"],
        "orchard.streams.kestrel.example.org"
    );
    assert_eq!(
        cluster["certificate-authority-data"],
        encode_standard_base64(ca_orchard.as_bytes())
    );
    let user_obj = &parsed["users"][0]["user"];
    assert!(user_obj.get("token").is_none());
    assert!(user_obj.get("client-key-data").is_none());
    assert!(user_obj.get("client-certificate-data").is_none());
    let exec = &user_obj["exec"];
    assert_eq!(exec["apiVersion"], "client.authentication.k8s.io/v1");
    assert_eq!(exec["command"], "kubectl");
    let args = exec["args"].as_array().unwrap();
    assert!(
        args.iter()
            .any(|a| a == "--oidc-issuer-url=https://id.kestrel.example.org/realms/kestrel")
    );
    assert!(
        args.iter()
            .any(|a| a == "--oidc-client-id=stream-orchard-login")
    );
    assert!(args.iter().any(|a| a == "--oidc-pkce-method=S256"));
    let expected_idp_ca_arg = format!(
        "--certificate-authority-data={}",
        encode_standard_base64(ca_idp.as_bytes())
    );
    assert!(args.iter().any(|a| a == expected_idp_ca_arg.as_str()));

    // 3. User A is REFUSED (`404`) on Group B's Stream (`birch`), detached Stream (`detached-one`),
    //    unknown Stream, and path traversal attempts — and gets `503` on pending CA (`linden`).
    for forbidden_path in [
        "/kubeconfig/birch",
        "/kubeconfig/detached-one",
        "/kubeconfig/nonexistent",
        "/kubeconfig/../orchard",
        "/kubeconfig/orchard/",
        "/kubeconfig/ORCHARD",
        "/other",
    ] {
        let req = format!(
            "GET {forbidden_path} HTTP/1.1\r\n\
             Host: connect.streams.kestrel.example.org\r\n\
             X-Forwarded-User: sub-user-a\r\n\
             X-Forwarded-Groups: /kestrel/orchard/gitops,/kestrel/detached-one/admin\r\n\r\n"
        );
        let resp = send_raw_http(addr, &req).await;
        assert_eq!(
            resp.status, 404,
            "path {forbidden_path} must return 404 fail-closed"
        );
        assert_security_headers(&resp);
        assert!(!resp.body.contains("birch"));
        assert!(!resp.body.contains("detached-one"));
    }

    let pending_ca_req = "GET /kubeconfig/linden HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-a\r\n\
         X-Forwarded-Groups: /kestrel/linden/admin\r\n\r\n";
    let pending_resp = send_raw_http(addr, pending_ca_req).await;
    assert_eq!(pending_resp.status, 503);

    // 4. User B (Group B only, with unrelated corporate `[all-staff]` group and spoofed JSON literal
    //    `["/kestrel/orchard/gitops"]`) sees ONLY `birch` and NEVER gets `orchard` (HIGH-2) — and
    //    unauthorized `/kubeconfig/orchard` returns 404 WITHOUT calling store.get_stream (MEDIUM-3).
    let req_user_b = "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-b\r\n\
         X-Forwarded-Groups: [all-staff],/kestrel/birch/gitops,[\"/kestrel/orchard/gitops\"]\r\n\r\n";
    let page_b = send_raw_http(addr, req_user_b).await;
    assert_eq!(page_b.status, 200);
    assert!(page_b.body.contains("data-stream=\"birch\""));
    assert!(!page_b.body.contains("orchard"));
    assert!(!page_b.body.contains("cedar"));
    assert!(!page_b.body.contains("linden"));

    let calls_before = store.get_stream_calls.load(Ordering::Relaxed);
    let user_b_orchard = send_raw_http(
        addr,
        "GET /kubeconfig/orchard HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-b\r\n\
         X-Forwarded-Groups: /kestrel/birch/gitops,[\"/kestrel/orchard/gitops\"]\r\n\r\n",
    )
    .await;
    assert_eq!(user_b_orchard.status, 404);
    assert_eq!(
        store.get_stream_calls.load(Ordering::Relaxed),
        calls_before,
        "unauthorized /kubeconfig/<stream> must fail closed before querying Kubernetes store"
    );

    // 5. User C (authenticated with zero matching groups) sees clean empty state with zero Stream leaks
    //    AND triggers ZERO Kubernetes API calls!
    let calls_before_c = store.get_stream_calls.load(Ordering::Relaxed);
    let page_c = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user-c\r\n\r\n",
    )
    .await;
    assert_eq!(page_c.status, 200);
    assert_eq!(
        store.get_stream_calls.load(Ordering::Relaxed),
        calls_before_c,
        "user with zero matching Stream groups must make zero Kubernetes API calls"
    );
    assert!(page_c.body.contains("No accessible Workspaces"));
    for hidden in ["orchard", "cedar", "birch", "detached-one", "linden"] {
        assert!(!page_c.body.contains(hidden));
    }

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn connect_server_escapes_xss_and_fails_closed_on_protocol_and_auth_faults() {
    let ca_orchard = sample_valid_cert_pem(1);
    let mut secrets = BTreeMap::new();
    secrets.insert(
        "orchard".to_owned(),
        build_mock_access_secret("orchard", &ca_orchard, "unused"),
    );
    let store = Arc::new(MockConnectStore {
        streams: vec![sample_record(
            "orchard",
            Lifecycle::Active,
            AccessMode::Gitops,
            false,
        )],
        secrets,
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let cfg = loopback_config(None, None, 8443);
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start(cfg, store, stop_rx).await.unwrap();
    let addr = server.local_addr();

    // 1. XSS payload in display username is strictly escaped; no custom identity CA arg in kubeconfig.
    let xss_resp = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-xss\r\n\
         X-Forwarded-Preferred-Username: <script>alert('xss')</script>\"&\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(xss_resp.status, 200);
    assert_security_headers(&xss_resp);
    assert!(!xss_resp.body.contains("<script>"));
    assert!(
        xss_resp
            .body
            .contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;&quot;&amp;")
    );
    assert!(
        xss_resp
            .body
            .contains("https://orchard.streams.kestrel.example.org:8443")
    );

    // 2. HEAD / and HEAD /kubeconfig/orchard return 200 with empty body and non-zero Content-Length.
    let head_resp = send_raw_http(
        addr,
        "HEAD /kubeconfig/orchard HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-head\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(head_resp.status, 200);
    assert!(head_resp.body.is_empty());
    let cl: usize = head_resp
        .headers
        .get("content-length")
        .unwrap()
        .parse()
        .unwrap();
    assert!(cl > 200);

    // 3. Missing X-Forwarded-User -> 401 Unauthorized (even if X-Forwarded-Groups is spoofed).
    let unauth = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(unauth.status, 401);
    assert_security_headers(&unauth);

    // 4. Duplicate X-Forwarded-User (both conflicting and identical) -> 400 Bad Request (MEDIUM-4).
    let conflict = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: alice\r\n\
         X-Forwarded-User: bob\r\n\r\n",
    )
    .await;
    assert_eq!(conflict.status, 400);

    let duplicate_same = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: alice\r\n\
         X-Forwarded-User: alice\r\n\r\n",
    )
    .await;
    assert_eq!(duplicate_same.status, 400);

    // 4b. Duplicate X-Forwarded-Groups -> 400 Bad Request (Fix 2, SPEC 5.8 item 3).
    let duplicate_groups = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: alice\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops\r\n\
         X-Forwarded-Groups: /kestrel/cedar/admin\r\n\r\n",
    )
    .await;
    assert_eq!(duplicate_groups.status, 400);

    // 4c. Unrelated >256-byte group and >512 unrelated groups alongside a valid Stream group -> 200 (Fix 3).
    let huge_group = format!("/corp/{}", "g".repeat(320));
    let long_group_resp = send_raw_http(
        addr,
        &format!(
            "GET / HTTP/1.1\r\n\
             Host: connect.streams.kestrel.example.org\r\n\
             X-Forwarded-User: alice\r\n\
             X-Forwarded-Groups: {huge_group},/kestrel/orchard/gitops\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(long_group_resp.status, 200);
    assert!(long_group_resp.body.contains("data-stream=\"orchard\""));

    let mut many_groups: Vec<String> = (0..600).map(|i| format!("corp-team-{i:03}")).collect();
    many_groups.push("/kestrel/orchard/gitops".to_owned());
    let many_groups_resp = send_raw_http(
        addr,
        &format!(
            "GET / HTTP/1.1\r\n\
             Host: connect.streams.kestrel.example.org\r\n\
             X-Forwarded-User: alice\r\n\
             X-Forwarded-Groups: {}\r\n\r\n",
            many_groups.join(",")
        ),
    )
    .await;
    assert_eq!(many_groups_resp.status, 200);
    assert!(many_groups_resp.body.contains("data-stream=\"orchard\""));

    // 4d. X-Forwarded-Groups exceeding overall 16 KiB bound -> 400 Bad Request.
    let over_groups = format!(
        "{},/kestrel/orchard/gitops",
        "x".repeat(workspace_controller::connect::MAX_GROUPS_HEADER_LEN + 1)
    );
    let over_groups_resp = send_raw_http(
        addr,
        &format!(
            "GET / HTTP/1.1\r\n\
             Host: connect.streams.kestrel.example.org\r\n\
             X-Forwarded-User: alice\r\n\
             X-Forwarded-Groups: {over_groups}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(over_groups_resp.status, 400);

    // 5. Bare LF line injection inside header section -> 400 Bad Request (MEDIUM-4).
    let bare_lf = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\n\
         X-Forwarded-User: alice\r\n\r\n",
    )
    .await;
    assert_eq!(bare_lf.status, 400);

    // 6. Space-before-colon header smuggling -> 400 Bad Request.
    let smuggle = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User : alice\r\n\r\n",
    )
    .await;
    assert_eq!(smuggle.status, 400);

    // 7. Non-GET/HEAD write methods -> 405 Method Not Allowed with Allow: GET, HEAD.
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let resp = send_raw_http(
            addr,
            &format!(
                "{method} / HTTP/1.1\r\n\
                 Host: connect.streams.kestrel.example.org\r\n\
                 Content-Length: 4\r\n\
                 X-Forwarded-User: alice\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(resp.status, 405, "{method} must be refused with 405");
        assert_eq!(
            resp.headers.get("allow").map(String::as_str),
            Some("GET, HEAD")
        );
    }

    // 8. Oversized request headers (>32 KiB) -> 431 Request Header Fields Too Large.
    let huge = "a".repeat(34 * 1024);
    let too_big = send_raw_http(
        addr,
        &format!(
            "GET / HTTP/1.1\r\n\
             Host: connect.streams.kestrel.example.org\r\n\
             X-Padding: {huge}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(too_big.status, 431);

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn connect_server_returns_503_when_store_unavailable() {
    let store = Arc::new(MockConnectStore {
        streams: Vec::new(),
        secrets: BTreeMap::new(),
        fail_get: true,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let cfg = loopback_config(None, None, 443);
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start(cfg, store, stop_rx).await.unwrap();
    let resp = send_raw_http(
        server.local_addr(),
        "GET / HTTP/1.1\r\n\
         Host: connect.streams.kestrel.example.org\r\n\
         X-Forwarded-User: sub-user\r\n\
         X-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(resp.status, 503);
    assert_security_headers(&resp);
    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
}

#[test]
fn serve_subsystems_loads_connect_in_standalone_mode_and_omits_when_disabled() {
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: ws-ctrl-sys\n\
             holderIdentity: pod-0\n\
             installationName: meridian-eu\n\
             webhookHmacSecret: synthetic-webhook-hmac-test-value\n",
        ),
        |_| None,
    )
    .unwrap();

    // Omitted connect -> Ok(None), zero impact on standalone.
    let base_env: BTreeMap<&str, &str> = BTreeMap::from([
        ("WORKSPACE_CONTROLLER_INSTALLATION_NAME", "meridian-eu"),
        ("WORKSPACE_CONTROLLER_FACTORY_NAME", "meridian"),
        ("WORKSPACE_CONTROLLER_LABEL_PREFIX", "ws.meridian.example"),
        (
            "WORKSPACE_CONTROLLER_GROUP_SCHEME",
            "/{factory}/{stream}/{role}",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
            "https://id.meridian.example.org/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
            "streams.meridian.example.org",
        ),
        (
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO",
            "https://git.meridian.example.org/meridian/declarations.git",
        ),
        ("WORKSPACE_CONTROLLER_GIT_PROVIDER", "forgejo"),
    ]);
    let disabled = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        base_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap();
    assert!(disabled.connect.is_none());

    // Standalone + connect enabled on loopback (zero kernel/SPIFFE vars!) -> Ok(Some(ConnectConfig)).
    let mut enabled_env = base_env.clone();
    enabled_env.insert("WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR", "127.0.0.1:8082");
    enabled_env.insert(
        "WORKSPACE_CONTROLLER_CONNECT_HOSTNAME",
        "portal.streams.meridian.example.org",
    );
    enabled_env.insert("WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT", "8443");
    let enabled = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        enabled_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap();
    let connect = enabled.connect.expect("connect config must load");
    assert!(connect.listen_addr().ip().is_loopback());
    assert_eq!(connect.listen_addr().port(), 8082);
    assert_eq!(
        connect.connect_hostname(),
        "portal.streams.meridian.example.org"
    );
    assert_eq!(connect.entry_port(), 8443);
    assert!(connect.rights_file().is_none());

    // Non-loopback connect bind (0.0.0.0 / pod IP) MUST fail closed (Fix 1).
    for non_loopback in ["0.0.0.0:8082", "10.0.0.5:8082", "[::]:8082"] {
        let mut bad_bind = base_env.clone();
        bad_bind.insert("WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR", non_loopback);
        assert!(
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
                bad_bind.get(k).map(|v| (*v).to_owned())
            })
            .is_err(),
            "non-loopback connect bind `{non_loopback}` must be refused fail-closed"
        );
    }

    // Partial connect tuning without CONNECT_LISTEN_ADDR -> fail closed.
    let mut partial_env = base_env;
    partial_env.insert(
        "WORKSPACE_CONTROLLER_CONNECT_HOSTNAME",
        "connect.streams.meridian.example.org",
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            partial_env.get(k).map(|v| (*v).to_owned())
        })
        .is_err()
    );
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_declaration_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst.join("streams")).unwrap();
    fs::copy(src.join("installation.yaml"), dst.join("installation.yaml")).unwrap();
    fs::copy(src.join("tombstones.yaml"), dst.join("tombstones.yaml")).unwrap();
    for entry in fs::read_dir(src.join("streams")).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            fs::copy(entry.path(), dst.join("streams").join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn declaration_check_validates_installation_connect_across_standalone_and_kernel_modes() {
    let fixtures = repo_root().join("fixtures");

    // 1. Standalone fixture with valid `installation.connect` passes `run_check`.
    {
        let root = temp_dir("ws-ux-1-sa-ok");
        let base = root.join("base");
        let head = root.join("head");
        copy_declaration_tree(&fixtures.join("standalone"), &base);
        copy_declaration_tree(&fixtures.join("standalone"), &head);
        let orig = fs::read_to_string(head.join("installation.yaml")).unwrap();
        let updated = format!(
            "{orig}\n  connect:\n    clientId: workspace-connect\n    hostname: portal.streams.meridian.example.org\n    entryPort: 443\n"
        );
        fs::write(head.join("installation.yaml"), updated).unwrap();
        let report = run_check(&CheckArgs {
            base,
            head,
            format: OutputFormat::Json,
            u18_matrix: None,
            host_k8s_minor: None,
        })
        .unwrap();
        assert_eq!(report.status, CheckStatus::Ok, "{report:?}");
        let _ = fs::remove_dir_all(&root);
    }

    // 2. Standalone fixture with `connect.rightsFile` fails closed (`connect-rights-file-requires-core`).
    {
        let root = temp_dir("ws-ux-1-sa-rf");
        let base = root.join("base");
        let head = root.join("head");
        copy_declaration_tree(&fixtures.join("standalone"), &base);
        copy_declaration_tree(&fixtures.join("standalone"), &head);
        let orig = fs::read_to_string(head.join("installation.yaml")).unwrap();
        let updated = format!(
            "{orig}\n  connect:\n    clientId: workspace-connect\n    rightsFile: enterprise/meridian.yaml\n"
        );
        fs::write(head.join("installation.yaml"), updated).unwrap();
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
                .any(|f| f.code == "connect-rights-file-requires-core"),
            "{:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 3. Kernel fixture (`nordwerk`) with `clientId` colliding with `controller.identityClientId`,
    //    `hostname` outside `entry.domain`, and `hostname` colliding with a Stream name fail closed.
    for (case, connect_yaml, expected_code) in [
        (
            "clientid-collides-controller",
            "  connect:\n    clientId: nordwerk-ws-controller\n",
            "connect-client-id-collision",
        ),
        (
            "clientid-collides-kernel-audience",
            "  connect:\n    clientId: nordwerk-kernel-api\n",
            "connect-client-id-collision",
        ),
        (
            "clientid-collides-stream-login",
            "  connect:\n    clientId: stream-lagerplanung-login\n",
            "connect-client-id-collision",
        ),
        (
            "hostname-outside-domain",
            "  connect:\n    clientId: workspace-connect\n    hostname: connect.other.example.org\n",
            "connect-hostname-outside-entry-domain",
        ),
        (
            "hostname-collides-stream",
            "  connect:\n    clientId: workspace-connect\n    hostname: lagerplanung.streams.nordwerk.example.org\n",
            "connect-hostname-stream-collision",
        ),
        (
            "rights-file-missing-in-repo",
            "  connect:\n    clientId: workspace-connect\n    rightsFile: enterprise/nordwerk.yaml\n",
            "connect-rights-file-missing",
        ),
        (
            "group-url-ipv4-query-bypass",
            "  connect:\n    clientId: workspace-connect\n    identityGroupUrlTemplate: https://169.254.169.254?group={group}\n",
            "ip-literal-url-forbidden",
        ),
        (
            "group-url-stream-svc-query-bypass",
            "  connect:\n    clientId: workspace-connect\n    identityGroupUrlTemplate: https://vc-alpha.stream-alpha.svc?x=1\n",
            "cross-stream-url-forbidden",
        ),
        (
            "group-url-traversal-query-bypass",
            "  connect:\n    clientId: workspace-connect\n    identityGroupUrlTemplate: https://id.nordwerk.example.org/groups/..?a=1\n",
            "url-path-traversal",
        ),
    ] {
        let root = temp_dir(&format!("ws-ux-1-{case}"));
        let base = root.join("base");
        let head = root.join("head");
        copy_declaration_tree(&fixtures.join("nordwerk"), &base);
        copy_declaration_tree(&fixtures.join("nordwerk"), &head);
        let orig = fs::read_to_string(head.join("installation.yaml")).unwrap();
        fs::write(
            head.join("installation.yaml"),
            format!("{orig}\n{connect_yaml}"),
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
        assert_eq!(report.status, CheckStatus::Failed, "case {case} must fail");
        assert!(
            report.findings.iter().any(|f| f.code == expected_code),
            "case {case}: expected `{expected_code}`, got {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[tokio::test]
async fn unified_portal_renders_role_gated_app_links_and_handles_paused_states() {
    use workspace_controller::budget::{BudgetStatusCache, StreamBudgetCard};
    use workspace_controller::connect::{ConnectStreamApplication, parse_connect_stream_namespace};
    use workspace_model::budgets::{BudgetCurrency, BudgetState};

    let mut orchard = sample_record("orchard", Lifecycle::Active, AccessMode::Gitops, true);
    orchard.applications = vec![
        ConnectStreamApplication {
            service: "board-ui".to_owned(),
            path: "/".to_owned(),
        },
        ConnectStreamApplication {
            service: "board-api".to_owned(),
            path: "/api/".to_owned(),
        },
    ];
    orchard.application_roles = vec!["planung".to_owned()];

    let mut cedar = sample_record("cedar", Lifecycle::Sleeping, AccessMode::Admin, false);
    cedar.applications = vec![ConnectStreamApplication {
        service: "dashboard".to_owned(),
        path: "/".to_owned(),
    }];
    cedar.application_roles = vec!["planung".to_owned()];

    let mut birch = sample_record("birch", Lifecycle::Active, AccessMode::Gitops, true);
    birch.applications = vec![ConnectStreamApplication {
        service: "board-ui".to_owned(),
        path: "/".to_owned(),
    }];
    birch.application_roles = vec!["planung".to_owned()];

    let store = Arc::new(MockConnectStore {
        streams: vec![orchard, cedar, birch],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let budget_cache = BudgetStatusCache::new();
    budget_cache.insert(
        StreamName::parse("birch").unwrap(),
        StreamBudgetCard {
            board_item: 42,
            allocation_key: "ALLOC-42".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(100_000),
            spent_cents: Some(100_000),
            provisional: false,
            state: BudgetState::Suspended,
        },
    );

    let cfg = loopback_config(None, None, 443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap()
        .with_connect_client_id(Some("workspace-connect".to_owned()))
        .unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start_with_budget_cache(cfg, store, budget_cache, stop_rx)
        .await
        .unwrap();
    let addr = server.local_addr();

    // 1. Caller with BOTH kubectl (`gitops`) and app (`planung`) groups sees clickable links for
    //    active `orchard`, paused badge (no broken link) for sleeping `cedar`, and suspended badge
    //    (no broken link) for budget-suspended `birch`.
    let resp_both = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u-1\r\nX-Forwarded-Groups: /kestrel/orchard/gitops,/kestrel/orchard/planung,/kestrel/cedar/planung,/kestrel/birch/planung\r\n\r\n",
    )
    .await;
    assert_eq!(resp_both.status, 200);
    assert_security_headers(&resp_both);
    assert!(
        resp_both
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org/\"")
    );
    assert!(
        resp_both
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org/api/\"")
    );
    assert!(resp_both.body.contains("rel=\"noopener noreferrer\""));
    assert!(resp_both.body.contains("popovertarget=\"identity-menu\""));
    assert!(
        resp_both
            .body
            .contains("<div id=\"identity-menu\" class=\"profile-popover\" popover=\"auto\"")
    );
    assert!(!resp_both.body.contains("<details class=\"profile-menu\">"));
    assert!(
        resp_both
            .body
            .contains("<input type=\"checkbox\" id=\"sidebar-toggle\"")
    );
    assert!(resp_both.body.contains("href=\"#stream-orchard\""));
    assert!(
        resp_both
            .body
            .contains("href=\"https://id.kestrel.example.org/realms/kestrel/account\"")
    );
    assert!(
        resp_both
            .body
            .contains("href=\"/oauth2/sign_out?rd=https%3A%2F%2Fid.kestrel.example.org")
    );
    assert!(resp_both.body.contains("client_id%3Dworkspace-connect"));
    assert!(resp_both.body.contains("/kestrel/orchard/planung"));
    assert!(resp_both.body.contains("href=\"/kubeconfig/orchard\""));
    assert!(resp_both.body.contains("paused (sleeping)"));
    assert!(
        !resp_both
            .body
            .contains("href=\"https://cedar.apps.kestrel.example.org/\"")
    );
    assert!(resp_both.body.contains("suspended (budget)"));
    assert!(
        !resp_both
            .body
            .contains("href=\"https://birch.apps.kestrel.example.org/\"")
    );
    assert!(!resp_both.body.contains("<script"));

    // 2. Caller with ONLY kubectl group (`gitops`) and NO `planung` role sees kubeconfig,
    //    ZERO app launch links.
    let resp_kubectl_only = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u-2\r\nX-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(resp_kubectl_only.status, 200);
    assert_security_headers(&resp_kubectl_only);
    assert!(
        resp_kubectl_only
            .body
            .contains("href=\"/kubeconfig/orchard\"")
    );
    assert!(
        !resp_kubectl_only
            .body
            .contains("orchard.apps.kestrel.example.org")
    );
    assert!(!resp_kubectl_only.body.contains("Applications"));

    // 3. App-only business user holding ONLY `/kestrel/orchard/planung` sees clickable launch link,
    //    ZERO kubeconfig button / kubectl command, and gets 404 on `/kubeconfig/orchard`.
    let resp_app_only = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u-3\r\nX-Forwarded-Groups: /kestrel/orchard/planung\r\n\r\n",
    )
    .await;
    assert_eq!(resp_app_only.status, 200);
    assert_security_headers(&resp_app_only);
    assert!(
        resp_app_only
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org/\"")
    );
    assert!(
        resp_app_only
            .body
            .contains("popovertarget=\"identity-menu\"")
    );
    assert!(
        resp_app_only
            .body
            .contains("id=\"identity-menu\" class=\"profile-popover\" popover=\"auto\"")
    );
    assert!(resp_app_only.body.contains("href=\"/oauth2/sign_out?rd="));
    assert!(!resp_app_only.body.contains("Download kubeconfig"));
    assert!(!resp_app_only.body.contains("/kubeconfig/orchard"));
    assert!(!resp_app_only.body.contains("/kestrel/orchard/gitops"));

    let resp_kubeconfig_denied = send_raw_http(
        addr,
        "GET /kubeconfig/orchard HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u-3\r\nX-Forwarded-Groups: /kestrel/orchard/planung\r\n\r\n",
    )
    .await;
    assert_eq!(resp_kubeconfig_denied.status, 404);

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;

    // 4. Non-443 entry port includes explicit `:<port>` on launch links.
    let store_port = Arc::new(MockConnectStore {
        streams: vec![{
            let mut s = sample_record("orchard", Lifecycle::Active, AccessMode::Gitops, true);
            s.applications = vec![ConnectStreamApplication {
                service: "board-ui".to_owned(),
                path: "/".to_owned(),
            }];
            s.application_roles = vec!["planung".to_owned()];
            s
        }],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let cfg_port = loopback_config(None, None, 8443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap();
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let server2 = ConnectServer::start(cfg_port, store_port, stop_rx2)
        .await
        .unwrap();
    let resp_port = send_raw_http(
        server2.local_addr(),
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u-4\r\nX-Forwarded-Groups: /kestrel/orchard/planung\r\n\r\n",
    )
    .await;
    assert_eq!(resp_port.status, 200);
    assert!(
        resp_port
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org:8443/\"")
    );
    let _ = stop_tx2.send(true);
    server2.join(Duration::from_secs(2)).await;

    // 5. Namespace annotation parser fails closed on `/oauth2/` or traversal injection.
    let mut labels = std::collections::BTreeMap::new();
    labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
    labels.insert(
        "ws.kestrel.example/installation".to_owned(),
        "kestrel-eu".to_owned(),
    );
    labels.insert(
        "ws.kestrel.example/lifecycle".to_owned(),
        "active".to_owned(),
    );
    labels.insert("ws.kestrel.example/access".to_owned(), "gitops".to_owned());
    labels.insert(
        "ws.kestrel.example/uses-kernel".to_owned(),
        "true".to_owned(),
    );
    labels.insert(
        "ws.kestrel.example/applications".to_owned(),
        "true".to_owned(),
    );

    let mut bad_anns = std::collections::BTreeMap::new();
    bad_anns.insert(
        "ws.kestrel.example/applications-json".to_owned(),
        r#"[{"service":"board-ui","path":"/oauth2/evil/"}]"#.to_owned(),
    );
    bad_anns.insert(
        "ws.kestrel.example/application-roles-json".to_owned(),
        r#"["planung"]"#.to_owned(),
    );
    let bad_ns = k8s_openapi::api::core::v1::Namespace {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some("stream-orchard".to_owned()),
            labels: Some(labels),
            annotations: Some(bad_anns),
            ..Default::default()
        },
        ..Default::default()
    };
    let parsed = parse_connect_stream_namespace(
        "kestrel-eu",
        "ws.kestrel.example/stream",
        "ws.kestrel.example/installation",
        "ws.kestrel.example/lifecycle",
        "ws.kestrel.example/access",
        "ws.kestrel.example/uses-kernel",
        &bad_ns,
    )
    .unwrap();
    assert!(parsed.applications.is_empty());
    assert!(parsed.application_roles.is_empty());
}

#[tokio::test]
async fn connect_server_ws_ux3a_terminal_portal_launch_links_badges_and_isolation() {
    use workspace_controller::budget::{BudgetStatusCache, StreamBudgetCard};
    use workspace_controller::connect::{ConnectStreamTerminal, parse_connect_stream_namespace};
    use workspace_model::budgets::{BudgetCurrency, BudgetState};

    let mk_terminal = |path: &str| ConnectStreamTerminal {
        service: "terminal-broker".to_owned(),
        path: path.to_owned(),
        roles: vec!["dev".to_owned()],
        allow_native_attach: true,
        cockpit_split_pane: true,
        desktop: None,
    };

    let mut orchard = sample_record("orchard", Lifecycle::Active, AccessMode::Gitops, true);
    orchard.terminal = Some(mk_terminal("/terminal/"));

    let mut cedar = sample_record("cedar", Lifecycle::Sleeping, AccessMode::Admin, false);
    cedar.terminal = Some(mk_terminal("/terminal/"));

    let mut birch = sample_record("birch", Lifecycle::Active, AccessMode::Gitops, true);
    birch.terminal = Some(mk_terminal("/workbench/"));

    let mut maple = sample_record("maple", Lifecycle::Active, AccessMode::Gitops, false);
    maple.applications = vec![workspace_controller::connect::ConnectStreamApplication {
        service: "ui-http".to_owned(),
        path: "/ui/".to_owned(),
    }];
    maple.application_roles = vec!["app-user".to_owned(), "dev".to_owned()];
    maple.terminal = Some(mk_terminal("/terminal/"));

    let store = Arc::new(MockConnectStore {
        streams: vec![orchard, cedar, birch, maple],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let budget_cache = BudgetStatusCache::new();
    budget_cache.insert(
        StreamName::parse("birch").unwrap(),
        StreamBudgetCard {
            board_item: 55,
            allocation_key: "ALLOC-55".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(100_000),
            spent_cents: Some(100_000),
            provisional: false,
            state: BudgetState::Suspended,
        },
    );

    let cfg = loopback_config(None, None, 443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = ConnectServer::start_with_budget_cache(cfg, store, budget_cache, stop_rx)
        .await
        .unwrap();
    let addr = server.local_addr();

    // 1. Authorized terminal caller across active (clickable), sleeping (paused badge),
    //    and budget-suspended (suspended badge).
    let resp_auth = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-1\r\nX-Forwarded-Groups: /kestrel/orchard/gitops,/kestrel/orchard/dev,/kestrel/cedar/dev,/kestrel/birch/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_auth.status, 200);
    assert_security_headers(&resp_auth);
    assert!(
        resp_auth
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org/terminal/\"")
    );
    assert!(resp_auth.body.contains("Open Terminal"));
    assert!(resp_auth.body.contains("rel=\"noopener noreferrer\""));
    assert!(resp_auth.body.contains("paused (sleeping)"));
    assert!(
        !resp_auth
            .body
            .contains("href=\"https://cedar.apps.kestrel.example.org/terminal/\"")
    );
    assert!(resp_auth.body.contains("suspended (budget)"));
    assert!(
        !resp_auth
            .body
            .contains("href=\"https://birch.apps.kestrel.example.org/workbench/\"")
    );
    assert!(!resp_auth.body.contains("<script"));

    // 2. Caller with ONLY kubectl group (`gitops`), NOT `terminal.roles`, sees ZERO terminal link.
    let resp_no_term_role = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: ops-2\r\nX-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(resp_no_term_role.status, 200);
    assert!(
        resp_no_term_role
            .body
            .contains("href=\"/kubeconfig/orchard\"")
    );
    assert!(!resp_no_term_role.body.contains("Open Terminal"));
    assert!(!resp_no_term_role.body.contains("Interactive Terminal"));

    // 3. Terminal-only caller (NO admin/gitops) sees terminal launch link, ZERO kubeconfig, and 404 on /kubeconfig/.
    let resp_term_only = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-3\r\nX-Forwarded-Groups: /kestrel/orchard/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_term_only.status, 200);
    assert_security_headers(&resp_term_only);
    assert!(
        resp_term_only
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org/terminal/\"")
    );
    assert!(resp_term_only.body.contains("Open Terminal"));
    assert!(
        resp_term_only
            .body
            .contains("<span class=\"fx-chip\">terminal</span>")
    );
    assert!(!resp_term_only.body.contains("Download kubeconfig"));
    assert!(!resp_term_only.body.contains("/kubeconfig/orchard"));

    let resp_kube_404 = send_raw_http(
        addr,
        "GET /kubeconfig/orchard HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-3\r\nX-Forwarded-Groups: /kestrel/orchard/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_kube_404.status, 404);

    // 3b. App-only caller on a Stream (`maple`) declaring BOTH applications (applicationRoles: [app-user, dev])
    //     and terminal (roles: [dev]) sees the application link ONLY, ZERO Open Terminal link, and 404 on /kubeconfig/.
    let resp_app_only = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: app-only-5\r\nX-Forwarded-Groups: /kestrel/maple/app-user\r\n\r\n",
    )
    .await;
    assert_eq!(resp_app_only.status, 200);
    assert_security_headers(&resp_app_only);
    assert!(
        resp_app_only
            .body
            .contains("href=\"https://maple.apps.kestrel.example.org/ui/\"")
    );
    assert!(!resp_app_only.body.contains("Open Terminal"));
    assert!(!resp_app_only.body.contains("Interactive Terminal"));
    assert!(!resp_app_only.body.contains("Download kubeconfig"));
    let resp_app_only_kube = send_raw_http(
        addr,
        "GET /kubeconfig/maple HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: app-only-5\r\nX-Forwarded-Groups: /kestrel/maple/app-user\r\n\r\n",
    )
    .await;
    assert_eq!(resp_app_only_kube.status, 404);

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;

    // 4. Non-443 entryPort includes explicit `:8443` on terminal launch URL.
    let store_port = Arc::new(MockConnectStore {
        streams: vec![{
            let mut s = sample_record("orchard", Lifecycle::Active, AccessMode::Gitops, false);
            s.terminal = Some(mk_terminal("/terminal/"));
            s
        }],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let cfg_port = loopback_config(None, None, 8443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap();
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let server2 = ConnectServer::start(cfg_port, store_port, stop_rx2)
        .await
        .unwrap();
    let resp_port = send_raw_http(
        server2.local_addr(),
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-4\r\nX-Forwarded-Groups: /kestrel/orchard/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_port.status, 200);
    assert!(
        resp_port
            .body
            .contains("href=\"https://orchard.apps.kestrel.example.org:8443/terminal/\"")
    );
    let _ = stop_tx2.send(true);
    server2.join(Duration::from_secs(2)).await;

    // 5. Namespace annotation parser parses valid terminal-json and fails closed on tampered payloads.
    let mut base_labels = std::collections::BTreeMap::new();
    base_labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
    base_labels.insert(
        "ws.kestrel.example/installation".to_owned(),
        "kestrel-eu".to_owned(),
    );
    base_labels.insert(
        "ws.kestrel.example/lifecycle".to_owned(),
        "active".to_owned(),
    );
    base_labels.insert("ws.kestrel.example/access".to_owned(), "gitops".to_owned());
    base_labels.insert(
        "ws.kestrel.example/uses-kernel".to_owned(),
        "false".to_owned(),
    );
    base_labels.insert("ws.kestrel.example/terminal".to_owned(), "true".to_owned());

    let valid_json = r#"{"allowNativeAttach":true,"cockpitSplitPane":false,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev","ops"],"service":"terminal-broker","warmPoolSize":3}"#;
    let mk_ns = |labels: BTreeMap<String, String>, term_json: &str| {
        let mut anns = BTreeMap::new();
        anns.insert(
            "ws.kestrel.example/terminal-json".to_owned(),
            term_json.to_owned(),
        );
        k8s_openapi::api::core::v1::Namespace {
            metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                name: Some("stream-orchard".to_owned()),
                labels: Some(labels),
                annotations: Some(anns),
                ..Default::default()
            },
            ..Default::default()
        }
    };

    let parsed_ok = parse_connect_stream_namespace(
        "kestrel-eu",
        "ws.kestrel.example/stream",
        "ws.kestrel.example/installation",
        "ws.kestrel.example/lifecycle",
        "ws.kestrel.example/access",
        "ws.kestrel.example/uses-kernel",
        &mk_ns(base_labels.clone(), valid_json),
    )
    .unwrap();
    let parsed_term = parsed_ok.terminal.unwrap();
    assert_eq!(parsed_term.service, "terminal-broker");
    assert_eq!(parsed_term.path, "/terminal/");
    assert_eq!(parsed_term.roles, vec!["dev".to_owned(), "ops".to_owned()]);
    assert!(parsed_term.allow_native_attach);
    assert!(!parsed_term.cockpit_split_pane);

    for bad_json in [
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/oauth2/evil/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/../","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"mcp-ingress","warmPoolSize":3}"#,
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":2,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":1}"#,
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":2,"maxTotalSessions":2,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3,"extra":1}"#,
    ] {
        let parsed_bad = parse_connect_stream_namespace(
            "kestrel-eu",
            "ws.kestrel.example/stream",
            "ws.kestrel.example/installation",
            "ws.kestrel.example/lifecycle",
            "ws.kestrel.example/access",
            "ws.kestrel.example/uses-kernel",
            &mk_ns(base_labels.clone(), bad_json),
        )
        .unwrap();
        assert!(
            parsed_bad.terminal.is_none(),
            "tampered terminal-json must fail closed: {bad_json}"
        );
    }
}

#[tokio::test]
async fn connect_server_ws_ux4a_workspace_first_portal_desktop_and_kubectl_drawer() {
    use workspace_controller::budget::{BudgetStatusCache, StreamBudgetCard};
    use workspace_controller::connect::{
        ConnectStreamApplication, ConnectStreamDesktop, ConnectStreamTerminal,
        parse_connect_stream_namespace,
    };
    use workspace_model::budgets::{BudgetCurrency, BudgetState};
    use workspace_model::declarations::{
        DesktopCodexMode, DesktopRoutingJudge, DesktopStorageMode, DesktopWorkVolumeMode,
    };
    use workspace_model::domain::RuntimeKind;

    let mk_desktop = |enabled: bool, path: &str| ConnectStreamDesktop {
        enabled,
        path: path.to_owned(),
        codex_mode: DesktopCodexMode::Pod,
        storage_mode: DesktopStorageMode::Ephemeral,
        routing_judge: DesktopRoutingJudge::TableOnly,
        work_volume_mode: DesktopWorkVolumeMode::PersistentPerUser,
        work_volume_size: Some("20Gi".to_owned()),
    };

    let mk_terminal_with_desktop = |desktop: Option<ConnectStreamDesktop>| ConnectStreamTerminal {
        service: "terminal-broker".to_owned(),
        path: "/terminal/".to_owned(),
        roles: vec!["dev".to_owned()],
        allow_native_attach: true,
        cockpit_split_pane: true,
        desktop,
    };

    let mut meadow = sample_record("meadow", Lifecycle::Active, AccessMode::Gitops, false);
    meadow.runtime = Some(RuntimeKind::Sandboxed);
    meadow.application_roles = vec!["app-user".to_owned(), "dev".to_owned()];
    meadow.applications = vec![ConnectStreamApplication {
        service: "docs-ui".to_owned(),
        path: "/docs/".to_owned(),
    }];
    meadow.terminal = Some(mk_terminal_with_desktop(Some(mk_desktop(
        true,
        "/desktop/",
    ))));

    let mut disabled_desk =
        sample_record("term-only", Lifecycle::Active, AccessMode::Gitops, false);
    disabled_desk.terminal = Some(mk_terminal_with_desktop(Some(mk_desktop(
        false,
        "/desktop/",
    ))));

    let mut sleeping_meadow = sample_record(
        "sleep-meadow",
        Lifecycle::Sleeping,
        AccessMode::Gitops,
        false,
    );
    sleeping_meadow.terminal = Some(mk_terminal_with_desktop(Some(mk_desktop(
        true,
        "/desktop/",
    ))));

    let mut suspended_meadow =
        sample_record("susp-meadow", Lifecycle::Active, AccessMode::Gitops, false);
    suspended_meadow.terminal = Some(mk_terminal_with_desktop(Some(mk_desktop(
        true,
        "/desktop/",
    ))));

    let store = Arc::new(MockConnectStore {
        streams: vec![meadow, disabled_desk, sleeping_meadow, suspended_meadow],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let budget_cache = BudgetStatusCache::new();
    budget_cache.insert(
        StreamName::parse("susp-meadow").unwrap(),
        StreamBudgetCard {
            board_item: 42,
            allocation_key: "ALLOC-42".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(50_000),
            spent_cents: Some(50_000),
            provisional: false,
            state: BudgetState::Suspended,
        },
    );

    let cfg = loopback_config(None, None, 443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server =
        ConnectServer::start_with_budget_cache(cfg, Arc::clone(&store), budget_cache, stop_rx)
            .await
            .unwrap();
    let addr = server.local_addr();

    // 1. Caller with BOTH gitops AND dev sees workspace-first hero actions (Open Desktop primary,
    //    Open Terminal, Open docs-ui), metadata chips, AND collapsible `<details class="kubectl-drawer">`.
    let resp_full = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: full-1\r\nX-Forwarded-Groups: /kestrel/meadow/gitops,/kestrel/meadow/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_full.status, 200);
    assert_security_headers(&resp_full);
    assert!(!resp_full.body.contains("<script"));
    assert!(resp_full.body.contains("Accessible Workspaces"));
    assert!(
        resp_full
            .body
            .contains("href=\"https://meadow.apps.kestrel.example.org/desktop/\"")
    );
    assert!(resp_full.body.contains("Open Desktop"));
    assert!(resp_full.body.contains("Open Terminal"));
    assert!(resp_full.body.contains("Open docs-ui"));
    assert!(resp_full.body.contains("sandboxed"));
    assert!(resp_full.body.contains("desktop: hybrid"));
    assert!(resp_full.body.contains("codexMode: pod"));
    assert!(resp_full.body.contains("storage: persistent (20Gi)"));
    assert!(
        resp_full
            .body
            .contains("<details class=\"kubectl-drawer\">")
    );
    assert!(resp_full.body.contains("href=\"/kubeconfig/meadow\""));
    assert!(!contains_forbidden_secret_marker(&resp_full.body));
    // O(k) targeted lookup: only 1 stream (`meadow`) queried, never unrelated streams.
    assert_eq!(store.get_stream_calls.load(Ordering::Relaxed), 1);

    // 2. Non-kubectl caller (`/kestrel/meadow/dev`) sees Desktop + Terminal + App hero CTAs,
    //    ZERO kubectl drawer, ZERO kubectl quickstart prose, and 404 on `/kubeconfig/meadow`.
    let resp_dev = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-2\r\nX-Forwarded-Groups: /kestrel/meadow/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_dev.status, 200);
    assert_security_headers(&resp_dev);
    let resp_dev_markup = resp_dev
        .body
        .split_once("</style>")
        .expect("connect portal HTML must contain style block")
        .1;
    assert!(resp_dev_markup.contains("Open Desktop"));
    assert!(resp_dev_markup.contains("Open Terminal"));
    assert!(resp_dev_markup.contains("Open docs-ui"));
    assert!(!resp_dev_markup.contains("<details class=\"kubectl-drawer\""));
    assert!(!resp_dev_markup.contains("kubectl"));
    assert!(!resp_dev_markup.contains("/kubeconfig/meadow"));
    let resp_dev_kube = send_raw_http(
        addr,
        "GET /kubeconfig/meadow HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-2\r\nX-Forwarded-Groups: /kestrel/meadow/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_dev_kube.status, 404);

    // 3. App-only caller (`/kestrel/meadow/app-user`) MUST NOT see Open Desktop or Open Terminal.
    let resp_app_only = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: app-3\r\nX-Forwarded-Groups: /kestrel/meadow/app-user\r\n\r\n",
    )
    .await;
    assert_eq!(resp_app_only.status, 200);
    let resp_app_markup = resp_app_only
        .body
        .split_once("</style>")
        .expect("connect portal HTML must contain style block")
        .1;
    assert!(resp_app_markup.contains("Open docs-ui"));
    assert!(!resp_app_markup.contains("Open Desktop"));
    assert!(!resp_app_markup.contains("Open Terminal"));
    assert!(!resp_app_markup.contains("<details class=\"kubectl-drawer\""));

    // 4. `desktop.enabled == false` never renders Open Desktop (only Open Terminal).
    let resp_disabled = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-4\r\nX-Forwarded-Groups: /kestrel/term-only/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_disabled.status, 200);
    assert!(resp_disabled.body.contains("Open Terminal"));
    assert!(!resp_disabled.body.contains("Open Desktop"));
    assert!(!resp_disabled.body.contains("desktop: hybrid"));

    // 5. Sleeping & budget-suspended Streams render paused/suspended badges instead of clickable Desktop links.
    let resp_inactive = send_raw_http(
        addr,
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-5\r\nX-Forwarded-Groups: /kestrel/sleep-meadow/dev,/kestrel/susp-meadow/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_inactive.status, 200);
    assert!(!resp_inactive.body.contains("Open Desktop"));
    assert!(!resp_inactive.body.contains("Open Terminal"));
    assert!(resp_inactive.body.contains("paused (sleeping)"));
    assert!(resp_inactive.body.contains("suspended (budget)"));

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;

    // 6. Non-443 entryPort includes `:8443` in desktop launch URL.
    let mut port_meadow = sample_record("meadow", Lifecycle::Active, AccessMode::Gitops, false);
    port_meadow.terminal = Some(mk_terminal_with_desktop(Some(mk_desktop(
        true,
        "/desktop/",
    ))));
    let store_port = Arc::new(MockConnectStore {
        streams: vec![port_meadow],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });
    let cfg_port = loopback_config(None, None, 8443)
        .with_app_domain(Some("apps.kestrel.example.org".to_owned()))
        .unwrap();
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let server2 = ConnectServer::start(cfg_port, store_port, stop_rx2)
        .await
        .unwrap();
    let resp_port = send_raw_http(
        server2.local_addr(),
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: dev-6\r\nX-Forwarded-Groups: /kestrel/meadow/dev\r\n\r\n",
    )
    .await;
    assert_eq!(resp_port.status, 200);
    assert!(
        resp_port
            .body
            .contains("href=\"https://meadow.apps.kestrel.example.org:8443/desktop/\"")
    );
    let _ = stop_tx2.send(true);
    server2.join(Duration::from_secs(2)).await;

    // 7. Namespace annotation parser validates `desktop` inside `terminal-json` + `runtime` label
    //    and fails closed on every tampered desktop payload.
    let mut labels = BTreeMap::new();
    labels.insert("ws.kestrel.example/stream".to_owned(), "meadow".to_owned());
    labels.insert(
        "ws.kestrel.example/installation".to_owned(),
        "kestrel-eu".to_owned(),
    );
    labels.insert(
        "ws.kestrel.example/lifecycle".to_owned(),
        "active".to_owned(),
    );
    labels.insert("ws.kestrel.example/access".to_owned(), "gitops".to_owned());
    labels.insert(
        "ws.kestrel.example/uses-kernel".to_owned(),
        "false".to_owned(),
    );
    labels.insert(
        "ws.kestrel.example/runtime".to_owned(),
        "sandboxed".to_owned(),
    );
    labels.insert("ws.kestrel.example/terminal".to_owned(), "true".to_owned());

    let mk_ns = |term_json: &str| {
        let mut anns = BTreeMap::new();
        anns.insert(
            "ws.kestrel.example/terminal-json".to_owned(),
            term_json.to_owned(),
        );
        k8s_openapi::api::core::v1::Namespace {
            metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
                name: Some("stream-meadow".to_owned()),
                labels: Some(labels.clone()),
                annotations: Some(anns),
                ..Default::default()
            },
            ..Default::default()
        }
    };

    let valid_desktop_json = r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"tab","enabled":true,"path":"/desktop/","routingJudge":"table-only","storageMode":"browser-cache","workVolume":{"mode":"persistent-per-user","size":"20Gi"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#;
    let parsed_ok = parse_connect_stream_namespace(
        "kestrel-eu",
        "ws.kestrel.example/stream",
        "ws.kestrel.example/installation",
        "ws.kestrel.example/lifecycle",
        "ws.kestrel.example/access",
        "ws.kestrel.example/uses-kernel",
        &mk_ns(valid_desktop_json),
    )
    .unwrap();
    assert_eq!(parsed_ok.runtime, Some(RuntimeKind::Sandboxed));
    let parsed_desk = parsed_ok
        .terminal
        .expect("terminal must parse")
        .desktop
        .expect("desktop must parse");
    assert!(parsed_desk.enabled);
    assert_eq!(parsed_desk.path, "/desktop/");
    assert_eq!(parsed_desk.codex_mode, DesktopCodexMode::Tab);
    assert_eq!(parsed_desk.storage_mode, DesktopStorageMode::BrowserCache);
    assert_eq!(parsed_desk.routing_judge, DesktopRoutingJudge::TableOnly);
    assert_eq!(
        parsed_desk.work_volume_mode,
        DesktopWorkVolumeMode::PersistentPerUser
    );
    assert_eq!(parsed_desk.work_volume_size.as_deref(), Some("20Gi"));

    for bad_json in [
        // desktop.enabled == false inside annotation is rejected fail-closed (annotation omits disabled desktop).
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":false,"path":"/desktop/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"ephemeral"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        // root path "/" forbidden.
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":true,"path":"/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"ephemeral"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        // overlapping path with terminal.path.
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":true,"path":"/terminal/desktop/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"ephemeral"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        // ephemeral workVolume with size rejected.
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":true,"path":"/desktop/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"ephemeral","size":"10Gi"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        // persistent-per-user out-of-range size rejected.
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":true,"path":"/desktop/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"persistent-per-user","size":"200Gi"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
        // extra unknown key inside desktop object rejected.
        r#"{"allowNativeAttach":true,"cockpitSplitPane":true,"desktop":{"codexMode":"pod","enabled":true,"extra":1,"path":"/desktop/","routingJudge":"table-only","storageMode":"ephemeral","workVolume":{"mode":"ephemeral"}},"idleTimeoutMinutes":60,"maxSessionsPerUser":4,"maxTotalSessions":16,"path":"/terminal/","roles":["dev"],"service":"terminal-broker","warmPoolSize":3}"#,
    ] {
        let parsed_bad = parse_connect_stream_namespace(
            "kestrel-eu",
            "ws.kestrel.example/stream",
            "ws.kestrel.example/installation",
            "ws.kestrel.example/lifecycle",
            "ws.kestrel.example/access",
            "ws.kestrel.example/uses-kernel",
            &mk_ns(bad_json),
        )
        .unwrap();
        assert!(
            parsed_bad.terminal.is_none(),
            "tampered desktop terminal-json must fail closed: {bad_json}"
        );
    }
}

#[tokio::test]
async fn connect_components_env_http_and_declaration_check_end_to_end() {
    // 1. Env loading (`WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON`) positive & fail-closed cases.
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: ws-ctrl-sys\n\
             holderIdentity: pod-0\n\
             installationName: meridian-eu\n\
             webhookHmacSecret: synthetic-webhook-hmac-test-value\n",
        ),
        |_| None,
    )
    .unwrap();
    let base_env: BTreeMap<&str, &str> = BTreeMap::from([
        ("WORKSPACE_CONTROLLER_FACTORY_NAME", "meridian"),
        ("WORKSPACE_CONTROLLER_LABEL_PREFIX", "ws.meridian.example"),
        (
            "WORKSPACE_CONTROLLER_GROUP_SCHEME",
            "/{factory}/{stream}/{role}",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
            "https://id.meridian.example.org/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
            "streams.meridian.example.org",
        ),
        (
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO",
            "https://git.meridian.example.org/meridian/declarations.git",
        ),
        ("WORKSPACE_CONTROLLER_GIT_PROVIDER", "forgejo"),
    ]);

    // Components env set without LISTEN_ADDR fails closed.
    {
        let mut partial = base_env.clone();
        partial.insert(
            "WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON",
            r#"[{"id":"catalog","label":"Catalog","url":"https://catalog.meridian.example.org/"}]"#,
        );
        assert!(
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
                partial.get(k).map(|v| (*v).to_owned())
            })
            .is_err()
        );
    }

    // Valid populated components JSON parses cleanly.
    let valid_json = r#"[{"id":"catalog","label":"Rules & Standards","url":"https://portal.apps.meridian.example.org/catalog/","description":"Browse signed policies.","category":"Governance"},{"id":"ledger","label":"Ledger","url":"https://ledger.meridian.example.org:8443/overview"}]"#;
    {
        let mut env = base_env.clone();
        env.insert("WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR", "127.0.0.1:8082");
        env.insert("WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON", valid_json);
        let loaded = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            env.get(k).map(|v| (*v).to_owned())
        })
        .unwrap()
        .connect
        .expect("connect config must load");
        assert_eq!(loaded.components().len(), 2);
        assert_eq!(loaded.components()[0].id, "catalog");
        assert_eq!(loaded.components()[0].label, "Rules & Standards");
        assert_eq!(
            loaded.components()[0].description.as_deref(),
            Some("Browse signed policies.")
        );
        assert_eq!(
            loaded.components()[0].category.as_deref(),
            Some("Governance")
        );
        assert_eq!(loaded.components()[1].id, "ledger");
        assert!(loaded.components()[1].description.is_none());
        assert!(loaded.components()[1].category.is_none());
    }

    // Empty JSON array `[]` yields zero components cleanly.
    assert!(parse_connect_components_json("[]").unwrap().is_empty());

    // Oversized JSON payload (>48 KiB) fails closed.
    let oversized = format!(
        r#"[{{"id":"catalog","label":"Catalog","url":"https://catalog.example.org/{}"}}]"#,
        "a".repeat(MAX_CONNECT_COMPONENTS_JSON_BYTES)
    );
    assert!(parse_connect_components_json(&oversized).is_err());

    // >16 components fails closed.
    let seventeen = format!(
        "[{}]",
        (0..17)
            .map(|i| format!(
                r#"{{"id":"comp-{i}","label":"Comp {i}","url":"https://c{i}.example.org/"}}"#
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(parse_connect_components_json(&seventeen).is_err());

    // Malformed / unsafe JSON entries fail closed.
    for bad_json in [
        "not-json",
        "{}",
        r#"[123]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/","extra":true}]"#,
        r#"[{"id":"catalog","id":"other","label":"Catalog","url":"https://a.example.org/"}]"#,
        r#"[{"id":"catalog","label":"A","url":"https://a.example.org/"},{"id":"catalog","label":"B","url":"https://b.example.org/"}]"#,
        r#"[{"id":"Bad_Id","label":"Catalog","url":"https://a.example.org/"}]"#,
        r#"[{"id":"client-key-data","label":"Catalog","url":"https://a.example.org/"}]"#,
        r#"[{"id":"catalog","label":" Leading","url":"https://a.example.org/"}]"#,
        r#"[{"id":"catalog","label":"Rotate API token: monthly","url":"https://a.example.org/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/id_token/callback"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/","description":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/","category":"access_token"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"http://a.example.org/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://localhost/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://app.localhost/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://169.254.169.254/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://127.1/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.0x/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://svc.stream-alpha.svc/"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/x/../y"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/%2fadmin"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/?q=1"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/#frag"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/'q'"}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/","description":null}]"#,
        r#"[{"id":"catalog","label":"Catalog","url":"https://a.example.org/","category":null}]"#,
    ] {
        assert!(
            parse_connect_components_json(bad_json).is_err(),
            "expected fail-closed error for {bad_json}"
        );
    }

    // 2. Live loopback HTTP ConnectServer renders components cleanly alongside Streams (and when
    //    caller has zero Streams), while preserving strict CSP and zero dead links when empty.
    let store = Arc::new(MockConnectStore {
        streams: vec![sample_record(
            "orchard",
            Lifecycle::Active,
            AccessMode::Gitops,
            false,
        )],
        secrets: BTreeMap::new(),
        fail_get: false,
        get_stream_calls: AtomicU64::new(0),
        get_ca_calls: AtomicU64::new(0),
    });

    // 2a. Without components -> zero component DOM.
    let cfg_empty = loopback_config(None, None, 443);
    let (stop_tx0, stop_rx0) = watch::channel(false);
    let server0 = ConnectServer::start(cfg_empty, Arc::clone(&store), stop_rx0)
        .await
        .unwrap();
    let resp_empty = send_raw_http(
        server0.local_addr(),
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u0\r\nX-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(resp_empty.status, 200);
    assert_eq!(
        resp_empty
            .headers
            .get("content-security-policy")
            .map(String::as_str),
        Some(CONNECT_HTML_CSP)
    );
    let empty_body_after_style = resp_empty.body.split_once("</style>").unwrap().1;
    assert!(!empty_body_after_style.contains("installation-components"));
    assert!(!empty_body_after_style.contains("fx-nav-comp"));
    let _ = stop_tx0.send(true);
    server0.join(Duration::from_secs(2)).await;

    // 2b. With components -> rendered strictly for callers holding at least one authorized Stream
    //     group in this installation; omitted for zero-group and foreign-factory callers.
    let cfg_comp = loopback_config(None, None, 443)
        .with_components(vec![
            ConnectComponentLink {
                id: "catalog".to_owned(),
                label: "Rules & Standards Catalog".to_owned(),
                url: "https://portal.apps.kestrel.example.org/catalog/".to_owned(),
                description: Some("Browse signed installation policies.".to_owned()),
                category: Some("Governance".to_owned()),
            },
            ConnectComponentLink {
                id: "ledger".to_owned(),
                label: "Ledger".to_owned(),
                url: "https://ledger.kestrel.example.org:8443/overview".to_owned(),
                description: None,
                category: None,
            },
        ])
        .unwrap();
    let (stop_tx1, stop_rx1) = watch::channel(false);
    let server1 = ConnectServer::start(cfg_comp, Arc::clone(&store), stop_rx1)
        .await
        .unwrap();
    let resp_with_stream = send_raw_http(
        server1.local_addr(),
        "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: u1\r\nX-Forwarded-Groups: /kestrel/orchard/gitops\r\n\r\n",
    )
    .await;
    assert_eq!(resp_with_stream.status, 200);
    assert_eq!(
        resp_with_stream
            .headers
            .get("content-security-policy")
            .map(String::as_str),
        Some(CONNECT_HTML_CSP)
    );
    assert!(resp_with_stream.body.contains("data-stream=\"orchard\""));
    assert!(
        resp_with_stream
            .body
            .contains("id=\"installation-components\"")
    );
    assert!(resp_with_stream.body.contains("Components (2)"));
    assert!(resp_with_stream.body.contains("data-component=\"catalog\""));
    assert!(
        resp_with_stream
            .body
            .contains("Rules &amp; Standards Catalog")
    );
    assert!(
        resp_with_stream
            .body
            .contains("href=\"https://portal.apps.kestrel.example.org/catalog/\"")
    );
    assert!(resp_with_stream.body.contains("data-component=\"ledger\""));
    assert!(!contains_forbidden_secret_marker(&resp_with_stream.body));

    for (user, groups_hdr) in [
        ("u2-empty", ""),
        ("u3-foreign-factory", "/other-factory/orchard/gitops"),
    ] {
        let resp_no_streams = send_raw_http(
            server1.local_addr(),
            &format!(
                "GET / HTTP/1.1\r\nHost: connect.streams.kestrel.example.org\r\nX-Forwarded-User: {user}\r\nX-Forwarded-Groups: {groups_hdr}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(resp_no_streams.status, 200);
        let no_streams_body = resp_no_streams.body.split_once("</style>").unwrap().1;
        assert!(no_streams_body.contains("No accessible Workspaces"));
        assert!(
            !no_streams_body.contains("installation-components"),
            "{user} must not see installation components without an authorized factory Stream group"
        );
        assert!(!no_streams_body.contains("fx-nav-comp"));
        assert!(!no_streams_body.contains("portal.apps.kestrel.example.org"));
    }
    let _ = stop_tx1.send(true);
    server1.join(Duration::from_secs(2)).await;

    // 3. `workspace-controller check` declaration validation for `installation.connect.components`.
    let fixtures = repo_root().join("fixtures");
    for (case, comp_yaml) in [
        ("empty-list", "    components: []\n"),
        (
            "populated-list",
            "    components:\n      - id: catalog\n        label: Rules & Standards Catalog\n        url: https://portal.apps.meridian.example.org/catalog/\n        description: Browse signed policies.\n        category: Governance\n      - id: ledger\n        label: Ledger\n        url: https://ledger.meridian.example.org:8443/overview\n",
        ),
    ] {
        let root = temp_dir(&format!("ws-comp-ok-{case}"));
        let base = root.join("base");
        let head = root.join("head");
        copy_declaration_tree(&fixtures.join("standalone"), &base);
        copy_declaration_tree(&fixtures.join("standalone"), &head);
        let orig = fs::read_to_string(head.join("installation.yaml")).unwrap();
        fs::write(
            head.join("installation.yaml"),
            format!("{orig}\n  connect:\n    clientId: workspace-connect\n{comp_yaml}"),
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
        assert_eq!(report.status, CheckStatus::Ok, "case {case}: {report:?}");
        let _ = fs::remove_dir_all(&root);
    }

    for (case, comp_yaml, expected_code) in [
        (
            "duplicate-id",
            "    components:\n      - id: catalog\n        label: A\n        url: https://a.example.org/\n      - id: catalog\n        label: B\n        url: https://b.example.org/\n",
            "connect-component-duplicate-id",
        ),
        (
            "dot-localhost",
            "    components:\n      - id: catalog\n        label: A\n        url: https://app.localhost/\n",
            "connect-component-url-invalid",
        ),
        (
            "ipv4-literal",
            "    components:\n      - id: catalog\n        label: A\n        url: https://169.254.169.254/\n",
            "ip-literal-url-forbidden",
        ),
        (
            "numeric-ipv4-alias",
            "    components:\n      - id: catalog\n        label: A\n        url: https://127.1/\n",
            "ip-literal-url-forbidden",
        ),
        (
            "bare-0x-alias",
            "    components:\n      - id: catalog\n        label: A\n        url: https://a.0x/\n",
            "ip-literal-url-forbidden",
        ),
        (
            "label-secret-marker",
            "    components:\n      - id: catalog\n        label: \"Rotate API token: monthly\"\n        url: https://a.example.org/\n",
            "schema-invalid-format",
        ),
        (
            "url-secret-marker",
            "    components:\n      - id: catalog\n        label: Catalog\n        url: https://a.example.org/id_token/callback\n",
            "schema-invalid-format",
        ),
        (
            "id-secret-marker",
            "    components:\n      - id: client-key-data\n        label: Catalog\n        url: https://a.example.org/\n",
            "schema-invalid-format",
        ),
        (
            "stream-cluster-service",
            "    components:\n      - id: catalog\n        label: A\n        url: https://svc.stream-alpha.svc/\n",
            "cross-stream-url-forbidden",
        ),
        (
            "url-traversal",
            "    components:\n      - id: catalog\n        label: A\n        url: https://a.example.org/x/../y\n",
            "url-path-traversal",
        ),
        (
            "bad-scheme-http",
            "    components:\n      - id: catalog\n        label: A\n        url: http://a.example.org/\n",
            "schema-invalid-format",
        ),
    ] {
        let root = temp_dir(&format!("ws-comp-bad-{case}"));
        let base = root.join("base");
        let head = root.join("head");
        copy_declaration_tree(&fixtures.join("standalone"), &base);
        copy_declaration_tree(&fixtures.join("standalone"), &head);
        let orig = fs::read_to_string(head.join("installation.yaml")).unwrap();
        fs::write(
            head.join("installation.yaml"),
            format!("{orig}\n  connect:\n    clientId: workspace-connect\n{comp_yaml}"),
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
        assert_eq!(report.status, CheckStatus::Failed, "case {case} must fail");
        assert!(
            report.findings.iter().any(|f| f.code == expected_code),
            "case {case}: expected `{expected_code}`, got {:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
    }
}
