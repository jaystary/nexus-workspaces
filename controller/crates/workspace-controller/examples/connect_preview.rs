//! Local loopback preview of the compiled read-only Stream connect page (`SPEC.md` §5.8).
//!
//! Feature: WS-UX-1, WS-UX-3, WS-COST-6
//!
//! Run with:
//! ```sh
//! cargo run --manifest-path controller/Cargo.toml --locked --example connect_preview
//! ```
//! Then open `http://127.0.0.1:8082/` in a browser (override port with `CONNECT_PREVIEW_PORT`),
//! or pass `--dump-html <path>` (use `-` for stdout) to write the exact HTTP response body of
//! `GET /` rendered by the compiled [`ConnectServer`] and exit.
//!
//! Runs the real compiled [`ConnectServer`] on an ephemeral loopback port behind a thin local
//! loopback stand-in for the `oauth2-proxy` sidecar that injects synthetic `X-Forwarded-User`,
//! `X-Forwarded-Preferred-Username`, and `X-Forwarded-Groups` headers for made-up Streams and a
//! made-up signed-in user (zero secrets, zero external network access, `W7`-clean synthetic names).

#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "interactive local preview example prints its loopback URL or dumps preview HTML"
)]

use std::collections::BTreeMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use workspace_controller::budget::{BudgetStatusCache, StreamBudgetCard};
use workspace_controller::connect::server::ConnectServer;
use workspace_controller::connect::{
    ConnectConfig, ConnectError, ConnectStreamApplication, ConnectStreamRecord, ConnectStreamStore,
};
use workspace_controller::gate::client::encode_standard_base64;
use workspace_model::budgets::{BudgetCurrency, BudgetState};
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};

// Synthetic self-signed X.509 certificate PEM ("Test Internal CA", Example) for local preview.
const SAMPLE_CERT_PEM: &str = "\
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

const PREVIEW_USER: &str = "uid-ada-becker";
const PREVIEW_PREFERRED_USERNAME: &str = "ada.becker";
const PREVIEW_GROUPS: &str = "/falken/orchard/gitops,/falken/orchard/planung,/falken/alder/gitops,/falken/alder/planung,/falken/cedar/admin,/falken/cedar/planung,/falken/birch/planung";

struct PreviewStore {
    streams: BTreeMap<StreamName, ConnectStreamRecord>,
    ca_b64: String,
}

impl ConnectStreamStore for PreviewStore {
    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<ConnectStreamRecord>, ConnectError> {
        Ok(self.streams.get(stream).cloned())
    }

    async fn get_stream_public_ca_b64(
        &self,
        stream: &StreamName,
    ) -> Result<Option<String>, ConnectError> {
        if self.streams.contains_key(stream) {
            Ok(Some(self.ca_b64.clone()))
        } else {
            Ok(None)
        }
    }
}

fn add_stream(
    map: &mut BTreeMap<StreamName, ConnectStreamRecord>,
    name: &str,
    lifecycle: Lifecycle,
    access: AccessMode,
    uses_kernel: bool,
    applications: Vec<ConnectStreamApplication>,
    application_roles: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sn = StreamName::parse(name)?;
    map.insert(
        sn.clone(),
        ConnectStreamRecord {
            namespace: sn.namespace(),
            name: sn,
            lifecycle,
            access,
            runtime: None,
            uses_kernel,
            applications,
            application_roles,
            terminal: None,
        },
    );
    Ok(())
}

async fn proxy_browser_request(mut client: TcpStream, backend_addr: SocketAddr) {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let Ok(n) = tokio::time::timeout(Duration::from_secs(5), client.read(&mut chunk)).await
        else {
            return;
        };
        let Ok(n) = n else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= 16 * 1024 {
            return;
        }
    };

    let Ok(head_str) = core::str::from_utf8(&buf[..header_end]) else {
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };

    let mut forwarded = String::with_capacity(head_str.len() + 256);
    forwarded.push_str(request_line);
    forwarded.push_str("\r\n");
    for line in lines {
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower.starts_with("x-forwarded-") || lower == "connection" || lower == "keep-alive" {
                continue;
            }
            forwarded.push_str(line);
            forwarded.push_str("\r\n");
        }
    }
    forwarded.push_str("X-Forwarded-User: ");
    forwarded.push_str(PREVIEW_USER);
    forwarded.push_str("\r\nX-Forwarded-Preferred-Username: ");
    forwarded.push_str(PREVIEW_PREFERRED_USERNAME);
    forwarded.push_str("\r\nX-Forwarded-Groups: ");
    forwarded.push_str(PREVIEW_GROUPS);
    forwarded.push_str("\r\nConnection: close\r\n\r\n");

    let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
        return;
    };
    if backend.write_all(forwarded.as_bytes()).await.is_err() {
        return;
    }
    let mut response = Vec::new();
    if backend.read_to_end(&mut response).await.is_err() {
        return;
    }
    let _ = client.write_all(&response).await;
    let _ = client.shutdown().await;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let dump_html_target = if args.first().map(String::as_str) == Some("--dump-html") {
        Some(args.get(1).cloned().unwrap_or_else(|| "-".to_owned()))
    } else {
        None
    };
    let port: u16 = if dump_html_target.is_some() {
        0
    } else {
        args.first()
            .cloned()
            .or_else(|| env::var("CONNECT_PREVIEW_PORT").ok())
            .map(|raw| raw.parse::<u16>())
            .transpose()?
            .unwrap_or(8082)
    };

    let portal_apps = || {
        vec![ConnectStreamApplication {
            service: "board-ui".to_owned(),
            path: "/".to_owned(),
        }]
    };
    let planung_roles = || vec!["planung".to_owned()];

    let mut streams = BTreeMap::new();
    // 1. Active kernel Stream with browser app launch links + healthy epic budget (`ok`).
    add_stream(
        &mut streams,
        "orchard",
        Lifecycle::Active,
        AccessMode::Gitops,
        true,
        vec![
            ConnectStreamApplication {
                service: "board-ui".to_owned(),
                path: "/".to_owned(),
            },
            ConnectStreamApplication {
                service: "board-api".to_owned(),
                path: "/api/".to_owned(),
            },
        ],
        planung_roles(),
    )?;
    // 2. Active kernel Stream at 84% monthly epic spend (`warning`, provisional).
    add_stream(
        &mut streams,
        "alder",
        Lifecycle::Active,
        AccessMode::Gitops,
        true,
        portal_apps(),
        planung_roles(),
    )?;
    // 3. Sleeping admin Stream with declared app -> renders non-clickable `paused (sleeping)` badge.
    add_stream(
        &mut streams,
        "cedar",
        Lifecycle::Sleeping,
        AccessMode::Admin,
        true,
        portal_apps(),
        planung_roles(),
    )?;
    // 4. App-only Stream (`planung` role without `gitops`/`admin`) at 100% budget (`suspended`):
    //    renders non-clickable `suspended (budget)` badge and hides kubeconfig/CLI.
    add_stream(
        &mut streams,
        "birch",
        Lifecycle::Active,
        AccessMode::Gitops,
        true,
        portal_apps(),
        planung_roles(),
    )?;
    // 5. Unauthorized Stream present in store to verify zero leakage on `/` and `404` on `/kubeconfig/linden`.
    add_stream(
        &mut streams,
        "linden",
        Lifecycle::Active,
        AccessMode::Admin,
        false,
        Vec::new(),
        Vec::new(),
    )?;

    let store = Arc::new(PreviewStore {
        streams,
        ca_b64: encode_standard_base64(SAMPLE_CERT_PEM.as_bytes()),
    });

    let budget_cache = BudgetStatusCache::new();
    budget_cache.insert(
        StreamName::parse("orchard")?,
        StreamBudgetCard {
            board_item: 17,
            allocation_key: "ALLOC-2026-017".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(150_000),
            spent_cents: Some(62_450),
            provisional: true,
            state: BudgetState::Ok,
        },
    );
    budget_cache.insert(
        StreamName::parse("alder")?,
        StreamBudgetCard {
            board_item: 24,
            allocation_key: "ALLOC-2026-024".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(100_000),
            spent_cents: Some(84_200),
            provisional: true,
            state: BudgetState::Warning,
        },
    );
    budget_cache.insert(
        StreamName::parse("birch")?,
        StreamBudgetCard {
            board_item: 31,
            allocation_key: "ALLOC-2026-031".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(50_000),
            spent_cents: Some(50_000),
            provisional: false,
            state: BudgetState::Suspended,
        },
    );

    let cfg = ConnectConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DnsLabel::parse("falken-eu", "installation")?,
        DnsLabel::parse("falken", "factory")?,
        "ws.falken.example",
        "/{factory}/{stream}/{role}",
        "https://id.falken.example.org/realms/falken",
        "streams.falken.example.org",
        443,
        None,
        "https://git.falken.example.org/falken/declarations.git",
        "forgejo",
        Some("enterprise/falken.yaml".to_owned()),
        None,
        Some(SAMPLE_CERT_PEM),
    )?
    .with_app_domain(Some("apps.falken.example.org".to_owned()))?
    .with_connect_client_id(Some("workspace-connect".to_owned()))?;

    let (stop_tx, stop_rx) = watch::channel(false);
    let backend = ConnectServer::start_with_budget_cache(cfg, store, budget_cache, stop_rx).await?;
    let backend_addr = backend.local_addr();

    if let Some(target) = dump_html_target {
        let mut conn = TcpStream::connect(backend_addr).await?;
        let req = format!(
            "GET / HTTP/1.1\r\nHost: connect.streams.falken.example.org\r\nX-Forwarded-User: {PREVIEW_USER}\r\nX-Forwarded-Preferred-Username: {PREVIEW_PREFERRED_USERNAME}\r\nX-Forwarded-Groups: {PREVIEW_GROUPS}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw).await?;
        let text = String::from_utf8(raw)?;
        let Some((_, body)) = text.split_once("\r\n\r\n") else {
            return Err("malformed HTTP response from connect preview server".into());
        };
        if target == "-" {
            print!("{body}");
        } else {
            std::fs::write(&target, body)?;
            eprintln!("Wrote rendered connect portal HTML to {target}");
        }
        let _ = stop_tx.send(true);
        backend.join(Duration::from_secs(2)).await;
        return Ok(());
    }

    let preview_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = TcpListener::bind(preview_addr).await?;
    let bound_preview = listener.local_addr()?;

    eprintln!("Stream Connect local preview running at http://{bound_preview}/");
    eprintln!("Signed in as {PREVIEW_PREFERRED_USERNAME} ({PREVIEW_GROUPS})");
    eprintln!("Press Ctrl-C to stop.");

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                if let Ok((client, _)) = accepted {
                    tokio::spawn(proxy_browser_request(client, backend_addr));
                }
            }
        }
    }

    let _ = stop_tx.send(true);
    backend.join(Duration::from_secs(2)).await;
    Ok(())
}
