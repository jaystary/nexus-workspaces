//! Minimal hardened HTTP/1.1 `/healthz` and `/readyz` probe server over `tokio::net::TcpListener`.
//!
//! Feature: WS4a

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::ControllerError;

/// Maximum bytes read from a probe HTTP request before rejecting with `431`.
const MAX_PROBE_REQUEST_BYTES: usize = 4096;

/// Short per-connection I/O timeout so idle peers cannot starve kubelet probes or delay drain.
const PROBE_IO_TIMEOUT: Duration = Duration::from_millis(250);

/// Maximum time an incoming probe waits for a concurrency permit before being shed.
const PROBE_PERMIT_WAIT: Duration = Duration::from_millis(100);

/// Maximum concurrent probe connections served simultaneously.
const MAX_CONCURRENT_PROBES: usize = 64;

/// Shared liveness and readiness flags observed by the HTTP probe server.
#[derive(Debug, Clone)]
pub struct ProbeState {
    alive: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    leader: Arc<AtomicBool>,
}

impl ProbeState {
    /// Creates an initial probe state (`alive = true`, `ready = false`, `leader = false`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            alive: Arc::new(AtomicBool::new(true)),
            ready: Arc::new(AtomicBool::new(false)),
            leader: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Updates the liveness flag (`/healthz`).
    pub fn set_alive(&self, alive: bool) {
        self.alive.store(alive, Ordering::Release);
    }

    /// Updates the readiness and leader flags (`/readyz`).
    ///
    /// Readiness is decoupled from leadership so RollingUpdate Deployments do not deadlock while
    /// standby replicas wait for leader election (`leader` is exposed in the JSON body).
    pub fn set_ready(&self, ready: bool, leader: bool) {
        self.leader.store(leader, Ordering::Release);
        self.ready.store(ready, Ordering::Release);
    }

    /// Returns whether the process reports healthy.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Returns whether the controller reports ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Returns whether this instance currently holds the leader Lease.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.leader.load(Ordering::Acquire)
    }
}

impl Default for ProbeState {
    fn default() -> Self {
        Self::new()
    }
}

/// Running probe server handle exposing its bound address and background accept task.
pub struct ProbeServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl ProbeServer {
    /// Binds a TCP listener on `addr` and spawns the `/healthz` + `/readyz` accept loop.
    pub async fn start(
        addr: SocketAddr,
        state: ProbeState,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, ControllerError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|_| ControllerError::ProbeBindFailed)?;
        let local_addr = listener
            .local_addr()
            .map_err(|_| ControllerError::ProbeBindFailed)?;

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

        tracing::info!(
            event = "probe_server_listening",
            listen_addr = %local_addr,
        );

        let task = tokio::spawn(async move {
            loop {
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
                                let sem = Arc::clone(&semaphore);
                                let state_clone = state.clone();
                                tokio::spawn(async move {
                                    let Ok(Ok(permit)) = tokio::time::timeout(
                                        PROBE_PERMIT_WAIT,
                                        sem.acquire_owned(),
                                    )
                                    .await
                                    else {
                                        drop(stream);
                                        return;
                                    };
                                    let _permit = permit;
                                    handle_connection(stream, &state_clone).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
            tracing::info!(event = "probe_server_stopped");
        });

        Ok(Self { local_addr, task })
    }

    /// Returns the actual bound socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Awaits termination of the probe accept loop within `timeout`.
    pub async fn join(self, timeout: Duration) {
        let mut handle = self.task;
        if tokio::time::timeout(timeout, &mut handle).await.is_err() {
            handle.abort();
        }
    }
}

async fn handle_connection(mut stream: TcpStream, state: &ProbeState) {
    let mut buf = [0_u8; MAX_PROBE_REQUEST_BYTES];
    let mut read_len = 0usize;
    let mut headers_complete = false;

    let read_result = tokio::time::timeout(PROBE_IO_TIMEOUT, async {
        while read_len < buf.len() {
            let n = stream.read(&mut buf[read_len..]).await?;
            if n == 0 {
                break;
            }
            read_len += n;
            if has_header_terminator(&buf[..read_len]) {
                headers_complete = true;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    if !matches!(read_result, Ok(Ok(()))) || read_len == 0 {
        return;
    }

    let (status_line, body, head_only) = if !headers_complete {
        if read_len >= buf.len() {
            (
                "431 Request Header Fields Too Large",
                "{\"status\":\"header-too-large\"}\n",
                false,
            )
        } else {
            ("400 Bad Request", "{\"status\":\"bad-request\"}\n", false)
        }
    } else {
        route_probe_request(&buf[..read_len], state)
    };

    let response = if head_only {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    } else {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };

    let _ = tokio::time::timeout(PROBE_IO_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

fn has_header_terminator(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

fn route_probe_request(raw: &[u8], state: &ProbeState) -> (&'static str, &'static str, bool) {
    let Ok(text) = core::str::from_utf8(raw) else {
        return ("400 Bad Request", "{\"status\":\"bad-request\"}\n", false);
    };
    let Some(request_line) = text.lines().next() else {
        return ("400 Bad Request", "{\"status\":\"bad-request\"}\n", false);
    };

    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return ("400 Bad Request", "{\"status\":\"bad-request\"}\n", false);
    };
    let Some(target) = parts.next() else {
        return ("400 Bad Request", "{\"status\":\"bad-request\"}\n", false);
    };

    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            return (
                "405 Method Not Allowed",
                "{\"status\":\"method-not-allowed\"}\n",
                false,
            );
        }
    };

    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/healthz" => {
            if state.is_alive() {
                ("200 OK", "{\"status\":\"ok\"}\n", head_only)
            } else {
                (
                    "503 Service Unavailable",
                    "{\"status\":\"unhealthy\"}\n",
                    head_only,
                )
            }
        }
        "/readyz" => {
            if state.is_ready() {
                if state.is_leader() {
                    (
                        "200 OK",
                        "{\"status\":\"ready\",\"leader\":true}\n",
                        head_only,
                    )
                } else {
                    (
                        "200 OK",
                        "{\"status\":\"ready\",\"leader\":false}\n",
                        head_only,
                    )
                }
            } else {
                (
                    "503 Service Unavailable",
                    "{\"status\":\"not-ready\",\"leader\":false}\n",
                    head_only,
                )
            }
        }
        _ => ("404 Not Found", "{\"status\":\"not-found\"}\n", head_only),
    }
}
