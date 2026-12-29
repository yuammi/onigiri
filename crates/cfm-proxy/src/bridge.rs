//! Per-profile local loopback Proxy Bridge (`127.0.0.1:0`) supporting multiplexed HTTP/HTTPS
//! (`CONNECT` + plain HTTP origin-form rewrite) and local SOCKS5 (`0x05`) with an ironclad
//! **Hard Kill-Switch Invariant**: ZERO direct host TCP fallback under ANY circumstance (`F023`).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cfm_domain::models::ResolvedProxyUpstream;
use cfm_domain::traits::{AsyncReadWriteUnpin, ProxyTransport};
use cfm_domain::{AppError, AppResult, ErrorCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::egress::{
    canonical_egress_denial_reason, DirectEgressTransport, EgressBlockedCallback,
    EgressBlockedEvent, EgressDecision, EgressPolicy,
};
use crate::parser::{format_host_for_uri, normalize_proxy_host};
use crate::transport::{
    transport_for_protocol, PARAM_HTTP_STATUS, PARAM_REASON, PARAM_SCOPE, PARAM_SOCKS_REP,
    REASON_HTTP_STATUS, REASON_IO, REASON_PROTOCOL, REASON_SOCKS_REP, REASON_TARGET_TIMEOUT,
    REASON_TCP_CONNECT, REASON_TIMEOUT, REASON_TLS, SCOPE_TARGET,
};

const DEFAULT_MAX_CONSECUTIVE_UPSTREAM_FAILURES: u32 = 5;

/// Tunable configuration for [`ProxyBridgeServer`].
#[derive(Clone)]
pub struct ProxyBridgeConfig {
    pub handshake_timeout: Duration,
    pub max_http_header_bytes: usize,
    pub max_consecutive_upstream_failures: u32,
    pub egress_policy: Option<EgressPolicy>,
    pub on_egress_blocked: Option<EgressBlockedCallback>,
}

impl std::fmt::Debug for ProxyBridgeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyBridgeConfig")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_http_header_bytes", &self.max_http_header_bytes)
            .field(
                "max_consecutive_upstream_failures",
                &self.max_consecutive_upstream_failures,
            )
            .field("egress_policy", &self.egress_policy)
            .field("has_on_egress_blocked", &self.on_egress_blocked.is_some())
            .finish()
    }
}

impl Default for ProxyBridgeConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            max_http_header_bytes: 32 * 1024,
            max_consecutive_upstream_failures: DEFAULT_MAX_CONSECUTIVE_UPSTREAM_FAILURES,
            egress_policy: None,
            on_egress_blocked: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DialFailureReply {
    http_status: u16,
    http_reason: &'static str,
    socks_rep: u8,
    should_trip: bool,
}

impl DialFailureReply {
    const fn bad_gateway(should_trip: bool) -> Self {
        Self {
            http_status: 502,
            http_reason: "Bad Gateway",
            socks_rep: 0x01,
            should_trip,
        }
    }
}

struct BridgeState {
    upstream: ResolvedProxyUpstream,
    transport: Arc<dyn ProxyTransport>,
    kill_switch: CancellationToken,
    tripped: AtomicBool,
    consecutive_upstream_failures: AtomicU32,
    active_connections: AtomicUsize,
    config: ProxyBridgeConfig,
}

impl BridgeState {
    fn notify_egress_blocked(
        &self,
        host: &str,
        port: u16,
        protocol: &'static str,
        reason: &'static str,
    ) {
        tracing::warn!(
            target: "cfm_proxy::egress",
            host = %host,
            port = port,
            protocol = protocol,
            reason = reason,
            "egress_firewall_blocked_connection"
        );
        if let Some(ref cb) = self.config.on_egress_blocked {
            cb(EgressBlockedEvent {
                host: host.to_string(),
                port,
                protocol,
                reason,
            });
        }
    }

    fn notify_if_dial_egress_blocked(
        &self,
        err: &AppError,
        host: &str,
        port: u16,
        protocol: &'static str,
    ) -> bool {
        if err.code == ErrorCode::ProxyUnreachable
            && err.params.get(PARAM_SCOPE).map(String::as_str) == Some(SCOPE_TARGET)
        {
            if let Some(reason) = err
                .params
                .get(PARAM_REASON)
                .map(String::as_str)
                .and_then(canonical_egress_denial_reason)
            {
                self.notify_egress_blocked(host, port, protocol, reason);
                return true;
            }
        }
        false
    }

    fn check_egress(&self, host: &str, port: u16, protocol: &'static str) -> EgressDecision {
        let Some(ref policy) = self.config.egress_policy else {
            return EgressDecision::Allow;
        };
        let decision = policy.evaluate(host);
        if let EgressDecision::Deny(reason) = decision {
            self.notify_egress_blocked(host, port, protocol, reason);
        }
        decision
    }

    fn mark_tripped(&self) {
        let was_tripped = self.tripped.swap(true, Ordering::SeqCst);
        if !was_tripped {
            tracing::warn!(
                upstream_host = %self.upstream.host,
                upstream_port = self.upstream.port,
                "proxy bridge kill-switch tripped; aborting all active tunnels"
            );
        }
    }

    fn trip_kill_switch(&self) {
        self.mark_tripped();
        self.kill_switch.cancel();
    }

    fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst) || self.kill_switch.is_cancelled()
    }

    fn record_upstream_success(&self) {
        self.consecutive_upstream_failures
            .store(0, Ordering::SeqCst);
    }

    /// Increments the consecutive upstream failure counter and marks the Kill-Switch
    /// tripped once the configured threshold is reached. Returns `true` when the caller
    /// should invoke [`Self::trip_kill_switch`] after flushing the local client error reply.
    fn record_upstream_failure(&self, reason: &str) -> bool {
        let threshold = self.config.max_consecutive_upstream_failures.max(1);
        let mut prev = self.consecutive_upstream_failures.load(Ordering::SeqCst);
        let failures = loop {
            let next = prev.saturating_add(1);
            match self.consecutive_upstream_failures.compare_exchange_weak(
                prev,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break next,
                Err(actual) => prev = actual,
            }
        };
        if failures >= threshold {
            tracing::warn!(
                upstream_host = %self.upstream.host,
                upstream_port = self.upstream.port,
                reason = reason,
                consecutive_failures = failures,
                threshold = threshold,
                "upstream proxy failure threshold reached; tripping kill-switch"
            );
            self.mark_tripped();
            true
        } else {
            tracing::debug!(
                upstream_host = %self.upstream.host,
                upstream_port = self.upstream.port,
                reason = reason,
                consecutive_failures = failures,
                threshold = threshold,
                "transient upstream proxy failure recorded; keeping bridge alive"
            );
            false
        }
    }

    fn handle_dial_error(&self, err: &AppError) -> DialFailureReply {
        match err.code {
            ErrorCode::ValidationFailed => DialFailureReply::bad_gateway(false),
            ErrorCode::ProxyAuthFailed => {
                // Immediately trip Kill-Switch (1 hit); NEVER leak HTTP 407 to browser.
                self.mark_tripped();
                DialFailureReply::bad_gateway(true)
            }
            ErrorCode::ProxyUnreachable
                if err.params.get(PARAM_SCOPE).map(String::as_str) == Some(SCOPE_TARGET) =>
            {
                map_target_failure_reply(err)
            }
            _ => {
                // Fail-closed default for upstream-scoped or unclassified custom transport errors.
                let safe_reason = err
                    .params
                    .get(PARAM_REASON)
                    .map(String::as_str)
                    .filter(|r| {
                        matches!(
                            *r,
                            REASON_TCP_CONNECT
                                | REASON_TLS
                                | REASON_IO
                                | REASON_PROTOCOL
                                | REASON_TIMEOUT
                        )
                    })
                    .unwrap_or("upstream_unreachable");
                let should_trip = self.record_upstream_failure(safe_reason);
                DialFailureReply::bad_gateway(should_trip)
            }
        }
    }
}

fn map_target_failure_reply(err: &AppError) -> DialFailureReply {
    match err.params.get(PARAM_REASON).map(String::as_str) {
        Some(REASON_TARGET_TIMEOUT) => DialFailureReply {
            http_status: 504,
            http_reason: "Gateway Timeout",
            socks_rep: 0x06,
            should_trip: false,
        },
        Some(REASON_HTTP_STATUS) => {
            let code = err
                .params
                .get(PARAM_HTTP_STATUS)
                .and_then(|v| v.parse::<u16>().ok());
            let (http_status, http_reason) = match code {
                Some(403) => (403, "Forbidden"),
                Some(404) => (404, "Not Found"),
                Some(405) => (405, "Method Not Allowed"),
                Some(429) => (429, "Too Many Requests"),
                Some(503) => (503, "Service Unavailable"),
                Some(504) => (504, "Gateway Timeout"),
                _ => (502, "Bad Gateway"),
            };
            let socks_rep = match code {
                Some(403) => 0x02,
                Some(404) => 0x04,
                Some(504) => 0x06,
                _ => 0x01,
            };
            DialFailureReply {
                http_status,
                http_reason,
                socks_rep,
                should_trip: false,
            }
        }
        Some(REASON_SOCKS_REP) => {
            let rep = err
                .params
                .get(PARAM_SOCKS_REP)
                .and_then(|v| v.parse::<u8>().ok());
            let (http_status, http_reason) = match rep {
                Some(0x02) => (403, "Forbidden"),
                Some(0x06) => (504, "Gateway Timeout"),
                _ => (502, "Bad Gateway"),
            };
            let socks_rep = rep.filter(|r| (0x01..=0x08).contains(r)).unwrap_or(0x01);
            DialFailureReply {
                http_status,
                http_reason,
                socks_rep,
                should_trip: false,
            }
        }
        Some(reason) if canonical_egress_denial_reason(reason).is_some() => DialFailureReply {
            http_status: 403,
            http_reason: "Forbidden",
            socks_rep: 0x02,
            should_trip: false,
        },
        _ => DialFailureReply::bad_gateway(false),
    }
}

struct ActiveConnGuard {
    state: Arc<BridgeState>,
}

impl ActiveConnGuard {
    fn new(state: Arc<BridgeState>) -> Self {
        state.active_connections.fetch_add(1, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Per-profile loopback Proxy Bridge strictly bound to `127.0.0.1:0`.
///
/// SECURITY INVARIANT (HARD KILL-SWITCH):
/// - There is NO direct outbound `TcpStream::connect` to target hosts anywhere in this module.
/// - Every outbound connection goes strictly through `ProxyTransport::connect_tcp`.
/// - Authentication failure (`407` / SOCKS5 reject), external cancellation, `shutdown()`,
///   or `Drop` immediately cancels `kill_switch`, drops all active client & upstream sockets,
///   and closes the loopback listener.
/// - Upstream proxy failures trip the Kill-Switch once `max_consecutive_upstream_failures`
///   consecutive failures occur (resetting to `0` on any successful upstream dial).
/// - Target-scoped rejections and Phase-B target timeouts return safe client error replies
///   without tripping the Kill-Switch and with zero direct host fallback.
pub struct ProxyBridgeServer {
    local_addr: SocketAddr,
    state: Arc<BridgeState>,
    accept_handle: Option<JoinHandle<()>>,
}

impl ProxyBridgeServer {
    /// Starts a loopback bridge using the default [`ProxyTransport`] for `upstream.protocol`.
    pub async fn start(
        upstream: ResolvedProxyUpstream,
        cancel_token: CancellationToken,
    ) -> AppResult<Self> {
        Self::start_with_config(upstream, cancel_token, ProxyBridgeConfig::default()).await
    }

    /// Starts a loopback bridge using the default [`ProxyTransport`] for `upstream.protocol`
    /// with custom [`ProxyBridgeConfig`] (including an optional network-layer [`EgressPolicy`]).
    pub async fn start_with_config(
        upstream: ResolvedProxyUpstream,
        cancel_token: CancellationToken,
        config: ProxyBridgeConfig,
    ) -> AppResult<Self> {
        let transport = transport_for_protocol(upstream.protocol);
        Self::start_with_transport(upstream, transport, cancel_token, config).await
    }

    /// Starts a direct-mode loopback Egress Firewall Bridge (NO upstream proxy) strictly enforcing
    /// `egress_policy` + post-DNS anti-SSRF IP validation.
    ///
    /// ONLY for profiles running without an upstream proxy when an agent/profile egress policy
    /// must be enforced at the Rust network layer. Proxied profiles MUST continue using
    /// [`Self::start`] / [`Self::start_with_config`] to preserve the hard Kill-Switch invariant.
    pub async fn start_direct_egress_firewall(
        egress_policy: EgressPolicy,
        on_egress_blocked: Option<EgressBlockedCallback>,
        cancel_token: CancellationToken,
    ) -> AppResult<Self> {
        let config = ProxyBridgeConfig {
            egress_policy: Some(egress_policy.clone()),
            on_egress_blocked,
            ..ProxyBridgeConfig::default()
        };
        let transport: Arc<dyn ProxyTransport> = Arc::new(DirectEgressTransport::new(
            egress_policy,
            config.handshake_timeout,
        ));
        let placeholder_upstream = ResolvedProxyUpstream {
            protocol: cfm_domain::models::ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: 1,
            username: None,
            password: None,
        };
        Self::start_with_transport(placeholder_upstream, transport, cancel_token, config).await
    }

    /// Starts a loopback bridge with an explicit [`ProxyTransport`] implementation and config.
    pub async fn start_with_transport(
        upstream: ResolvedProxyUpstream,
        transport: Arc<dyn ProxyTransport>,
        cancel_token: CancellationToken,
        config: ProxyBridgeConfig,
    ) -> AppResult<Self> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
            AppError::new(ErrorCode::ProxyBridgeBindFailed)
                .with_param("reason", err.kind().to_string())
        })?;
        let local_addr = listener.local_addr().map_err(|err| {
            AppError::new(ErrorCode::ProxyBridgeBindFailed)
                .with_param("reason", err.kind().to_string())
        })?;

        let mut config = config;
        config.max_consecutive_upstream_failures = config.max_consecutive_upstream_failures.max(1);

        let state = Arc::new(BridgeState {
            upstream,
            transport,
            kill_switch: cancel_token.child_token(),
            tripped: AtomicBool::new(false),
            consecutive_upstream_failures: AtomicU32::new(0),
            active_connections: AtomicUsize::new(0),
            config,
        });

        let accept_state = Arc::clone(&state);
        let accept_handle = tokio::spawn(async move {
            run_accept_loop(listener, accept_state).await;
        });

        tracing::debug!(
            local_addr = %local_addr,
            scheme = state.transport.scheme(),
            "loopback proxy bridge started"
        );

        Ok(Self {
            local_addr,
            state,
            accept_handle: Some(accept_handle),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_kill_switch_tripped(&self) -> bool {
        self.state.is_tripped()
    }

    pub fn consecutive_upstream_failures(&self) -> u32 {
        self.state
            .consecutive_upstream_failures
            .load(Ordering::SeqCst)
    }

    pub fn active_connections(&self) -> usize {
        self.state.active_connections.load(Ordering::SeqCst)
    }

    /// Explicitly trips the Kill-Switch, aborting all active tunnels and stopping the listener.
    pub fn trip_kill_switch(&self) {
        self.state.trip_kill_switch();
    }

    /// Gracefully triggers the Kill-Switch and waits until the accept loop and all active
    /// client connections have terminated.
    pub async fn shutdown(mut self) {
        self.state.kill_switch.cancel();
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ProxyBridgeServer {
    fn drop(&mut self) {
        self.state.kill_switch.cancel();
        if let Some(handle) = self.accept_handle.take() {
            handle.abort();
        }
    }
}

const MAX_CONCURRENT_BRIDGE_CONNECTIONS: usize = 1024;

async fn run_accept_loop(listener: TcpListener, state: Arc<BridgeState>) {
    let mut join_set: JoinSet<()> = JoinSet::new();

    loop {
        while join_set.try_join_next().is_some() {}

        tokio::select! {
            biased;
            _ = state.kill_switch.cancelled() => {
                break;
            }
            Some(_) = join_set.join_next(), if !join_set.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        if state.is_tripped() {
                            drop(stream);
                            break;
                        }
                        if join_set.len() >= MAX_CONCURRENT_BRIDGE_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        let conn_state = Arc::clone(&state);
                        join_set.spawn(async move {
                            handle_client_connection(stream, conn_state).await;
                        });
                    }
                    Err(_) => {
                        if state.is_tripped() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    // Close listening socket immediately and abort every active client task.
    drop(listener);
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
}

async fn handle_client_connection(client: TcpStream, state: Arc<BridgeState>) {
    let _guard = ActiveConnGuard::new(Arc::clone(&state));
    let _ = client.set_nodelay(true);

    let mut first = [0u8; 1];
    let peeked = tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => return,
        res = tokio::time::timeout(state.config.handshake_timeout, client.peek(&mut first)) => res,
    };

    let Ok(Ok(n)) = peeked else {
        return;
    };
    if n == 0 {
        return;
    }

    if first[0] == 0x05 {
        handle_local_socks5(client, state).await;
    } else {
        handle_local_http(client, state).await;
    }
}

async fn handle_local_socks5(mut client: TcpStream, state: Arc<BridgeState>) {
    let timeout = state.config.handshake_timeout;

    // 1. Local SOCKS5 Greeting (NO-AUTH 0x00 only; zero browser credential prompts).
    let target = tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => return,
        res = tokio::time::timeout(timeout, read_socks5_handshake(&mut client)) => res,
    };

    let Ok(Ok(Some((target_host, target_port)))) = target else {
        return;
    };

    // 1.5. Network-layer Egress Firewall check (returns RFC 1928 0x02 without tripping Kill-Switch).
    if !state
        .check_egress(&target_host, target_port, "socks5")
        .is_allowed()
    {
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
        return;
    }

    // 2. Dial upstream STRICTLY through ProxyTransport (ZERO direct fallback!).
    let dial_res = tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => return,
        res = state.transport.connect_tcp(&state.upstream, &target_host, target_port) => res,
    };

    match dial_res {
        Ok(upstream) => {
            state.record_upstream_success();
            if client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .is_err()
                || client.flush().await.is_err()
            {
                return;
            }
            relay_bidirectional(client, upstream, &state).await;
        }
        Err(err) => {
            let _ = state.notify_if_dial_egress_blocked(&err, &target_host, target_port, "socks5");
            let reply = state.handle_dial_error(&err);
            let _ = client
                .write_all(&[0x05, reply.socks_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
            if reply.should_trip {
                state.trip_kill_switch();
            }
        }
    }
}

async fn read_socks5_handshake(client: &mut TcpStream) -> std::io::Result<Option<(String, u16)>> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] == 0 {
        return Ok(None);
    }

    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
        return Ok(None);
    }
    client.write_all(&[0x05, 0x00]).await?;
    client.flush().await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[2] != 0x00 {
        return Ok(None);
    }

    // Consume DST.ADDR + DST.PORT before sending a rejection reply so Windows Winsock
    // does not emit TCP RST (WSAECONNRESET 10054) on unread receive-buffer bytes and
    // drop the reply before the peer reads it.
    let host_res: Result<String, u8> = match req[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            client.read_exact(&mut addr).await?;
            Ok(Ipv4Addr::from(addr).to_string())
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            if len[0] == 0 {
                Err(0x01)
            } else {
                let mut domain = vec![0u8; len[0] as usize];
                client.read_exact(&mut domain).await?;
                String::from_utf8(domain).map_err(|_| 0x01)
            }
        }
        0x04 => {
            let mut addr = [0u8; 16];
            client.read_exact(&mut addr).await?;
            Ok(Ipv6Addr::from(addr).to_string())
        }
        _ => Err(0x08),
    };

    if matches!(req[3], 0x01 | 0x03 | 0x04) {
        let mut port_bytes = [0u8; 2];
        client.read_exact(&mut port_bytes).await?;
        let port = u16::from_be_bytes(port_bytes);

        if req[1] != 0x01 {
            // Reject BIND (0x02) and UDP ASSOCIATE (0x03) with Command Not Supported (0x07).
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
            return Ok(None);
        }

        let host = match host_res {
            Ok(h) => h,
            Err(rep) => {
                let _ = client
                    .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                let _ = client.flush().await;
                let _ = client.shutdown().await;
                return Ok(None);
            }
        };

        if port == 0 {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            let _ = client.flush().await;
            let _ = client.shutdown().await;
            return Ok(None);
        }

        return Ok(Some((host, port)));
    }

    let rep = if req[1] != 0x01 { 0x07 } else { 0x08 };
    let _ = client
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
    Ok(None)
}

async fn handle_local_http(mut client: TcpStream, state: Arc<BridgeState>) {
    let max_bytes = state.config.max_http_header_bytes;
    let timeout = state.config.handshake_timeout;

    let read_res = tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => return,
        res = tokio::time::timeout(timeout, read_http_head(&mut client, max_bytes)) => res,
    };

    let Ok(Ok(Some((buf, header_end)))) = read_res else {
        return;
    };

    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            write_http_error(&mut client, 400, "Bad Request").await;
            return;
        }
    };
    let body_prefix = &buf[header_end..];

    let Some(head_body) = head_str.strip_suffix("\r\n\r\n") else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };

    let mut lines = head_body.split("\r\n");
    let Some(req_line) = lines.next() else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };

    // Reject bare \r, bare \n, \0, or any ASCII control byte in the request line.
    if req_line.is_empty() || req_line.bytes().any(|b| b < 0x20 || b == 0x7F) {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    }

    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };

    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || target.is_empty()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    }

    let raw_headers: Vec<&str> = lines.collect();
    if !validate_http_headers(&raw_headers) {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority_host_port(target, None) else {
            write_http_error(&mut client, 400, "Bad Request").await;
            return;
        };

        if !state.check_egress(&host, port, "http_connect").is_allowed() {
            write_http_egress_blocked(&mut client).await;
            return;
        }

        let dial_res = tokio::select! {
            biased;
            _ = state.kill_switch.cancelled() => return,
            res = state.transport.connect_tcp(&state.upstream, &host, port) => res,
        };

        match dial_res {
            Ok(mut upstream) => {
                state.record_upstream_success();
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                    || client.flush().await.is_err()
                {
                    return;
                }
                if !body_prefix.is_empty()
                    && (upstream.write_all(body_prefix).await.is_err()
                        || upstream.flush().await.is_err())
                {
                    return;
                }
                relay_bidirectional(client, upstream, &state).await;
            }
            Err(err) => {
                let is_egress =
                    state.notify_if_dial_egress_blocked(&err, &host, port, "http_connect");
                let reply = state.handle_dial_error(&err);
                if is_egress {
                    write_http_egress_blocked(&mut client).await;
                } else {
                    write_http_error(&mut client, reply.http_status, reply.http_reason).await;
                }
                if reply.should_trip {
                    state.trip_kill_switch();
                }
            }
        }
        return;
    }

    // Plain HTTP request (GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH/...):
    // rewrite to origin-form, strip hop-by-hop & Proxy-* headers, set Connection: close.
    let Some((host, port, origin_form)) = parse_plain_http_target(target, &raw_headers) else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };

    if !state.check_egress(&host, port, "http_plain").is_allowed() {
        write_http_egress_blocked(&mut client).await;
        return;
    }

    let rewritten = rewrite_plain_http_request(method, &origin_form, &host, port, &raw_headers);

    let dial_res = tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => return,
        res = state.transport.connect_tcp(&state.upstream, &host, port) => res,
    };

    match dial_res {
        Ok(mut upstream) => {
            let write_failed = upstream.write_all(&rewritten).await.is_err()
                || (!body_prefix.is_empty() && upstream.write_all(body_prefix).await.is_err())
                || upstream.flush().await.is_err();
            if write_failed {
                let should_trip = state.record_upstream_failure("plain_http_write");
                write_http_error(&mut client, 502, "Bad Gateway").await;
                if should_trip {
                    state.trip_kill_switch();
                }
                return;
            }
            state.record_upstream_success();
            relay_bidirectional(client, upstream, &state).await;
        }
        Err(err) => {
            let is_egress = state.notify_if_dial_egress_blocked(&err, &host, port, "http_plain");
            let reply = state.handle_dial_error(&err);
            if is_egress {
                write_http_egress_blocked(&mut client).await;
            } else {
                write_http_error(&mut client, reply.http_status, reply.http_reason).await;
            }
            if reply.should_trip {
                state.trip_kill_switch();
            }
        }
    }
}

async fn read_http_head(
    client: &mut TcpStream,
    max_bytes: usize,
) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = pos + 4;
            if header_end > max_bytes {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = client.flush().await;
                return Ok(None);
            }
            return Ok(Some((buf, header_end)));
        }
        if buf.len() > max_bytes {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = client.flush().await;
            return Ok(None);
        }
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_http_headers(raw_headers: &[&str]) -> bool {
    let mut content_length_val: Option<&str> = None;
    let mut has_transfer_encoding = false;
    let mut host_count: usize = 0;

    for line in raw_headers {
        if line.is_empty() {
            return false;
        }
        // Strictly reject bare \r, bare \n, \0, and disallowed ASCII control characters.
        if line.bytes().any(|b| {
            b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7F
        }) {
            return false;
        }
        let Some((name, val)) = line.split_once(':') else {
            return false;
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return false;
        }
        if !val.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7F)) {
            return false;
        }

        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return false;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let trimmed_cl = val.trim();
            if trimmed_cl.is_empty() || !trimmed_cl.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if let Some(prev) = content_length_val {
                if prev != trimmed_cl {
                    return false;
                }
            } else {
                content_length_val = Some(trimmed_cl);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
    }

    !(content_length_val.is_some() && has_transfer_encoding)
}

fn parse_authority_host_port(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let v6 = trimmed[1..close].parse::<Ipv6Addr>().ok()?;
        let rest = &trimmed[close + 1..];
        let port = if rest.is_empty() {
            default_port?
        } else {
            let p_str = rest.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((v6.to_string(), port));
    }

    if let Some((h_raw, p_raw)) = trimmed.split_once(':') {
        if p_raw.is_empty() || !p_raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let host = normalize_proxy_host(h_raw).ok()?;
        let port = p_raw.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, port))
    } else {
        let port = default_port?;
        let host = normalize_proxy_host(trimmed).ok()?;
        Some((host, port))
    }
}

fn parse_plain_http_target(target: &str, headers: &[&str]) -> Option<(String, u16, String)> {
    if target.starts_with('/') {
        let host_hdr = headers.iter().find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("host") {
                Some(val.trim())
            } else {
                None
            }
        })?;
        let (host, port) = parse_authority_host_port(host_hdr, Some(80))?;
        return Some((host, port, target.to_string()));
    }

    let parsed = Url::parse(target).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let raw_host = parsed.host_str()?;
    let host = normalize_proxy_host(raw_host).ok()?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    if port == 0 {
        return None;
    }

    let mut origin = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    if let Some(q) = parsed.query() {
        origin.push('?');
        origin.push_str(q);
    }

    Some((host, port, origin))
}

fn rewrite_plain_http_request(
    method: &str,
    origin_form: &str,
    host: &str,
    port: u16,
    headers: &[&str],
) -> Vec<u8> {
    let mut dynamic_hop_by_hop: HashSet<String> = HashSet::new();
    for line in headers {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("connection") {
                for token in val.split(',') {
                    let t = token.trim().to_ascii_lowercase();
                    // RFC 9110 §7.6.1: never allow Connection tokens to strip end-to-end framing/routing headers.
                    if !t.is_empty()
                        && !matches!(t.as_str(), "content-length" | "transfer-encoding" | "host")
                    {
                        dynamic_hop_by_hop.insert(t);
                    }
                }
            }
        }
    }

    let mut out = String::with_capacity(512);
    out.push_str(method);
    out.push(' ');
    out.push_str(origin_form);
    out.push_str(" HTTP/1.1\r\n");

    let uri_host = format_host_for_uri(host);
    if port == 80 {
        out.push_str(&format!("Host: {uri_host}\r\n"));
    } else {
        out.push_str(&format!("Host: {uri_host}:{port}\r\n"));
    }

    for line in headers {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "keep-alive"
                | "connection"
                | "te"
                | "trailer"
                | "upgrade"
        ) || dynamic_hop_by_hop.contains(&lower)
        {
            continue;
        }
        out.push_str(name.trim());
        out.push_str(": ");
        out.push_str(val.trim());
        out.push_str("\r\n");
    }

    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

async fn write_http_error(client: &mut TcpStream, status: u16, reason: &str) {
    let resp =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

async fn write_http_egress_blocked(client: &mut TcpStream) {
    let resp = b"HTTP/1.1 403 Forbidden\r\nX-Onigiri-Blocked: egress-policy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = client.write_all(resp).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

async fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: Box<dyn AsyncReadWriteUnpin>,
    state: &BridgeState,
) {
    tokio::select! {
        biased;
        _ = state.kill_switch.cancelled() => {
            // Immediately drop both streams without attempting any fallback.
        }
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }
}

/// Helper verifying an IP address is IPv4 loopback (`127.0.0.1`).
pub fn is_loopback_v4(addr: SocketAddr) -> bool {
    addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex as StdMutex;

    use cfm_domain::models::ProxyProtocol;
    use data_encoding::BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::parser::parse_proxy_batch;
    use crate::test_support::{
        test_tls_connector, CanaryTargetServer, MockHttpProxyConfig, MockHttpProxyServer,
        MockSocks5Config, MockSocks5Server,
    };
    use crate::transport::HttpProxyTransport;

    async fn http_connect_via_bridge(
        bridge_addr: SocketAddr,
        target: &str,
    ) -> std::io::Result<(TcpStream, String)> {
        let mut s = TcpStream::connect(bridge_addr).await?;
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut buf = vec![0u8; 512];
        let n = s.read(&mut buf).await?;
        Ok((s, String::from_utf8_lossy(&buf[..n]).to_string()))
    }

    async fn socks5_connect_via_bridge(
        bridge_addr: SocketAddr,
        atyp: u8,
        target_host: &str,
        target_port: u16,
    ) -> std::io::Result<(TcpStream, u8)> {
        let mut s = TcpStream::connect(bridge_addr).await?;
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet_resp = [0u8; 2];
        s.read_exact(&mut greet_resp).await?;
        assert_eq!(greet_resp, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, atyp];
        match atyp {
            0x01 => req.extend_from_slice(&target_host.parse::<Ipv4Addr>().unwrap().octets()),
            0x03 => {
                req.push(target_host.len() as u8);
                req.extend_from_slice(target_host.as_bytes());
            }
            0x04 => req.extend_from_slice(&target_host.parse::<Ipv6Addr>().unwrap().octets()),
            _ => unreachable!(),
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        s.write_all(&req).await?;

        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await?;
        Ok((s, rep[1]))
    }

    #[tokio::test]
    async fn loopback_binding_and_multiplexed_http_connect_plain_http_and_socks5() {
        let echo = CanaryTargetServer::spawn_echo().await;

        // Spawn an HTTP header-inspector target to verify plain HTTP rewrite & Proxy-Auth stripping!
        let inspect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inspect_addr = inspect_listener.local_addr().unwrap();
        let received_http = Arc::new(StdMutex::new(String::new()));
        let recv_c = Arc::clone(&received_http);
        let inspect_handle = tokio::spawn(async move {
            let Ok((mut s, _)) = inspect_listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *recv_c.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        });

        let upstream_socks = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("bridge_u".to_string(), "bridge_p".to_string())),
            ..Default::default()
        })
        .await;

        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: upstream_socks.addr.port(),
            username: Some("bridge_u".to_string()),
            password: Some("bridge_p".to_string()),
        };

        let bridge = ProxyBridgeServer::start(upstream, CancellationToken::new())
            .await
            .expect("bridge starts");

        // 1. Strict 127.0.0.1:0 binding
        assert!(is_loopback_v4(bridge.local_addr()));
        assert!(bridge.local_port() > 0);
        assert!(!bridge.is_kill_switch_tripped());

        // 2. Local HTTP CONNECT -> upstream SOCKS5 -> echo
        let (mut c1, head1) = http_connect_via_bridge(bridge.local_addr(), &echo.addr.to_string())
            .await
            .unwrap();
        assert!(head1.starts_with("HTTP/1.1 200"));
        c1.write_all(b"connect-ok").await.unwrap();
        let mut r1 = [0u8; 10];
        c1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"connect-ok");
        drop(c1);

        // 3. Local plain HTTP POST -> origin-form rewrite, hop-by-hop & Proxy-Authorization stripped
        let mut c2 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        let raw_post = format!(
            "POST http://{inspect_addr}/api/v1?x=1 HTTP/1.1\r\n\
             Host: {inspect_addr}\r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic c2hvdWxkX2JlX3N0cmlwcGVk\r\n\
             Connection: X-Custom-Hop\r\n\
             X-Custom-Hop: drop-me\r\n\
             X-Keep: yes\r\n\
             Content-Length: 9\r\n\r\n\
             body-data"
        );
        c2.write_all(raw_post.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        c2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(resp2_str.contains("200 OK") && resp2_str.ends_with("OK"));

        let seen_req = received_http.lock().unwrap().clone();
        assert!(seen_req.starts_with("POST /api/v1?x=1 HTTP/1.1\r\n"));
        assert!(!seen_req
            .to_ascii_lowercase()
            .contains("proxy-authorization"));
        assert!(!seen_req.to_ascii_lowercase().contains("proxy-connection"));
        assert!(!seen_req.to_ascii_lowercase().contains("x-custom-hop"));
        assert!(seen_req.contains("X-Keep: yes"));
        assert!(seen_req.contains("Connection: close\r\n"));
        assert!(seen_req.ends_with("body-data"));

        // 4. Local SOCKS5 -> upstream SOCKS5 (IPv4)
        let (mut c3, rep3) =
            socks5_connect_via_bridge(bridge.local_addr(), 0x01, "127.0.0.1", echo.addr.port())
                .await
                .unwrap();
        assert_eq!(rep3, 0x00);
        c3.write_all(b"socks5-ok").await.unwrap();
        let mut r3 = [0u8; 9];
        c3.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3, b"socks5-ok");
        drop(c3);

        // 5. Local SOCKS5 rejects UDP ASSOCIATE (0x03) with REP = 0x07
        let mut c4 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c4.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g4 = [0u8; 2];
        c4.read_exact(&mut g4).await.unwrap();
        c4.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep4 = [0u8; 10];
        c4.read_exact(&mut rep4).await.unwrap();
        assert_eq!(rep4[1], 0x07);

        // 6. Local HTTPS upstream proxy over bridge via custom TLS connector
        let tls_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            tls: true,
            expected_auth: Some(("u".to_string(), "p".to_string())),
            ..Default::default()
        })
        .await;
        let https_bridge = ProxyBridgeServer::start_with_transport(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Https,
                host: "localhost".to_string(),
                port: tls_proxy.addr.port(),
                username: Some("u".to_string()),
                password: Some("p".to_string()),
            },
            Arc::new(HttpProxyTransport::with_tls_connector(
                "https",
                Duration::from_secs(5),
                test_tls_connector(),
            )),
            CancellationToken::new(),
            ProxyBridgeConfig::default(),
        )
        .await
        .unwrap();
        let (mut c5, head5) =
            http_connect_via_bridge(https_bridge.local_addr(), &echo.addr.to_string())
                .await
                .unwrap();
        assert!(head5.starts_with("HTTP/1.1 200"));
        c5.write_all(b"tls-bridge").await.unwrap();
        let mut r5 = [0u8; 10];
        c5.read_exact(&mut r5).await.unwrap();
        assert_eq!(&r5, b"tls-bridge");

        https_bridge.shutdown().await;
        bridge.shutdown().await;
        tls_proxy.shutdown().await;
        upstream_socks.shutdown().await;
        inspect_handle.abort();
        echo.shutdown();
    }

    #[tokio::test]
    async fn kill_switch_upstream_killed_mid_session_zero_direct_fallback() {
        let canary = CanaryTargetServer::spawn_echo().await;
        let upstream_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;
        let bridge = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: upstream_proxy.addr.port(),
                username: None,
                password: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        // Open active tunnel #1 through bridge -> verify working.
        let (mut tunnel1, head1) =
            http_connect_via_bridge(bridge.local_addr(), &canary.addr.to_string())
                .await
                .unwrap();
        assert!(head1.starts_with("HTTP/1.1 200"));
        tunnel1.write_all(b"alive").await.unwrap();
        let mut buf = [0u8; 5];
        tunnel1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"alive");
        let hits_before_kill = canary.direct_hits();
        assert_eq!(hits_before_kill, 1);

        // KILL upstream proxy!
        upstream_proxy.shutdown().await;

        // Tunnel #1 drops cleanly (EOF / reset).
        let mut eof_buf = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(2), tunnel1.read(&mut eof_buf)).await;

        // Probes 1..=4 fail with 502 and 0 direct canary hits while keeping the bridge alive.
        for attempt in 1..=4u32 {
            let (_, head) = http_connect_via_bridge(bridge.local_addr(), &canary.addr.to_string())
                .await
                .unwrap();
            assert!(
                head.starts_with("HTTP/1.1 502"),
                "probe {attempt} expected 502, got: {head}"
            );
            assert!(
                !bridge.is_kill_switch_tripped(),
                "probe {attempt} must not trip Kill-Switch before threshold 5"
            );
            assert_eq!(bridge.consecutive_upstream_failures(), attempt);
            assert_eq!(
                canary.direct_hits(),
                hits_before_kill,
                "HARD KILL-SWITCH VIOLATION on probe {attempt}: direct fallback hit canary!"
            );
        }

        // Probe 5 reaches threshold -> returns 502 and trips Kill-Switch!
        let (_, head5) = http_connect_via_bridge(bridge.local_addr(), &canary.addr.to_string())
            .await
            .unwrap();
        assert!(head5.starts_with("HTTP/1.1 502"));
        assert_eq!(bridge.consecutive_upstream_failures(), 5);
        assert!(bridge.is_kill_switch_tripped());

        // Subsequent requests MUST fail (listener closed) and canary sees ZERO new direct connections!
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(bridge.local_addr()).await.is_err());
        assert_eq!(bridge.active_connections(), 0);
        assert_eq!(
            canary.direct_hits(),
            hits_before_kill,
            "HARD KILL-SWITCH VIOLATION: direct fallback hit canary!"
        );

        bridge.shutdown().await;
        canary.shutdown();
    }

    #[tokio::test]
    async fn kill_switch_407_auth_failure_immediately_aborts_existing_tunnels() {
        let canary = CanaryTargetServer::spawn_echo().await;

        // Custom upstream that accepts connection #1 cleanly, then returns 407 on connection #2!
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let canary_addr = canary.addr;
        let proxy_handle = tokio::spawn(async move {
            let mut count = 0usize;
            loop {
                let Ok((mut s, _)) = proxy_listener.accept().await else {
                    break;
                };
                count += 1;
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    if count == 1 {
                        let mut target = TcpStream::connect(canary_addr).await.unwrap();
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let bridge = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: proxy_addr.port(),
                username: Some("u".to_string()),
                password: Some("p".to_string()),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        // Establish tunnel #1 (stays open and idle)
        let (mut tunnel1, head1) =
            http_connect_via_bridge(bridge.local_addr(), &canary.addr.to_string())
                .await
                .unwrap();
        assert!(head1.starts_with("HTTP/1.1 200"));
        assert_eq!(canary.direct_hits(), 1);

        // Connection #2 hits 407 -> bridge sends 502 and trips Kill-Switch!
        let (_, head2) = http_connect_via_bridge(bridge.local_addr(), &canary.addr.to_string())
            .await
            .unwrap();
        assert!(head2.starts_with("HTTP/1.1 502"));
        assert!(bridge.is_kill_switch_tripped());

        // Existing idle tunnel #1 MUST be aborted immediately (< 500ms)!
        let mut b = [0u8; 8];
        let read_res = tokio::time::timeout(Duration::from_millis(500), tunnel1.read(&mut b))
            .await
            .expect("existing tunnel1 must abort promptly on Kill-Switch");
        assert!(matches!(read_res, Ok(0) | Err(_)));
        assert_eq!(canary.direct_hits(), 1);

        bridge.shutdown().await;
        proxy_handle.abort();
        canary.shutdown();
    }

    #[tokio::test]
    async fn kill_switch_external_cancel_and_drop_abort_active_tunnels_immediately() {
        let canary = CanaryTargetServer::spawn_echo().await;
        let upstream_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;

        // Subcase A: External CancellationToken aborts 2 active tunnels within < 500ms.
        let token = CancellationToken::new();
        let bridge_a = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: upstream_proxy.addr.port(),
                username: None,
                password: None,
            },
            token.clone(),
        )
        .await
        .unwrap();

        let (mut t1, _) = http_connect_via_bridge(bridge_a.local_addr(), &canary.addr.to_string())
            .await
            .unwrap();
        let (mut t2, _) = http_connect_via_bridge(bridge_a.local_addr(), &canary.addr.to_string())
            .await
            .unwrap();
        assert_eq!(bridge_a.active_connections(), 2);

        token.cancel();
        let mut buf = [0u8; 8];
        let r1 = tokio::time::timeout(Duration::from_millis(500), t1.read(&mut buf))
            .await
            .expect("t1 aborted");
        let r2 = tokio::time::timeout(Duration::from_millis(500), t2.read(&mut buf))
            .await
            .expect("t2 aborted");
        assert!(matches!(r1, Ok(0) | Err(_)));
        assert!(matches!(r2, Ok(0) | Err(_)));
        bridge_a.shutdown().await;

        // Subcase B: `drop(bridge)` immediately cancels tunnels and closes listener.
        let bridge_b = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: upstream_proxy.addr.port(),
                username: None,
                password: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let addr_b = bridge_b.local_addr();
        let (mut t3, _) = http_connect_via_bridge(addr_b, &canary.addr.to_string())
            .await
            .unwrap();

        drop(bridge_b);
        let r3 = tokio::time::timeout(Duration::from_millis(500), t3.read(&mut buf))
            .await
            .expect("t3 aborted on Drop");
        assert!(matches!(r3, Ok(0) | Err(_)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(addr_b).await.is_err());

        upstream_proxy.shutdown().await;
        canary.shutdown();
    }

    #[tokio::test]
    async fn zero_secret_leakage_in_tracing_logs_across_parser_transport_and_bridge() {
        #[derive(Clone)]
        struct SharedBuf(Arc<StdMutex<Vec<u8>>>);
        struct BufWriter(Arc<StdMutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        let sentinel = "CFM_SECRET_PW_98765";
        let basic_token = BASE64.encode(format!("audituser:{sentinel}").as_bytes());
        let log_buf = Arc::new(StdMutex::new(Vec::<u8>::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let proxy_407 = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            force_407: true,
            ..Default::default()
        })
        .await;

        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: proxy_407.addr.port(),
            username: Some("audituser".to_string()),
            password: Some(sentinel.to_string()),
        };

        let _dispatch = tracing::subscriber::set_default(subscriber);

        // Exercise parser (valid + malformed with password)
        let _ = parse_proxy_batch(&format!(
            "http://audituser:{sentinel}@1.2.3.4:8080\nftp://audituser:{sentinel}@bad:99999\n"
        ));

        // Exercise bridge + Kill-Switch on 407
        let bridge = ProxyBridgeServer::start(upstream, CancellationToken::new())
            .await
            .unwrap();
        let _ = http_connect_via_bridge(bridge.local_addr(), "example.com:443").await;
        bridge.shutdown().await;
        proxy_407.shutdown().await;

        let captured = String::from_utf8_lossy(&log_buf.lock().unwrap()).to_string();
        assert!(
            !captured.contains(sentinel),
            "raw proxy password leaked into tracing logs!"
        );
        assert!(
            !captured.contains(&basic_token),
            "Base64 Basic auth token leaked into tracing logs!"
        );
    }

    #[tokio::test]
    async fn bridge_socks5_domain_preserves_remote_dns_and_auth_reject_trips_kill_switch() {
        let canary = CanaryTargetServer::spawn_echo().await;

        // 1. Local SOCKS5 DOMAINNAME (ATYP=0x03) -> Bridge -> Upstream SOCKS5 (ATYP=0x03 verbatim!)
        let upstream_ok = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("u".to_string(), "p".to_string())),
            redirect_target: Some(canary.addr),
            ..Default::default()
        })
        .await;

        let bridge_ok = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: upstream_ok.addr.port(),
                username: Some("u".to_string()),
                password: Some("p".to_string()),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let (mut s, rep) = socks5_connect_via_bridge(
            bridge_ok.local_addr(),
            0x03,
            "nonexistent.bridge.invalid",
            443,
        )
        .await
        .unwrap();
        assert_eq!(rep, 0x00);
        s.write_all(b"dns-remote").await.unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"dns-remote");

        let seen = upstream_ok.seen_targets.lock().await.clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].atyp, 0x03);
        assert_eq!(seen[0].host, "nonexistent.bridge.invalid");
        assert_eq!(seen[0].port, 443);
        bridge_ok.shutdown().await;
        upstream_ok.shutdown().await;

        // 2. Upstream SOCKS5 auth rejection trips Kill-Switch with ZERO direct canary hits!
        let hits_before = canary.direct_hits();
        let upstream_reject = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("right".to_string(), "pass".to_string())),
            ..Default::default()
        })
        .await;
        let bridge_bad = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: upstream_reject.addr.port(),
                username: Some("wrong".to_string()),
                password: Some("wrong".to_string()),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let (_, rep_fail) = socks5_connect_via_bridge(
            bridge_bad.local_addr(),
            0x01,
            "127.0.0.1",
            canary.addr.port(),
        )
        .await
        .unwrap();
        assert_eq!(rep_fail, 0x01);
        assert!(bridge_bad.is_kill_switch_tripped());
        assert_eq!(canary.direct_hits(), hits_before);

        bridge_bad.shutdown().await;
        upstream_reject.shutdown().await;
        canary.shutdown();
    }

    #[tokio::test]
    async fn bridge_blocks_bare_cr_lf_smuggling_te_cl_duphost_protects_connection_framing_and_enforces_exact_cap(
    ) {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let received_requests = Arc::new(StdMutex::new(Vec::<String>::new()));
        let hits_c = Arc::clone(&target_hits);
        let recv_c = Arc::clone(&received_requests);

        let target_handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_c);
                let recv = Arc::clone(&recv_c);
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match tokio::time::timeout(Duration::from_millis(300), s.read(&mut chunk))
                            .await
                        {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let head = String::from_utf8_lossy(&buf[..pos]);
                                    let cl = head
                                        .lines()
                                        .find(|l| {
                                            l.to_ascii_lowercase().starts_with("content-length:")
                                        })
                                        .and_then(|l| l.split_once(':'))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                        .unwrap_or(0);
                                    if buf.len() >= pos + 4 + cl {
                                        break;
                                    }
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    recv.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf).to_string());
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let upstream = MockHttpProxyServer::spawn(MockHttpProxyConfig::default()).await;
        let bridge = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: upstream.addr.port(),
                username: None,
                password: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let send_raw = |payload: Vec<u8>| {
            let addr = bridge.local_addr();
            async move {
                let mut s = TcpStream::connect(addr).await.unwrap();
                s.write_all(&payload).await.unwrap();
                let mut resp = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await;
                String::from_utf8_lossy(&resp).to_string()
            }
        };

        // 1. Bare-LF header smuggling -> 400 Bad Request, zero forwarding
        let resp_lf = send_raw(
            format!(
                "GET http://{target_addr}/smuggle HTTP/1.1\r\n\
                 Host: {target_addr}\r\n\
                 X-Innocent: ok\nProxy-Authorization: Basic c2VjcmV0OnBhc3M=\r\n\r\n"
            )
            .into_bytes(),
        )
        .await;
        assert!(resp_lf.starts_with("HTTP/1.1 400"), "got: {resp_lf}");

        // 2. Bare-CR header smuggling -> 400 Bad Request, zero forwarding
        let resp_cr = send_raw(
            format!(
                "GET http://{target_addr}/cr HTTP/1.1\r\n\
                 Host: {target_addr}\r\n\
                 X-A: 1\rProxy-Authorization: Basic c2VjcmV0\r\n\r\n"
            )
            .into_bytes(),
        )
        .await;
        assert!(resp_cr.starts_with("HTTP/1.1 400"), "got: {resp_cr}");

        // 3. Transfer-Encoding + Content-Length together -> 400 Bad Request
        let resp_te_cl = send_raw(
            format!(
                "POST http://{target_addr}/both HTTP/1.1\r\n\
                 Host: {target_addr}\r\n\
                 Transfer-Encoding: chunked\r\n\
                 Content-Length: 5\r\n\r\n0\r\n\r\n"
            )
            .into_bytes(),
        )
        .await;
        assert!(resp_te_cl.starts_with("HTTP/1.1 400"), "got: {resp_te_cl}");

        // 4. Duplicate Host headers -> 400 Bad Request
        let resp_dup_host = send_raw(
            format!(
                "GET http://{target_addr}/dup HTTP/1.1\r\n\
                 Host: {target_addr}\r\n\
                 Host: evil.example.com\r\n\r\n"
            )
            .into_bytes(),
        )
        .await;
        assert!(
            resp_dup_host.starts_with("HTTP/1.1 400"),
            "got: {resp_dup_host}"
        );

        // 5. Header missing ':' & whitespace in header name -> 400 Bad Request
        let resp_malformed = send_raw(
            format!(
                "GET http://{target_addr}/bad HTTP/1.1\r\n\
                 Host : {target_addr}\r\n\r\n"
            )
            .into_bytes(),
        )
        .await;
        assert!(
            resp_malformed.starts_with("HTTP/1.1 400"),
            "got: {resp_malformed}"
        );

        // 5b. RFC 9110 §7.2: signed '+port' in CONNECT authority (IPv4 & IPv6) -> 400 Bad Request
        let resp_plus_v4 =
            send_raw(b"CONNECT 127.0.0.1:+80 HTTP/1.1\r\nHost: 127.0.0.1:+80\r\n\r\n".to_vec())
                .await;
        assert!(
            resp_plus_v4.starts_with("HTTP/1.1 400"),
            "got: {resp_plus_v4}"
        );
        let resp_plus_v6 =
            send_raw(b"CONNECT [::1]:+443 HTTP/1.1\r\nHost: [::1]:+443\r\n\r\n".to_vec()).await;
        assert!(
            resp_plus_v6.starts_with("HTTP/1.1 400"),
            "got: {resp_plus_v6}"
        );

        // 6. Exact off-by-chunk cap: max_http_header_bytes (32768) + 500 = 33268 bytes -> 431!
        let cap_prefix =
            format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\nX-Pad: ");
        let cap_suffix = "\r\n\r\n";
        let exact_over_len = ProxyBridgeConfig::default().max_http_header_bytes + 500;
        let pad_len = exact_over_len - cap_prefix.len() - cap_suffix.len();
        let mut over_req = Vec::with_capacity(exact_over_len);
        over_req.extend_from_slice(cap_prefix.as_bytes());
        over_req.extend(std::iter::repeat_n(b'A', pad_len));
        over_req.extend_from_slice(cap_suffix.as_bytes());
        assert_eq!(over_req.len(), 33_268);
        let resp_431 = send_raw(over_req).await;
        assert!(resp_431.starts_with("HTTP/1.1 431"), "got: {resp_431}");

        // ZERO malicious requests reached the target!
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);

        // 7. `Connection: Content-Length, Host, X-Drop` MUST NOT strip Content-Length or Host,
        //    AND plain HTTP POST with > 4 KiB body (16 KiB) delivers full body verbatim!
        let large_body = "B".repeat(16 * 1024);
        let valid_post = format!(
            "POST http://{target_addr}/large HTTP/1.1\r\n\
             Host: {target_addr}\r\n\
             Connection: Content-Length, Host, X-Drop\r\n\
             X-Drop: bye\r\n\
             Content-Length: {}\r\n\r\n{large_body}",
            large_body.len()
        );
        let resp_post = send_raw(valid_post.into_bytes()).await;
        assert!(resp_post.starts_with("HTTP/1.1 200"), "got: {resp_post}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);

        let seen = received_requests.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("POST /large HTTP/1.1\r\n"));
        assert!(seen[0].contains(&format!("Host: {target_addr}\r\n")));
        assert!(seen[0].contains(&format!("Content-Length: {}\r\n", large_body.len())));
        assert!(!seen[0].to_ascii_lowercase().contains("x-drop"));
        assert!(seen[0].ends_with(&large_body));

        bridge.shutdown().await;
        upstream.shutdown().await;
        target_handle.abort();
    }

    #[tokio::test]
    async fn target_rejections_and_phase_b_timeouts_do_not_trip_kill_switch() {
        use std::collections::VecDeque;

        use crate::transport::Socks5ProxyTransport;

        let canary = CanaryTargetServer::spawn_echo().await;

        // --- Subcase A: HTTP upstream target statuses + Phase-B timeouts ---
        enum HttpAction {
            Tunnel,
            Status(u16),
            Stall,
        }
        let http_actions = Arc::new(StdMutex::new(VecDeque::from([
            HttpAction::Tunnel,      // idle keepalive tunnel
            HttpAction::Status(403), // HTTP CONNECT -> 403
            HttpAction::Status(404), // HTTP CONNECT -> 404
            HttpAction::Status(405), // HTTP CONNECT -> 405
            HttpAction::Status(429), // HTTP CONNECT -> 429
            HttpAction::Status(502), // HTTP CONNECT -> 502
            HttpAction::Status(503), // HTTP CONNECT -> 503
            HttpAction::Status(504), // HTTP CONNECT -> 504
            HttpAction::Status(401), // HTTP CONNECT (not in allowlist) -> 502
            HttpAction::Status(500), // HTTP CONNECT (not in allowlist) -> 502
            HttpAction::Stall,       // HTTP CONNECT Phase-B timeout -> 504
            HttpAction::Status(403), // plain HTTP GET -> 403
            HttpAction::Stall,       // plain HTTP GET Phase-B timeout -> 504
            HttpAction::Status(403), // local SOCKS5 -> 0x02
            HttpAction::Status(404), // local SOCKS5 -> 0x04
            HttpAction::Status(504), // local SOCKS5 -> 0x06
            HttpAction::Status(502), // local SOCKS5 -> 0x01
            HttpAction::Stall,       // local SOCKS5 Phase-B timeout -> 0x06
        ])));
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let actions_c = Arc::clone(&http_actions);
        let canary_addr = canary.addr;
        let http_proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = http_listener.accept().await else {
                    break;
                };
                let action = actions_c
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(HttpAction::Status(502));
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    match action {
                        HttpAction::Tunnel => {
                            let mut target = TcpStream::connect(canary_addr).await.unwrap();
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                        }
                        HttpAction::Status(code) => {
                            let resp = format!(
                                "HTTP/1.1 {code} Err\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        HttpAction::Stall => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });

        let http_bridge = ProxyBridgeServer::start_with_transport(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: http_addr.port(),
                username: None,
                password: None,
            },
            Arc::new(HttpProxyTransport::with_timeout(
                "http",
                Duration::from_millis(120),
            )),
            CancellationToken::new(),
            ProxyBridgeConfig::default(),
        )
        .await
        .unwrap();

        let (mut idle_http, head_ok) =
            http_connect_via_bridge(http_bridge.local_addr(), &canary.addr.to_string())
                .await
                .unwrap();
        assert!(head_ok.starts_with("HTTP/1.1 200"));
        assert_eq!(canary.direct_hits(), 1);

        for expected in [
            "HTTP/1.1 403 Forbidden",
            "HTTP/1.1 404 Not Found",
            "HTTP/1.1 405 Method Not Allowed",
            "HTTP/1.1 429 Too Many Requests",
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/1.1 504 Gateway Timeout",
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 504 Gateway Timeout",
        ] {
            let (_, head) =
                http_connect_via_bridge(http_bridge.local_addr(), &canary.addr.to_string())
                    .await
                    .unwrap();
            assert!(
                head.starts_with(expected),
                "expected `{expected}`, got `{head}`"
            );
            assert!(!http_bridge.is_kill_switch_tripped());
            assert_eq!(http_bridge.consecutive_upstream_failures(), 0);
        }

        // Plain HTTP GET target rejection (403) and Phase-B timeout (504)
        for expected in ["HTTP/1.1 403 Forbidden", "HTTP/1.1 504 Gateway Timeout"] {
            let mut c = TcpStream::connect(http_bridge.local_addr()).await.unwrap();
            let req =
                format!("GET http://{canary_addr}/blocked HTTP/1.1\r\nHost: {canary_addr}\r\n\r\n");
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with(expected),
                "plain HTTP expected `{expected}`, got `{resp_str}`"
            );
            assert!(!http_bridge.is_kill_switch_tripped());
            assert_eq!(http_bridge.consecutive_upstream_failures(), 0);
        }

        // Local SOCKS5 mapped replies over HTTP upstream
        for expected_rep in [0x02u8, 0x04, 0x06, 0x01, 0x06] {
            let (_, rep) = socks5_connect_via_bridge(
                http_bridge.local_addr(),
                0x01,
                "127.0.0.1",
                canary.addr.port(),
            )
            .await
            .unwrap();
            assert_eq!(rep, expected_rep);
            assert!(!http_bridge.is_kill_switch_tripped());
            assert_eq!(http_bridge.consecutive_upstream_failures(), 0);
        }

        // Existing idle tunnel stays alive and canary had zero extra direct hits!
        idle_http.write_all(b"still-live").await.unwrap();
        let mut echo_buf = [0u8; 10];
        idle_http.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, b"still-live");
        assert_eq!(canary.direct_hits(), 1);

        drop(idle_http);
        http_bridge.shutdown().await;
        http_proxy_task.abort();

        // --- Subcase B: SOCKS5 upstream target REPs + Phase-B timeouts ---
        enum SocksAction {
            Tunnel,
            Rep(u8),
            Stall,
        }
        let socks_actions = Arc::new(StdMutex::new(VecDeque::from([
            SocksAction::Tunnel,    // idle keepalive tunnel
            SocksAction::Rep(0x02), // local SOCKS5 -> 0x02
            SocksAction::Rep(0x04), // local SOCKS5 -> 0x04
            SocksAction::Rep(0x05), // local SOCKS5 -> 0x05
            SocksAction::Rep(0x06), // local SOCKS5 -> 0x06
            SocksAction::Stall,     // local SOCKS5 Phase-B timeout -> 0x06
            SocksAction::Rep(0x02), // local HTTP CONNECT -> 403
            SocksAction::Rep(0x04), // local HTTP CONNECT -> 502
            SocksAction::Rep(0x05), // local HTTP CONNECT -> 502
            SocksAction::Rep(0x06), // local HTTP CONNECT -> 504
            SocksAction::Stall,     // local HTTP CONNECT Phase-B timeout -> 504
        ])));
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_actions_c = Arc::clone(&socks_actions);
        let socks_proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = socks_listener.accept().await else {
                    break;
                };
                let action = socks_actions_c
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(SocksAction::Rep(0x01));
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if s.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    if s.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut req_head = [0u8; 4];
                    if s.read_exact(&mut req_head).await.is_err() {
                        return;
                    }
                    match req_head[3] {
                        0x01 => {
                            let mut rest = [0u8; 6];
                            let _ = s.read_exact(&mut rest).await;
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if s.read_exact(&mut len).await.is_ok() {
                                let mut rest = vec![0u8; len[0] as usize + 2];
                                let _ = s.read_exact(&mut rest).await;
                            }
                        }
                        0x04 => {
                            let mut rest = [0u8; 18];
                            let _ = s.read_exact(&mut rest).await;
                        }
                        _ => return,
                    }
                    match action {
                        SocksAction::Tunnel => {
                            let mut target = TcpStream::connect(canary_addr).await.unwrap();
                            let _ = s
                                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                                .await;
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                        }
                        SocksAction::Rep(rep) => {
                            let _ = s
                                .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                        }
                        SocksAction::Stall => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });

        let socks_bridge = ProxyBridgeServer::start_with_transport(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: socks_addr.port(),
                username: None,
                password: None,
            },
            Arc::new(Socks5ProxyTransport::with_timeout(Duration::from_millis(
                120,
            ))),
            CancellationToken::new(),
            ProxyBridgeConfig::default(),
        )
        .await
        .unwrap();

        let (mut idle_socks, rep_ok) = socks5_connect_via_bridge(
            socks_bridge.local_addr(),
            0x01,
            "127.0.0.1",
            canary.addr.port(),
        )
        .await
        .unwrap();
        assert_eq!(rep_ok, 0x00);
        assert_eq!(canary.direct_hits(), 2);

        for expected_rep in [0x02u8, 0x04, 0x05, 0x06, 0x06] {
            let (_, rep) = socks5_connect_via_bridge(
                socks_bridge.local_addr(),
                0x01,
                "127.0.0.1",
                canary.addr.port(),
            )
            .await
            .unwrap();
            assert_eq!(rep, expected_rep);
            assert!(!socks_bridge.is_kill_switch_tripped());
            assert_eq!(socks_bridge.consecutive_upstream_failures(), 0);
        }

        for expected in [
            "HTTP/1.1 403 Forbidden",
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 502 Bad Gateway",
            "HTTP/1.1 504 Gateway Timeout",
            "HTTP/1.1 504 Gateway Timeout",
        ] {
            let (_, head) =
                http_connect_via_bridge(socks_bridge.local_addr(), &canary.addr.to_string())
                    .await
                    .unwrap();
            assert!(
                head.starts_with(expected),
                "SOCKS5->HTTP expected `{expected}`, got `{head}`"
            );
            assert!(!socks_bridge.is_kill_switch_tripped());
            assert_eq!(socks_bridge.consecutive_upstream_failures(), 0);
        }

        idle_socks.write_all(b"socks-live").await.unwrap();
        let mut sbuf = [0u8; 10];
        idle_socks.read_exact(&mut sbuf).await.unwrap();
        assert_eq!(&sbuf, b"socks-live");
        assert_eq!(canary.direct_hits(), 2);

        drop(idle_socks);
        socks_bridge.shutdown().await;
        socks_proxy_task.abort();
        canary.shutdown();
    }

    #[tokio::test]
    async fn transient_upstream_failures_below_threshold_recover_and_reset_streak() {
        use std::collections::VecDeque;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use async_trait::async_trait;
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct BrokenWriteStream;
        impl AsyncRead for BrokenWriteStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for BrokenWriteStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken",
                )))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        enum Step {
            UpstreamIo,
            UnclassifiedUnreachable,
            ValidationFailed,
            Target403,
            OkEcho,
            BrokenWrite,
        }

        struct ScriptedTransport {
            echo_addr: SocketAddr,
            steps: StdMutex<VecDeque<Step>>,
        }

        #[async_trait]
        impl ProxyTransport for ScriptedTransport {
            fn scheme(&self) -> &'static str {
                "http"
            }

            async fn connect_tcp(
                &self,
                _upstream: &ResolvedProxyUpstream,
                _target_host: &str,
                _target_port: u16,
            ) -> Result<Box<dyn AsyncReadWriteUnpin>, AppError> {
                let step = self
                    .steps
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Step::UpstreamIo);
                match step {
                    Step::UpstreamIo => Err(AppError::new(ErrorCode::ProxyUnreachable)
                        .with_param(PARAM_SCOPE, "upstream")
                        .with_param(PARAM_REASON, REASON_IO)),
                    Step::UnclassifiedUnreachable => {
                        Err(AppError::new(ErrorCode::ProxyUnreachable))
                    }
                    Step::ValidationFailed => Err(AppError::new(ErrorCode::ValidationFailed)),
                    Step::Target403 => Err(AppError::new(ErrorCode::ProxyUnreachable)
                        .with_param(PARAM_SCOPE, SCOPE_TARGET)
                        .with_param(PARAM_REASON, REASON_HTTP_STATUS)
                        .with_param(PARAM_HTTP_STATUS, "403")),
                    Step::OkEcho => {
                        let s = TcpStream::connect(self.echo_addr).await.unwrap();
                        Ok(Box::new(s))
                    }
                    Step::BrokenWrite => Ok(Box::new(BrokenWriteStream)),
                }
            }
        }

        let canary = CanaryTargetServer::spawn_echo().await;
        let transport = Arc::new(ScriptedTransport {
            echo_addr: canary.addr,
            steps: StdMutex::new(VecDeque::from([
                // Streak #1: 4 upstream failures (including unclassified fail-closed custom error)
                Step::UpstreamIo,
                Step::UnclassifiedUnreachable,
                Step::UpstreamIo,
                Step::UpstreamIo,
                // ValidationFailed & target 403 must not increment or trip
                Step::ValidationFailed,
                Step::Target403,
                // 1 success resets streak back to 0
                Step::OkEcho,
                // Streak #2: 4 failures (including plain_http_write) stay alive
                Step::UpstreamIo,
                Step::BrokenWrite,
                Step::UpstreamIo,
                Step::UpstreamIo,
                // 5th consecutive failure trips Kill-Switch
                Step::UpstreamIo,
            ])),
        });

        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: 18080,
            username: None,
            password: None,
        };
        let bridge = ProxyBridgeServer::start_with_transport(
            upstream.clone(),
            transport,
            CancellationToken::new(),
            ProxyBridgeConfig::default(),
        )
        .await
        .unwrap();

        // 4 upstream failures -> counter 1..=4, bridge stays alive
        for expected in 1..=4u32 {
            let (_, head) = http_connect_via_bridge(bridge.local_addr(), "example.com:443")
                .await
                .unwrap();
            assert!(head.starts_with("HTTP/1.1 502"));
            assert_eq!(bridge.consecutive_upstream_failures(), expected);
            assert!(!bridge.is_kill_switch_tripped());
        }

        // ValidationFailed does not count or trip
        let (_, head_val) = http_connect_via_bridge(bridge.local_addr(), "example.com:443")
            .await
            .unwrap();
        assert!(head_val.starts_with("HTTP/1.1 502"));
        assert_eq!(bridge.consecutive_upstream_failures(), 4);
        assert!(!bridge.is_kill_switch_tripped());

        // Target 403 does not count or trip
        let (_, head_403) = http_connect_via_bridge(bridge.local_addr(), "example.com:443")
            .await
            .unwrap();
        assert!(head_403.starts_with("HTTP/1.1 403"));
        assert_eq!(bridge.consecutive_upstream_failures(), 4);
        assert!(!bridge.is_kill_switch_tripped());

        // 1 success resets streak to 0
        let (mut ok_conn, head_ok) =
            http_connect_via_bridge(bridge.local_addr(), "example.com:443")
                .await
                .unwrap();
        assert!(head_ok.starts_with("HTTP/1.1 200"));
        assert_eq!(bridge.consecutive_upstream_failures(), 0);
        assert!(!bridge.is_kill_switch_tripped());
        ok_conn.write_all(b"ok").await.unwrap();
        let mut r = [0u8; 2];
        ok_conn.read_exact(&mut r).await.unwrap();
        assert_eq!(&r, b"ok");
        drop(ok_conn);

        // Streak #2: 1st via HTTP CONNECT
        let (_, h1) = http_connect_via_bridge(bridge.local_addr(), "example.com:443")
            .await
            .unwrap();
        assert!(h1.starts_with("HTTP/1.1 502"));
        assert_eq!(bridge.consecutive_upstream_failures(), 1);
        assert!(!bridge.is_kill_switch_tripped());

        // 2nd via plain HTTP initial write failure (counts instead of single-shot trip)
        let mut plain = TcpStream::connect(bridge.local_addr()).await.unwrap();
        plain
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut plain_resp = Vec::new();
        plain.read_to_end(&mut plain_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&plain_resp).starts_with("HTTP/1.1 502"));
        assert_eq!(bridge.consecutive_upstream_failures(), 2);
        assert!(!bridge.is_kill_switch_tripped());

        // 3rd & 4th via local SOCKS5 stay alive
        for expected in 3..=4u32 {
            let (_, rep) = socks5_connect_via_bridge(bridge.local_addr(), 0x03, "example.com", 443)
                .await
                .unwrap();
            assert_eq!(rep, 0x01);
            assert_eq!(bridge.consecutive_upstream_failures(), expected);
            assert!(!bridge.is_kill_switch_tripped());
        }

        // 5th consecutive failure trips Kill-Switch and closes listener
        let (_, h5) = http_connect_via_bridge(bridge.local_addr(), "example.com:443")
            .await
            .unwrap();
        assert!(h5.starts_with("HTTP/1.1 502"));
        assert_eq!(bridge.consecutive_upstream_failures(), 5);
        assert!(bridge.is_kill_switch_tripped());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(bridge.local_addr()).await.is_err());

        // Verify max_consecutive_upstream_failures = 0 clamps to 1
        let clamp_bridge = ProxyBridgeServer::start_with_transport(
            upstream,
            Arc::new(ScriptedTransport {
                echo_addr: canary.addr,
                steps: StdMutex::new(VecDeque::from([Step::UpstreamIo])),
            }),
            CancellationToken::new(),
            ProxyBridgeConfig {
                max_consecutive_upstream_failures: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (_, hc) = http_connect_via_bridge(clamp_bridge.local_addr(), "example.com:443")
            .await
            .unwrap();
        assert!(hc.starts_with("HTTP/1.1 502"));
        assert_eq!(clamp_bridge.consecutive_upstream_failures(), 1);
        assert!(clamp_bridge.is_kill_switch_tripped());

        clamp_bridge.shutdown().await;
        bridge.shutdown().await;
        canary.shutdown();
    }

    #[tokio::test]
    async fn plain_http_proxy_rewrites_mismatched_host_header_to_uri_authority() {
        let inspect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inspect_addr = inspect_listener.local_addr().unwrap();
        let seen_req = Arc::new(StdMutex::new(String::new()));
        let seen_c = Arc::clone(&seen_req);
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = inspect_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                *seen_c.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
                let _ = s.shutdown().await;
            }
        });

        let upstream_socks = MockSocks5Server::spawn(MockSocks5Config::default()).await;
        let bridge = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: upstream_socks.addr.port(),
                username: None,
                password: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let mut c = TcpStream::connect(bridge.local_addr()).await.unwrap();
        let raw = format!(
            "GET http://{inspect_addr}/check HTTP/1.1\r\n\
             Host: evil.internal:9999\r\n\r\n"
        );
        c.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();

        let captured = seen_req.lock().unwrap().clone();
        assert!(
            captured.contains(&format!("Host: {inspect_addr}\r\n")),
            "expected canonical URI authority Host header, got: {captured:?}"
        );
        assert!(
            !captured.to_ascii_lowercase().contains("evil.internal"),
            "mismatched client Host header leaked upstream: {captured:?}"
        );

        bridge.shutdown().await;
        upstream_socks.shutdown().await;
    }

    #[tokio::test]
    async fn egress_firewall_blocks_off_allowlist_across_socks5_connect_and_plain_http_without_tripping_kill_switch(
    ) {
        let upstream_socks = MockSocks5Server::spawn(MockSocks5Config::default()).await;
        let blocked_events = Arc::new(StdMutex::new(Vec::<EgressBlockedEvent>::new()));
        let blocked_cb_store = Arc::clone(&blocked_events);

        let policy = EgressPolicy::from_patterns(
            &["allowed.example".into(), "*.trusted.example".into()],
            &["blocked.trusted.example".into()],
            true,
        )
        .unwrap();
        let bridge = ProxyBridgeServer::start_with_config(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: upstream_socks.addr.port(),
                username: None,
                password: None,
            },
            CancellationToken::new(),
            ProxyBridgeConfig {
                egress_policy: Some(policy),
                on_egress_blocked: Some(Arc::new(move |ev| {
                    blocked_cb_store.lock().unwrap().push(ev);
                })),
                ..ProxyBridgeConfig::default()
            },
        )
        .await
        .unwrap();

        // 1. HTTP CONNECT to off-allowlist host -> 403 + X-Onigiri-Blocked
        let mut c1 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c1.write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let r1s = String::from_utf8_lossy(&r1);
        assert!(r1s.starts_with("HTTP/1.1 403 Forbidden"), "got {r1s:?}");
        assert!(r1s.contains("X-Onigiri-Blocked: egress-policy"));

        // 2. Plain HTTP to deny-override subdomain -> 403 + X-Onigiri-Blocked
        let mut c2 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c2.write_all(
            b"GET http://blocked.trusted.example/steal HTTP/1.1\r\nHost: blocked.trusted.example\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let r2s = String::from_utf8_lossy(&r2);
        assert!(r2s.starts_with("HTTP/1.1 403 Forbidden"), "got {r2s:?}");

        // 3. SOCKS5 ATYP=0x03 to raw IP / off-allowlist domain -> RFC 1928 REP=0x02
        let mut c3 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c3.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        c3.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let dom = b"exfil.attacker.xyz";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&443u16.to_be_bytes());
        c3.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        c3.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply[1], 0x02,
            "expected SOCKS5 REP=0x02 (not allowed by ruleset)"
        );

        // Firewall blocks must NEVER trip the proxy Kill-Switch or hit upstream
        assert!(!bridge.is_kill_switch_tripped());
        assert_eq!(bridge.consecutive_upstream_failures(), 0);
        assert_eq!(upstream_socks.seen_targets.lock().await.len(), 0);

        let events = blocked_events.lock().unwrap().clone();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].protocol, "http_connect");
        assert_eq!(events[0].reason, "domain_not_allowlisted");
        assert_eq!(events[1].protocol, "http_plain");
        assert_eq!(events[1].reason, "domain_blocked");
        assert_eq!(events[2].protocol, "socks5");
        assert_eq!(events[2].reason, "domain_not_allowlisted");

        bridge.shutdown().await;
        upstream_socks.shutdown().await;
    }

    #[tokio::test]
    async fn direct_egress_firewall_blocks_imds_and_off_allowlist_while_permitting_explicit_target()
    {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = target_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nALLOWED",
                    )
                    .await;
                let _ = s.shutdown().await;
            }
        });

        // Allow ONLY 127.0.0.1 explicitly while keeping private-IP SSRF guard enabled
        let policy = EgressPolicy::from_patterns(&["127.0.0.1".into()], &[], true).unwrap();
        let bridge =
            ProxyBridgeServer::start_direct_egress_firewall(policy, None, CancellationToken::new())
                .await
                .unwrap();

        // IMDS 169.254.169.254 MUST be blocked with 403
        let mut c_imds = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c_imds
            .write_all(
                b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
            )
            .await
            .unwrap();
        let mut r_imds = Vec::new();
        c_imds.read_to_end(&mut r_imds).await.unwrap();
        assert!(String::from_utf8_lossy(&r_imds).starts_with("HTTP/1.1 403 Forbidden"));

        // Explicitly allowlisted 127.0.0.1 target succeeds cleanly
        let mut c_ok = TcpStream::connect(bridge.local_addr()).await.unwrap();
        let ok_req = format!("GET http://{target_addr}/ok HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
        c_ok.write_all(ok_req.as_bytes()).await.unwrap();
        let mut r_ok = Vec::new();
        c_ok.read_to_end(&mut r_ok).await.unwrap();
        assert!(String::from_utf8_lossy(&r_ok).ends_with("ALLOWED"));

        target_srv.await.unwrap();
        bridge.shutdown().await;
    }

    #[tokio::test]
    async fn direct_egress_post_dns_ssrf_emits_callback_and_returns_403_and_socks_0x02() {
        // Allowlist `localhost` hostname WITHOUT allowlisting `127.0.0.1` / `::1` literal IPs:
        // pre-DNS `evaluate("localhost")` passes allowlist, then post-DNS `lookup_host` resolves
        // to loopback and triggers `dns_rebind_private_ip_blocked` (Audit #13 regression).
        let policy = EgressPolicy::from_patterns(&["localhost".to_string()], &[], true).unwrap();
        let events = Arc::new(std::sync::Mutex::new(Vec::<EgressBlockedEvent>::new()));
        let events_cb = Arc::clone(&events);
        let bridge = ProxyBridgeServer::start_direct_egress_firewall(
            policy,
            Some(Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            })),
            CancellationToken::new(),
        )
        .await
        .unwrap();

        // 1. HTTP CONNECT -> 403 Forbidden (NOT 502) + X-Onigiri-Blocked
        let mut c1 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c1.write_all(b"CONNECT localhost:8080 HTTP/1.1\r\nHost: localhost:8080\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        let r1s = String::from_utf8_lossy(&r1);
        assert!(r1s.starts_with("HTTP/1.1 403 Forbidden"), "got {r1s:?}");
        assert!(r1s.contains("X-Onigiri-Blocked: egress-policy"));

        // 2. Plain HTTP -> 403 Forbidden (NOT 502)
        let mut c2 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c2.write_all(b"GET http://localhost:8080/secret HTTP/1.1\r\nHost: localhost:8080\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        let r2s = String::from_utf8_lossy(&r2);
        assert!(r2s.starts_with("HTTP/1.1 403 Forbidden"), "got {r2s:?}");

        // 3. SOCKS5 -> RFC 1928 REP=0x02 (not allowed by ruleset)
        let mut c3 = TcpStream::connect(bridge.local_addr()).await.unwrap();
        c3.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        c3.read_exact(&mut method).await.unwrap();
        let dom = b"localhost";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&8080u16.to_be_bytes());
        c3.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        c3.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x02, "expected SOCKS5 REP=0x02");

        // Kill-Switch must NOT trip on post-DNS egress block
        assert!(!bridge.is_kill_switch_tripped());
        let recorded = events.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            3,
            "expected 3 callback events: {recorded:?}"
        );
        assert!(recorded
            .iter()
            .all(|e| e.reason == "dns_rebind_private_ip_blocked" && e.host == "localhost"));
        assert_eq!(recorded[0].protocol, "http_connect");
        assert_eq!(recorded[1].protocol, "http_plain");
        assert_eq!(recorded[2].protocol, "socks5");

        bridge.shutdown().await;
    }
}
