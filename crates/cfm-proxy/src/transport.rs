//! Upstream proxy TCP tunnel transports implementing [`cfm_domain::traits::ProxyTransport`]:
//! - [`HttpProxyTransport`]: HTTP `CONNECT` + Basic Auth & HTTPS TLS-wrapped `CONNECT` via `native-tls`.
//! - [`Socks5ProxyTransport`]: RFC 1928 + RFC 1929 Username/Password with mandatory `ATYP=0x03` remote DNS (`F023`).

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use cfm_domain::models::{ProxyProtocol, ResolvedProxyUpstream};
use cfm_domain::traits::{AsyncReadWriteUnpin, ProxyTransport};
use cfm_domain::{AppError, AppResult, ErrorCode};
use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::parser::format_host_for_uri;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;

pub(crate) const PARAM_SCOPE: &str = "scope";
pub(crate) const PARAM_REASON: &str = "reason";
pub(crate) const PARAM_HTTP_STATUS: &str = "http_status";
pub(crate) const PARAM_SOCKS_REP: &str = "socks_rep";

pub(crate) const SCOPE_TARGET: &str = "target";
pub(crate) const SCOPE_UPSTREAM: &str = "upstream";

pub(crate) const REASON_TCP_CONNECT: &str = "tcp_connect";
pub(crate) const REASON_TLS: &str = "tls";
pub(crate) const REASON_TIMEOUT: &str = "timeout";
pub(crate) const REASON_TARGET_TIMEOUT: &str = "target_timeout";
pub(crate) const REASON_PROTOCOL: &str = "protocol";
pub(crate) const REASON_IO: &str = "io";
pub(crate) const REASON_HTTP_STATUS: &str = "http_status";
pub(crate) const REASON_SOCKS_REP: &str = "socks_rep";

/// Zero-byte-loss async stream wrapper preserving bytes already read past an upstream
/// handshake delimiter (e.g. target server banners arriving in the same TCP packet as
/// `HTTP/1.1 200 Connection Established\r\n\r\n`).
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Returns the default [`ProxyTransport`] implementation matching `protocol`.
pub fn transport_for_protocol(protocol: ProxyProtocol) -> Arc<dyn ProxyTransport> {
    match protocol {
        ProxyProtocol::Http => Arc::new(HttpProxyTransport::http()),
        ProxyProtocol::Https => Arc::new(HttpProxyTransport::https()),
        ProxyProtocol::Socks5 => Arc::new(Socks5ProxyTransport::new()),
    }
}

/// Upstream HTTP / HTTPS `CONNECT` proxy transport.
#[derive(Clone)]
pub struct HttpProxyTransport {
    scheme: &'static str,
    connect_timeout: Duration,
    /// Optional custom TLS connector (used in tests with a local test CA; production uses OS roots).
    tls_connector: Option<tokio_native_tls::TlsConnector>,
}

impl HttpProxyTransport {
    pub fn http() -> Self {
        Self {
            scheme: "http",
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_connector: None,
        }
    }

    pub fn https() -> Self {
        Self {
            scheme: "https",
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls_connector: None,
        }
    }

    pub fn with_timeout(scheme: &'static str, connect_timeout: Duration) -> Self {
        Self {
            scheme,
            connect_timeout,
            tls_connector: None,
        }
    }

    pub fn with_tls_connector(
        scheme: &'static str,
        connect_timeout: Duration,
        tls_connector: tokio_native_tls::TlsConnector,
    ) -> Self {
        Self {
            scheme,
            connect_timeout,
            tls_connector: Some(tls_connector),
        }
    }
}

#[async_trait]
impl ProxyTransport for HttpProxyTransport {
    fn scheme(&self) -> &'static str {
        self.scheme
    }

    async fn connect_tcp(
        &self,
        upstream: &ResolvedProxyUpstream,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, AppError> {
        let norm_target = validate_target_host(target_host)?;
        if target_port == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "target_port")
                .with_param("reason", "invalid_port"));
        }

        let upstream_host = strip_ipv6_brackets(&upstream.host);
        if upstream_host.is_empty() || upstream.port == 0 {
            return Err(upstream_unreachable_err(
                upstream_host,
                upstream.port,
                REASON_TCP_CONNECT,
            ));
        }

        if let Some(u) = upstream.username.as_deref() {
            if u.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b':')) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "username")
                    .with_param("reason", "invalid_credentials"));
            }
        }
        if let Some(p) = upstream.password.as_deref() {
            if p.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "password")
                    .with_param("reason", "invalid_credentials"));
            }
        }

        let tcp = connect_upstream_tcp(upstream_host, upstream.port, self.connect_timeout).await?;

        let target_authority = format!("{}:{}", format_host_for_uri(norm_target), target_port);

        if upstream.protocol == ProxyProtocol::Https {
            let connector = match self.tls_connector.clone() {
                Some(c) => c,
                None => {
                    let native = native_tls::TlsConnector::new().map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_TLS)
                    })?;
                    tokio_native_tls::TlsConnector::from(native)
                }
            };

            let tls_stream =
                tokio::time::timeout(self.connect_timeout, connector.connect(upstream_host, tcp))
                    .await
                    .map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_TLS)
                    })?
                    .map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_TLS)
                    })?;

            http_connect_handshake(
                tls_stream,
                upstream,
                upstream_host,
                &target_authority,
                self.connect_timeout,
            )
            .await
        } else {
            http_connect_handshake(
                tcp,
                upstream,
                upstream_host,
                &target_authority,
                self.connect_timeout,
            )
            .await
        }
    }
}

async fn http_connect_handshake<S>(
    mut stream: S,
    upstream: &ResolvedProxyUpstream,
    upstream_host: &str,
    target_authority: &str,
    timeout: Duration,
) -> AppResult<Box<dyn AsyncReadWriteUnpin>>
where
    S: AsyncReadWriteUnpin + 'static,
{
    let mut req = Zeroizing::new(Vec::with_capacity(256));
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(target_authority.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(target_authority.as_bytes());
    req.extend_from_slice(b"\r\nProxy-Connection: Keep-Alive\r\n");

    if upstream.username.is_some() || upstream.password.is_some() {
        let mut creds = Zeroizing::new(String::new());
        creds.push_str(upstream.username.as_deref().unwrap_or(""));
        creds.push(':');
        creds.push_str(upstream.password.as_deref().unwrap_or(""));
        let encoded = Zeroizing::new(BASE64.encode(creds.as_bytes()));
        req.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.extend_from_slice(encoded.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");

    let io_res = tokio::time::timeout(timeout, async {
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let header_end = pos + 4;
                if header_end > MAX_PROXY_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "proxy_header_too_large",
                    ));
                }
                return Ok((buf, header_end));
            }
            if buf.len() > MAX_PROXY_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy_header_too_large",
                ));
            }
        }
    })
    .await
    .map_err(|_| target_unreachable_err(upstream_host, upstream.port, REASON_TARGET_TIMEOUT))?
    .map_err(|err| {
        let reason = if err.kind() == io::ErrorKind::InvalidData {
            REASON_PROTOCOL
        } else {
            REASON_IO
        };
        upstream_unreachable_err(upstream_host, upstream.port, reason)
    })?;

    let (buf, header_end) = io_res;
    let status_code = parse_http_status_code(&buf[..header_end])
        .ok_or_else(|| upstream_unreachable_err(upstream_host, upstream.port, REASON_PROTOCOL))?;

    match status_code {
        200..=299 => {
            let leftover = buf[header_end..].to_vec();
            if leftover.is_empty() {
                Ok(Box::new(stream))
            } else {
                Ok(Box::new(PrefixedStream::new(leftover, stream)))
            }
        }
        407 => Err(auth_failed_err(upstream_host, upstream.port)),
        400..=599 => Err(
            target_unreachable_err(upstream_host, upstream.port, REASON_HTTP_STATUS)
                .with_param(PARAM_HTTP_STATUS, status_code.to_string()),
        ),
        _ => Err(upstream_unreachable_err(
            upstream_host,
            upstream.port,
            REASON_PROTOCOL,
        )),
    }
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let status_line = std::str::from_utf8(&head[..line_end]).ok()?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))?;
    let bytes = rest.as_bytes();
    if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.len() > 3 && bytes[3] != b' ' {
        return None;
    }
    rest[..3].parse::<u16>().ok()
}

/// Upstream SOCKS5 (RFC 1928 + RFC 1929) proxy transport with mandatory remote DNS (`ATYP=0x03`).
#[derive(Debug, Clone)]
pub struct Socks5ProxyTransport {
    connect_timeout: Duration,
}

impl Default for Socks5ProxyTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Socks5ProxyTransport {
    pub fn new() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn with_timeout(connect_timeout: Duration) -> Self {
        Self { connect_timeout }
    }
}

#[async_trait]
impl ProxyTransport for Socks5ProxyTransport {
    fn scheme(&self) -> &'static str {
        "socks5"
    }

    async fn connect_tcp(
        &self,
        upstream: &ResolvedProxyUpstream,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, AppError> {
        let norm_target = validate_target_host(target_host)?;
        if target_port == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "target_port")
                .with_param("reason", "invalid_port"));
        }

        let upstream_host = strip_ipv6_brackets(&upstream.host);
        if upstream_host.is_empty() || upstream.port == 0 {
            return Err(upstream_unreachable_err(
                upstream_host,
                upstream.port,
                REASON_TCP_CONNECT,
            ));
        }

        let has_creds = upstream.username.is_some() || upstream.password.is_some();
        let u_bytes = upstream.username.as_deref().unwrap_or("").as_bytes();
        let p_bytes = upstream.password.as_deref().unwrap_or("").as_bytes();
        if has_creds && (u_bytes.len() > 255 || p_bytes.len() > 255) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "credentials")
                .with_param("reason", "credentials_too_long"));
        }

        let mut stream =
            connect_upstream_tcp(upstream_host, upstream.port, self.connect_timeout).await?;

        // Phase A: RFC 1928 Greeting + RFC 1929 Username/Password authentication (upstream-scoped).
        let phase_a_res: AppResult<()> =
            tokio::time::timeout(self.connect_timeout, async {
                let greeting = if has_creds {
                    [0x05u8, 0x01, 0x02]
                } else {
                    [0x05u8, 0x01, 0x00]
                };
                stream.write_all(&greeting).await.map_err(|_| {
                    upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                })?;
                stream.flush().await.map_err(|_| {
                    upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                })?;

                let mut choice = [0u8; 2];
                stream.read_exact(&mut choice).await.map_err(|_| {
                    upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                })?;

                if choice[0] != 0x05 {
                    return Err(upstream_unreachable_err(
                        upstream_host,
                        upstream.port,
                        REASON_PROTOCOL,
                    ));
                }
                match choice[1] {
                    0x00 if !has_creds => {}
                    0x02 if has_creds => {
                        let mut auth_msg =
                            Zeroizing::new(Vec::with_capacity(3 + u_bytes.len() + p_bytes.len()));
                        auth_msg.push(0x01);
                        auth_msg.push(u_bytes.len() as u8);
                        auth_msg.extend_from_slice(u_bytes);
                        auth_msg.push(p_bytes.len() as u8);
                        auth_msg.extend_from_slice(p_bytes);

                        stream.write_all(&auth_msg).await.map_err(|_| {
                            upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                        })?;
                        stream.flush().await.map_err(|_| {
                            upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                        })?;

                        let mut auth_reply = [0u8; 2];
                        stream.read_exact(&mut auth_reply).await.map_err(|_| {
                            upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                        })?;
                        if auth_reply[0] != 0x01 {
                            return Err(upstream_unreachable_err(
                                upstream_host,
                                upstream.port,
                                REASON_PROTOCOL,
                            ));
                        }
                        if auth_reply[1] != 0x00 {
                            return Err(auth_failed_err(upstream_host, upstream.port));
                        }
                    }
                    0xFF => {
                        return Err(auth_failed_err(upstream_host, upstream.port));
                    }
                    _ => {
                        return Err(upstream_unreachable_err(
                            upstream_host,
                            upstream.port,
                            REASON_PROTOCOL,
                        ));
                    }
                }
                Ok(())
            })
            .await
            .map_err(|_| upstream_unreachable_err(upstream_host, upstream.port, REASON_TIMEOUT))?;
        phase_a_res?;

        // Phase B: RFC 1928 CONNECT (CMD = 0x01) — ALWAYS ATYP=0x03 for domains (remote DNS!).
        // Timeout waiting for target dial and standard RFC 1928 REP codes 0x01..=0x08 are target-scoped.
        let phase_b_res: AppResult<()> = tokio::time::timeout(self.connect_timeout, async {
            let mut req = Vec::with_capacity(7 + norm_target.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            match IpAddr::from_str(norm_target) {
                Ok(IpAddr::V4(v4)) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                Ok(IpAddr::V6(v6)) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
                Err(_) => {
                    // Domain name -> NEVER resolve locally; send ATYP=0x03 DOMAINNAME verbatim.
                    let domain_bytes = norm_target.as_bytes();
                    if domain_bytes.len() > 255 {
                        return Err(AppError::new(ErrorCode::ValidationFailed)
                            .with_param("field", "target_host")
                            .with_param("reason", "host_too_long"));
                    }
                    req.push(0x03);
                    req.push(domain_bytes.len() as u8);
                    req.extend_from_slice(domain_bytes);
                }
            }
            req.extend_from_slice(&target_port.to_be_bytes());

            stream
                .write_all(&req)
                .await
                .map_err(|_| upstream_unreachable_err(upstream_host, upstream.port, REASON_IO))?;
            stream
                .flush()
                .await
                .map_err(|_| upstream_unreachable_err(upstream_host, upstream.port, REASON_IO))?;

            let mut reply_head = [0u8; 4];
            stream
                .read_exact(&mut reply_head)
                .await
                .map_err(|_| upstream_unreachable_err(upstream_host, upstream.port, REASON_IO))?;
            if reply_head[0] != 0x05 {
                return Err(upstream_unreachable_err(
                    upstream_host,
                    upstream.port,
                    REASON_PROTOCOL,
                ));
            }
            match reply_head[1] {
                0x00 => {}
                rep @ 0x01..=0x08 => {
                    return Err(target_unreachable_err(
                        upstream_host,
                        upstream.port,
                        REASON_SOCKS_REP,
                    )
                    .with_param(PARAM_SOCKS_REP, rep.to_string()));
                }
                _ => {
                    return Err(upstream_unreachable_err(
                        upstream_host,
                        upstream.port,
                        REASON_PROTOCOL,
                    ));
                }
            }

            // Drain variable-length BND.ADDR + BND.PORT cleanly.
            match reply_head[3] {
                0x01 => {
                    let mut drain = [0u8; 6];
                    stream.read_exact(&mut drain).await.map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                    })?;
                }
                0x04 => {
                    let mut drain = [0u8; 18];
                    stream.read_exact(&mut drain).await.map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                    })?;
                }
                0x03 => {
                    let mut dlen = [0u8; 1];
                    stream.read_exact(&mut dlen).await.map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                    })?;
                    let mut drain = vec![0u8; dlen[0] as usize + 2];
                    stream.read_exact(&mut drain).await.map_err(|_| {
                        upstream_unreachable_err(upstream_host, upstream.port, REASON_IO)
                    })?;
                }
                _ => {
                    return Err(upstream_unreachable_err(
                        upstream_host,
                        upstream.port,
                        REASON_PROTOCOL,
                    ));
                }
            }

            Ok(())
        })
        .await
        .map_err(|_| target_unreachable_err(upstream_host, upstream.port, REASON_TARGET_TIMEOUT))?;

        phase_b_res?;
        Ok(Box::new(stream))
    }
}

async fn connect_upstream_tcp(host: &str, port: u16, timeout: Duration) -> AppResult<TcpStream> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| upstream_unreachable_err(host, port, REASON_TCP_CONNECT))?
        .map_err(|_| upstream_unreachable_err(host, port, REASON_TCP_CONNECT))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn strip_ipv6_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

fn validate_target_host(raw: &str) -> AppResult<&str> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "target_host")
            .with_param("reason", "invalid_target_host")
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(invalid());
    }

    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(invalid)?;
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        return Ok(inner);
    }

    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(invalid());
    }

    if trimmed.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@')
    }) {
        return Err(invalid());
    }

    if trimmed.contains(':') && trimmed.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(invalid());
    }

    Ok(trimmed)
}

fn upstream_unreachable_err(host: &str, port: u16, reason: &'static str) -> AppError {
    AppError::new(ErrorCode::ProxyUnreachable)
        .with_param("host", host.to_string())
        .with_param("port", port.to_string())
        .with_param(PARAM_SCOPE, SCOPE_UPSTREAM)
        .with_param(PARAM_REASON, reason)
}

fn target_unreachable_err(host: &str, port: u16, reason: &'static str) -> AppError {
    AppError::new(ErrorCode::ProxyUnreachable)
        .with_param("host", host.to_string())
        .with_param("port", port.to_string())
        .with_param(PARAM_SCOPE, SCOPE_TARGET)
        .with_param(PARAM_REASON, reason)
}

fn auth_failed_err(host: &str, port: u16) -> AppError {
    AppError::new(ErrorCode::ProxyAuthFailed)
        .with_param("host", host.to_string())
        .with_param("port", port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        test_tls_connector, CanaryTargetServer, MockHttpProxyConfig, MockHttpProxyServer,
        MockSocks5Config, MockSocks5Server,
    };

    #[tokio::test]
    async fn http_connect_auth_early_banner_crlf_rejection_and_header_cap() {
        let echo = CanaryTargetServer::spawn_echo().await;
        let proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            expected_auth: Some(("alice".to_string(), "p@ss:123".to_string())),
            ..Default::default()
        })
        .await;

        let transport = HttpProxyTransport::http();
        assert_eq!(transport.scheme(), "http");

        // 1. Valid Basic auth + bidirectional round-trip
        let up = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: proxy.addr.port(),
            username: Some("alice".to_string()),
            password: Some("p@ss:123".to_string()),
        };
        let mut tunnel = transport
            .connect_tcp(&up, "127.0.0.1", echo.addr.port())
            .await
            .expect("HTTP CONNECT succeeds");
        tunnel.write_all(b"ping-http").await.unwrap();
        let mut resp = [0u8; 9];
        tunnel.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping-http");

        // 2. Wrong password -> ProxyAuthFailed (407)
        let bad_up = ResolvedProxyUpstream {
            password: Some("wrong".to_string()),
            ..up.clone()
        };
        let err = transport
            .connect_tcp(&bad_up, "127.0.0.1", echo.addr.port())
            .await
            .err()
            .expect("wrong auth must fail");
        assert_eq!(err.code, ErrorCode::ProxyAuthFailed);

        // 3. CRLF injection in target_host rejected before touching network
        let seen_before_crlf = proxy.requests_seen.lock().await.len();
        let err_crlf = transport
            .connect_tcp(&up, "evil.com\r\nX-Injected: 1", 443)
            .await
            .err()
            .expect("CRLF injection must be rejected");
        assert_eq!(err_crlf.code, ErrorCode::ValidationFailed);
        assert_eq!(proxy.requests_seen.lock().await.len(), seen_before_crlf);

        // 4. PrefixedStream preserves early target bytes sent with 200 Connection Established
        let banner_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            early_connect_banner: Some(b"EARLY_BANNER_OK".to_vec()),
            ..Default::default()
        })
        .await;
        let mut banner_stream = transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: banner_proxy.addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .expect("early banner connect succeeds");
        let mut got = [0u8; 15];
        banner_stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"EARLY_BANNER_OK");

        // 5. >16 KiB header bomb rejected cleanly
        let bomb_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            raw_header_bomb: true,
            ..Default::default()
        })
        .await;
        let err_bomb = transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: bomb_proxy.addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .err()
            .expect("oversized proxy response header rejected");
        assert_eq!(err_bomb.code, ErrorCode::ProxyUnreachable);

        proxy.shutdown().await;
        banner_proxy.shutdown().await;
        bomb_proxy.shutdown().await;
        echo.shutdown();
    }

    #[tokio::test]
    async fn localhost_resolves_to_loopback_without_assuming_an_address_family() {
        // This checks local name resolution only. Certificate tests must connect
        // to the listener itself rather than depend on resolver result ordering.
        let mut addrs = tokio::net::lookup_host(("localhost", 443)).await.unwrap();
        assert!(addrs.any(|addr| addr.ip().is_loopback()));
    }

    #[tokio::test]
    async fn https_upstream_enforces_tls_verification_and_succeeds_with_trusted_ca() {
        let echo = CanaryTargetServer::spawn_echo().await;
        let tls_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            tls: true,
            expected_auth: Some(("tlsuser".to_string(), "tlspass".to_string())),
            ..Default::default()
        })
        .await;

        let up = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Https,
            host: tls_proxy.addr.ip().to_string(),
            port: tls_proxy.addr.port(),
            username: Some("tlsuser".to_string()),
            password: Some("tlspass".to_string()),
        };

        // 1. Default OS roots MUST reject test self-signed CA!
        let strict_transport = HttpProxyTransport::https();
        let err = strict_transport
            .connect_tcp(&up, "127.0.0.1", echo.addr.port())
            .await
            .err()
            .expect("untrusted CA must be rejected");
        assert_eq!(err.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TLS)
        );

        // 2. Trusted test CA succeeds and tunnels traffic cleanly!
        let trusted_transport = HttpProxyTransport::with_tls_connector(
            "https",
            Duration::from_secs(5),
            test_tls_connector(),
        );
        let mut tunnel = trusted_transport
            .connect_tcp(&up, "127.0.0.1", echo.addr.port())
            .await
            .expect("trusted HTTPS upstream succeeds");
        tunnel.write_all(b"hello-https-proxy").await.unwrap();
        let mut resp = [0u8; 17];
        tunnel.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-https-proxy");

        tls_proxy.shutdown().await;
        echo.shutdown();
    }

    #[tokio::test]
    async fn socks5_rfc1928_rfc1929_remote_dns_atyp03_and_bnd_drain() {
        let echo = CanaryTargetServer::spawn_echo().await;
        let socks = MockSocks5Server::spawn(MockSocks5Config {
            expected_auth: Some(("socks_u".to_string(), "socks_p".to_string())),
            redirect_target: Some(echo.addr),
            ..Default::default()
        })
        .await;

        let transport = Socks5ProxyTransport::new();
        assert_eq!(transport.scheme(), "socks5");

        let up = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: socks.addr.port(),
            username: Some("socks_u".to_string()),
            password: Some("socks_p".to_string()),
        };

        // 1. Nonexistent domain -> MUST send ATYP=0x03 verbatim (zero local DNS!)
        let mut stream = transport
            .connect_tcp(&up, "nonexistent.example.invalid", 443)
            .await
            .expect("SOCKS5 domain connect succeeds via remote DNS");
        stream.write_all(b"remote-dns-ok").await.unwrap();
        let mut got = [0u8; 13];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"remote-dns-ok");

        let seen = socks.seen_targets.lock().await.clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].atyp, 0x03);
        assert_eq!(seen[0].host, "nonexistent.example.invalid");
        assert_eq!(seen[0].port, 443);

        // 2. IPv4 literal sends ATYP=0x01 and IPv6 literal sends ATYP=0x04
        let _ = transport
            .connect_tcp(&up, "198.51.100.1", 80)
            .await
            .unwrap();
        let _ = transport
            .connect_tcp(&up, "2001:db8::1", 8080)
            .await
            .unwrap();
        let seen2 = socks.seen_targets.lock().await.clone();
        assert_eq!(seen2[1].atyp, 0x01);
        assert_eq!(seen2[2].atyp, 0x04);

        // 3. Wrong auth -> ProxyAuthFailed; missing auth when required (0xFF) -> ProxyAuthFailed
        let wrong = ResolvedProxyUpstream {
            password: Some("wrong".to_string()),
            ..up.clone()
        };
        assert_eq!(
            transport
                .connect_tcp(&wrong, "example.com", 443)
                .await
                .err()
                .unwrap()
                .code,
            ErrorCode::ProxyAuthFailed
        );
        let no_auth = ResolvedProxyUpstream {
            username: None,
            password: None,
            ..up
        };
        assert_eq!(
            transport
                .connect_tcp(&no_auth, "example.com", 443)
                .await
                .err()
                .unwrap()
                .code,
            ErrorCode::ProxyAuthFailed
        );

        // 4. Verify BND.ADDR draining for ATYP 0x03 (domain) and 0x04 (IPv6) with immediate payload
        for bnd_atyp in [0x01u8, 0x03, 0x04] {
            let bnd_srv = MockSocks5Server::spawn(MockSocks5Config {
                reply_bnd_atyp: Some(bnd_atyp),
                early_payload: Some(b"AFTER_BND".to_vec()),
                ..Default::default()
            })
            .await;
            let mut s = transport
                .connect_tcp(
                    &ResolvedProxyUpstream {
                        protocol: ProxyProtocol::Socks5,
                        host: "127.0.0.1".to_string(),
                        port: bnd_srv.addr.port(),
                        username: None,
                        password: None,
                    },
                    "example.com",
                    443,
                )
                .await
                .unwrap();
            let mut buf = [0u8; 9];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"AFTER_BND");
            bnd_srv.shutdown().await;
        }

        socks.shutdown().await;
        echo.shutdown();
    }

    #[tokio::test]
    async fn transport_rejects_malformed_hosts_off_by_chunk_header_cap_and_4digit_status() {
        // 1. Non-IPv6 colon/bracket host rejection
        for bad_host in [
            "evil.com:80",
            "[evil.com]:80",
            "[evil.com]",
            "a[b]c.example.com",
            "[2001:db8::1",
            "2001:db8::1]",
        ] {
            let err = validate_target_host(bad_host).expect_err("must reject malformed target");
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "failed on {bad_host}"
            );
        }
        assert_eq!(
            validate_target_host("[2001:db8::1]").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(validate_target_host("2001:db8::1").unwrap(), "2001:db8::1");

        // 2. Strict 3-digit HTTP status code parsing
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(parse_http_status_code(b"HTTP/1.1 200\r\n\r\n"), Some(200));
        assert_eq!(parse_http_status_code(b"HTTP/1.1 2000 OK\r\n\r\n"), None);
        assert_eq!(parse_http_status_code(b"HTTP/1.1 200OK\r\n\r\n"), None);

        // 3. Off-by-chunk exact response header cap: 16384 + 400 = 16784 bytes MUST be rejected!
        let prefix = b"HTTP/1.1 200 Connection Established\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let target_total = MAX_PROXY_HEADER_BYTES + 400; // 16784 > 16384
        let pad_len = target_total - prefix.len() - suffix.len();
        let mut oversized_resp = Vec::with_capacity(target_total);
        oversized_resp.extend_from_slice(prefix);
        oversized_resp.extend(std::iter::repeat_n(b'A', pad_len));
        oversized_resp.extend_from_slice(suffix);
        assert_eq!(oversized_resp.len(), 16_784);

        let over_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            raw_response_override: Some(oversized_resp),
            ..Default::default()
        })
        .await;
        let transport = HttpProxyTransport::http();
        let err_over = transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: over_proxy.addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .err()
            .expect("16784-byte response header (> 16384 cap) MUST be rejected");
        assert_eq!(err_over.code, ErrorCode::ProxyUnreachable);
        over_proxy.shutdown().await;

        // 4. Upstream proxy returning "HTTP/1.1 2000 OK" MUST be rejected!
        let bad_status_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            raw_response_override: Some(b"HTTP/1.1 2000 OK\r\n\r\n".to_vec()),
            ..Default::default()
        })
        .await;
        let err_status = transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: bad_status_proxy.addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .err()
            .expect("4-digit status code must be rejected");
        assert_eq!(err_status.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_status.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_status.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_PROTOCOL)
        );
        bad_status_proxy.shutdown().await;
    }

    fn assert_no_secret_in_params(err: &AppError, secret: &str) {
        for (k, v) in &err.params {
            assert!(
                !k.contains(secret) && !v.contains(secret),
                "secret leaked in AppError param {k}"
            );
        }
    }

    #[tokio::test]
    async fn http_connect_classifies_target_vs_upstream_proxy_unreachable_params() {
        let secret = "SUPER_SECRET_HTTP_PW";
        let short_transport = HttpProxyTransport::with_timeout("http", Duration::from_millis(120));

        // 1. Empty upstream host / port 0 -> upstream / tcp_connect
        let err_empty = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: String::new(),
                    port: 8080,
                    username: Some("alice".to_string()),
                    password: Some(secret.to_string()),
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_empty.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_empty.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_empty.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TCP_CONNECT)
        );
        assert_no_secret_in_params(&err_empty, secret);

        // 2. Dead upstream port -> upstream / tcp_connect
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let err_dead = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: dead_port,
                    username: Some("alice".to_string()),
                    password: Some(secret.to_string()),
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_dead.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_dead.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_dead.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TCP_CONNECT)
        );
        assert_no_secret_in_params(&err_dead, secret);

        // 3. Untrusted TLS certificate -> upstream / tls
        let tls_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            tls: true,
            ..Default::default()
        })
        .await;
        let err_tls = HttpProxyTransport::with_timeout("https", Duration::from_secs(2))
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Https,
                    host: tls_proxy.addr.ip().to_string(),
                    port: tls_proxy.addr.port(),
                    username: Some("alice".to_string()),
                    password: Some(secret.to_string()),
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_tls.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_tls.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_tls.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TLS)
        );
        assert_no_secret_in_params(&err_tls, secret);
        tls_proxy.shutdown().await;

        // 4. Post-connect handshake timeout -> target / target_timeout
        let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = stall_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let err_timeout = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: stall_addr.port(),
                    username: Some("alice".to_string()),
                    password: Some(secret.to_string()),
                },
                "slow.example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_timeout.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_timeout.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_TARGET)
        );
        assert_eq!(
            err_timeout.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TARGET_TIMEOUT)
        );
        assert_no_secret_in_params(&err_timeout, secret);
        stall_task.abort();

        // 5. Premature EOF -> upstream / io
        let eof_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = eof_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
            }
        });
        let err_eof = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: eof_addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_eof.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_eof.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_eof.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_IO)
        );
        eof_task.abort();

        // 6. Oversized header -> upstream / protocol
        let bomb_proxy = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            raw_header_bomb: true,
            ..Default::default()
        })
        .await;
        let err_bomb = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: bomb_proxy.addr.port(),
                    username: None,
                    password: None,
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            err_bomb.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_bomb.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_PROTOCOL)
        );
        bomb_proxy.shutdown().await;

        // 7. 1xx / 3xx / garbage status lines -> upstream / protocol
        for raw in [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 302 Found\r\nLocation: https://x\r\n\r\n".as_slice(),
            b"NOT_HTTP\r\n\r\n".as_slice(),
        ] {
            let p = MockHttpProxyServer::spawn(MockHttpProxyConfig {
                raw_response_override: Some(raw.to_vec()),
                ..Default::default()
            })
            .await;
            let err = short_transport
                .connect_tcp(
                    &ResolvedProxyUpstream {
                        protocol: ProxyProtocol::Http,
                        host: "127.0.0.1".to_string(),
                        port: p.addr.port(),
                        username: None,
                        password: None,
                    },
                    "example.com",
                    443,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(err.code, ErrorCode::ProxyUnreachable);
            assert_eq!(
                err.params.get(PARAM_SCOPE).map(String::as_str),
                Some(SCOPE_UPSTREAM)
            );
            assert_eq!(
                err.params.get(PARAM_REASON).map(String::as_str),
                Some(REASON_PROTOCOL)
            );
            p.shutdown().await;
        }

        // 8. 400..=599 (except 407) -> target / http_status
        for code in [400u16, 403, 404, 405, 429, 500, 502, 503, 504] {
            let p = MockHttpProxyServer::spawn(MockHttpProxyConfig {
                status_override: Some(code),
                ..Default::default()
            })
            .await;
            let err = short_transport
                .connect_tcp(
                    &ResolvedProxyUpstream {
                        protocol: ProxyProtocol::Http,
                        host: "127.0.0.1".to_string(),
                        port: p.addr.port(),
                        username: Some("alice".to_string()),
                        password: Some(secret.to_string()),
                    },
                    "example.com",
                    443,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(err.code, ErrorCode::ProxyUnreachable);
            assert_eq!(
                err.params.get(PARAM_SCOPE).map(String::as_str),
                Some(SCOPE_TARGET)
            );
            assert_eq!(
                err.params.get(PARAM_REASON).map(String::as_str),
                Some(REASON_HTTP_STATUS)
            );
            assert_eq!(
                err.params.get(PARAM_HTTP_STATUS).map(String::as_str),
                Some(code.to_string().as_str())
            );
            assert_no_secret_in_params(&err, secret);
            p.shutdown().await;
        }

        // 9. 407 -> ProxyAuthFailed (unchanged)
        let p407 = MockHttpProxyServer::spawn(MockHttpProxyConfig {
            force_407: true,
            ..Default::default()
        })
        .await;
        let err_407 = short_transport
            .connect_tcp(
                &ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: p407.addr.port(),
                    username: Some("alice".to_string()),
                    password: Some(secret.to_string()),
                },
                "example.com",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_407.code, ErrorCode::ProxyAuthFailed);
        assert_no_secret_in_params(&err_407, secret);
        p407.shutdown().await;
    }

    #[tokio::test]
    async fn socks5_classifies_phase_a_upstream_vs_phase_b_target_errors() {
        let secret = "SUPER_SECRET_SOCKS_PW";
        let transport = Socks5ProxyTransport::with_timeout(Duration::from_millis(120));

        async fn run_raw_socks<F, Fut>(
            transport: &Socks5ProxyTransport,
            creds: Option<(&str, &str)>,
            handler: F,
        ) -> AppError
        where
            F: FnOnce(TcpStream) -> Fut + Send + 'static,
            Fut: std::future::Future<Output = ()> + Send + 'static,
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                if let Ok((stream, _)) = listener.accept().await {
                    handler(stream).await;
                }
            });
            let err = transport
                .connect_tcp(
                    &ResolvedProxyUpstream {
                        protocol: ProxyProtocol::Socks5,
                        host: "127.0.0.1".to_string(),
                        port: addr.port(),
                        username: creds.map(|(u, _)| u.to_string()),
                        password: creds.map(|(_, p)| p.to_string()),
                    },
                    "example.com",
                    443,
                )
                .await
                .err()
                .expect("expected socks5 connect error");
            task.abort();
            err
        }

        // 1. Phase A: greeting timeout -> upstream / timeout
        let err = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        assert_eq!(err.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TIMEOUT)
        );

        // 2. Phase A: auth sub-negotiation timeout -> upstream / timeout
        let err = run_raw_socks(&transport, Some(("u", secret)), |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x02]).await;
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        assert_eq!(err.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TIMEOUT)
        );
        assert_no_secret_in_params(&err, secret);

        // 3. Phase A: invalid version / unexpected method / EOF -> upstream
        let err_ver = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x04, 0x00]).await;
        })
        .await;
        assert_eq!(
            err_ver.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_ver.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_PROTOCOL)
        );

        let err_method = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x02]).await;
        })
        .await;
        assert_eq!(
            err_method.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_method.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_PROTOCOL)
        );

        let err_auth_ver = run_raw_socks(&transport, Some(("u", secret)), |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x02]).await;
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&[0x02, 0x00]).await;
        })
        .await;
        assert_eq!(
            err_auth_ver.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_auth_ver.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_PROTOCOL)
        );

        let err_eof_a = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
        })
        .await;
        assert_eq!(
            err_eof_a.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_eof_a.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_IO)
        );

        // 4. Phase A: 0xFF and auth status != 0x00 -> ProxyAuthFailed
        let err_ff = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0xFF]).await;
        })
        .await;
        assert_eq!(err_ff.code, ErrorCode::ProxyAuthFailed);

        // 5. Phase B: timeout after greeting -> target / target_timeout
        let err_pb_timeout = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 64];
            let _ = s.read(&mut req).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        assert_eq!(err_pb_timeout.code, ErrorCode::ProxyUnreachable);
        assert_eq!(
            err_pb_timeout.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_TARGET)
        );
        assert_eq!(
            err_pb_timeout.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_TARGET_TIMEOUT)
        );

        // 6. Phase B: reply_head[0] != 0x05, REP > 0x08, invalid ATYP -> upstream / protocol; EOF -> upstream / io
        for bad_reply in [
            [0x04u8, 0x00, 0x00, 0x01],
            [0x05u8, 0x09, 0x00, 0x01],
            [0x05u8, 0xFF, 0x00, 0x01],
            [0x05u8, 0x00, 0x00, 0x02],
        ] {
            let err_proto = run_raw_socks(&transport, None, move |mut s| async move {
                let mut g = [0u8; 3];
                let _ = s.read_exact(&mut g).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 64];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(&bad_reply).await;
            })
            .await;
            assert_eq!(err_proto.code, ErrorCode::ProxyUnreachable);
            assert_eq!(
                err_proto.params.get(PARAM_SCOPE).map(String::as_str),
                Some(SCOPE_UPSTREAM),
                "bad_reply={bad_reply:?}"
            );
            assert_eq!(
                err_proto.params.get(PARAM_REASON).map(String::as_str),
                Some(REASON_PROTOCOL),
                "bad_reply={bad_reply:?}"
            );
        }

        let err_eof_b = run_raw_socks(&transport, None, |mut s| async move {
            let mut g = [0u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 64];
            let _ = s.read(&mut req).await;
        })
        .await;
        assert_eq!(
            err_eof_b.params.get(PARAM_SCOPE).map(String::as_str),
            Some(SCOPE_UPSTREAM)
        );
        assert_eq!(
            err_eof_b.params.get(PARAM_REASON).map(String::as_str),
            Some(REASON_IO)
        );

        // 7. Phase B: REP 0x01..=0x08 -> target / socks_rep
        for rep in 0x01u8..=0x08 {
            let srv = MockSocks5Server::spawn(MockSocks5Config {
                force_rep: Some(rep),
                ..Default::default()
            })
            .await;
            let err = transport
                .connect_tcp(
                    &ResolvedProxyUpstream {
                        protocol: ProxyProtocol::Socks5,
                        host: "127.0.0.1".to_string(),
                        port: srv.addr.port(),
                        username: None,
                        password: None,
                    },
                    "example.com",
                    443,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(err.code, ErrorCode::ProxyUnreachable);
            assert_eq!(
                err.params.get(PARAM_SCOPE).map(String::as_str),
                Some(SCOPE_TARGET)
            );
            assert_eq!(
                err.params.get(PARAM_REASON).map(String::as_str),
                Some(REASON_SOCKS_REP)
            );
            assert_eq!(
                err.params.get(PARAM_SOCKS_REP).map(String::as_str),
                Some(rep.to_string().as_str())
            );
            srv.shutdown().await;
        }
    }

    #[test]
    fn validate_target_host_rejects_non_ascii() {
        let err = validate_target_host("ex\u{00e9}mple.com").unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(validate_target_host("example.com").unwrap(), "example.com");
    }
}
