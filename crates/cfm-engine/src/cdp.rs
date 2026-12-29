//! Loopback-only Chrome DevTools Protocol (CDP) WebSocket client built on `tokio-tungstenite`.
//!
//! Security invariants:
//! - Strictly loopback plaintext (`ws://127.0.0.1:<port>/devtools/...` or `ws://[::1]:<port>/devtools/...`),
//!   zero TLS dependencies, zero DNS resolution.
//! - Explicitly strips any `Origin` header on handshake so Chromium never needs `--remote-allow-origins=*`.
//! - Caps incoming WebSocket message size (32 MiB) and frame size (16 MiB).
//! - Retries `DevToolsActivePort` reads on BOTH `NotFound` and transient Windows `PermissionDenied`
//!   (Errno 13 / sharing violation) as well as partial/empty mid-write reads.

use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use cfm_domain::{AppError, AppResult, ErrorCode};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{json, Map, Value};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;

use crate::cookies::{
    normalize_cookie_host, NormalizedCookie, SAMESITE_LAX, SAMESITE_NONE, SAMESITE_STRICT,
    SAMESITE_UNSET,
};

/// Filename written by Chromium inside `--user-data-dir` when `--remote-debugging-port` is active.
pub const DEVTOOLS_ACTIVE_PORT_FILENAME: &str = "DevToolsActivePort";

/// Maximum incoming CDP WebSocket message size (32 MiB).
pub const CDP_MAX_MESSAGE_SIZE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum incoming CDP WebSocket frame payload size (16 MiB).
pub const CDP_MAX_FRAME_SIZE_BYTES: usize = 16 * 1024 * 1024;

/// Polling cadence when awaiting Chromium's `DevToolsActivePort` file.
pub const DEVTOOLS_POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Default per-RPC timeout for high-level CDP helpers.
pub const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(10);

const DEVTOOLS_PATH_PREFIX: &str = "/devtools/";
const MAX_DEVTOOLS_ACTIVE_PORT_BYTES: u64 = 4_096;
const COOKIES_PER_SET_BATCH: usize = 500;
const BROWSER_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// Parses Chromium's `DevToolsActivePort` contents (`<port>\n/devtools/browser/<uuid>`).
///
/// Accepts Unix LF without trailing newline (observed on Chromium/Apostate v155), trailing LF,
/// and CRLF line endings. Validates port `1..=65535` and WebSocket path starting with `/devtools/`.
pub fn parse_devtools_active_port(raw: &str) -> AppResult<(u16, String)> {
    if raw.len() as u64 > MAX_DEVTOOLS_ACTIVE_PORT_BYTES {
        return Err(devtools_validation_error("file_too_large"));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(devtools_validation_error("invalid_format"));
    }

    let trimmed_end = raw.trim_end_matches(['\r', '\n']);
    if trimmed_end.is_empty() {
        return Err(devtools_validation_error("empty"));
    }

    let lines: Vec<&str> = trimmed_end
        .split('\n')
        .map(|line| line.trim_end_matches('\r').trim())
        .collect();
    if lines.len() != 2 {
        return Err(devtools_validation_error("expected_two_lines"));
    }

    let port_str = lines[0];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(devtools_validation_error("invalid_port"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| devtools_validation_error("invalid_port"))?;
    if port == 0 {
        return Err(devtools_validation_error("port_zero"));
    }

    let ws_path = lines[1];
    validate_devtools_ws_path(ws_path, "devtools_active_port")?;

    Ok((port, ws_path.to_string()))
}

/// Validates a CDP WebSocket URL and restricts it strictly to loopback IP literals (`127.0.0.0/8`
/// or `::1`), plaintext `ws://`, explicit port `1..=65535`, and a `/devtools/...` path.
pub fn validate_loopback_ws_url(raw_url: &str) -> AppResult<(SocketAddr, String)> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'%')
    {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "invalid_url"));
    }

    let parsed = url::Url::parse(trimmed).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "invalid_url")
    })?;

    if parsed.scheme() != "ws" {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "invalid_scheme"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "credentials_forbidden"));
    }
    if parsed.fragment().is_some() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "fragment_forbidden"));
    }

    let Some(port) = parsed.port().filter(|&p| p > 0) else {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cdp_ws_url")
            .with_param("reason", "invalid_port"));
    };

    let addr = match parsed.host() {
        Some(url::Host::Ipv4(ip)) if ip.is_loopback() => SocketAddr::from((ip, port)),
        Some(url::Host::Ipv6(ip)) if ip.is_loopback() => SocketAddr::from((ip, port)),
        _ => {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_ws_url")
                .with_param("reason", "non_loopback_host"));
        }
    };

    let ws_path = match parsed.query() {
        Some(query) => format!("{}?{query}", parsed.path()),
        None => parsed.path().to_string(),
    };
    validate_devtools_ws_path(&ws_path, "cdp_ws_url")?;

    Ok((addr, ws_path))
}

/// Polls `<user_data_dir>/DevToolsActivePort` every 40ms until valid or `timeout` expires.
///
/// Retries on `ErrorKind::NotFound`, `ErrorKind::PermissionDenied` (transient Windows Errno 13
/// mid-write sharing race), and empty/partial reads while rejecting symlinks immediately.
pub async fn wait_for_devtools_active_port(
    user_data_dir: &Path,
    timeout: Duration,
) -> AppResult<(u16, String)> {
    let deadline = Instant::now() + timeout;
    let port_file = user_data_dir.join(DEVTOOLS_ACTIVE_PORT_FILENAME);

    loop {
        if let Some(parsed) = try_read_devtools_active_port(user_data_dir, &port_file)? {
            return Ok(parsed);
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AppError::new(ErrorCode::NetworkError)
                .with_param("reason", "devtools_active_port_timeout"));
        }
        tokio::time::sleep(remaining.min(DEVTOOLS_POLL_INTERVAL)).await;
    }
}

pub(crate) fn try_read_devtools_active_port(
    user_data_dir: &Path,
    port_file: &Path,
) -> AppResult<Option<(u16, String)>> {
    match fs::symlink_metadata(user_data_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
        }
        Err(err) if is_transient_port_file_err(&err) => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", user_data_dir.to_string_lossy().into_owned()));
        }
    }

    let meta = match fs::symlink_metadata(port_file) {
        Ok(meta) => meta,
        Err(err) if is_transient_port_file_err(&err) => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", port_file.to_string_lossy().into_owned()));
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root"));
    }
    if meta.len() == 0 {
        return Ok(None);
    }
    if meta.len() > MAX_DEVTOOLS_ACTIVE_PORT_BYTES {
        return Err(devtools_validation_error("file_too_large"));
    }

    let file = match File::open(port_file) {
        Ok(file) => file,
        Err(err) if is_transient_port_file_err(&err) => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "open_file")
                .with_param("path", port_file.to_string_lossy().into_owned()));
        }
    };

    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(64));
    match file
        .take(MAX_DEVTOOLS_ACTIVE_PORT_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        Ok(_) => {}
        Err(err) if is_transient_port_file_err(&err) => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "read_file")
                .with_param("path", port_file.to_string_lossy().into_owned()));
        }
    }

    if bytes.is_empty() {
        return Ok(None);
    }
    if (bytes.len() as u64) > MAX_DEVTOOLS_ACTIVE_PORT_BYTES {
        return Err(devtools_validation_error("file_too_large"));
    }

    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    match parse_devtools_active_port(text) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(_) => Ok(None),
    }
}

fn is_transient_port_file_err(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        if matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
            return true;
        }
    }
    false
}

/// Async loopback-only Chrome DevTools Protocol client over `tokio-tungstenite`.
pub struct CdpClient {
    ws: WebSocketStream<TcpStream>,
    next_id: u64,
}

impl fmt::Debug for CdpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpClient")
            .field("next_id", &self.next_id)
            .finish()
    }
}

impl CdpClient {
    /// Connects to a loopback Chromium CDP endpoint on `127.0.0.1:<port><ws_path>`.
    ///
    /// Asserts the connected socket peer is loopback, caps WebSocket message/frame sizes
    /// (32 MiB / 16 MiB), and sends NO `Origin` header.
    pub async fn connect_loopback(port: u16, ws_path: &str, timeout: Duration) -> AppResult<Self> {
        if port == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_port")
                .with_param("reason", "port_zero"));
        }
        validate_devtools_ws_path(ws_path, "cdp_ws_path")?;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        Self::connect_socket(addr, ws_path, timeout).await
    }

    /// Validates `ws_url` via [`validate_loopback_ws_url`] and opens a loopback CDP session.
    pub async fn connect_loopback_url(ws_url: &str, timeout: Duration) -> AppResult<Self> {
        let (addr, ws_path) = validate_loopback_ws_url(ws_url)?;
        Self::connect_socket(addr, &ws_path, timeout).await
    }

    async fn connect_socket(addr: SocketAddr, ws_path: &str, timeout: Duration) -> AppResult<Self> {
        if !addr.ip().is_loopback() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_ws_url")
                .with_param("reason", "non_loopback_host"));
        }

        let deadline = Instant::now() + timeout;
        let stream = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            TcpStream::connect(addr),
        )
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_connect_timeout")
        })?
        .map_err(|_| {
            AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_connect_failed")
        })?;

        let peer_addr = stream.peer_addr().map_err(|_| {
            AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_peer_addr_failed")
        })?;
        if !peer_addr.ip().is_loopback() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_ws_url")
                .with_param("reason", "non_loopback_peer"));
        }

        let ws_url = format!("ws://{addr}{ws_path}");
        let mut request = ws_url.into_client_request().map_err(|_| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_ws_url")
                .with_param("reason", "invalid_ws_request")
        })?;
        // Explicitly omit `Origin` header so Chromium grants HTTP 101 without `--remote-allow-origins=*`.
        request.headers_mut().remove("origin");

        let config = WebSocketConfig::default()
            .max_message_size(Some(CDP_MAX_MESSAGE_SIZE_BYTES))
            .max_frame_size(Some(CDP_MAX_FRAME_SIZE_BYTES));

        let (ws, _response) = tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
        )
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_handshake_timeout")
        })?
        .map_err(|_| {
            AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_handshake_failed")
        })?;

        Ok(Self { ws, next_id: 1 })
    }

    /// Sends a CDP JSON-RPC command with a monotonic `id` and waits for the matching response.
    ///
    /// Interleaved CDP event frames (no `id`) and non-matching `id` responses are skipped;
    /// WebSocket `Ping` frames are answered promptly with `Pong`.
    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> AppResult<Value> {
        self.call_with_session(None, method, params, timeout).await
    }

    /// Sends a single CDP JSON-RPC command (optionally scoped to a flattened `sessionId`)
    /// and awaits its matching response.
    pub async fn call_with_session(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> AppResult<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or_else(|| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "cdp_id_overflow")
        })?;

        let mut req_obj = Map::new();
        req_obj.insert("id".to_string(), json!(id));
        req_obj.insert("method".to_string(), json!(method));
        req_obj.insert("params".to_string(), params);
        if let Some(sid) = session_id {
            req_obj.insert("sessionId".to_string(), json!(sid));
        }
        let payload = serde_json::to_string(&Value::Object(req_obj)).map_err(|_| {
            AppError::new(ErrorCode::ConfigSerializationFailed)
                .with_param("reason", "cdp_request_encode_failed")
        })?;

        let deadline = Instant::now() + timeout;
        tokio::time::timeout(
            deadline.saturating_duration_since(Instant::now()),
            self.ws.send(Message::Text(payload.into())),
        )
        .await
        .map_err(|_| cdp_method_error("cdp_timeout", method))?
        .map_err(|_| cdp_method_error("cdp_send_failed", method))?;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(cdp_method_error("cdp_timeout", method));
            }

            let next_msg = tokio::time::timeout(remaining, self.ws.next())
                .await
                .map_err(|_| cdp_method_error("cdp_timeout", method))?;

            match next_msg {
                Some(Ok(Message::Text(text))) => {
                    let parsed: Value = serde_json::from_str(text.as_str())
                        .map_err(|_| cdp_method_error("cdp_invalid_json", method))?;
                    let Some(obj) = parsed.as_object() else {
                        continue;
                    };
                    let Some(resp_id) = obj.get("id").and_then(Value::as_u64) else {
                        // Interleaved CDP event frame
                        continue;
                    };
                    if resp_id != id {
                        continue;
                    }
                    if let Some(err_obj) = obj.get("error").filter(|v| !v.is_null()) {
                        let code_str = err_obj
                            .get("code")
                            .and_then(Value::as_i64)
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        return Err(cdp_method_error("cdp_method_error", method)
                            .with_param("cdp_code", code_str));
                    }
                    return Ok(obj.get("result").cloned().unwrap_or_else(|| json!({})));
                }
                Some(Ok(Message::Ping(data))) => {
                    let pong_rem = deadline.saturating_duration_since(Instant::now());
                    if pong_rem.is_zero() {
                        return Err(cdp_method_error("cdp_timeout", method));
                    }
                    tokio::time::timeout(pong_rem, self.ws.send(Message::Pong(data)))
                        .await
                        .map_err(|_| cdp_method_error("cdp_timeout", method))?
                        .map_err(|_| cdp_method_error("cdp_pong_failed", method))?;
                }
                Some(Ok(Message::Pong(_) | Message::Binary(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    return Err(cdp_method_error("cdp_connection_closed", method));
                }
                Some(Err(_)) => {
                    return Err(cdp_method_error("cdp_read_failed", method));
                }
            }
        }
    }

    /// Invokes CDP `Browser.getVersion`.
    pub async fn get_version(&mut self) -> AppResult<Value> {
        self.call("Browser.getVersion", json!({}), DEFAULT_CDP_TIMEOUT)
            .await
    }

    /// Invokes CDP `Storage.getCookies` and converts results to [`NormalizedCookie`].
    ///
    /// Session cookies (`session: true` or `expires <= 0`) are normalized with `expiry_secs = 0`.
    pub async fn get_all_cookies(&mut self) -> AppResult<Vec<NormalizedCookie>> {
        let result = self
            .call("Storage.getCookies", json!({}), DEFAULT_CDP_TIMEOUT)
            .await?;
        let items = result
            .get("cookies")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                AppError::new(ErrorCode::CookieDatabaseError)
                    .with_param("reason", "cdp_invalid_cookies_response")
            })?;

        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if let Some(cookie) = cdp_cookie_to_normalized(item) {
                out.push(cookie);
            }
        }
        Ok(out)
    }

    /// Invokes CDP `Storage.setCookies` in bounded batches, returning the number of cookies sent.
    ///
    /// Cookies with empty/whitespace-only names, invalid hosts, or control characters are skipped.
    pub async fn set_cookies(&mut self, cookies: &[NormalizedCookie]) -> AppResult<usize> {
        let encoded: Vec<Value> = cookies
            .iter()
            .filter_map(normalized_cookie_to_cdp)
            .collect();
        if encoded.is_empty() {
            return Ok(0);
        }

        let mut total = 0usize;
        for chunk in encoded.chunks(COOKIES_PER_SET_BATCH) {
            let _ = self
                .call(
                    "Storage.setCookies",
                    json!({ "cookies": chunk }),
                    DEFAULT_CDP_TIMEOUT,
                )
                .await?;
            total += chunk.len();
        }
        Ok(total)
    }

    /// Invokes CDP `Storage.clearCookies` to wipe all cookies before a `Replace` import.
    pub async fn clear_cookies(&mut self) -> AppResult<()> {
        let _ = self
            .call("Storage.clearCookies", json!({}), DEFAULT_CDP_TIMEOUT)
            .await?;
        Ok(())
    }

    /// Origin-verified Blind Vault credential & TOTP autofill over loopback CDP
    /// (prompt hygiene + anti-phishing origin binding).
    ///
    /// Threat model note: This prevents credentials from entering API/MCP responses or LLM prompts
    /// and blocks phishing/downgrade origins. It does NOT provide cryptographic secrecy against a
    /// caller that ALSO holds raw `cdp:connect` DevTools access to the same live browser session
    /// (since DevTools can inspect DOM inputs and network requests directly).
    ///
    /// Security invariants:
    /// 1. Cross-checks the live top-level origin via browser-side `Target.getTargetInfo` AND
    ///    `Page.getFrameTree` (`url` + non-opaque `securityOrigin`), plus `window.location.origin`
    ///    inside a pristine `Page.createIsolatedWorld` context (immune to main-world prototype
    ///    pollution), both initially and immediately before EVERY `Input.insertText` call.
    /// 2. Enforces strict `HTMLInputElement` typing (`type === "password"` for password steps),
    ///    forbids `IFRAME`/`FRAME`/`OBJECT`/`EMBED` targets, and asserts `document.activeElement`
    ///    remained focused on the validated input before injecting text.
    /// 3. NEVER interpolates secret values into JavaScript; secrets are injected exclusively via
    ///    Chromium's native `Input.insertText` command from `Zeroizing<String>` buffers.
    /// 4. Returns ONLY non-secret metadata (`verified_origin`, `filled_fields`).
    pub async fn blind_fill_credentials(
        &mut self,
        expected_origin: &str,
        payload: &BlindFillPayload,
        selectors: &BlindFillSelectors,
    ) -> AppResult<BlindFillOutcome> {
        let expected_norm =
            cfm_domain::models::normalize_site_origin(Some(expected_origin.to_string()))?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "site_origin")
                        .with_param("reason", "site_origin_required")
                })?;

        let targets_res = self
            .call("Target.getTargets", json!({}), DEFAULT_CDP_TIMEOUT)
            .await?;
        let target_infos = targets_res
            .get("targetInfos")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_no_targets")
            })?;

        // Pick explicitly requested target_id, or prefer a page target matching expected_origin,
        // else fall back to the first http(s) page target so origin_mismatch is detected explicitly.
        let page_targets: Vec<&Map<String, Value>> = target_infos
            .iter()
            .filter_map(Value::as_object)
            .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
            .collect();

        let chosen_target_id = if let Some(ref wanted_id) = selectors.target_id {
            page_targets
                .iter()
                .find(|t| t.get("targetId").and_then(Value::as_str) == Some(wanted_id.as_str()))
                .and_then(|t| t.get("targetId").and_then(Value::as_str))
        } else {
            page_targets
                .iter()
                .find(|t| {
                    t.get("url")
                        .and_then(Value::as_str)
                        .and_then(|u| {
                            cfm_domain::models::normalize_site_origin(Some(u.to_string()))
                                .ok()
                                .flatten()
                        })
                        .as_deref()
                        == Some(expected_norm.as_str())
                })
                .or_else(|| {
                    page_targets.iter().find(|t| {
                        t.get("url")
                            .and_then(Value::as_str)
                            .is_some_and(|u| u.starts_with("https://") || u.starts_with("http://"))
                    })
                })
                .or_else(|| page_targets.first())
                .and_then(|t| t.get("targetId").and_then(Value::as_str))
        }
        .ok_or_else(|| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "target_id")
                .with_param("reason", "no_active_page_target")
        })?
        .to_string();

        let attach_res = self
            .call(
                "Target.attachToTarget",
                json!({ "targetId": chosen_target_id, "flatten": true }),
                DEFAULT_CDP_TIMEOUT,
            )
            .await?;
        let session_id = attach_res
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::new(ErrorCode::NetworkError)
                    .with_param("reason", "cdp_attach_missing_session_id")
            })?
            .to_string();

        let fill_res = self
            .blind_fill_attached_session(
                &chosen_target_id,
                &session_id,
                &expected_norm,
                payload,
                selectors,
            )
            .await;

        let _ = self
            .call(
                "Target.detachFromTarget",
                json!({ "sessionId": session_id }),
                Duration::from_secs(2),
            )
            .await;

        fill_res
    }

    async fn verify_blind_fill_origin(
        &mut self,
        target_id: &str,
        session_id: &str,
        expected_origin: &str,
        isolated_context_id: Option<i64>,
    ) -> AppResult<String> {
        let mismatch = |actual: String| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "site_origin")
                .with_param("reason", "origin_mismatch")
                .with_param("expected", expected_origin)
                .with_param("actual", actual)
        };

        // A. Browser-side target URL cross-check (`Target.getTargetInfo`)
        let target_info = self
            .call(
                "Target.getTargetInfo",
                json!({ "targetId": target_id }),
                DEFAULT_CDP_TIMEOUT,
            )
            .await?;
        let target_url = target_info
            .pointer("/targetInfo/url")
            .and_then(Value::as_str)
            .unwrap_or("");
        let target_origin = cfm_domain::models::normalize_site_origin(Some(target_url.to_string()))
            .ok()
            .flatten()
            .unwrap_or_else(|| "invalid_or_insecure_origin".to_string());
        if target_origin != expected_origin {
            return Err(mismatch(target_origin));
        }

        // B. Browser-side main frame tree check (`Page.getFrameTree`: `url` + non-opaque `securityOrigin`)
        let frame_tree = self
            .call_with_session(
                Some(session_id),
                "Page.getFrameTree",
                json!({}),
                DEFAULT_CDP_TIMEOUT,
            )
            .await?;
        let frame_id = frame_tree
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::new(ErrorCode::NetworkError).with_param("reason", "cdp_missing_frame_id")
            })?
            .to_string();
        let frame_url = frame_tree
            .pointer("/frameTree/frame/url")
            .and_then(Value::as_str)
            .unwrap_or("");
        let frame_url_origin =
            cfm_domain::models::normalize_site_origin(Some(frame_url.to_string()))
                .ok()
                .flatten()
                .unwrap_or_else(|| "invalid_or_insecure_origin".to_string());
        if frame_url_origin != expected_origin {
            return Err(mismatch(frame_url_origin));
        }
        let sec_origin = frame_tree
            .pointer("/frameTree/frame/securityOrigin")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if sec_origin.is_empty() || sec_origin == "://" || sec_origin == "null" {
            return Err(mismatch("opaque_origin".to_string()));
        }
        let norm_sec = cfm_domain::models::normalize_site_origin(Some(sec_origin.to_string()))
            .ok()
            .flatten()
            .unwrap_or_else(|| "invalid_or_insecure_origin".to_string());
        if norm_sec != expected_origin {
            return Err(mismatch(norm_sec));
        }

        // C. Isolated-world `window.location.origin` check (handles long OAuth/SSO URLs cleanly)
        if let Some(ctx_id) = isolated_context_id {
            let origin_res = self
                .call_with_session(
                    Some(session_id),
                    "Runtime.evaluate",
                    json!({
                        "expression": "window.location.origin",
                        "contextId": ctx_id,
                        "returnByValue": true
                    }),
                    DEFAULT_CDP_TIMEOUT,
                )
                .await?;
            let js_origin_raw = origin_res
                .pointer("/result/value")
                .and_then(Value::as_str)
                .unwrap_or("");
            let js_origin =
                cfm_domain::models::normalize_site_origin(Some(js_origin_raw.to_string()))
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "invalid_or_insecure_origin".to_string());
            if js_origin != expected_origin {
                return Err(mismatch(js_origin));
            }
        }

        Ok(frame_id)
    }

    async fn blind_fill_attached_session(
        &mut self,
        target_id: &str,
        session_id: &str,
        expected_origin: &str,
        payload: &BlindFillPayload,
        selectors: &BlindFillSelectors,
    ) -> AppResult<BlindFillOutcome> {
        // 1. Browser-side initial origin verification + create pristine isolated JS world.
        let main_frame_id = self
            .verify_blind_fill_origin(target_id, session_id, expected_origin, None)
            .await?;

        let world_res = self
            .call_with_session(
                Some(session_id),
                "Page.createIsolatedWorld",
                json!({
                    "frameId": main_frame_id,
                    "worldName": "onigiri_blind_fill"
                }),
                DEFAULT_CDP_TIMEOUT,
            )
            .await?;
        let isolated_ctx_id = world_res
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                AppError::new(ErrorCode::NetworkError)
                    .with_param("reason", "cdp_isolated_world_failed")
            })?;

        // Cross-check isolated-world window.location.origin before focusing any element.
        let _ = self
            .verify_blind_fill_origin(
                target_id,
                session_id,
                expected_origin,
                Some(isolated_ctx_id),
            )
            .await?;

        // 2. Focus each requested input inside the isolated world (zero secrets in JS!),
        //    re-verify origin + activeElement immediately before every Input.insertText.
        struct BlindFillStep<'a> {
            field_name: &'a str,
            value: Option<&'a str>,
            custom_selector: Option<&'a str>,
            default_selectors: &'a [&'a str],
            allowed_input_types: &'a [&'a str],
        }

        let mut filled_fields = Vec::new();
        let steps = [
            BlindFillStep {
                field_name: "username",
                value: payload.username.as_deref(),
                custom_selector: selectors.username_selector.as_deref(),
                default_selectors: &[
                    r#"input[autocomplete="username"]"#,
                    r#"input[autocomplete="email"]"#,
                    r#"input[type="email"]"#,
                    r#"input[name*="email" i]"#,
                    r#"input[name*="user" i]"#,
                    r#"input[name*="login" i]"#,
                    r#"input[type="text"]"#,
                ],
                allowed_input_types: &["", "text", "email", "tel", "url", "search"],
            },
            BlindFillStep {
                field_name: "password",
                value: payload.password.as_deref().map(String::as_str),
                custom_selector: selectors.password_selector.as_deref(),
                default_selectors: &[
                    r#"input[autocomplete="current-password"]"#,
                    r#"input[type="password"]"#,
                ],
                allowed_input_types: &["password"],
            },
            BlindFillStep {
                field_name: "totp",
                value: payload.totp_code.as_deref().map(String::as_str),
                custom_selector: selectors.totp_selector.as_deref(),
                default_selectors: &[
                    r#"input[autocomplete="one-time-code"]"#,
                    r#"input[name*="totp" i]"#,
                    r#"input[name*="otp" i]"#,
                    r#"input[name*="2fa" i]"#,
                    r#"input[name*="mfa" i]"#,
                    r#"input[name*="code" i]"#,
                ],
                allowed_input_types: &["", "text", "tel", "number", "password", "search"],
            },
        ];

        for step in steps {
            let field_name = step.field_name;
            let custom_sel = step.custom_selector;
            let default_sels = step.default_selectors;
            let Some(secret_text) = step.value else {
                continue;
            };
            if secret_text.is_empty() {
                continue;
            }
            let is_custom = custom_sel.map(str::trim).is_some_and(|s| !s.is_empty());
            let candidate_selectors: Vec<String> =
                match custom_sel.map(str::trim).filter(|s| !s.is_empty()) {
                    Some(sel) => {
                        if sel.len() > 256 || sel.bytes().any(|b| b < 0x20 || b == 0x7f) {
                            return Err(AppError::new(ErrorCode::ValidationFailed)
                                .with_param("field", field_name)
                                .with_param("reason", "invalid_selector"));
                        }
                        vec![sel.to_string()]
                    }
                    None => default_sels.iter().map(|s| (*s).to_string()).collect(),
                };

            let selectors_json = serde_json::to_string(&candidate_selectors).map_err(|_| {
                AppError::new(ErrorCode::ConfigSerializationFailed)
                    .with_param("reason", "selector_encode_failed")
            })?;
            let allowed_types_json =
                serde_json::to_string(&step.allowed_input_types).map_err(|_| {
                    AppError::new(ErrorCode::ConfigSerializationFailed)
                        .with_param("reason", "selector_encode_failed")
                })?;

            // Pure isolated-world DOM validation & focus script — contains ZERO credentials!
            // Enforces HTMLInputElement, strict allowed input types (password => type==="password"),
            // forbids IFRAME/FRAME/OBJECT/EMBED, verifies visibility and document.activeElement === el,
            // and retains the element reference inside the isolated world for pre-insertText identity re-check.
            let focus_js = format!(
                r#"(() => {{
                    delete globalThis.__onigiriFocusedEl;
                    const sels = {selectors_json};
                    const allowedTypes = {allowed_types_json};
                    const isCustom = {is_custom};
                    const forbiddenTags = ['IFRAME', 'FRAME', 'OBJECT', 'EMBED'];
                    const isVisible = (el) => {{
                        if (!el.isConnected) return false;
                        const style = window.getComputedStyle(el);
                        if (!style || style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
                        const rect = el.getBoundingClientRect();
                        return rect.width > 0 && rect.height > 0;
                    }};
                    for (const s of sels) {{
                        let candidates;
                        try {{
                            if (isCustom) {{
                                const single = Document.prototype.querySelector.call(document, s);
                                candidates = single ? [single] : [];
                            }} else {{
                                candidates = Array.from(Document.prototype.querySelectorAll.call(document, s));
                            }}
                        }} catch (_) {{
                            return {{ ok: false, reason: 'invalid_selector' }};
                        }}
                        for (const el of candidates) {{
                            const tag = (el.tagName || '').toUpperCase();
                            if (forbiddenTags.includes(tag) || !(el instanceof HTMLInputElement)) {{
                                if (isCustom) return {{ ok: false, reason: 'invalid_target_element' }};
                                continue;
                            }}
                            const inputType = String(el.type || '').toLowerCase();
                            if (!allowedTypes.includes(inputType)) {{
                                if (isCustom) return {{ ok: false, reason: 'invalid_input_type' }};
                                continue;
                            }}
                            if (el.disabled || el.readOnly || !isVisible(el)) {{
                                if (isCustom) return {{ ok: false, reason: 'input_not_editable_or_visible' }};
                                continue;
                            }}
                            HTMLElement.prototype.focus.call(el);
                            if (document.activeElement !== el) {{
                                return {{ ok: false, reason: 'focus_verification_failed' }};
                            }}
                            const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
                            if (desc && desc.set) desc.set.call(el, '');
                            else el.value = '';
                            if (typeof HTMLInputElement.prototype.select === 'function') {{
                                HTMLInputElement.prototype.select.call(el);
                            }}
                            const finalType = String(el.type || '').toLowerCase();
                            if (document.activeElement !== el || !allowedTypes.includes(finalType) || el.disabled || el.readOnly || !isVisible(el)) {{
                                return {{ ok: false, reason: 'focus_verification_failed' }};
                            }}
                            globalThis.__onigiriFocusedEl = el;
                            return {{ ok: true, reason: 'ok' }};
                        }}
                    }}
                    return {{ ok: false, reason: 'input_element_not_found' }};
                }})()"#
            );

            let focus_val = self
                .call_with_session(
                    Some(session_id),
                    "Runtime.evaluate",
                    json!({
                        "expression": focus_js,
                        "contextId": isolated_ctx_id,
                        "returnByValue": true
                    }),
                    DEFAULT_CDP_TIMEOUT,
                )
                .await?;
            let focus_obj = focus_val.pointer("/result/value");
            let focused = focus_obj
                .and_then(|v| v.get("ok"))
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if !focused {
                let reason = focus_obj
                    .and_then(|v| v.get("reason"))
                    .and_then(Value::as_str)
                    .filter(|r| {
                        matches!(
                            *r,
                            "invalid_selector"
                                | "invalid_target_element"
                                | "invalid_input_type"
                                | "input_not_editable_or_visible"
                                | "focus_verification_failed"
                                | "input_element_not_found"
                        )
                    })
                    .unwrap_or("input_element_not_found");
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", field_name)
                    .with_param("reason", reason));
            }

            // Re-verify browser-side + isolated-world origin AND activeElement right before
            // Input.insertText to close TOCTOU navigation/focus-hijack windows.
            let _ = self
                .verify_blind_fill_origin(
                    target_id,
                    session_id,
                    expected_origin,
                    Some(isolated_ctx_id),
                )
                .await?;
            let verify_active_js = format!(
                r#"(() => {{
                    const expectedEl = globalThis.__onigiriFocusedEl;
                    delete globalThis.__onigiriFocusedEl;
                    const allowedTypes = {allowed_types_json};
                    const forbiddenTags = ['IFRAME', 'FRAME', 'OBJECT', 'EMBED'];
                    const ae = document.activeElement;
                    if (!expectedEl || !ae || ae !== expectedEl) return false;
                    if (forbiddenTags.includes((ae.tagName || '').toUpperCase())) return false;
                    if (!(ae instanceof HTMLInputElement)) return false;
                    if (!ae.isConnected || ae.disabled || ae.readOnly) return false;
                    const style = window.getComputedStyle(ae);
                    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
                    const rect = ae.getBoundingClientRect();
                    if (!(rect.width > 0 && rect.height > 0)) return false;
                    return allowedTypes.includes(String(ae.type || '').toLowerCase());
                }})()"#
            );
            let active_ok = self
                .call_with_session(
                    Some(session_id),
                    "Runtime.evaluate",
                    json!({
                        "expression": verify_active_js,
                        "contextId": isolated_ctx_id,
                        "returnByValue": true
                    }),
                    DEFAULT_CDP_TIMEOUT,
                )
                .await?
                .pointer("/result/value")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !active_ok {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", field_name)
                    .with_param("reason", "focus_verification_failed"));
            }

            // Native Chromium input dispatch — fires trusted input events without touching JS eval.
            let _ = self
                .call_with_session(
                    Some(session_id),
                    "Input.insertText",
                    json!({ "text": secret_text }),
                    DEFAULT_CDP_TIMEOUT,
                )
                .await?;
            filled_fields.push(field_name.to_string());
        }

        if filled_fields.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "fields")
                .with_param("reason", "nothing_to_fill"));
        }

        Ok(BlindFillOutcome {
            verified_origin: expected_origin.to_string(),
            filled_fields,
        })
    }

    /// Sends best-effort CDP `Browser.close` and closes the WebSocket stream.
    ///
    /// Treats immediate socket teardown by the exiting browser as success.
    pub async fn browser_close(&mut self) -> AppResult<()> {
        match self
            .call("Browser.close", json!({}), BROWSER_CLOSE_TIMEOUT)
            .await
        {
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.params.get("reason").map(String::as_str),
                    Some("cdp_connection_closed" | "cdp_read_failed" | "cdp_timeout")
                ) => {}
            Err(err) => return Err(err),
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), self.ws.close(None)).await;
        Ok(())
    }
}

/// Optional CSS selectors and target ID for [`CdpClient::blind_fill_credentials`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlindFillSelectors {
    pub target_id: Option<String>,
    pub username_selector: Option<String>,
    pub password_selector: Option<String>,
    pub totp_selector: Option<String>,
}

/// Zeroized in-memory credentials passed strictly from Rust Vault into [`CdpClient::blind_fill_credentials`].
#[derive(Default)]
pub struct BlindFillPayload {
    pub username: Option<String>,
    pub password: Option<zeroize::Zeroizing<String>>,
    pub totp_code: Option<zeroize::Zeroizing<String>>,
}

impl fmt::Debug for BlindFillPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindFillPayload")
            .field("has_username", &self.username.is_some())
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Non-secret confirmation returned after successful Blind Vault autofill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindFillOutcome {
    pub verified_origin: String,
    pub filled_fields: Vec<String>,
}

fn cdp_cookie_to_normalized(item: &Value) -> Option<NormalizedCookie> {
    let obj = item.as_object()?;
    let name = obj.get("name").and_then(Value::as_str)?;
    if name.trim().is_empty() || has_control_chars(name) {
        return None;
    }
    let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
    if has_control_chars(value) {
        return None;
    }
    let raw_domain = obj.get("domain").and_then(Value::as_str)?;
    let host_only = !raw_domain.trim().starts_with('.');
    let host = normalize_cookie_host(raw_domain, Some(host_only))?;

    let raw_path = obj.get("path").and_then(Value::as_str).unwrap_or("/");
    if has_control_chars(raw_path) {
        return None;
    }
    let path = normalize_path(raw_path);

    let is_session = obj.get("session").and_then(Value::as_bool).unwrap_or(false);
    let expiry_secs = if is_session {
        0
    } else {
        match obj.get("expires").and_then(Value::as_f64) {
            Some(ts) if ts.is_finite() && ts > 0.0 => ts.trunc().min(i64::MAX as f64) as i64,
            _ => 0,
        }
    };

    let is_secure = obj.get("secure").and_then(Value::as_bool).unwrap_or(false);
    let is_http_only = obj
        .get("httpOnly")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let same_site = match obj.get("sameSite").and_then(Value::as_str) {
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "none" | "no_restriction" => SAMESITE_NONE,
            "lax" => SAMESITE_LAX,
            "strict" => SAMESITE_STRICT,
            _ => SAMESITE_UNSET,
        },
        None => SAMESITE_UNSET,
    };
    let is_partitioned = obj.get("partitionKey").is_some_and(|v| !v.is_null());

    Some(NormalizedCookie {
        name: name.to_string(),
        value: value.to_string(),
        host,
        path,
        expiry_secs,
        is_secure,
        is_http_only,
        same_site,
        origin_attributes: String::new(),
        is_partitioned,
    })
}

fn normalized_cookie_to_cdp(cookie: &NormalizedCookie) -> Option<Value> {
    if cookie.name.trim().is_empty()
        || has_control_chars(&cookie.name)
        || has_control_chars(&cookie.value)
        || has_control_chars(&cookie.path)
    {
        return None;
    }
    let host_only = !cookie.host.trim().starts_with('.');
    let domain = normalize_cookie_host(&cookie.host, Some(host_only))?;
    let path = normalize_path(&cookie.path);

    let mut obj = Map::new();
    obj.insert("name".into(), json!(cookie.name));
    obj.insert("value".into(), json!(cookie.value));
    obj.insert("domain".into(), json!(domain));
    obj.insert("path".into(), json!(path));
    obj.insert("secure".into(), json!(cookie.is_secure));
    obj.insert("httpOnly".into(), json!(cookie.is_http_only));
    if cookie.expiry_secs > 0 {
        obj.insert("expires".into(), json!(cookie.expiry_secs));
    }
    match cookie.same_site {
        SAMESITE_NONE => {
            obj.insert("sameSite".into(), json!("None"));
        }
        SAMESITE_LAX => {
            obj.insert("sameSite".into(), json!("Lax"));
        }
        SAMESITE_STRICT => {
            obj.insert("sameSite".into(), json!("Strict"));
        }
        _ => {}
    }

    Some(Value::Object(obj))
}

fn validate_devtools_ws_path(ws_path: &str, field: &str) -> AppResult<()> {
    const MAX_DEVTOOLS_WS_PATH_BYTES: usize = 512;
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_ws_path")
    };

    let Some(suffix) = ws_path.strip_prefix(DEVTOOLS_PATH_PREFIX) else {
        return Err(invalid());
    };
    if suffix.is_empty() || ws_path.len() > MAX_DEVTOOLS_WS_PATH_BYTES {
        return Err(invalid());
    }
    if !ws_path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    {
        return Err(invalid());
    }
    for seg in suffix.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(invalid());
        }
    }
    Ok(())
}

fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn devtools_validation_error(reason: &str) -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "devtools_active_port")
        .with_param("reason", reason)
}

fn cdp_method_error(reason: &str, method: &str) -> AppError {
    AppError::new(ErrorCode::NetworkError)
        .with_param("reason", reason)
        .with_param("method", method)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    use super::*;

    #[test]
    fn parse_devtools_active_port_handles_lf_crlf_and_malformed_inputs() {
        // Exact Apostate v155 format: LF only, no trailing newline
        assert_eq!(
            parse_devtools_active_port(
                "11324\n/devtools/browser/cb59e654-9ba2-48f0-bfe8-b54129f531ba"
            )
            .expect("lf no newline"),
            (
                11324,
                "/devtools/browser/cb59e654-9ba2-48f0-bfe8-b54129f531ba".to_string()
            )
        );

        // LF with trailing newline
        assert_eq!(
            parse_devtools_active_port("9222\n/devtools/browser/abc\n").expect("lf trailing"),
            (9222, "/devtools/browser/abc".to_string())
        );

        // CRLF with and without trailing newline
        assert_eq!(
            parse_devtools_active_port("65535\r\n/devtools/page/123").expect("crlf"),
            (65535, "/devtools/page/123".to_string())
        );
        assert_eq!(
            parse_devtools_active_port("1\r\n/devtools/browser/min\r\n").expect("crlf trailing"),
            (1, "/devtools/browser/min".to_string())
        );

        for bad in [
            "",
            "\n",
            "9222",
            "9222\n",
            "0\n/devtools/browser/abc",
            "65536\n/devtools/browser/abc",
            "-1\n/devtools/browser/abc",
            "+9222\n/devtools/browser/abc",
            "abc\n/devtools/browser/abc",
            "9222\n/not-devtools/abc",
            "9222\n/devtools/",
            "9222\n/devtools/browser/a b",
            "9222\n/devtools/browser/abc#frag",
            "9222\n/devtools/browser/abc\nextra",
            "9222\n/devtools/browser/abc\0",
            "9222\n/devtools/../../json/close",
            "9222\n/devtools/browser/a\\b",
            "9222\n/devtools/browser/abc?foo=bar",
            "9222\n/devtools/browser/%2e%2e/json",
            "9222\n/devtools/browser/abc\u{00e9}",
            "9222\n/devtools/browser//empty",
        ] {
            let err = parse_devtools_active_port(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code, ErrorCode::ValidationFailed);
        }
    }

    #[test]
    fn validate_loopback_ws_url_accepts_loopback_and_rejects_external_hosts() {
        let (addr4, path4) =
            validate_loopback_ws_url("ws://127.0.0.1:9222/devtools/browser/uuid-1").expect("v4");
        assert_eq!(addr4, SocketAddr::from(([127, 0, 0, 1], 9222)));
        assert_eq!(path4, "/devtools/browser/uuid-1");

        let (addr4_alt, _) =
            validate_loopback_ws_url("ws://127.0.0.2:40000/devtools/browser/u").expect("v4 alt");
        assert!(addr4_alt.ip().is_loopback());

        let (addr6, path6) =
            validate_loopback_ws_url("ws://[::1]:9222/devtools/browser/uuid-6").expect("v6");
        assert!(addr6.ip().is_loopback());
        assert_eq!(addr6.port(), 9222);
        assert_eq!(path6, "/devtools/browser/uuid-6");

        for bad in [
            "",
            "wss://127.0.0.1:9222/devtools/browser/u",
            "http://127.0.0.1:9222/devtools/browser/u",
            "ws://127.0.0.1/devtools/browser/u",
            "ws://127.0.0.1:0/devtools/browser/u",
            "ws://0.0.0.0:9222/devtools/browser/u",
            "ws://[::]:9222/devtools/browser/u",
            "ws://192.168.1.50:9222/devtools/browser/u",
            "ws://10.0.0.1:9222/devtools/browser/u",
            "ws://8.8.8.8:9222/devtools/browser/u",
            "ws://[2001:db8::1]:9222/devtools/browser/u",
            "ws://example.com:9222/devtools/browser/u",
            "ws://127.0.0.1.nip.io:9222/devtools/browser/u",
            "ws://user:pass@127.0.0.1:9222/devtools/browser/u",
            "ws://127.0.0.1:9222/other/path",
            "ws://127.0.0.1:9222/devtools/",
            "ws://127.0.0.1:9222/devtools/browser/u#frag",
            "ws://127.0.0.1:9222/devtools/browser/u?inject=1",
            "ws://127.0.0.1:9222/devtools/browser/a\\b",
            "ws://127.0.0.1:9222/devtools/browser/%2e%2e/json",
            "ws://[::ffff:127.0.0.1]:9222/devtools/browser/u",
        ] {
            let err = validate_loopback_ws_url(bad).expect_err(&format!("must reject {bad:?}"));
            assert_eq!(err.code, ErrorCode::ValidationFailed);
        }
    }

    #[test]
    fn transient_port_file_error_classifier_retries_not_found_and_permission_denied() {
        assert!(is_transient_port_file_err(&std::io::Error::new(
            ErrorKind::NotFound,
            "missing"
        )));
        assert!(is_transient_port_file_err(&std::io::Error::new(
            ErrorKind::PermissionDenied,
            "windows errno 13 mid-write"
        )));
        assert!(is_transient_port_file_err(&std::io::Error::new(
            ErrorKind::Interrupted,
            "interrupted"
        )));
        assert!(!is_transient_port_file_err(&std::io::Error::new(
            ErrorKind::InvalidInput,
            "fatal"
        )));
    }

    #[tokio::test]
    async fn wait_for_devtools_active_port_handles_delayed_partial_write_and_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let port_path = dir.path().join(DEVTOOLS_ACTIVE_PORT_FILENAME);

        // Missing file times out cleanly
        let err = wait_for_devtools_active_port(dir.path(), Duration::from_millis(70))
            .await
            .expect_err("must time out");
        assert_eq!(err.code, ErrorCode::NetworkError);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("devtools_active_port_timeout")
        );

        // Delayed empty -> partial -> complete LF write without trailing newline
        let writer_path = port_path.clone();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            fs::write(&writer_path, b"").expect("write empty");
            tokio::time::sleep(Duration::from_millis(50)).await;
            fs::write(&writer_path, b"45123\n").expect("write partial");
            tokio::time::sleep(Duration::from_millis(50)).await;
            fs::write(&writer_path, b"45123\n/devtools/browser/delayed-uuid")
                .expect("write complete");
        });

        let (port, ws_path) = wait_for_devtools_active_port(dir.path(), Duration::from_secs(3))
            .await
            .expect("must resolve delayed port file");
        writer.await.expect("writer join");
        assert_eq!(port, 45123);
        assert_eq!(ws_path, "/devtools/browser/delayed-uuid");
    }

    #[tokio::test]
    async fn cdp_client_round_trips_version_events_ping_cookies_errors_and_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock cdp");
        let port = listener.local_addr().expect("addr").port();
        let ws_path = "/devtools/browser/mock-uuid-v4";

        let saw_origin = Arc::new(Mutex::new(false));
        let saw_pong = Arc::new(Mutex::new(false));
        let saw_close_cmd = Arc::new(Mutex::new(false));
        let saw_origin_srv = Arc::clone(&saw_origin);
        let saw_pong_srv = Arc::clone(&saw_pong);
        let saw_close_srv = Arc::clone(&saw_close_cmd);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_hdr_async(
                stream,
                move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                    if req.headers().contains_key("origin") {
                        *saw_origin_srv.lock().expect("lock") = true;
                    }
                    Ok(resp)
                },
            )
            .await
            .expect("ws accept");

            let mut stored_cookies: Vec<Value> = Vec::new();

            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Pong(data) => {
                        if data.as_ref() == b"hb" {
                            *saw_pong_srv.lock().expect("lock") = true;
                        }
                    }
                    Message::Text(text) => {
                        let req: Value = serde_json::from_str(text.as_str()).expect("json req");
                        let id = req["id"].as_u64().expect("id");
                        let method = req["method"].as_str().expect("method");

                        match method {
                            "Browser.getVersion" => {
                                // Emit interleaved event frames + a Ping frame before the real reply
                                ws.send(Message::Text(
                                    json!({
                                        "method": "Target.targetCreated",
                                        "params": { "targetInfo": { "targetId": "t1" } }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await
                                .expect("send event");
                                ws.send(Message::Ping(b"hb".to_vec().into()))
                                    .await
                                    .expect("send ping");
                                ws.send(Message::Text(
                                    json!({
                                        "id": 9999,
                                        "result": { "stale": true }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await
                                .expect("send stale id");
                                ws.send(Message::Text(
                                    json!({
                                        "id": id,
                                        "result": {
                                            "protocolVersion": "1.3",
                                            "product": "Chrome/155.0.8059.31"
                                        }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await
                                .expect("send version");
                            }
                            "Storage.setCookies" => {
                                let arr =
                                    req["params"]["cookies"].as_array().expect("cookies array");
                                for c in arr {
                                    let mut obj = c.as_object().expect("obj").clone();
                                    let has_expires = obj.contains_key("expires");
                                    obj.insert("session".into(), json!(!has_expires));
                                    if !has_expires {
                                        obj.insert("expires".into(), json!(-1));
                                    }
                                    stored_cookies.push(Value::Object(obj));
                                }
                                ws.send(Message::Text(
                                    json!({ "id": id, "result": {} }).to_string().into(),
                                ))
                                .await
                                .expect("send setCookies ok");
                            }
                            "Storage.getCookies" => {
                                ws.send(Message::Text(
                                    json!({
                                        "id": id,
                                        "result": { "cookies": stored_cookies }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await
                                .expect("send getCookies ok");
                            }
                            "Test.fail" => {
                                ws.send(Message::Text(
                                    json!({
                                        "id": id,
                                        "error": { "code": -32601, "message": "not found" }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await
                                .expect("send error");
                            }
                            "Test.hang" => {
                                // Intentionally never respond so client hits timeout
                            }
                            "Browser.close" => {
                                *saw_close_srv.lock().expect("lock") = true;
                                let _ = ws.close(None).await;
                                break;
                            }
                            other => panic!("unexpected method: {other}"),
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });

        let mut client = CdpClient::connect_loopback(port, ws_path, Duration::from_secs(3))
            .await
            .expect("connect");
        assert!(
            !*saw_origin.lock().expect("lock"),
            "CDP client must never send an Origin header"
        );

        // 1. Browser.getVersion skips event frames, answers Ping, ignores mismatched id
        let version = client.get_version().await.expect("get_version");
        assert_eq!(version["product"], "Chrome/155.0.8059.31");

        // 2. Storage.setCookies + Storage.getCookies round-trip
        let input = vec![
            NormalizedCookie {
                name: "sid".to_string(),
                value: "secret-domain".to_string(),
                host: ".example.com".to_string(),
                path: "/app".to_string(),
                expiry_secs: 1_900_000_000,
                is_secure: true,
                is_http_only: true,
                same_site: SAMESITE_LAX,
                origin_attributes: String::new(),
                is_partitioned: false,
            },
            NormalizedCookie {
                name: "host_only".to_string(),
                value: "val-2".to_string(),
                host: "example.org".to_string(),
                path: "/".to_string(),
                expiry_secs: 1_900_000_123,
                is_secure: true,
                is_http_only: false,
                same_site: SAMESITE_NONE,
                origin_attributes: String::new(),
                is_partitioned: false,
            },
            NormalizedCookie {
                name: "ephemeral".to_string(),
                value: "sess".to_string(),
                host: "example.net".to_string(),
                path: "/".to_string(),
                expiry_secs: 0,
                is_secure: false,
                is_http_only: false,
                same_site: SAMESITE_UNSET,
                origin_attributes: String::new(),
                is_partitioned: false,
            },
        ];
        let written = client.set_cookies(&input).await.expect("set_cookies");
        assert_eq!(written, 3);
        let round_tripped = client.get_all_cookies().await.expect("get_all_cookies");
        assert_eq!(round_tripped, input);

        // 3. CDP error payload returns structured NetworkError with cdp_code
        let rpc_err = client
            .call("Test.fail", json!({}), Duration::from_secs(2))
            .await
            .expect_err("rpc error must fail");
        assert_eq!(rpc_err.code, ErrorCode::NetworkError);
        assert_eq!(
            rpc_err.params.get("cdp_code").map(String::as_str),
            Some("-32601")
        );

        // 4. Timeout returns structured NetworkError(reason="cdp_timeout")
        let timeout_err = client
            .call("Test.hang", json!({}), Duration::from_millis(80))
            .await
            .expect_err("hang must time out");
        assert_eq!(timeout_err.code, ErrorCode::NetworkError);
        assert_eq!(
            timeout_err.params.get("reason").map(String::as_str),
            Some("cdp_timeout")
        );

        // 5. Best-effort Browser.close succeeds even when server closes socket immediately
        client.browser_close().await.expect("browser_close");
        server.await.expect("server join");
        assert!(*saw_pong.lock().expect("lock"), "server must receive Pong");
        assert!(*saw_close_cmd.lock().expect("lock"));
    }

    #[tokio::test]
    async fn blind_fill_enforces_exact_origin_and_never_exposes_secrets_in_js_eval() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let active_href = Arc::new(Mutex::new("https://github.com/login".to_string()));
        let active_href_srv = Arc::clone(&active_href);
        let active_sec_origin = Arc::new(Mutex::new(Option::<String>::None));
        let active_sec_srv = Arc::clone(&active_sec_origin);
        let navigate_after_first_insert = Arc::new(Mutex::new(Option::<String>::None));
        let nav_after_srv = Arc::clone(&navigate_after_first_insert);
        let inserted_texts = Arc::new(Mutex::new(Vec::<String>::new()));
        let inserted_srv = Arc::clone(&inserted_texts);
        let eval_exprs = Arc::new(Mutex::new(Vec::<String>::new()));
        let eval_srv = Arc::clone(&eval_exprs);
        let eval_ctx_ids = Arc::new(Mutex::new(Vec::<Option<i64>>::new()));
        let eval_ctx_srv = Arc::clone(&eval_ctx_ids);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("ws accept");
            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let req: Value = serde_json::from_str(text.as_str()).expect("json");
                let id = req["id"].as_u64().expect("id");
                let method = req["method"].as_str().expect("method");
                let resp = match method {
                    "Target.getTargets" => {
                        let href = active_href_srv.lock().expect("lock").clone();
                        json!({
                            "id": id,
                            "result": {
                                "targetInfos": [{
                                    "targetId": "page-1",
                                    "type": "page",
                                    "url": href
                                }]
                            }
                        })
                    }
                    "Target.getTargetInfo" => {
                        let href = active_href_srv.lock().expect("lock").clone();
                        json!({
                            "id": id,
                            "result": {
                                "targetInfo": {
                                    "targetId": "page-1",
                                    "type": "page",
                                    "url": href
                                }
                            }
                        })
                    }
                    "Page.getFrameTree" => {
                        let href = active_href_srv.lock().expect("lock").clone();
                        let sec =
                            active_sec_srv
                                .lock()
                                .expect("lock")
                                .clone()
                                .unwrap_or_else(|| {
                                    url::Url::parse(&href)
                                        .map(|u| u.origin().ascii_serialization())
                                        .unwrap_or_else(|_| "null".to_string())
                                });
                        json!({
                            "id": id,
                            "result": {
                                "frameTree": {
                                    "frame": {
                                        "id": "frame-main-1",
                                        "url": href,
                                        "securityOrigin": sec
                                    }
                                }
                            }
                        })
                    }
                    "Page.createIsolatedWorld" => json!({
                        "id": id,
                        "result": { "executionContextId": 42 }
                    }),
                    "Target.attachToTarget" => json!({
                        "id": id,
                        "result": { "sessionId": "sess-1" }
                    }),
                    "Target.detachFromTarget" => json!({ "id": id, "result": {} }),
                    "Runtime.evaluate" => {
                        let expr = req["params"]["expression"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        eval_ctx_srv
                            .lock()
                            .expect("lock")
                            .push(req["params"]["contextId"].as_i64());
                        eval_srv.lock().expect("lock").push(expr.clone());
                        if expr == "window.location.origin" {
                            let href = active_href_srv.lock().expect("lock").clone();
                            let orig = url::Url::parse(&href)
                                .map(|u| u.origin().ascii_serialization())
                                .unwrap_or_default();
                            json!({ "id": id, "result": { "result": { "value": orig } } })
                        } else if expr.contains("const sels =") {
                            json!({ "id": id, "result": { "result": { "value": { "ok": true, "reason": "ok" } } } })
                        } else {
                            json!({ "id": id, "result": { "result": { "value": true } } })
                        }
                    }
                    "Input.insertText" => {
                        let txt = req["params"]["text"].as_str().unwrap_or("").to_string();
                        inserted_srv.lock().expect("lock").push(txt);
                        if let Some(next_url) = nav_after_srv.lock().expect("lock").take() {
                            *active_href_srv.lock().expect("lock") = next_url;
                        }
                        json!({ "id": id, "result": {} })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(resp.to_string().into()))
                    .await
                    .expect("send");
            }
        });

        let mut client = CdpClient::connect_loopback_url(
            &format!("ws://127.0.0.1:{port}/devtools/browser/test"),
            DEFAULT_CDP_TIMEOUT,
        )
        .await
        .expect("connect");

        let payload = BlindFillPayload {
            username: Some("ops@onigiri.dev".to_string()),
            password: Some(zeroize::Zeroizing::new("UltraSecretPass!99".to_string())),
            totp_code: Some(zeroize::Zeroizing::new("482910".to_string())),
        };
        assert!(!format!("{payload:?}").contains("UltraSecretPass!99"));
        assert!(!format!("{payload:?}").contains("482910"));

        // 1. PromptFix phishing origin MUST be rejected BEFORE a single Input.insertText is sent
        *active_href.lock().expect("lock") = "https://github.com.evil.xyz/login".to_string();
        let err = client
            .blind_fill_credentials(
                "https://github.com",
                &payload,
                &BlindFillSelectors::default(),
            )
            .await
            .expect_err("phishing origin must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("origin_mismatch")
        );
        assert!(inserted_texts.lock().expect("lock").is_empty());

        // 2. HTTP downgrade against HTTPS origin MUST fail
        *active_href.lock().expect("lock") = "http://github.com/login".to_string();
        let err_http = client
            .blind_fill_credentials(
                "https://github.com",
                &payload,
                &BlindFillSelectors::default(),
            )
            .await
            .expect_err("http downgrade must fail");
        assert_eq!(
            err_http.params.get("reason").map(String::as_str),
            Some("origin_mismatch")
        );
        assert!(inserted_texts.lock().expect("lock").is_empty());

        // 3. Opaque/sandboxed securityOrigin MUST be rejected
        *active_href.lock().expect("lock") = "https://github.com/login".to_string();
        *active_sec_origin.lock().expect("lock") = Some("://".to_string());
        let err_opaque = client
            .blind_fill_credentials(
                "https://github.com",
                &payload,
                &BlindFillSelectors::default(),
            )
            .await
            .expect_err("opaque securityOrigin must fail");
        assert_eq!(
            err_opaque.params.get("reason").map(String::as_str),
            Some("origin_mismatch")
        );
        assert!(inserted_texts.lock().expect("lock").is_empty());
        *active_sec_origin.lock().expect("lock") = None;

        // 4. Exact matching HTTPS origin with LONG OAuth/SSO query (> 256 bytes, non-ASCII)
        //    fills via Input.insertText strictly inside isolated world (contextId=42)
        //    and never leaks secrets into JS eval.
        *active_href.lock().expect("lock") = format!(
            "https://github.com/login/oauth/authorize?state=登录&code_challenge={}",
            "X".repeat(360)
        );
        let out = client
            .blind_fill_credentials(
                "https://github.com",
                &payload,
                &BlindFillSelectors::default(),
            )
            .await
            .expect("exact origin with long OAuth URL must succeed");
        assert_eq!(out.verified_origin, "https://github.com");
        assert_eq!(out.filled_fields, vec!["username", "password", "totp"]);
        assert_eq!(
            *inserted_texts.lock().expect("lock"),
            vec!["ops@onigiri.dev", "UltraSecretPass!99", "482910"]
        );
        assert!(
            eval_ctx_ids
                .lock()
                .expect("lock")
                .iter()
                .all(|c| *c == Some(42)),
            "every Runtime.evaluate must execute inside the isolated world contextId"
        );
        for expr in eval_exprs.lock().expect("lock").iter() {
            assert!(!expr.contains("UltraSecretPass!99"));
            assert!(!expr.contains("482910"));
        }

        // 5. Mid-fill navigation TOCTOU (redirects after username before password) MUST abort
        //    before typing password or TOTP!
        inserted_texts.lock().expect("lock").clear();
        *active_href.lock().expect("lock") = "https://github.com/login".to_string();
        *navigate_after_first_insert.lock().expect("lock") =
            Some("https://evil.example/steal".to_string());
        let toctou_err = client
            .blind_fill_credentials(
                "https://github.com",
                &payload,
                &BlindFillSelectors::default(),
            )
            .await
            .expect_err("mid-fill navigation must abort with origin_mismatch");
        assert_eq!(
            toctou_err.params.get("reason").map(String::as_str),
            Some("origin_mismatch")
        );
        assert_eq!(
            *inserted_texts.lock().expect("lock"),
            vec!["ops@onigiri.dev"],
            "password and TOTP must NEVER be typed after mid-fill redirect"
        );

        drop(client);
        let _ = server.await;
    }
}
