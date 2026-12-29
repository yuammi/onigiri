//! Native Rust Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 stdio server.
//!
//! Zero Node.js, zero `npx`, zero TLS bloat: speaks pure loopback HTTP/1.1 (`127.0.0.1` / `localhost`
//! ONLY) to Onigiri's [`crate::LocalApiServer`] using the scoped Bearer key in `ONIGIRI_API_KEY`.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::{form_urlencoded, Url};
use uuid::Uuid;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated loopback target for Onigiri's Local API Server.
#[derive(Clone)]
pub struct LoopbackApiTarget {
    pub addr: SocketAddr,
    pub host_header: String,
    pub bearer_token: String,
}

impl std::fmt::Debug for LoopbackApiTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackApiTarget")
            .field("addr", &self.addr)
            .field("host_header", &self.host_header)
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

impl LoopbackApiTarget {
    /// Parses `api_url` and enforces strictly plaintext `http://` targeting loopback
    /// (`127.0.0.1` or `localhost`) so `ONIGIRI_API_KEY` can NEVER be exfiltrated off-host.
    pub fn parse(api_url: &str, bearer_token: String) -> Result<Self, String> {
        let token = bearer_token.trim().to_string();
        if token.is_empty() {
            return Err(
                "ONIGIRI_API_KEY environment variable must be set and non-empty".to_string(),
            );
        }
        let parsed = Url::parse(api_url.trim()).map_err(|_| {
            "ONIGIRI_API_URL must be a valid http://127.0.0.1:<port> URL".to_string()
        })?;
        if parsed.scheme() != "http" {
            return Err("ONIGIRI_API_URL must use http:// loopback scheme".to_string());
        }
        let port = parsed
            .port()
            .filter(|&p| p > 0)
            .ok_or_else(|| "ONIGIRI_API_URL must specify an explicit port".to_string())?;
        let host_header = match parsed.host() {
            Some(url::Host::Ipv4(ip)) if ip.is_loopback() => format!("{ip}:{port}"),
            Some(url::Host::Domain(dom)) if dom.eq_ignore_ascii_case("localhost") => {
                format!("localhost:{port}")
            }
            _ => {
                return Err(
                    "ONIGIRI_API_URL MUST point strictly to 127.0.0.1 or localhost (non-loopback refused)"
                        .to_string(),
                );
            }
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        Ok(Self {
            addr,
            host_header,
            bearer_token: token,
        })
    }

    /// Sends one loopback HTTP/1.1 JSON request to [`crate::LocalApiServer`].
    pub async fn request(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value), String> {
        if !path_and_query.starts_with('/')
            || path_and_query.starts_with("//")
            || path_and_query
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#')
        {
            return Err("Invalid request path".to_string());
        }
        let path_only = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(p, _)| p);
        if path_only.split('/').any(|seg| seg == "..") {
            return Err("Invalid request path".to_string());
        }

        let stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(self.addr))
            .await
            .map_err(|_| format!("Timed out connecting to Onigiri Local API at {}", self.addr))?
            .map_err(|e| {
                format!(
                    "Failed to connect to Onigiri Local API at {} ({}): ensure Local API is enabled in Onigiri Settings -> Agents & API",
                    self.addr,
                    e.kind()
                )
            })?;

        let io = TokioIo::new(stream);
        let (mut sender, conn) = tokio::time::timeout(HTTP_TIMEOUT, http1::handshake(io))
            .await
            .map_err(|_| "Timed out during HTTP handshake with Onigiri Local API".to_string())?
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let payload_bytes = match body {
            Some(v) => Bytes::from(serde_json::to_vec(&v).map_err(|e| e.to_string())?),
            None => Bytes::new(),
        };
        let mut req_builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(HOST, &self.host_header)
            .header(AUTHORIZATION, format!("Bearer {}", self.bearer_token));
        if !payload_bytes.is_empty() {
            req_builder = req_builder.header(CONTENT_TYPE, "application/json");
        }
        let req = req_builder
            .body(Full::new(payload_bytes))
            .map_err(|e| e.to_string())?;

        let resp = tokio::time::timeout(HTTP_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| "Timed out waiting for Onigiri Local API response".to_string())?
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        let status = resp.status();
        let collected = tokio::time::timeout(
            HTTP_TIMEOUT,
            Limited::new(resp.into_body(), MAX_RESPONSE_BODY_BYTES).collect(),
        )
        .await
        .map_err(|_| "Timed out reading Onigiri Local API response body".to_string())?
        .map_err(|e| format!("Response body exceeds 8 MiB limit or read failed: {e}"))?;
        let bytes = collected.to_bytes();
        drop(_conn_guard);

        let parsed: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
        Ok((status, parsed))
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum BoundedLineRead {
    Eof,
    Line,
    TooLong,
}

/// Reads a single `\n`-terminated line strictly bounded in memory to `max_bytes`.
/// Oversized lines are drained until `\n` (or EOF) without ever growing `out` past `max_bytes`.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLineRead> {
    out.clear();
    let mut overflowed = false;
    let mut read_any = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if !read_any {
                BoundedLineRead::Eof
            } else if overflowed {
                BoundedLineRead::TooLong
            } else {
                BoundedLineRead::Line
            });
        }
        read_any = true;
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !overflowed {
                if out.len().saturating_add(take) > max_bytes {
                    overflowed = true;
                    out.clear();
                } else {
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            reader.consume(take);
            return Ok(if overflowed {
                BoundedLineRead::TooLong
            } else {
                BoundedLineRead::Line
            });
        }

        let len = chunk.len();
        if !overflowed {
            if out.len().saturating_add(len) > max_bytes {
                overflowed = true;
                out.clear();
            } else {
                out.extend_from_slice(chunk);
            }
        }
        reader.consume(len);
    }
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP server loop over `reader` and `writer`.
pub async fn serve_stdio<R, W>(
    target: &LoopbackApiTarget,
    mut reader: R,
    mut writer: W,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line_buf = Vec::new();
    loop {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES).await? {
            BoundedLineRead::Eof => break,
            BoundedLineRead::TooLong => {
                let err_resp = jsonrpc_error(Value::Null, -32600, "JSON-RPC message exceeds 4 MiB");
                write_json_line(&mut writer, &err_resp).await?;
                continue;
            }
            BoundedLineRead::Line => {}
        }
        let Ok(line_str) = std::str::from_utf8(&line_buf) else {
            let err_resp = jsonrpc_error(Value::Null, -32700, "Parse error: invalid UTF-8");
            write_json_line(&mut writer, &err_resp).await?;
            continue;
        };
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err_resp = jsonrpc_error(Value::Null, -32700, "Parse error: invalid JSON");
                write_json_line(&mut writer, &err_resp).await?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_message(target, parsed).await {
            write_json_line(&mut writer, &resp).await?;
        }
    }
    Ok(())
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    val: &Value,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

async fn handle_jsonrpc_message(target: &LoopbackApiTarget, msg: Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no `id`) MUST NOT produce a JSON-RPC response per spec.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(jsonrpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "onigiri-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": mcp_tool_definitions() }))),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool_result = call_mcp_tool(target, tool_name, args).await;
            Some(jsonrpc_ok(id, tool_result))
        }
        _ => Some(jsonrpc_error(
            id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

/// Returns the 12 scoped Zero-Trust MCP tools exposed to Claude Code / Cursor / Codex.
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "onigiri_health",
            "description": "Verify connectivity and inspect this Agent Key's granted scopes and Egress Domain Firewall rules.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "onigiri_list_profiles",
            "description": "List isolated browser profile metadata accessible to this Agent Key (omits raw CDP WebSocket URLs; obtaining CDP requires the explicit cdp:connect scope on launch).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "onigiri_create_profile",
            "description": "Create a new isolated browser profile (requires profiles:manage scope on an unpinned key).",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "engine_kind": { "type": "string", "enum": ["camoufox", "chromium"] },
                    "cdp_enabled": { "type": "boolean" },
                    "target_os": { "type": "string", "enum": ["windows", "macos", "linux"] },
                    "notes": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_launch_profile",
            "description": "Launch a browser profile. Enforces the Rust Egress Domain Firewall whenever domain rules are configured, and blocks private/IMDS/localhost literals on proxied profiles (direct profiles without domain rules preserve localhost/LAN and OS system proxies; proxy-mode DNS resolves remotely on the upstream proxy). Returns cdp_ws_url only if the key holds cdp:connect.",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id"],
                "properties": {
                    "profile_id": { "type": "string", "description": "UUID of the profile to launch" },
                    "force_ignore_warnings": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "onigiri_stop_profile",
            "description": "Stop a running browser profile and tear down its loopback Egress Firewall.",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id"],
                "properties": {
                    "profile_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_list_profile_accounts",
            "description": "List non-secret account metadata (id, service_label, username_or_email, site_origin, has_password, has_totp) for a profile. NEVER returns passwords or TOTP secrets.",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id"],
                "properties": {
                    "profile_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_blind_fill_account",
            "description": "Origin-verified Blind Vault autofill for prompt hygiene and anti-phishing: cross-checks live top-level Chromium tab origin via browser-side CDP and an isolated JS world against account site_origin, validates target HTMLInputElement types, and injects username/password/live RFC 6238 TOTP via CDP Input.insertText without returning secrets in MCP responses. Note: callers holding raw cdp:connect access can still inspect the live DOM.",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id", "account_id"],
                "properties": {
                    "profile_id": { "type": "string" },
                    "account_id": { "type": "string" },
                    "fill_username": { "type": "boolean", "default": true },
                    "fill_password": { "type": "boolean", "default": true },
                    "fill_totp": { "type": "boolean", "default": false },
                    "target_id": { "type": "string" },
                    "username_selector": { "type": "string" },
                    "password_selector": { "type": "string" },
                    "totp_selector": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_export_cookies",
            "description": "Export cookies for an authorized profile (requires cookies:read scope).",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id"],
                "properties": {
                    "profile_id": { "type": "string" },
                    "format": { "type": "string", "enum": ["json", "netscape"], "default": "json" }
                }
            }
        }),
        json!({
            "name": "onigiri_list_proxies",
            "description": "List configured proxy nodes (metadata only, zero proxy passwords).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "onigiri_request_human_takeover",
            "description": "Pause automation and alert the human operator in Onigiri Desktop to resolve a CAPTCHA, MFA prompt, or high-risk checkout confirmation.",
            "inputSchema": {
                "type": "object",
                "required": ["profile_id", "reason"],
                "properties": {
                    "profile_id": { "type": "string" },
                    "reason": { "type": "string" },
                    "note": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_poll_human_takeover",
            "description": "Check whether the human operator has resumed or rejected a pending takeover request.",
            "inputSchema": {
                "type": "object",
                "required": ["takeover_id"],
                "properties": {
                    "takeover_id": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "onigiri_get_audit_logs",
            "description": "Read recent local SQLite Security Audit Log entries scoped to this Agent Key (egress blocks, blind-fill origin checks, scope denials; bounded rotation with no cryptographic hash chain).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "decision": { "type": "string", "enum": ["allow", "deny", "warn"] },
                    "profile_id": { "type": "string" }
                }
            }
        }),
    ]
}

async fn call_mcp_tool(target: &LoopbackApiTarget, name: &str, args: Value) -> Value {
    let api_call = match name {
        "onigiri_health" => target.request(Method::GET, "/v1/health", None).await,
        "onigiri_list_profiles" => target.request(Method::GET, "/v1/profiles", None).await,
        "onigiri_create_profile" => {
            let Some(name) = required_str(&args, "name") else {
                return mcp_tool_error("Missing required argument: name");
            };
            // Forward strictly the schema-declared fields so undeclared fields (`startup_urls`,
            // `custom_overrides`, `proxy_id`, `extension_ids`, `ubo_enabled`) cannot be smuggled.
            let mut body = serde_json::Map::new();
            body.insert("name".to_string(), Value::String(name.to_string()));
            for key in ["engine_kind", "cdp_enabled", "target_os", "notes"] {
                if let Some(val) = args.get(key).filter(|v| !v.is_null()) {
                    body.insert(key.to_string(), val.clone());
                }
            }
            target
                .request(Method::POST, "/v1/profiles", Some(Value::Object(body)))
                .await
        }
        "onigiri_launch_profile" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            let force = args
                .get("force_ignore_warnings")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            target
                .request(
                    Method::POST,
                    &format!("/v1/profiles/{}/launch", pid.hyphenated()),
                    Some(json!({ "force_ignore_warnings": force })),
                )
                .await
        }
        "onigiri_stop_profile" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            target
                .request(
                    Method::POST,
                    &format!("/v1/profiles/{}/stop", pid.hyphenated()),
                    None,
                )
                .await
        }
        "onigiri_list_profile_accounts" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            target
                .request(
                    Method::GET,
                    &format!("/v1/profiles/{}/accounts", pid.hyphenated()),
                    None,
                )
                .await
        }
        "onigiri_blind_fill_account" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            let aid = match required_uuid(&args, "account_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            let body = json!({
                "account_id": aid.hyphenated().to_string(),
                "fill_username": args.get("fill_username").and_then(Value::as_bool).unwrap_or(true),
                "fill_password": args.get("fill_password").and_then(Value::as_bool).unwrap_or(true),
                "fill_totp": args.get("fill_totp").and_then(Value::as_bool).unwrap_or(false),
                "target_id": args.get("target_id").cloned().unwrap_or(Value::Null),
                "username_selector": args.get("username_selector").cloned().unwrap_or(Value::Null),
                "password_selector": args.get("password_selector").cloned().unwrap_or(Value::Null),
                "totp_selector": args.get("totp_selector").cloned().unwrap_or(Value::Null),
            });
            target
                .request(
                    Method::POST,
                    &format!("/v1/profiles/{}/blind-fill", pid.hyphenated()),
                    Some(body),
                )
                .await
        }
        "onigiri_export_cookies" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            let fmt = match args.get("format") {
                None | Some(Value::Null) => "json",
                Some(Value::String(s)) if matches!(s.as_str(), "json" | "netscape") => s.as_str(),
                _ => return mcp_tool_error("Invalid format: must be 'json' or 'netscape'"),
            };
            let qs = form_urlencoded::Serializer::new(String::new())
                .append_pair("format", fmt)
                .finish();
            target
                .request(
                    Method::GET,
                    &format!("/v1/profiles/{}/cookies?{qs}", pid.hyphenated()),
                    None,
                )
                .await
        }
        "onigiri_list_proxies" => target.request(Method::GET, "/v1/proxies", None).await,
        "onigiri_request_human_takeover" => {
            let pid = match required_uuid(&args, "profile_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            let Some(reason) = required_str(&args, "reason") else {
                return mcp_tool_error("Missing required argument: reason");
            };
            target
                .request(
                    Method::POST,
                    &format!("/v1/profiles/{}/takeover", pid.hyphenated()),
                    Some(json!({
                        "reason": reason,
                        "note": args.get("note").cloned().unwrap_or(Value::Null)
                    })),
                )
                .await
        }
        "onigiri_poll_human_takeover" => {
            let tid = match required_uuid(&args, "takeover_id") {
                Ok(u) => u,
                Err(err) => return err,
            };
            target
                .request(
                    Method::GET,
                    &format!("/v1/takeovers/{}", tid.hyphenated()),
                    None,
                )
                .await
        }
        "onigiri_get_audit_logs" => {
            let qs = {
                let mut serializer = form_urlencoded::Serializer::new(String::new());
                if let Some(limit_val) = args.get("limit").filter(|v| !v.is_null()) {
                    let Some(limit) = limit_val.as_u64().filter(|&n| (1..=500).contains(&n)) else {
                        return mcp_tool_error(
                            "Invalid limit: must be an integer between 1 and 500",
                        );
                    };
                    serializer.append_pair("limit", &limit.to_string());
                }
                if let Some(dec_val) = args.get("decision").filter(|v| !v.is_null()) {
                    let Some(dec) = dec_val
                        .as_str()
                        .filter(|s| matches!(*s, "allow" | "deny" | "warn"))
                    else {
                        return mcp_tool_error(
                            "Invalid decision: must be 'allow', 'deny', or 'warn'",
                        );
                    };
                    serializer.append_pair("decision", dec);
                }
                if let Some(pid_val) = args.get("profile_id").filter(|v| !v.is_null()) {
                    let Some(raw) = pid_val.as_str().map(str::trim).filter(|s| !s.is_empty())
                    else {
                        return mcp_tool_error("Invalid UUID for argument: profile_id");
                    };
                    let Ok(pid) = Uuid::parse_str(raw) else {
                        return mcp_tool_error("Invalid UUID for argument: profile_id");
                    };
                    serializer.append_pair("profile_id", &pid.hyphenated().to_string());
                }
                serializer.finish()
            };
            let path = if qs.is_empty() {
                "/v1/audit-logs".to_string()
            } else {
                format!("/v1/audit-logs?{qs}")
            };
            target.request(Method::GET, &path, None).await
        }
        other => return mcp_tool_error(&format!("Unknown MCP tool: {other}")),
    };

    match api_call {
        Ok((status, payload)) => {
            let pretty =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
            json!({
                "content": [{ "type": "text", "text": pretty }],
                "isError": !status.is_success()
            })
        }
        Err(msg) => mcp_tool_error(&msg),
    }
}

fn required_str<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn required_uuid(args: &Value, field: &str) -> Result<Uuid, Value> {
    let Some(raw) = required_str(args, field) else {
        return Err(mcp_tool_error(&format!(
            "Missing required argument: {field}"
        )));
    };
    Uuid::parse_str(raw).map_err(|_| mcp_tool_error(&format!("Invalid UUID for argument: {field}")))
}

fn mcp_tool_error(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
