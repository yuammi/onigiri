//! Zero-Trust Loopback Local REST API Server (`127.0.0.1` only) + AdsPower drop-in migration shim.
//!
//! Security invariants enforced on EVERY request before route dispatch:
//! 1. Bound exclusively to `127.0.0.1:<port>` (NEVER `0.0.0.0` or `::`).
//! 2. Strict `Host` header validation (`127.0.0.1:<port>` or `localhost:<port>`) -> `421` against DNS rebinding.
//! 3. Strict `Origin` header rejection -> `403` (zero CORS headers) against cross-origin browser CSRF.
//! 4. Hard 2 MiB request body limit -> `413 Payload Too Large`.
//! 5. Constant-time SHA-256 Bearer authentication via [`cfm_app::AgentService::authenticate_bearer_token`].
//! 6. Per-key sliding-window RPM rate limit -> `429 Too Many Requests` + `Retry-After`.
//! 7. Per-key scope & pinned `allowed_profile_ids` enforcement -> `403 Forbidden` + SQLite Security Audit Log.
//! 8. Automatic Rust network-layer [`cfm_proxy::EgressPolicy`] + `egress.blocked` audit hook on every agent launch.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cfm_app::{
    AgentService, AppContext, BlindFillAccountRequest, CreateProfileRequest, LaunchOptions,
    RequestHumanTakeoverInput, UpdateProfileRequest,
};
use cfm_domain::models::{
    AgentKeyRecord, AuditActorType, AuditDecision, AuditLogFilter, CookieFormat, CookieImportMode,
    NewSecurityAuditLog, ProfileRuntimeStatus, AGENT_SCOPE_AUDIT_READ, AGENT_SCOPE_AUTOFILL_BLIND,
    AGENT_SCOPE_CDP_CONNECT, AGENT_SCOPE_COOKIES_READ, AGENT_SCOPE_COOKIES_WRITE,
    AGENT_SCOPE_PROFILES_LAUNCH, AGENT_SCOPE_PROFILES_MANAGE, AGENT_SCOPE_PROFILES_READ,
    AGENT_SCOPE_PROXIES_CHECK, AGENT_SCOPE_PROXIES_READ,
};
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_proxy::{EgressBlockedCallback, EgressBlockedEvent};
use chrono::Utc;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::rate_limit::SlidingWindowRateLimiter;

/// Hard cap on inbound local HTTP request bodies (2 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const CONNECTION_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
/// Fixed-capacity global pre-auth safety cap (requests per 60s across loopback).
const PRE_AUTH_GLOBAL_RPM: u32 = 1_200;
/// Cap on unauthenticated missing/invalid token attempts per 60s -> HTTP 429.
const UNAUTH_FAIL_RPM: u32 = 30;
/// Cap on persisted `api.auth_failed` SQLite rows per 60s to prevent log/disk thrashing.
const UNAUTH_AUDIT_RPM: u32 = 10;
/// Cap on persisted `api.rate_limited` SQLite rows per key per 60s so a low-RPM key cannot
/// flood/evict authenticated human and system security audit logs.
const RATE_LIMIT_AUDIT_RPM: u32 = 10;
/// Max character length retained for untrusted paths/targets written into audit logs.
const MAX_AUDIT_TARGET_CHARS: usize = 128;

type RespBody = Full<Bytes>;

struct ServerState {
    ctx: Arc<AppContext>,
    bound_port: u16,
    rate_limiter: SlidingWindowRateLimiter,
    rate_limit_audit_limiter: SlidingWindowRateLimiter,
    pre_auth_limiter: SlidingWindowRateLimiter,
    unauth_fail_limiter: SlidingWindowRateLimiter,
    unauth_audit_limiter: SlidingWindowRateLimiter,
}

/// Running loopback HTTP/1.1 Local API Server bound strictly to `127.0.0.1:<port>`.
pub struct LocalApiServer {
    ctx: Arc<AppContext>,
    bound_port: u16,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl LocalApiServer {
    /// Binds `127.0.0.1:<port>` (`port = 0` picks an ephemeral port in tests) and starts serving.
    pub async fn start(ctx: Arc<AppContext>, port: u16) -> AppResult<Self> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            AppError::new(ErrorCode::NetworkError)
                .with_param("reason", "local_api_bind_failed")
                .with_param("port", port.to_string())
                .with_param("detail", e.kind().to_string())
        })?;
        let bound_port = listener
            .local_addr()
            .map_err(|_| {
                AppError::new(ErrorCode::NetworkError).with_param("reason", "local_api_addr_failed")
            })?
            .port();

        ctx.set_local_api_bound_port(bound_port);
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let state = Arc::new(ServerState {
            ctx: Arc::clone(&ctx),
            bound_port,
            rate_limiter: SlidingWindowRateLimiter::new(),
            rate_limit_audit_limiter: SlidingWindowRateLimiter::new(),
            pre_auth_limiter: SlidingWindowRateLimiter::new(),
            unauth_fail_limiter: SlidingWindowRateLimiter::new(),
            unauth_audit_limiter: SlidingWindowRateLimiter::new(),
        });
        let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    accept_res = listener.accept() => {
                        let (stream, peer) = match accept_res {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            tracing::warn!(
                                target: "cfm_api::server",
                                max_connections = MAX_CONCURRENT_CONNECTIONS,
                                "local_api_connection_limit_reached"
                            );
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_cancel = loop_cancel.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let s = Arc::clone(&conn_state);
                                async move { Ok::<_, Infallible>(handle_request(s, req).await) }
                            });
                            let conn = http1::Builder::new()
                                .timer(hyper_util::rt::TokioTimer::new())
                                .header_read_timeout(CONNECTION_HEADER_TIMEOUT)
                                .keep_alive(true)
                                .serve_connection(io, svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = conn_cancel.cancelled() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(1), &mut conn).await;
                                }
                                _ = &mut conn => {}
                            }
                        });
                    }
                }
            }
        });

        tracing::info!(
            target: "cfm_api::server",
            bound_port,
            "zero_trust_local_api_started"
        );

        Ok(Self {
            ctx,
            bound_port,
            cancel,
            task: Some(task),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.bound_port
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.bound_port)
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        if self.ctx.local_api_bound_port() == Some(self.bound_port) {
            self.ctx.set_local_api_bound_port(0);
        }
    }
}

impl Drop for LocalApiServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if self.ctx.local_api_bound_port() == Some(self.bound_port) {
            self.ctx.set_local_api_bound_port(0);
        }
    }
}

/// Thread-safe lifecycle controller for Tauri desktop `setup()` / `set_local_api_config` / exit.
#[derive(Default)]
pub struct LocalApiManager {
    inner: AsyncMutex<Option<LocalApiServer>>,
}

impl LocalApiManager {
    pub fn new() -> Self {
        Self {
            inner: AsyncMutex::new(None),
        }
    }

    /// Starts, stops, or rebinds the loopback API server to match `(enabled, port)`.
    pub async fn sync(&self, ctx: &Arc<AppContext>, enabled: bool, port: u16) -> AppResult<()> {
        let mut guard = self.inner.lock().await;
        if !enabled {
            if let Some(srv) = guard.take() {
                srv.shutdown().await;
            }
            return Ok(());
        }
        if let Some(existing) = guard.as_ref() {
            if existing.local_port() == port {
                return Ok(());
            }
        }
        // Keep serving on the current port until the replacement has successfully bound.
        // Install it before awaiting old shutdown so cancellation cannot strand the manager.
        let started = LocalApiServer::start(Arc::clone(ctx), port).await?;
        if let Some(old) = guard.replace(started) {
            old.shutdown().await;
        }
        Ok(())
    }

    pub async fn stop(&self) {
        let mut guard = self.inner.lock().await;
        if let Some(srv) = guard.take() {
            srv.shutdown().await;
        }
    }
}

// ============================================================================
// Security Middleware & Request Dispatcher
// ============================================================================

async fn handle_request(state: Arc<ServerState>, req: Request<Incoming>) -> Response<RespBody> {
    // 1. Anti-DNS-Rebinding: Host header MUST match loopback bind address
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_allowed_loopback_host(h, state.bound_port));
    if !host_ok {
        return json_error(
            StatusCode::MISDIRECTED_REQUEST,
            "invalid_host",
            "Host header must match loopback bind address",
        );
    }

    // 2. Anti-CSRF: Reject ANY cross-origin browser request (zero CORS headers emitted)
    if req.headers().contains_key(ORIGIN) {
        return json_error(
            StatusCode::FORBIDDEN,
            "origin_forbidden",
            "Browser Origin headers are forbidden on Onigiri's local API",
        );
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let safe_path = sanitize_audit_target(&path);
    let query = parse_query_params(req.uri().query());

    // 2.5. Fixed-capacity pre-auth global rate limit
    if let Err(retry_after) = state
        .pre_auth_limiter
        .check_and_record(Uuid::nil(), PRE_AUTH_GLOBAL_RPM)
    {
        return json_response_with_header(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": {
                    "code": "rate_limited",
                    "message": "Local API global request limit exceeded",
                    "retry_after_seconds": retry_after
                }
            }),
            RETRY_AFTER,
            &retry_after.to_string(),
        );
    }

    // 3. Constant-time SHA-256 Bearer authentication (accepts Authorization: Bearer or X-Api-Key)
    let raw_token = extract_bearer_token(req.headers());
    let Some(token) = raw_token else {
        if let Err(retry_after) = state
            .unauth_fail_limiter
            .check_and_record(Uuid::nil(), UNAUTH_FAIL_RPM)
        {
            return json_response_with_header(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": {
                        "code": "auth_rate_limited",
                        "message": "Too many unauthenticated requests",
                        "retry_after_seconds": retry_after
                    }
                }),
                RETRY_AFTER,
                &retry_after.to_string(),
            );
        }
        return json_error(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "Authorization: Bearer <agent_key> header is required",
        );
    };

    let auth_ctx = Arc::clone(&state.ctx);
    let auth_token = token;
    let auth_res = tokio::task::spawn_blocking(move || {
        auth_ctx
            .agent_service()
            .authenticate_bearer_token(&auth_token)
    })
    .await
    .map_err(|_| AppError::new(ErrorCode::InternalError).with_param("detail", "auth_task_failed"))
    .and_then(|r| r);

    let authed_key = match auth_res {
        Ok(Some(key)) => key,
        Ok(None) => {
            if let Err(retry_after) = state
                .unauth_fail_limiter
                .check_and_record(Uuid::nil(), UNAUTH_FAIL_RPM)
            {
                return json_response_with_header(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "error": {
                            "code": "auth_rate_limited",
                            "message": "Too many failed authentication attempts",
                            "retry_after_seconds": retry_after
                        }
                    }),
                    RETRY_AFTER,
                    &retry_after.to_string(),
                );
            }
            if state
                .unauth_audit_limiter
                .check_and_record(Uuid::nil(), UNAUTH_AUDIT_RPM)
                .is_ok()
            {
                state
                    .ctx
                    .agent_service()
                    .record_audit_log_async(NewSecurityAuditLog {
                        created_at: Utc::now().timestamp_millis(),
                        actor_type: AuditActorType::Agent,
                        agent_key_id: None,
                        agent_name: None,
                        profile_id: None,
                        action: "api.auth_failed".to_string(),
                        decision: AuditDecision::Deny,
                        target: Some(safe_path.clone()),
                        reason: Some("invalid_or_revoked_token".to_string()),
                    })
                    .await;
            }
            return json_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Invalid, expired, or revoked Agent API key",
            );
        }
        Err(err) => return app_error_response(&err),
    };

    // 4. Per-key sliding-window rate limit (throttle `api.rate_limited` audit persistence per key
    //    so a low-RPM key flooding requests cannot thrash SQLite fsync or evict audit history).
    if let Err(retry_after) = state
        .rate_limiter
        .check_and_record(authed_key.id, authed_key.rate_limit_rpm)
    {
        if state
            .rate_limit_audit_limiter
            .check_and_record(authed_key.id, RATE_LIMIT_AUDIT_RPM)
            .is_ok()
        {
            state
                .ctx
                .agent_service()
                .record_audit_log_async(NewSecurityAuditLog {
                    created_at: Utc::now().timestamp_millis(),
                    actor_type: AuditActorType::Agent,
                    agent_key_id: Some(authed_key.id),
                    agent_name: Some(authed_key.name.clone()),
                    profile_id: None,
                    action: "api.rate_limited".to_string(),
                    decision: AuditDecision::Deny,
                    target: Some(safe_path.clone()),
                    reason: Some(format!("rpm={}", authed_key.rate_limit_rpm)),
                })
                .await;
        }
        return json_response_with_header(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": {
                    "code": "rate_limited",
                    "message": "Agent key rate limit exceeded",
                    "retry_after_seconds": retry_after
                }
            }),
            RETRY_AFTER,
            &retry_after.to_string(),
        );
    }

    // 5. Read bounded request body (2 MiB cap + 15s read timeout)
    let body_bytes = match tokio::time::timeout(
        REQUEST_BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(err)) => {
            if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                return json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Request body exceeds 2 MiB limit",
                );
            }
            return json_error(
                StatusCode::BAD_REQUEST,
                "body_read_error",
                "Failed to read request body",
            );
        }
        Err(_) => {
            return json_error(
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "Timed out reading request body",
            );
        }
    };

    dispatch_route(&state.ctx, &authed_key, method, &path, &query, &body_bytes).await
}

async fn dispatch_route(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    method: Method,
    path: &str,
    query: &HashMap<String, String>,
    body: &Bytes,
) -> Response<RespBody> {
    // --- AdsPower Drop-In Migration Shim (strictly under Zero-Trust key + Egress Firewall) ---
    if path.starts_with("/api/v1/") {
        return dispatch_adspower_shim(ctx, key, method, path, query).await;
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        // GET /v1/health
        (Method::GET, ["v1", "health"]) => json_ok(json!({
            "ok": true,
            "app": ctx.brand().app_name,
            "agent_key_id": key.id,
            "agent_name": key.name,
            "scopes": key.scopes,
            "allowed_domains": key.allowed_domains,
            "pinned_profile_count": key.allowed_profile_ids.len(),
        })),

        // GET /v1/profiles (strips raw cdp_ws_url / cdp_port from read-only listing)
        (Method::GET, ["v1", "profiles"]) => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_PROFILES_READ, path).await {
                return resp;
            }
            let ctx_c = Arc::clone(ctx);
            let res =
                tokio::task::spawn_blocking(move || ctx_c.profile_service().list_profiles(None))
                    .await
                    .map_err(|_| {
                        AppError::new(ErrorCode::InternalError)
                            .with_param("detail", "list_profiles_task_failed")
                    })
                    .and_then(|r| r);
            match res {
                Ok(items) => {
                    let filtered: Vec<_> = items
                        .into_iter()
                        .filter(|item| key.allows_profile(item.profile.id))
                        .map(|mut item| {
                            item.cdp_port = None;
                            item.cdp_ws_url = None;
                            item
                        })
                        .collect();
                    json_ok(json!({ "profiles": filtered }))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles
        (Method::POST, ["v1", "profiles"]) => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_PROFILES_MANAGE, path).await {
                return resp;
            }
            if !key.allowed_profile_ids.is_empty() {
                audit_deny(
                    ctx,
                    key,
                    None,
                    "api.profile_denied",
                    path,
                    "pinned_key_cannot_create_profiles",
                )
                .await;
                return json_error(
                    StatusCode::FORBIDDEN,
                    "profile_scope_denied",
                    "Keys pinned to specific profiles cannot create new profiles",
                );
            }
            let mut req_dto: CreateProfileRequest = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if req_dto.engine_kind == Some(cfm_domain::models::EngineKind::Chromium)
                && req_dto.cdp_enabled.is_none()
            {
                req_dto.cdp_enabled = Some(true);
            }
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().create_profile(req_dto)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "create_profile_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(mut detail) => {
                    detail.cdp_port = None;
                    detail.cdp_ws_url = None;
                    audit_allow(
                        ctx,
                        key,
                        Some(detail.profile.id),
                        "profile.created",
                        &detail.profile.name,
                        None,
                    )
                    .await;
                    json_response(StatusCode::CREATED, json!(detail))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/profiles/{id} (strips raw cdp_ws_url / cdp_port; use GET /cdp with cdp:connect)
        (Method::GET, ["v1", "profiles", id_str]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_READ, pid).await
            {
                return resp;
            }
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().get_profile_detail(pid)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "get_profile_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(mut detail) => {
                    detail.cdp_port = None;
                    detail.cdp_ws_url = None;
                    json_ok(json!(detail))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/profiles/{id}/cdp (requires explicit high-privilege `cdp:connect` scope AND
        // strictly refuses manually-launched or other-agent-key browser sessions)
        (Method::GET, ["v1", "profiles", id_str, "cdp"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_CDP_CONNECT, pid).await
            {
                return resp;
            }
            if !ctx
                .agent_service()
                .is_profile_agent_launched_by(pid, key.id)
            {
                audit_deny(
                    ctx,
                    key,
                    Some(pid),
                    "api.cdp_denied",
                    &pid.to_string(),
                    "session_not_launched_by_agent_key",
                )
                .await;
                return json_error(
                    StatusCode::FORBIDDEN,
                    "cdp_session_denied",
                    "CDP endpoint is only accessible for running profiles launched by this agent key",
                );
            }
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().get_profile_detail(pid)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "get_profile_cdp_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(detail) if detail.runtime_status == ProfileRuntimeStatus::Running => {
                    // Re-verify per-key ownership after reading live detail to close any
                    // stop + manual-relaunch race window.
                    if !ctx
                        .agent_service()
                        .is_profile_agent_launched_by(pid, key.id)
                    {
                        audit_deny(
                            ctx,
                            key,
                            Some(pid),
                            "api.cdp_denied",
                            &pid.to_string(),
                            "session_not_launched_by_agent_key",
                        )
                        .await;
                        return json_error(
                            StatusCode::FORBIDDEN,
                            "cdp_session_denied",
                            "CDP endpoint is only accessible for running profiles launched by this agent key",
                        );
                    }
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "cdp.endpoint_read",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!({
                        "profile_id": pid,
                        "cdp_port": detail.cdp_port,
                        "cdp_ws_url": detail.cdp_ws_url,
                    }))
                }
                Ok(_) => json_error(
                    StatusCode::CONFLICT,
                    "profile_not_running",
                    "Profile is not currently running",
                ),
                Err(err) => app_error_response(&err),
            }
        }

        // PATCH /v1/profiles/{id}
        (Method::PATCH, ["v1", "profiles", id_str]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_MANAGE, pid).await
            {
                return resp;
            }
            let req_dto: UpdateProfileRequest = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().update_profile(pid, req_dto)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "update_profile_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(mut detail) => {
                    detail.cdp_port = None;
                    detail.cdp_ws_url = None;
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "profile.updated",
                        &detail.profile.name,
                        None,
                    )
                    .await;
                    json_ok(json!(detail))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // DELETE /v1/profiles/{id}
        (Method::DELETE, ["v1", "profiles", id_str]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_MANAGE, pid).await
            {
                return resp;
            }
            match ctx.profile_service().move_profile_to_trash(pid).await {
                Ok(()) => {
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "profile.trashed",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!({ "trashed": true, "profile_id": pid }))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles/{id}/launch
        (Method::POST, ["v1", "profiles", id_str, "launch"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_LAUNCH, pid).await
            {
                return resp;
            }
            let launch_opts: Option<LaunchOptions> = if body.is_empty() {
                None
            } else {
                match parse_json_body(body) {
                    Ok(v) => Some(v),
                    Err(resp) => return resp,
                }
            };
            let expose_cdp = key.has_scope(AGENT_SCOPE_CDP_CONNECT);
            match launch_profile_for_agent(ctx, key, pid, launch_opts).await {
                Ok(res) => json_ok(json!({
                    "profile_id": res.instance.profile_id,
                    "pid": res.instance.pid,
                    "engine_kind": res.engine_kind,
                    "bridge_port": res.instance.bridge_port,
                    "cdp_port": if expose_cdp { res.cdp_port } else { None },
                    "cdp_ws_url": if expose_cdp { res.cdp_ws_url } else { None },
                    "egress_firewall_active": res.instance.bridge_port.is_some(),
                    "allowed_domains": key.allowed_domains,
                    "clamping_warnings": res.clamping_warnings,
                    "extension_warnings": res.extension_warnings,
                })),
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles/{id}/stop
        (Method::POST, ["v1", "profiles", id_str, "stop"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_LAUNCH, pid).await
            {
                return resp;
            }
            match ctx.profile_service().stop_profile(pid).await {
                Ok(()) => {
                    ctx.agent_service().clear_profile_agent_launched(pid);
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "profile.stopped",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!({ "stopped": true, "profile_id": pid }))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/profiles/{id}/accounts (METADATA ONLY — ZERO SECRETS!)
        (Method::GET, ["v1", "profiles", id_str, "accounts"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_READ, pid).await
            {
                return resp;
            }
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().list_profile_accounts(pid)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "list_accounts_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(accounts) => json_ok(json!({ "accounts": accounts })),
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles/{id}/blind-fill
        (Method::POST, ["v1", "profiles", id_str, "blind-fill"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_AUTOFILL_BLIND, pid).await
            {
                return resp;
            }
            let req_dto: BlindFillAccountRequest = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match ctx
                .profile_service()
                .blind_fill_profile_account(pid, req_dto, Some(key))
                .await
            {
                Ok(res) => json_ok(json!(res)),
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/profiles/{id}/cookies
        (Method::GET, ["v1", "profiles", id_str, "cookies"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_COOKIES_READ, pid).await
            {
                return resp;
            }
            let fmt = match query.get("format").map(String::as_str) {
                None | Some("json") => CookieFormat::Json,
                Some("netscape") => CookieFormat::Netscape,
                Some(_) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_format",
                        "format must be 'json' or 'netscape'",
                    );
                }
            };
            match ctx.profile_service().export_profile_cookies(pid, fmt).await {
                Ok(content) => {
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "cookies.exported",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!({ "format": fmt, "content": content }))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles/{id}/cookies
        (Method::POST, ["v1", "profiles", id_str, "cookies"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_COOKIES_WRITE, pid).await
            {
                return resp;
            }
            #[derive(Deserialize)]
            struct ImportCookiesBody {
                #[serde(default = "default_cookie_format")]
                format: CookieFormat,
                #[serde(default = "default_cookie_mode")]
                mode: CookieImportMode,
                content: String,
            }
            let parsed: ImportCookiesBody = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match ctx
                .profile_service()
                .import_profile_cookies(pid, parsed.format, parsed.mode, parsed.content)
                .await
            {
                Ok(stats) => {
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "cookies.imported",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!(stats))
                }
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/profiles/{id}/takeover
        (Method::POST, ["v1", "profiles", id_str, "takeover"]) => {
            let pid = match parse_uuid_param(id_str, "profile_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_LAUNCH, pid).await
            {
                return resp;
            }
            #[derive(Deserialize)]
            struct TakeoverBody {
                reason: String,
                #[serde(default)]
                note: Option<String>,
            }
            let parsed: TakeoverBody = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let ctx_c = Arc::clone(ctx);
            let key_c = key.clone();
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.agent_service().request_human_takeover(
                    RequestHumanTakeoverInput {
                        profile_id: pid,
                        reason: parsed.reason,
                        note: parsed.note,
                    },
                    Some(&key_c),
                )
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError).with_param("detail", "takeover_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(req) => json_response(StatusCode::CREATED, json!(req)),
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/takeovers/{id}
        (Method::GET, ["v1", "takeovers", id_str]) => {
            let tid = match parse_uuid_param(id_str, "takeover_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let Some(req) = ctx.agent_service().get_human_takeover(tid) else {
                return json_error(
                    StatusCode::NOT_FOUND,
                    "takeover_not_found",
                    "Takeover request not found",
                );
            };
            let owns = req.agent_key_id == Some(key.id);
            if !owns
                && (!key.has_scope(AGENT_SCOPE_PROFILES_READ)
                    || !key.allows_profile(req.profile_id))
            {
                audit_deny(
                    ctx,
                    key,
                    Some(req.profile_id),
                    "api.scope_denied",
                    path,
                    "takeover_not_owned",
                )
                .await;
                return json_error(
                    StatusCode::FORBIDDEN,
                    "scope_denied",
                    "Not authorized to view this takeover request",
                );
            }
            json_ok(json!(req))
        }

        // GET /v1/proxies
        (Method::GET, ["v1", "proxies"]) => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_PROXIES_READ, path).await {
                return resp;
            }
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || ctx_c.proxy_service().list_proxies())
                .await
                .map_err(|_| {
                    AppError::new(ErrorCode::InternalError)
                        .with_param("detail", "list_proxies_task_failed")
                })
                .and_then(|r| r);
            match res {
                Ok(proxies) => json_ok(json!({ "proxies": proxies })),
                Err(err) => app_error_response(&err),
            }
        }

        // POST /v1/proxies/{id}/check
        (Method::POST, ["v1", "proxies", id_str, "check"]) => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_PROXIES_CHECK, path).await {
                return resp;
            }
            let proxy_id = match parse_uuid_param(id_str, "proxy_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match ctx.proxy_service().check_proxy(proxy_id).await {
                Ok(report) => json_ok(json!(report)),
                Err(err) => app_error_response(&err),
            }
        }

        // GET /v1/audit-logs (strictly scoped to caller's key.id + pinned allowed_profile_ids)
        (Method::GET, ["v1", "audit-logs"]) => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_AUDIT_READ, path).await {
                return resp;
            }
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<u32>().ok())
                .map(|n| n.clamp(1, 500));
            let decision = match query.get("decision").map(String::as_str) {
                None | Some("") => None,
                Some("allow") => Some(AuditDecision::Allow),
                Some("deny") => Some(AuditDecision::Deny),
                Some("warn") => Some(AuditDecision::Warn),
                Some(_) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_decision",
                        "decision must be allow, deny, or warn",
                    );
                }
            };
            let profile_id = match query.get("profile_id") {
                Some(raw) if !raw.is_empty() => match parse_uuid_param(raw, "profile_id") {
                    Ok(v) => Some(v),
                    Err(resp) => return resp,
                },
                _ => None,
            };
            if let Some(pid) = profile_id {
                if !key.allows_profile(pid) {
                    audit_deny(
                        ctx,
                        key,
                        Some(pid),
                        "api.profile_denied",
                        path,
                        "profile_not_pinned",
                    )
                    .await;
                    return json_error(
                        StatusCode::FORBIDDEN,
                        "profile_scope_denied",
                        "Agent key is not authorized to view audit logs for this profile",
                    );
                }
            }
            let filter = AuditLogFilter {
                profile_id,
                agent_key_id: Some(key.id),
                decision,
                limit,
            };
            let allowed_profiles = key.allowed_profile_ids.clone();
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c
                    .agent_service()
                    .list_security_audit_logs_for_agent(filter, &allowed_profiles)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "list_audit_logs_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(logs) => json_ok(json!({ "logs": logs })),
                Err(err) => app_error_response(&err),
            }
        }

        _ => json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Unknown endpoint or HTTP method",
        ),
    }
}

// ============================================================================
// AdsPower Drop-In Migration Shim (`/api/v1/browser/*` + `/api/v1/user/list`)
// ============================================================================

async fn dispatch_adspower_shim(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    method: Method,
    path: &str,
    query: &HashMap<String, String>,
) -> Response<RespBody> {
    if method != Method::GET {
        return json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "AdsPower compatibility endpoints accept GET requests",
        );
    }

    match path {
        "/api/v1/user/list" => {
            if let Some(resp) = require_scope(ctx, key, AGENT_SCOPE_PROFILES_READ, path).await {
                return resp;
            }
            let ctx_c = Arc::clone(ctx);
            let res =
                tokio::task::spawn_blocking(move || ctx_c.profile_service().list_profiles(None))
                    .await
                    .map_err(|_| {
                        AppError::new(ErrorCode::InternalError)
                            .with_param("detail", "list_profiles_task_failed")
                    })
                    .and_then(|r| r);
            match res {
                Ok(items) => {
                    let list: Vec<Value> = items
                        .into_iter()
                        .filter(|item| key.allows_profile(item.profile.id))
                        .map(|item| {
                            json!({
                                "user_id": item.profile.id,
                                "name": item.profile.name,
                                "engine_kind": item.profile.engine_kind,
                                "cdp_enabled": item.profile.cdp_enabled,
                                "runtime_status": item.runtime_status,
                            })
                        })
                        .collect();
                    json_ok(json!({
                        "code": 0,
                        "msg": "success",
                        "data": { "list": list }
                    }))
                }
                Err(err) => adspower_error_response(&err),
            }
        }
        "/api/v1/browser/start" => {
            let Some(raw_id) = query.get("user_id") else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "missing_user_id",
                    "Query parameter user_id (profile UUID) is required",
                );
            };
            let pid = match parse_uuid_param(raw_id, "user_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_LAUNCH, pid).await
            {
                return resp;
            }
            let expose_cdp = key.has_scope(AGENT_SCOPE_CDP_CONNECT);
            match launch_profile_for_agent(ctx, key, pid, None).await {
                Ok(res) => json_ok(json!({
                    "code": 0,
                    "msg": "success",
                    "data": {
                        "profile_id": res.instance.profile_id,
                        "ws": {
                            "puppeteer": if expose_cdp { res.cdp_ws_url } else { None },
                        },
                        "debug_port": if expose_cdp { res.cdp_port } else { None },
                        "egress_firewall_active": res.instance.bridge_port.is_some(),
                    }
                })),
                Err(err) => adspower_error_response(&err),
            }
        }
        "/api/v1/browser/stop" => {
            let Some(raw_id) = query.get("user_id") else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "missing_user_id",
                    "Query parameter user_id (profile UUID) is required",
                );
            };
            let pid = match parse_uuid_param(raw_id, "user_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_LAUNCH, pid).await
            {
                return resp;
            }
            match ctx.profile_service().stop_profile(pid).await {
                Ok(()) => {
                    ctx.agent_service().clear_profile_agent_launched(pid);
                    audit_allow(
                        ctx,
                        key,
                        Some(pid),
                        "profile.stopped",
                        &pid.to_string(),
                        None,
                    )
                    .await;
                    json_ok(json!({
                        "code": 0,
                        "msg": "success",
                        "data": {}
                    }))
                }
                Err(err) => adspower_error_response(&err),
            }
        }
        "/api/v1/browser/active" => {
            let Some(raw_id) = query.get("user_id") else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "missing_user_id",
                    "Query parameter user_id (profile UUID) is required",
                );
            };
            let pid = match parse_uuid_param(raw_id, "user_id") {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Some(resp) =
                require_scope_and_profile(ctx, key, AGENT_SCOPE_PROFILES_READ, pid).await
            {
                return resp;
            }
            let owned_before = key.has_scope(AGENT_SCOPE_CDP_CONNECT)
                && ctx
                    .agent_service()
                    .is_profile_agent_launched_by(pid, key.id);
            let ctx_c = Arc::clone(ctx);
            let res = tokio::task::spawn_blocking(move || {
                ctx_c.profile_service().get_profile_detail(pid)
            })
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "get_profile_task_failed")
            })
            .and_then(|r| r);
            match res {
                Ok(detail) => {
                    let is_active = detail.runtime_status == ProfileRuntimeStatus::Running;
                    let expose_cdp = is_active
                        && owned_before
                        && ctx
                            .agent_service()
                            .is_profile_agent_launched_by(pid, key.id);
                    json_ok(json!({
                        "code": 0,
                        "msg": "success",
                        "data": {
                            "status": if is_active { "Active" } else { "Inactive" },
                            "ws": {
                                "puppeteer": if expose_cdp { detail.cdp_ws_url } else { None },
                            },
                            "debug_port": if expose_cdp { detail.cdp_port } else { None },
                        }
                    }))
                }
                Err(err) => adspower_error_response(&err),
            }
        }
        _ => json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Unknown AdsPower compatibility endpoint",
        ),
    }
}

// ============================================================================
// Agent Launch Orchestration (Automatic Egress Firewall + Audit Hook)
// ============================================================================

async fn launch_profile_for_agent(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    profile_id: Uuid,
    opts: Option<LaunchOptions>,
) -> AppResult<cfm_app::LaunchProfileResponse> {
    let policy = AgentService::egress_policy_for_agent_key(key)?;
    let audit_ctx = Arc::clone(ctx);
    let key_id = key.id;
    let key_name = key.name.clone();
    let on_egress_blocked: EgressBlockedCallback = Arc::new(move |ev: EgressBlockedEvent| {
        audit_ctx
            .agent_service()
            .enqueue_audit_log(NewSecurityAuditLog {
                created_at: Utc::now().timestamp_millis(),
                actor_type: AuditActorType::Agent,
                agent_key_id: Some(key_id),
                agent_name: Some(key_name.clone()),
                profile_id: Some(profile_id),
                action: "egress.blocked".to_string(),
                decision: AuditDecision::Deny,
                target: Some(sanitize_audit_target(&format!("{}:{}", ev.host, ev.port))),
                reason: Some(format!("proto={},reason={}", ev.protocol, ev.reason)),
            });
    });

    let res = ctx
        .profile_service()
        .launch_profile_with_egress(
            profile_id,
            opts,
            None,
            Some(policy),
            Some(on_egress_blocked),
        )
        .await?;

    // Guard against instant post-spawn exit before marking ownership so a crashed launch can
    // never leave a stale ownership entry that later attaches to a manual human session.
    if ctx.supervisor().is_profile_active(profile_id).await
        || ctx.runtime_status_of(profile_id) == ProfileRuntimeStatus::Running
    {
        ctx.agent_service()
            .mark_profile_agent_launched_by(profile_id, key.id);
    }
    audit_allow(
        ctx,
        key,
        Some(profile_id),
        "profile.launched",
        &profile_id.to_string(),
        Some(format!(
            "engine={},domains={}",
            res.engine_kind.as_str(),
            key.allowed_domains.len()
        )),
    )
    .await;
    Ok(res)
}

// ============================================================================
// Helpers
// ============================================================================

fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}") || lower == format!("localhost:{port}")
}

fn extract_bearer_token(headers: &http::HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(api_key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let tok = api_key.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn sanitize_audit_target(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_AUDIT_TARGET_CHARS)
        .collect()
}

async fn require_scope(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    scope: &str,
    target: &str,
) -> Option<Response<RespBody>> {
    if key.has_scope(scope) {
        return None;
    }
    audit_deny(
        ctx,
        key,
        None,
        "api.scope_denied",
        target,
        &format!("missing_scope:{scope}"),
    )
    .await;
    Some(json_error(
        StatusCode::FORBIDDEN,
        "scope_denied",
        &format!("Agent key is missing required scope '{scope}'"),
    ))
}

async fn require_scope_and_profile(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    scope: &str,
    profile_id: Uuid,
) -> Option<Response<RespBody>> {
    if !key.has_scope(scope) {
        audit_deny(
            ctx,
            key,
            Some(profile_id),
            "api.scope_denied",
            &profile_id.to_string(),
            &format!("missing_scope:{scope}"),
        )
        .await;
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "scope_denied",
            &format!("Agent key is missing required scope '{scope}'"),
        ));
    }
    if !key.allows_profile(profile_id) {
        audit_deny(
            ctx,
            key,
            Some(profile_id),
            "api.profile_denied",
            &profile_id.to_string(),
            "profile_not_pinned",
        )
        .await;
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "profile_scope_denied",
            "Agent key is not authorized for this profile",
        ));
    }
    None
}

async fn audit_allow(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    profile_id: Option<Uuid>,
    action: &str,
    target: &str,
    reason: Option<String>,
) {
    ctx.agent_service()
        .record_audit_log_async(NewSecurityAuditLog {
            created_at: Utc::now().timestamp_millis(),
            actor_type: AuditActorType::Agent,
            agent_key_id: Some(key.id),
            agent_name: Some(key.name.clone()),
            profile_id,
            action: action.to_string(),
            decision: AuditDecision::Allow,
            target: Some(sanitize_audit_target(target)),
            reason,
        })
        .await;
}

async fn audit_deny(
    ctx: &Arc<AppContext>,
    key: &AgentKeyRecord,
    profile_id: Option<Uuid>,
    action: &str,
    target: &str,
    reason: &str,
) {
    ctx.agent_service()
        .record_audit_log_async(NewSecurityAuditLog {
            created_at: Utc::now().timestamp_millis(),
            actor_type: AuditActorType::Agent,
            agent_key_id: Some(key.id),
            agent_name: Some(key.name.clone()),
            profile_id,
            action: action.to_string(),
            decision: AuditDecision::Deny,
            target: Some(sanitize_audit_target(target)),
            reason: Some(reason.to_string()),
        })
        .await;
}

fn parse_query_params(raw: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = raw else {
        return map;
    };
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }
    map
}

fn parse_uuid_param(raw: &str, field: &str) -> Result<Uuid, Response<RespBody>> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "invalid_uuid",
            &format!("Invalid UUID for '{field}'"),
        )
    })
}

fn parse_json_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Response<RespBody>> {
    serde_json::from_slice(body).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body must be valid JSON matching endpoint schema",
        )
    })
}

fn default_cookie_format() -> CookieFormat {
    CookieFormat::Json
}

fn default_cookie_mode() -> CookieImportMode {
    CookieImportMode::Merge
}

fn app_error_status(err: &AppError) -> StatusCode {
    if err.code == ErrorCode::ValidationFailed
        && err.params.get("reason").map(String::as_str) == Some("pending_queue_full")
    {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    match err.code {
        ErrorCode::ValidationFailed
        | ErrorCode::InvalidProxyFormat
        | ErrorCode::InvalidTotpSecret
        | ErrorCode::InvalidCookieFormat
        | ErrorCode::ArchiveInvalidFormat
        | ErrorCode::InvalidAddonManifest
        | ErrorCode::InvalidKernelArchive
        | ErrorCode::InvalidMasterPassword
        | ErrorCode::WeakMasterPassword => StatusCode::BAD_REQUEST,
        ErrorCode::ProfileNotFound
        | ErrorCode::ProxyNotFound
        | ErrorCode::AccountNotFound
        | ErrorCode::GroupNotFound
        | ErrorCode::TagNotFound
        | ErrorCode::KernelNotFound
        | ErrorCode::ExtensionNotFound => StatusCode::NOT_FOUND,
        ErrorCode::ProfileAlreadyRunning
        | ErrorCode::ProfileNotRunning
        | ErrorCode::ProfileInTrash
        | ErrorCode::ProfileMustBeIdleForCookies
        | ErrorCode::DuplicateName
        | ErrorCode::KernelInUse => StatusCode::CONFLICT,
        ErrorCode::VaultLocked => StatusCode::LOCKED,
        ErrorCode::CapabilityNotAvailable => StatusCode::FORBIDDEN,
        ErrorCode::ProxyUnreachable | ErrorCode::ProxyAuthFailed | ErrorCode::NetworkError => {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn app_error_response(err: &AppError) -> Response<RespBody> {
    json_response(
        app_error_status(err),
        json!({
            "error": {
                "code": err.code.as_str(),
                "params": err.params,
            }
        }),
    )
}

fn adspower_error_response(err: &AppError) -> Response<RespBody> {
    json_response(
        app_error_status(err),
        json!({
            "code": -1,
            "msg": err.code.as_str(),
            "params": err.params,
        }),
    )
}

fn json_ok(val: Value) -> Response<RespBody> {
    json_response(StatusCode::OK, val)
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<RespBody> {
    json_response(
        status,
        json!({
            "error": {
                "code": code,
                "message": message
            }
        }),
    )
}

fn json_response(status: StatusCode, val: Value) -> Response<RespBody> {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(Bytes::from(bytes)))
        .expect("valid HTTP response")
}

fn json_response_with_header(
    status: StatusCode,
    val: Value,
    header_name: http::HeaderName,
    header_val: &str,
) -> Response<RespBody> {
    let bytes = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header(header_name, header_val)
        .body(Full::new(Bytes::from(bytes)))
        .expect("valid HTTP response")
}
