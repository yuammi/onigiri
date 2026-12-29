//! Zero-Trust Loopback Local REST API (`LocalApiServer`), AdsPower migration shim,
//! and native Rust stdio MCP server (`onigiri-mcp`) for Onigiri.

pub mod mcp;
pub mod rate_limit;
pub mod server;

pub use mcp::{mcp_tool_definitions, serve_stdio, LoopbackApiTarget};
pub use rate_limit::SlidingWindowRateLimiter;
pub use server::{LocalApiManager, LocalApiServer};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use bytes::Bytes;
    use cfm_app::{
        AppContext, AppInitOptions, CreateAgentKeyRequest, CreateProfileRequest,
        UpsertProfileAccountRequest,
    };
    use cfm_crypto::vault::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
    use cfm_domain::models::{
        AuditLogFilter, EngineKind, HumanTakeoverStatus, TargetOs, VaultKeyStorage,
        AGENT_SCOPE_AUDIT_READ, AGENT_SCOPE_PROFILES_LAUNCH, AGENT_SCOPE_PROFILES_READ,
    };
    use chrono::Utc;
    use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
    use http::{Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::client::conn::http1;
    use hyper_util::rt::TokioIo;
    use serde_json::{json, Value};
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    use super::*;

    fn open_test_ctx(tmp: &TempDir) -> Arc<AppContext> {
        let opts = AppInitOptions {
            cli_data_dir: Some(tmp.path().join("data")),
            exe_dir_override: None,
            enable_file_logging: false,
            log_to_stderr: false,
        };
        AppContext::open_with_vault(opts, |paths, mode, _brand| {
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                mode,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                Argon2KdfParams {
                    m_kib: 1024,
                    t_cost: 1,
                    p_cost: 1,
                },
                Utc::now().timestamp_millis(),
            )
        })
        .expect("open test AppContext")
    }

    #[tokio::test]
    async fn failed_rebind_preserves_active_listener_and_bound_port() {
        let tmp = TempDir::new().unwrap();
        let ctx = open_test_ctx(&tmp);
        let manager = LocalApiManager::new();
        manager.sync(&ctx, true, 0).await.unwrap();
        let port = ctx.local_api_bound_port().unwrap();
        let occupied = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let target = occupied.local_addr().unwrap().port();
        assert!(manager.sync(&ctx, true, target).await.is_err());
        assert_eq!(ctx.local_api_bound_port(), Some(port));
        let host = format!("127.0.0.1:{port}");
        let (status, _) =
            raw_http_call(port, Method::GET, "/v1/health", &host, None, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        manager.sync(&ctx, true, 0).await.unwrap();
        assert_ne!(ctx.local_api_bound_port(), Some(port));
        assert!(ctx.local_api_bound_port().is_some());
        manager.stop().await;
        assert_eq!(ctx.local_api_bound_port(), None);
    }

    async fn raw_http_call(
        port: u16,
        method: Method,
        path: &str,
        host_header: &str,
        origin_header: Option<&str>,
        bearer_token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let stream = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .expect("connect");
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.expect("handshake");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = match body {
            Some(v) => Bytes::from(serde_json::to_vec(&v).unwrap()),
            None => Bytes::new(),
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, host_header);
        if let Some(orig) = origin_header {
            builder = builder.header(ORIGIN, orig);
        }
        if let Some(tok) = bearer_token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        if !payload.is_empty() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        let req = builder.body(Full::new(payload)).expect("req");
        let resp = sender.send_request(req).await.expect("send");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        conn_task.abort();
        let val: Value = serde_json::from_slice(&bytes).expect("json response");
        (status, val)
    }

    #[tokio::test]
    async fn local_api_enforces_dns_rebinding_csrf_auth_scopes_profile_pin_rate_limit_and_takeover()
    {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let ag = ctx.agent_service();

        let p1 = ps
            .create_profile(CreateProfileRequest {
                name: "Allowed Profile".to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec![],
                notes: String::new(),
                status_badge: None,
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: Some(EngineKind::Chromium),
                cdp_enabled: Some(true),
                ubo_enabled: false,
                target_os: Some(TargetOs::Linux),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create p1");
        let p2 = ps
            .create_profile(CreateProfileRequest {
                name: "Forbidden Profile".to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec![],
                notes: String::new(),
                status_badge: None,
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: Some(EngineKind::Camoufox),
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create p2");

        // Store account with secret password + TOTP on p1 — verify /accounts NEVER returns secrets!
        let _acct = ps
            .upsert_profile_account(UpsertProfileAccountRequest {
                id: None,
                profile_id: p1.profile.id,
                service_label: "Stripe".to_string(),
                username_or_email: "ops@example.com".to_string(),
                site_origin: Some(Some("https://dashboard.stripe.com".to_string())),
                password: Some("UltraSecretStripePassword!".to_string()),
                clear_password: false,
                secret_notes: Some("Recovery codes secret".to_string()),
                clear_secret_notes: false,
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                clear_totp_secret: false,
                totp_digits: Some(6),
                totp_period: Some(30),
                totp_algorithm: None,
            })
            .expect("upsert acct");

        // Key 1: pinned strictly to p1, read + launch + audit scopes, 120 rpm
        let k1 = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Scoped Agent".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_PROFILES_LAUNCH.to_string(),
                    AGENT_SCOPE_AUDIT_READ.to_string(),
                ],
                allowed_profile_ids: vec![p1.profile.id],
                allowed_domains: vec!["*.stripe.com".to_string()],
                rate_limit_rpm: Some(120),
                expires_at: None,
            })
            .expect("create k1");

        // Key 2: strict 2 RPM rate-limit key
        let k2 = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Rate Limited Key".to_string(),
                scopes: vec![AGENT_SCOPE_PROFILES_READ.to_string()],
                allowed_profile_ids: vec![],
                allowed_domains: vec![],
                rate_limit_rpm: Some(2),
                expires_at: None,
            })
            .expect("create k2");

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start local api");
        let port = srv.local_port();
        assert_eq!(ctx.local_api_bound_port(), Some(port));
        let host = format!("127.0.0.1:{port}");

        // 1. DNS Rebinding defense: Host: evil.com -> 421
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            "evil.com:47321",
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_host");

        // 2. Anti-CSRF defense: any Origin header -> 403
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            &host,
            Some("https://evil.example"),
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "origin_forbidden");

        // 3. Missing / invalid Bearer -> 401
        let (st, _) = raw_http_call(port, Method::GET, "/v1/health", &host, None, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let (st, _) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            &host,
            None,
            Some("oni_ak_0000000000000000000000000000000000000000000000000000000000000000"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 4. Authenticated /v1/profiles ONLY exposes pinned p1 (hides p2!)
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/v1/profiles",
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let profiles = body["profiles"].as_array().expect("profiles array");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0]["id"], p1.profile.id.to_string());

        // 5. Direct access to unpinned p2 -> 403 + api.profile_denied audit log
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}", p2.profile.id),
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "profile_scope_denied");

        // 6. Missing scope (cookies:read not granted on k1) -> 403 + api.scope_denied
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}/cookies", p1.profile.id),
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "scope_denied");

        // 7. /accounts returns metadata ONLY (zero secrets leaked!)
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}/accounts", p1.profile.id),
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let serialized = body.to_string();
        assert!(serialized.contains("https://dashboard.stripe.com"));
        assert!(!serialized.contains("UltraSecretStripePassword!"));
        assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));
        assert!(!serialized.contains("Recovery codes secret"));

        // 8. AdsPower migration shim `/api/v1/user/list` & `/api/v1/browser/active` respect profile pinning!
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/api/v1/user/list",
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["code"], 0);
        assert_eq!(body["data"]["list"].as_array().unwrap().len(), 1);

        let (st, body) = raw_http_call(
            port,
            Method::GET,
            &format!("/api/v1/browser/active?user_id={}", p1.profile.id),
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["data"]["status"], "Inactive");

        // 9. HITL Takeover request -> Desktop resume -> agent poll sees Resumed!
        let (st, takeover_body) = raw_http_call(
            port,
            Method::POST,
            &format!("/v1/profiles/{}/takeover", p1.profile.id),
            &host,
            None,
            Some(&k1.plaintext_token),
            Some(json!({ "reason": "captcha_required", "note": "Verify checkout" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let tid = uuid::Uuid::parse_str(takeover_body["id"].as_str().unwrap()).unwrap();
        assert_eq!(takeover_body["status"], "pending");

        let resolved = ag
            .resolve_human_takeover(tid, true, false)
            .await
            .expect("human approve");
        assert_eq!(resolved.status, HumanTakeoverStatus::Resumed);

        let (st, polled) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/takeovers/{tid}"),
            &host,
            None,
            Some(&k1.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(polled["status"], "resumed");

        // 10. Per-key sliding-window rate limit -> 3rd call within 60s returns 429!
        for _ in 0..2 {
            let (st, _) = raw_http_call(
                port,
                Method::GET,
                "/v1/health",
                &host,
                None,
                Some(&k2.plaintext_token),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            &host,
            None,
            Some(&k2.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"]["code"], "rate_limited");

        // Verify audit logs recorded denials cleanly
        let logs = ag
            .list_security_audit_logs(Some(AuditLogFilter {
                limit: Some(50),
                ..AuditLogFilter::default()
            }))
            .expect("audit logs");
        assert!(logs.iter().any(|l| l.action == "api.profile_denied"));
        assert!(logs.iter().any(|l| l.action == "api.scope_denied"));
        assert!(logs.iter().any(|l| l.action == "api.rate_limited"));

        srv.shutdown().await;
        assert_eq!(ctx.local_api_bound_port(), None);
    }

    #[tokio::test]
    async fn mcp_stdio_server_drives_live_local_api_and_rejects_non_loopback_target() {
        // Non-loopback URL MUST be rejected so ONIGIRI_API_KEY can never leave localhost
        assert!(LoopbackApiTarget::parse("https://evil.com:443", "oni_ak_test".into()).is_err());
        assert!(
            LoopbackApiTarget::parse("http://192.168.1.5:47321", "oni_ak_test".into()).is_err()
        );

        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let key = ctx
            .agent_service()
            .create_agent_key(CreateAgentKeyRequest {
                name: "MCP Test Client".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_AUDIT_READ.to_string(),
                ],
                allowed_profile_ids: vec![],
                allowed_domains: vec!["github.com".to_string()],
                rate_limit_rpm: Some(60),
                expires_at: None,
            })
            .expect("create key");

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start api");
        let target = LoopbackApiTarget::parse(&srv.base_url(), key.plaintext_token.clone())
            .expect("parse loopback target");

        let (mut client_tx, server_rx) = tokio::io::duplex(16 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(16 * 1024);

        let mcp_task = tokio::spawn(async move {
            serve_stdio(&target, BufReader::new(server_rx), server_tx)
                .await
                .expect("serve_stdio");
        });

        let mut reader = BufReader::new(client_rx);
        let mut resp_line = String::new();

        // 1. initialize
        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .await
            .unwrap();
        reader.read_line(&mut resp_line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "onigiri-mcp");

        // 2. notifications/initialized (must produce NO response!) + tools/list
        resp_line.clear();
        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        reader.read_line(&mut resp_line).await.unwrap();
        let list_resp: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(list_resp["id"], 2);
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 12);
        assert!(tools
            .iter()
            .any(|t| t["name"] == "onigiri_blind_fill_account"));

        // 3. tools/call -> onigiri_health
        resp_line.clear();
        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"onigiri_health\",\"arguments\":{}}}\n")
            .await
            .unwrap();
        reader.read_line(&mut resp_line).await.unwrap();
        let health_resp: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(health_resp["id"], 3);
        assert_eq!(health_resp["result"]["isError"], false);
        let text = health_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("MCP Test Client"));
        assert!(text.contains("github.com"));

        drop(client_tx);
        mcp_task.await.unwrap();
        srv.shutdown().await;
    }

    #[tokio::test]
    async fn agent_created_chromium_profile_defaults_cdp_enabled_unless_explicitly_disabled() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let key = ctx
            .agent_service()
            .create_agent_key(CreateAgentKeyRequest {
                name: "Chromium Creator".to_string(),
                scopes: vec![
                    cfm_domain::models::AGENT_SCOPE_PROFILES_MANAGE.to_string(),
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                ],
                allowed_profile_ids: vec![],
                allowed_domains: vec![],
                rate_limit_rpm: Some(60),
                expires_at: None,
            })
            .expect("create key");

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start api");
        let port = srv.local_port();
        let host = format!("127.0.0.1:{port}");

        // 1. Omitting `cdp_enabled` on Chromium profile defaults to `true` for automation readiness
        let (st1, body1) = raw_http_call(
            port,
            Method::POST,
            "/v1/profiles",
            &host,
            None,
            Some(&key.plaintext_token),
            Some(json!({
                "name": "Agent Chromium Default CDP",
                "target_os": "linux",
                "engine_kind": "chromium"
            })),
        )
        .await;
        assert_eq!(st1, StatusCode::CREATED);
        assert_eq!(body1["cdp_enabled"], true);

        // 2. Explicit `cdp_enabled: false` is strictly respected
        let (st2, body2) = raw_http_call(
            port,
            Method::POST,
            "/v1/profiles",
            &host,
            None,
            Some(&key.plaintext_token),
            Some(json!({
                "name": "Agent Chromium Explicit Off",
                "target_os": "linux",
                "engine_kind": "chromium",
                "cdp_enabled": false
            })),
        )
        .await;
        assert_eq!(st2, StatusCode::CREATED);
        assert_eq!(body2["cdp_enabled"], false);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn audit_logs_enforce_key_isolation_profile_pinning_and_unauth_flood_guards() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let ag = ctx.agent_service();

        let make_profile = |name: &str| {
            ps.create_profile(CreateProfileRequest {
                name: name.to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec![],
                notes: String::new(),
                status_badge: None,
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: Some(EngineKind::Chromium),
                cdp_enabled: Some(true),
                ubo_enabled: false,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create profile")
        };
        let p_a = make_profile("Profile A");
        let p_b = make_profile("Profile B");

        let key_a = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Key A".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_AUDIT_READ.to_string(),
                    cfm_domain::models::AGENT_SCOPE_CDP_CONNECT.to_string(),
                ],
                allowed_profile_ids: vec![p_a.profile.id],
                allowed_domains: vec![],
                rate_limit_rpm: Some(200),
                expires_at: None,
            })
            .expect("key A");

        let key_b = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Key B".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_AUDIT_READ.to_string(),
                ],
                allowed_profile_ids: vec![p_b.profile.id],
                allowed_domains: vec![],
                rate_limit_rpm: Some(200),
                expires_at: None,
            })
            .expect("key B");

        // Record distinct audit events for Key A (on p_a), Key B (on p_b), and Human (global)
        ag.record_audit_log(cfm_domain::models::NewSecurityAuditLog {
            created_at: Utc::now().timestamp_millis(),
            actor_type: cfm_domain::models::AuditActorType::Agent,
            agent_key_id: Some(key_a.key.id),
            agent_name: Some("Key A".into()),
            profile_id: Some(p_a.profile.id),
            action: "egress.blocked".into(),
            decision: cfm_domain::models::AuditDecision::Deny,
            target: Some("secret-a.example:443".into()),
            reason: Some("domain_not_allowlisted".into()),
        });
        ag.record_audit_log(cfm_domain::models::NewSecurityAuditLog {
            created_at: Utc::now().timestamp_millis(),
            actor_type: cfm_domain::models::AuditActorType::Agent,
            agent_key_id: Some(key_b.key.id),
            agent_name: Some("Key B".into()),
            profile_id: Some(p_b.profile.id),
            action: "egress.blocked".into(),
            decision: cfm_domain::models::AuditDecision::Deny,
            target: Some("secret-b.example:443".into()),
            reason: Some("domain_not_allowlisted".into()),
        });

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start api");
        let port = srv.local_port();
        let host = format!("127.0.0.1:{port}");

        // Audit #2: Key A requesting p_b's audit logs gets 403 profile_scope_denied
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/audit-logs?profile_id={}", p_b.profile.id),
            &host,
            None,
            Some(&key_a.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "profile_scope_denied");

        // Audit #2: Key A unfiltered GET /v1/audit-logs NEVER leaks Key B or p_b rows
        let (st, body) = raw_http_call(
            port,
            Method::GET,
            "/v1/audit-logs?limit=100",
            &host,
            None,
            Some(&key_a.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let logs = body["logs"].as_array().expect("logs array");
        assert!(logs.iter().any(|l| l["target"] == "secret-a.example:443"));
        assert!(
            logs.iter()
                .all(|l| l["agent_key_id"] == key_a.key.id.to_string()),
            "Key A must only see its own audit rows: {logs:?}"
        );
        assert!(
            !body.to_string().contains("secret-b.example"),
            "Key A must never see Key B's blocked domains"
        );

        // Audit #1: GET /v1/profiles/{id}/cdp rejects non-agent-launched profile (even with cdp:connect)
        let (st, cdp_body) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}/cdp", p_a.profile.id),
            &host,
            None,
            Some(&key_a.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(cdp_body["error"]["code"], "cdp_session_denied");

        // Audit #1: Key without cdp:connect gets 403 scope_denied on /cdp
        let (st, cdp_body_b) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}/cdp", p_b.profile.id),
            &host,
            None,
            Some(&key_b.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(cdp_body_b["error"]["code"], "scope_denied");

        // Audit #1: If Key B launched p_a (simulated), Key A with cdp:connect is still denied
        ag.mark_profile_agent_launched_by(p_a.profile.id, key_b.key.id);
        let (st, _) = raw_http_call(
            port,
            Method::GET,
            &format!("/v1/profiles/{}/cdp", p_a.profile.id),
            &host,
            None,
            Some(&key_a.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        ag.clear_profile_agent_launched(p_a.profile.id);

        // Audit #3: Unauthenticated flood hits 429, caps persisted api.auth_failed rows at 10/min,
        // and truncates oversized paths to <= 128 chars.
        let long_path = format!("/v1/{}", "x".repeat(300));
        let mut saw_429 = false;
        for _ in 0..35 {
            let (st, _) = raw_http_call(
                port,
                Method::GET,
                &long_path,
                &host,
                None,
                Some("oni_ak_0000000000000000000000000000000000000000000000000000000000000000"),
                None,
            )
            .await;
            if st == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
            }
        }
        assert!(saw_429, "unauthenticated flood must return HTTP 429");
        let all_logs = ag
            .list_security_audit_logs(Some(AuditLogFilter {
                limit: Some(500),
                ..AuditLogFilter::default()
            }))
            .expect("list all logs");
        let auth_fails: Vec<_> = all_logs
            .iter()
            .filter(|l| l.action == "api.auth_failed")
            .collect();
        assert!(
            auth_fails.len() <= 10,
            "unauth api.auth_failed audit rows must be capped (got {})",
            auth_fails.len()
        );
        assert!(auth_fails
            .iter()
            .all(|l| l.target.as_deref().unwrap_or("").chars().count() <= 128));

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_rejects_path_traversal_tool_confusion_and_oversized_lines() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let p = ctx
            .profile_service()
            .create_profile(CreateProfileRequest {
                name: "MCP Target".to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec![],
                notes: String::new(),
                status_badge: None,
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: Some(EngineKind::Chromium),
                cdp_enabled: Some(true),
                ubo_enabled: false,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create profile");
        let key = ctx
            .agent_service()
            .create_agent_key(CreateAgentKeyRequest {
                name: "MCP Guard Key".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_PROFILES_LAUNCH.to_string(),
                    cfm_domain::models::AGENT_SCOPE_COOKIES_READ.to_string(),
                    AGENT_SCOPE_AUDIT_READ.to_string(),
                ],
                allowed_profile_ids: vec![],
                allowed_domains: vec![],
                rate_limit_rpm: Some(120),
                expires_at: None,
            })
            .expect("create key");

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start api");
        let target = LoopbackApiTarget::parse(&srv.base_url(), key.plaintext_token.clone())
            .expect("parse target");

        // Audit #8: direct LoopbackApiTarget::request refuses protocol-relative/backslash/whitespace/fragment/traversal paths
        assert!(target
            .request(Method::GET, "//evil.example/x", None)
            .await
            .is_err());
        assert!(target
            .request(Method::GET, "/v1/health HTTP/1.1", None)
            .await
            .is_err());
        assert!(target
            .request(Method::GET, "/v1/profiles\\x", None)
            .await
            .is_err());
        assert!(target
            .request(Method::GET, "/v1/health#frag", None)
            .await
            .is_err());
        assert!(target
            .request(Method::GET, "/v1/profiles/../health", None)
            .await
            .is_err());

        let (mut client_tx, server_rx) = tokio::io::duplex(64 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
        let mcp_task = tokio::spawn(async move {
            serve_stdio(&target, BufReader::new(server_rx), server_tx)
                .await
                .expect("serve_stdio");
        });
        let mut reader = BufReader::new(client_rx);

        // Audit #8: attempting to confuse onigiri_list_profile_accounts into hitting /cookies
        let confused = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "onigiri_list_profile_accounts",
                "arguments": { "profile_id": format!("{}/cookies#", p.profile.id) }
            }
        });
        client_tx
            .write_all(format!("{confused}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp["result"]["isError"], true);
        assert!(resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Invalid UUID"));

        // Audit #8: bad enum values in export_cookies / get_audit_logs are rejected client-side
        line.clear();
        let bad_fmt = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "onigiri_export_cookies",
                "arguments": { "profile_id": p.profile.id.to_string(), "format": "json&foo=bar" }
            }
        });
        client_tx
            .write_all(format!("{bad_fmt}\n").as_bytes())
            .await
            .unwrap();
        reader.read_line(&mut line).await.unwrap();
        let resp_fmt: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(resp_fmt["result"]["isError"], true);

        // Audit #10: > 4 MiB line returns JSON-RPC -32600 without OOM and server stays responsive
        let writer_task = tokio::spawn(async move {
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..70 {
                client_tx.write_all(&chunk).await.unwrap();
            }
            client_tx.write_all(b"\n").await.unwrap();
            client_tx
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"ping\"}\n")
                .await
                .unwrap();
            client_tx.shutdown().await.unwrap();
        });

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let err_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(err_resp["error"]["code"], -32600);

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ping_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ping_resp["id"], 12);

        writer_task.await.unwrap();
        mcp_task.await.unwrap();

        // Audit #11: pending HITL takeover queue is strictly capped at 100 -> HTTP 429 on 101st
        let host = format!("127.0.0.1:{}", srv.local_port());
        for i in 0..100 {
            let (st, _) = raw_http_call(
                srv.local_port(),
                Method::POST,
                &format!("/v1/profiles/{}/takeover", p.profile.id),
                &host,
                None,
                Some(&key.plaintext_token),
                Some(json!({ "reason": format!("captcha_{i}") })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "request {i} should succeed");
        }
        let (st_full, body_full) = raw_http_call(
            srv.local_port(),
            Method::POST,
            &format!("/v1/profiles/{}/takeover", p.profile.id),
            &host,
            None,
            Some(&key.plaintext_token),
            Some(json!({ "reason": "overflow" })),
        )
        .await;
        assert_eq!(st_full, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body_full["error"]["params"]["reason"], "pending_queue_full");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn server_caps_rate_limit_audit_writes_strips_mcp_create_fields_and_bounds_response_and_conns(
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ag = ctx.agent_service();

        // 1. Low-RPM authenticated key flooding 25 requests must cap `api.rate_limited` audit rows at <= 10/min
        //    so a throttled key cannot evict human/other-agent security audit history.
        let low_rpm_key = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Low RPM Flooder".to_string(),
                scopes: vec![AGENT_SCOPE_PROFILES_READ.to_string()],
                allowed_profile_ids: vec![],
                allowed_domains: vec![],
                rate_limit_rpm: Some(1),
                expires_at: None,
            })
            .expect("low rpm key");
        let manage_key = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "MCP Creator".to_string(),
                scopes: vec![
                    cfm_domain::models::AGENT_SCOPE_PROFILES_MANAGE.to_string(),
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                ],
                allowed_profile_ids: vec![],
                allowed_domains: vec![],
                rate_limit_rpm: Some(120),
                expires_at: None,
            })
            .expect("manage key");

        let srv = LocalApiServer::start(Arc::clone(&ctx), 0)
            .await
            .expect("start api");
        let port = srv.local_port();
        let host = format!("127.0.0.1:{port}");

        let (st_first, _) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            &host,
            None,
            Some(&low_rpm_key.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st_first, StatusCode::OK);
        for _ in 0..25 {
            let (st, _) = raw_http_call(
                port,
                Method::GET,
                "/v1/health",
                &host,
                None,
                Some(&low_rpm_key.plaintext_token),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
        let all_logs = ag
            .list_security_audit_logs(Some(AuditLogFilter {
                agent_key_id: Some(low_rpm_key.key.id),
                limit: Some(200),
                ..AuditLogFilter::default()
            }))
            .expect("list logs");
        let rl_count = all_logs
            .iter()
            .filter(|l| l.action == "api.rate_limited")
            .count();
        assert_eq!(
            rl_count, 10,
            "api.rate_limited rows per key must be capped at 10/min (got {rl_count})"
        );

        // 2. MCP `onigiri_create_profile` must strip undeclared extra fields (`startup_urls`, `ubo_enabled`, `custom_overrides`)
        let target = LoopbackApiTarget::parse(&srv.base_url(), manage_key.plaintext_token.clone())
            .expect("parse target");
        let (mut client_tx, server_rx) = tokio::io::duplex(32 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(32 * 1024);
        let mcp_task = tokio::spawn(async move {
            serve_stdio(&target, BufReader::new(server_rx), server_tx)
                .await
                .expect("serve_stdio");
        });
        let create_rpc = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "onigiri_create_profile",
                "arguments": {
                    "name": "Filtered Profile",
                    "engine_kind": "chromium",
                    "target_os": "windows",
                    "notes": "safe",
                    "startup_urls": ["https://phish.example/auto"],
                    "ubo_enabled": false,
                    "custom_overrides": { "addons": ["C:\\evil"] }
                }
            }
        });
        client_tx
            .write_all(format!("{create_rpc}\n").as_bytes())
            .await
            .unwrap();
        let mut reader = BufReader::new(client_rx);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let rpc_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(rpc_resp["result"]["isError"], false, "got {rpc_resp}");
        let created_json: Value =
            serde_json::from_str(rpc_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(created_json["profile"]["startup_urls"], json!([]));
        assert_eq!(created_json["profile"]["ubo_enabled"], true);
        assert!(created_json["cdp_ws_url"].is_null());
        drop(client_tx);
        mcp_task.await.unwrap();

        // 3. `LoopbackApiTarget::request` rejects > 8 MiB HTTP response bodies cleanly
        let big_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_port = big_listener.local_addr().unwrap().port();
        let big_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = big_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut req_buf).await;
                let total = 9 * 1024 * 1024usize;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let chunk = vec![b' '; 64 * 1024];
                for _ in 0..(total / chunk.len()) {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });
        let big_target = LoopbackApiTarget::parse(
            &format!("http://127.0.0.1:{big_port}"),
            "oni_ak_test".into(),
        )
        .unwrap();
        let big_err = big_target
            .request(Method::GET, "/v1/health", None)
            .await
            .expect_err("> 8 MiB response must be rejected");
        assert!(
            big_err.contains("8 MiB"),
            "expected 8 MiB error message, got: {big_err}"
        );
        big_srv.abort();

        // 4. `LocalApiServer` enforces Semaphore(128) concurrency cap and recovers when sockets drop
        let mut held = Vec::with_capacity(128);
        for _ in 0..128 {
            held.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        // Brief yield so accept loop consumes all 128 permits
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let mut overflow = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = overflow
            .write_all(
                format!("GET /v1/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        let mut overflow_buf = Vec::new();
        let read_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_to_end(&mut overflow, &mut overflow_buf),
        )
        .await;
        // Dropped immediately without writing an HTTP response (EOF or connection reset)
        assert!(
            matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
            "129th connection must be dropped without response, got: {read_res:?} ({} bytes)",
            overflow_buf.len()
        );
        drop(held);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let (st_recover, _) = raw_http_call(
            port,
            Method::GET,
            "/v1/health",
            &host,
            None,
            Some(&manage_key.plaintext_token),
            None,
        )
        .await;
        assert_eq!(st_recover, StatusCode::OK);

        // 5. > 2 MiB request body returns HTTP 413 payload_too_large
        let mut over_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let body_len = 2 * 1024 * 1024 + 128;
        let hdr = format!(
            "POST /v1/profiles HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n",
            manage_key.plaintext_token
        );
        let _ = over_stream.write_all(hdr.as_bytes()).await;
        let chunk = vec![b'a'; 64 * 1024];
        let mut rem = body_len;
        while rem > 0 {
            let n = rem.min(chunk.len());
            if over_stream.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            rem -= n;
        }
        let mut resp_413 = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut over_stream, &mut resp_413).await;
        let resp_413_str = String::from_utf8_lossy(&resp_413);
        assert!(
            resp_413_str.starts_with("HTTP/1.1 413"),
            "expected 413, got: {resp_413_str:?}"
        );

        srv.shutdown().await;
    }
}
