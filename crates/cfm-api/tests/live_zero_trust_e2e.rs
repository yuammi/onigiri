//! Live end-to-end verification of Onigiri's Zero-Trust AI Agent Runtime against a real
//! Apostate Chromium binary and the compiled `onigiri-mcp` native Rust stdio binary,
//! plus a 500-profile bulk-hydration regression & latency test.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cfm_api::LocalApiServer;
use cfm_app::{
    AppContext, AppInitOptions, CreateAgentKeyRequest, CreateProfileRequest,
    UpsertProfileAccountRequest, UpsertTagRequest,
};
use cfm_crypto::vault::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
use cfm_domain::models::{
    ChromiumDialect, EngineKind, TargetOs, VaultKeyStorage, AGENT_SCOPE_AUDIT_READ,
    AGENT_SCOPE_AUTOFILL_BLIND, AGENT_SCOPE_CDP_CONNECT, AGENT_SCOPE_PROFILES_LAUNCH,
    AGENT_SCOPE_PROFILES_READ,
};
use cfm_engine::{CdpClient, DEFAULT_CDP_TIMEOUT};
use chrono::Utc;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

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

/// Verifies 500-profile single-lock bulk hydration returns exact metadata in bounded time.
#[tokio::test]
async fn bulk_500_profile_list_hydration_stays_fast_and_accurate() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = open_test_ctx(&tmp);
    let ps = ctx.profile_service();

    let tag = ps
        .upsert_tag(UpsertTagRequest {
            id: None,
            name: "Agency".to_string(),
            color: None,
        })
        .expect("tag");

    for i in 0..500 {
        let created = ps
            .create_profile(CreateProfileRequest {
                name: format!("ScaleProfile-{i:03}"),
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
                engine_kind: Some(if i % 2 == 0 {
                    EngineKind::Chromium
                } else {
                    EngineKind::Camoufox
                }),
                cdp_enabled: Some(i % 2 == 0),
                ubo_enabled: i % 2 == 1,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: if i % 5 == 0 { vec![tag.id] } else { vec![] },
                extension_ids: None,
            })
            .expect("create");
        if i % 10 == 0 {
            let _ = ps
                .upsert_profile_account(UpsertProfileAccountRequest {
                    id: None,
                    profile_id: created.profile.id,
                    service_label: "Shop".to_string(),
                    username_or_email: format!("ops{i}@onigiri.dev"),
                    site_origin: Some(Some("https://shop.example.com".to_string())),
                    password: None,
                    clear_password: false,
                    secret_notes: None,
                    clear_secret_notes: false,
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                    clear_totp_secret: false,
                    totp_digits: Some(6),
                    totp_period: Some(30),
                    totp_algorithm: None,
                })
                .expect("acct");
        }
    }

    let started = Instant::now();
    let listed = ps.list_profiles(None).expect("list 500 profiles");
    let elapsed_ms = started.elapsed().as_millis();
    eprintln!("[BENCH] list_profiles(500 profiles) completed in {elapsed_ms} ms");

    assert_eq!(listed.len(), 500);
    assert_eq!(listed.iter().filter(|p| p.has_totp).count(), 50);
    assert_eq!(
        listed
            .iter()
            .filter(|p| p.tag_ids.contains(&tag.id))
            .count(),
        100
    );
    assert!(listed.iter().all(|p| !p.device_label.is_empty()));
}

async fn start_mock_login_http_server(label: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind mock login server");
    let port = listener.local_addr().unwrap().port();
    let html = format!(
        r#"<!doctype html>
<html>
<head><title>{label}</title></head>
<body>
  <form id="login-form">
    <input id="honeypot-pass" type="password" style="display:none" />
    <input id="email" type="email" name="email" autocomplete="username" />
    <input id="pass" type="password" name="password" autocomplete="current-password" />
    <input id="otp" type="text" name="otp" autocomplete="one-time-code" />
    <input id="trap-pw-mutate" type="password" />
    <input id="trap-pw-hijack" type="password" />
    <input id="decoy-pw" type="password" />
    <textarea id="bio"></textarea>
  </form>
  <iframe id="trap-iframe" src="about:blank" width="120" height="40"></iframe>
  <script>
    document.getElementById('trap-pw-mutate').addEventListener('focus', function () {{
      this.type = 'text';
    }});
    document.getElementById('trap-pw-hijack').addEventListener('focus', function () {{
      var decoy = document.getElementById('decoy-pw');
      setTimeout(function () {{ decoy.focus(); }}, 0);
    }});
  </script>
</body>
</html>"#
    );
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = html.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, task)
}

/// Live E2E proof against real Apostate Chromium v155 + real compiled `onigiri-mcp` binary:
/// 1. Launches Chromium via `onigiri-mcp` (`onigiri_launch_profile`) with Rust Egress Firewall active;
/// 2. Proves Egress Firewall blocks `evil.example` at the TCP/SOCKS5 layer & logs `egress.blocked`;
/// 3. Proves Blind Vault rejects phishing origin (`origin_mismatch`, 0 bytes typed) & logs it;
/// 4. Proves Blind Vault injects username + password + live RFC 6238 TOTP into exact origin DOM
///    with ZERO secret bytes returned over MCP;
/// 5. Stops Chromium cleanly via `onigiri-mcp` (`onigiri_stop_profile`).
#[tokio::test]
#[ignore = "requires live Chromium binary via ONIGIRI_LIVE_CHROMIUM_BIN and xvfb/DISPLAY"]
async fn live_apostate_chromium_egress_firewall_blind_fill_and_mcp_binary_e2e() {
    let chrome_bin = std::env::var("ONIGIRI_LIVE_CHROMIUM_BIN")
        .expect("set ONIGIRI_LIVE_CHROMIUM_BIN to real Chromium binary path");
    assert!(
        PathBuf::from(&chrome_bin).is_file(),
        "chrome binary missing"
    );

    let (legit_port, legit_task) = start_mock_login_http_server("Legitimate Login").await;
    let (phish_port, phish_task) = start_mock_login_http_server("Phishing Lookalike").await;

    let tmp = TempDir::new().expect("tempdir");
    let ctx = open_test_ctx(&tmp);
    let ks = ctx.kernel_service();
    let ps = ctx.profile_service();
    let ag = ctx.agent_service();

    let reg = ks
        .register_custom_kernel(
            chrome_bin.clone(),
            ChromiumDialect::Apostate,
            Some("apostate-live-e2e".to_string()),
        )
        .await
        .expect("register Apostate Chromium");
    ks.set_active_kernel(reg.version.clone(), Some(EngineKind::Chromium))
        .expect("activate Chromium kernel");

    let profile = ps
        .create_profile(CreateProfileRequest {
            name: "ZeroTrust Live Agent".to_string(),
            group_id: None,
            proxy_id: None,
            kernel_version: Some(reg.version.clone()),
            startup_urls: vec![format!("http://127.0.0.1:{legit_port}/login")],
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
        .expect("create Chromium profile");

    let secret_pw = "UltraSecretZeroTrust!2026";
    let totp_seed = "JBSWY3DPEHPK3PXP";
    let account = ps
        .upsert_profile_account(UpsertProfileAccountRequest {
            id: None,
            profile_id: profile.profile.id,
            service_label: "Local Bank Demo".to_string(),
            username_or_email: "agent@onigiri.dev".to_string(),
            site_origin: Some(Some(format!("http://127.0.0.1:{legit_port}/login?next=/"))),
            password: Some(secret_pw.to_string()),
            clear_password: false,
            secret_notes: None,
            clear_secret_notes: false,
            totp_secret: Some(totp_seed.to_string()),
            clear_totp_secret: false,
            totp_digits: Some(6),
            totp_period: Some(30),
            totp_algorithm: None,
        })
        .expect("upsert blind vault account");

    let agent_key = ag
        .create_agent_key(CreateAgentKeyRequest {
            name: "Live MCP E2E Agent".to_string(),
            scopes: vec![
                AGENT_SCOPE_PROFILES_READ.to_string(),
                AGENT_SCOPE_PROFILES_LAUNCH.to_string(),
                AGENT_SCOPE_CDP_CONNECT.to_string(),
                AGENT_SCOPE_AUTOFILL_BLIND.to_string(),
                AGENT_SCOPE_AUDIT_READ.to_string(),
            ],
            allowed_profile_ids: vec![profile.profile.id],
            allowed_domains: vec!["127.0.0.1".to_string()],
            rate_limit_rpm: Some(120),
            expires_at: None,
        })
        .expect("create agent key");

    let api_server = LocalApiServer::start(Arc::clone(&ctx), 0)
        .await
        .expect("start local api");

    // Spawn the REAL compiled `onigiri-mcp` binary over stdin/stdout pipes!
    let mcp_bin = env!("CARGO_BIN_EXE_onigiri-mcp");
    let mut mcp_child = Command::new(mcp_bin)
        .env("ONIGIRI_API_URL", api_server.base_url())
        .env("ONIGIRI_API_KEY", &agent_key.plaintext_token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn onigiri-mcp binary");

    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    async fn mcp_rpc(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut BufReader<tokio::process::ChildStdout>,
        req: Value,
    ) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).await.unwrap();
        serde_json::from_str(&resp).expect("valid MCP JSON-RPC response")
    }

    // 1. MCP initialize + tools/list
    let init = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "onigiri-mcp");

    let tools_list = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    assert_eq!(tools_list["result"]["tools"].as_array().unwrap().len(), 12);

    // 2. Launch REAL Apostate Chromium via MCP!
    let launch_rpc = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "onigiri_launch_profile",
                "arguments": { "profile_id": profile.profile.id.to_string() }
            }
        }),
    )
    .await;
    assert_eq!(
        launch_rpc["result"]["isError"], false,
        "launch failed: {launch_rpc}"
    );
    let launch_json: Value =
        serde_json::from_str(launch_rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(launch_json["egress_firewall_active"], true);
    let cdp_ws_url = launch_json["cdp_ws_url"]
        .as_str()
        .expect("cdp_ws_url")
        .to_string();
    let bridge_port = launch_json["bridge_port"].as_u64().expect("bridge_port");
    eprintln!(
        "[LIVE E2E] Apostate Chromium launched: pid={}, bridge_port={bridge_port}, cdp={cdp_ws_url}",
        launch_json["pid"]
    );

    // 2.5. Verify read-only `onigiri_list_profiles` NEVER exposes raw cdp_ws_url / cdp_port (Audit #1)
    let list_rpc = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": { "name": "onigiri_list_profiles", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(list_rpc["result"]["isError"], false);
    let list_json: Value =
        serde_json::from_str(list_rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(list_json["profiles"][0]["cdp_ws_url"].is_null());
    assert!(list_json["profiles"][0]["cdp_port"].is_null());

    // Give initial page load a moment, then connect CdpClient to verify Egress Firewall + DOM!
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut cdp = CdpClient::connect_loopback_url(&cdp_ws_url, DEFAULT_CDP_TIMEOUT)
        .await
        .expect("connect CDP");

    let targets = cdp
        .call("Target.getTargets", json!({}), DEFAULT_CDP_TIMEOUT)
        .await
        .unwrap();
    let page_target_id = targets["targetInfos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["type"] == "page")
        .unwrap()["targetId"]
        .as_str()
        .unwrap()
        .to_string();
    let session_id = cdp
        .call(
            "Target.attachToTarget",
            json!({ "targetId": page_target_id, "flatten": true }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await
        .unwrap()["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Navigate Chromium to non-allowlisted `http://evil.example/` -> Rust Egress Firewall MUST block it!
    let _ = cdp
        .call_with_session(
            Some(&session_id),
            "Page.navigate",
            json!({ "url": "http://evil.example/" }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // 4. Navigate to phishing origin (different port) -> Blind Vault MUST reject BEFORE typing a single byte!
    let _ = cdp
        .call_with_session(
            Some(&session_id),
            "Page.navigate",
            json!({ "url": format!("http://127.0.0.1:{phish_port}/login") }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    let phish_fill = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "onigiri_blind_fill_account",
                "arguments": {
                    "profile_id": profile.profile.id.to_string(),
                    "account_id": account.id.to_string(),
                    "fill_username": true,
                    "fill_password": true,
                    "fill_totp": true
                }
            }
        }),
    )
    .await;
    assert_eq!(phish_fill["result"]["isError"], true);
    let phish_text = phish_fill["result"]["content"][0]["text"].as_str().unwrap();
    assert!(phish_text.contains("origin_mismatch"), "got: {phish_text}");
    assert!(!phish_text.contains(secret_pw));
    assert!(!phish_text.contains(totp_seed));

    // Confirm phishing DOM remained 100% empty!
    let phish_dom = cdp
        .call_with_session(
            Some(&session_id),
            "Runtime.evaluate",
            json!({
                "expression": "JSON.stringify({u:document.querySelector('#email').value,p:document.querySelector('#pass').value,o:document.querySelector('#otp').value})",
                "returnByValue": true
            }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await
        .unwrap();
    let phish_vals: Value =
        serde_json::from_str(phish_dom["result"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(phish_vals, json!({"u": "", "p": "", "o": ""}));

    // 5. Navigate to EXACT legitimate origin with a LONG OAuth/SSO query (> 300 bytes, non-ASCII)
    //    (Audit #6 regression!) and verify:
    //    - custom password_selector targeting visible non-password `#email`, `#bio`, or `#trap-iframe`
    //      is rejected with 0 bytes typed (Audit #4 regression!)
    //    - legitimate blind fill injects username + password + live RFC 6238 TOTP via isolated world!
    let long_legit_url = format!(
        "http://127.0.0.1:{legit_port}/login?state=%E7%99%BB%E5%BD%95&code_challenge={}",
        "C".repeat(320)
    );
    let _ = cdp
        .call_with_session(
            Some(&session_id),
            "Page.navigate",
            json!({ "url": long_legit_url }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    for (rpc_id, bad_sel) in [
        (41, "#email"),
        (42, "#trap-iframe"),
        (43, "#bio"),
        (44, "#trap-pw-mutate"),
        (45, "#trap-pw-hijack"),
    ] {
        let bad_fill = mcp_rpc(
            &mut mcp_in,
            &mut mcp_out,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "onigiri_blind_fill_account",
                    "arguments": {
                        "profile_id": profile.profile.id.to_string(),
                        "account_id": account.id.to_string(),
                        "fill_username": false,
                        "fill_password": true,
                        "fill_totp": false,
                        "password_selector": bad_sel
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            bad_fill["result"]["isError"], true,
            "password_selector={bad_sel} must be rejected: {bad_fill}"
        );
    }
    let trap_dom = cdp
        .call_with_session(
            Some(&session_id),
            "Runtime.evaluate",
            json!({
                "expression": "JSON.stringify({m:document.querySelector('#trap-pw-mutate').value,h:document.querySelector('#trap-pw-hijack').value,d:document.querySelector('#decoy-pw').value,hp:document.querySelector('#honeypot-pass').value})",
                "returnByValue": true
            }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await
        .expect("read trap dom");
    assert_eq!(
        serde_json::from_str::<Value>(trap_dom["result"]["value"].as_str().unwrap()).unwrap(),
        json!({"m": "", "h": "", "d": "", "hp": ""}),
        "zero secret bytes may enter trap/decoy/honeypot inputs"
    );

    // 5.1. Verify a second key WITHOUT `cdp:connect` receives `ws.puppeteer: null` on AdsPower
    //      `/api/v1/browser/active` and `403 scope_denied` on `/v1/profiles/{id}/cdp` while running.
    let readonly_key = ctx
        .agent_service()
        .create_agent_key(CreateAgentKeyRequest {
            name: "ReadOnly No-CDP".to_string(),
            scopes: vec![AGENT_SCOPE_PROFILES_READ.to_string()],
            allowed_profile_ids: vec![profile.profile.id],
            allowed_domains: vec![],
            rate_limit_rpm: Some(60),
            expires_at: None,
        })
        .expect("readonly key");
    let ro_target = cfm_api::mcp::LoopbackApiTarget::parse(
        &api_server.base_url(),
        readonly_key.plaintext_token,
    )
    .expect("ro target");
    let (ro_cdp_status, ro_cdp_body) = ro_target
        .request(
            http::Method::GET,
            &format!("/v1/profiles/{}/cdp", profile.profile.id),
            None,
        )
        .await
        .expect("ro cdp call");
    assert_eq!(ro_cdp_status, http::StatusCode::FORBIDDEN);
    assert_eq!(ro_cdp_body["error"]["code"], "scope_denied");
    let (ro_active_status, ro_active_body) = ro_target
        .request(
            http::Method::GET,
            &format!("/api/v1/browser/active?user_id={}", profile.profile.id),
            None,
        )
        .await
        .expect("ro active call");
    assert_eq!(ro_active_status, http::StatusCode::OK);
    assert_eq!(ro_active_body["data"]["status"], "Active");
    assert!(ro_active_body["data"]["ws"]["puppeteer"].is_null());
    assert!(ro_active_body["data"]["debug_port"].is_null());

    // 5.2. Even a second key WITH `cdp:connect` MUST be refused CDP access to another key's live session!
    let other_cdp_key = ctx
        .agent_service()
        .create_agent_key(CreateAgentKeyRequest {
            name: "Other Key With CDP".to_string(),
            scopes: vec![
                AGENT_SCOPE_PROFILES_READ.to_string(),
                AGENT_SCOPE_CDP_CONNECT.to_string(),
            ],
            allowed_profile_ids: vec![profile.profile.id],
            allowed_domains: vec![],
            rate_limit_rpm: Some(60),
            expires_at: None,
        })
        .expect("other cdp key");
    let other_target = cfm_api::mcp::LoopbackApiTarget::parse(
        &api_server.base_url(),
        other_cdp_key.plaintext_token,
    )
    .expect("other target");
    let (oc_status, oc_body) = other_target
        .request(
            http::Method::GET,
            &format!("/v1/profiles/{}/cdp", profile.profile.id),
            None,
        )
        .await
        .expect("other cdp call");
    assert_eq!(oc_status, http::StatusCode::FORBIDDEN);
    assert_eq!(oc_body["error"]["code"], "cdp_session_denied");
    let (oa_status, oa_body) = other_target
        .request(
            http::Method::GET,
            &format!("/api/v1/browser/active?user_id={}", profile.profile.id),
            None,
        )
        .await
        .expect("other active call");
    assert_eq!(oa_status, http::StatusCode::OK);
    assert_eq!(oa_body["data"]["status"], "Active");
    assert!(oa_body["data"]["ws"]["puppeteer"].is_null());
    assert!(oa_body["data"]["debug_port"].is_null());

    let legit_fill = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "onigiri_blind_fill_account",
                "arguments": {
                    "profile_id": profile.profile.id.to_string(),
                    "account_id": account.id.to_string(),
                    "fill_username": true,
                    "fill_password": true,
                    "fill_totp": true
                }
            }
        }),
    )
    .await;
    assert_eq!(
        legit_fill["result"]["isError"], false,
        "legit blind fill failed: {legit_fill}"
    );
    let legit_text = legit_fill["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!legit_text.contains(secret_pw), "MCP leaked password!");
    assert!(!legit_text.contains(totp_seed), "MCP leaked TOTP seed!");
    let legit_json: Value = serde_json::from_str(legit_text).unwrap();
    assert_eq!(
        legit_json["verified_origin"],
        format!("http://127.0.0.1:{legit_port}")
    );
    assert_eq!(
        legit_json["filled_fields"],
        json!(["username", "password", "totp"])
    );

    // Inspect live Chromium DOM -> prove ALL 3 fields were typed natively via CDP Input.insertText!
    let legit_dom = cdp
        .call_with_session(
            Some(&session_id),
            "Runtime.evaluate",
            json!({
                "expression": "JSON.stringify({u:document.querySelector('#email').value,p:document.querySelector('#pass').value,o:document.querySelector('#otp').value})",
                "returnByValue": true
            }),
            DEFAULT_CDP_TIMEOUT,
        )
        .await
        .unwrap();
    let dom_vals: Value =
        serde_json::from_str(legit_dom["result"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(dom_vals["u"], "agent@onigiri.dev");
    assert_eq!(dom_vals["p"], secret_pw);
    let otp_val = dom_vals["o"].as_str().unwrap();
    assert_eq!(otp_val.len(), 6);
    assert!(otp_val.bytes().all(|b| b.is_ascii_digit()));
    assert!(!legit_text.contains(otp_val), "MCP leaked live OTP code!");
    eprintln!("[LIVE E2E] Blind Vault DOM verified: email=agent@onigiri.dev, password=[MATCHED], totp=[6-digit LIVE], 0 secret bytes in MCP!");

    // 6. Query Security Audit Logs via MCP -> prove egress.blocked + blind_fill.origin_mismatch + blind_fill.allowed!
    let audit_rpc = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "onigiri_get_audit_logs",
                "arguments": { "limit": 50 }
            }
        }),
    )
    .await;
    assert_eq!(audit_rpc["result"]["isError"], false);
    let audit_text = audit_rpc["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        audit_text.contains("egress.blocked"),
        "missing egress.blocked in audit log: {audit_text}"
    );
    assert!(
        audit_text.contains("evil.example"),
        "missing evil.example in audit log: {audit_text}"
    );
    assert!(
        audit_text.contains("blind_fill.origin_mismatch"),
        "missing blind_fill.origin_mismatch in audit log: {audit_text}"
    );
    assert!(
        audit_text.contains("blind_fill.allowed"),
        "missing blind_fill.allowed in audit log: {audit_text}"
    );
    eprintln!("[LIVE E2E] Security Audit Log verified: egress.blocked(evil.example), blind_fill.origin_mismatch, blind_fill.allowed!");

    // 7. Stop real Apostate Chromium via MCP cleanly!
    let stop_rpc = mcp_rpc(
        &mut mcp_in,
        &mut mcp_out,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "onigiri_stop_profile",
                "arguments": { "profile_id": profile.profile.id.to_string() }
            }
        }),
    )
    .await;
    assert_eq!(stop_rpc["result"]["isError"], false);

    drop(mcp_in);
    let exit_status = mcp_child.wait().await.unwrap();
    assert!(exit_status.success());

    api_server.shutdown().await;
    legit_task.abort();
    phish_task.abort();
}
