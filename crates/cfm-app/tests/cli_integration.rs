//! End-to-end subprocess integration tests for the `cfm-cli` headless JSON binary
//! verifying `exec`, persistent JSON-Lines `session`, `poll_events`, portable-mode
//! detection, secret-redacted daily logs (`E23`), and clean teardown.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use tempfile::TempDir;

fn cfm_cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cfm-cli")
}

#[test]
fn cli_exec_bootstrap_portable_priority_and_error_envelopes() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("explicit_data");

    // 1. One-shot exec get_app_bootstrap
    let out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "exec",
            "get_app_bootstrap",
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("run cfm-cli exec");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must contain exactly 1 JSON line, got: {stdout_str}"
    );

    let env: Value = serde_json::from_str(lines[0]).expect("parse json");
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["brand"]["app_id"], "app.onigiri.browser");
    assert_eq!(env["data"]["runtime_mode"], "installed");
    assert_eq!(env["data"]["capabilities"]["telemetry_enabled"], false);
    assert!(env["data"]["capabilities"]["max_local_profiles"].is_null());

    // Verify daily rolling log file exists under <DATA_ROOT>/logs/
    let log_files: Vec<_> = fs::read_dir(data_dir.join("logs"))
        .expect("read logs dir")
        .flatten()
        .collect();
    assert!(!log_files.is_empty(), "expected daily rolling log file");

    // 2. Portable mode (--exe-dir with portable.flag) MUST beat --data-dir (Priority 1)
    let portable_exe_dir = tmp.path().join("portable_app");
    fs::create_dir_all(&portable_exe_dir).expect("create portable dir");
    fs::write(portable_exe_dir.join("portable.flag"), b"").expect("write portable.flag");
    let out_p = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--exe-dir",
            portable_exe_dir.to_str().expect("utf8"),
            "exec",
            "get_app_bootstrap",
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("run portable exec");
    assert!(out_p.status.success());
    let env_p: Value = serde_json::from_slice(&out_p.stdout).expect("parse portable json");
    assert_eq!(env_p["ok"], true);
    assert_eq!(env_p["data"]["runtime_mode"], "portable");
    assert_eq!(env_p["data"]["vault_status"]["portable_unprotected"], true);
    assert_eq!(
        env_p["data"]["data_root"].as_str(),
        Some(portable_exe_dir.join("data").display().to_string().as_str())
    );

    // 3. Unknown command returns structured JSON error and exit code 1
    let out_err = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "exec",
            "nonexistent_cmd",
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("run unknown cmd");
    assert!(!out_err.status.success());
    let err_env: Value = serde_json::from_slice(&out_err.stdout).expect("parse err json");
    assert_eq!(err_env["ok"], false);
    assert_eq!(err_env["error"]["code"], "VALIDATION_FAILED");
}

#[test]
fn cli_session_end_to_end_profiles_vault_events_clone_and_log_redaction() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("session_data");

    let mut child = Command::new(cfm_cli_bin())
        .args(["--data-dir", data_dir.to_str().expect("utf8"), "session"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cfm-cli session");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let mut send = |id: u64, cmd: &str, args: Value| -> Value {
        let req = json!({ "id": id, "cmd": cmd, "args": args });
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read resp");
        let resp: Value = serde_json::from_str(line.trim()).expect("parse resp json");
        assert_eq!(resp["id"], id);
        resp
    };

    // 1. Create profile using camelCase wrapper + nested Camoufox custom_overrides keys
    let r1 = send(
        1,
        "create_profile",
        json!({
            "req": {
                "name": "Session Alpha",
                "targetOs": "windows",
                "customOverrides": {
                    "webGl:renderer": "Custom RTX",
                    "navigator.userAgent": "CustomUA/1.0"
                }
            }
        }),
    );
    assert_eq!(r1["ok"], true, "r1={r1}");
    let profile_id = r1["data"]["profile"]["id"]
        .as_str()
        .expect("pid")
        .to_string();
    let orig_preset = r1["data"]["fingerprint"]["preset_id"]
        .as_str()
        .expect("preset")
        .to_string();
    assert_eq!(
        r1["data"]["fingerprint"]["custom_overrides"]["webGl:renderer"],
        "Custom RTX"
    );

    // 2. list_profiles with empty {} (verifies zero include_deleted trap)
    let r2 = send(2, "list_profiles", json!({}));
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["data"].as_array().expect("arr").len(), 1);

    // 3. Upsert account with otpauth URI + secret notes & verify TOTP + reveal
    let raw_secret_notes = "ULTRA_SECRET_NOTES_XYZ_987";
    let raw_totp_secret = "JBSWY3DPEHPK3PXP";
    let r3 = send(
        3,
        "upsert_profile_account",
        json!({
            "profileId": profile_id,
            "serviceLabel": "Cloud",
            "usernameOrEmail": "alice@example.com",
            "secretNotes": raw_secret_notes,
            "totpSecret": format!("otpauth://totp/Cloud:alice@example.com?secret={raw_totp_secret}&issuer=Cloud")
        }),
    );
    assert_eq!(r3["ok"], true, "r3={r3}");
    let acct_id = r3["data"]["id"].as_str().expect("acct id").to_string();

    let r4 = send(
        4,
        "get_profile_totp_codes",
        json!({ "profileIds": [profile_id] }),
    );
    assert_eq!(r4["ok"], true);
    let code = r4["data"][0]["code"].as_str().expect("totp code");
    assert_eq!(code.len(), 6);

    // 4. Enable master password, lock vault, poll_events, verify VAULT_LOCKED, then unlock
    let master_pw = "SuperMasterPass!2026";
    let r5 = send(
        5,
        "enable_master_password",
        json!({ "password": master_pw }),
    );
    assert_eq!(r5["ok"], true, "r5={r5}");
    let r6 = send(6, "lock_vault", json!({}));
    assert_eq!(r6["ok"], true);
    assert_eq!(r6["data"]["unlocked"], false);

    let r7 = send(7, "poll_events", json!({}));
    assert_eq!(r7["ok"], true);
    let events = r7["data"].as_array().expect("events arr");
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "onigiri://vault-status-changed"
                && e["payload"]["reason"] == "manual"),
        "expected manual lock event in {events:?}"
    );

    let r8 = send(
        8,
        "reveal_account_secret_notes",
        json!({ "accountId": acct_id }),
    );
    assert_eq!(r8["ok"], false);
    assert_eq!(r8["error"]["code"], "VAULT_LOCKED");

    let r9 = send(9, "unlock_vault", json!({ "password": master_pw }));
    assert_eq!(r9["ok"], true);
    let r10 = send(
        10,
        "reveal_account_secret_notes",
        json!({ "accountId": acct_id }),
    );
    assert_eq!(r10["ok"], true);
    assert_eq!(r10["data"], raw_secret_notes);

    // 5. Clone profile (F034 distinct preset) + trash + restore
    let r11 = send(
        11,
        "clone_profile",
        json!({ "id": profile_id, "newName": "Cloned Alpha" }),
    );
    assert_eq!(r11["ok"], true, "r11={r11}");
    assert_ne!(
        r11["data"]["fingerprint"]["preset_id"].as_str(),
        Some(orig_preset.as_str())
    );

    let r12 = send(12, "move_profile_to_trash", json!({ "id": profile_id }));
    assert_eq!(r12["ok"], true);
    let r13 = send(13, "restore_trash_profile", json!({ "id": profile_id }));
    assert_eq!(r13["ok"], true);

    // 6. Clean shutdown command
    let r14 = send(14, "shutdown", json!({}));
    assert_eq!(r14["ok"], true);
    drop(stdin);

    let status = child.wait().expect("wait session");
    assert!(status.success());

    // 7. E23 Zero-Secret-Leak verification across ALL generated log files
    for entry in fs::read_dir(data_dir.join("logs")).expect("logs").flatten() {
        let log_content = fs::read_to_string(entry.path()).expect("read log");
        for secret in [raw_secret_notes, raw_totp_secret, master_pw] {
            assert!(
                !log_content.contains(secret),
                "SECRET LEAKED into log {:?}: {}",
                entry.path(),
                secret
            );
        }
    }
}

#[test]
fn cli_exec_rejects_malformed_non_object_wrapper_payloads() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("wrapper_data");
    let data_dir_str = data_dir.to_str().expect("utf8");

    // Create a profile so clone_profile / launch_profile have a valid UUID
    let create_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "create_profile",
            "--input",
            r#"{"name":"WrapperTarget"}"#,
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("create profile");
    assert!(create_out.status.success());
    let created: Value = serde_json::from_slice(&create_out.stdout).expect("parse created");
    let pid = created["data"]["profile"]["id"].as_str().expect("pid");

    let cases = [
        ("update_settings", r#"{"patch": 123}"#.to_string(), "patch"),
        (
            "clone_profile",
            json!({ "id": pid, "opts": "not_an_object" }).to_string(),
            "opts",
        ),
        (
            "launch_profile",
            json!({ "id": pid, "opts": 999 }).to_string(),
            "opts",
        ),
    ];

    for (cmd, payload, expected_field) in cases {
        let out = Command::new(cfm_cli_bin())
            .args(["--data-dir", data_dir_str, "exec", cmd, "--input", &payload])
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .output()
            .expect("exec malformed wrapper");
        assert!(
            !out.status.success(),
            "{cmd} unexpectedly succeeded on {payload}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let env: Value = serde_json::from_slice(&out.stdout).expect("parse err");
        assert_eq!(env["ok"], false, "cmd={cmd} env={env}");
        assert_eq!(env["error"]["code"], "VALIDATION_FAILED", "cmd={cmd}");
        assert_eq!(
            env["error"]["params"]["field"], expected_field,
            "cmd={cmd} env={env}"
        );
        assert_eq!(
            env["error"]["params"]["reason"], "expected_object",
            "cmd={cmd} env={env}"
        );
    }
}

#[cfg(unix)]
fn build_sleeping_fake_kernel_zip(dest: &std::path::Path, version: &str) {
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    let file = fs::File::create(dest).expect("create kernel zip");
    let mut w = zip::ZipWriter::new(file);
    let bin_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o755);
    let file_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let bin_rel = cfm_kernel::KernelPlatform::current().binary_rel_path();
    w.start_file(bin_rel, bin_opts).expect("start bin");
    w.write_all(b"#!/bin/sh\nexec sleep 60\n")
        .expect("write bin");
    w.start_file("version.json", file_opts).expect("start ver");
    w.write_all(json!({ "version": version }).to_string().as_bytes())
        .expect("write ver");
    w.finish().expect("finish zip");
}

#[cfg(unix)]
fn pid_is_alive(pid: u64) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
#[test]
fn cli_session_sigterm_cancels_stalled_download_and_kills_running_browser() {
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("sigterm_data");
    let data_dir_str = data_dir.to_str().expect("utf8");

    // 1. Prepare offline fake kernel + profile
    let kernel_zip = tmp.path().join("fake_kernel_158.zip");
    build_sleeping_fake_kernel_zip(&kernel_zip, "158.0-beta.1");

    let imp = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "import_offline_kernel",
            "--input",
            &json!({ "zip_path": kernel_zip.display().to_string() }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("import kernel");
    assert!(
        imp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp.stdout)
    );

    let cp = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "create_profile",
            "--input",
            r#"{"name":"SigtermBrowser"}"#,
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("create profile");
    assert!(cp.status.success());
    let cp_json: Value = serde_json::from_slice(&cp.stdout).expect("cp json");
    let profile_id = cp_json["data"]["profile"]["id"]
        .as_str()
        .expect("profile id")
        .to_string();

    // 2. Start local stalling GitHub mock server for download_kernel
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().expect("local addr");
    let download_started = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::new(AtomicBool::new(false));
    let dl_flag = Arc::clone(&download_started);
    let stop_flag = Arc::clone(&stop_server);
    let asset_name = format!(
        "camoufox-159.0-beta.43-{}.zip",
        cfm_kernel::KernelPlatform::current().platform_id()
    );

    let server_thread = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        let mut workers = Vec::new();
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let dl_flag = Arc::clone(&dl_flag);
                    let stop_flag = Arc::clone(&stop_flag);
                    let asset_name = asset_name.clone();
                    workers.push(std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req_buf = [0u8; 4096];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&req_buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        if first_line.contains("/releases") {
                            let body = json!([{
                                "tag_name": "v159.0-beta.43",
                                "draft": false,
                                "prerelease": true,
                                "published_at": "2026-12-01T00:00:00Z",
                                "assets": [{
                                    "name": asset_name,
                                    "browser_download_url": format!("http://{addr}/download/stalled.zip"),
                                    "size": 10_000_000u64
                                }]
                            }])
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        } else if first_line.contains("/download/stalled.zip") {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: 10000000\r\n\r\n";
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&vec![0x55u8; 16 * 1024]);
                            let _ = stream.flush();
                            dl_flag.store(true, Ordering::SeqCst);
                            let stall_deadline = Instant::now() + Duration::from_secs(20);
                            while !stop_flag.load(Ordering::SeqCst)
                                && Instant::now() < stall_deadline
                            {
                                std::thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // 3. Start cfm-cli session, launch fake browser, then start stalled download_kernel
    let mut child = Command::new(cfm_cli_bin())
        .args(["--data-dir", data_dir_str, "session"])
        .env("CFM_GITHUB_API_BASE", format!("http://{addr}"))
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        json!({ "id": 1, "cmd": "launch_profile", "args": { "id": profile_id } })
    )
    .expect("write launch");
    stdin.flush().expect("flush launch");
    let mut launch_line = String::new();
    reader.read_line(&mut launch_line).expect("read launch");
    let launch_resp: Value = serde_json::from_str(launch_line.trim()).expect("parse launch");
    assert_eq!(launch_resp["ok"], true, "launch_resp={launch_resp}");
    let browser_pid = launch_resp["data"]["pid"].as_u64().expect("browser pid");
    assert!(pid_is_alive(browser_pid), "browser pid must be running");

    // Start stalled download
    writeln!(
        stdin,
        "{}",
        json!({ "id": 2, "cmd": "download_kernel", "args": { "version": "159.0-beta.43" } })
    )
    .expect("write download");
    stdin.flush().expect("flush download");

    let wait_dl = Instant::now() + Duration::from_secs(5);
    while !download_started.load(Ordering::SeqCst) && Instant::now() < wait_dl {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        download_started.load(Ordering::SeqCst),
        "stalled download did not begin streaming"
    );

    // 4. Send SIGTERM and assert prompt exit (< 3s) with zero surviving browsers/leases
    let sent_at = Instant::now();
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let mut exited = None;
    let exit_deadline = sent_at + Duration::from_secs(3);
    while Instant::now() < exit_deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            exited = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    stop_server.store(true, Ordering::SeqCst);
    drop(stdin);
    let _ = server_thread.join();

    if exited.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        let _ = Command::new("kill")
            .args(["-KILL", &browser_pid.to_string()])
            .status();
        panic!("cfm-cli session hung > 3s on SIGTERM during stalled download");
    } else {
        let _ = child.wait();
    }

    // Give kernel a brief moment to reap the terminated child process
    let reap_deadline = Instant::now() + Duration::from_secs(1);
    while pid_is_alive(browser_pid) && Instant::now() < reap_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !pid_is_alive(browser_pid),
        "browser pid {browser_pid} survived SIGTERM teardown!"
    );

    // Confirm zero leftover leases (move_profile_to_trash succeeds cleanly without PROFILE_ALREADY_RUNNING)
    let trash_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "move_profile_to_trash",
            "--input",
            &json!({ "id": profile_id }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("move_profile_to_trash");
    assert!(
        trash_out.status.success(),
        "leftover lease blocked trash after SIGTERM: {}",
        String::from_utf8_lossy(&trash_out.stdout)
    );
}

#[cfg(unix)]
#[test]
fn cli_session_pipelined_launch_then_shutdown_leaves_zero_surviving_browsers_or_leases() {
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("pipelined_shutdown_data");
    let data_dir_str = data_dir.to_str().expect("utf8");

    let kernel_zip = tmp.path().join("fake_kernel_158.zip");
    build_sleeping_fake_kernel_zip(&kernel_zip, "158.0-beta.1");

    let imp = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "import_offline_kernel",
            "--input",
            &json!({ "zip_path": kernel_zip.display().to_string() }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("import kernel");
    assert!(imp.status.success());

    let cp = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "create_profile",
            "--input",
            r#"{"name":"PipelinedBrowser"}"#,
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("create profile");
    assert!(cp.status.success());
    let cp_json: Value = serde_json::from_slice(&cp.stdout).expect("cp json");
    let profile_id = cp_json["data"]["profile"]["id"]
        .as_str()
        .expect("profile id")
        .to_string();

    let mut child = Command::new(cfm_cli_bin())
        .args(["--data-dir", data_dir_str, "session"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let reader = BufReader::new(stdout);

    // Pipeline launch_profile AND shutdown in a single flush without waiting
    let batch = format!(
        "{}\n{}\n",
        json!({ "id": 1, "cmd": "launch_profile", "args": { "id": profile_id } }),
        json!({ "id": 2, "cmd": "shutdown", "args": {} })
    );
    stdin.write_all(batch.as_bytes()).expect("write batch");
    stdin.flush().expect("flush batch");
    drop(stdin);

    let mut launch_pid: Option<u64> = None;
    let mut saw_shutdown = false;
    for line in reader.lines() {
        let l = line.expect("read line");
        let resp: Value = serde_json::from_str(l.trim()).expect("parse resp");
        if resp["id"] == 1 {
            assert_eq!(resp["ok"], true, "pipelined launch failed: {resp}");
            launch_pid = resp["data"]["pid"].as_u64();
        } else if resp["id"] == 2 {
            assert_eq!(resp["ok"], true, "pipelined shutdown failed: {resp}");
            saw_shutdown = true;
        }
    }

    let status = child.wait().expect("wait child");
    assert!(status.success());
    assert!(saw_shutdown, "missing shutdown response");
    let browser_pid = launch_pid.expect("missing pipelined launch pid");

    let reap_deadline = Instant::now() + Duration::from_secs(1);
    while pid_is_alive(browser_pid) && Instant::now() < reap_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !pid_is_alive(browser_pid),
        "pipelined browser pid {browser_pid} escaped shutdown!"
    );

    // Verify zero leftover SQLite leases
    let trash_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "move_profile_to_trash",
            "--input",
            &json!({ "id": profile_id }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("trash after pipelined shutdown");
    assert!(
        trash_out.status.success(),
        "leftover lease after pipelined shutdown: {}",
        String::from_utf8_lossy(&trash_out.stdout)
    );
}

#[test]
fn cli_exec_supports_chromium_flags_and_dual_core_commands() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("dual_core_cli");
    let data_dir_str = data_dir.to_str().expect("utf8");

    // Create Chromium profile with --engine and --cdp CLI overrides
    let create_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "create_profile",
            "--engine",
            "chromium",
            "--cdp",
            "--input",
            &json!({ "name": "CLI Chromium" }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("exec create_profile");
    assert!(
        create_out.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&create_out.stdout)
    );
    let created: Value = serde_json::from_slice(&create_out.stdout).expect("parse create json");
    assert_eq!(created["ok"], true);
    assert_eq!(created["data"]["engine_kind"], "chromium");
    assert_eq!(created["data"]["cdp_enabled"], true);
    assert!(created["data"]["cdp_ws_url"].is_null());
    assert_eq!(created["data"]["profile"]["engine_kind"], "chromium");
    let profile_id = created["data"]["profile"]["id"].as_str().expect("pid");

    // list_profiles surfaces engine_kind & cdp_enabled & cdp_ws_url
    let list_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "list_profiles",
            "--input",
            &json!({ "engineKind": "chromium" }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("exec list_profiles");
    assert!(list_out.status.success());
    let listed: Value = serde_json::from_slice(&list_out.stdout).expect("parse list json");
    assert_eq!(listed["data"].as_array().expect("arr").len(), 1);
    assert_eq!(listed["data"][0]["engine_kind"], "chromium");
    assert_eq!(listed["data"][0]["cdp_enabled"], true);
    assert!(listed["data"][0]["cdp_ws_url"].is_null());

    // inspect_profile_disk_usage & inspect_storage_usage execute cleanly
    let usage_out = Command::new(cfm_cli_bin())
        .args([
            "--data-dir",
            data_dir_str,
            "exec",
            "inspect_profile_disk_usage",
            "--input",
            &json!({ "profileId": profile_id }).to_string(),
        ])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .expect("exec inspect_profile_disk_usage");
    assert!(usage_out.status.success());
    let usage: Value = serde_json::from_slice(&usage_out.stdout).expect("parse usage json");
    assert_eq!(usage["ok"], true);
    assert_eq!(usage["data"]["engine_kind"], "chromium");
}
