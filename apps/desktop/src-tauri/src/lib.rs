//! Onigiri Tauri v2 desktop container (`onigiri_lib`, `F036`).
//!
//! Wires [`cfm_app::AppContext`], least-privilege Tauri v2 plugins, `tauri-specta` typed IPC
//! bindings (`apps/desktop/src/lib/bindings.ts`), `TauriEventSink`, startup maintenance, and
//! the Manager Exit Guard (`WindowEvent::CloseRequested`).

pub mod commands;
pub mod event_bridge;
pub mod events;
#[cfg(target_os = "windows")]
mod tray;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cfm_api::LocalApiManager;
use cfm_app::{AppContext, AppInitOptions};
use specta_typescript::Typescript;
use tauri::{Manager, WindowEvent};
use tauri_specta::{collect_commands, collect_events, Builder, ErrorHandlingMode, Event};

use crate::event_bridge::TauriEventSink;
use crate::events::AppCloseRequestedEvent;

/// Managed Tauri application state holding [`AppContext`], [`LocalApiManager`], and exit-guard flags.
pub struct AppState {
    pub work: cfm_app::work::WorkHub,
    pub ctx: Arc<AppContext>,
    pub local_api: Arc<LocalApiManager>,
    pub allow_close: Arc<AtomicBool>,
    pub exit_in_progress: Arc<AtomicBool>,
}

/// Registers the desktop IPC commands and typed application events.
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        .commands(collect_commands![
            // Bootstrap, App & Exit Guard
            commands::run_work,
            commands::work_history,
            commands::cancel_work,
            commands::read_migration_sheet,
            commands::assistant_chat,
            commands::get_app_bootstrap,
            commands::get_running_profile_ids,
            commands::shutdown_all_running_profiles,
            commands::confirm_app_exit,
            commands::hide_app_to_tray,
            // Vault (7)
            commands::get_vault_status,
            commands::unlock_vault,
            commands::lock_vault,
            commands::enable_master_password,
            commands::change_master_password,
            commands::disable_master_password,
            commands::set_idle_lock_minutes,
            // Profiles (9)
            commands::list_profiles,
            commands::get_profile_detail,
            commands::create_profile,
            commands::update_profile,
            commands::clone_profile,
            commands::move_profile_to_trash,
            commands::launch_profile,
            commands::stop_profile,
            commands::assign_profile_proxy,
            // Profile Accounts & 2FA (6)
            commands::list_profile_accounts,
            commands::upsert_profile_account,
            commands::delete_profile_account,
            commands::reveal_account_secret_notes,
            commands::get_profile_totp_codes,
            commands::parse_otpauth_uri,
            // Fingerprints, Cookies & Archives (6)
            commands::list_device_presets,
            commands::preview_fingerprint_preflight,
            commands::import_profile_cookies,
            commands::export_profile_cookies,
            commands::export_profile_archive,
            commands::import_profile_archive,
            // Storage Usage & Cache Cleanup (3)
            commands::inspect_storage_usage,
            commands::inspect_profile_disk_usage,
            commands::clean_profile_cache,
            // Groups & Tags (6)
            commands::list_groups,
            commands::upsert_group,
            commands::delete_group,
            commands::list_tags,
            commands::upsert_tag,
            commands::delete_tag,
            // Proxies (7)
            commands::list_proxies,
            commands::upsert_proxy,
            commands::delete_proxy,
            commands::batch_import_proxies,
            commands::check_proxy,
            commands::check_all_proxies,
            commands::get_proxy_usage,
            // Kernels (8)
            commands::list_installed_kernels,
            commands::fetch_remote_kernels,
            commands::download_kernel,
            commands::cancel_kernel_download,
            commands::import_offline_kernel,
            commands::register_custom_kernel,
            commands::set_active_kernel,
            commands::delete_kernel,
            // Extensions (9)
            commands::list_extensions,
            commands::import_extension_xpi,
            commands::import_chromium_extension,
            commands::set_extension_default,
            commands::set_extension_strict_integrity,
            commands::trust_extension_hash,
            commands::verify_extension_integrity,
            commands::delete_extension,
            commands::set_profile_extensions,
            // Trash (5)
            commands::list_trash_profiles,
            commands::restore_trash_profile,
            commands::purge_trash_profile,
            commands::empty_trash,
            commands::cleanup_expired_trash,
            // Settings, GeoIP, Backups & Recovery (11)
            commands::get_settings,
            commands::update_settings,
            commands::get_geoip_status,
            commands::import_geoip_mmdb,
            commands::list_db_backups,
            commands::create_db_backup_now,
            commands::open_recovery_center,
            commands::recovery_catalog,
            commands::recovery_preview,
            commands::recovery_restore,
            commands::recovery_reopen,
            // Zero-Trust Agents, Loopback Local API & Blind Vault (10)
            commands::get_local_api_status,
            commands::set_local_api_config,
            commands::list_agent_keys,
            commands::create_agent_key,
            commands::revoke_agent_key,
            commands::list_security_audit_logs,
            commands::list_human_takeovers,
            commands::resolve_human_takeover,
            commands::kill_all_agents,
            commands::blind_fill_profile_account,
        ])
        .events(collect_events![
            events::ProfileStatusChangedEvent,
            events::KernelDownloadProgressEvent,
            events::ProxyCheckProgressEvent,
            events::VaultStatusChangedEvent,
            events::KernelUaSyncedEvent,
            events::AppCloseRequestedEvent,
            events::HumanTakeoverUpdatedEvent,
        ])
        .error_handling(ErrorHandlingMode::Result)
        .disable_serde_phases()
        .dangerously_cast_bigints_to_number()
}

/// Exports generated TypeScript bindings (`apps/desktop/src/lib/bindings.ts`) to `path`,
/// ensuring pure LF endings and zero trailing whitespace on blank JSDoc comment lines.
pub fn export_bindings_to(path: &Path) -> Result<(), specta_typescript::Error> {
    specta_builder().export(Typescript::default(), path)?;
    if let Ok(raw) = std::fs::read_to_string(path) {
        let cleaned = raw.replace("\r\n", "\n").replace("\n * \n", "\n *\n");
        if cleaned != raw {
            let _ = std::fs::write(path, cleaned.as_bytes());
        }
    }
    Ok(())
}

/// Applies the embedded PE `icon.ico` resource (`32512`) to both `ICON_BIG` (Windows taskbar /
/// Alt+Tab) and `ICON_SMALL` (window chrome) on `window`.
///
/// `tauri-runtime-wry` 2.13 only invokes `tao`'s `set_window_icon` (`ICON_SMALL`) while `tao`
/// leaves `WNDCLASSEXW.hIcon` null and unsets `ICON_BIG` during creation, causing Windows 11
/// taskbars to fall back to the generic executable icon for undecorated windows.
#[cfg(target_os = "windows")]
fn apply_windows_taskbar_icon(window: &tauri::WebviewWindow<tauri::Wry>) {
    use windows_sys::Win32::Foundation::{HANDLE, HINSTANCE, HWND};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, GetWindowLongPtrW, LoadImageW, SendMessageW, SetClassLongPtrW,
        GCLP_HICON, GCLP_HICONSM, GWLP_HINSTANCE, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTSIZE,
        LR_SHARED, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, WM_SETICON,
    };

    const APP_ICON_RESOURCE_ID: usize = 32512;

    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    let hwnd: HWND = raw_hwnd.0;
    if hwnd.is_null() {
        return;
    }

    // SAFETY: `hwnd` is the live main Tauri top-level window on the setup thread.
    // `LR_SHARED` returns OS-owned shared HICON handles for resource ID 32512 that must
    // not be destroyed with `DestroyIcon`. `hinstance` MUST be non-null because passing NULL
    // with 32512 (`IDI_APPLICATION`) loads the generic Windows system icon instead.
    unsafe {
        let mut hinstance = GetWindowLongPtrW(hwnd, GWLP_HINSTANCE) as HINSTANCE;
        if hinstance.is_null() {
            hinstance = GetModuleHandleW(std::ptr::null()) as HINSTANCE;
        }
        if hinstance.is_null() {
            return;
        }
        let resource_name = APP_ICON_RESOURCE_ID as *const u16;
        let big_cx = GetSystemMetrics(SM_CXICON).max(32);
        let big_cy = GetSystemMetrics(SM_CYICON).max(32);
        let small_cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let small_cy = GetSystemMetrics(SM_CYSMICON).max(16);

        let load_icon = |cx: i32, cy: i32| -> HANDLE {
            let icon = LoadImageW(hinstance, resource_name, IMAGE_ICON, cx, cy, LR_SHARED);
            if !icon.is_null() {
                icon
            } else {
                LoadImageW(
                    hinstance,
                    resource_name,
                    IMAGE_ICON,
                    0,
                    0,
                    LR_SHARED | LR_DEFAULTSIZE,
                )
            }
        };

        let hicon_big = load_icon(big_cx, big_cy);
        if !hicon_big.is_null() {
            SetClassLongPtrW(hwnd, GCLP_HICON, hicon_big as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, hicon_big as isize);
        }

        let hicon_small = load_icon(small_cx, small_cy);
        if !hicon_small.is_null() {
            SetClassLongPtrW(hwnd, GCLP_HICONSM, hicon_small as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, hicon_small as isize);
        }
    }
}

/// Formats a strictly redacted startup failure message containing only the brand name
/// and machine-readable [`cfm_domain::ErrorCode`] (never paths, parameter values, or secrets).
#[cfg(any(target_os = "windows", test))]
fn format_startup_error_message(code: cfm_domain::ErrorCode) -> String {
    let brand = cfm_domain::BrandConfig::embedded();
    format!(
        "{} failed to start.\n\nError code: {}",
        brand.app_name,
        code.as_str()
    )
}

#[cfg(target_os = "windows")]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16()
        .filter(|&u| u != 0)
        .chain(std::iter::once(0))
        .collect()
}

/// Shows a native Win32 error dialog on Windows startup failure so release builds
/// (`windows_subsystem = "windows"`, no attached console) never vanish silently.
#[cfg(target_os = "windows")]
fn show_windows_startup_error_dialog(code: cfm_domain::ErrorCode) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let title = to_wide_null(&cfm_domain::BrandConfig::embedded().app_name);
    let body = to_wide_null(&format_startup_error_message(code));
    // SAFETY: Both `title` and `body` are valid NUL-terminated UTF-16 buffers live for the
    // duration of the synchronous `MessageBoxW` call; a null `HWND` opens an unowned dialog.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// This state exists only in the standalone recovery process.
pub struct RecoveryState {
    paths: Result<cfm_storage::DataRootPaths, cfm_domain::AppError>,
    operation: Arc<std::sync::Mutex<()>>,
}

fn run_recovery(startup_failed: bool) {
    let brand = cfm_domain::BrandConfig::embedded();
    let paths = cfm_storage::DataRootResolver::resolve_default(None, None, &brand.data_dir_name)
        .map(|data| cfm_storage::DataRootPaths::new(data.root));
    let mut context = tauri::generate_context!();
    let window = &mut context.config_mut().app.windows[0];
    window.decorations = true;
    window.url = tauri::WebviewUrl::App(
        if startup_failed {
            "index.html?recovery=startup"
        } else {
            "index.html?recovery=manual"
        }
        .into(),
    );
    let operation = Arc::new(std::sync::Mutex::new(()));
    let result = tauri::Builder::default()
        .manage(RecoveryState {
            paths,
            operation: operation.clone(),
        })
        .invoke_handler(tauri::generate_handler![
            commands::recovery_catalog,
            commands::recovery_preview,
            commands::recovery_restore,
            commands::recovery_reopen,
        ])
        .on_window_event(move |_, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if operation.try_lock().is_err() {
                    api.prevent_close();
                }
            }
        })
        .run(context);
    if result.is_err() {
        eprintln!("failed to open recovery window");
        #[cfg(target_os = "windows")]
        show_windows_startup_error_dialog(cfm_domain::ErrorCode::InternalError);
    }
}

/// Launches the Onigiri Tauri v2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use cfm_domain::ErrorCode;
    if std::env::args_os().skip(1).any(|arg| arg == "--recovery") {
        return run_recovery(false);
    }
    let ctx = match AppContext::open(AppInitOptions::default()) {
        Ok(c) => c,
        Err(err)
            if matches!(
                err.code,
                ErrorCode::DatabaseError
                    | ErrorCode::DatabaseMigrationFailed
                    | ErrorCode::BackupFailed
            ) =>
        {
            return run_recovery(true);
        }
        Err(err) => {
            eprintln!("failed to initialize Onigiri context: {err}");
            #[cfg(target_os = "windows")]
            if !cfg!(debug_assertions) {
                show_windows_startup_error_dialog(err.code);
            }
            std::process::exit(1);
        }
    };

    let builder = specta_builder();
    let invoke_handler = builder.invoke_handler();
    let setup_ctx = Arc::clone(&ctx);
    let local_api = Arc::new(LocalApiManager::new());
    let setup_local_api = Arc::clone(&local_api);

    let app_state = AppState {
        work: Default::default(),
        ctx,
        local_api,
        allow_close: Arc::new(AtomicBool::new(false)),
        exit_in_progress: Arc::new(AtomicBool::new(false)),
    };

    let run_res = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(app_state)
        .invoke_handler(invoke_handler)
        .setup(move |app| {
            builder.mount_events(app);
            #[cfg(target_os = "windows")]
            if let Some(main_window) = app.get_webview_window("main") {
                apply_windows_taskbar_icon(&main_window);
            }
            setup_ctx
                .events()
                .add_sink(Arc::new(TauriEventSink::new(app.handle().clone())));

            let maintenance_ctx = Arc::clone(&setup_ctx);
            let maintenance_api = Arc::clone(&setup_local_api);
            tauri::async_runtime::spawn(async move {
                maintenance_ctx.ensure_idle_monitor_started();
                maintenance_ctx.run_startup_maintenance().await;
                if let Ok(settings) = maintenance_ctx.settings_service().get_settings() {
                    if settings.local_api_enabled {
                        if let Err(err) = maintenance_api
                            .sync(&maintenance_ctx, true, settings.local_api_port)
                            .await
                        {
                            tracing::warn!(
                                target: "onigiri",
                                error_code = err.code.as_str(),
                                port = settings.local_api_port,
                                "failed to auto-start loopback Local API server"
                            );
                        }
                    }
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                let state = window.state::<AppState>();
                if state.allow_close.load(Ordering::SeqCst) {
                    return;
                }
                api.prevent_close();
                if state.exit_in_progress.load(Ordering::SeqCst) {
                    return;
                }
                // Even with no running profiles, X / Alt+F4 must not silently discard edits.
                let running = state.ctx.running_profiles_for_close_guard();
                let payload = AppCloseRequestedEvent(cfm_domain::events::AppCloseRequested {
                    running_count: running.len() as u32,
                    running_profile_names: running,
                    can_background: cfg!(target_os = "windows"),
                });
                let _ = payload.emit(window.app_handle());
            }
        })
        .run(tauri::generate_context!());

    if let Err(err) = run_res {
        tracing::error!(
            target: "onigiri",
            error = %err,
            "tauri application terminated with error"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use cfm_domain::{BrandConfig, ErrorCode};
    use tempfile::TempDir;

    use super::*;

    fn committed_bindings_path() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/lib/bindings.ts")
    }

    fn normalize_newlines(s: &str) -> String {
        s.replace("\r\n", "\n")
    }

    #[test]
    fn bindings_ts_matches_generated_output() {
        let committed_path = committed_bindings_path();
        if std::env::var("CFM_UPDATE_BINDINGS").as_deref() == Ok("1") {
            if let Some(parent) = committed_path.parent() {
                fs::create_dir_all(parent).expect("create bindings parent dir");
            }
            export_bindings_to(&committed_path).expect("export bindings.ts");
        }

        let tmp = TempDir::new().expect("tempdir");
        let generated_path = tmp.path().join("bindings.ts");
        export_bindings_to(&generated_path).expect("export bindings to tempdir");

        let generated =
            normalize_newlines(&fs::read_to_string(&generated_path).expect("read generated"));
        let committed = normalize_newlines(
            &fs::read_to_string(&committed_path).expect(
                "apps/desktop/src/lib/bindings.ts missing; run CFM_UPDATE_BINDINGS=1 cargo test -p onigiri bindings_ts_matches_generated_output",
            ),
        );

        assert_eq!(
            committed, generated,
            "apps/desktop/src/lib/bindings.ts is out of sync; run CFM_UPDATE_BINDINGS=1 cargo test -p onigiri bindings_ts_matches_generated_output"
        );
    }

    #[test]
    fn bindings_ts_contains_all_97_commands_7_events_and_55_error_codes() {
        let tmp = TempDir::new().expect("tempdir");
        let generated_path = tmp.path().join("bindings.ts");
        export_bindings_to(&generated_path).expect("export bindings");
        let content = fs::read_to_string(&generated_path).expect("read generated");

        let required_commands = [
            // Bootstrap & App (3) + Exit Guard (2)
            "run_work",
            "work_history",
            "cancel_work",
            "read_migration_sheet",
            "assistant_chat",
            "get_app_bootstrap",
            "get_running_profile_ids",
            "shutdown_all_running_profiles",
            "confirm_app_exit",
            "hide_app_to_tray",
            // Vault (7)
            "get_vault_status",
            "unlock_vault",
            "lock_vault",
            "enable_master_password",
            "change_master_password",
            "disable_master_password",
            "set_idle_lock_minutes",
            // Profiles (9)
            "list_profiles",
            "get_profile_detail",
            "create_profile",
            "update_profile",
            "clone_profile",
            "move_profile_to_trash",
            "launch_profile",
            "stop_profile",
            "assign_profile_proxy",
            // Accounts & 2FA (6)
            "list_profile_accounts",
            "upsert_profile_account",
            "delete_profile_account",
            "reveal_account_secret_notes",
            "get_profile_totp_codes",
            "parse_otpauth_uri",
            // Fingerprints, Cookies, Archives (6)
            "list_device_presets",
            "preview_fingerprint_preflight",
            "import_profile_cookies",
            "export_profile_cookies",
            "export_profile_archive",
            "import_profile_archive",
            // Storage Usage & Cache Cleanup (3)
            "inspect_storage_usage",
            "inspect_profile_disk_usage",
            "clean_profile_cache",
            // Groups & Tags (6)
            "list_groups",
            "upsert_group",
            "delete_group",
            "list_tags",
            "upsert_tag",
            "delete_tag",
            // Proxies (7)
            "list_proxies",
            "upsert_proxy",
            "delete_proxy",
            "batch_import_proxies",
            "check_proxy",
            "check_all_proxies",
            "get_proxy_usage",
            // Kernels (8)
            "list_installed_kernels",
            "fetch_remote_kernels",
            "download_kernel",
            "cancel_kernel_download",
            "import_offline_kernel",
            "register_custom_kernel",
            "set_active_kernel",
            "delete_kernel",
            // Extensions (9)
            "list_extensions",
            "import_extension_xpi",
            "import_chromium_extension",
            "set_extension_default",
            "set_extension_strict_integrity",
            "trust_extension_hash",
            "verify_extension_integrity",
            "delete_extension",
            "set_profile_extensions",
            // Trash (5)
            "list_trash_profiles",
            "restore_trash_profile",
            "purge_trash_profile",
            "empty_trash",
            "cleanup_expired_trash",
            // Settings, GeoIP, Backups (6)
            "get_settings",
            "update_settings",
            "get_geoip_status",
            "import_geoip_mmdb",
            "list_db_backups",
            "create_db_backup_now",
            "open_recovery_center",
            "recovery_catalog",
            "recovery_preview",
            "recovery_restore",
            "recovery_reopen",
            // Zero-Trust Agents, Loopback Local API & Blind Vault (10)
            "get_local_api_status",
            "set_local_api_config",
            "list_agent_keys",
            "create_agent_key",
            "revoke_agent_key",
            "list_security_audit_logs",
            "list_human_takeovers",
            "resolve_human_takeover",
            "kill_all_agents",
            "blind_fill_profile_account",
        ];
        assert_eq!(required_commands.len(), 97);
        for cmd in required_commands {
            let needle = format!("\"{cmd}\"");
            assert!(
                content.contains(&needle),
                "missing IPC command {needle} in bindings.ts"
            );
        }

        let required_events = [
            "onigiri://profile-status-changed",
            "onigiri://kernel-download-progress",
            "onigiri://proxy-check-progress",
            "onigiri://vault-status-changed",
            "onigiri://kernel-ua-synced",
            "onigiri://app-close-requested",
            "onigiri://human-takeover-updated",
        ];
        for ev in required_events {
            let needle = format!("\"{ev}\"");
            assert!(
                content.contains(&needle),
                "missing event {needle} in bindings.ts"
            );
        }

        assert_eq!(ErrorCode::ALL.len(), 55);
        for code in ErrorCode::ALL {
            let needle = format!("\"{}\"", code.as_str());
            assert!(
                content.contains(&needle),
                "missing ErrorCode {needle} in bindings.ts"
            );
        }

        // Verify typed Result error handling & zero _Serialize/_Deserialize serde-phase bloat
        assert!(content.contains("typedError"));
        assert!(!content.contains("_Serialize"));
        assert!(!content.contains("_Deserialize"));
        assert!(!content.contains("@tauri-apps/api/mocks"));
    }

    #[test]
    fn tauri_conf_matches_brand_toml() {
        let conf_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
        let raw = fs::read_to_string(&conf_path).expect("read tauri.conf.json");
        let conf: serde_json::Value = serde_json::from_str(&raw).expect("parse tauri.conf.json");
        let brand = BrandConfig::embedded();

        assert_eq!(conf["productName"].as_str(), Some(brand.app_name.as_str()));
        assert_eq!(conf["identifier"].as_str(), Some(brand.app_id.as_str()));
        assert_eq!(
            conf["mainBinaryName"].as_str(),
            Some(brand.binary_name.as_str())
        );
        assert_eq!(
            conf["app"]["windows"][0]["title"].as_str(),
            Some(brand.app_name.as_str())
        );
    }

    #[test]
    fn capabilities_enforce_least_privilege() {
        let cap_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("capabilities/default.json");
        let raw = fs::read_to_string(&cap_path).expect("read capabilities/default.json");
        let cap: serde_json::Value = serde_json::from_str(&raw).expect("parse capabilities");
        let perms: Vec<&str> = cap["permissions"]
            .as_array()
            .expect("permissions array")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();

        assert!(perms.contains(&"core:default"));
        assert!(perms.contains(&"core:window:allow-close"));
        assert!(perms.contains(&"dialog:default"));
        assert!(perms.contains(&"opener:default"));
        assert!(perms.contains(&"clipboard-manager:allow-write-text"));

        for perm in &perms {
            assert!(
                !perm.starts_with("shell:"),
                "forbidden shell permission: {perm}"
            );
            assert!(!perm.starts_with("fs:"), "forbidden fs permission: {perm}");
            assert!(
                !perm.contains("read-text") && !perm.contains("read-image"),
                "forbidden clipboard read permission: {perm}"
            );
        }
    }

    #[test]
    fn tauri_conf_csp_allows_only_local_tauri_ipc_connect_src() {
        let conf_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tauri.conf.json");
        let raw = fs::read_to_string(&conf_path).expect("read tauri.conf.json");
        let conf: serde_json::Value = serde_json::from_str(&raw).expect("parse tauri.conf.json");
        let csp = conf["app"]["security"]["csp"]
            .as_str()
            .expect("app.security.csp must be set");

        let connect_src_tokens: Vec<&str> = csp
            .split(';')
            .map(str::trim)
            .find_map(|directive| directive.strip_prefix("connect-src "))
            .expect("CSP must declare connect-src for Tauri v2 custom-protocol IPC")
            .split_whitespace()
            .collect();

        assert_eq!(
            connect_src_tokens,
            vec![
                "'self'",
                "ipc:",
                "http://ipc.localhost",
                "https://ipc.localhost"
            ],
            "connect-src must permit strictly local Tauri v2 IPC origins and zero external hosts"
        );
        assert!(
            !csp.contains('*'),
            "wildcard origin forbidden in CSP: {csp}"
        );
        assert!(
            !csp.contains("unsafe-eval"),
            "unsafe-eval forbidden in CSP: {csp}"
        );
    }

    #[test]
    fn no_unused_or_unregistered_tauri_commands() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let commands_dir = manifest_dir.join("src/commands");
        let mut command_files: Vec<PathBuf> = fs::read_dir(&commands_dir)
            .expect("read src/commands dir")
            .filter_map(|entry| {
                let path = entry.expect("dir entry").path();
                (path.extension().and_then(|e| e.to_str()) == Some("rs")).then_some(path)
            })
            .collect();
        command_files.sort();

        let bindings_src = fs::read_to_string(manifest_dir.join("../src/lib/bindings.ts"))
            .expect("read apps/desktop/src/lib/bindings.ts");
        let api_src = fs::read_to_string(manifest_dir.join("../src/lib/api.ts"))
            .expect("read apps/desktop/src/lib/api.ts");

        // Every #[tauri::command] function in src/commands/*.rs must be registered in
        // specta_builder() (present as __TAURI_INVOKE(...) in bindings.ts) AND wrapped in
        // apps/desktop/src/lib/api.ts.
        let mut defined_commands = Vec::new();
        for cmd_file in &command_files {
            let commands_src = fs::read_to_string(cmd_file).expect("read command source file");
            let mut saw_tauri_command_attr = false;
            for line in commands_src.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("#[tauri::command") {
                    assert!(
                        !saw_tauri_command_attr,
                        "previous #[tauri::command] in {} was not followed by a parsed fn signature before: {trimmed}",
                        cmd_file.display()
                    );
                    saw_tauri_command_attr = true;
                    continue;
                }
                if saw_tauri_command_attr {
                    if trimmed.starts_with("#[") || trimmed.starts_with("//") || trimmed.is_empty()
                    {
                        continue;
                    }
                    let after_fn = trimmed
                        .strip_prefix("pub async fn ")
                        .or_else(|| trimmed.strip_prefix("pub fn "))
                        .or_else(|| trimmed.strip_prefix("pub(crate) async fn "))
                        .or_else(|| trimmed.strip_prefix("pub(crate) fn "))
                        .or_else(|| trimmed.strip_prefix("async fn "))
                        .or_else(|| trimmed.strip_prefix("fn "));
                    if let Some(rest) = after_fn {
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        assert!(
                            !name.is_empty(),
                            "failed to parse command name from: {trimmed}"
                        );
                        defined_commands.push(name);
                        saw_tauri_command_attr = false;
                    }
                }
            }
            assert!(
                !saw_tauri_command_attr,
                "unparsed trailing #[tauri::command] attribute in {}",
                cmd_file.display()
            );
        }

        assert!(
            !defined_commands.is_empty(),
            "expected #[tauri::command] functions in src/commands/*.rs"
        );
        let registered_invoke_count = bindings_src.matches("__TAURI_INVOKE(\"").count();
        assert_eq!(
            defined_commands.len(),
            registered_invoke_count,
            "mismatch between #[tauri::command] definitions ({}) and __TAURI_INVOKE entries in bindings.ts ({registered_invoke_count})",
            defined_commands.len()
        );

        let to_camel = |snake: &str| -> String {
            let mut out = String::with_capacity(snake.len());
            let mut upper_next = false;
            for ch in snake.chars() {
                if ch == '_' {
                    upper_next = true;
                } else if upper_next {
                    out.push(ch.to_ascii_uppercase());
                    upper_next = false;
                } else {
                    out.push(ch);
                }
            }
            out
        };

        let mut unregistered = Vec::new();
        let mut unwrapped = Vec::new();
        for cmd in &defined_commands {
            let invoke_needle = format!("__TAURI_INVOKE(\"{cmd}\"");
            if !bindings_src.contains(&invoke_needle) {
                unregistered.push(cmd.as_str());
            }
            let camel = to_camel(cmd);
            let call_needle = format!("commands.{camel}(");
            if !api_src.contains(&call_needle) {
                unwrapped.push(cmd.as_str());
            }
        }

        assert!(
            unregistered.is_empty(),
            "found #[tauri::command] functions missing from specta_builder()/bindings.ts: {unregistered:?}"
        );
        assert!(
            unwrapped.is_empty(),
            "found registered Tauri commands not wrapped in apps/desktop/src/lib/api.ts: {unwrapped:?}"
        );
    }

    #[test]
    fn startup_error_message_includes_brand_and_redacted_code_only() {
        let brand = BrandConfig::embedded();
        let msg = format_startup_error_message(ErrorCode::DataRootUnwritable);
        assert!(msg.contains(&brand.app_name));
        assert!(msg.contains("DATA_ROOT_UNWRITABLE"));
        assert!(!msg.contains("C:\\"));
        assert!(!msg.contains('/'));
    }
}
