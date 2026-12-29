//! Pure-Rust dual-core browser direct-drive runtime (`F027–F032` + Chromium/CDP):
//! - `CAMOU_CONFIG_1..N` / `CAMOU_PREFS_1..N` UTF-8 & ASCII env chunking
//! - Idempotent Manager-controlled `user.js` & Linux `FONTCONFIG_FILE`
//! - Dual exclusive profile leases (`profile.lock` + SQLite `profile_leases` + `sysinfo` zombie self-healing)
//! - Shared cross-platform process-tree supervision (Windows Job Object / Unix process group)
//! - `CamoufoxEngine` (`BrowserEngine` implementation + `F031` preflight launch orchestrator)
//! - `ChromiumEngine` (`BrowserEngine` implementation + loopback CDP endpoint & cookie sync)
//! - Loopback-only `CdpClient` backed by `tokio-tungstenite` (zero TLS, no `Origin` header)
//! - Schema-adaptive native Firefox `cookies.sqlite` v17 I/O with atomic `.bak` rollback

mod browser_theme;
pub mod camoufox;
pub mod cdp;
pub mod chromium;
pub mod cookies;
pub mod env_chunk;
pub mod lease;
pub mod platform;
pub mod process;
pub mod user_js;
pub mod window_geometry;

use cfm_domain::models::{
    ExtensionIntegrityState, ExtensionIntegrityStatus, ExtensionRecord, HostHardwareLimits,
};
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::paths::DataRootPaths;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, System};

pub use camoufox::{
    validate_startup_urls, CamoufoxEngine, LaunchProfileRequest, LaunchProfileResult,
    ResolvedKernel,
};
pub use cdp::{
    parse_devtools_active_port, validate_loopback_ws_url, wait_for_devtools_active_port,
    BlindFillOutcome, BlindFillPayload, BlindFillSelectors, CdpClient, CDP_MAX_FRAME_SIZE_BYTES,
    CDP_MAX_MESSAGE_SIZE_BYTES, DEFAULT_CDP_TIMEOUT, DEVTOOLS_ACTIVE_PORT_FILENAME,
    DEVTOOLS_POLL_INTERVAL,
};
pub use chromium::{
    deserialize_cookie_snapshot, serialize_cookie_snapshot, ChromiumEngine,
    COOKIE_SNAPSHOT_SCHEMA_VERSION, MAX_COOKIE_SNAPSHOT_BYTES,
};
pub use cookies::{
    FirefoxCookieStore, NormalizedCookie, DEFAULT_SESSION_COOKIE_LIFETIME_SECS,
    FIREFOX_COOKIES_SCHEMA_VERSION, MAX_COOKIE_LIFETIME_SECS, SAMESITE_LAX, SAMESITE_NONE,
    SAMESITE_STRICT, SAMESITE_UNSET, SCHEME_HTTP, SCHEME_HTTPS, SCHEME_HTTP_AND_HTTPS,
};
pub use env_chunk::{
    chunk_camou_config, chunk_camou_config_for_host, chunk_camou_prefs, chunk_camou_prefs_for_host,
    chunk_utf8_env_vars, collect_camou_env_keys_to_remove, encode_camou_prefs_ascii,
    host_max_chunk_bytes, is_camou_managed_env_key, sanitize_camou_env, CAMOU_CONFIG_LEGACY_KEY,
    CAMOU_CONFIG_PREFIX, CAMOU_PREFS_LEGACY_KEY, CAMOU_PREFS_PREFIX, POSIX_MAX_CHUNK_BYTES,
    WINDOWS_MAX_CHUNK_BYTES,
};
pub use lease::{
    LeaseGuard, LeaseManager, ProcessInspector, ProcessLiveness, SysinfoProcessInspector,
};
pub use platform::{
    configure_command_for_process_tree, primary_monitor_logical_work_area,
    primary_monitor_scale_factor, ProcessTreeHandle, ScreenWorkArea,
};
pub use process::{ProcessSupervisor, SpawnAttachments, StatusCallback};
pub use user_js::{
    merge_managed_user_js, render_managed_user_js_block, render_managed_user_js_block_with_options,
    write_controlled_user_js, write_controlled_user_js_with_options, write_linux_fontconfig,
    xml_escape_text, MANAGED_BLOCK_BEGIN, MANAGED_BLOCK_END,
};
pub use window_geometry::{
    resolve_launch_window_size, sync_xulstore_window_geometry, WindowSize, BROWSER_XHTML_URI,
    MAIN_WINDOW_ID, XULSTORE_FILENAME,
};

const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;

/// Queries the host machine's physical upper bounds (`logical_cores >= 1`, `total_memory_gb >= 1`
/// rounded down to whole GiB) via `sysinfo`.
pub fn host_hardware_limits() -> HostHardwareLimits {
    let fallback_cores = std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
        .unwrap_or(1)
        .max(1);

    match System::new() {
        Ok(mut sys) => {
            sys.refresh_cpu_list(CpuRefreshKind::nothing());
            sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
            let detected_cores = u32::try_from(sys.cpus().len()).unwrap_or(u32::MAX);
            let logical_cores = if detected_cores > 0 {
                detected_cores
            } else {
                fallback_cores
            };
            let total_gib = u32::try_from(sys.total_memory() / BYTES_PER_GIB).unwrap_or(u32::MAX);
            HostHardwareLimits {
                logical_cores: logical_cores.max(1),
                total_memory_gb: total_gib.max(1),
            }
        }
        Err(_) => HostHardwareLimits {
            logical_cores: fallback_cores,
            total_memory_gb: 1,
        },
    }
}

/// Verifies on-disk `tree_sha256` integrity of all extensions attached to a profile prior to launch.
///
/// - If any extension with `strict_integrity == true` reports `Mismatch`, `Missing`, or `Error`,
///   blocks launch with `ErrorCode::InvalidAddonManifest` (`reason = "extension_integrity_mismatch"`,
///   `extension = ext.name`).
/// - Returns all non-`Verified` statuses (`Mismatch`, `Missing`, `Unrecorded`, `Error`) as
///   structured warnings for non-strict extensions (and `Unrecorded` legacy extensions).
pub fn verify_profile_extensions_pre_launch(
    paths: &DataRootPaths,
    extensions: &[ExtensionRecord],
) -> AppResult<Vec<ExtensionIntegrityStatus>> {
    let mut warnings = Vec::new();
    for ext in extensions {
        let status = cfm_storage::verify_extension_integrity(paths, ext)?;
        if ext.strict_integrity
            && matches!(
                status.state,
                ExtensionIntegrityState::Mismatch
                    | ExtensionIntegrityState::Missing
                    | ExtensionIntegrityState::Error
            )
        {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "extension_integrity_mismatch")
                .with_param("extension", ext.name.clone()));
        }
        if status.state != ExtensionIntegrityState::Verified {
            warnings.push(status);
        }
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use cfm_domain::models::EngineKind;
    use uuid::Uuid;

    use super::*;

    fn make_extension_record(
        name: &str,
        dir_rel_path: &str,
        tree_sha256: Option<String>,
        strict_integrity: bool,
    ) -> ExtensionRecord {
        ExtensionRecord {
            id: Uuid::new_v4(),
            addon_id: format!("ext-{name}@example.test"),
            name: name.to_string(),
            version: "1.0.0".to_string(),
            icon_rel_path: None,
            dir_rel_path: dir_rel_path.to_string(),
            engine_kind: EngineKind::Chromium,
            xpi_sha256: None,
            tree_sha256,
            strict_integrity,
            enabled_by_default: false,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        }
    }

    #[test]
    fn host_hardware_limits_reports_at_least_one_core_and_one_gib() {
        let limits = host_hardware_limits();
        assert!(limits.logical_cores >= 1);
        assert!(limits.total_memory_gb >= 1);
    }

    #[test]
    fn verify_profile_extensions_pre_launch_blocks_strict_and_warns_non_strict() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");

        let ok_dir = paths.extensions_dir().join("ext-ok");
        fs::create_dir_all(&ok_dir).expect("mkdir ok");
        fs::write(ok_dir.join("manifest.json"), b"{}").expect("write ok");
        let ok_hash = cfm_storage::compute_extension_tree_sha256(&ok_dir).expect("hash ok");

        let tampered_dir = paths.extensions_dir().join("ext-tampered");
        fs::create_dir_all(&tampered_dir).expect("mkdir tampered");
        fs::write(tampered_dir.join("manifest.json"), b"{\"v\":1}").expect("write v1");
        let orig_hash = cfm_storage::compute_extension_tree_sha256(&tampered_dir).expect("hash v1");
        fs::write(tampered_dir.join("manifest.json"), b"{\"v\":2}").expect("tamper v2");

        let unrec_dir = paths.extensions_dir().join("ext-unrecorded");
        fs::create_dir_all(&unrec_dir).expect("mkdir unrec");
        fs::write(unrec_dir.join("manifest.json"), b"{}").expect("write unrec");

        let verified_ext =
            make_extension_record("GoodExt", "extensions/ext-ok", Some(ok_hash), true);
        let warn_tampered = make_extension_record(
            "WarnTampered",
            "extensions/ext-tampered",
            Some(orig_hash.clone()),
            false,
        );
        let warn_missing = make_extension_record(
            "WarnMissing",
            "extensions/ext-missing",
            Some("0".repeat(64)),
            false,
        );
        let warn_unrecorded =
            make_extension_record("LegacyExt", "extensions/ext-unrecorded", None, true);

        let warnings = verify_profile_extensions_pre_launch(
            &paths,
            &[
                verified_ext.clone(),
                warn_tampered.clone(),
                warn_missing.clone(),
                warn_unrecorded.clone(),
            ],
        )
        .expect("non-strict mismatches and unrecorded must warn without blocking");

        assert_eq!(warnings.len(), 3);
        assert_eq!(warnings[0].extension_id, warn_tampered.id);
        assert_eq!(warnings[0].state, ExtensionIntegrityState::Mismatch);
        assert_eq!(warnings[1].extension_id, warn_missing.id);
        assert_eq!(warnings[1].state, ExtensionIntegrityState::Missing);
        assert_eq!(warnings[2].extension_id, warn_unrecorded.id);
        assert_eq!(warnings[2].state, ExtensionIntegrityState::Unrecorded);

        // Strict mismatch MUST block with InvalidAddonManifest
        let strict_tampered = make_extension_record(
            "StrictWallet",
            "extensions/ext-tampered",
            Some(orig_hash),
            true,
        );
        let err = verify_profile_extensions_pre_launch(&paths, &[verified_ext, strict_tampered])
            .expect_err("strict mismatch must block");
        assert_eq!(err.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("extension_integrity_mismatch")
        );
        assert_eq!(
            err.params.get("extension").map(String::as_str),
            Some("StrictWallet")
        );

        // Strict missing MUST also block
        let strict_missing = make_extension_record(
            "StrictMissing",
            "extensions/ext-missing",
            Some("0".repeat(64)),
            true,
        );
        let err_missing = verify_profile_extensions_pre_launch(&paths, &[strict_missing])
            .expect_err("strict missing must block");
        assert_eq!(err_missing.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err_missing.params.get("extension").map(String::as_str),
            Some("StrictMissing")
        );

        // Strict error (path traversal / invalid rel path) MUST also block
        let strict_error = make_extension_record(
            "StrictEscape",
            "extensions/../escape",
            Some("0".repeat(64)),
            true,
        );
        let err_escape = verify_profile_extensions_pre_launch(&paths, &[strict_error])
            .expect_err("strict error must block");
        assert_eq!(err_escape.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err_escape.params.get("extension").map(String::as_str),
            Some("StrictEscape")
        );
    }
}
