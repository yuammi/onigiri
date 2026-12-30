//! Thin Tauri v2 + `tauri-specta` IPC command adapter for the desktop manager
//! (`F036` + dual-core Chromium, storage inspection/cleanup, extension integrity, and Zero-Trust
//! Local API / Agent Control Plane / Blind Vault autofill).
//!
//! All commands live in this submodule (never at crate root `src/lib.rs`) to avoid `E0255`
//! `#[macro_export]` name collisions between `#[tauri::command]` and `#[specta::specta]`.

use std::sync::atomic::Ordering;

use cfm_app::{
    AccountTotpEntry, AppBootstrap, AssignProxyResult, BlindFillAccountRequest,
    BlindFillAccountResponse, CleanupTrashResult, CloneProfileOptions, CreateAgentKeyRequest,
    CreateProfileRequest, CreatedAgentKeyResponse, ExportProfileArchiveOptions,
    FingerprintPreflightPreview, GeneralSettings, ImportProfileArchiveResponse,
    KillAllAgentsResult, LaunchOptions, LaunchProfileResponse, ListProfilesFilter,
    LocalApiStatusResponse, ProfileDetailResponse, ProfileExtensionState, ProfileListItem,
    ScreenWorkArea, UpdateProfileRequest, UpdateSettingsPatch, UpsertGroupRequest,
    UpsertProfileAccountRequest, UpsertProxyRequest, UpsertTagRequest,
};
use cfm_domain::events::KernelUaSynced;
use cfm_domain::models::{
    AgentKeyRecord, AuditLogFilter, BackupInfo, ChromiumDialect, CleanCacheResult, CookieFormat,
    CookieImportMode, CookieImportStats, EngineKind, ExtensionIntegrityStatus, ExtensionRecord,
    Group, GroupWithCount, HumanTakeoverRequest, KernelRecord, ParsedOtpAuth, Profile,
    ProfileAccount, ProfileDiskUsage, ProxyHealthReport, ProxyNode, ProxyUsage,
    SecurityAuditLogEntry, StorageUsageReport, Tag, TagWithCount, TargetOs, TrashProfileEntry,
    VaultStatus,
};
use cfm_domain::{AppError, ErrorCode};
use cfm_fingerprint::DevicePresetSummary;
use cfm_kernel::RemoteKernelRelease;
use cfm_proxy::{BatchImportProxyResult, GeoIpStatus};
use cfm_storage::CfmpExportSummary;
use tauri::{Manager, State, Window};
use uuid::Uuid;

use crate::AppState;

// ============================================================================
// Bootstrap, App Lifecycle & Manager Exit Guard
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn get_app_bootstrap(state: State<'_, AppState>) -> Result<AppBootstrap, AppError> {
    state.ctx.settings_service().get_app_bootstrap()
}

#[tauri::command]
#[specta::specta]
pub async fn get_running_profile_ids(state: State<'_, AppState>) -> Result<Vec<Uuid>, AppError> {
    Ok(state.ctx.profile_service().get_running_profile_ids().await)
}

#[tauri::command]
#[specta::specta]
pub async fn shutdown_all_running_profiles(state: State<'_, AppState>) -> Result<u32, AppError> {
    state
        .ctx
        .profile_service()
        .shutdown_all_running_profiles()
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn confirm_app_exit(
    window: Window,
    state: State<'_, AppState>,
    stop_running: bool,
) -> Result<(), AppError> {
    if state
        .exit_in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }

    state.local_api.stop().await;

    let teardown_res = if stop_running {
        state.ctx.shutdown().await
    } else {
        state.ctx.detach_and_cancel_background().await
    };
    if let Err(err) = teardown_res {
        state.allow_close.store(false, Ordering::SeqCst);
        state.exit_in_progress.store(false, Ordering::SeqCst);
        return Err(err);
    }

    state.allow_close.store(true, Ordering::SeqCst);
    if window.destroy().is_err() {
        state.allow_close.store(false, Ordering::SeqCst);
        state.exit_in_progress.store(false, Ordering::SeqCst);
        return Err(
            AppError::new(ErrorCode::InternalError).with_param("detail", "window_destroy_failed")
        );
    }
    // Explicitly terminate the manager even if a notification icon exists.
    window.app_handle().exit(0);
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn hide_app_to_tray(
    window: Window,
    state: State<'_, AppState>,
    restore_label: String,
    quit_label: String,
) -> Result<(), AppError> {
    if window.label() != "main" || state.exit_in_progress.load(Ordering::SeqCst) {
        return Err(
            AppError::new(ErrorCode::InternalError).with_param("detail", "window_unavailable")
        );
    }
    #[cfg(target_os = "windows")]
    {
        crate::tray::hide(&window, &restore_label, &quit_label)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (restore_label, quit_label);
        Err(AppError::new(ErrorCode::InternalError).with_param("detail", "tray_not_supported"))
    }
}

// ============================================================================
// Vault / Security (7 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatus, AppError> {
    Ok(state.ctx.vault_service().get_vault_status())
}

#[tauri::command]
#[specta::specta]
pub async fn unlock_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<VaultStatus, AppError> {
    state.ctx.vault_service().unlock_vault(password)
}

#[tauri::command]
#[specta::specta]
pub async fn lock_vault(state: State<'_, AppState>) -> Result<VaultStatus, AppError> {
    state.ctx.vault_service().lock_vault()
}

#[tauri::command]
#[specta::specta]
pub async fn enable_master_password(
    state: State<'_, AppState>,
    password: String,
) -> Result<VaultStatus, AppError> {
    state.ctx.vault_service().enable_master_password(password)
}

#[tauri::command]
#[specta::specta]
pub async fn change_master_password(
    state: State<'_, AppState>,
    current: String,
    next: String,
) -> Result<VaultStatus, AppError> {
    state
        .ctx
        .vault_service()
        .change_master_password(current, next)
}

#[tauri::command]
#[specta::specta]
pub async fn disable_master_password(
    state: State<'_, AppState>,
    current: String,
) -> Result<VaultStatus, AppError> {
    state.ctx.vault_service().disable_master_password(current)
}

#[tauri::command]
#[specta::specta]
pub async fn set_idle_lock_minutes(
    state: State<'_, AppState>,
    minutes: Option<u32>,
) -> Result<VaultStatus, AppError> {
    state.ctx.vault_service().set_idle_lock_minutes(minutes)
}

// ============================================================================
// Profiles (9 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_profiles(
    state: State<'_, AppState>,
    filter: Option<ListProfilesFilter>,
) -> Result<Vec<ProfileListItem>, AppError> {
    state.ctx.profile_service().list_profiles(filter)
}

#[tauri::command]
#[specta::specta]
pub async fn get_profile_detail(
    state: State<'_, AppState>,
    id: Uuid,
) -> Result<ProfileDetailResponse, AppError> {
    state.ctx.profile_service().get_profile_detail(id)
}

#[tauri::command]
#[specta::specta]
pub async fn create_profile(
    state: State<'_, AppState>,
    req: CreateProfileRequest,
) -> Result<ProfileDetailResponse, AppError> {
    state.ctx.profile_service().create_profile(req)
}

#[tauri::command]
#[specta::specta]
pub async fn update_profile(
    state: State<'_, AppState>,
    id: Uuid,
    req: UpdateProfileRequest,
) -> Result<ProfileDetailResponse, AppError> {
    state.ctx.profile_service().update_profile(id, req)
}

#[tauri::command]
#[specta::specta]
pub async fn clone_profile(
    state: State<'_, AppState>,
    id: Uuid,
    opts: Option<CloneProfileOptions>,
) -> Result<ProfileDetailResponse, AppError> {
    state.ctx.profile_service().clone_profile(id, opts).await
}

#[tauri::command]
#[specta::specta]
pub async fn move_profile_to_trash(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.profile_service().move_profile_to_trash(id).await
}

fn primary_monitor_metrics_from_window(window: &Window) -> (Option<ScreenWorkArea>, Option<f64>) {
    let Some(monitor) = window.primary_monitor().ok().flatten() else {
        return (None, None);
    };
    let scale = monitor.scale_factor();
    if !scale.is_finite() || scale <= 0.0 {
        return (None, None);
    }
    let area = monitor.work_area();
    let width = ((area.size.width as f64) / scale).round();
    let height = ((area.size.height as f64) / scale).round();
    let work_area = if width.is_finite() && height.is_finite() && width >= 1.0 && height >= 1.0 {
        Some(ScreenWorkArea {
            width: width.min(u32::MAX as f64) as u32,
            height: height.min(u32::MAX as f64) as u32,
        })
    } else {
        None
    };
    (work_area, Some(scale))
}

#[tauri::command]
#[specta::specta]
pub async fn launch_profile(
    window: Window,
    state: State<'_, AppState>,
    id: Uuid,
    opts: Option<LaunchOptions>,
) -> Result<LaunchProfileResponse, AppError> {
    let (host_work_area, host_scale_factor) = primary_monitor_metrics_from_window(&window);
    state
        .ctx
        .profile_service()
        .launch_profile_with_display_metrics(id, opts, host_work_area, host_scale_factor)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn stop_profile(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.profile_service().stop_profile(id).await
}

#[tauri::command]
#[specta::specta]
pub async fn assign_profile_proxy(
    state: State<'_, AppState>,
    profile_id: Uuid,
    proxy_id: Option<Uuid>,
) -> Result<AssignProxyResult, AppError> {
    state
        .ctx
        .profile_service()
        .assign_profile_proxy(profile_id, proxy_id)
}

// ============================================================================
// Profile Accounts & 2FA TOTP (6 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_profile_accounts(
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<Vec<ProfileAccount>, AppError> {
    state
        .ctx
        .profile_service()
        .list_profile_accounts(profile_id)
}

#[tauri::command]
#[specta::specta]
pub async fn upsert_profile_account(
    state: State<'_, AppState>,
    req: UpsertProfileAccountRequest,
) -> Result<ProfileAccount, AppError> {
    state.ctx.profile_service().upsert_profile_account(req)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_profile_account(
    state: State<'_, AppState>,
    account_id: Uuid,
) -> Result<(), AppError> {
    state
        .ctx
        .profile_service()
        .delete_profile_account(account_id)
}

#[tauri::command]
#[specta::specta]
pub async fn reveal_account_secret_notes(
    state: State<'_, AppState>,
    account_id: Uuid,
) -> Result<Option<String>, AppError> {
    state
        .ctx
        .profile_service()
        .reveal_account_secret_notes(account_id)
}

#[tauri::command]
#[specta::specta]
pub async fn get_profile_totp_codes(
    state: State<'_, AppState>,
    profile_ids: Vec<Uuid>,
) -> Result<Vec<AccountTotpEntry>, AppError> {
    state
        .ctx
        .profile_service()
        .get_profile_totp_codes(profile_ids)
}

#[tauri::command]
#[specta::specta]
pub async fn parse_otpauth_uri(
    state: State<'_, AppState>,
    uri: String,
) -> Result<ParsedOtpAuth, AppError> {
    state.ctx.profile_service().parse_otpauth_uri(uri)
}

// ============================================================================
// Fingerprints, Cookies & `.onp` Archives (6 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_device_presets(
    state: State<'_, AppState>,
    target_os: Option<TargetOs>,
) -> Result<Vec<DevicePresetSummary>, AppError> {
    Ok(state.ctx.profile_service().list_device_presets(target_os))
}

#[tauri::command]
#[specta::specta]
pub async fn preview_fingerprint_preflight(
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<FingerprintPreflightPreview, AppError> {
    state
        .ctx
        .profile_service()
        .preview_fingerprint_preflight(profile_id)
}

#[tauri::command]
#[specta::specta]
pub async fn import_profile_cookies(
    state: State<'_, AppState>,
    profile_id: Uuid,
    format: CookieFormat,
    mode: CookieImportMode,
    content: String,
) -> Result<CookieImportStats, AppError> {
    state
        .ctx
        .profile_service()
        .import_profile_cookies(profile_id, format, mode, content)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn export_profile_cookies(
    state: State<'_, AppState>,
    profile_id: Uuid,
    format: CookieFormat,
) -> Result<String, AppError> {
    state
        .ctx
        .profile_service()
        .export_profile_cookies(profile_id, format)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn export_profile_archive(
    state: State<'_, AppState>,
    profile_id: Uuid,
    dest_path: String,
    password: Option<String>,
    opts: Option<ExportProfileArchiveOptions>,
) -> Result<CfmpExportSummary, AppError> {
    state
        .ctx
        .profile_service()
        .export_profile_archive(profile_id, dest_path, password, opts)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn import_profile_archive(
    state: State<'_, AppState>,
    src_path: String,
    password: Option<String>,
) -> Result<ImportProfileArchiveResponse, AppError> {
    state
        .ctx
        .profile_service()
        .import_profile_archive(src_path, password)
        .await
}

// ============================================================================
// Storage Usage & Safe Cache Cleanup (3 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn inspect_storage_usage(
    state: State<'_, AppState>,
) -> Result<StorageUsageReport, AppError> {
    state.ctx.profile_service().inspect_storage_usage().await
}

#[tauri::command]
#[specta::specta]
pub async fn inspect_profile_disk_usage(
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<ProfileDiskUsage, AppError> {
    state
        .ctx
        .profile_service()
        .inspect_profile_disk_usage(profile_id)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn clean_profile_cache(
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<CleanCacheResult, AppError> {
    state
        .ctx
        .profile_service()
        .clean_profile_cache(profile_id)
        .await
}

// ============================================================================
// Groups & Tags (6 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupWithCount>, AppError> {
    state.ctx.profile_service().list_groups()
}

#[tauri::command]
#[specta::specta]
pub async fn upsert_group(
    state: State<'_, AppState>,
    req: UpsertGroupRequest,
) -> Result<Group, AppError> {
    state.ctx.profile_service().upsert_group(req)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_group(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.profile_service().delete_group(id)
}

#[tauri::command]
#[specta::specta]
pub async fn list_tags(state: State<'_, AppState>) -> Result<Vec<TagWithCount>, AppError> {
    state.ctx.profile_service().list_tags()
}

#[tauri::command]
#[specta::specta]
pub async fn upsert_tag(
    state: State<'_, AppState>,
    req: UpsertTagRequest,
) -> Result<Tag, AppError> {
    state.ctx.profile_service().upsert_tag(req)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_tag(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.profile_service().delete_tag(id)
}

// ============================================================================
// Proxies (7 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_proxies(state: State<'_, AppState>) -> Result<Vec<ProxyNode>, AppError> {
    state.ctx.proxy_service().list_proxies()
}

#[tauri::command]
#[specta::specta]
pub async fn upsert_proxy(
    state: State<'_, AppState>,
    req: UpsertProxyRequest,
) -> Result<ProxyNode, AppError> {
    state.ctx.proxy_service().upsert_proxy(req)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_proxy(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.proxy_service().delete_proxy(id)
}

#[tauri::command]
#[specta::specta]
pub async fn batch_import_proxies(
    state: State<'_, AppState>,
    raw_text: String,
) -> Result<BatchImportProxyResult, AppError> {
    state.ctx.proxy_service().batch_import_proxies(raw_text)
}

#[tauri::command]
#[specta::specta]
pub async fn check_proxy(
    state: State<'_, AppState>,
    id: Uuid,
) -> Result<ProxyHealthReport, AppError> {
    state.ctx.proxy_service().check_proxy(id).await
}

#[tauri::command]
#[specta::specta]
pub async fn check_all_proxies(
    state: State<'_, AppState>,
) -> Result<Vec<ProxyHealthReport>, AppError> {
    state.ctx.proxy_service().check_all_proxies().await
}

#[tauri::command]
#[specta::specta]
pub async fn get_proxy_usage(state: State<'_, AppState>, id: Uuid) -> Result<ProxyUsage, AppError> {
    state.ctx.proxy_service().get_proxy_usage(id)
}

// ============================================================================
// Kernels (8 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_installed_kernels(
    state: State<'_, AppState>,
    engine_kind: Option<EngineKind>,
) -> Result<Vec<KernelRecord>, AppError> {
    state
        .ctx
        .kernel_service()
        .list_installed_kernels(engine_kind)
}

#[tauri::command]
#[specta::specta]
pub async fn fetch_remote_kernels(
    state: State<'_, AppState>,
    mirror_url: Option<String>,
    proxy_id: Option<Uuid>,
    engine_kind: Option<EngineKind>,
    source_repo: Option<String>,
) -> Result<Vec<RemoteKernelRelease>, AppError> {
    state
        .ctx
        .kernel_service()
        .fetch_remote_kernels(mirror_url, proxy_id, engine_kind, source_repo)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn download_kernel(
    state: State<'_, AppState>,
    version: String,
    mirror_url: Option<String>,
    proxy_id: Option<Uuid>,
    engine_kind: Option<EngineKind>,
    source_repo: Option<String>,
) -> Result<KernelRecord, AppError> {
    state
        .ctx
        .kernel_service()
        .download_kernel(version, mirror_url, proxy_id, engine_kind, source_repo)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn cancel_kernel_download(
    state: State<'_, AppState>,
    version: String,
) -> Result<bool, AppError> {
    Ok(state
        .ctx
        .kernel_service()
        .cancel_kernel_download(version)
        .await)
}

#[tauri::command]
#[specta::specta]
pub async fn import_offline_kernel(
    state: State<'_, AppState>,
    zip_path: String,
    version_override: Option<String>,
    engine_kind: Option<EngineKind>,
    dialect: Option<ChromiumDialect>,
) -> Result<KernelRecord, AppError> {
    state
        .ctx
        .kernel_service()
        .import_offline_kernel(zip_path, version_override, engine_kind, dialect)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn register_custom_kernel(
    state: State<'_, AppState>,
    binary_path: String,
    dialect: ChromiumDialect,
    label: Option<String>,
) -> Result<KernelRecord, AppError> {
    state
        .ctx
        .kernel_service()
        .register_custom_kernel(binary_path, dialect, label)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn set_active_kernel(
    state: State<'_, AppState>,
    version: String,
    engine_kind: Option<EngineKind>,
) -> Result<KernelUaSynced, AppError> {
    state
        .ctx
        .kernel_service()
        .set_active_kernel(version, engine_kind)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_kernel(state: State<'_, AppState>, version: String) -> Result<(), AppError> {
    state.ctx.kernel_service().delete_kernel(version)
}

// ============================================================================
// Extensions (9 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_extensions(state: State<'_, AppState>) -> Result<Vec<ExtensionRecord>, AppError> {
    state.ctx.extension_service().list_extensions()
}

#[tauri::command]
#[specta::specta]
pub async fn import_extension_xpi(
    state: State<'_, AppState>,
    xpi_path: String,
) -> Result<ExtensionRecord, AppError> {
    state
        .ctx
        .extension_service()
        .import_extension_xpi(xpi_path)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn import_chromium_extension(
    state: State<'_, AppState>,
    path: String,
) -> Result<ExtensionRecord, AppError> {
    state
        .ctx
        .extension_service()
        .import_chromium_extension(path)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn set_extension_default(
    state: State<'_, AppState>,
    id: Uuid,
    enabled: bool,
) -> Result<ExtensionRecord, AppError> {
    state
        .ctx
        .extension_service()
        .set_extension_default(id, enabled)
}

#[tauri::command]
#[specta::specta]
pub async fn set_extension_strict_integrity(
    state: State<'_, AppState>,
    id: Uuid,
    strict_integrity: bool,
) -> Result<ExtensionRecord, AppError> {
    state
        .ctx
        .extension_service()
        .set_extension_strict_integrity(id, strict_integrity)
}

#[tauri::command]
#[specta::specta]
pub async fn trust_extension_hash(
    state: State<'_, AppState>,
    id: Uuid,
) -> Result<ExtensionRecord, AppError> {
    state.ctx.extension_service().trust_extension_hash(id).await
}

#[tauri::command]
#[specta::specta]
pub async fn verify_extension_integrity(
    state: State<'_, AppState>,
    id: Uuid,
) -> Result<ExtensionIntegrityStatus, AppError> {
    state
        .ctx
        .extension_service()
        .verify_extension_integrity(id)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn delete_extension(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.extension_service().delete_extension(id)
}

#[tauri::command]
#[specta::specta]
pub async fn set_profile_extensions(
    state: State<'_, AppState>,
    profile_id: Uuid,
    extension_ids: Vec<Uuid>,
    ubo_enabled: Option<bool>,
) -> Result<ProfileExtensionState, AppError> {
    state
        .ctx
        .extension_service()
        .set_profile_extensions(profile_id, extension_ids, ubo_enabled)
}

// ============================================================================
// Trash (5 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn list_trash_profiles(
    state: State<'_, AppState>,
) -> Result<Vec<TrashProfileEntry>, AppError> {
    state.ctx.trash_service().list_trash_profiles()
}

#[tauri::command]
#[specta::specta]
pub async fn restore_trash_profile(
    state: State<'_, AppState>,
    id: Uuid,
) -> Result<Profile, AppError> {
    state.ctx.trash_service().restore_trash_profile(id)
}

#[tauri::command]
#[specta::specta]
pub async fn purge_trash_profile(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.trash_service().purge_trash_profile(id)
}

#[tauri::command]
#[specta::specta]
pub async fn empty_trash(state: State<'_, AppState>) -> Result<u32, AppError> {
    state.ctx.trash_service().empty_trash()
}

#[tauri::command]
#[specta::specta]
pub async fn cleanup_expired_trash(
    state: State<'_, AppState>,
) -> Result<CleanupTrashResult, AppError> {
    state.ctx.trash_service().cleanup_expired_trash()
}

// ============================================================================
// Settings, GeoIP & DB Backups (6 Commands — get_app_bootstrap above makes 7)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn get_settings(state: State<'_, AppState>) -> Result<GeneralSettings, AppError> {
    state.ctx.settings_service().get_settings()
}

#[tauri::command]
#[specta::specta]
pub async fn update_settings(
    state: State<'_, AppState>,
    patch: UpdateSettingsPatch,
) -> Result<GeneralSettings, AppError> {
    state.ctx.settings_service().update_settings(patch)
}

#[tauri::command]
#[specta::specta]
pub async fn get_geoip_status(state: State<'_, AppState>) -> Result<GeoIpStatus, AppError> {
    state.ctx.settings_service().get_geoip_status()
}

#[tauri::command]
#[specta::specta]
pub async fn import_geoip_mmdb(
    state: State<'_, AppState>,
    src_path: String,
) -> Result<GeoIpStatus, AppError> {
    state
        .ctx
        .settings_service()
        .import_geoip_mmdb(src_path)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn list_db_backups(state: State<'_, AppState>) -> Result<Vec<BackupInfo>, AppError> {
    state.ctx.settings_service().list_db_backups()
}

#[tauri::command]
#[specta::specta]
pub async fn create_db_backup_now(state: State<'_, AppState>) -> Result<BackupInfo, AppError> {
    state.ctx.settings_service().create_db_backup_now().await
}

// ============================================================================
// Zero-Trust Agents, Loopback Local API & Blind Vault (10 Commands)
// ============================================================================

#[tauri::command]
#[specta::specta]
pub async fn get_local_api_status(
    state: State<'_, AppState>,
) -> Result<LocalApiStatusResponse, AppError> {
    state.ctx.agent_service().get_local_api_status()
}

#[tauri::command]
#[specta::specta]
pub async fn set_local_api_config(
    state: State<'_, AppState>,
    enabled: bool,
    port: u16,
) -> Result<LocalApiStatusResponse, AppError> {
    if port < 1024 {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "local_api_port")
            .with_param("reason", "privileged_port_forbidden"));
    }
    state.local_api.sync(&state.ctx, enabled, port).await?;
    let _ = state
        .ctx
        .settings_service()
        .update_settings(UpdateSettingsPatch {
            local_api_enabled: Some(enabled),
            local_api_port: Some(port),
            ..UpdateSettingsPatch::default()
        })?;
    state.ctx.agent_service().get_local_api_status()
}

#[tauri::command]
#[specta::specta]
pub async fn list_agent_keys(state: State<'_, AppState>) -> Result<Vec<AgentKeyRecord>, AppError> {
    state.ctx.agent_service().list_agent_keys()
}

#[tauri::command]
#[specta::specta]
pub async fn create_agent_key(
    state: State<'_, AppState>,
    req: CreateAgentKeyRequest,
) -> Result<CreatedAgentKeyResponse, AppError> {
    state.ctx.agent_service().create_agent_key(req)
}

#[tauri::command]
#[specta::specta]
pub async fn revoke_agent_key(state: State<'_, AppState>, id: Uuid) -> Result<(), AppError> {
    state.ctx.agent_service().revoke_agent_key(id)
}

#[tauri::command]
#[specta::specta]
pub async fn list_security_audit_logs(
    state: State<'_, AppState>,
    filter: Option<AuditLogFilter>,
) -> Result<Vec<SecurityAuditLogEntry>, AppError> {
    state.ctx.agent_service().list_security_audit_logs(filter)
}

#[tauri::command]
#[specta::specta]
pub async fn list_human_takeovers(
    state: State<'_, AppState>,
    only_pending: Option<bool>,
) -> Result<Vec<HumanTakeoverRequest>, AppError> {
    Ok(state
        .ctx
        .agent_service()
        .list_human_takeovers(only_pending.unwrap_or(false)))
}

#[tauri::command]
#[specta::specta]
pub async fn resolve_human_takeover(
    state: State<'_, AppState>,
    id: Uuid,
    approve: bool,
    stop_profile_on_reject: Option<bool>,
) -> Result<HumanTakeoverRequest, AppError> {
    state
        .ctx
        .agent_service()
        .resolve_human_takeover(id, approve, stop_profile_on_reject.unwrap_or(false))
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn kill_all_agents(
    state: State<'_, AppState>,
    revoke_keys: Option<bool>,
) -> Result<KillAllAgentsResult, AppError> {
    state
        .ctx
        .agent_service()
        .kill_all_agents(revoke_keys.unwrap_or(false))
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn blind_fill_profile_account(
    state: State<'_, AppState>,
    profile_id: Uuid,
    req: BlindFillAccountRequest,
) -> Result<BlindFillAccountResponse, AppError> {
    state
        .ctx
        .profile_service()
        .blind_fill_profile_account(profile_id, req, None)
        .await
}

// The normal manager can only launch a separate recovery process. The four
// offline commands require RecoveryState, which it never registers.
fn launch_desktop(recovery: bool) -> Result<(), AppError> {
    let spawn = || -> std::io::Result<()> {
        let mut command = std::process::Command::new(std::env::current_exe()?);
        if recovery {
            command.arg("--recovery");
        }
        command.spawn()?;
        Ok(())
    };
    spawn().map_err(|_| AppError::new(ErrorCode::ProcessSpawnFailed))
}

#[tauri::command]
#[specta::specta]
pub async fn open_recovery_center(
    window: Window,
    state: State<'_, AppState>,
) -> Result<(), AppError> {
    if !state.ctx.running_profiles_for_close_guard().is_empty()
        || state.exit_in_progress.load(Ordering::SeqCst)
    {
        return Err(AppError::new(ErrorCode::BackupFailed).with_param("reason", "database_busy"));
    }
    launch_desktop(true)?;
    confirm_app_exit(window, state, false).await
}

async fn offline<T: Send + 'static>(
    state: State<'_, crate::RecoveryState>,
    task: impl FnOnce(&cfm_storage::DataRootPaths) -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    let paths = state.paths.clone()?;
    let operation = state.operation.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = operation.try_lock().map_err(|_| {
            AppError::new(ErrorCode::BackupFailed).with_param("reason", "database_busy")
        })?;
        task(&paths)
    })
    .await
    .map_err(|_| AppError::new(ErrorCode::InternalError))?
}

#[tauri::command]
#[specta::specta]
pub async fn recovery_catalog(
    state: State<'_, crate::RecoveryState>,
) -> Result<cfm_storage::recovery::RecoveryCatalog, AppError> {
    offline(state, cfm_storage::recovery::catalog).await
}

#[tauri::command]
#[specta::specta]
pub async fn recovery_preview(
    state: State<'_, crate::RecoveryState>,
    name: String,
) -> Result<cfm_storage::recovery::RecoveryPreview, AppError> {
    offline(state, move |paths| {
        cfm_storage::recovery::preview(paths, &name, cfm_app::recovery_process_is_live)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn recovery_restore(
    state: State<'_, crate::RecoveryState>,
    name: String,
    token: String,
) -> Result<String, AppError> {
    offline(state, move |paths| {
        cfm_storage::recovery::restore(paths, &name, &token, cfm_app::recovery_process_is_live)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn recovery_reopen(
    window: Window,
    state: State<'_, crate::RecoveryState>,
) -> Result<(), AppError> {
    let _guard = state.operation.try_lock().map_err(|_| {
        AppError::new(ErrorCode::BackupFailed).with_param("reason", "database_busy")
    })?;
    launch_desktop(false)?;
    window.app_handle().exit(0);
    Ok(())
}

use cfm_app::work::{assistant::ChatRequest, Receipt, WorkItem};

#[tauri::command]
#[specta::specta]
pub async fn run_work(
    window: Window,
    state: State<'_, AppState>,
    id: Uuid,
    items: Vec<WorkItem>,
) -> Result<Receipt, String> {
    state
        .work
        .run(
            state.ctx.clone(),
            id,
            items,
            primary_monitor_metrics_from_window(&window),
        )
        .await
        .map_err(String::from)
}

#[tauri::command]
#[specta::specta]
pub async fn work_history(state: State<'_, AppState>) -> Result<Vec<Receipt>, String> {
    state.work.history(&state.ctx).map_err(String::from)
}

#[tauri::command]
#[specta::specta]
pub fn cancel_work(state: State<'_, AppState>, id: Uuid) -> Result<bool, String> {
    state.work.cancel(id).map_err(String::from)
}

#[tauri::command]
#[specta::specta]
pub async fn read_migration_sheet(
    path: Option<String>,
    text: String,
) -> Result<Vec<Vec<String>>, String> {
    tauri::async_runtime::spawn_blocking(move || cfm_app::work::sheet::read_sheet(path, text))
        .await
        .map_err(|_| "worker")?
        .map_err(String::from)
}

#[tauri::command]
#[specta::specta]
pub async fn assistant_chat(
    window: Window,
    state: State<'_, AppState>,
    input: ChatRequest,
) -> Result<(), String> {
    use tauri::Emitter;
    if !state.ctx.vault().is_unlocked() {
        return Err("locked".into());
    }
    let event = format!("assistant-{}", input.id);
    state
        .work
        .chat(input, move |delta| {
            let _ = window.emit(&event, delta);
        })
        .await
}
