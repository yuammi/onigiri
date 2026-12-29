//! [`SettingsService`] implementing all 7 bootstrap, settings, GeoIP `.mmdb`, and online
//! rolling DB backup IPC commands.

use std::path::PathBuf;
use std::sync::Arc;

use cfm_domain::models::{
    AppSettings, AppTheme, BackupInfo, BrowserWindowSizeMode, EngineKind, ProfileFilter,
    ProfileRuntimeStatus, BROWSER_WINDOW_MAX_HEIGHT, BROWSER_WINDOW_MAX_WIDTH,
    BROWSER_WINDOW_MIN_HEIGHT, BROWSER_WINDOW_MIN_WIDTH,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_proxy::GeoIpStatus;
use chrono::Utc;
use uuid::Uuid;

use crate::dto::{
    AppBootstrap, AppBootstrapCounts, CapabilitySummary, GeneralSettings, UpdateSettingsPatch,
    DEFAULT_LOCAL_API_PORT,
};
use crate::services::vault::SETTING_IDLE_LOCK_MINUTES;
use crate::state::AppContext;

pub const SETTING_LANGUAGE: &str = "language";
pub const SETTING_THEME: &str = "theme";
pub const SETTING_STRICT_PROXY_MODE: &str = "strict_proxy_mode";
pub const SETTING_KERNEL_MIRROR_URL: &str = "kernel_mirror_url";
pub const SETTING_KERNEL_DOWNLOAD_PROXY_ID: &str = "kernel_download_proxy_id";
pub const SETTING_TRASH_RETENTION_DAYS: &str = "trash_retention_days";
pub const SETTING_GEOIP_MMDB_REL_PATH: &str = "geoip_mmdb_rel_path";
pub const SETTING_BROWSER_WINDOW_MODE: &str = "browser_window_mode";
pub const SETTING_BROWSER_WINDOW_WIDTH: &str = "browser_window_width";
pub const SETTING_BROWSER_WINDOW_HEIGHT: &str = "browser_window_height";
pub const SETTING_REMEMBER_WINDOW_GEOMETRY: &str = "remember_window_geometry";
pub const SETTING_FIREFOX_DISABLE_EXTENSION_AUTO_UPDATES: &str =
    "firefox_disable_extension_auto_updates";
pub const SETTING_LOCAL_API_ENABLED: &str = "local_api_enabled";
pub const SETTING_LOCAL_API_PORT: &str = "local_api_port";

#[derive(Clone)]
pub struct SettingsService {
    ctx: Arc<AppContext>,
}

impl SettingsService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    /// Passive bootstrap query: checks Vault idle timeout without touching activity timer.
    pub fn get_app_bootstrap(&self) -> AppResult<AppBootstrap> {
        let _ = self.ctx.check_vault_idle_timeout();
        let vault_status = self.ctx.vault().status();
        let active_kernel = self
            .ctx
            .kernel_manager()
            .get_active_kernel_for_engine(EngineKind::Camoufox)?;
        let active_chromium_kernel = self
            .ctx
            .kernel_manager()
            .get_active_kernel_for_engine(EngineKind::Chromium)?;
        let settings = self.get_settings()?;
        let geoip_status = self.ctx.geoip().get_geoip_status()?;

        let active_profiles = self.ctx.repo().list_profiles(&ProfileFilter::default())?;
        let trash_profiles = self.ctx.repo().list_trashed_profiles()?;
        let groups = self.ctx.repo().list_groups_with_counts()?;
        let tags = self.ctx.repo().list_tags_with_counts()?;
        let proxies = self.ctx.repo().list_proxies()?;
        let extensions = self.ctx.repo().list_extensions()?;
        let kernels = self.ctx.kernel_manager().list_installed_kernels()?;
        let statuses = self.ctx.visible_runtime_statuses()?;
        let running_count = active_profiles
            .iter()
            .filter(|profile| {
                statuses.get(&profile.id).is_some_and(|status| {
                    !matches!(
                        status,
                        ProfileRuntimeStatus::Idle | ProfileRuntimeStatus::Crashed
                    )
                })
            })
            .count() as u32;

        let gate = self.ctx.capability_gate();
        let capabilities = CapabilitySummary {
            max_local_profiles: gate.max_local_profiles().map(|n| n as u32),
            supports_cloud_sync: gate.supports_cloud_sync(),
            supports_team_workspace: gate.supports_team_workspace(),
            telemetry_enabled: gate.telemetry_enabled(),
        };

        Ok(AppBootstrap {
            brand: self.ctx.brand().clone(),
            runtime_mode: self.ctx.runtime_mode(),
            data_root: self.ctx.paths().root().display().to_string(),
            vault_status,
            active_kernel,
            active_chromium_kernel,
            settings,
            geoip_status,
            counts: AppBootstrapCounts {
                profiles: active_profiles.len() as u32,
                running_profiles: running_count,
                trash_profiles: trash_profiles.len() as u32,
                groups: groups.len() as u32,
                tags: tags.len() as u32,
                proxies: proxies.len() as u32,
                extensions: extensions.len() as u32,
                kernels: kernels.len() as u32,
            },
            capabilities,
        })
    }

    pub fn get_settings(&self) -> AppResult<GeneralSettings> {
        let raw = self.ctx.repo().list_settings_raw()?;
        let mut settings = AppSettings::default();
        let mut firefox_disable_extension_auto_updates = false;
        let mut local_api_enabled = false;
        let mut local_api_port = DEFAULT_LOCAL_API_PORT;

        if let Some(v) = raw.get(SETTING_LANGUAGE) {
            if let Ok(lang) = serde_json::from_str::<String>(v) {
                if !lang.trim().is_empty() {
                    settings.language = lang;
                }
            }
        }
        if let Some(v) = raw.get(SETTING_THEME) {
            if let Ok(theme) = serde_json::from_str::<AppTheme>(v) {
                settings.theme = theme;
            }
        }
        if let Some(v) = raw.get(SETTING_STRICT_PROXY_MODE) {
            if let Ok(strict) = serde_json::from_str::<bool>(v) {
                settings.strict_proxy_mode = strict;
            }
        }
        if let Some(v) = raw.get(SETTING_KERNEL_MIRROR_URL) {
            if let Ok(mirror) = serde_json::from_str::<Option<String>>(v) {
                settings.kernel_mirror_url = mirror.filter(|s| !s.trim().is_empty());
            }
        }
        if let Some(v) = raw.get(SETTING_KERNEL_DOWNLOAD_PROXY_ID) {
            if let Ok(proxy_id) = serde_json::from_str::<Option<Uuid>>(v) {
                settings.kernel_download_proxy_id = proxy_id;
            }
        }
        if let Some(v) = raw.get(SETTING_TRASH_RETENTION_DAYS) {
            if let Ok(days) = serde_json::from_str::<u32>(v) {
                if (1..=365).contains(&days) {
                    settings.trash_retention_days = days;
                }
            }
        }
        if let Some(v) = raw.get(SETTING_GEOIP_MMDB_REL_PATH) {
            if let Ok(rel) = serde_json::from_str::<Option<String>>(v) {
                settings.geoip_mmdb_rel_path = rel;
            }
        }
        if let Some(v) = raw.get(SETTING_BROWSER_WINDOW_MODE) {
            if let Ok(mode) = serde_json::from_str::<BrowserWindowSizeMode>(v) {
                settings.browser_window_mode = mode;
            }
        }
        if let Some(v) = raw.get(SETTING_BROWSER_WINDOW_WIDTH) {
            if let Ok(width) = serde_json::from_str::<u32>(v) {
                if (BROWSER_WINDOW_MIN_WIDTH..=BROWSER_WINDOW_MAX_WIDTH).contains(&width) {
                    settings.browser_window_width = width;
                }
            }
        }
        if let Some(v) = raw.get(SETTING_BROWSER_WINDOW_HEIGHT) {
            if let Ok(height) = serde_json::from_str::<u32>(v) {
                if (BROWSER_WINDOW_MIN_HEIGHT..=BROWSER_WINDOW_MAX_HEIGHT).contains(&height) {
                    settings.browser_window_height = height;
                }
            }
        }
        if let Some(v) = raw.get(SETTING_REMEMBER_WINDOW_GEOMETRY) {
            if let Ok(remember) = serde_json::from_str::<bool>(v) {
                settings.remember_window_geometry = remember;
            }
        }
        if let Some(v) = raw.get(SETTING_FIREFOX_DISABLE_EXTENSION_AUTO_UPDATES) {
            if let Ok(disabled) = serde_json::from_str::<bool>(v) {
                firefox_disable_extension_auto_updates = disabled;
            }
        }
        if let Some(v) = raw.get(SETTING_LOCAL_API_ENABLED) {
            if let Ok(enabled) = serde_json::from_str::<bool>(v) {
                local_api_enabled = enabled;
            }
        }
        if let Some(v) = raw.get(SETTING_LOCAL_API_PORT) {
            if let Ok(port) = serde_json::from_str::<u16>(v) {
                if port >= 1024 {
                    local_api_port = port;
                }
            }
        }

        // Keep idle_lock_minutes authoritative from VaultManager metadata.
        settings.idle_lock_minutes = self.ctx.vault().status().idle_lock_minutes;

        // Reflect live on-disk geoip.mmdb presence.
        if let Ok(geo_status) = self.ctx.geoip().get_geoip_status() {
            if geo_status.available {
                settings.geoip_mmdb_rel_path = geo_status.rel_path;
            }
        }

        Ok(GeneralSettings {
            base: settings,
            firefox_disable_extension_auto_updates,
            local_api_enabled,
            local_api_port,
        })
    }

    pub fn update_settings(&self, patch: UpdateSettingsPatch) -> AppResult<GeneralSettings> {
        let now = Utc::now().timestamp_millis();

        // Validate all fields before persisting anything
        let validated_lang = match patch.language {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 32
                    || trimmed.chars().any(|c| c.is_control())
                {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "language")
                        .with_param("reason", "invalid_language"));
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let validated_mirror: Option<Option<String>> = match patch.kernel_mirror_url {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Some(None)
                } else {
                    let lower = trimmed.to_ascii_lowercase();
                    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                        return Err(AppError::new(ErrorCode::ValidationFailed)
                            .with_param("field", "kernel_mirror_url")
                            .with_param("reason", "invalid_url"));
                    }
                    Some(Some(trimmed.to_string()))
                }
            }
        };

        if let Some(Some(proxy_id)) = patch.kernel_download_proxy_id {
            let exists = self
                .ctx
                .repo()
                .get_proxy(proxy_id)?
                .is_some_and(|p| p.deleted_at.is_none());
            if !exists {
                return Err(AppError::new(ErrorCode::ProxyNotFound)
                    .with_param("proxy_id", proxy_id.to_string()));
            }
        }

        if let Some(days) = patch.trash_retention_days {
            if !(1..=365).contains(&days) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "trash_retention_days")
                    .with_param("reason", "out_of_range"));
            }
        }
        if let Some(width) = patch.browser_window_width {
            if !(BROWSER_WINDOW_MIN_WIDTH..=BROWSER_WINDOW_MAX_WIDTH).contains(&width) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "browser_window_width")
                    .with_param("reason", "out_of_range"));
            }
        }
        if let Some(height) = patch.browser_window_height {
            if !(BROWSER_WINDOW_MIN_HEIGHT..=BROWSER_WINDOW_MAX_HEIGHT).contains(&height) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "browser_window_height")
                    .with_param("reason", "out_of_range"));
            }
        }
        if let Some(port) = patch.local_api_port {
            if port < 1024 {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "local_api_port")
                    .with_param("reason", "out_of_range"));
            }
        }

        // Update Vault idle timeout first (enforces VaultLocked & emits onigiri://vault-status-changed)
        if let Some(minutes) = patch.idle_lock_minutes {
            let _ = self.ctx.vault_service().set_idle_lock_minutes(minutes)?;
        }

        if let Some(lang) = validated_lang {
            self.write_setting(SETTING_LANGUAGE, &lang, now)?;
        }
        if let Some(theme) = patch.theme {
            self.write_setting(SETTING_THEME, &theme, now)?;
        }
        if let Some(strict) = patch.strict_proxy_mode {
            self.write_setting(SETTING_STRICT_PROXY_MODE, &strict, now)?;
        }
        if let Some(mirror) = validated_mirror {
            self.write_setting(SETTING_KERNEL_MIRROR_URL, &mirror, now)?;
        }
        if let Some(proxy_id) = patch.kernel_download_proxy_id {
            self.write_setting(SETTING_KERNEL_DOWNLOAD_PROXY_ID, &proxy_id, now)?;
        }
        if let Some(days) = patch.trash_retention_days {
            self.write_setting(SETTING_TRASH_RETENTION_DAYS, &days, now)?;
        }
        if let Some(mode) = patch.browser_window_mode {
            self.write_setting(SETTING_BROWSER_WINDOW_MODE, &mode, now)?;
        }
        if let Some(width) = patch.browser_window_width {
            self.write_setting(SETTING_BROWSER_WINDOW_WIDTH, &width, now)?;
        }
        if let Some(height) = patch.browser_window_height {
            self.write_setting(SETTING_BROWSER_WINDOW_HEIGHT, &height, now)?;
        }
        if let Some(remember) = patch.remember_window_geometry {
            self.write_setting(SETTING_REMEMBER_WINDOW_GEOMETRY, &remember, now)?;
        }
        if let Some(disable_ext_updates) = patch.firefox_disable_extension_auto_updates {
            self.write_setting(
                SETTING_FIREFOX_DISABLE_EXTENSION_AUTO_UPDATES,
                &disable_ext_updates,
                now,
            )?;
        }
        if let Some(enabled) = patch.local_api_enabled {
            self.write_setting(SETTING_LOCAL_API_ENABLED, &enabled, now)?;
        }
        if let Some(port) = patch.local_api_port {
            self.write_setting(SETTING_LOCAL_API_PORT, &port, now)?;
        }

        // Suppress unused import warning on SETTING_IDLE_LOCK_MINUTES if refactored
        let _ = SETTING_IDLE_LOCK_MINUTES;

        self.get_settings()
    }

    pub fn get_geoip_status(&self) -> AppResult<GeoIpStatus> {
        self.ctx.geoip().get_geoip_status()
    }

    pub async fn import_geoip_mmdb(&self, src_path: String) -> AppResult<GeoIpStatus> {
        let geoip = Arc::clone(self.ctx.geoip());
        let path = PathBuf::from(src_path);
        let status = tokio::task::spawn_blocking(move || geoip.import_geoip_mmdb(&path))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "geoip_import_task_join_failed")
            })??;

        let now = Utc::now().timestamp_millis();
        self.write_setting(SETTING_GEOIP_MMDB_REL_PATH, &status.rel_path, now)?;
        Ok(status)
    }

    pub fn list_db_backups(&self) -> AppResult<Vec<BackupInfo>> {
        self.ctx.backup_manager().list_backups()
    }

    pub async fn create_db_backup_now(&self) -> AppResult<BackupInfo> {
        let bm = Arc::clone(self.ctx.backup_manager());
        tokio::task::spawn_blocking(move || bm.create_backup_now())
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "backup_task_join_failed")
            })?
    }

    fn write_setting<T: serde::Serialize>(
        &self,
        key: &str,
        val: &T,
        updated_at: i64,
    ) -> AppResult<()> {
        let json = serde_json::to_string(val).map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "serialize_setting")
        })?;
        self.ctx.repo().set_setting_raw(key, &json, updated_at)
    }
}
