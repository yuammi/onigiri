//! [`ProfileService`] implementing Profile, Clone (`F034`), Dual-Core Launch/Stop (`F031`),
//! Accounts/2FA, Device Presets/Preflight, Cookies (`F032` + CDP), `.onp` Archive (`F035`),
//! Disk Usage / Cache Cleanup, Groups, and Tags IPC commands.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cfm_crypto::{
    generate_totp_now, normalize_base32_secret, parse_otpauth_uri as crypto_parse_otpauth_uri,
    RedactedSecret,
};
use cfm_domain::events::ProfileStatusChanged;
use cfm_domain::models::{
    normalize_site_origin, AgentKeyRecord, AuditActorType, AuditDecision, BrowserWindowPolicy,
    ChromiumDialect, CleanCacheResult, CookieFormat, CookieImportMode, CookieImportStats,
    EngineKind, ExtensionIntegrityState, ExtensionIntegrityStatus, Group, GroupWithCount,
    KernelRecord, NewSecurityAuditLog, ParsedOtpAuth, PinnedHardware, PrepareLaunchRequest,
    Profile, ProfileAccount, ProfileDetail, ProfileDiskUsage, ProfileFilter, ProfileFingerprint,
    ProfileRuntimeStatus, ProxyHealthReport, ProxyHealthStatus, ProxyNode, ResolvedProxyUpstream,
    SecretBlobUpdate, StorageUsageReport, Tag, TagWithCount, TargetOs, TotpAlgorithm,
    DEFAULT_BROWSER_WINDOW_HEIGHT, DEFAULT_BROWSER_WINDOW_WIDTH,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_engine::{
    deserialize_cookie_snapshot, host_hardware_limits, parse_devtools_active_port,
    primary_monitor_logical_work_area, primary_monitor_scale_factor, resolve_launch_window_size,
    serialize_cookie_snapshot, validate_loopback_ws_url, validate_startup_urls,
    verify_profile_extensions_pre_launch, BlindFillPayload, BlindFillSelectors, CdpClient,
    FirefoxCookieStore, LaunchProfileRequest, ScreenWorkArea, SpawnAttachments, StatusCallback,
    DEFAULT_CDP_TIMEOUT, DEVTOOLS_ACTIVE_PORT_FILENAME,
};
use cfm_fingerprint::{
    build_chromium_launch_flags, has_custom_addon_override, sync_pinned_hardware_chromium_ua,
    sync_pinned_hardware_ua, ChromiumFlagInput, CoherenceChecker, DevicePresetSummary,
    PreflightInput, PreflightProxyState, PresetCatalog, PropertiesSchema, ProxyAlignedNetwork,
    ProxyGeoInput, WINDOW_SIZE_OVERRIDE_KEYS,
};
use cfm_kernel::{resolve_kernel_binary_path, validate_kernel_version};
use cfm_proxy::{
    is_proxy_reused, resolve_proxy_upstream, EgressBlockedCallback, EgressPolicy,
    ProxyBridgeConfig, ProxyBridgeServer,
};
use cfm_storage::{CfmpExportOptions, CfmpExportSummary};
use chrono::Utc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::dto::{
    AccountTotpEntry, AssignProxyResult, BlindFillAccountRequest, BlindFillAccountResponse,
    CloneProfileOptions, CreateProfileRequest, ExportProfileArchiveOptions,
    FingerprintPreflightPreview, ImportProfileArchiveResponse, LaunchOptions,
    LaunchProfileResponse, ListProfilesFilter, ProfileDetailResponse, ProfileListItem,
    UpdateProfileRequest, UpsertGroupRequest, UpsertProfileAccountRequest, UpsertTagRequest,
};
use crate::state::AppContext;

const DEFAULT_CHROMIUM_MAJOR: u32 = 155;
const CHROMIUM_LAUNCH_CDP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DEVTOOLS_ACTIVE_PORT_READ_BYTES: u64 = 4_096;

#[derive(Clone)]
pub struct ProfileService {
    ctx: Arc<AppContext>,
}

impl ProfileService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    // ========================================================================
    // Profiles CRUD & Listing
    // ========================================================================

    pub fn list_profiles(
        &self,
        filter: Option<ListProfilesFilter>,
    ) -> AppResult<Vec<ProfileListItem>> {
        let filter = filter.unwrap_or_default();
        let profiles = self.ctx.repo().list_profiles(&filter.to_domain_filter())?;

        let statuses = self.ctx.visible_runtime_statuses()?;
        // Apply cheap in-memory engine/runtime filters before bulk hydration.
        let mut filtered: Vec<(Profile, ProfileRuntimeStatus)> = Vec::with_capacity(profiles.len());
        for profile in profiles {
            if let Some(wanted_engine) = filter.engine_kind {
                if profile.engine_kind != wanted_engine {
                    continue;
                }
            }
            let runtime_status = statuses
                .get(&profile.id)
                .copied()
                .unwrap_or(ProfileRuntimeStatus::Idle);
            if let Some(wanted) = filter.runtime_status {
                if runtime_status != wanted {
                    continue;
                }
            }
            filtered.push((profile, runtime_status));
        }

        let profile_ids: Vec<Uuid> = filtered.iter().map(|(p, _)| p.id).collect();
        let mut hydrated = self.ctx.repo().hydrate_profiles_bulk(&profile_ids)?;

        let mut items = Vec::with_capacity(filtered.len());
        for (profile, runtime_status) in filtered {
            let pid = profile.id;
            let (preset_id, target_os, device_label, gpu_summary, has_addon_override) =
                match hydrated.fingerprints.remove(&pid) {
                    Some(f) => {
                        let addon_override = has_custom_addon_override(&f.custom_overrides);
                        (
                            f.preset_id,
                            f.target_os,
                            f.device_label,
                            f.gpu_summary,
                            addon_override,
                        )
                    }
                    None => (
                        String::new(),
                        TargetOs::host(),
                        String::new(),
                        String::new(),
                        false,
                    ),
                };

            let acc_summary = hydrated.accounts.remove(&pid).unwrap_or_default();
            let tag_ids = hydrated.tag_ids.remove(&pid).unwrap_or_default();
            let (cdp_port, cdp_ws_url) = self.read_live_cdp_info(&profile, runtime_status);

            items.push(ProfileListItem {
                profile,
                runtime_status,
                preset_id,
                target_os,
                device_label,
                gpu_summary,
                primary_email: acc_summary.primary_email,
                has_totp: acc_summary.has_totp,
                tag_ids,
                cdp_port,
                cdp_ws_url,
                has_custom_addon_override: has_addon_override,
            });
        }

        Ok(items)
    }

    pub fn get_profile_detail(&self, id: Uuid) -> AppResult<ProfileDetailResponse> {
        let profile = self.ctx.repo().get_profile(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound).with_param("profile_id", id.to_string())
        })?;
        let fingerprint = self
            .ctx
            .repo()
            .get_profile_fingerprint(id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "missing_profile_fingerprint")
            })?;
        let proxy = match profile.proxy_id {
            Some(pid) => self
                .ctx
                .repo()
                .get_proxy(pid)?
                .filter(|p| p.deleted_at.is_none()),
            None => None,
        };
        let tags = self.ctx.repo().list_profile_tags(id)?;
        let accounts = self.ctx.repo().list_profile_accounts(id)?;
        let extension_ids = self
            .ctx
            .repo()
            .list_profile_extensions(id)?
            .into_iter()
            .map(|e| e.id)
            .collect();
        let mut runtime_status = self.ctx.runtime_status_of(id);
        if matches!(
            runtime_status,
            ProfileRuntimeStatus::Idle | ProfileRuntimeStatus::Crashed
        ) && self.ctx.lease_manager().live_browser_pid(id)?.is_some()
        {
            runtime_status = ProfileRuntimeStatus::ExternalRunning;
        }
        let engine_kind = profile.engine_kind;
        let cdp_enabled = profile.cdp_enabled;
        let (cdp_port, cdp_ws_url) = self.read_live_cdp_info(&profile, runtime_status);
        let has_addon_override = has_custom_addon_override(&fingerprint.custom_overrides);

        Ok(ProfileDetailResponse {
            detail: ProfileDetail {
                profile,
                fingerprint,
                proxy,
                tags,
                accounts,
                extension_ids,
                runtime_status,
            },
            engine_kind,
            cdp_enabled,
            cdp_port,
            cdp_ws_url,
            has_custom_addon_override: has_addon_override,
        })
    }

    pub fn create_profile(&self, req: CreateProfileRequest) -> AppResult<ProfileDetailResponse> {
        self.create_with_id(req, Uuid::new_v4())
    }

    pub(crate) fn create_with_id(
        &self,
        req: CreateProfileRequest,
        id: Uuid,
    ) -> AppResult<ProfileDetailResponse> {
        self.enforce_profile_capacity_gate()?;

        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "name")
                .with_param("reason", "empty"));
        }

        validate_startup_urls(&req.startup_urls)?;

        if let Some(gid) = req.group_id {
            let exists = self
                .ctx
                .repo()
                .get_group(gid)?
                .is_some_and(|g| g.deleted_at.is_none());
            if !exists {
                return Err(
                    AppError::new(ErrorCode::GroupNotFound).with_param("group_id", gid.to_string())
                );
            }
        }

        if let Some(pid) = req.proxy_id {
            let exists = self
                .ctx
                .repo()
                .get_proxy(pid)?
                .is_some_and(|p| p.deleted_at.is_none());
            if !exists {
                return Err(
                    AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", pid.to_string())
                );
            }
        }

        let kernel_version = req
            .kernel_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(ref kv) = kernel_version {
            validate_kernel_version(kv)?;
        }

        let engine_kind = req.engine_kind.unwrap_or(EngineKind::Camoufox);
        let cdp_enabled = match engine_kind {
            EngineKind::Camoufox => false,
            EngineKind::Chromium => req.cdp_enabled.unwrap_or(false),
        };
        let custom_overrides = normalize_custom_overrides(req.custom_overrides)?;

        let mut hardware = match req
            .preset_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pid) => PresetCatalog::global().get_preset(pid)?,
            None => PresetCatalog::global().select_random_for_os(req.target_os),
        };
        self.sync_hardware_ua_for_engine(&mut hardware, engine_kind, kernel_version.as_deref())?;

        let avatar_icon = cfm_domain::models::normalize_avatar_icon(req.avatar_icon)?;

        let now = Utc::now().timestamp_millis();

        let profile = Profile {
            id,
            name,
            group_id: req.group_id,
            proxy_id: req.proxy_id,
            kernel_version,
            startup_urls: req.startup_urls,
            notes: req.notes,
            status_badge: req.status_badge,
            color: req.color,
            avatar_icon,
            clear_on_exit: req.clear_on_exit,
            browser_theme_color: cfm_domain::models::normalize_browser_theme_color(
                req.browser_theme_color,
            )?,
            engine_kind,
            cdp_enabled,
            ubo_enabled: req.ubo_enabled,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        let fp = ProfileFingerprint {
            profile_id: id,
            engine_type: engine_kind.as_str().to_string(),
            preset_id: hardware.preset_id.clone(),
            target_os: hardware.target_os,
            hardware,
            network_policy: req.network_policy.unwrap_or_default(),
            custom_overrides,
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };

        self.ctx.repo().upsert_profile(&profile, &fp)?;

        // Bind tags & extensions; roll back profile row if any foreign ID is invalid.
        let bind_res: AppResult<()> = (|| {
            if !req.tag_ids.is_empty() {
                self.ctx.repo().set_profile_tags(id, &req.tag_ids)?;
            }
            let ext_ids = match req.extension_ids {
                Some(explicit) => explicit,
                None => self
                    .ctx
                    .repo()
                    .list_extensions()?
                    .into_iter()
                    .filter(|e| {
                        e.enabled_by_default
                            && e.deleted_at.is_none()
                            && e.engine_kind == engine_kind
                    })
                    .map(|e| e.id)
                    .collect(),
            };
            if !ext_ids.is_empty() {
                self.ctx.repo().set_profile_extensions(id, &ext_ids)?;
            }
            let bd = self.ctx.paths().profile_browser_data_dir(id);
            fs::create_dir_all(&bd).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "create_browser_data_dir")
                    .with_param("path", bd.display().to_string())
            })?;
            Ok(())
        })();

        if let Err(err) = bind_res {
            let _ = self.ctx.repo().purge_profile(id);
            let _ = fs::remove_dir_all(self.ctx.paths().profile_dir(id));
            return Err(err);
        }

        self.get_profile_detail(id)
    }

    pub fn update_profile(
        &self,
        id: Uuid,
        req: UpdateProfileRequest,
    ) -> AppResult<ProfileDetailResponse> {
        self.update_checked(id, req, None)
    }

    pub(crate) fn update_checked(
        &self,
        id: Uuid,
        req: UpdateProfileRequest,
        expected: Option<i64>,
    ) -> AppResult<ProfileDetailResponse> {
        let mut profile = self.require_active_profile(id)?;
        if expected.is_some_and(|v| v != profile.revision) {
            return Err(
                AppError::new(ErrorCode::ValidationFailed).with_param("reason", "revision_changed")
            );
        }
        let now = Utc::now().timestamp_millis();

        if let Some(raw_name) = req.name {
            let trimmed = raw_name.trim().to_string();
            if trimmed.is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "name")
                    .with_param("reason", "empty"));
            }
            profile.name = trimmed;
        }
        if let Some(group_opt) = req.group_id {
            if let Some(gid) = group_opt {
                let exists = self
                    .ctx
                    .repo()
                    .get_group(gid)?
                    .is_some_and(|g| g.deleted_at.is_none());
                if !exists {
                    return Err(AppError::new(ErrorCode::GroupNotFound)
                        .with_param("group_id", gid.to_string()));
                }
            }
            profile.group_id = group_opt;
        }
        if let Some(proxy_opt) = req.proxy_id {
            if let Some(pid) = proxy_opt {
                let exists = self
                    .ctx
                    .repo()
                    .get_proxy(pid)?
                    .is_some_and(|p| p.deleted_at.is_none());
                if !exists {
                    return Err(AppError::new(ErrorCode::ProxyNotFound)
                        .with_param("proxy_id", pid.to_string()));
                }
            }
            profile.proxy_id = proxy_opt;
        }
        if let Some(kv_opt) = req.kernel_version {
            let norm = kv_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref kv) = norm {
                validate_kernel_version(kv)?;
            }
            profile.kernel_version = norm;
        }
        if let Some(urls) = req.startup_urls {
            validate_startup_urls(&urls)?;
            profile.startup_urls = urls;
        }
        if let Some(notes) = req.notes {
            profile.notes = notes;
        }
        if let Some(badge_opt) = req.status_badge {
            profile.status_badge = badge_opt;
        }
        if let Some(color_opt) = req.color {
            profile.color = color_opt;
        }
        if let Some(clear) = req.clear_on_exit {
            profile.clear_on_exit = clear;
        }
        if let Some(theme) = req.browser_theme_color {
            profile.browser_theme_color = cfm_domain::models::normalize_browser_theme_color(theme)?;
        }
        if let Some(icon_opt) = req.avatar_icon {
            profile.avatar_icon = cfm_domain::models::normalize_avatar_icon(icon_opt)?;
        }
        if let Some(cdp) = req.cdp_enabled {
            profile.cdp_enabled = match profile.engine_kind {
                EngineKind::Camoufox => false,
                EngineKind::Chromium => cdp,
            };
        }
        if let Some(ubo) = req.ubo_enabled {
            profile.ubo_enabled = ubo;
        }
        profile.updated_at = now;

        // Validate fingerprint changes before committing profile updates
        let fp_needs_update = req.preset_id.is_some()
            || req.network_policy.is_some()
            || req.custom_overrides.is_some();
        let updated_fp = if fp_needs_update {
            let mut fp = self
                .ctx
                .repo()
                .get_profile_fingerprint(id)?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::InternalError)
                        .with_param("detail", "missing_profile_fingerprint")
                })?;
            if let Some(ref pid) = req.preset_id {
                let trimmed = pid.trim();
                let mut hw = PresetCatalog::global().get_preset(trimmed)?;
                self.sync_hardware_ua_for_engine(
                    &mut hw,
                    profile.engine_kind,
                    profile.kernel_version.as_deref(),
                )?;
                fp.preset_id = hw.preset_id.clone();
                fp.target_os = hw.target_os;
                fp.hardware = hw;
                fp.pinned_at = now;
            }
            if let Some(np) = req.network_policy {
                fp.network_policy = np;
            }
            if let Some(co) = req.custom_overrides {
                fp.custom_overrides = normalize_custom_overrides(Some(co))?;
            }
            fp.updated_at = now;
            Some(fp)
        } else {
            None
        };

        self.ctx.repo().update_profile_edit_checked(
            &profile,
            updated_fp.as_ref(),
            req.tag_ids.as_deref(),
            req.extension_ids.as_deref(),
            expected,
        )?;

        self.get_profile_detail(id)
    }

    /// Clones a profile (`F034`) while **guaranteeing a distinct `preset_id` / hardware identity**
    /// via [`PresetCatalog::select_distinct_for_clone`], with optional proxy, extensions, tags,
    /// and Idle-guarded cookie copy.
    pub async fn clone_profile(
        &self,
        id: Uuid,
        opts: Option<CloneProfileOptions>,
    ) -> AppResult<ProfileDetailResponse> {
        self.enforce_profile_capacity_gate()?;
        let opts = opts.unwrap_or_default();

        let src = self.require_active_profile(id)?;
        let src_fp = self
            .ctx
            .repo()
            .get_profile_fingerprint(id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "missing_profile_fingerprint")
            })?;

        if opts.copy_cookies {
            self.ensure_profile_idle_for_operation(id).await?;
        }

        let src_engine_kind = EngineKind::parse_str(&src_fp.engine_type)?;
        let new_cdp_enabled = match src_engine_kind {
            EngineKind::Camoufox => false,
            EngineKind::Chromium => src.cdp_enabled,
        };

        let mut cloned_hw =
            PresetCatalog::global().select_distinct_for_clone(src_fp.target_os, &src_fp.preset_id);
        self.sync_hardware_ua_for_engine(
            &mut cloned_hw,
            src_engine_kind,
            src.kernel_version.as_deref(),
        )?;

        let new_id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let new_name = opts
            .new_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{} (Copy)", src.name));

        let new_profile = Profile {
            id: new_id,
            name: new_name,
            group_id: src.group_id,
            proxy_id: if opts.copy_proxy { src.proxy_id } else { None },
            kernel_version: src.kernel_version.clone(),
            startup_urls: src.startup_urls.clone(),
            notes: src.notes.clone(),
            status_badge: src.status_badge.clone(),
            color: src.color.clone(),
            avatar_icon: src.avatar_icon.clone(),
            browser_theme_color: src.browser_theme_color.clone(),
            clear_on_exit: src.clear_on_exit,
            engine_kind: src_engine_kind,
            cdp_enabled: new_cdp_enabled,
            ubo_enabled: src.ubo_enabled,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        let new_fp = ProfileFingerprint {
            profile_id: new_id,
            engine_type: src_engine_kind.as_str().to_string(),
            preset_id: cloned_hw.preset_id.clone(),
            target_os: cloned_hw.target_os,
            hardware: cloned_hw,
            network_policy: src_fp.network_policy.clone(),
            custom_overrides: src_fp.custom_overrides.clone(),
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };

        self.ctx.repo().upsert_profile(&new_profile, &new_fp)?;

        let finalize_res: AppResult<()> = async {
            if opts.copy_tags {
                let tag_ids: Vec<Uuid> = self
                    .ctx
                    .repo()
                    .list_profile_tags(id)?
                    .into_iter()
                    .map(|t| t.id)
                    .collect();
                if !tag_ids.is_empty() {
                    self.ctx.repo().set_profile_tags(new_id, &tag_ids)?;
                }
            }
            if opts.copy_extensions {
                let ext_ids: Vec<Uuid> = self
                    .ctx
                    .repo()
                    .list_profile_extensions(id)?
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                if !ext_ids.is_empty() {
                    self.ctx.repo().set_profile_extensions(new_id, &ext_ids)?;
                }
            }

            let dst_bd = self.ctx.paths().profile_browser_data_dir(new_id);
            fs::create_dir_all(&dst_bd).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "create_clone_browser_data")
                    .with_param("path", dst_bd.display().to_string())
            })?;

            if opts.copy_cookies {
                let src_bd = self.ctx.paths().profile_browser_data_dir(id);
                match src_engine_kind {
                    EngineKind::Camoufox => {
                        if src_bd.join("cookies.sqlite").is_file() {
                            tokio::task::spawn_blocking(move || -> AppResult<()> {
                                let exported = FirefoxCookieStore::export_cookies(
                                    &src_bd,
                                    CookieFormat::Json,
                                )?;
                                let _ = FirefoxCookieStore::import_cookies(
                                    &dst_bd,
                                    CookieFormat::Json,
                                    CookieImportMode::Replace,
                                    &exported,
                                )?;
                                Ok(())
                            })
                            .await
                            .map_err(|_| {
                                AppError::new(ErrorCode::InternalError)
                                    .with_param("detail", "clone_cookies_task_join_failed")
                            })??;
                        }
                    }
                    EngineKind::Chromium => {
                        if dir_has_entries(&src_bd) {
                            let (_, kernel_bin) =
                                self.resolve_chromium_kernel(src.kernel_version.as_deref(), false)?;
                            let exported = self
                                .ctx
                                .chromium_engine()
                                .export_cookies_cdp(
                                    id,
                                    &kernel_bin,
                                    &src_bd,
                                    false,
                                    src.cdp_enabled,
                                )
                                .await?;
                            if !exported.is_empty() {
                                let _ = self
                                    .ctx
                                    .chromium_engine()
                                    .import_cookies_cdp(
                                        new_id,
                                        &kernel_bin,
                                        &dst_bd,
                                        &exported,
                                        false,
                                        new_cdp_enabled,
                                    )
                                    .await?;
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = finalize_res {
            let _ = self.ctx.repo().purge_profile(new_id);
            let _ = fs::remove_dir_all(self.ctx.paths().profile_dir(new_id));
            return Err(err);
        }

        self.get_profile_detail(new_id)
    }

    pub async fn move_profile_to_trash(&self, id: Uuid) -> AppResult<()> {
        let _ = self.require_active_profile(id)?;
        self.ensure_profile_idle_for_operation(id).await?;
        let now = Utc::now().timestamp_millis();
        self.ctx.trash_manager().move_to_trash(id, now)
    }

    // ========================================================================
    // Launch, Stop, Proxy Assignment & Running Lifecycle
    // ========================================================================

    pub async fn launch_profile(
        &self,
        id: Uuid,
        opts: Option<LaunchOptions>,
    ) -> AppResult<LaunchProfileResponse> {
        self.launch_profile_with_work_area(id, opts, None).await
    }

    pub async fn launch_profile_with_work_area(
        &self,
        id: Uuid,
        opts: Option<LaunchOptions>,
        host_work_area: Option<ScreenWorkArea>,
    ) -> AppResult<LaunchProfileResponse> {
        self.launch_profile_with_display_metrics(id, opts, host_work_area, None)
            .await
    }

    pub async fn launch_profile_with_display_metrics(
        &self,
        id: Uuid,
        opts: Option<LaunchOptions>,
        host_work_area: Option<ScreenWorkArea>,
        host_scale_factor: Option<f64>,
    ) -> AppResult<LaunchProfileResponse> {
        self.ctx.clear_profile_agent_launched(id);
        self.launch_profile_with_egress_and_scale(
            id,
            opts,
            host_work_area,
            host_scale_factor,
            None,
            None,
        )
        .await
    }

    pub async fn launch_profile_with_egress(
        &self,
        id: Uuid,
        opts: Option<LaunchOptions>,
        host_work_area: Option<ScreenWorkArea>,
        egress_policy: Option<EgressPolicy>,
        on_egress_blocked: Option<EgressBlockedCallback>,
    ) -> AppResult<LaunchProfileResponse> {
        self.launch_profile_with_egress_and_scale(
            id,
            opts,
            host_work_area,
            None,
            egress_policy,
            on_egress_blocked,
        )
        .await
    }

    async fn launch_profile_with_egress_and_scale(
        &self,
        id: Uuid,
        opts: Option<LaunchOptions>,
        host_work_area: Option<ScreenWorkArea>,
        host_scale_factor: Option<f64>,
        egress_policy: Option<EgressPolicy>,
        on_egress_blocked: Option<EgressBlockedCallback>,
    ) -> AppResult<LaunchProfileResponse> {
        if egress_policy.is_none() {
            self.ctx.clear_profile_agent_launched(id);
        }
        let _ = self.ctx.check_vault_idle_timeout();
        let profile = self.require_active_profile(id)?;

        let proxy_upstream = match profile.proxy_id {
            Some(proxy_id) => Some(resolve_proxy_upstream(
                self.ctx.repo().as_ref(),
                self.ctx.vault().as_ref(),
                proxy_id,
            )?),
            None => None,
        };

        let (extra_addon_dirs, extension_warnings) =
            self.verify_and_resolve_extensions_for_launch(id, profile.engine_kind)?;
        let settings = self.ctx.settings_service().get_settings()?;
        let strict_proxy_mode = settings.strict_proxy_mode;
        let browser_window_policy = settings.browser_window_policy();
        let disable_extension_auto_updates = settings.firefox_disable_extension_auto_updates;
        let force_ignore_warnings = opts.unwrap_or_default().force_ignore_warnings;

        let fresh_proxy_report = match profile.proxy_id {
            Some(proxy_id) => self
                .ctx
                .repo()
                .get_proxy(proxy_id)?
                .filter(|p| p.deleted_at.is_none())
                .and_then(|node| fresh_cached_proxy_report(&node, Utc::now().timestamp_millis())),
            None => None,
        };

        match profile.engine_kind {
            EngineKind::Camoufox => {
                let res = self
                    .ctx
                    .engine()
                    .launch_profile_with_egress(
                        LaunchProfileRequest {
                            profile_id: id,
                            resolved_kernel: None,
                            proxy_upstream,
                            proxy_checker: Some(Arc::clone(self.ctx.proxy_checker())),
                            preflight_proxy_report: fresh_proxy_report,
                            extra_addon_dirs,
                            strict_proxy_mode: Some(strict_proxy_mode),
                            browser_window_policy: Some(browser_window_policy),
                            host_work_area,
                            force_ignore_warnings,
                            disable_extension_auto_updates,
                            on_status: Some(self.ctx.events().profile_status_callback()),
                            on_exit: None,
                        },
                        egress_policy,
                        on_egress_blocked,
                    )
                    .await?;

                self.ctx.touch_vault_activity();
                let mut response = LaunchProfileResponse::from(res);
                response.extension_warnings = extension_warnings;
                Ok(response)
            }
            EngineKind::Chromium => {
                self.launch_chromium_profile(
                    profile,
                    proxy_upstream,
                    extra_addon_dirs,
                    extension_warnings,
                    strict_proxy_mode,
                    browser_window_policy,
                    host_work_area,
                    host_scale_factor,
                    force_ignore_warnings,
                    egress_policy,
                    on_egress_blocked,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_chromium_profile(
        &self,
        profile: Profile,
        proxy_upstream: Option<ResolvedProxyUpstream>,
        extension_dirs: Vec<PathBuf>,
        extension_warnings: Vec<ExtensionIntegrityStatus>,
        global_strict_proxy: bool,
        window_policy: BrowserWindowPolicy,
        host_work_area: Option<ScreenWorkArea>,
        host_scale_factor: Option<f64>,
        force_ignore_warnings: bool,
        egress_policy: Option<EgressPolicy>,
        on_egress_blocked: Option<EgressBlockedCallback>,
    ) -> AppResult<LaunchProfileResponse> {
        let profile_id = profile.id;
        let lease_guard = self.ctx.lease_manager().acquire(profile_id)?;
        let on_status: Option<StatusCallback> = Some(self.ctx.events().profile_status_callback());
        let mut emitted_in_progress = false;

        let fail = |err: AppError, emitted: bool, cb: &Option<StatusCallback>| -> AppError {
            if emitted {
                emit_profile_status(
                    cb,
                    profile_id,
                    ProfileRuntimeStatus::Idle,
                    Some(err.clone()),
                );
            }
            err
        };

        let fingerprint = self
            .ctx
            .repo()
            .get_profile_fingerprint(profile_id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", profile_id.to_string())
            })?;

        let (kernel_record, kernel_binary_path) =
            self.resolve_chromium_kernel(profile.kernel_version.as_deref(), false)?;
        let kernel_resources_dir = self
            .ctx
            .kernel_manager()
            .resolve_kernel_resources_dir(&kernel_record)
            .unwrap_or_else(|_| {
                kernel_binary_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default()
            });
        let dialect = kernel_record.dialect.unwrap_or(ChromiumDialect::Apostate);

        let host_work_area = host_work_area.or_else(primary_monitor_logical_work_area);
        let host_scale_factor = host_scale_factor.or_else(primary_monitor_scale_factor);

        // Proxy preflight check (mirrors Camoufox F031 semantics)
        let mut live_proxy_report: Option<ProxyHealthReport> = None;
        let mut cached_proxy_geo: Option<ProxyGeoInput> = None;
        let mut proxy_host_port: Option<(String, u16)> = None;
        let mut auth_failed = false;
        let mut unreachable = false;

        if let Some(proxy_id) = profile.proxy_id {
            emit_profile_status(
                &on_status,
                profile_id,
                ProfileRuntimeStatus::CheckingProxy,
                None,
            );
            emitted_in_progress = true;

            let proxy_node = match self.ctx.repo().get_proxy(proxy_id) {
                Ok(Some(node)) if node.deleted_at.is_none() => node,
                Ok(_) => {
                    return Err(fail(
                        AppError::new(ErrorCode::ProxyNotFound)
                            .with_param("proxy_id", proxy_id.to_string()),
                        emitted_in_progress,
                        &on_status,
                    ));
                }
                Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
            };

            if proxy_upstream.is_none() {
                return Err(fail(
                    AppError::new(ErrorCode::ProxyNotFound)
                        .with_param("proxy_id", proxy_id.to_string()),
                    emitted_in_progress,
                    &on_status,
                ));
            }

            proxy_host_port = Some((proxy_node.host.clone(), proxy_node.port));
            if has_node_cached_geo(&proxy_node) {
                cached_proxy_geo = Some(ProxyGeoInput::from(&proxy_node));
            }

            if let Some(cached_report) =
                fresh_cached_proxy_report(&proxy_node, Utc::now().timestamp_millis())
            {
                live_proxy_report = Some(cached_report);
            } else {
                match self.ctx.proxy_checker().check_proxy(proxy_id, None).await {
                    Ok(report) => {
                        if report.health_status == ProxyHealthStatus::Error {
                            unreachable = true;
                        } else {
                            live_proxy_report = Some(report);
                        }
                    }
                    Err(err) if err.code == ErrorCode::ProxyAuthFailed => {
                        auth_failed = true;
                    }
                    Err(err) if err.code == ErrorCode::ProxyUnreachable => {
                        unreachable = true;
                    }
                    Err(err) if err.code == ErrorCode::GeoIpLookupFailed => {
                        if cached_proxy_geo.is_some() {
                            tracing::warn!(
                                profile_id = %profile_id,
                                "remote GeoIP endpoints failed on reachable proxy; continuing Chromium launch with cached GeoIP while keeping ProxyBridgeServer active"
                            );
                        } else if !force_ignore_warnings {
                            return Err(fail(err, emitted_in_progress, &on_status));
                        } else {
                            tracing::warn!(
                                profile_id = %profile_id,
                                "bypassing GeoIpLookupFailed under force_ignore_warnings for Chromium launch; keeping ProxyBridgeServer active"
                            );
                        }
                    }
                    Err(err) => {
                        return Err(fail(err, emitted_in_progress, &on_status));
                    }
                }
            }
        }

        let proxy_state = if let Some((ref host, port)) = proxy_host_port {
            if auth_failed {
                PreflightProxyState::AuthFailed { host, port }
            } else if unreachable {
                PreflightProxyState::Unreachable { host, port }
            } else if let Some(ref report) = live_proxy_report {
                if report.health_status == ProxyHealthStatus::Unchecked {
                    PreflightProxyState::Unchecked {
                        host,
                        port,
                        cached_geo: Some(ProxyGeoInput::from(report)),
                    }
                } else {
                    PreflightProxyState::Healthy {
                        host,
                        port,
                        geo: ProxyGeoInput::from(report),
                    }
                }
            } else {
                PreflightProxyState::Unchecked {
                    host,
                    port,
                    cached_geo: cached_proxy_geo.clone(),
                }
            }
        } else {
            PreflightProxyState::NoProxy
        };

        let resolved_state_label = match &proxy_state {
            PreflightProxyState::NoProxy => "NoProxy",
            PreflightProxyState::Healthy { .. } => "Healthy",
            PreflightProxyState::Unchecked { .. } => "Unchecked",
            PreflightProxyState::Unreachable { .. } => "Unreachable",
            PreflightProxyState::AuthFailed { .. } => "AuthFailed",
        };
        tracing::debug!(
            target: "cfm_app::profile",
            profile_id = %profile_id,
            has_cached_geo = cached_proxy_geo.is_some(),
            resolved_proxy_state = resolved_state_label,
            force_ignore_warnings = force_ignore_warnings,
            "chromium preflight proxy state resolved"
        );

        let schema = PropertiesSchema::load_or_embedded(None);
        let preflight_result = CoherenceChecker::validate_preflight_with_schema(
            &PreflightInput {
                profile_id,
                fingerprint: &fingerprint,
                global_strict_proxy,
                proxy_state,
            },
            &schema,
        );

        if preflight_result.should_block_launch(force_ignore_warnings) {
            let primary_err = preflight_result
                .blocking_errors
                .iter()
                .find(|i| !i.force_ignorable)
                .or_else(|| preflight_result.blocking_errors.first())
                .map(|i| i.error.clone())
                .unwrap_or_else(|| {
                    AppError::new(ErrorCode::InternalError).with_param("detail", "preflight_failed")
                });
            tracing::warn!(
                target: "cfm_app::profile",
                profile_id = %profile_id,
                resolved_proxy_state = resolved_state_label,
                blocking_code = primary_err.code.as_str(),
                "chromium launch blocked by preflight"
            );
            return Err(fail(primary_err, emitted_in_progress, &on_status));
        }

        emit_profile_status(&on_status, profile_id, ProfileRuntimeStatus::Starting, None);
        emitted_in_progress = true;

        // Spin up per-profile loopback ProxyBridgeServer (Kill-Switch + optional Egress Firewall)
        let mut bridge: Option<ProxyBridgeServer> = None;
        let mut bridge_port: Option<u16> = None;
        if profile.proxy_id.is_some() {
            if let Some(upstream) = proxy_upstream {
                let server = match ProxyBridgeServer::start_with_config(
                    upstream,
                    CancellationToken::new(),
                    ProxyBridgeConfig {
                        // Browser pages open 6-12 parallel sockets at once; tolerate brief 4G/residential
                        // proxy rotations while keeping ZERO direct host fallback and 1-hit auth kill.
                        max_consecutive_upstream_failures: 15,
                        egress_policy,
                        on_egress_blocked,
                        ..ProxyBridgeConfig::default()
                    },
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
                };
                bridge_port = Some(server.local_port());
                bridge = Some(server);
            }
        } else if let Some(policy) = egress_policy.filter(|p| p.has_domain_rules()) {
            let server = match ProxyBridgeServer::start_direct_egress_firewall(
                policy,
                on_egress_blocked,
                CancellationToken::new(),
            )
            .await
            {
                Ok(s) => s,
                Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
            };
            bridge_port = Some(server.local_port());
            bridge = Some(server);
        }

        let live_geo = live_proxy_report.as_ref().map(ProxyGeoInput::from);
        let effective_proxy_geo = live_geo.as_ref().or(cached_proxy_geo.as_ref());
        let resolved_network =
            ProxyAlignedNetwork::resolve(&fingerprint.network_policy, effective_proxy_geo);

        let window_size = resolve_chromium_window_size(window_policy, host_work_area, &fingerprint);
        let flags = build_chromium_launch_flags(ChromiumFlagInput {
            profile_id,
            fingerprint: &fingerprint,
            resolved_network: Some(&resolved_network),
            host_limits: host_hardware_limits(),
            dialect,
            source_repo: kernel_record.source_repo.as_deref(),
            bridge_port,
            window_size,
            enable_noise: true,
            host_os: Some(TargetOs::host()),
            host_scale_factor,
        });

        let browser_data_dir = self.ctx.paths().profile_browser_data_dir(profile_id);
        let plan = match self
            .ctx
            .chromium_engine()
            .prepare_launch(&PrepareLaunchRequest {
                profile_id,
                kernel_binary_path,
                kernel_resources_dir,
                browser_data_dir: browser_data_dir.clone(),
                browser_theme_color: profile.browser_theme_color,
                startup_urls: profile.startup_urls,
                bridge_port,
                target_os: fingerprint.target_os,
                camou_config: serde_json::Value::Object(serde_json::Map::new()),
                camou_prefs: None,
                engine_kind: EngineKind::Chromium,
                chromium_args: flags.args,
                extension_dirs,
                cdp_enabled: profile.cdp_enabled,
                window_size: Some(flags.window_size),
            }) {
            Ok(p) => p,
            Err(err) => {
                if let Some(b) = bridge.take() {
                    b.shutdown().await;
                }
                return Err(fail(err, emitted_in_progress, &on_status));
            }
        };

        let mut attachments = SpawnAttachments::for_engine(EngineKind::Chromium);
        attachments.bridge = bridge;
        attachments.lease = Some(lease_guard);
        attachments.on_status = on_status.clone();
        attachments.on_exit = None;

        let instance = match self
            .ctx
            .chromium_engine()
            .spawn_with_attachments(plan, attachments)
            .await
        {
            Ok(inst) => inst,
            Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
        };

        if let Err(err) = self
            .ctx
            .repo()
            .record_profile_launch(profile_id, instance.started_at)
        {
            tracing::warn!(
                profile_id = %profile_id,
                error_code = err.code.as_str(),
                "failed to record Chromium profile launch stats"
            );
        }

        let (cdp_port, cdp_ws_url) = if profile.cdp_enabled {
            let cdp_fut = self
                .ctx
                .chromium_engine()
                .resolve_running_cdp_endpoint_for_profile(
                    profile_id,
                    &browser_data_dir,
                    CHROMIUM_LAUNCH_CDP_WAIT_TIMEOUT,
                );
            let exit_fut = self.ctx.supervisor().wait_for_exit(profile_id);
            tokio::select! {
                biased;
                res = cdp_fut => match res {
                    Ok((port, ws_url)) => (Some(port), Some(ws_url)),
                    Err(err) => {
                        tracing::warn!(
                            profile_id = %profile_id,
                            error_code = err.code.as_str(),
                            "timed out waiting for Chromium DevToolsActivePort after launch"
                        );
                        (None, None)
                    }
                },
                _ = exit_fut => (None, None),
            }
        } else {
            (None, None)
        };

        self.ctx.touch_vault_activity();
        let preflight = preflight_result.to_domain_report(Vec::new());

        Ok(LaunchProfileResponse {
            instance,
            preflight,
            filtered_keys: Vec::new(),
            engine_kind: EngineKind::Chromium,
            cdp_port,
            cdp_ws_url,
            clamping_warnings: flags.warnings,
            extension_warnings,
        })
    }

    pub async fn stop_profile(&self, id: Uuid) -> AppResult<()> {
        let engine_kind = self
            .ctx
            .repo()
            .get_profile(id)?
            .map(|p| p.engine_kind)
            .unwrap_or(EngineKind::Camoufox);
        let res = self.ctx.engine_for(engine_kind).stop(id).await;
        if res.is_ok() {
            self.ctx.clear_profile_agent_launched(id);
        } else if res
            .as_ref()
            .is_err_and(|err| err.code == ErrorCode::ProfileNotRunning)
        {
            // The supervisor cannot stop a browser it did not launch. Report a live lease
            // as a conflict rather than claiming the browser is stopped. Never kill by PID.
            if let Some(pid) = self.ctx.lease_manager().live_browser_pid(id)? {
                return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", id.to_string())
                    .with_param("pid", pid.to_string())
                    .with_param("reason", "external_running"));
            }
        }
        res
    }

    pub fn assign_profile_proxy(
        &self,
        profile_id: Uuid,
        proxy_id: Option<Uuid>,
    ) -> AppResult<AssignProxyResult> {
        let now = Utc::now().timestamp_millis();
        self.ctx
            .repo()
            .assign_profile_proxy(profile_id, proxy_id, now)?;
        let profile = self.ctx.repo().get_profile(profile_id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string())
        })?;

        let (proxy_usage, is_reused) = match proxy_id {
            Some(pid) => {
                let usage = self.ctx.proxy_checker().get_proxy_usage(pid)?;
                let reused = is_proxy_reused(&usage, Some(profile_id));
                (Some(usage), reused)
            }
            None => (None, false),
        };

        Ok(AssignProxyResult {
            profile,
            proxy_usage,
            is_reused,
        })
    }

    /// IDs controlled by this supervisor only. The desktop turns these into Stop buttons;
    /// externally running profiles are visible via list/detail, never this control surface.
    pub async fn get_running_profile_ids(&self) -> Vec<Uuid> {
        self.ctx.running_profile_ids().await
    }

    pub async fn shutdown_all_running_profiles(&self) -> AppResult<u32> {
        let count = self.ctx.running_profile_ids().await.len() as u32;
        self.ctx.stop_all().await?;
        Ok(count)
    }

    // ========================================================================
    // Profile Accounts & 2FA TOTP
    // ========================================================================

    pub fn list_profile_accounts(&self, profile_id: Uuid) -> AppResult<Vec<ProfileAccount>> {
        if self.ctx.repo().get_profile(profile_id)?.is_none() {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string()));
        }
        self.ctx.repo().list_profile_accounts(profile_id)
    }

    pub fn upsert_profile_account(
        &self,
        req: UpsertProfileAccountRequest,
    ) -> AppResult<ProfileAccount> {
        let _ = self.ctx.check_vault_idle_timeout();
        let _ = self.require_active_profile(req.profile_id)?;

        let label = req.service_label.trim().to_string();
        if label.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "service_label")
                .with_param("reason", "empty"));
        }

        let existing = match req.id {
            Some(aid) => {
                let acct = self.ctx.repo().get_profile_account(aid)?.ok_or_else(|| {
                    AppError::new(ErrorCode::AccountNotFound)
                        .with_param("account_id", aid.to_string())
                })?;
                if acct.profile_id != req.profile_id {
                    return Err(AppError::new(ErrorCode::AccountNotFound)
                        .with_param("account_id", aid.to_string()));
                }
                Some(acct)
            }
            None => None,
        };

        let site_origin = match req.site_origin {
            Some(Some(raw)) => normalize_site_origin(Some(raw))?,
            Some(None) => None,
            None => existing.as_ref().and_then(|e| e.site_origin.clone()),
        };

        // Parse optional TOTP secret (accepting BOTH raw Base32 and `otpauth://totp/...` URIs)
        let mut parsed_digits = req.totp_digits;
        let mut parsed_period = req.totp_period;
        let mut parsed_algo = req.totp_algorithm;

        let (totp_secret_enc, has_totp) = if req.clear_totp_secret {
            (SecretBlobUpdate::Clear, false)
        } else if let Some(raw_totp) = req
            .totp_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let normalized = if raw_totp.to_ascii_lowercase().starts_with("otpauth://") {
                let parsed = crypto_parse_otpauth_uri(raw_totp)?;
                if parsed_digits.is_none() {
                    parsed_digits = Some(parsed.digits);
                }
                if parsed_period.is_none() {
                    parsed_period = Some(parsed.period);
                }
                if parsed_algo.is_none() {
                    parsed_algo = Some(parsed.algorithm);
                }
                parsed.secret
            } else {
                normalize_base32_secret(raw_totp)?
            };
            let enc = self
                .ctx
                .vault()
                .encrypt_string(normalized.expose_secret())?;
            (SecretBlobUpdate::Set(enc), true)
        } else {
            (
                SecretBlobUpdate::Keep,
                existing.as_ref().is_some_and(|e| e.has_totp),
            )
        };

        let (password_enc, has_password) = if req.clear_password {
            (SecretBlobUpdate::Clear, false)
        } else if let Some(password) = req.password.as_deref().filter(|s| !s.is_empty()) {
            let enc = self.ctx.vault().encrypt_string(password)?;
            (SecretBlobUpdate::Set(enc), true)
        } else {
            (
                SecretBlobUpdate::Keep,
                existing.as_ref().is_some_and(|e| e.has_password),
            )
        };

        let (secret_notes_enc, has_secret_notes) = if req.clear_secret_notes {
            (SecretBlobUpdate::Clear, false)
        } else if let Some(notes) = req.secret_notes.as_deref().filter(|s| !s.is_empty()) {
            let enc = self.ctx.vault().encrypt_string(notes)?;
            (SecretBlobUpdate::Set(enc), true)
        } else {
            (
                SecretBlobUpdate::Keep,
                existing.as_ref().is_some_and(|e| e.has_secret_notes),
            )
        };

        let totp_digits = parsed_digits
            .or_else(|| existing.as_ref().map(|e| e.totp_digits))
            .unwrap_or(6);
        let totp_period = parsed_period
            .or_else(|| existing.as_ref().map(|e| e.totp_period))
            .unwrap_or(30);
        let totp_algorithm = parsed_algo
            .or_else(|| existing.as_ref().map(|e| e.totp_algorithm))
            .unwrap_or(TotpAlgorithm::Sha1);

        if !matches!(totp_digits, 6 | 8) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "totp_digits")
                .with_param("reason", "must_be_6_or_8"));
        }
        if totp_period == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "totp_period")
                .with_param("reason", "must_be_positive"));
        }

        let now = Utc::now().timestamp_millis();
        let id = existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id);
        let account = ProfileAccount {
            id,
            profile_id: req.profile_id,
            service_label: label,
            username_or_email: req.username_or_email,
            site_origin,
            has_password,
            has_secret_notes,
            has_totp,
            totp_digits,
            totp_period,
            totp_algorithm,
            revision: existing.as_ref().map_or(1, |e| e.revision),
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
        };

        self.ctx
            .repo()
            .upsert_profile_account(&account, secret_notes_enc, totp_secret_enc)?;
        if !matches!(password_enc, SecretBlobUpdate::Keep) {
            self.ctx.repo().set_account_password_enc(id, password_enc)?;
        }
        self.ctx.touch_vault_activity();

        self.ctx.repo().get_profile_account(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::AccountNotFound).with_param("account_id", id.to_string())
        })
    }

    pub fn delete_profile_account(&self, account_id: Uuid) -> AppResult<()> {
        self.ctx.repo().delete_profile_account(account_id)
    }

    pub fn reveal_account_secret_notes(&self, account_id: Uuid) -> AppResult<Option<String>> {
        let _ = self.ctx.check_vault_idle_timeout();
        if !self.ctx.vault().is_unlocked() {
            return Err(AppError::new(ErrorCode::VaultLocked));
        }
        let secrets = self
            .ctx
            .repo()
            .get_account_secrets_enc(account_id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::AccountNotFound)
                    .with_param("account_id", account_id.to_string())
            })?;

        let revealed = match secrets.secret_notes_enc {
            Some(ref blob) if !blob.is_empty() => {
                let plain = self.ctx.vault().decrypt_string(blob)?;
                Some(plain.expose_secret().to_string())
            }
            _ => None,
        };
        self.ctx.touch_vault_activity();
        Ok(revealed)
    }

    /// Origin-verified Blind Vault autofill directly from Rust Vault into a running Chromium tab
    /// over loopback CDP `Input.insertText` (prompt hygiene + anti-phishing origin check).
    ///
    /// Never returns passwords, TOTP secrets, or OTP codes to the caller. Note: callers that also
    /// possess raw `cdp:connect` DevTools access to the same session can still inspect DOM inputs.
    pub async fn blind_fill_profile_account(
        &self,
        profile_id: Uuid,
        req: BlindFillAccountRequest,
        actor_key: Option<&AgentKeyRecord>,
    ) -> AppResult<BlindFillAccountResponse> {
        let _ = self.ctx.check_vault_idle_timeout();
        let profile = self.require_active_profile(profile_id)?;

        let actor_type = if actor_key.is_some() {
            AuditActorType::Agent
        } else {
            AuditActorType::Human
        };
        let agent_key_id = actor_key.map(|k| k.id);
        let agent_name = actor_key.map(|k| k.name.clone());

        if profile.engine_kind != EngineKind::Chromium {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "engine_kind")
                .with_param("reason", "blind_fill_requires_chromium"));
        }
        if !profile.cdp_enabled {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_enabled")
                .with_param("reason", "cdp_disabled"));
        }
        if !req.fill_username && !req.fill_password && !req.fill_totp {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "fields")
                .with_param("reason", "nothing_to_fill"));
        }

        let account = self
            .ctx
            .repo()
            .get_profile_account(req.account_id)?
            .filter(|a| a.profile_id == profile_id)
            .ok_or_else(|| {
                AppError::new(ErrorCode::AccountNotFound)
                    .with_param("account_id", req.account_id.to_string())
            })?;

        let Some(expected_origin) = account.site_origin.clone() else {
            self.ctx
                .agent_service()
                .record_audit_log_async(NewSecurityAuditLog {
                    created_at: Utc::now().timestamp_millis(),
                    actor_type,
                    agent_key_id,
                    agent_name,
                    profile_id: Some(profile_id),
                    action: "blind_fill.denied".to_string(),
                    decision: AuditDecision::Deny,
                    target: Some(account.service_label),
                    reason: Some("site_origin_required".to_string()),
                })
                .await;
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "site_origin")
                .with_param("reason", "site_origin_required"));
        };

        let is_running = self.ctx.supervisor().is_profile_active(profile_id).await
            || self.ctx.runtime_status_of(profile_id) == ProfileRuntimeStatus::Running;
        if !is_running {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "profile_id")
                .with_param("reason", "profile_not_running"));
        }

        let ws_url = match self
            .read_live_cdp_info(&profile, ProfileRuntimeStatus::Running)
            .1
        {
            Some(url) => url,
            None => {
                let bd = self.ctx.paths().profile_browser_data_dir(profile_id);
                self.ctx
                    .chromium_engine()
                    .resolve_running_cdp_endpoint_for_profile(
                        profile_id,
                        &bd,
                        Duration::from_secs(2),
                    )
                    .await
                    .map(|(_, url)| url)?
            }
        };

        let mut payload = BlindFillPayload::default();
        if req.fill_username {
            let trimmed = account.username_or_email.trim();
            if trimmed.is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "username")
                    .with_param("reason", "username_not_stored"));
            }
            payload.username = Some(trimmed.to_string());
        }

        if req.fill_password || req.fill_totp {
            if !self.ctx.vault().is_unlocked() {
                return Err(AppError::new(ErrorCode::VaultLocked));
            }
            let secrets = self
                .ctx
                .repo()
                .get_account_secrets_enc(account.id)?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::AccountNotFound)
                        .with_param("account_id", account.id.to_string())
                })?;

            if req.fill_password {
                let Some(ref blob) = secrets.password_enc.filter(|b| !b.is_empty()) else {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "password")
                        .with_param("reason", "password_not_stored"));
                };
                let plain = self.ctx.vault().decrypt_string(blob)?;
                payload.password = Some(Zeroizing::new(plain.expose_secret().to_string()));
            }

            if req.fill_totp {
                let Some(ref blob) = secrets.totp_secret_enc.filter(|b| !b.is_empty()) else {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "totp")
                        .with_param("reason", "totp_not_stored"));
                };
                let plain = self.ctx.vault().decrypt_string(blob)?;
                let generated = generate_totp_now(
                    plain.expose_secret(),
                    account.totp_algorithm,
                    account.totp_digits,
                    account.totp_period,
                )?;
                payload.totp_code = Some(Zeroizing::new(generated.code));
            }
        }

        let selectors = BlindFillSelectors {
            target_id: req.target_id,
            username_selector: req.username_selector,
            password_selector: req.password_selector,
            totp_selector: req.totp_selector,
        };

        let mut cdp = CdpClient::connect_loopback_url(&ws_url, DEFAULT_CDP_TIMEOUT).await?;
        let fill_res = cdp
            .blind_fill_credentials(&expected_origin, &payload, &selectors)
            .await;

        // Explicitly drop zeroized credential buffers before returning
        drop(payload);

        match fill_res {
            Ok(outcome) => {
                self.ctx
                    .agent_service()
                    .record_audit_log_async(NewSecurityAuditLog {
                        created_at: Utc::now().timestamp_millis(),
                        actor_type,
                        agent_key_id,
                        agent_name,
                        profile_id: Some(profile_id),
                        action: "blind_fill.allowed".to_string(),
                        decision: AuditDecision::Allow,
                        target: Some(outcome.verified_origin.clone()),
                        reason: Some(format!("fields={}", outcome.filled_fields.join(","))),
                    })
                    .await;
                self.ctx.touch_vault_activity();
                Ok(BlindFillAccountResponse {
                    verified_origin: outcome.verified_origin,
                    filled_fields: outcome.filled_fields,
                })
            }
            Err(err) => {
                let is_mismatch =
                    err.params.get("reason").map(String::as_str) == Some("origin_mismatch");
                let action = if is_mismatch {
                    "blind_fill.origin_mismatch"
                } else {
                    "blind_fill.failed"
                };
                let reason_text = if is_mismatch {
                    format!(
                        "expected={expected_origin},actual={}",
                        err.params
                            .get("actual")
                            .map(String::as_str)
                            .unwrap_or("unknown")
                    )
                } else {
                    format!(
                        "{}:{}",
                        err.code.as_str(),
                        err.params
                            .get("reason")
                            .map(String::as_str)
                            .unwrap_or("error")
                    )
                };
                self.ctx
                    .agent_service()
                    .record_audit_log_async(NewSecurityAuditLog {
                        created_at: Utc::now().timestamp_millis(),
                        actor_type,
                        agent_key_id,
                        agent_name,
                        profile_id: Some(profile_id),
                        action: action.to_string(),
                        decision: AuditDecision::Deny,
                        target: Some(expected_origin),
                        reason: Some(reason_text),
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Passive TOTP polling endpoint: checks idle timeout and NEVER refreshes activity timer.
    pub fn get_profile_totp_codes(
        &self,
        profile_ids: Vec<Uuid>,
    ) -> AppResult<Vec<AccountTotpEntry>> {
        let _ = self.ctx.check_vault_idle_timeout();
        if profile_ids.is_empty() {
            return Ok(Vec::new());
        }

        let secrets_list = self
            .ctx
            .repo()
            .list_profile_totp_secrets_enc(&profile_ids)?;
        if secrets_list.is_empty() {
            return Ok(Vec::new());
        }
        if !self.ctx.vault().is_unlocked() {
            return Err(AppError::new(ErrorCode::VaultLocked));
        }

        let mut entries = Vec::with_capacity(secrets_list.len());
        for sec in secrets_list {
            let Some(ref blob) = sec.totp_secret_enc else {
                continue;
            };
            if blob.is_empty() {
                continue;
            }
            let plain = self.ctx.vault().decrypt_string(blob)?;
            let generated = generate_totp_now(
                plain.expose_secret(),
                sec.totp_algorithm,
                sec.totp_digits,
                sec.totp_period,
            )?;
            entries.push(AccountTotpEntry {
                account_id: sec.account_id,
                profile_id: sec.profile_id,
                code: generated.code,
                remaining_seconds: generated.remaining_seconds,
                period: generated.period,
            });
        }
        Ok(entries)
    }

    pub fn parse_otpauth_uri(&self, uri: String) -> AppResult<ParsedOtpAuth> {
        crypto_parse_otpauth_uri(&uri).map(|p| p.into_domain_dto())
    }

    // ========================================================================
    // Fingerprints & Static Preflight
    // ========================================================================

    pub fn list_device_presets(&self, target_os: Option<TargetOs>) -> Vec<DevicePresetSummary> {
        PresetCatalog::global().list_presets(target_os)
    }

    pub fn preview_fingerprint_preflight(
        &self,
        profile_id: Uuid,
    ) -> AppResult<FingerprintPreflightPreview> {
        let profile = self.require_active_profile(profile_id)?;
        let fp = self
            .ctx
            .repo()
            .get_profile_fingerprint(profile_id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "missing_profile_fingerprint")
            })?;

        let kernel_record = match profile.kernel_version.as_deref() {
            Some(ver) => self
                .ctx
                .kernel_manager()
                .get_kernel(ver)?
                .filter(|k| k.engine_kind == profile.engine_kind),
            None => self
                .ctx
                .kernel_manager()
                .get_active_kernel_for_engine(profile.engine_kind)?,
        };
        let kernel_res_dir = if profile.engine_kind == EngineKind::Camoufox {
            kernel_record.as_ref().and_then(|rec| {
                self.ctx
                    .kernel_manager()
                    .resolve_kernel_resources_dir(rec)
                    .ok()
            })
        } else {
            None
        };
        let schema = PropertiesSchema::load_or_embedded(kernel_res_dir.as_deref());

        let proxy_node = match profile.proxy_id {
            Some(pid) => {
                let node = self
                    .ctx
                    .repo()
                    .get_proxy(pid)?
                    .filter(|p| p.deleted_at.is_none())
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::ProxyNotFound)
                            .with_param("proxy_id", pid.to_string())
                    })?;
                Some(node)
            }
            None => None,
        };
        let proxy_state = match proxy_node.as_ref() {
            Some(node) => PreflightProxyState::from_proxy_node(node),
            None => PreflightProxyState::NoProxy,
        };

        let global_strict_proxy = self
            .ctx
            .settings_service()
            .get_settings()?
            .strict_proxy_mode;
        let input = PreflightInput {
            profile_id,
            fingerprint: &fp,
            global_strict_proxy,
            proxy_state,
        };

        let result = CoherenceChecker::validate_preflight_with_schema(&input, &schema);
        let filtered_keys: Vec<String> = schema
            .validate_and_filter_overrides(&fp.custom_overrides)
            .map(|(_, diags)| diags.into_iter().map(|d| d.key).collect())
            .unwrap_or_default();
        let report = result.to_domain_report(filtered_keys.clone());

        Ok(FingerprintPreflightPreview {
            passed: result.passed,
            can_force_ignore: result.can_force_ignore,
            diagnostics: report.diagnostics,
            blocking_errors: result.blocking_errors,
            warnings: result.warnings,
            filtered_keys,
            resolved_network: result.resolved_network,
            schema_source: schema.source(),
        })
    }

    // ========================================================================
    // Engine-Dispatched Cookies (Firefox `cookies.sqlite` + Chromium CDP)
    // ========================================================================

    pub async fn import_profile_cookies(
        &self,
        profile_id: Uuid,
        format: CookieFormat,
        mode: CookieImportMode,
        content: String,
    ) -> AppResult<CookieImportStats> {
        let profile = self.require_active_profile(profile_id)?;
        match profile.engine_kind {
            EngineKind::Camoufox => {
                self.ctx
                    .engine()
                    .import_profile_cookies(profile_id, format, mode, &content)
                    .await
            }
            EngineKind::Chromium => {
                let now_secs = Utc::now().timestamp();
                let (cookies, parse_skipped) =
                    FirefoxCookieStore::parse_cookies(format, &content, now_secs)?;
                let is_running = self.ctx.supervisor().is_profile_active(profile_id).await;
                let browser_data_dir = self.ctx.paths().profile_browser_data_dir(profile_id);
                let kernel_bin = if is_running {
                    PathBuf::new()
                } else {
                    self.resolve_chromium_kernel(profile.kernel_version.as_deref(), false)?
                        .1
                };
                let imported = self
                    .ctx
                    .chromium_engine()
                    .import_cookies_cdp_with_mode(
                        profile_id,
                        &kernel_bin,
                        &browser_data_dir,
                        &cookies,
                        is_running,
                        profile.cdp_enabled,
                        mode == CookieImportMode::Replace,
                    )
                    .await?;
                let cdp_skipped = cookies.len().saturating_sub(imported) as u32;
                Ok(CookieImportStats {
                    added: imported as u32,
                    updated: 0,
                    skipped: parse_skipped.saturating_add(cdp_skipped),
                })
            }
        }
    }

    pub async fn export_profile_cookies(
        &self,
        profile_id: Uuid,
        format: CookieFormat,
    ) -> AppResult<String> {
        let profile = self.require_active_profile(profile_id)?;
        match profile.engine_kind {
            EngineKind::Camoufox => {
                self.ctx
                    .engine()
                    .export_profile_cookies(profile_id, format)
                    .await
            }
            EngineKind::Chromium => {
                let is_running = self.ctx.supervisor().is_profile_active(profile_id).await;
                let browser_data_dir = self.ctx.paths().profile_browser_data_dir(profile_id);
                let kernel_bin = if is_running {
                    PathBuf::new()
                } else {
                    self.resolve_chromium_kernel(profile.kernel_version.as_deref(), false)?
                        .1
                };
                let cookies = self
                    .ctx
                    .chromium_engine()
                    .export_cookies_cdp(
                        profile_id,
                        &kernel_bin,
                        &browser_data_dir,
                        is_running,
                        profile.cdp_enabled,
                    )
                    .await?;
                FirefoxCookieStore::format_cookies(format, &cookies)
            }
        }
    }

    // ========================================================================
    // `.onp` Full-Profile Archives (`F035`)
    // ========================================================================

    pub async fn export_profile_archive(
        &self,
        profile_id: Uuid,
        dest_path: String,
        password: Option<String>,
        opts: Option<ExportProfileArchiveOptions>,
    ) -> AppResult<CfmpExportSummary> {
        let profile = self.require_active_profile(profile_id)?;
        let req_opts = opts.unwrap_or_default();

        // Self-heal stale zombie leases & enforce strict Idle guard before export
        self.ensure_profile_idle_for_operation(profile_id).await?;

        let include_accounts = req_opts.include_accounts;
        if include_accounts {
            let _ = self.ctx.check_vault_idle_timeout();
        }

        let cookie_snapshot_json = if profile.engine_kind == EngineKind::Chromium
            && req_opts.effective_include_cookie_snapshot()
        {
            let browser_data_dir = self.ctx.paths().profile_browser_data_dir(profile_id);
            let (_, kernel_bin) =
                self.resolve_chromium_kernel(profile.kernel_version.as_deref(), false)?;
            let cookies = self
                .ctx
                .chromium_engine()
                .export_cookies_cdp(
                    profile_id,
                    &kernel_bin,
                    &browser_data_dir,
                    false,
                    profile.cdp_enabled,
                )
                .await?;
            Some(serialize_cookie_snapshot(&cookies)?)
        } else {
            None
        };

        let storage_opts = CfmpExportOptions {
            include_accounts,
            include_extensions: req_opts.include_extensions,
            skip_cache: req_opts.effective_skip_cache(),
            cookie_snapshot_json,
        };

        let secret_pw = password.map(RedactedSecret::from);
        let archive_io = Arc::clone(self.ctx.archive_io());
        let dest = PathBuf::from(dest_path);

        let summary = tokio::task::spawn_blocking(move || {
            archive_io.export_profile(profile_id, &dest, secret_pw.as_ref(), &storage_opts)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "archive_export_task_join_failed")
        })??;

        if include_accounts {
            self.ctx.touch_vault_activity();
        }
        Ok(summary)
    }

    pub async fn import_profile_archive(
        &self,
        src_path: String,
        password: Option<String>,
    ) -> AppResult<ImportProfileArchiveResponse> {
        self.enforce_profile_capacity_gate()?;
        let _ = self.ctx.check_vault_idle_timeout();

        // Normalize empty Some("") -> None on import so plaintext .onp archives do not
        // trip CfmpCipher::open's mode-downgrade guard.
        let secret_pw = password.filter(|p| !p.is_empty()).map(RedactedSecret::from);
        let archive_io = Arc::clone(self.ctx.archive_io());
        let src = PathBuf::from(src_path);

        let import_res = tokio::task::spawn_blocking(move || {
            archive_io.import_profile(&src, secret_pw.as_ref())
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "archive_import_task_join_failed")
        })??;

        // Best-effort cross-machine Chromium cookie snapshot restore (NEVER rolls back profile!)
        let mut cookie_snapshot_restored = false;
        let mut cookie_snapshot_warning: Option<String> = None;
        if import_res.profile.engine_kind == EngineKind::Chromium {
            if let Some(snapshot_bytes) = import_res.cookie_snapshot_json.as_deref() {
                match deserialize_cookie_snapshot(snapshot_bytes) {
                    Ok(cookies) if cookies.is_empty() => {
                        cookie_snapshot_restored = true;
                    }
                    Ok(cookies) => {
                        match self.resolve_chromium_kernel(
                            import_res.profile.kernel_version.as_deref(),
                            true,
                        ) {
                            Ok((_, kernel_bin)) => {
                                let dst_bd = self
                                    .ctx
                                    .paths()
                                    .profile_browser_data_dir(import_res.profile.id);
                                match self
                                    .ctx
                                    .chromium_engine()
                                    .import_cookies_cdp(
                                        import_res.profile.id,
                                        &kernel_bin,
                                        &dst_bd,
                                        &cookies,
                                        false,
                                        import_res.profile.cdp_enabled,
                                    )
                                    .await
                                {
                                    Ok(_) => {
                                        cookie_snapshot_restored = true;
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            profile_id = %import_res.profile.id,
                                            error_code = err.code.as_str(),
                                            "failed to restore Chromium cookie snapshot after .onp import (profile kept)"
                                        );
                                        cookie_snapshot_warning = Some(format!(
                                            "cookie_snapshot_restore_failed:{}",
                                            err.code.as_str()
                                        ));
                                    }
                                }
                            }
                            Err(_) => {
                                tracing::warn!(
                                    profile_id = %import_res.profile.id,
                                    "skipped Chromium cookie snapshot restore because no Chromium kernel is installed (profile kept)"
                                );
                                cookie_snapshot_warning =
                                    Some("chromium_kernel_not_installed".to_string());
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            profile_id = %import_res.profile.id,
                            error_code = err.code.as_str(),
                            "invalid Chromium cookie snapshot in .onp archive (profile kept)"
                        );
                        cookie_snapshot_warning =
                            Some(format!("cookie_snapshot_invalid:{}", err.code.as_str()));
                    }
                }
            }
        }

        self.ctx.touch_vault_activity();
        let detail = self.get_profile_detail(import_res.profile.id)?;
        Ok(ImportProfileArchiveResponse {
            detail,
            was_encrypted: import_res.was_encrypted,
            accounts_imported: import_res.accounts_imported,
            extensions_bound: import_res.extensions_bound,
            missing_extensions: import_res.missing_extensions,
            cookie_snapshot_restored,
            cookie_snapshot_warning,
        })
    }

    // ========================================================================
    // Storage Usage Inspection & Safe Cache Cleanup
    // ========================================================================

    pub async fn inspect_storage_usage(&self) -> AppResult<StorageUsageReport> {
        let profiles = self.ctx.repo().list_profiles(&ProfileFilter {
            include_deleted: true,
            ..ProfileFilter::default()
        })?;
        let paths = self.ctx.paths().clone();
        tokio::task::spawn_blocking(move || cfm_storage::inspect_storage_usage(&paths, &profiles))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "inspect_storage_usage_task_join_failed")
            })?
    }

    pub async fn inspect_profile_disk_usage(
        &self,
        profile_id: Uuid,
    ) -> AppResult<ProfileDiskUsage> {
        let profile = self.require_active_profile(profile_id)?;
        let paths = self.ctx.paths().clone();
        let engine_kind = profile.engine_kind;
        tokio::task::spawn_blocking(move || {
            cfm_storage::inspect_profile_disk_usage(&paths, profile_id, engine_kind)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "inspect_profile_disk_usage_task_join_failed")
        })?
    }

    /// Cleans strict allowlisted cache directories for an idle profile.
    ///
    /// Checks supervisor and SQLite lease liveness FIRST without holding `profile.lock`
    /// across [`cfm_storage::clean_profile_cache`] (which acquires non-blocking `profile.lock`
    /// internally).
    pub async fn clean_profile_cache(&self, profile_id: Uuid) -> AppResult<CleanCacheResult> {
        let profile = self.require_active_profile(profile_id)?;

        if self.ctx.supervisor().is_profile_active(profile_id).await {
            let pid = self
                .ctx
                .repo()
                .get_lease(profile_id)
                .ok()
                .flatten()
                .map(|l| l.pid)
                .unwrap_or(0);
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", profile_id.to_string())
                .with_param("pid", pid.to_string()));
        }

        if let Some(existing) = self.ctx.repo().get_lease(profile_id)? {
            let recovered = self.ctx.lease_manager().recover_stale_lease(profile_id)?;
            if !recovered {
                let pid = self
                    .ctx
                    .repo()
                    .get_lease(profile_id)
                    .ok()
                    .flatten()
                    .map(|l| l.pid)
                    .unwrap_or(existing.pid);
                return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", profile_id.to_string())
                    .with_param("pid", pid.to_string()));
            }
        }

        let paths = self.ctx.paths().clone();
        let engine_kind = profile.engine_kind;
        tokio::task::spawn_blocking(move || {
            cfm_storage::clean_profile_cache(&paths, profile_id, engine_kind)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "clean_profile_cache_task_join_failed")
        })?
    }

    // ========================================================================
    // Groups & Tags CRUD (`F014`)
    // ========================================================================

    pub fn list_groups(&self) -> AppResult<Vec<GroupWithCount>> {
        self.ctx.repo().list_groups_with_counts()
    }

    pub fn upsert_group(&self, req: UpsertGroupRequest) -> AppResult<Group> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "name")
                .with_param("reason", "empty"));
        }

        let existing = match req.id {
            Some(gid) => {
                let g = self
                    .ctx
                    .repo()
                    .get_group(gid)?
                    .filter(|g| g.deleted_at.is_none())
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::GroupNotFound)
                            .with_param("group_id", gid.to_string())
                    })?;
                Some(g)
            }
            None => None,
        };

        let now = Utc::now().timestamp_millis();
        let id = existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id);
        let color = match req.color {
            Some(c) => c,
            None => existing.as_ref().and_then(|e| e.color.clone()),
        };
        let sort_order = req
            .sort_order
            .or_else(|| existing.as_ref().map(|e| e.sort_order))
            .unwrap_or(0);

        let group = Group {
            id,
            name,
            color,
            sort_order,
            revision: existing.as_ref().map_or(1, |e| e.revision),
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
            deleted_at: None,
        };
        self.ctx.repo().upsert_group(&group)?;
        self.ctx.repo().get_group(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::GroupNotFound).with_param("group_id", id.to_string())
        })
    }

    pub fn delete_group(&self, id: Uuid) -> AppResult<()> {
        self.ctx.repo().delete_group(id)
    }

    pub fn list_tags(&self) -> AppResult<Vec<TagWithCount>> {
        self.ctx.repo().list_tags_with_counts()
    }

    pub fn upsert_tag(&self, req: UpsertTagRequest) -> AppResult<Tag> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "name")
                .with_param("reason", "empty"));
        }

        let existing = match req.id {
            Some(tid) => {
                let t = self
                    .ctx
                    .repo()
                    .get_tag(tid)?
                    .filter(|t| t.deleted_at.is_none())
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::TagNotFound).with_param("tag_id", tid.to_string())
                    })?;
                Some(t)
            }
            None => None,
        };

        let now = Utc::now().timestamp_millis();
        let id = existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id);
        let color = match req.color {
            Some(c) => c,
            None => existing.as_ref().and_then(|e| e.color.clone()),
        };

        let tag = Tag {
            id,
            name,
            color,
            revision: existing.as_ref().map_or(1, |e| e.revision),
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
            deleted_at: None,
        };
        self.ctx.repo().upsert_tag(&tag)?;
        self.ctx.repo().get_tag(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::TagNotFound).with_param("tag_id", id.to_string())
        })
    }

    pub fn delete_tag(&self, id: Uuid) -> AppResult<()> {
        self.ctx.repo().delete_tag(id)
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    fn require_active_profile(&self, id: Uuid) -> AppResult<Profile> {
        let profile = self.ctx.repo().get_profile(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound).with_param("profile_id", id.to_string())
        })?;
        if profile.deleted_at.is_some() {
            return Err(
                AppError::new(ErrorCode::ProfileInTrash).with_param("profile_id", id.to_string())
            );
        }
        Ok(profile)
    }

    fn enforce_profile_capacity_gate(&self) -> AppResult<()> {
        if let Some(limit) = self.ctx.capability_gate().max_local_profiles() {
            let current = self
                .ctx
                .repo()
                .list_profiles(&ProfileFilter::default())?
                .len();
            if current >= limit {
                return Err(AppError::new(ErrorCode::CapabilityNotAvailable)
                    .with_param("capability", "max_local_profiles"));
            }
        }
        Ok(())
    }

    fn effective_engine_major(
        &self,
        engine_kind: EngineKind,
        pinned_version: Option<&str>,
    ) -> AppResult<Option<u32>> {
        let rec = match pinned_version {
            Some(v) => self
                .ctx
                .kernel_manager()
                .get_kernel(v)?
                .filter(|k| k.engine_kind == engine_kind),
            None => self
                .ctx
                .kernel_manager()
                .get_active_kernel_for_engine(engine_kind)?,
        };
        Ok(rec.map(|k| k.firefox_major).filter(|&m| m > 0))
    }

    fn sync_hardware_ua_for_engine(
        &self,
        hardware: &mut PinnedHardware,
        engine_kind: EngineKind,
        pinned_version: Option<&str>,
    ) -> AppResult<()> {
        match engine_kind {
            EngineKind::Camoufox => {
                if let Some(major) = self.effective_engine_major(engine_kind, pinned_version)? {
                    let _ = sync_pinned_hardware_ua(hardware, major);
                }
            }
            EngineKind::Chromium => {
                let major = self
                    .effective_engine_major(engine_kind, pinned_version)?
                    .unwrap_or(DEFAULT_CHROMIUM_MAJOR);
                let _ = sync_pinned_hardware_chromium_ua(hardware, major);
            }
        }
        Ok(())
    }

    fn resolve_chromium_kernel(
        &self,
        pinned_version: Option<&str>,
        fallback_to_active: bool,
    ) -> AppResult<(KernelRecord, PathBuf)> {
        let record = match pinned_version {
            Some(ver) => {
                let pinned = self
                    .ctx
                    .kernel_manager()
                    .get_kernel(ver)?
                    .filter(|k| k.engine_kind == EngineKind::Chromium);
                match pinned {
                    Some(rec) => rec,
                    None if fallback_to_active => self
                        .ctx
                        .kernel_manager()
                        .get_active_kernel_for_engine(EngineKind::Chromium)?
                        .ok_or_else(|| {
                            AppError::new(ErrorCode::KernelNotInstalled)
                                .with_param("engine", EngineKind::Chromium.as_str())
                        })?,
                    None => {
                        return Err(AppError::new(ErrorCode::KernelNotFound)
                            .with_param("version", ver)
                            .with_param("engine", EngineKind::Chromium.as_str()));
                    }
                }
            }
            None => self
                .ctx
                .kernel_manager()
                .get_active_kernel_for_engine(EngineKind::Chromium)?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::KernelNotInstalled)
                        .with_param("engine", EngineKind::Chromium.as_str())
                })?,
        };
        let binary_path = resolve_kernel_binary_path(self.ctx.paths(), &record)?;
        Ok((record, binary_path))
    }

    fn verify_and_resolve_extensions_for_launch(
        &self,
        profile_id: Uuid,
        engine_kind: EngineKind,
    ) -> AppResult<(Vec<PathBuf>, Vec<ExtensionIntegrityStatus>)> {
        let effective = self
            .ctx
            .extension_store()
            .resolve_effective_extensions(profile_id, engine_kind)?;
        let warnings = verify_profile_extensions_pre_launch(self.ctx.paths(), &effective)?;

        let mut unmountable_ids: HashSet<Uuid> = HashSet::new();
        for status in &warnings {
            tracing::warn!(
                profile_id = %profile_id,
                extension_id = %status.extension_id,
                state = ?status.state,
                strict = status.strict_integrity,
                "non-strict extension integrity warning prior to launch"
            );
            if matches!(
                status.state,
                ExtensionIntegrityState::Missing | ExtensionIntegrityState::Error
            ) {
                unmountable_ids.insert(status.extension_id);
            }
        }

        let mut dirs = Vec::with_capacity(effective.len());
        let mut seen: HashSet<PathBuf> = HashSet::new();
        for ext in &effective {
            if unmountable_ids.contains(&ext.id) {
                continue;
            }
            let abs = self.ctx.extension_store().resolve_extension_dir(ext)?;
            if seen.insert(abs.clone()) {
                dirs.push(abs);
            }
        }

        Ok((dirs, warnings))
    }

    fn read_live_cdp_info(
        &self,
        profile: &Profile,
        runtime_status: ProfileRuntimeStatus,
    ) -> (Option<u16>, Option<String>) {
        if profile.engine_kind != EngineKind::Chromium
            || !profile.cdp_enabled
            || runtime_status != ProfileRuntimeStatus::Running
        {
            return (None, None);
        }

        let bd = self.ctx.paths().profile_browser_data_dir(profile.id);
        let port_file = bd.join(DEVTOOLS_ACTIVE_PORT_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&port_file) {
            if meta.file_type().is_file() && meta.len() <= MAX_DEVTOOLS_ACTIVE_PORT_READ_BYTES {
                if let Ok(raw) = fs::read_to_string(&port_file) {
                    if let Ok((port, ws_path)) = parse_devtools_active_port(&raw) {
                        let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
                        if validate_loopback_ws_url(&ws_url).is_ok() {
                            return (Some(port), Some(ws_url));
                        }
                    }
                }
            }
        }

        let lease_port = self
            .ctx
            .repo()
            .get_lease(profile.id)
            .ok()
            .flatten()
            .and_then(|l| l.cdp_port);
        (lease_port, None)
    }

    async fn ensure_profile_idle_for_operation(&self, id: Uuid) -> AppResult<()> {
        if self.ctx.supervisor().is_profile_active(id).await {
            let pid = self
                .ctx
                .repo()
                .get_lease(id)
                .ok()
                .flatten()
                .map(|l| l.pid)
                .unwrap_or(0);
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", id.to_string())
                .with_param("pid", pid.to_string()));
        }

        if let Err(mut err) = self
            .ctx
            .lease_manager()
            .ensure_idle(id, ErrorCode::ProfileAlreadyRunning)
        {
            if err.code == ErrorCode::ProfileAlreadyRunning && !err.params.contains_key("pid") {
                let pid = self
                    .ctx
                    .repo()
                    .get_lease(id)
                    .ok()
                    .flatten()
                    .map(|l| l.pid)
                    .unwrap_or(0);
                err = err.with_param("pid", pid.to_string());
            }
            return Err(err);
        }

        Ok(())
    }
}

fn emit_profile_status(
    cb: &Option<StatusCallback>,
    profile_id: Uuid,
    status: ProfileRuntimeStatus,
    error: Option<AppError>,
) {
    if let Some(ref f) = cb {
        f(ProfileStatusChanged {
            profile_id,
            status,
            exit_code: None,
            error,
            timestamp: Utc::now().timestamp_millis(),
        });
    }
}

/// Freshness window during which a previously verified healthy (`Ok`/`Warn`) proxy check
/// with cached GeoIP metadata is reused on profile launch instead of blocking on another
/// live round-trip to rate-limited third-party GeoIP endpoints.
const FRESH_PROXY_CHECK_TTL_MS: i64 = 120_000;

fn has_node_cached_geo(node: &ProxyNode) -> bool {
    node.last_exit_ip.is_some()
        || node.last_country.is_some()
        || node.last_timezone.is_some()
        || (node.last_latitude.is_some() && node.last_longitude.is_some())
}

fn fresh_cached_proxy_report(node: &ProxyNode, now_ms: i64) -> Option<ProxyHealthReport> {
    if !matches!(
        node.health_status,
        ProxyHealthStatus::Ok | ProxyHealthStatus::Warn
    ) {
        return None;
    }
    if !has_node_cached_geo(node) {
        return None;
    }
    let checked_at = node.last_checked_at?;
    let age_ms = now_ms.saturating_sub(checked_at);
    if !(-5_000..=FRESH_PROXY_CHECK_TTL_MS).contains(&age_ms) {
        return None;
    }
    Some(ProxyHealthReport {
        proxy_id: node.id,
        exit_ip: node.last_exit_ip.clone(),
        country: node.last_country.clone(),
        city: node.last_city.clone(),
        timezone: node.last_timezone.clone(),
        latitude: node.last_latitude,
        longitude: node.last_longitude,
        latency_ms: node.last_latency_ms,
        health_status: node.health_status,
        checked_at,
    })
}

fn dir_has_entries(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn read_positive_u32_val(val: Option<&serde_json::Value>) -> Option<u32> {
    match val? {
        serde_json::Value::Number(n) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0),
        serde_json::Value::String(s) => s.trim().parse::<u32>().ok().filter(|&v| v > 0),
        _ => None,
    }
}

fn resolve_chromium_window_size(
    policy: BrowserWindowPolicy,
    host_work_area: Option<ScreenWorkArea>,
    fingerprint: &ProfileFingerprint,
) -> (u32, u32) {
    let mut cfg = serde_json::Map::new();
    for key in [
        "screen.availWidth",
        "screen.availHeight",
        "screen.width",
        "screen.height",
    ] {
        if let Some(v) = fingerprint.hardware.properties.get(key) {
            cfg.insert(key.to_string(), v.clone());
        }
    }
    if let Some(overrides) = fingerprint.custom_overrides.as_object() {
        for key in WINDOW_SIZE_OVERRIDE_KEYS {
            if let Some(v) = overrides.get(key) {
                cfg.insert(key.to_string(), v.clone());
            }
        }
    }

    if let Some(sz) = resolve_launch_window_size(
        policy,
        host_work_area,
        &fingerprint.hardware.properties,
        &serde_json::Value::Object(cfg),
    ) {
        return (sz.width, sz.height);
    }

    let overrides = fingerprint.custom_overrides.as_object();
    let w = overrides
        .and_then(|o| {
            read_positive_u32_val(o.get("window.outerWidth"))
                .or_else(|| read_positive_u32_val(o.get("window.innerWidth")))
        })
        .unwrap_or(DEFAULT_BROWSER_WINDOW_WIDTH);
    let h = overrides
        .and_then(|o| {
            read_positive_u32_val(o.get("window.outerHeight"))
                .or_else(|| read_positive_u32_val(o.get("window.innerHeight")))
        })
        .unwrap_or(DEFAULT_BROWSER_WINDOW_HEIGHT);
    (w, h)
}

fn normalize_custom_overrides(val: Option<serde_json::Value>) -> AppResult<serde_json::Value> {
    match val {
        None | Some(serde_json::Value::Null) => {
            Ok(serde_json::Value::Object(serde_json::Map::new()))
        }
        Some(obj @ serde_json::Value::Object(_)) => Ok(obj),
        Some(_) => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "custom_overrides")
            .with_param("reason", "must_be_object")),
    }
}

#[cfg(test)]
mod proxy_cache_tests {
    use super::*;
    use cfm_domain::models::ProxyProtocol;

    fn sample_proxy(status: ProxyHealthStatus, last_checked_at: Option<i64>) -> ProxyNode {
        ProxyNode {
            id: Uuid::new_v4(),
            name: "US Residential".to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".to_string(),
            port: 1080,
            username: None,
            has_password: false,
            last_exit_ip: Some("198.51.100.10".to_string()),
            last_country: Some("US".to_string()),
            last_city: Some("New York".to_string()),
            last_timezone: Some("America/New_York".to_string()),
            last_latitude: Some(40.71),
            last_longitude: Some(-74.0),
            last_latency_ms: Some(120),
            health_status: status,
            last_checked_at,
            revision: 1,
            created_at: 1_000,
            updated_at: 1_000,
            deleted_at: None,
        }
    }

    #[test]
    fn fresh_cached_proxy_report_respects_ttl_status_and_geo() {
        let now = 1_000_000i64;
        let fresh_ok = sample_proxy(ProxyHealthStatus::Ok, Some(now - 30_000));
        let rep = fresh_cached_proxy_report(&fresh_ok, now).expect("fresh Ok should reuse cache");
        assert_eq!(rep.country.as_deref(), Some("US"));
        assert_eq!(rep.health_status, ProxyHealthStatus::Ok);

        let stale = sample_proxy(
            ProxyHealthStatus::Ok,
            Some(now - FRESH_PROXY_CHECK_TTL_MS - 1),
        );
        assert!(fresh_cached_proxy_report(&stale, now).is_none());

        let errored = sample_proxy(ProxyHealthStatus::Error, Some(now - 1_000));
        assert!(fresh_cached_proxy_report(&errored, now).is_none());

        let unchecked = sample_proxy(ProxyHealthStatus::Unchecked, Some(now - 1_000));
        assert!(fresh_cached_proxy_report(&unchecked, now).is_none());

        let mut no_geo = sample_proxy(ProxyHealthStatus::Ok, Some(now - 1_000));
        no_geo.last_exit_ip = None;
        no_geo.last_country = None;
        no_geo.last_timezone = None;
        no_geo.last_latitude = None;
        no_geo.last_longitude = None;
        assert!(fresh_cached_proxy_report(&no_geo, now).is_none());
    }
}
