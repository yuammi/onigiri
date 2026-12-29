//! [`KernelService`] implementing multi-engine (Camoufox & Chromium) kernel lifecycle
//! commands (`F017–F019`, BYO local Chromium registration, plus engine-scoped UA-only kernel
//! sync `onigiri://kernel-ua-synced`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cfm_domain::events::{AppEvent, KernelDownloadPhase, KernelDownloadProgress, KernelUaSynced};
use cfm_domain::models::{ChromiumDialect, EngineKind, KernelRecord, ProfileFilter};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_fingerprint::{sync_pinned_hardware_chromium_ua, sync_pinned_hardware_ua};
use cfm_kernel::{
    validate_kernel_version, KernelProxyConfig, ProgressCallback, ReleaseFetchOptions,
    RemoteKernelRelease,
};
use cfm_proxy::resolve_proxy_upstream;
use chrono::Utc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::state::AppContext;

#[derive(Clone)]
pub struct KernelService {
    ctx: Arc<AppContext>,
}

impl KernelService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    pub fn list_installed_kernels(
        &self,
        engine_kind: Option<EngineKind>,
    ) -> AppResult<Vec<KernelRecord>> {
        match engine_kind {
            Some(kind) => self.ctx.kernel_manager().list_kernels_for_engine(kind),
            None => self.ctx.kernel_manager().list_installed_kernels(),
        }
    }

    pub fn get_active_kernel(
        &self,
        engine_kind: Option<EngineKind>,
    ) -> AppResult<Option<KernelRecord>> {
        self.ctx
            .kernel_manager()
            .get_active_kernel_for_engine(engine_kind.unwrap_or(EngineKind::Camoufox))
    }

    pub async fn fetch_remote_kernels(
        &self,
        mirror_url: Option<String>,
        proxy_id: Option<Uuid>,
        engine_kind: Option<EngineKind>,
        source_repo: Option<String>,
    ) -> AppResult<Vec<RemoteKernelRelease>> {
        let kind = engine_kind.unwrap_or(EngineKind::Camoufox);
        let source_repo_clean = normalize_optional_str(source_repo);
        let (eff_mirror, proxy_cfg) = self.resolve_download_network(mirror_url, proxy_id)?;
        let opts = ReleaseFetchOptions {
            mirror_url: eff_mirror,
            proxy: proxy_cfg,
            ..ReleaseFetchOptions::default()
        };
        self.ctx
            .kernel_manager()
            .list_remote_releases_for_engine(kind, source_repo_clean.as_deref(), &opts)
            .await
    }

    pub async fn download_kernel(
        &self,
        version: String,
        mirror_url: Option<String>,
        proxy_id: Option<Uuid>,
        engine_kind: Option<EngineKind>,
        source_repo: Option<String>,
    ) -> AppResult<KernelRecord> {
        let kind = engine_kind.unwrap_or(EngineKind::Camoufox);
        let source_repo_clean = normalize_optional_str(source_repo);
        let normalized = normalize_version_arg(&version);
        validate_kernel_version(&normalized)?;

        if self.ctx.kernel_manager().get_kernel(&normalized)?.is_some() {
            return Err(AppError::new(ErrorCode::DuplicateName)
                .with_param("entity", "kernel")
                .with_param("name", normalized));
        }

        let (eff_mirror, proxy_cfg) = self.resolve_download_network(mirror_url, proxy_id)?;
        let source = if eff_mirror.is_some() {
            "mirror".to_string()
        } else {
            "github".to_string()
        };

        // Register CancellationToken BEFORE discovery so cancel_kernel_download works immediately.
        let cancel_token = CancellationToken::new();
        {
            let mut active = self.ctx.active_downloads().lock().await;
            if active.contains_key(&normalized) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "version")
                    .with_param("reason", "download_already_in_progress"));
            }
            active.insert(normalized.clone(), cancel_token.clone());
        }

        let fetch_opts = ReleaseFetchOptions {
            mirror_url: eff_mirror,
            proxy: proxy_cfg,
            ..ReleaseFetchOptions::default()
        };
        let saw_cancelled = Arc::new(AtomicBool::new(false));
        let inner_cb = self.ctx.events().kernel_progress_callback();
        let saw_cancelled_cb = Arc::clone(&saw_cancelled);
        let progress_cb: ProgressCallback = Arc::new(move |payload: KernelDownloadProgress| {
            if payload.phase == KernelDownloadPhase::Cancelled {
                saw_cancelled_cb.store(true, Ordering::SeqCst);
            }
            inner_cb(payload);
        });

        let result = self
            .ctx
            .kernel_manager()
            .download_and_install_for_engine(
                kind,
                source_repo_clean.as_deref(),
                &version,
                &fetch_opts,
                &source,
                cancel_token,
                Some(progress_cb),
            )
            .await;

        {
            let mut active = self.ctx.active_downloads().lock().await;
            active.remove(&normalized);
        }

        if let Err(ref err) = result {
            if err.code == ErrorCode::DownloadCancelled && !saw_cancelled.load(Ordering::SeqCst) {
                self.emit_cancelled(&normalized);
            }
        }

        result
    }

    pub async fn cancel_kernel_download(&self, version: String) -> bool {
        let normalized = normalize_version_arg(&version);
        let active = self.ctx.active_downloads().lock().await;
        if let Some(token) = active.get(&normalized) {
            token.cancel();
            true
        } else {
            false
        }
    }

    pub async fn import_offline_kernel(
        &self,
        zip_path: String,
        version_override: Option<String>,
        engine_kind: Option<EngineKind>,
        dialect: Option<ChromiumDialect>,
    ) -> AppResult<KernelRecord> {
        let kind = engine_kind.unwrap_or(EngineKind::Camoufox);
        let km = Arc::clone(self.ctx.kernel_manager());
        let path = PathBuf::from(zip_path);
        tokio::task::spawn_blocking(move || {
            km.import_offline_archive_for_engine(&path, kind, dialect, version_override.as_deref())
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "offline_kernel_import_task_join_failed")
        })?
    }

    pub async fn register_custom_kernel(
        &self,
        binary_path: String,
        dialect: ChromiumDialect,
        label: Option<String>,
    ) -> AppResult<KernelRecord> {
        let km = Arc::clone(self.ctx.kernel_manager());
        let path = PathBuf::from(binary_path);
        let clean_label = normalize_optional_str(label);
        tokio::task::spawn_blocking(move || {
            km.register_custom_kernel(&path, dialect, clean_label.as_deref())
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "register_custom_kernel_task_join_failed")
        })?
    }

    /// Switches the active kernel for `engine_kind` (default [`EngineKind::Camoufox`]), syncs
    /// ONLY the browser UA version on active default-following profiles (`kernel_version.is_none()`)
    /// matching that `engine_kind` leaving hardware properties and the other engine's profiles
    /// 100% untouched, and emits `onigiri://kernel-ua-synced`.
    pub fn set_active_kernel(
        &self,
        version: String,
        engine_kind: Option<EngineKind>,
    ) -> AppResult<KernelUaSynced> {
        let kind = engine_kind.unwrap_or(EngineKind::Camoufox);
        let normalized = normalize_version_arg(&version);
        let synced = self
            .ctx
            .kernel_manager()
            .set_active_kernel_for_engine(kind, &normalized)?;

        if synced.old_version.as_deref() != Some(&synced.new_version) {
            if let Some(active_kernel) =
                self.ctx.kernel_manager().get_kernel(&synced.new_version)?
            {
                let now = Utc::now().timestamp_millis();
                let profiles = self.ctx.repo().list_profiles(&ProfileFilter::default())?;
                for profile in profiles {
                    if profile.engine_kind != kind || profile.kernel_version.is_some() {
                        continue;
                    }
                    if let Some(mut fp) = self.ctx.repo().get_profile_fingerprint(profile.id)? {
                        let changed = match kind {
                            EngineKind::Camoufox => sync_pinned_hardware_ua(
                                &mut fp.hardware,
                                active_kernel.firefox_major,
                            ),
                            EngineKind::Chromium => sync_pinned_hardware_chromium_ua(
                                &mut fp.hardware,
                                active_kernel.firefox_major,
                            ),
                        };
                        if changed {
                            fp.updated_at = now;
                            self.ctx.repo().upsert_profile_fingerprint(&fp)?;
                        }
                    }
                }
            }
            self.ctx
                .events()
                .emit(AppEvent::KernelUaSynced(synced.clone()));
        }

        Ok(synced)
    }

    pub fn delete_kernel(&self, version: String) -> AppResult<()> {
        let normalized = normalize_version_arg(&version);
        // Self-heal stale zombie leases across both engines before KernelManager checks KernelInUse.
        let _ = self.ctx.recover_stale_leases();
        self.ctx.kernel_manager().delete_kernel(&normalized)
    }

    fn resolve_download_network(
        &self,
        mirror_url: Option<String>,
        proxy_id: Option<Uuid>,
    ) -> AppResult<(Option<String>, KernelProxyConfig)> {
        let settings = self.ctx.settings_service().get_settings()?;
        let eff_mirror = mirror_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(settings.base.kernel_mirror_url);

        let eff_proxy_id = proxy_id.or(settings.base.kernel_download_proxy_id);
        let proxy_cfg = match eff_proxy_id {
            Some(pid) => {
                let _ = self.ctx.check_vault_idle_timeout();
                let upstream = resolve_proxy_upstream(
                    self.ctx.repo().as_ref(),
                    self.ctx.vault().as_ref(),
                    pid,
                )?;
                self.ctx.touch_vault_activity();
                KernelProxyConfig::Upstream(upstream)
            }
            None => KernelProxyConfig::System,
        };

        Ok((eff_mirror, proxy_cfg))
    }

    fn emit_cancelled(&self, version: &str) {
        self.ctx
            .events()
            .emit(AppEvent::KernelDownloadProgress(KernelDownloadProgress {
                version: version.to_string(),
                phase: KernelDownloadPhase::Cancelled,
                downloaded_bytes: 0,
                total_bytes: None,
                speed_bps: 0,
                error: Some(
                    AppError::new(ErrorCode::DownloadCancelled).with_param("version", version),
                ),
            }));
    }
}

fn normalize_optional_str(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn normalize_version_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(trimmed)
        .to_string()
}
