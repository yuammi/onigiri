//! [`ExtensionService`] implementing Firefox `.xpi` & Chromium (dir / `.crx` / `.zip`)
//! extension management, integrity verification, and profile uBO binding commands (`F033`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use cfm_domain::models::{ExtensionIntegrityStatus, ExtensionRecord};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use uuid::Uuid;

use crate::dto::ProfileExtensionState;
use crate::state::AppContext;

#[derive(Clone)]
pub struct ExtensionService {
    ctx: Arc<AppContext>,
}

impl ExtensionService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    pub fn list_extensions(&self) -> AppResult<Vec<ExtensionRecord>> {
        self.ctx.extension_store().list_extensions()
    }

    pub async fn import_extension_xpi(&self, xpi_path: String) -> AppResult<ExtensionRecord> {
        let store = Arc::clone(self.ctx.extension_store());
        let path = PathBuf::from(xpi_path);
        tokio::task::spawn_blocking(move || store.import_extension_xpi(&path))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "extension_import_task_join_failed")
            })?
    }

    pub async fn import_chromium_extension(&self, path: String) -> AppResult<ExtensionRecord> {
        let store = Arc::clone(self.ctx.extension_store());
        let src_path = PathBuf::from(path);
        tokio::task::spawn_blocking(move || {
            let meta = fs::symlink_metadata(&src_path).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "stat_chromium_extension")
                    .with_param("path", src_path.display().to_string())
            })?;
            if meta.file_type().is_symlink() {
                return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                    .with_param("reason", "symlink_not_allowed"));
            }
            if meta.file_type().is_dir() {
                return store.import_chromium_extension_dir(&src_path);
            }
            if meta.file_type().is_file() {
                let ext = src_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(str::to_ascii_lowercase);
                return match ext.as_deref() {
                    Some("crx") => store.import_chromium_extension_crx(&src_path),
                    Some("zip") => store.import_chromium_extension_zip(&src_path),
                    _ => Err(AppError::new(ErrorCode::InvalidAddonManifest)
                        .with_param("reason", "unsupported_extension_format")),
                };
            }
            Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "unsupported_extension_format"))
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError)
                .with_param("detail", "chromium_extension_import_task_join_failed")
        })?
    }

    pub fn set_extension_default(&self, id: Uuid, enabled: bool) -> AppResult<ExtensionRecord> {
        self.ctx
            .extension_store()
            .set_extension_default(id, enabled)
    }

    pub fn set_extension_strict_integrity(
        &self,
        id: Uuid,
        strict_integrity: bool,
    ) -> AppResult<ExtensionRecord> {
        self.ctx
            .extension_store()
            .set_extension_strict_integrity(id, strict_integrity)
    }

    pub async fn trust_extension_hash(&self, id: Uuid) -> AppResult<ExtensionRecord> {
        let store = Arc::clone(self.ctx.extension_store());
        tokio::task::spawn_blocking(move || store.trust_extension_hash(id))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "trust_extension_hash_task_join_failed")
            })?
    }

    pub async fn verify_extension_integrity(
        &self,
        id: Uuid,
    ) -> AppResult<ExtensionIntegrityStatus> {
        let store = Arc::clone(self.ctx.extension_store());
        let record = store.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })?;
        tokio::task::spawn_blocking(move || store.verify_extension_integrity(&record))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "verify_extension_integrity_task_join_failed")
            })?
    }

    pub fn delete_extension(&self, id: Uuid) -> AppResult<()> {
        self.ctx.extension_store().delete_extension(id)
    }

    pub fn set_profile_extensions(
        &self,
        profile_id: Uuid,
        extension_ids: Vec<Uuid>,
        ubo_enabled: Option<bool>,
    ) -> AppResult<ProfileExtensionState> {
        self.ctx
            .extension_store()
            .set_profile_extensions(profile_id, &extension_ids)?;

        let mut profile = self.ctx.repo().get_profile(profile_id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string())
        })?;
        if let Some(ubo) = ubo_enabled {
            if profile.ubo_enabled != ubo {
                profile.ubo_enabled = ubo;
                profile.updated_at = Utc::now().timestamp_millis();
                self.ctx.repo().update_profile(&profile)?;
            }
        }

        let bound_ids: Vec<Uuid> = self
            .ctx
            .extension_store()
            .list_profile_extensions(profile_id)?
            .into_iter()
            .map(|e| e.id)
            .collect();

        Ok(ProfileExtensionState {
            profile_id,
            extension_ids: bound_ids,
            ubo_enabled: profile.ubo_enabled,
        })
    }
}
