//! [`TrashService`] implementing all 5 soft-delete Trash IPC commands (`F015`).

use std::sync::Arc;

use cfm_domain::models::{Profile, TrashProfileEntry};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use uuid::Uuid;

use crate::dto::CleanupTrashResult;
use crate::state::AppContext;

#[derive(Clone)]
pub struct TrashService {
    ctx: Arc<AppContext>,
}

impl TrashService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    fn retention_days(&self) -> u32 {
        self.ctx
            .settings_service()
            .get_settings()
            .map(|s| s.trash_retention_days)
            .unwrap_or(cfm_storage::DEFAULT_TRASH_RETENTION_DAYS)
    }

    pub fn list_trash_profiles(&self) -> AppResult<Vec<TrashProfileEntry>> {
        let now = Utc::now().timestamp_millis();
        self.ctx
            .trash_manager()
            .list_trash(now, self.retention_days())
    }

    pub fn restore_trash_profile(&self, id: Uuid) -> AppResult<Profile> {
        let now = Utc::now().timestamp_millis();
        self.ctx.trash_manager().restore_from_trash(id, now)?;
        self.ctx.repo().get_profile(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound).with_param("profile_id", id.to_string())
        })
    }

    pub fn purge_trash_profile(&self, id: Uuid) -> AppResult<()> {
        self.ctx.trash_manager().purge_from_trash(id)
    }

    pub fn empty_trash(&self) -> AppResult<u32> {
        self.ctx.trash_manager().empty_trash()
    }

    pub fn cleanup_expired_trash(&self) -> AppResult<CleanupTrashResult> {
        let now = Utc::now().timestamp_millis();
        let purged_ids = self
            .ctx
            .trash_manager()
            .cleanup_expired(now, self.retention_days())?;
        Ok(CleanupTrashResult {
            purged_count: purged_ids.len() as u32,
            purged_ids,
        })
    }
}
