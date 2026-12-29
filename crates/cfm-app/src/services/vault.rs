//! [`VaultService`] implementing all 7 Vault / Security IPC commands (`F009`, `F010`).

use std::sync::Arc;

use cfm_crypto::RedactedSecret;
use cfm_domain::events::{AppEvent, VaultStatusChangeReason, VaultStatusChanged};
use cfm_domain::models::VaultStatus;
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;

use crate::state::AppContext;

pub const SETTING_IDLE_LOCK_MINUTES: &str = "idle_lock_minutes";

#[derive(Clone)]
pub struct VaultService {
    ctx: Arc<AppContext>,
}

impl VaultService {
    pub fn new(ctx: Arc<AppContext>) -> Self {
        Self { ctx }
    }

    /// Passive status poll: checks idle timeout without refreshing activity timer.
    pub fn get_vault_status(&self) -> VaultStatus {
        let _ = self.ctx.check_vault_idle_timeout();
        self.ctx.vault().status()
    }

    pub fn unlock_vault(&self, password: String) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let secret = RedactedSecret::from(password);
        let status = self
            .ctx
            .vault()
            .unlock(&secret, Utc::now().timestamp_millis())?;
        if status.unlocked {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        self.emit_status_changed(&status, VaultStatusChangeReason::Unlocked);
        Ok(status)
    }

    pub fn lock_vault(&self) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let status = self.ctx.vault().lock()?;
        self.emit_status_changed(&status, VaultStatusChangeReason::Manual);
        Ok(status)
    }

    pub fn enable_master_password(&self, password: String) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let _ = self.ctx.check_vault_idle_timeout_locked();
        if self.ctx.vault().is_unlocked() {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        let secret = RedactedSecret::from(password);
        let status = self.ctx.vault().enable_master_password(&secret)?;
        if status.unlocked {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        self.emit_status_changed(&status, VaultStatusChangeReason::ModeChanged);
        Ok(status)
    }

    pub fn change_master_password(&self, current: String, next: String) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let _ = self.ctx.check_vault_idle_timeout_locked();
        if self.ctx.vault().is_unlocked() {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        let cur_secret = RedactedSecret::from(current);
        let next_secret = RedactedSecret::from(next);
        let status = self
            .ctx
            .vault()
            .change_master_password(&cur_secret, &next_secret)?;
        if status.unlocked {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        self.emit_status_changed(&status, VaultStatusChangeReason::ModeChanged);
        Ok(status)
    }

    pub fn disable_master_password(&self, current: String) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let _ = self.ctx.check_vault_idle_timeout_locked();
        if self.ctx.vault().is_unlocked() {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        let cur_secret = RedactedSecret::from(current);
        let status = self.ctx.vault().disable_master_password(&cur_secret)?;
        if status.unlocked {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        self.emit_status_changed(&status, VaultStatusChangeReason::ModeChanged);
        Ok(status)
    }

    pub fn set_idle_lock_minutes(&self, minutes: Option<u32>) -> AppResult<VaultStatus> {
        let _guard = self.ctx.lock_vault_mutation();
        let _ = self.ctx.check_vault_idle_timeout_locked();
        if self.ctx.vault().is_unlocked() {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        let status = self.ctx.vault().set_idle_lock_minutes(minutes)?;
        if status.unlocked {
            self.ctx
                .vault()
                .touch_activity(Utc::now().timestamp_millis());
        }
        let json = serde_json::to_string(&status.idle_lock_minutes).map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "serialize_setting")
        })?;
        self.ctx.repo().set_setting_raw(
            SETTING_IDLE_LOCK_MINUTES,
            &json,
            Utc::now().timestamp_millis(),
        )?;
        self.emit_status_changed(&status, VaultStatusChangeReason::ModeChanged);
        Ok(status)
    }

    fn emit_status_changed(&self, status: &VaultStatus, reason: VaultStatusChangeReason) {
        self.ctx
            .events()
            .emit(AppEvent::VaultStatusChanged(VaultStatusChanged {
                mode: status.mode,
                unlocked: status.unlocked,
                portable_unprotected: status.portable_unprotected,
                reason,
            }));
    }
}
