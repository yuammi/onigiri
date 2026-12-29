use serde::{Deserialize, Serialize};
use specta::Type;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{HumanTakeoverStatus, ProfileRuntimeStatus, ProxyHealthStatus, VaultMode};

pub const EVENT_PROFILE_STATUS_CHANGED: &str = "onigiri://profile-status-changed";
pub const EVENT_KERNEL_DOWNLOAD_PROGRESS: &str = "onigiri://kernel-download-progress";
pub const EVENT_PROXY_CHECK_PROGRESS: &str = "onigiri://proxy-check-progress";
pub const EVENT_VAULT_STATUS_CHANGED: &str = "onigiri://vault-status-changed";
pub const EVENT_KERNEL_UA_SYNCED: &str = "onigiri://kernel-ua-synced";
pub const EVENT_APP_CLOSE_REQUESTED: &str = "onigiri://app-close-requested";
pub const EVENT_HUMAN_TAKEOVER_UPDATED: &str = "onigiri://human-takeover-updated";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum KernelDownloadPhase {
    Downloading,
    Verifying,
    Extracting,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatusChangeReason {
    Manual,
    IdleTimeout,
    Unlocked,
    ModeChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileStatusChanged {
    pub profile_id: Uuid,
    pub status: ProfileRuntimeStatus,
    pub exit_code: Option<i32>,
    pub error: Option<AppError>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct KernelDownloadProgress {
    pub version: String,
    pub phase: KernelDownloadPhase,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub error: Option<AppError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProxyCheckProgress {
    pub batch_id: Uuid,
    pub completed: u32,
    pub total: u32,
    pub proxy_id: Uuid,
    pub health_status: ProxyHealthStatus,
    pub latency_ms: Option<u32>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct VaultStatusChanged {
    pub mode: VaultMode,
    pub unlocked: bool,
    pub portable_unprotected: bool,
    pub reason: VaultStatusChangeReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct KernelUaSynced {
    pub old_version: Option<String>,
    pub new_version: String,
    pub affected_profiles: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AppCloseRequested {
    pub running_count: u32,
    pub running_profile_names: Vec<String>,
    pub can_background: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct HumanTakeoverUpdated {
    pub pending_count: u32,
    pub takeover_id: Option<Uuid>,
    pub profile_id: Option<Uuid>,
    pub profile_name: Option<String>,
    pub status: Option<HumanTakeoverStatus>,
    pub reason: Option<String>,
    pub timestamp: i64,
}

/// Unified tagged event envelope used by `cfm-app` EventBus and `cfm-cli session` `poll_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "event", content = "payload")]
pub enum AppEvent {
    #[serde(rename = "onigiri://profile-status-changed")]
    ProfileStatusChanged(ProfileStatusChanged),
    #[serde(rename = "onigiri://kernel-download-progress")]
    KernelDownloadProgress(KernelDownloadProgress),
    #[serde(rename = "onigiri://proxy-check-progress")]
    ProxyCheckProgress(ProxyCheckProgress),
    #[serde(rename = "onigiri://vault-status-changed")]
    VaultStatusChanged(VaultStatusChanged),
    #[serde(rename = "onigiri://kernel-ua-synced")]
    KernelUaSynced(KernelUaSynced),
    #[serde(rename = "onigiri://app-close-requested")]
    AppCloseRequested(AppCloseRequested),
    #[serde(rename = "onigiri://human-takeover-updated")]
    HumanTakeoverUpdated(HumanTakeoverUpdated),
}

impl AppEvent {
    pub const fn channel(&self) -> &'static str {
        match self {
            Self::ProfileStatusChanged(_) => EVENT_PROFILE_STATUS_CHANGED,
            Self::KernelDownloadProgress(_) => EVENT_KERNEL_DOWNLOAD_PROGRESS,
            Self::ProxyCheckProgress(_) => EVENT_PROXY_CHECK_PROGRESS,
            Self::VaultStatusChanged(_) => EVENT_VAULT_STATUS_CHANGED,
            Self::KernelUaSynced(_) => EVENT_KERNEL_UA_SYNCED,
            Self::AppCloseRequested(_) => EVENT_APP_CLOSE_REQUESTED,
            Self::HumanTakeoverUpdated(_) => EVENT_HUMAN_TAKEOVER_UPDATED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn all_six_events_serialize_with_exact_channel_tags() {
        let events = vec![
            (
                AppEvent::ProfileStatusChanged(ProfileStatusChanged {
                    profile_id: Uuid::new_v4(),
                    status: ProfileRuntimeStatus::Running,
                    exit_code: None,
                    error: None,
                    timestamp: 1_700_000_000_000,
                }),
                EVENT_PROFILE_STATUS_CHANGED,
            ),
            (
                AppEvent::KernelDownloadProgress(KernelDownloadProgress {
                    version: "159.0-beta.43".into(),
                    phase: KernelDownloadPhase::Downloading,
                    downloaded_bytes: 1024,
                    total_bytes: Some(2048),
                    speed_bps: 512,
                    error: None,
                }),
                EVENT_KERNEL_DOWNLOAD_PROGRESS,
            ),
            (
                AppEvent::ProxyCheckProgress(ProxyCheckProgress {
                    batch_id: Uuid::new_v4(),
                    completed: 1,
                    total: 3,
                    proxy_id: Uuid::new_v4(),
                    health_status: ProxyHealthStatus::Ok,
                    latency_ms: Some(42),
                    exit_ip: Some("198.51.100.4".into()),
                    country: Some("US".into()),
                    city: Some("New York".into()),
                    timezone: Some("America/New_York".into()),
                }),
                EVENT_PROXY_CHECK_PROGRESS,
            ),
            (
                AppEvent::VaultStatusChanged(VaultStatusChanged {
                    mode: VaultMode::MasterPassword,
                    unlocked: false,
                    portable_unprotected: false,
                    reason: VaultStatusChangeReason::IdleTimeout,
                }),
                EVENT_VAULT_STATUS_CHANGED,
            ),
            (
                AppEvent::KernelUaSynced(KernelUaSynced {
                    old_version: Some("158.0".into()),
                    new_version: "159.0-beta.43".into(),
                    affected_profiles: 4,
                }),
                EVENT_KERNEL_UA_SYNCED,
            ),
            (
                AppEvent::AppCloseRequested(AppCloseRequested {
                    running_count: 2,
                    can_background: true,
                    running_profile_names: vec!["Gmail #1".into(), "Ads #2".into()],
                }),
                EVENT_APP_CLOSE_REQUESTED,
            ),
            (
                AppEvent::HumanTakeoverUpdated(HumanTakeoverUpdated {
                    pending_count: 1,
                    takeover_id: Some(Uuid::new_v4()),
                    profile_id: Some(Uuid::new_v4()),
                    profile_name: Some("Shop #1".into()),
                    status: Some(HumanTakeoverStatus::Pending),
                    reason: Some("captcha_required".into()),
                    timestamp: 1_700_000_000_250,
                }),
                EVENT_HUMAN_TAKEOVER_UPDATED,
            ),
        ];

        for (event, expected_channel) in events {
            assert_eq!(event.channel(), expected_channel);
            let value = serde_json::to_value(&event).unwrap();
            assert_eq!(value["event"], expected_channel);
            let decoded: AppEvent = serde_json::from_value(value).unwrap();
            assert_eq!(decoded, event);
        }

        // Verify optional AppError payload serialization inside events
        let crashed = AppEvent::ProfileStatusChanged(ProfileStatusChanged {
            profile_id: Uuid::new_v4(),
            status: ProfileRuntimeStatus::Crashed,
            exit_code: Some(139),
            error: Some(
                AppError::new(ErrorCode::ProcessCrashed)
                    .with_param("profile_id", "p1")
                    .with_param("exit_code", "139"),
            ),
            timestamp: 1_700_000_000_500,
        });
        let val = serde_json::to_value(&crashed).unwrap();
        assert_eq!(val["payload"]["error"]["code"], "PROCESS_CRASHED");
    }
}
