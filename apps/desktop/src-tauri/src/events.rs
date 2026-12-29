//! Transparent `tauri-specta` event wrappers for all 7 `onigiri://*` domain events.
//!
//! Newtypes bypass Rust's orphan rule while `#[serde(transparent)]` guarantees the exact
//! unwrapped domain payload JSON crosses the Tauri IPC boundary.

use serde::{Deserialize, Serialize};
use specta::Type;
use tauri_specta::Event;

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://profile-status-changed")]
pub struct ProfileStatusChangedEvent(pub cfm_domain::events::ProfileStatusChanged);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://kernel-download-progress")]
pub struct KernelDownloadProgressEvent(pub cfm_domain::events::KernelDownloadProgress);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://proxy-check-progress")]
pub struct ProxyCheckProgressEvent(pub cfm_domain::events::ProxyCheckProgress);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://vault-status-changed")]
pub struct VaultStatusChangedEvent(pub cfm_domain::events::VaultStatusChanged);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://kernel-ua-synced")]
pub struct KernelUaSyncedEvent(pub cfm_domain::events::KernelUaSynced);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://app-close-requested")]
pub struct AppCloseRequestedEvent(pub cfm_domain::events::AppCloseRequested);

#[derive(Debug, Clone, Serialize, Deserialize, Type, Event)]
#[serde(transparent)]
#[tauri_specta(event_name = "onigiri://human-takeover-updated")]
pub struct HumanTakeoverUpdatedEvent(pub cfm_domain::events::HumanTakeoverUpdated);
