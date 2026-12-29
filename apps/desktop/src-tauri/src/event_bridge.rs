//! Bridge forwarding [`cfm_app::EventBus`] events to the Tauri v2 frontend via `tauri-specta`.

use cfm_app::EventSink;
use cfm_domain::events::AppEvent;
use tauri::AppHandle;
use tauri_specta::Event;

use crate::events::{
    AppCloseRequestedEvent, HumanTakeoverUpdatedEvent, KernelDownloadProgressEvent,
    KernelUaSyncedEvent, ProfileStatusChangedEvent, ProxyCheckProgressEvent,
    VaultStatusChangedEvent,
};

pub struct TauriEventSink {
    app: AppHandle<tauri::Wry>,
}

impl TauriEventSink {
    pub fn new(app: AppHandle<tauri::Wry>) -> Self {
        Self { app }
    }
}

impl EventSink for TauriEventSink {
    fn on_event(&self, event: &AppEvent) {
        let emit_res = match event.clone() {
            AppEvent::ProfileStatusChanged(p) => ProfileStatusChangedEvent(p).emit(&self.app),
            AppEvent::KernelDownloadProgress(p) => KernelDownloadProgressEvent(p).emit(&self.app),
            AppEvent::ProxyCheckProgress(p) => ProxyCheckProgressEvent(p).emit(&self.app),
            AppEvent::VaultStatusChanged(p) => VaultStatusChangedEvent(p).emit(&self.app),
            AppEvent::KernelUaSynced(p) => KernelUaSyncedEvent(p).emit(&self.app),
            AppEvent::AppCloseRequested(p) => AppCloseRequestedEvent(p).emit(&self.app),
            AppEvent::HumanTakeoverUpdated(p) => HumanTakeoverUpdatedEvent(p).emit(&self.app),
        };
        if let Err(err) = emit_res {
            tracing::warn!(
                target: "onigiri::event_bridge",
                channel = event.channel(),
                error = %err,
                "failed to emit tauri event"
            );
        }
    }
}
