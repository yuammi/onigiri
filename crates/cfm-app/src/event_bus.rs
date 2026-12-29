//! Thread-safe [`EventBus`] fan-out across all 6 `onigiri://*` [`AppEvent`] channels:
//! - Synchronous [`EventSink`] hooks (for Tauri push bridge and live `runtime_statuses` cache)
//! - Bounded FIFO ring buffer (4096 events) drained by `cfm-cli session` `poll_events`
//! - `tokio::sync::broadcast` stream (1024 capacity) for async subscribers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, RwLock};

use cfm_domain::events::{
    AppEvent, KernelDownloadProgress, ProfileStatusChanged, ProxyCheckProgress,
};
use tokio::sync::broadcast;

const BROADCAST_CAPACITY: usize = 1024;
const DEFAULT_BUFFER_CAPACITY: usize = 4096;

/// Synchronous listener invoked immediately when an [`AppEvent`] is emitted.
pub trait EventSink: Send + Sync {
    fn on_event(&self, event: &AppEvent);
}

/// Central event bus distributing domain events to synchronous sinks, bounded CLI ring buffer,
/// and async broadcast receivers.
pub struct EventBus {
    tx: broadcast::Sender<AppEvent>,
    buffer: Mutex<VecDeque<AppEvent>>,
    max_buffer: usize,
    sinks: RwLock<Vec<Arc<dyn EventSink>>>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self::with_buffer_capacity(DEFAULT_BUFFER_CAPACITY)
    }

    pub fn with_buffer_capacity(max_buffer: usize) -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            tx,
            buffer: Mutex::new(VecDeque::with_capacity(max_buffer.min(256))),
            max_buffer: max_buffer.max(1),
            sinks: RwLock::new(Vec::new()),
        }
    }

    /// Registers a synchronous [`EventSink`] invoked in registration order on every [`Self::emit`].
    pub fn add_sink(&self, sink: Arc<dyn EventSink>) {
        if let Ok(mut guard) = self.sinks.write() {
            guard.push(sink);
        }
    }

    /// Subscribes an async receiver for subsequent [`AppEvent`]s.
    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.tx.subscribe()
    }

    /// Publishes an [`AppEvent`] to the FIFO buffer, all synchronous sinks, and broadcast stream.
    pub fn emit(&self, event: AppEvent) {
        if let Ok(mut buf) = self.buffer.lock() {
            while buf.len() >= self.max_buffer {
                buf.pop_front();
            }
            buf.push_back(event.clone());
        }

        let sinks_snapshot: Vec<Arc<dyn EventSink>> = match self.sinks.read() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        };
        for sink in sinks_snapshot {
            sink.on_event(&event);
        }

        let _ = self.tx.send(event);
    }

    /// Drains all currently buffered events in FIFO order.
    pub fn drain_buffered(&self) -> Vec<AppEvent> {
        self.drain_buffered_limit(None)
    }

    /// Drains up to `limit` buffered events in FIFO order (`None` drains all).
    pub fn drain_buffered_limit(&self, limit: Option<usize>) -> Vec<AppEvent> {
        let Ok(mut buf) = self.buffer.lock() else {
            return Vec::new();
        };
        let count = match limit {
            Some(n) => n.min(buf.len()),
            None => buf.len(),
        };
        buf.drain(..count).collect()
    }

    /// Convenience callback adapter for [`cfm_engine::CamoufoxEngine::launch_profile`].
    pub fn profile_status_callback(self: &Arc<Self>) -> cfm_engine::StatusCallback {
        let bus = Arc::clone(self);
        Arc::new(move |payload: ProfileStatusChanged| {
            bus.emit(AppEvent::ProfileStatusChanged(payload));
        })
    }

    /// Convenience callback adapter for [`cfm_kernel::KernelDownloader::download_and_install`].
    pub fn kernel_progress_callback(self: &Arc<Self>) -> cfm_kernel::ProgressCallback {
        let bus = Arc::clone(self);
        Arc::new(move |payload: KernelDownloadProgress| {
            bus.emit(AppEvent::KernelDownloadProgress(payload));
        })
    }

    /// Convenience callback adapter for [`cfm_proxy::ProxyHealthChecker`].
    pub fn proxy_progress_callback(self: &Arc<Self>) -> cfm_proxy::ProgressCallback {
        let bus = Arc::clone(self);
        Arc::new(move |payload: ProxyCheckProgress| {
            bus.emit(AppEvent::ProxyCheckProgress(payload));
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfm_domain::events::{KernelUaSynced, VaultStatusChangeReason, VaultStatusChanged};
    use cfm_domain::models::VaultMode;

    struct CountingSink(Mutex<Vec<String>>);

    impl EventSink for CountingSink {
        fn on_event(&self, event: &AppEvent) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(event.channel().to_string());
            }
        }
    }

    #[test]
    fn event_bus_fans_out_to_sinks_ring_buffer_and_broadcast() {
        let bus = Arc::new(EventBus::with_buffer_capacity(3));
        let sink = Arc::new(CountingSink(Mutex::new(Vec::new())));
        bus.add_sink(sink.clone());
        let mut rx = bus.subscribe();

        for i in 0..4 {
            bus.emit(AppEvent::KernelUaSynced(KernelUaSynced {
                old_version: None,
                new_version: format!("159.0.{i}"),
                affected_profiles: i,
            }));
        }

        // Ring buffer keeps newest 3 in FIFO order (1, 2, 3)
        let drained = bus.drain_buffered_limit(Some(2));
        assert_eq!(drained.len(), 2);
        assert!(matches!(
            &drained[0],
            AppEvent::KernelUaSynced(k) if k.affected_profiles == 1
        ));
        let rest = bus.drain_buffered();
        assert_eq!(rest.len(), 1);
        assert!(matches!(
            &rest[0],
            AppEvent::KernelUaSynced(k) if k.affected_profiles == 3
        ));

        // Sink saw all 4 synchronously
        assert_eq!(sink.0.lock().expect("lock").len(), 4);

        // Broadcast saw first event
        let first = rx.try_recv().expect("recv");
        assert_eq!(first.channel(), "onigiri://kernel-ua-synced");

        // Vault event works cleanly
        bus.emit(AppEvent::VaultStatusChanged(VaultStatusChanged {
            mode: VaultMode::Seamless,
            unlocked: true,
            portable_unprotected: false,
            reason: VaultStatusChangeReason::Unlocked,
        }));
        assert_eq!(bus.drain_buffered().len(), 1);
    }
}
