//! Cross-platform process-tree isolation (`F030`) and host display metrics:
//! - Windows: Job Object (`KILL_ON_JOB_CLOSE` OFF by default, graceful `WM_CLOSE` ->
//!   `TerminateJobObject` escalation on Stop) + DPI-aware primary monitor working area
//! - Unix: Process group (`process_group(0)` + `kill(-pgid, SIGTERM -> SIGKILL)`)

use std::time::Duration;

#[cfg(any(windows, test))]
mod taskbar;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as imp;
#[cfg(windows)]
use windows as imp;

/// Logical (DPI-scaled DIP) primary monitor working area excluding OS taskbar/docks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenWorkArea {
    pub width: u32,
    pub height: u32,
}

/// Queries the host primary monitor's logical working area (excluding OS taskbar/docks)
/// accounting for display DPI scaling. Returns `None` when unavailable (e.g. headless hosts
/// or Unix callers without an attached desktop window reference).
pub fn primary_monitor_logical_work_area() -> Option<ScreenWorkArea> {
    imp::primary_monitor_logical_work_area()
}

/// Queries the host primary monitor's display scale factor (`1.0`, `1.25`, `1.5`, `2.0`, etc.).
/// Returns `None` when unavailable (e.g. headless hosts or Unix callers without a window server;
/// Tauri GUI passes `monitor.scale_factor()` directly).
pub fn primary_monitor_scale_factor() -> Option<f64> {
    imp::primary_monitor_scale_factor()
}

/// Configures a `tokio::process::Command` for clean process-tree lifecycle management.
///
/// - Unix: places child in its own process group (`process_group(0)`).
/// - Windows: no-op (explicitly NEVER passes `CREATE_NO_WINDOW` for GUI browser).
pub fn configure_command_for_process_tree(cmd: &mut tokio::process::Command) {
    imp::configure_command_for_process_tree(cmd);
}

/// Safe cross-platform wrapper around a Windows Job Object or Unix process group ID.
pub struct ProcessTreeHandle {
    inner: imp::InnerHandle,
}

impl ProcessTreeHandle {
    /// Attaches to a freshly spawned `tokio::process::Child`.
    /// Degrades gracefully if OS policy restricts nested Job Objects (e.g. `ERROR_ACCESS_DENIED`).
    pub fn attach(child: &tokio::process::Child) -> std::io::Result<Self> {
        Ok(Self {
            inner: imp::InnerHandle::attach(child)?,
        })
    }

    /// Creates a detached fallback handle targeting only the direct child handle.
    pub fn detached() -> Self {
        Self {
            inner: imp::InnerHandle::detached(),
        }
    }

    /// Dynamically toggles `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows (no-op on Unix).
    pub fn set_kill_on_close(&self, enabled: bool) -> std::io::Result<()> {
        self.inner.set_kill_on_close(enabled)
    }

    /// Terminates the entire browser process tree cleanly, escalating to hard kill after
    /// `grace_period` so orphaned helper/renderer subchildren never survive.
    pub async fn terminate_gracefully(
        &self,
        child: &mut tokio::process::Child,
        grace_period: Duration,
    ) -> std::io::Result<()> {
        self.inner.terminate_gracefully(child, grace_period).await
    }

    /// Requests a Chromium-specific orderly exit that flushes SQLite cookies and IndexedDB
    /// (leader-only `SIGINT` on Unix because Chromium's `SIGTERM` handler triggers fast
    /// `SessionEnding()` without flushing `SQLitePersistentCookieStore`).
    ///
    /// Returns `true` if the leader exited cleanly within `grace_period`; callers MUST still
    /// sweep the process tree afterwards to eliminate any orphaned helper subprocesses.
    pub async fn request_chromium_graceful_exit(
        &self,
        child: &mut tokio::process::Child,
        grace_period: Duration,
    ) -> bool {
        self.inner
            .request_chromium_graceful_exit(child, grace_period)
            .await
    }
}

#[cfg(windows)]
impl ProcessTreeHandle {
    /// Catch delayed startup, browser icon/group resets and additional windows.
    /// Teardown notification ends the worker on normal exit, crash or detach.
    pub(crate) async fn watch_taskbar(
        self: std::sync::Arc<Self>,
        pid: u32,
        engine: cfm_domain::models::EngineKind,
        profile_id: uuid::Uuid,
        mut exit: tokio::sync::watch::Receiver<Option<cfm_domain::models::ProcessExitInfo>>,
    ) {
        let app_id: std::sync::Arc<str> = taskbar::profile_app_id(profile_id).into();
        let mut interval = Duration::from_millis(100);
        loop {
            tokio::select! {
                biased;
                _ = exit.changed() => return,
                _ = tokio::time::sleep(interval) => {
                    let tree = self.clone();
                    let app_id = app_id.clone();
                    let done = exit.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        if matches!(done.has_changed(), Ok(false)) {
                            tree.inner.refresh_taskbar(pid, engine, &app_id);
                        }
                    }).await;
                    if result.is_err() { return; }
                    interval = (interval * 2).min(Duration::from_secs(3));
                }
            }
        }
    }
}
