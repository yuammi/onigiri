//! Cross-platform browser process supervision (`F030`): spawning, non-blocking exit monitoring,
//! intentional-stop vs unexpected-crash disambiguation, full teardown ordering (bridge shutdown
//! + lease release before `stop()` returns), and clean `stop_all()` / `detach_all()`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cfm_domain::events::ProfileStatusChanged;
use cfm_domain::models::{
    EngineKind, LaunchPlan, ProcessExitInfo, ProfileRuntimeStatus, RunningInstance,
};
use cfm_domain::traits::ExitCallback;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_proxy::ProxyBridgeServer;
use chrono::Utc;
use tokio::sync::{oneshot, watch, Mutex};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::cdp::{try_read_devtools_active_port, CdpClient, DEVTOOLS_ACTIVE_PORT_FILENAME};
use crate::env_chunk::sanitize_camou_env;
use crate::lease::{LeaseGuard, ProcessInspector, ProcessLiveness, SysinfoProcessInspector};
use crate::platform::{configure_command_for_process_tree, ProcessTreeHandle};

const MAX_RECENT_EXITS: usize = 128;

/// Callback invoked synchronously on every profile runtime status transition.
pub type StatusCallback = Arc<dyn Fn(ProfileStatusChanged) + Send + Sync>;

/// Optional lifecycle resources owned by the supervisor task for the duration of a browser run.
#[derive(Default)]
pub struct SpawnAttachments {
    pub engine_kind: EngineKind,
    pub bridge: Option<ProxyBridgeServer>,
    pub lease: Option<LeaseGuard>,
    pub on_status: Option<StatusCallback>,
    pub on_exit: Option<ExitCallback>,
}

impl SpawnAttachments {
    /// Creates default attachments tagged for a specific browser engine.
    pub fn for_engine(engine_kind: EngineKind) -> Self {
        Self {
            engine_kind,
            ..Self::default()
        }
    }
}

fn engine_log_label(kind: EngineKind) -> &'static str {
    match kind {
        EngineKind::Camoufox => "Camoufox",
        EngineKind::Chromium => "Chromium",
    }
}

enum SupervisorCommand {
    Stop(Duration),
    Detach,
}

struct ActiveEntry {
    pid: u32,
    browser_data_dir: PathBuf,
    stopping: Arc<AtomicBool>,
    cmd_tx: Option<oneshot::Sender<SupervisorCommand>>,
    teardown_rx: watch::Receiver<Option<ProcessExitInfo>>,
    tree_handle: Arc<ProcessTreeHandle>,
    on_status: Option<StatusCallback>,
}

struct RecentExits {
    by_instance: HashMap<(Uuid, u32), ProcessExitInfo>,
    latest_by_profile: HashMap<Uuid, ProcessExitInfo>,
    order: VecDeque<(Uuid, u32)>,
}

impl RecentExits {
    fn new() -> Self {
        Self {
            by_instance: HashMap::new(),
            latest_by_profile: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn record(&mut self, info: ProcessExitInfo) {
        let key = (info.profile_id, info.pid);
        self.by_instance.insert(key, info.clone());
        self.latest_by_profile.insert(info.profile_id, info);
        self.order.push_back(key);
        while self.order.len() > MAX_RECENT_EXITS {
            if let Some(evicted) = self.order.pop_front() {
                self.by_instance.remove(&evicted);
            }
        }
    }
}

/// Supervises all active browser child processes (Camoufox & Chromium) and their attached bridges & leases.
#[derive(Clone)]
pub struct ProcessSupervisor {
    active: Arc<Mutex<HashMap<Uuid, ActiveEntry>>>,
    recent_exits: Arc<Mutex<RecentExits>>,
    inspector: Arc<dyn ProcessInspector>,
}

impl Default for ProcessSupervisor {
    fn default() -> Self {
        Self::new(Arc::new(SysinfoProcessInspector))
    }
}

impl ProcessSupervisor {
    pub fn new(inspector: Arc<dyn ProcessInspector>) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            recent_exits: Arc::new(Mutex::new(RecentExits::new())),
            inspector,
        }
    }

    /// Spawns a browser process from `plan`, binds any attached [`LeaseGuard`] to the real
    /// child `(pid, start_time, bridge_port)` (and optional `cdp_port`), and starts the
    /// background supervisor task.
    ///
    /// On ANY error after spawn, guarantees child termination, bridge shutdown, and lease release.
    pub async fn spawn_with_attachments(
        &self,
        plan: LaunchPlan,
        mut attachments: SpawnAttachments,
    ) -> AppResult<RunningInstance> {
        {
            let active = self.active.lock().await;
            if let Some(existing) = active.get(&plan.profile_id) {
                let existing_pid = existing.pid;
                drop(active);
                if let Some(bridge) = attachments.bridge.take() {
                    bridge.shutdown().await;
                }
                if let Some(lease) = attachments.lease.take() {
                    let _ = lease.release();
                }
                return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", plan.profile_id.to_string())
                    .with_param("pid", existing_pid.to_string()));
            }
        }

        let engine_kind = attachments.engine_kind;
        let engine_label = engine_log_label(engine_kind);

        let mut cmd = tokio::process::Command::new(&plan.executable);
        cmd.args(&plan.args);
        if let Some(exe_dir) = plan.executable.parent() {
            if !exe_dir.as_os_str().is_empty() && exe_dir.is_dir() {
                cmd.current_dir(exe_dir);
            }
        }
        if engine_kind == EngineKind::Camoufox {
            sanitize_camou_env(&mut cmd);
        }
        for (k, v) in &plan.env_vars {
            cmd.env(k, v);
        }
        let (stderr_stdio, stderr_log_path) = open_profile_stderr_log(&plan.browser_data_dir);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_stdio)
            .kill_on_drop(false);
        configure_command_for_process_tree(&mut cmd);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                tracing::error!(
                    profile_id = %plan.profile_id,
                    engine = engine_label,
                    io_kind = ?err.kind(),
                    "failed to spawn browser process"
                );
                if let Some(bridge) = attachments.bridge.take() {
                    bridge.shutdown().await;
                }
                if let Some(lease) = attachments.lease.take() {
                    let _ = lease.release();
                }
                return Err(AppError::new(ErrorCode::ProcessSpawnFailed)
                    .with_param("reason", "os_spawn_failed"));
            }
        };

        let Some(pid) = child.id() else {
            let _ = child.kill().await;
            if let Some(bridge) = attachments.bridge.take() {
                bridge.shutdown().await;
            }
            if let Some(lease) = attachments.lease.take() {
                let _ = lease.release();
            }
            return Err(AppError::new(ErrorCode::ProcessSpawnFailed)
                .with_param("reason", "missing_child_pid"));
        };

        let tree_handle = Arc::new(
            ProcessTreeHandle::attach(&child).unwrap_or_else(|_| ProcessTreeHandle::detached()),
        );

        let process_start_time = match self.inspector.inspect_pid(pid) {
            Ok(ProcessLiveness::Alive { start_time }) => start_time,
            _ => 0,
        };

        if let Some(ref mut lease) = attachments.lease {
            let bind_res = lease
                .bind_child(pid, process_start_time, plan.bridge_port)
                .and_then(|()| {
                    if plan.cdp_port.is_some() {
                        lease.set_cdp_port(plan.cdp_port)
                    } else {
                        Ok(())
                    }
                });
            if let Err(err) = bind_res {
                let _ = tree_handle
                    .terminate_gracefully(&mut child, Duration::from_secs(2))
                    .await;
                if let Some(bridge) = attachments.bridge.take() {
                    bridge.shutdown().await;
                }
                if let Some(lease_owned) = attachments.lease.take() {
                    let _ = lease_owned.release();
                }
                return Err(err);
            }
        }

        let started_at = Utc::now().timestamp_millis();
        let instance = RunningInstance {
            profile_id: plan.profile_id,
            pid,
            process_start_time,
            bridge_port: plan.bridge_port,
            started_at,
        };

        let stopping = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = oneshot::channel();
        let (teardown_tx, teardown_rx) = watch::channel(None);

        #[cfg(windows)]
        tokio::spawn(tree_handle.clone().watch_taskbar(
            pid,
            engine_kind,
            plan.profile_id,
            teardown_rx.clone(),
        ));

        let normalized_dir = normalize_dir_for_compare(&plan.browser_data_dir);
        let entry = ActiveEntry {
            pid,
            browser_data_dir: normalized_dir,
            stopping: Arc::clone(&stopping),
            cmd_tx: Some(cmd_tx),
            teardown_rx,
            tree_handle: Arc::clone(&tree_handle),
            on_status: attachments.on_status.clone(),
        };

        // Insert into `active` and emit `Running` BEFORE spawning supervisor task so
        // `stop()`/`monitor()` never race AND `Running` strictly precedes any terminal
        // `Stopping`/`Idle`/`Crashed` transition even on 0ms instant child crashes.
        {
            let mut active = self.active.lock().await;
            active.insert(plan.profile_id, entry);
        }

        if let Some(ref cb) = attachments.on_status {
            cb(ProfileStatusChanged {
                profile_id: plan.profile_id,
                status: ProfileRuntimeStatus::Running,
                exit_code: None,
                error: None,
                timestamp: started_at,
            });
        }

        let active_map = Arc::clone(&self.active);
        let recent_exits = Arc::clone(&self.recent_exits);
        let profile_id = plan.profile_id;
        let browser_data_dir = plan.browser_data_dir;
        let bridge = attachments.bridge;
        let lease = attachments.lease;
        let on_status = attachments.on_status;
        let on_exit = attachments.on_exit;

        tokio::spawn(async move {
            run_supervisor_task(
                profile_id,
                engine_kind,
                engine_label,
                browser_data_dir,
                pid,
                started_at,
                child,
                tree_handle,
                stopping,
                cmd_rx,
                teardown_tx,
                active_map,
                recent_exits,
                bridge,
                lease,
                stderr_log_path,
                on_status,
                on_exit,
            )
            .await;
        });

        Ok(instance)
    }

    /// Registers a non-blocking exit callback for `instance`. Handles the fast-exit race where
    /// the child already terminated between `spawn()` and `monitor()`.
    pub async fn monitor(&self, instance: RunningInstance, on_exit: ExitCallback) -> AppResult<()> {
        let mut rx_opt = None;
        {
            let active = self.active.lock().await;
            if let Some(entry) = active.get(&instance.profile_id) {
                if entry.pid == instance.pid {
                    rx_opt = Some(entry.teardown_rx.clone());
                }
            }
        }

        if let Some(mut rx) = rx_opt {
            tokio::spawn(async move {
                if rx.wait_for(|v| v.is_some()).await.is_ok() {
                    if let Some(info) = rx.borrow().clone() {
                        on_exit(info);
                    }
                }
            });
            return Ok(());
        }

        let recent_info = {
            let recent = self.recent_exits.lock().await;
            recent
                .by_instance
                .get(&(instance.profile_id, instance.pid))
                .cloned()
        };

        if let Some(info) = recent_info {
            tokio::spawn(async move {
                on_exit(info);
            });
            return Ok(());
        }

        Err(AppError::new(ErrorCode::ProfileNotRunning)
            .with_param("profile_id", instance.profile_id.to_string()))
    }

    /// Stops a running profile cleanly and awaits **complete teardown** (process tree dead,
    /// loopback proxy bridge shut down, SQLite lease deleted & `profile.lock` unlocked) before
    /// returning `Ok(())`.
    pub async fn stop(&self, profile_id: Uuid, grace_period: Duration) -> AppResult<()> {
        let (cmd_tx, mut teardown_rx, on_status) = {
            let mut active = self.active.lock().await;
            let Some(entry) = active.get_mut(&profile_id) else {
                return Err(AppError::new(ErrorCode::ProfileNotRunning)
                    .with_param("profile_id", profile_id.to_string()));
            };
            // Set `stopping = true` BEFORE emitting Stopping or signalling child
            entry.stopping.store(true, Ordering::SeqCst);
            (
                entry.cmd_tx.take(),
                entry.teardown_rx.clone(),
                entry.on_status.clone(),
            )
        };

        if let Some(cb) = on_status {
            cb(ProfileStatusChanged {
                profile_id,
                status: ProfileRuntimeStatus::Stopping,
                exit_code: None,
                error: None,
                timestamp: Utc::now().timestamp_millis(),
            });
        }

        if let Some(tx) = cmd_tx {
            let _ = tx.send(SupervisorCommand::Stop(grace_period));
        }

        let _ = teardown_rx.wait_for(|v| v.is_some()).await;
        Ok(())
    }

    /// Stops all active profiles concurrently and awaits full teardown of every instance.
    pub async fn stop_all(&self, grace_period: Duration) -> AppResult<()> {
        let ids = self.running_profile_ids().await;
        let mut set = JoinSet::new();
        for id in ids {
            let sup = self.clone();
            set.spawn(async move { sup.stop(id, grace_period).await });
        }

        while let Some(joined) = set.join_next().await {
            if let Ok(Err(err)) = joined {
                if err.code != ErrorCode::ProfileNotRunning {
                    tracing::warn!(
                        error_code = err.code.as_str(),
                        "error stopping profile during stop_all"
                    );
                }
            }
        }
        Ok(())
    }

    /// Detaches all running browsers cleanly ("Keep browsers running on Manager exit") without
    /// terminating browser processes and while preserving SQLite `profile_leases` rows.
    pub async fn detach_all(&self) -> AppResult<()> {
        let mut receivers = Vec::new();
        {
            let mut active = self.active.lock().await;
            for entry in active.values_mut() {
                if let Some(tx) = entry.cmd_tx.take() {
                    let _ = tx.send(SupervisorCommand::Detach);
                    receivers.push(entry.teardown_rx.clone());
                }
            }
        }

        for mut rx in receivers {
            let _ = rx.wait_for(|v| v.is_some()).await;
        }
        Ok(())
    }

    /// Toggles Windows Job Object `KILL_ON_JOB_CLOSE` across all active instances (no-op on Unix).
    pub async fn set_kill_on_close_all(&self, enabled: bool) -> AppResult<()> {
        let handles: Vec<Arc<ProcessTreeHandle>> = {
            let active = self.active.lock().await;
            active
                .values()
                .map(|e| Arc::clone(&e.tree_handle))
                .collect()
        };

        for handle in handles {
            if let Err(err) = handle.set_kill_on_close(enabled) {
                tracing::warn!(
                    io_kind = ?err.kind(),
                    "failed to update kill_on_close on process tree handle"
                );
            }
        }
        Ok(())
    }

    /// Returns all currently supervised profile IDs.
    pub async fn running_profile_ids(&self) -> Vec<Uuid> {
        let active = self.active.lock().await;
        active.keys().copied().collect()
    }

    /// Returns `true` if `profile_id` is actively tracked in memory.
    pub async fn is_profile_active(&self, profile_id: Uuid) -> bool {
        let active = self.active.lock().await;
        active.contains_key(&profile_id)
    }

    /// Returns `true` if any active supervised instance is using `browser_data_dir`.
    pub async fn is_browser_data_dir_active(&self, browser_data_dir: &Path) -> bool {
        let target = normalize_dir_for_compare(browser_data_dir);
        let active = self.active.lock().await;
        active
            .values()
            .any(|entry| entry.browser_data_dir == target)
    }

    /// Awaits natural exit or stop completion for `profile_id` and returns its [`ProcessExitInfo`].
    pub async fn wait_for_exit(&self, profile_id: Uuid) -> AppResult<ProcessExitInfo> {
        let rx_opt = {
            let active = self.active.lock().await;
            active.get(&profile_id).map(|e| e.teardown_rx.clone())
        };

        if let Some(mut rx) = rx_opt {
            if rx.wait_for(|v| v.is_some()).await.is_ok() {
                if let Some(info) = rx.borrow().clone() {
                    return Ok(info);
                }
            }
        }

        let recent = self.recent_exits.lock().await;
        if let Some(info) = recent.latest_by_profile.get(&profile_id).cloned() {
            return Ok(info);
        }

        Err(AppError::new(ErrorCode::ProfileNotRunning)
            .with_param("profile_id", profile_id.to_string()))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_supervisor_task(
    profile_id: Uuid,
    engine_kind: EngineKind,
    engine_label: &'static str,
    browser_data_dir: PathBuf,
    pid: u32,
    started_at: i64,
    mut child: tokio::process::Child,
    tree_handle: Arc<ProcessTreeHandle>,
    stopping: Arc<AtomicBool>,
    mut cmd_rx: oneshot::Receiver<SupervisorCommand>,
    teardown_tx: watch::Sender<Option<ProcessExitInfo>>,
    active_map: Arc<Mutex<HashMap<Uuid, ActiveEntry>>>,
    recent_exits: Arc<Mutex<RecentExits>>,
    mut bridge: Option<ProxyBridgeServer>,
    mut lease: Option<LeaseGuard>,
    stderr_log_path: Option<PathBuf>,
    on_status: Option<StatusCallback>,
    on_exit: Option<ExitCallback>,
) {
    enum ExitOutcome {
        Terminated {
            exit_code: Option<i32>,
            clean_stop: bool,
        },
        Detached,
    }

    let outcome = tokio::select! {
        status_res = child.wait() => {
            sweep_process_tree_survivors(
                &tree_handle,
                &mut child,
                Duration::from_millis(250),
            )
            .await;
            let exit_code = status_res.as_ref().ok().and_then(|s| s.code());
            let clean_stop = stopping.load(Ordering::SeqCst)
                || status_res.as_ref().is_ok_and(|s| s.success());
            ExitOutcome::Terminated { exit_code, clean_stop }
        }
        cmd_res = &mut cmd_rx => {
            match cmd_res {
                Ok(SupervisorCommand::Stop(grace)) => {
                    stopping.store(true, Ordering::SeqCst);
                    let remaining_grace = if engine_kind == EngineKind::Chromium {
                        request_chromium_orderly_shutdown(
                            &browser_data_dir,
                            &tree_handle,
                            &mut child,
                            grace,
                        )
                        .await
                    } else {
                        grace
                    };
                    sweep_process_tree_survivors(&tree_handle, &mut child, remaining_grace).await;
                    let exit_code = child.try_wait().ok().flatten().and_then(|s| s.code());
                    ExitOutcome::Terminated { exit_code, clean_stop: true }
                }
                Ok(SupervisorCommand::Detach) => ExitOutcome::Detached,
                Err(_) => {
                    // Sender dropped without Stop/Detach: wait for child exit naturally
                    let status_res = child.wait().await;
                    sweep_process_tree_survivors(
                        &tree_handle,
                        &mut child,
                        Duration::from_millis(250),
                    )
                    .await;
                    let exit_code = status_res.as_ref().ok().and_then(|s| s.code());
                    let clean_stop = stopping.load(Ordering::SeqCst)
                        || status_res.as_ref().is_ok_and(|s| s.success());
                    ExitOutcome::Terminated { exit_code, clean_stop }
                }
            }
        }
    };

    let exited_at = Utc::now().timestamp_millis();

    match outcome {
        ExitOutcome::Detached => {
            if let Some(b) = bridge.take() {
                b.shutdown().await;
            }
            if let Some(l) = lease.take() {
                l.detach_for_running_browser();
            }
            {
                let mut active = active_map.lock().await;
                active.remove(&profile_id);
            }
            let info = ProcessExitInfo {
                profile_id,
                pid,
                exit_code: None,
                clean_stop: true,
                exited_at,
            };
            let _ = teardown_tx.send(Some(info));
        }
        ExitOutcome::Terminated {
            exit_code,
            clean_stop,
        } => {
            let lifetime_ms = exited_at.saturating_sub(started_at);
            let intentional_stop = stopping.load(Ordering::SeqCst);
            if !clean_stop || (!intentional_stop && lifetime_ms < 3_000) {
                let stderr_excerpt = stderr_log_path
                    .as_deref()
                    .and_then(read_stderr_excerpt)
                    .unwrap_or_default();
                if !clean_stop {
                    tracing::warn!(
                        profile_id = %profile_id,
                        engine = engine_label,
                        pid = pid,
                        exit_code = ?exit_code,
                        lifetime_ms = lifetime_ms,
                        stderr_excerpt = %stderr_excerpt,
                        "browser process exited abnormally"
                    );
                } else if !stderr_excerpt.is_empty() {
                    tracing::info!(
                        profile_id = %profile_id,
                        engine = engine_label,
                        pid = pid,
                        exit_code = ?exit_code,
                        lifetime_ms = lifetime_ms,
                        stderr_excerpt = %stderr_excerpt,
                        "browser process exited shortly after launch"
                    );
                }
            }

            // 1. Shut down loopback proxy bridge FIRST
            if let Some(b) = bridge.take() {
                b.shutdown().await;
            }
            // 2. Keep profile.lock until the stores are closed and cleanup has
            // finished. Do not race another launch or the idle notification.
            let mut cleanup_error = None;
            if let Some(l) = lease.take() {
                if !matches!(child.try_wait(), Ok(Some(_))) {
                    // Unknown liveness: defer to dead-PID recovery.
                    l.detach_for_running_browser();
                } else {
                    let outcome =
                        tokio::task::spawn_blocking(move || l.finish_browser(engine_kind))
                            .await
                            .unwrap_or_else(|_| {
                                Err(AppError::new(ErrorCode::InternalError)
                                    .with_param("operation", "clear_on_exit"))
                            });
                    if let Err(err) = outcome {
                        tracing::warn!(profile_id = %profile_id, error_code = err.code.as_str(), "browser cleanup or lease release failed");
                        cleanup_error = Some(err);
                    }
                }
            }
            let info = ProcessExitInfo {
                profile_id,
                pid,
                exit_code,
                clean_stop,
                exited_at,
            };
            // 3. Record exit & remove from active map BEFORE publishing teardown signal
            {
                let mut recent = recent_exits.lock().await;
                recent.record(info.clone());
            }
            {
                let mut active = active_map.lock().await;
                active.remove(&profile_id);
            }
            // 4. Emit terminal ProfileStatusChanged event
            if let Some(cb) = on_status {
                let (status, error) = if clean_stop {
                    (ProfileRuntimeStatus::Idle, cleanup_error)
                } else {
                    let mut crash = AppError::new(ErrorCode::ProcessCrashed)
                        .with_param("profile_id", profile_id.to_string())
                        .with_param(
                            "exit_code",
                            exit_code.map_or_else(|| "signal".to_string(), |c| c.to_string()),
                        );
                    if let Some(operation) = cleanup_error
                        .as_ref()
                        .and_then(|e| e.params.get("operation"))
                    {
                        crash = crash.with_param("operation", operation.clone());
                    }
                    (ProfileRuntimeStatus::Crashed, Some(crash))
                };
                cb(ProfileStatusChanged {
                    profile_id,
                    status,
                    exit_code,
                    error,
                    timestamp: exited_at,
                });
            }
            // 5. Invoke exit callback
            if let Some(cb) = on_exit {
                cb(info.clone());
            }
            // 6. Unblock `stop()` / `monitor()` / `wait_for_exit()` waiters
            let _ = teardown_tx.send(Some(info));
        }
    }
}

/// Attempts a Chromium-native orderly shutdown (`Browser.close` over loopback CDP when active,
/// plus leader-only `SIGINT` on Unix where `SIGTERM` triggers Chromium's fast `SessionEnding()`
/// and drops unflushed cookies). Returns the remaining grace duration for the mandatory fallback
/// process-tree sweep.
async fn request_chromium_orderly_shutdown(
    browser_data_dir: &Path,
    tree_handle: &ProcessTreeHandle,
    child: &mut tokio::process::Child,
    grace: Duration,
) -> Duration {
    if child.try_wait().ok().flatten().is_some() {
        return grace.min(Duration::from_millis(250));
    }

    let start = tokio::time::Instant::now();
    let port_file = browser_data_dir.join(DEVTOOLS_ACTIVE_PORT_FILENAME);
    if let Ok(Some((port, ws_path))) = try_read_devtools_active_port(browser_data_dir, &port_file) {
        let cdp_timeout = grace.min(Duration::from_secs(2));
        if let Ok(mut client) = CdpClient::connect_loopback(port, &ws_path, cdp_timeout).await {
            let _ = client.browser_close().await;
            drop(client);
            let wait_budget = grace.saturating_sub(start.elapsed());
            if !wait_budget.is_zero()
                && matches!(
                    tokio::time::timeout(wait_budget, child.wait()).await,
                    Ok(Ok(_))
                )
            {
                return Duration::from_millis(250);
            }
        }
    }

    let remaining = grace.saturating_sub(start.elapsed());
    if !remaining.is_zero()
        && tree_handle
            .request_chromium_graceful_exit(child, remaining)
            .await
    {
        return Duration::from_millis(250);
    }

    grace.saturating_sub(start.elapsed())
}

async fn sweep_process_tree_survivors(
    tree_handle: &ProcessTreeHandle,
    child: &mut tokio::process::Child,
    grace: Duration,
) {
    let _ = tree_handle.terminate_gracefully(child, grace).await;
    // After SIGKILL is dispatched to a SIGTERM-trapping process group on Unix, run a brief
    // follow-up pass (0ms when already empty) so the kernel finishes reaping killed survivors
    // before bridge shutdown, lease release, and `stop()`/`wait_for_exit()` return.
    let _ = tree_handle
        .terminate_gracefully(child, Duration::from_millis(100))
        .await;
}

const MAX_STDERR_EXCERPT_BYTES: usize = 2_048;

fn open_profile_stderr_log(browser_data_dir: &Path) -> (Stdio, Option<PathBuf>) {
    let Some(profile_dir) = browser_data_dir.parent() else {
        return (Stdio::null(), None);
    };
    let Ok(dir_meta) = fs::symlink_metadata(profile_dir) else {
        return (Stdio::null(), None);
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return (Stdio::null(), None);
    }

    let log_path = profile_dir.join("last-launch.stderr.log");
    if let Ok(meta) = fs::symlink_metadata(&log_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return (Stdio::null(), None);
        }
    }

    match fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
    {
        Ok(file) => (Stdio::from(file), Some(log_path)),
        Err(_) => (Stdio::null(), None),
    }
}

fn read_stderr_excerpt(log_path: &Path) -> Option<String> {
    use std::io::Read as _;

    let meta = fs::symlink_metadata(log_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = fs::File::open(log_path).ok()?;
    let mut buf = Vec::with_capacity(MAX_STDERR_EXCERPT_BYTES);
    file.take(MAX_STDERR_EXCERPT_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let text = String::from_utf8_lossy(&buf).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn normalize_dir_for_compare(dir: &Path) -> PathBuf {
    fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_process_group_kill_terminates_parent_and_sigterm_ignoring_subchild() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let sub_pid_file = dir.path().join("subchild.pid");
        let script_path = dir.path().join("mock_browser.sh");

        // Parent ignores SIGTERM and spawns a subchild that also ignores SIGTERM
        let script = format!(
            "#!/bin/sh\n\
             trap '' TERM\n\
             (trap '' TERM; sleep 60) &\n\
             echo $! > \"{}\"\n\
             wait\n",
            sub_pid_file.display()
        );
        fs::write(&script_path, script).expect("write script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let profile_id = Uuid::new_v4();
        let plan = LaunchPlan {
            profile_id,
            executable: script_path,
            args: vec![],
            env_vars: vec![("MOZ_NEW_INSTANCE".into(), "1".into())],
            browser_data_dir: dir.path().join("browser_data"),
            bridge_port: None,
            cdp_port: None,
        };

        let statuses: Arc<std::sync::Mutex<Vec<ProfileStatusChanged>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let statuses_cb = Arc::clone(&statuses);

        let instance = sup
            .spawn_with_attachments(
                plan,
                SpawnAttachments {
                    engine_kind: EngineKind::Camoufox,
                    bridge: None,
                    lease: None,
                    on_status: Some(Arc::new(move |ev| {
                        statuses_cb.lock().expect("lock").push(ev);
                    })),
                    on_exit: None,
                },
            )
            .await
            .expect("spawn mock script");

        // Wait up to 2s for subchild PID file to appear
        let mut sub_pid: Option<u32> = None;
        for _ in 0..40 {
            if let Ok(raw) = fs::read_to_string(&sub_pid_file) {
                if let Ok(parsed) = raw.trim().parse::<u32>() {
                    sub_pid = Some(parsed);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let sub_pid = sub_pid.expect("subchild pid must be written");

        // Intentional stop with short 200ms grace -> must escalate to SIGKILL on -pgid
        sup.stop(profile_id, Duration::from_millis(200))
            .await
            .expect("stop");

        // Verify intentional stop NEVER misreported as Crashed
        let exit_info = sup.wait_for_exit(profile_id).await.expect("exit info");
        assert!(exit_info.clean_stop);
        {
            let events = statuses.lock().expect("lock");
            assert!(events
                .iter()
                .any(|e| e.status == ProfileRuntimeStatus::Stopping));
            assert!(events
                .iter()
                .any(|e| e.status == ProfileRuntimeStatus::Idle));
            assert!(!events
                .iter()
                .any(|e| e.status == ProfileRuntimeStatus::Crashed));
        }

        // Verify BOTH parent and SIGTERM-ignoring subchild are dead
        let inspector = SysinfoProcessInspector;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            inspector.inspect_pid(instance.pid).expect("parent"),
            ProcessLiveness::Dead
        );
        assert_eq!(
            inspector.inspect_pid(sub_pid).expect("subchild"),
            ProcessLiveness::Dead
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unexpected_nonzero_exit_reports_crashed_and_invokes_monitor_callback() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let script_path = dir.path().join("crash_browser.sh");
        fs::write(&script_path, "#!/bin/sh\nsleep 0.1\nexit 42\n").expect("write crash script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let profile_id = Uuid::new_v4();
        let statuses: Arc<std::sync::Mutex<Vec<ProfileStatusChanged>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let statuses_cb = Arc::clone(&statuses);

        let instance = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id,
                    executable: script_path,
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir: dir.path().join("browser_data"),
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments {
                    on_status: Some(Arc::new(move |ev| {
                        statuses_cb.lock().expect("lock").push(ev);
                    })),
                    ..SpawnAttachments::default()
                },
            )
            .await
            .expect("spawn crash");

        let (tx, rx) = oneshot::channel();
        sup.monitor(
            instance,
            Box::new(move |info| {
                let _ = tx.send(info);
            }),
        )
        .await
        .expect("monitor");

        let info = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("timeout")
            .expect("oneshot");
        assert!(!info.clean_stop);
        assert_eq!(info.exit_code, Some(42));

        let events = statuses.lock().expect("lock");
        let status_seq: Vec<ProfileRuntimeStatus> = events.iter().map(|e| e.status).collect();
        assert_eq!(
            status_seq,
            vec![ProfileRuntimeStatus::Running, ProfileRuntimeStatus::Crashed]
        );
        let crashed = &events[1];
        assert_eq!(crashed.exit_code, Some(42));
        assert_eq!(
            crashed.error.as_ref().map(|e| e.code),
            Some(ErrorCode::ProcessCrashed)
        );
    }

    #[tokio::test]
    async fn spawn_failure_shuts_down_attached_bridge_synchronously_before_returning() {
        use cfm_domain::models::{ProxyProtocol, ResolvedProxyUpstream};
        use tokio_util::sync::CancellationToken;

        let dir = tempfile::tempdir().expect("dir");
        let bridge = ProxyBridgeServer::start(
            ResolvedProxyUpstream {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: 9,
                username: None,
                password: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("start bridge");
        let port = bridge.local_port();

        let sup = ProcessSupervisor::default();
        let err = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id: Uuid::new_v4(),
                    executable: dir.path().join("definitely_missing_binary"),
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir: dir.path().join("browser_data"),
                    bridge_port: Some(port),
                    cdp_port: None,
                },
                SpawnAttachments {
                    bridge: Some(bridge),
                    ..SpawnAttachments::default()
                },
            )
            .await
            .expect_err("missing binary must fail spawn");
        assert_eq!(err.code, ErrorCode::ProcessSpawnFailed);

        // Loopback bridge listener MUST already be closed synchronously on return
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err(),
            "loopback bridge port must be closed immediately after spawn error"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_terminate_gracefully_sweeps_orphaned_subchild_after_leader_already_exited() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let sub_pid_file = dir.path().join("orphan.pid");
        let script_path = dir.path().join("leader_exits_fast.sh");

        // Leader spawns a SIGTERM-ignoring background subchild and exits IMMEDIATELY
        let script = format!(
            "#!/bin/sh\n\
             (trap '' TERM; sleep 60) </dev/null >/dev/null 2>&1 &\n\
             echo $! > \"{}\"\n\
             exit 0\n",
            sub_pid_file.display()
        );
        fs::write(&script_path, script).expect("write script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let mut cmd = tokio::process::Command::new(&script_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_command_for_process_tree(&mut cmd);
        let mut child = cmd.spawn().expect("spawn");
        let handle = ProcessTreeHandle::attach(&child).expect("attach");

        // Wait until subchild PID file is written and leader has exited
        let mut sub_pid: Option<u32> = None;
        for _ in 0..40 {
            if let Ok(raw) = fs::read_to_string(&sub_pid_file) {
                if let Ok(parsed) = raw.trim().parse::<u32>() {
                    sub_pid = Some(parsed);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let sub_pid = sub_pid.expect("orphan pid written");
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Leader has already exited; terminate_gracefully MUST still sweep the orphaned subchild
        handle
            .terminate_gracefully(&mut child, Duration::from_millis(100))
            .await
            .expect("terminate_gracefully");

        tokio::time::sleep(Duration::from_millis(100)).await;
        let inspector = SysinfoProcessInspector;
        assert_eq!(
            inspector.inspect_pid(sub_pid).expect("inspect orphan"),
            ProcessLiveness::Dead
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervisor_crash_sweeps_orphaned_sigterm_trapping_subchild_before_releasing_lease() {
        use std::os::unix::fs::PermissionsExt;

        use cfm_domain::models::{NetworkPolicy, Profile, ProfileFingerprint, TargetOs};
        use cfm_domain::traits::StorageRepo;
        use cfm_fingerprint::PresetCatalog;
        use cfm_storage::db::Database;
        use cfm_storage::paths::DataRootPaths;
        use cfm_storage::repo::SqliteStorageRepo;

        use crate::lease::LeaseManager;

        let dir = tempfile::tempdir().expect("dir");
        let paths = DataRootPaths::new(dir.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let lease_mgr = LeaseManager::new(paths.clone(), repo.clone());

        let profile_id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let hw = PresetCatalog::global().default_for_os(TargetOs::Linux);
        let profile = Profile {
            id: profile_id,
            name: format!("CrashOrphan-{profile_id}"),
            group_id: None,
            proxy_id: None,
            kernel_version: None,
            startup_urls: vec![],
            notes: String::new(),
            status_badge: None,
            color: None,
            avatar_icon: None,
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            engine_kind: EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled: false,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let fp = ProfileFingerprint {
            profile_id,
            engine_type: "camoufox".to_string(),
            preset_id: hw.preset_id.clone(),
            target_os: hw.target_os,
            hardware: hw,
            network_policy: NetworkPolicy::default(),
            custom_overrides: serde_json::json!({}),
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };
        repo.upsert_profile(&profile, &fp).expect("seed profile");
        let lease = lease_mgr.acquire(profile_id).expect("acquire lease");

        let sub_pid_file = dir.path().join("crash_orphan.pid");
        let script_path = dir.path().join("crash_with_orphan.sh");
        // Subchild arms SIG_IGN for SIGTERM, publishes its own PID atomically, then execs `sleep 60`.
        // Leader waits for PID publication and immediately crashes with exit code 77.
        let script = format!(
            "#!/bin/sh\n\
             sh -c 'trap \"\" TERM; echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 60' _ \"{}\" </dev/null >/dev/null 2>&1 &\n\
             while [ ! -f \"{}\" ]; do sleep 0.01; done\n\
             exit 77\n",
            sub_pid_file.display(),
            sub_pid_file.display()
        );
        fs::write(&script_path, script).expect("write crash orphan script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let statuses: Arc<std::sync::Mutex<Vec<ProfileStatusChanged>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let statuses_cb = Arc::clone(&statuses);

        let _instance = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id,
                    executable: script_path,
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir: paths.profile_browser_data_dir(profile_id),
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments {
                    engine_kind: EngineKind::Camoufox,
                    bridge: None,
                    lease: Some(lease),
                    on_status: Some(Arc::new(move |ev| {
                        statuses_cb.lock().expect("lock").push(ev);
                    })),
                    on_exit: None,
                },
            )
            .await
            .expect("spawn crash orphan leader");

        let exit_info = tokio::time::timeout(Duration::from_secs(5), sup.wait_for_exit(profile_id))
            .await
            .expect("wait_for_exit timeout")
            .expect("wait_for_exit ok");

        assert!(!exit_info.clean_stop);
        assert_eq!(exit_info.exit_code, Some(77));

        let sub_pid: u32 = fs::read_to_string(&sub_pid_file)
            .expect("subchild pid file must exist")
            .trim()
            .parse()
            .expect("valid subchild pid");

        // Orphaned SIGTERM-trapping subchild MUST ALREADY be dead when wait_for_exit returns
        let inspector = SysinfoProcessInspector;
        assert_eq!(
            inspector.inspect_pid(sub_pid).expect("inspect orphan"),
            ProcessLiveness::Dead
        );

        // Lease MUST be cleanly released after survivor sweep
        lease_mgr
            .ensure_idle(profile_id, ErrorCode::ProfileAlreadyRunning)
            .expect("lease must be released after crash teardown");

        let events = statuses.lock().expect("lock");
        let status_seq: Vec<ProfileRuntimeStatus> = events.iter().map(|e| e.status).collect();
        assert_eq!(
            status_seq,
            vec![ProfileRuntimeStatus::Running, ProfileRuntimeStatus::Crashed]
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supervisor_stop_sweeps_orphaned_sigterm_trapping_subchild_when_leader_exits_during_stop(
    ) {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let sub_pid_file = dir.path().join("stop_orphan.pid");
        let exit_flag = dir.path().join("exit_now.flag");
        let script_path = dir.path().join("leader_exits_during_stop.sh");

        // Leader spawns a SIGTERM-trapping subchild and exits during `on_status(Stopping)`
        // BEFORE `SupervisorCommand::Stop` is sent, forcing `child.wait()` to win `tokio::select!`.
        let script = format!(
            "#!/bin/sh\n\
             sh -c 'trap \"\" TERM; echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec sleep 60' _ \"{}\" </dev/null >/dev/null 2>&1 &\n\
             while [ ! -f \"{}\" ]; do sleep 0.01; done\n\
             exit 0\n",
            sub_pid_file.display(),
            exit_flag.display()
        );
        fs::write(&script_path, script).expect("write stop race script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let profile_id = Uuid::new_v4();
        let statuses: Arc<std::sync::Mutex<Vec<ProfileStatusChanged>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let statuses_cb = Arc::clone(&statuses);
        let flag_for_cb = exit_flag.clone();

        let _instance = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id,
                    executable: script_path,
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir: dir.path().join("browser_data"),
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments {
                    engine_kind: EngineKind::Camoufox,
                    bridge: None,
                    lease: None,
                    on_status: Some(Arc::new(move |ev| {
                        let is_stopping = ev.status == ProfileRuntimeStatus::Stopping;
                        statuses_cb.lock().expect("lock").push(ev);
                        if is_stopping {
                            let _ = fs::write(&flag_for_cb, b"go");
                            std::thread::sleep(Duration::from_millis(120));
                        }
                    })),
                    on_exit: None,
                },
            )
            .await
            .expect("spawn stop race leader");

        let mut sub_pid: Option<u32> = None;
        for _ in 0..80 {
            if let Ok(raw) = fs::read_to_string(&sub_pid_file) {
                if let Ok(parsed) = raw.trim().parse::<u32>() {
                    sub_pid = Some(parsed);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let sub_pid = sub_pid.expect("subchild pid must be written");

        sup.stop(profile_id, Duration::from_millis(200))
            .await
            .expect("stop must return Ok");

        // Orphaned SIGTERM-trapping subchild MUST ALREADY be dead when stop() returns Ok(())
        let inspector = SysinfoProcessInspector;
        assert_eq!(
            inspector.inspect_pid(sub_pid).expect("inspect orphan"),
            ProcessLiveness::Dead
        );

        let exit_info = sup.wait_for_exit(profile_id).await.expect("exit info");
        assert!(exit_info.clean_stop);

        let events = statuses.lock().expect("lock");
        let status_seq: Vec<ProfileRuntimeStatus> = events.iter().map(|e| e.status).collect();
        assert_eq!(
            status_seq,
            vec![
                ProfileRuntimeStatus::Running,
                ProfileRuntimeStatus::Stopping,
                ProfileRuntimeStatus::Idle,
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_sets_kernel_working_dir_and_captures_stderr_diagnostics_safely() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().expect("dir");
        let kernel_dir = dir.path().join("kernel");
        let profile_dir = dir.path().join("profile");
        let browser_data_dir = profile_dir.join("browser_data");
        fs::create_dir_all(&kernel_dir).expect("kernel dir");
        fs::create_dir_all(&browser_data_dir).expect("browser data dir");

        let cwd_dump = dir.path().join("cwd.txt");
        let script_path = kernel_dir.join("mock_browser.sh");
        let script = format!(
            "#!/bin/sh\npwd > \"{}\"\necho \"camoufox-startup-diag\" >&2\nexit 7\n",
            cwd_dump.display()
        );
        fs::write(&script_path, script).expect("write script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let profile_id = Uuid::new_v4();
        let _inst = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id,
                    executable: script_path,
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir: browser_data_dir.clone(),
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments::default(),
            )
            .await
            .expect("spawn");

        let exit_info = sup.wait_for_exit(profile_id).await.expect("exit");
        assert!(!exit_info.clean_stop);
        assert_eq!(exit_info.exit_code, Some(7));

        let recorded_cwd = fs::read_to_string(&cwd_dump).expect("cwd dump");
        assert_eq!(
            fs::canonicalize(recorded_cwd.trim()).expect("canon recorded"),
            fs::canonicalize(&kernel_dir).expect("canon kernel")
        );

        let stderr_path = profile_dir.join("last-launch.stderr.log");
        assert_eq!(
            read_stderr_excerpt(&stderr_path).as_deref(),
            Some("camoufox-startup-diag")
        );

        // Symlinked stderr log path MUST be refused without clobbering target
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "keep-me").expect("outside");
        fs::remove_file(&stderr_path).expect("rm log");
        symlink(&outside, &stderr_path).expect("symlink log");
        let (_stdio, opened) = open_profile_stderr_log(&browser_data_dir);
        assert!(opened.is_none());
        assert_eq!(
            fs::read_to_string(&outside).expect("read outside"),
            "keep-me"
        );
    }

    #[test]
    fn engine_log_labels_and_spawn_attachments_default_are_distinct() {
        assert_eq!(engine_log_label(EngineKind::Camoufox), "Camoufox");
        assert_eq!(engine_log_label(EngineKind::Chromium), "Chromium");
        assert_eq!(
            SpawnAttachments::default().engine_kind,
            EngineKind::Camoufox
        );
        assert_eq!(
            SpawnAttachments::for_engine(EngineKind::Chromium).engine_kind,
            EngineKind::Chromium
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chromium_unix_stop_delivers_leader_sigint_before_orphan_sweep() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let browser_data_dir = dir.path().join("browser_data");
        fs::create_dir_all(&browser_data_dir).expect("bd");
        let signal_log = dir.path().join("signal.txt");
        let sub_pid_file = dir.path().join("sub.pid");
        let ready_file = dir.path().join("ready.txt");
        let script_path = dir.path().join("mock_chromium.sh");

        // Leader records which signal it received (SIGINT vs SIGTERM) while spawning a
        // helper subchild that sleeps (simulating a Chromium utility process).
        let script = format!(
            "#!/bin/sh\n\
             trap 'echo SIGINT > \"{sig}\"; exit 0' INT\n\
             trap 'echo SIGTERM > \"{sig}\"; exit 0' TERM\n\
             sleep 60 &\n\
             echo $! > \"{sub}\"\n\
             echo ready > \"{ready}\"\n\
             while true; do sleep 1; done\n",
            sig = signal_log.display(),
            sub = sub_pid_file.display(),
            ready = ready_file.display(),
        );
        fs::write(&script_path, script).expect("write script");
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod");

        let sup = ProcessSupervisor::default();
        let profile_id = Uuid::new_v4();
        let _inst = sup
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id,
                    executable: script_path,
                    args: vec![],
                    env_vars: vec![],
                    browser_data_dir,
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments::for_engine(EngineKind::Chromium),
            )
            .await
            .expect("spawn");

        for _ in 0..80 {
            if ready_file.exists() && sub_pid_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let sub_pid: u32 = fs::read_to_string(&sub_pid_file)
            .expect("read sub pid")
            .trim()
            .parse()
            .expect("parse sub pid");

        sup.stop(profile_id, Duration::from_secs(3))
            .await
            .expect("stop chromium");

        // Chromium leader MUST receive SIGINT (triggering clean SQLite/cookie flush, NOT SIGTERM)
        assert_eq!(
            fs::read_to_string(&signal_log).expect("signal log").trim(),
            "SIGINT"
        );
        // Orphaned helper subchild MUST still be reaped before stop() returns
        let inspector = SysinfoProcessInspector;
        assert_eq!(
            inspector.inspect_pid(sub_pid).expect("inspect subchild"),
            ProcessLiveness::Dead
        );
    }
}
