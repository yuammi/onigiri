//! Dual exclusive lease lock (`profile.lock` via stdlib `File::try_lock()` + SQLite
//! `profile_leases`) and `sysinfo 0.40` zombie/reused-PID crash self-healing (`F029`).

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::Path;
use std::sync::Arc;

use cfm_domain::models::{ClearOnExit, ProfileLease};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::paths::DataRootPaths;
use chrono::Utc;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};
use uuid::Uuid;

/// Liveness snapshot of an OS process ID used for crash & reused-PID self-healing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLiveness {
    Alive { start_time: u64 },
    Dead,
}

/// Injectable OS process-table probe enabling deterministic unit testing of live, dead,
/// zombie, and reused-PID (`process_start_time` mismatch) lease recovery.
pub trait ProcessInspector: Send + Sync {
    fn inspect_pid(&self, pid: u32) -> AppResult<ProcessLiveness>;
    fn current_process_identity(&self) -> (u32, u64);
}

/// Production [`ProcessInspector`] backed by `sysinfo 0.40`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SysinfoProcessInspector;

impl ProcessInspector for SysinfoProcessInspector {
    fn inspect_pid(&self, pid: u32) -> AppResult<ProcessLiveness> {
        if pid == 0 {
            return Ok(ProcessLiveness::Dead);
        }

        let mut sys = System::new().map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "sysinfo_init_failed")
        })?;
        let spid = Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[spid]),
            true,
            ProcessRefreshKind::nothing(),
        );

        match sys.process(spid) {
            None => Ok(ProcessLiveness::Dead),
            Some(proc_info)
                if matches!(
                    proc_info.status(),
                    ProcessStatus::Zombie | ProcessStatus::Dead
                ) =>
            {
                Ok(ProcessLiveness::Dead)
            }
            Some(proc_info) => Ok(ProcessLiveness::Alive {
                start_time: proc_info.start_time(),
            }),
        }
    }

    fn current_process_identity(&self) -> (u32, u64) {
        let pid = std::process::id();
        let start_time = match self.inspect_pid(pid) {
            Ok(ProcessLiveness::Alive { start_time }) => start_time,
            _ => 0,
        };
        (pid, start_time)
    }
}

/// Coordinates deadlock-free dual exclusive profile leases (`File::try_lock()` BEFORE
/// SQLite `IMMEDIATE` transactions) and automatic zombie/reused-PID recovery.
pub struct LeaseManager {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
    inspector: Arc<dyn ProcessInspector>,
}

impl LeaseManager {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>) -> Self {
        Self {
            paths,
            repo,
            inspector: Arc::new(SysinfoProcessInspector),
        }
    }

    pub fn with_inspector(
        paths: DataRootPaths,
        repo: Arc<dyn StorageRepo>,
        inspector: Arc<dyn ProcessInspector>,
    ) -> Self {
        Self {
            paths,
            repo,
            inspector,
        }
    }

    pub fn paths(&self) -> &DataRootPaths {
        &self.paths
    }

    pub fn inspector(&self) -> &Arc<dyn ProcessInspector> {
        &self.inspector
    }

    /// Read-only check using the same PID/start-time rules as acquisition and recovery.
    /// A live lease is not a process handle and never grants permission to signal the PID.
    pub fn has_live_browser(&self, lease: &ProfileLease) -> AppResult<bool> {
        // An unbound lease created during this manager's preflight is not a browser.
        Ok(lease.pid != std::process::id() && is_lease_alive(self.inspector.as_ref(), lease)?)
    }

    /// Single-profile equivalent of checking a bulk snapshot, for detail and stop errors.
    pub fn live_browser_pid(&self, id: Uuid) -> AppResult<Option<u32>> {
        let Some(lease) = self.repo.get_lease(id)? else {
            return Ok(None);
        };
        Ok(self.has_live_browser(&lease)?.then_some(lease.pid))
    }

    /// Acquires the exclusive dual lease (`profile.lock` + SQLite `profile_leases`) for
    /// `profile_id`.
    ///
    /// Lock hierarchy is strictly `profile.lock (non-blocking try_lock) -> SQLite`, making
    /// lock-order inversion deadlocks mathematically impossible.
    pub fn acquire(&self, profile_id: Uuid) -> AppResult<LeaseGuard> {
        // Step 1: Verify profile exists & is NOT in Trash BEFORE touching disk
        let Some(profile) = self.repo.get_profile(profile_id)? else {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string()));
        };
        if profile.deleted_at.is_some() {
            return Err(AppError::new(ErrorCode::ProfileInTrash)
                .with_param("profile_id", profile_id.to_string()));
        }

        // Step 2: Validate symlink containment for profiles/, profiles/<uuid>/, and profile.lock
        let lock_path = self.prepare_and_validate_lock_path(profile_id)?;

        // Step 3: Acquire non-blocking OS file lock BEFORE SQLite transaction
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "open_profile_lock")
                    .with_param("path", lock_path.to_string_lossy().into_owned())
            })?;

        self.verify_lock_file_containment(profile_id, &lock_path)?;

        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let existing_pid = self
                    .repo
                    .get_lease(profile_id)
                    .ok()
                    .flatten()
                    .map(|l| l.pid)
                    .unwrap_or(0);
                return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", profile_id.to_string())
                    .with_param("pid", existing_pid.to_string()));
            }
            Err(TryLockError::Error(_)) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "try_lock_profile")
                    .with_param("path", lock_path.to_string_lossy().into_owned()));
            }
        }

        let lock_file = ProfileLock(lock_file);

        // Step 4: Acquire or reclaim SQLite `profile_leases` row while holding OS lock
        let (mgr_pid, mgr_start_time) = self.inspector.current_process_identity();
        let now = Utc::now().timestamp_millis();
        let provisional = ProfileLease {
            profile_id,
            pid: mgr_pid,
            process_start_time: mgr_start_time,
            bridge_port: None,
            cdp_port: None,
            acquired_at: now,
            heartbeat_at: now,
            clear_on_exit: Default::default(),
        };

        let guard = |lock_file, lease| LeaseGuard {
            profile_id,
            lease,
            paths: self.paths.clone(),
            policy: profile.clear_on_exit,
            lock_file: Some(lock_file),
            repo: Arc::clone(&self.repo),
            released: false,
        };
        if self.repo.try_acquire_lease(&provisional)? {
            return Ok(guard(lock_file, provisional));
        }

        // Row already exists: inspect whether it belongs to a live detached browser or a zombie/reused PID
        match self.repo.get_lease(profile_id)? {
            None => {
                if self.repo.try_acquire_lease(&provisional)? {
                    return Ok(guard(lock_file, provisional));
                }
                Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", profile_id.to_string())
                    .with_param("pid", "0"))
            }
            Some(existing) => {
                if is_lease_alive(self.inspector.as_ref(), &existing)? {
                    return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                        .with_param("profile_id", profile_id.to_string())
                        .with_param("pid", existing.pid.to_string()));
                }

                tracing::warn!(
                    profile_id = %profile_id,
                    stale_pid = existing.pid,
                    stale_start_time = existing.process_start_time,
                    "reclaiming stale or reused-PID profile lease"
                );
                self.finish_detached(&existing, Some(&lock_file.0));
                self.repo.replace_lease(&provisional)?;

                Ok(guard(lock_file, provisional))
            }
        }
    }

    // Called only after confirming the previous process has exited and
    // acquiring the same exclusive lock used for a normal launch.
    fn finish_detached(&self, lease: &ProfileLease, lock: Option<&File>) {
        if lease.clear_on_exit == ClearOnExit::default() {
            return;
        }
        if let (Some(file), Ok(Some(profile))) = (lock, self.repo.get_profile(lease.profile_id)) {
            if let Err(err) = cfm_storage::exit_cleanup::clear_on_exit_locked(
                &self.paths,
                lease.profile_id,
                profile.engine_kind,
                lease.clear_on_exit,
                file,
            ) {
                tracing::warn!(profile_id = %lease.profile_id, error_code = err.code.as_str(), "detached browser cleanup incomplete");
            }
        }
    }

    /// Verifies that `profile_id` is strictly idle (neither OS `profile.lock` nor live SQLite
    /// `profile_leases` row held), returning `Err(AppError(error_code { profile_id }))` when active.
    /// Automatically reclaims stale dead/reused-PID rows when `profile.lock` is not locked.
    pub fn ensure_idle(&self, profile_id: Uuid, error_code: ErrorCode) -> AppResult<()> {
        validate_profile_ancestors_no_create(&self.paths, profile_id, false)?;
        let lock_path = self.paths.profile_lock_path(profile_id);
        let probe_lock = probe_lock_file_nonblocking(&lock_path, Some(profile_id), error_code)?;

        if let Some(existing) = self.repo.get_lease(profile_id)? {
            if is_lease_alive(self.inspector.as_ref(), &existing)? {
                return Err(
                    AppError::new(error_code).with_param("profile_id", profile_id.to_string())
                );
            }
            tracing::warn!(
                profile_id = %profile_id,
                stale_pid = existing.pid,
                "reclaiming stale lease during idle check"
            );
            self.finish_detached(&existing, probe_lock.as_ref().map(|guard| &guard.0));
            self.repo.release_lease(profile_id)?;
        }

        Ok(())
    }

    /// Probes and reclaims a stale (dead or reused-PID) SQLite lease for `profile_id` when
    /// no live process holds `profile.lock`. Returns `Ok(true)` if a stale lease was removed.
    pub fn recover_stale_lease(&self, profile_id: Uuid) -> AppResult<bool> {
        validate_profile_ancestors_no_create(&self.paths, profile_id, false)?;
        let lock_path = self.paths.profile_lock_path(profile_id);
        let probe = match probe_lock_file_nonblocking(
            &lock_path,
            Some(profile_id),
            ErrorCode::ProfileAlreadyRunning,
        ) {
            Ok(guard) => guard,
            Err(err) if err.code == ErrorCode::ProfileAlreadyRunning => return Ok(false),
            Err(err) => return Err(err),
        };

        let Some(existing) = self.repo.get_lease(profile_id)? else {
            return Ok(false);
        };

        if is_lease_alive(self.inspector.as_ref(), &existing)? {
            return Ok(false);
        }

        tracing::warn!(
            profile_id = %profile_id,
            stale_pid = existing.pid,
            "recovered stale profile lease"
        );
        self.finish_detached(&existing, probe.as_ref().map(|guard| &guard.0));
        self.repo.release_lease(profile_id)?;
        Ok(true)
    }

    /// Records or clears `cdp_port` on an active SQLite `profile_leases` row for `profile_id`.
    ///
    /// Rejects port `0` with `ValidationFailed` and returns `ProfileNotRunning` when no lease
    /// row exists for `profile_id`.
    pub fn update_cdp_port(
        &self,
        profile_id: Uuid,
        cdp_port: Option<u16>,
    ) -> AppResult<ProfileLease> {
        if cdp_port == Some(0) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_port")
                .with_param("reason", "port_zero"));
        }
        let Some(mut lease) = self.repo.get_lease(profile_id)? else {
            return Err(AppError::new(ErrorCode::ProfileNotRunning)
                .with_param("profile_id", profile_id.to_string()));
        };
        lease.cdp_port = cdp_port;
        lease.heartbeat_at = Utc::now().timestamp_millis();
        self.repo.replace_lease(&lease)?;
        Ok(lease)
    }

    fn prepare_and_validate_lock_path(&self, profile_id: Uuid) -> AppResult<std::path::PathBuf> {
        let profiles_dir = self.paths.profiles_dir();
        ensure_contained_non_symlink_dir(&self.paths, &profiles_dir, "profiles")?;

        let profile_dir = self.paths.profile_dir(profile_id);
        let expected_profile_rel = format!("profiles/{profile_id}");
        ensure_contained_non_symlink_dir(&self.paths, &profile_dir, &expected_profile_rel)?;

        let lock_path = self.paths.profile_lock_path(profile_id);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "path")
                        .with_param("reason", "outside_data_root"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "symlink_metadata")
                    .with_param("path", lock_path.to_string_lossy().into_owned()));
            }
        }

        Ok(lock_path)
    }

    fn verify_lock_file_containment(&self, profile_id: Uuid, lock_path: &Path) -> AppResult<()> {
        let meta = fs::symlink_metadata(lock_path).map_err(|_| {
            AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", lock_path.to_string_lossy().into_owned())
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "outside_data_root"));
        }
        let rel = self.paths.to_relative_path(lock_path)?;
        let expected = format!("profiles/{profile_id}/profile.lock");
        if rel != expected {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "outside_data_root"));
        }
        Ok(())
    }
}

/// Explicitly unlock a successful acquisition on all exit paths, including
/// errors while checking a detached lease. On Unix a concurrent fork can
/// retain the open file description until exec, so close alone is insufficient.
pub(crate) struct ProfileLock(File);

impl Drop for ProfileLock {
    fn drop(&mut self) {
        if let Err(err) = self.0.unlock() {
            tracing::warn!(kind = ?err.kind(), "failed to unlock profile lock");
        }
    }
}

/// RAII exclusive lease guard owning `<DATA_ROOT>/profiles/<uuid>/profile.lock` and the
/// SQLite `profile_leases` row.
///
/// Automatically releases the SQLite lease BEFORE dropping the OS file lock on `Drop`
/// (preventing any competitor from racing past `try_lock()` before the DB row disappears),
/// and NEVER unlinks `profile.lock` (preventing Unix `flock(2)` two-inode races).
pub struct LeaseGuard {
    paths: DataRootPaths,
    policy: ClearOnExit,
    profile_id: Uuid,
    lease: ProfileLease,
    lock_file: Option<ProfileLock>,
    repo: Arc<dyn StorageRepo>,
    released: bool,
}

impl LeaseGuard {
    pub fn profile_id(&self) -> Uuid {
        self.profile_id
    }

    pub fn lease(&self) -> &ProfileLease {
        &self.lease
    }

    /// Updates the SQLite lease row to reflect the spawned Camoufox child's real
    /// `(pid, process_start_time, bridge_port)` while retaining `profile.lock`.
    pub fn bind_child(
        &mut self,
        child_pid: u32,
        child_start_time: u64,
        bridge_port: Option<u16>,
    ) -> AppResult<()> {
        if bridge_port == Some(0) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "bridge_port")
                .with_param("reason", "port_zero"));
        }
        let now = Utc::now().timestamp_millis();
        self.lease.clear_on_exit = self.policy;
        self.lease.pid = child_pid;
        self.lease.process_start_time = child_start_time;
        self.lease.bridge_port = bridge_port;
        self.lease.heartbeat_at = now;
        self.repo.replace_lease(&self.lease)
    }

    /// Updates `cdp_port` on this active lease row in SQLite while retaining `profile.lock`.
    ///
    /// Rejects port `0` with `ValidationFailed`.
    pub fn set_cdp_port(&mut self, cdp_port: Option<u16>) -> AppResult<()> {
        if cdp_port == Some(0) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cdp_port")
                .with_param("reason", "port_zero"));
        }
        let now = Utc::now().timestamp_millis();
        self.lease.cdp_port = cdp_port;
        self.lease.heartbeat_at = now;
        self.repo.replace_lease(&self.lease)
    }

    /// Refreshes the SQLite `heartbeat_at` timestamp for this active lease.
    pub fn heartbeat(&mut self) -> AppResult<()> {
        let now = Utc::now().timestamp_millis();
        self.lease.heartbeat_at = now;
        self.repo.update_lease_heartbeat(self.profile_id, now)
    }

    /// Run only on confirmed browser exit. Plain release, preflight errors,
    /// cookie imports and detaching a running process must not delete data.
    pub(crate) fn finish_browser(self, engine: cfm_domain::models::EngineKind) -> AppResult<()> {
        let cleanup = cfm_storage::exit_cleanup::clear_on_exit_locked(
            &self.paths,
            self.profile_id,
            engine,
            self.lease.clear_on_exit,
            &self
                .lock_file
                .as_ref()
                .expect("active browser lease owns profile.lock")
                .0,
        );
        self.release()?;
        cleanup.map_err(|err| err.with_param("operation", "clear_on_exit"))
    }

    /// Explicitly releases the SQLite lease row FIRST, then drops the OS `profile.lock` handle
    /// without unlinking the file.
    pub fn release(mut self) -> AppResult<()> {
        self.released = true;
        let res = self.repo.release_lease(self.profile_id);
        let _ = self.lock_file.take();
        res
    }

    /// Drops the OS `profile.lock` handle while intentionally PRESERVING the SQLite
    /// `profile_leases` row pointing to the still-running detached browser process
    /// ("Keep browsers running on Manager exit").
    pub fn detach_for_running_browser(mut self) {
        self.released = true;
        let _ = self.lock_file.take();
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            if let Err(err) = self.repo.release_lease(self.profile_id) {
                tracing::warn!(
                    profile_id = %self.profile_id,
                    error_code = err.code.as_str(),
                    "failed to release profile lease on Drop"
                );
            }
            // Drop OS file lock strictly AFTER DB row release (never unlink profile.lock)
            let _ = self.lock_file.take();
        }
    }
}

/// Non-destructively probes a `profile.lock` file using `File::try_lock()`.
/// Returns `Ok(Some(ProfileLock))` (holding the temporary probe lock until dropped) if the file exists
/// and is unlocked, `Ok(None)` if absent, or `Err(error_code)` if currently locked.
pub(crate) fn probe_lock_file_nonblocking(
    lock_path: &Path,
    profile_id: Option<Uuid>,
    error_code: ErrorCode,
) -> AppResult<Option<ProfileLock>> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", lock_path.to_string_lossy().into_owned()));
        }
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|_| {
            AppError::new(ErrorCode::IoError)
                .with_param("operation", "open_profile_lock")
                .with_param("path", lock_path.to_string_lossy().into_owned())
        })?;

    match file.try_lock() {
        Ok(()) => Ok(Some(ProfileLock(file))),
        Err(TryLockError::WouldBlock) => {
            let pid_str = profile_id
                .map(|u| u.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            Err(AppError::new(error_code).with_param("profile_id", pid_str))
        }
        Err(TryLockError::Error(_)) => Err(AppError::new(ErrorCode::IoError)
            .with_param("operation", "try_lock_profile")
            .with_param("path", lock_path.to_string_lossy().into_owned())),
    }
}

fn is_lease_alive(inspector: &dyn ProcessInspector, lease: &ProfileLease) -> AppResult<bool> {
    process_is_live(inspector, lease.pid, lease.process_start_time)
}

/// Offline recovery must check detached browsers without initializing the manager.
pub fn recovery_process_is_live(pid: u32, expected_start: u64) -> AppResult<bool> {
    process_is_live(&SysinfoProcessInspector, pid, expected_start)
}

fn process_is_live(
    inspector: &dyn ProcessInspector,
    pid: u32,
    expected_start: u64,
) -> AppResult<bool> {
    match inspector.inspect_pid(pid)? {
        ProcessLiveness::Dead => Ok(false),
        ProcessLiveness::Alive { start_time } => {
            if expected_start > 0 && start_time > 0 && start_time != expected_start {
                Ok(false)
            } else {
                Ok(true)
            }
        }
    }
}

fn ensure_contained_non_symlink_dir(
    paths: &DataRootPaths,
    dir: &Path,
    expected_rel: &str,
) -> AppResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "create_dir_all")
                    .with_param("path", dir.to_string_lossy().into_owned())
            })?;
        }
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", dir.to_string_lossy().into_owned()));
        }
    }

    let rel = paths.to_relative_path(dir)?;
    if rel != expected_rel {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root"));
    }
    Ok(())
}

/// Validates existing profile ancestor directories (`profiles/`, `profiles/<profile_id>/`, and
/// optionally `profiles/<profile_id>/browser_data`) are non-symlink directories whose canonical
/// relative path matches the exact expected location under `<DATA_ROOT>`, WITHOUT creating any
/// missing directories.
pub(crate) fn validate_profile_ancestors_no_create(
    paths: &DataRootPaths,
    profile_id: Uuid,
    check_browser_data: bool,
) -> AppResult<()> {
    let outside_err = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root")
    };

    let profiles_dir = paths.profiles_dir();
    match fs::symlink_metadata(&profiles_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(outside_err());
            }
            if paths.to_relative_path(&profiles_dir)? != "profiles" {
                return Err(outside_err());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", profiles_dir.to_string_lossy().into_owned()));
        }
    }

    let profile_dir = paths.profile_dir(profile_id);
    let expected_profile_rel = format!("profiles/{profile_id}");
    match fs::symlink_metadata(&profile_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(outside_err());
            }
            if paths.to_relative_path(&profile_dir)? != expected_profile_rel {
                return Err(outside_err());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "symlink_metadata")
                .with_param("path", profile_dir.to_string_lossy().into_owned()));
        }
    }

    if check_browser_data {
        let browser_data_dir = paths.profile_browser_data_dir(profile_id);
        let expected_browser_rel = format!("profiles/{profile_id}/browser_data");
        match fs::symlink_metadata(&browser_data_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_err());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "symlink_metadata")
                    .with_param("path", browser_data_dir.to_string_lossy().into_owned()));
            }
        }
        if paths.to_relative_path(&browser_data_dir)? != expected_browser_rel {
            return Err(outside_err());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Barrier, Mutex};
    use std::thread;

    use cfm_domain::models::{EngineKind, NetworkPolicy, Profile, ProfileFingerprint, TargetOs};
    use cfm_fingerprint::PresetCatalog;
    use cfm_storage::db::Database;
    use cfm_storage::repo::SqliteStorageRepo;

    use super::*;

    struct MockInspector {
        table: Mutex<HashMap<u32, ProcessLiveness>>,
        current: (u32, u64),
    }

    impl MockInspector {
        fn new(current: (u32, u64)) -> Self {
            Self {
                table: Mutex::new(HashMap::new()),
                current,
            }
        }

        fn set(&self, pid: u32, state: ProcessLiveness) {
            self.table.lock().expect("lock").insert(pid, state);
        }
    }

    impl ProcessInspector for MockInspector {
        fn inspect_pid(&self, pid: u32) -> AppResult<ProcessLiveness> {
            Ok(self
                .table
                .lock()
                .expect("lock")
                .get(&pid)
                .copied()
                .unwrap_or(ProcessLiveness::Dead))
        }

        fn current_process_identity(&self) -> (u32, u64) {
            self.current
        }
    }

    fn seed_profile(repo: &SqliteStorageRepo, deleted_at: Option<i64>) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let hw = PresetCatalog::global().default_for_os(TargetOs::Linux);
        let profile = Profile {
            id,
            name: format!("P-{id}"),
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
            profile_id: id,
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
        if let Some(ts) = deleted_at {
            repo.soft_delete_profile(id, ts).expect("soft delete");
        }
        id
    }

    #[test]
    fn acquire_rejects_missing_and_trashed_profiles_before_creating_dirs() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let mgr = LeaseManager::new(paths.clone(), repo.clone());

        let missing_id = Uuid::new_v4();
        let err = mgr.acquire(missing_id).err().expect("missing must fail");
        assert_eq!(err.code, ErrorCode::ProfileNotFound);
        assert!(!paths.profile_dir(missing_id).exists());

        let trashed_id = seed_profile(&repo, Some(Utc::now().timestamp_millis()));
        let err = mgr.acquire(trashed_id).err().expect("trashed must fail");
        assert_eq!(err.code, ErrorCode::ProfileInTrash);
        assert!(!paths.profile_dir(trashed_id).exists());
    }

    #[test]
    fn eight_thread_concurrent_race_yields_exact_one_winner_and_seven_already_running() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let profile_id = seed_profile(&repo, None);
        let mgr = Arc::new(LeaseManager::new(paths, repo));

        let barrier = Arc::new(Barrier::new(8));
        let winner_guard: Arc<Mutex<Option<LeaseGuard>>> = Arc::new(Mutex::new(None));
        let mut handles = Vec::new();

        for _ in 0..8 {
            let b = Arc::clone(&barrier);
            let m = Arc::clone(&mgr);
            let wg = Arc::clone(&winner_guard);
            handles.push(thread::spawn(move || {
                b.wait();
                match m.acquire(profile_id) {
                    Ok(guard) => {
                        *wg.lock().expect("wg") = Some(guard);
                        Ok(())
                    }
                    Err(e) => Err(e.code),
                }
            }));
        }

        let mut winners = 0usize;
        let mut already_running = 0usize;
        for h in handles {
            match h.join().expect("thread join") {
                Ok(()) => winners += 1,
                Err(ErrorCode::ProfileAlreadyRunning) => already_running += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(winners, 1);
        assert_eq!(already_running, 7);

        // Release and verify immediate re-acquisition succeeds & profile.lock is NEVER unlinked
        let mut g_win = winner_guard
            .lock()
            .expect("wg")
            .take()
            .expect("winner guard");
        g_win.heartbeat().expect("heartbeat");
        let lock_path = mgr.paths().profile_lock_path(profile_id);
        g_win.release().expect("release");
        assert!(lock_path.exists(), "profile.lock must never be unlinked");
        let g2 = mgr.acquire(profile_id).expect("reacquire");
        g2.release().expect("release 2");
    }

    #[cfg(unix)]
    #[test]
    fn dropped_probe_unlocks_even_when_a_child_inherited_the_handle() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("profile.lock");
        File::create(&path).unwrap();
        let probe = || probe_lock_file_nonblocking(&path, None, ErrorCode::ProfileAlreadyRunning);
        let held = probe().unwrap().unwrap();
        // dup and fork share the same open file description. Keep this copy open
        // until after the next acquire, as can happen between fork and exec.
        let inherited = held.0.try_clone().unwrap();
        assert!(matches!(probe(), Err(err) if err.code == ErrorCode::ProfileAlreadyRunning));
        drop(held);
        let next = probe()
            .expect("released probe must not block re-acquisition")
            .unwrap();
        drop(inherited);
        assert!(matches!(probe(), Err(err) if err.code == ErrorCode::ProfileAlreadyRunning));
        drop(next);
    }

    #[test]
    fn zombie_dead_reused_pid_and_live_detached_lease_recovery() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let profile_id = seed_profile(&repo, None);

        let inspector = Arc::new(MockInspector::new((1000, 50_000)));
        let mgr = LeaseManager::with_inspector(paths, repo.clone(), inspector.clone());

        let mut profile = repo.get_profile(profile_id).unwrap().unwrap();
        profile.clear_on_exit.cache = true;
        repo.update_profile(&profile).unwrap();
        let cache = mgr
            .paths()
            .profile_browser_data_dir(profile_id)
            .join("cache2");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("item"), "cached").unwrap();
        // A non-browser lease (e.g. offline cookie import) never arms cleanup.
        let offline = mgr.acquire(profile_id).unwrap();
        assert_eq!(offline.lease().clear_on_exit, ClearOnExit::default());
        offline.release().unwrap();
        assert!(cache.exists());

        // Acquire, bind child (pid 4242, start_time 12345), detach
        let mut guard = mgr.acquire(profile_id).expect("acquire");
        guard
            .bind_child(4242, 12345, Some(18080))
            .expect("bind child");
        guard.detach_for_running_browser();

        // Case 1: Child is still alive with exact start_time -> ProfileAlreadyRunning
        inspector.set(4242, ProcessLiveness::Alive { start_time: 12345 });
        assert_eq!(mgr.live_browser_pid(profile_id).unwrap(), Some(4242));
        let err = mgr
            .acquire(profile_id)
            .err()
            .expect("live detached must block");
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params.get("pid").map(String::as_str), Some("4242"));

        // Ensure idle also rejects
        let idle_err = mgr
            .ensure_idle(profile_id, ErrorCode::ProfileMustBeIdleForCookies)
            .expect_err("live detached not idle");
        assert_eq!(idle_err.code, ErrorCode::ProfileMustBeIdleForCookies);

        assert!(cache.exists());
        // Case 2: PID reused by a DIFFERENT process (different start_time) -> auto-reclaim!
        inspector.set(4242, ProcessLiveness::Alive { start_time: 99999 });
        assert_eq!(mgr.live_browser_pid(profile_id).unwrap(), None);
        assert!(repo.get_lease(profile_id).unwrap().is_some());
        let reclaimed = mgr
            .acquire(profile_id)
            .expect("reused PID must auto-reclaim");
        assert!(!cache.exists());
        reclaimed.release().expect("release");

        // Case 3: Dead PID -> auto-reclaim!
        let mut g2 = mgr.acquire(profile_id).expect("acquire 2");
        g2.bind_child(7777, 11111, None).expect("bind 2");
        g2.detach_for_running_browser();
        inspector.set(7777, ProcessLiveness::Dead);
        assert!(mgr.recover_stale_lease(profile_id).expect("recover"));
        assert!(repo.get_lease(profile_id).expect("get lease").is_none());
    }

    #[test]
    fn real_sysinfo_inspector_detects_current_process_and_exited_child() {
        let inspector = SysinfoProcessInspector;
        let (pid, start_time) = inspector.current_process_identity();
        assert_eq!(pid, std::process::id());
        assert!(start_time > 0);
        assert_eq!(
            inspector.inspect_pid(pid).expect("inspect self"),
            ProcessLiveness::Alive { start_time }
        );
        assert_eq!(
            inspector.inspect_pid(0).expect("inspect 0"),
            ProcessLiveness::Dead
        );

        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .spawn()
                .expect("spawn short child");
            let child_pid = child.id();
            let _ = child.wait().expect("wait child");
            assert_eq!(
                inspector
                    .inspect_pid(child_pid)
                    .expect("inspect dead child"),
                ProcessLiveness::Dead
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_profile_lock_is_rejected_with_outside_data_root() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let profile_id = seed_profile(&repo, None);
        let mgr = LeaseManager::new(paths.clone(), repo);

        let outside = tmp.path().join("outside_lock_target");
        fs::write(&outside, "untouched").expect("write target");
        let profile_dir = paths.profile_dir(profile_id);
        fs::create_dir_all(&profile_dir).expect("mkdir profile");
        symlink(&outside, paths.profile_lock_path(profile_id)).expect("symlink");

        let err = mgr
            .acquire(profile_id)
            .err()
            .expect("symlink lock must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_idle_rejects_symlinked_profile_dir_escaping_root_or_aliasing_another_profile() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tmp");
        let data_root = tmp.path().join("data_root");
        let outside = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let mgr = LeaseManager::new(paths.clone(), repo.clone());

        // Fresh profile with missing dir passes ensure_idle WITHOUT creating dir
        let fresh_id = seed_profile(&repo, None);
        mgr.ensure_idle(fresh_id, ErrorCode::ProfileMustBeIdleForCookies)
            .expect("fresh profile is idle");
        assert!(!paths.profile_dir(fresh_id).exists());

        // Case 1: profiles/<id> symlinked outside <DATA_ROOT>
        let escape_id = seed_profile(&repo, None);
        symlink(&outside, paths.profile_dir(escape_id)).expect("symlink outside");
        let err = mgr
            .ensure_idle(escape_id, ErrorCode::ProfileMustBeIdleForCookies)
            .expect_err("symlinked profile dir escaping root must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Case 2: profiles/<id> symlinked to another profile profiles/<other_id>
        let victim_id = seed_profile(&repo, None);
        fs::create_dir_all(paths.profile_dir(victim_id)).expect("mkdir victim");
        let alias_id = seed_profile(&repo, None);
        symlink(paths.profile_dir(victim_id), paths.profile_dir(alias_id)).expect("symlink alias");
        let err2 = mgr
            .ensure_idle(alias_id, ErrorCode::ProfileMustBeIdleForCookies)
            .expect_err("cross-profile symlink must fail");
        assert_eq!(err2.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err2.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
    }

    #[test]
    fn cdp_port_helpers_record_clear_and_validate_active_lease() {
        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let profile_id = seed_profile(&repo, None);
        let mgr = LeaseManager::new(paths, repo.clone());

        // No active lease -> ProfileNotRunning
        let missing_err = mgr
            .update_cdp_port(profile_id, Some(9222))
            .expect_err("missing lease must fail");
        assert_eq!(missing_err.code, ErrorCode::ProfileNotRunning);

        // Port 0 rejected before DB touch
        let zero_err = mgr
            .update_cdp_port(profile_id, Some(0))
            .expect_err("port 0 must fail");
        assert_eq!(zero_err.code, ErrorCode::ValidationFailed);

        let mut guard = mgr.acquire(profile_id).expect("acquire");
        assert_eq!(guard.lease().cdp_port, None);
        assert_eq!(
            guard
                .set_cdp_port(Some(0))
                .expect_err("guard port 0 must fail")
                .code,
            ErrorCode::ValidationFailed
        );

        guard.set_cdp_port(Some(41234)).expect("set cdp port");
        assert_eq!(guard.lease().cdp_port, Some(41234));
        assert_eq!(
            repo.get_lease(profile_id).expect("get").unwrap().cdp_port,
            Some(41234)
        );

        let updated = mgr
            .update_cdp_port(profile_id, Some(45678))
            .expect("update cdp port via manager");
        assert_eq!(updated.cdp_port, Some(45678));
        assert_eq!(
            repo.get_lease(profile_id).expect("get").unwrap().cdp_port,
            Some(45678)
        );

        let cleared = mgr
            .update_cdp_port(profile_id, None)
            .expect("clear cdp port");
        assert_eq!(cleared.cdp_port, None);
        assert_eq!(
            repo.get_lease(profile_id).expect("get").unwrap().cdp_port,
            None
        );

        guard.release().expect("release");
    }
}
