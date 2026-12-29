//! Central [`AppContext`] wiring all domain, crypto, storage, kernel, proxy, fingerprint,
//! and engine components with unified lifecycle management, [`EventBus`], redacted logging,
//! idle auto-lock monitoring, and clean shutdown.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, TryLockError, Weak};
use std::time::Duration;

use cfm_crypto::VaultManager;
use cfm_domain::events::{AppEvent, VaultStatusChangeReason, VaultStatusChanged};
use cfm_domain::models::{
    EngineKind, HumanTakeoverRequest, HumanTakeoverStatus, NewSecurityAuditLog,
    ProfileRuntimeStatus, RuntimeMode,
};
use cfm_domain::traits::{BrowserEngine, CapabilityGate, CommunityCapabilityGate, StorageRepo};
use cfm_domain::{AppResult, BrandConfig};
use cfm_engine::{CamoufoxEngine, ChromiumEngine, LeaseManager, ProcessSupervisor};
use cfm_kernel::{KernelDownloader, KernelManager, ReleaseClient};
use cfm_proxy::{GeoIpResolver, ProxyCheckConfig, ProxyHealthChecker};
use cfm_storage::{
    BackupManager, CfmpArchiveIo, DataRootPaths, DataRootResolver, Database, ExtensionStore,
    SqliteStorageRepo, TrashManager,
};
use chrono::Utc;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::event_bus::{EventBus, EventSink};
use crate::logging::{init_redacted_file_logger, LoggingGuard};
use crate::services::{
    AgentService, ExtensionService, KernelService, ProfileService, ProxyService, SettingsService,
    TrashService, VaultService,
};

const IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const STARTUP_BACKUP_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_PENDING_HUMAN_TAKEOVERS: usize = 100;
const AUDIT_LOG_QUEUE_CAPACITY: usize = 512;

#[cfg(windows)]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(8);
#[cfg(not(windows))]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Configuration options for initializing [`AppContext`].
#[derive(Debug, Clone)]
pub struct AppInitOptions {
    pub cli_data_dir: Option<PathBuf>,
    pub exe_dir_override: Option<PathBuf>,
    pub enable_file_logging: bool,
    pub log_to_stderr: bool,
}

impl Default for AppInitOptions {
    fn default() -> Self {
        Self {
            cli_data_dir: None,
            exe_dir_override: None,
            enable_file_logging: true,
            log_to_stderr: false,
        }
    }
}

struct RuntimeStatusMirrorSink {
    statuses: Arc<RwLock<HashMap<Uuid, ProfileRuntimeStatus>>>,
    agent_launched: Arc<RwLock<HashMap<Uuid, Option<Uuid>>>>,
}

impl EventSink for RuntimeStatusMirrorSink {
    fn on_event(&self, event: &AppEvent) {
        if let AppEvent::ProfileStatusChanged(payload) = event {
            if let Ok(mut map) = self.statuses.write() {
                if payload.status == ProfileRuntimeStatus::Idle {
                    map.remove(&payload.profile_id);
                } else {
                    map.insert(payload.profile_id, payload.status);
                }
            }
            if matches!(
                payload.status,
                ProfileRuntimeStatus::Idle | ProfileRuntimeStatus::Crashed
            ) {
                if let Ok(mut map) = self.agent_launched.write() {
                    map.remove(&payload.profile_id);
                }
            }
        }
    }
}

/// Shared application container powering both `cfm-cli` and `apps/desktop/src-tauri`.
pub struct AppContext {
    brand: BrandConfig,
    runtime_mode: RuntimeMode,
    paths: DataRootPaths,
    db: Arc<Database>,
    repo: Arc<SqliteStorageRepo>,
    vault: Arc<VaultManager>,
    capability_gate: Arc<dyn CapabilityGate>,
    events: Arc<EventBus>,
    runtime_statuses: Arc<RwLock<HashMap<Uuid, ProfileRuntimeStatus>>>,
    agent_launched_profiles: Arc<RwLock<HashMap<Uuid, Option<Uuid>>>>,
    human_takeovers: Arc<RwLock<HashMap<Uuid, HumanTakeoverRequest>>>,
    audit_log_tx: Mutex<Option<tokio::sync::mpsc::Sender<NewSecurityAuditLog>>>,
    local_api_bound_port: AtomicU16,
    geoip: Arc<GeoIpResolver>,
    proxy_checker: Arc<ProxyHealthChecker>,
    kernel_manager: Arc<KernelManager>,
    kernel_downloader: Arc<KernelDownloader>,
    release_client: Arc<ReleaseClient>,
    lease_manager: Arc<LeaseManager>,
    supervisor: Arc<ProcessSupervisor>,
    engine: Arc<CamoufoxEngine>,
    chromium_engine: Arc<ChromiumEngine>,
    trash_manager: Arc<TrashManager>,
    backup_manager: Arc<BackupManager>,
    extension_store: Arc<ExtensionStore>,
    archive_io: Arc<CfmpArchiveIo>,
    active_downloads: Arc<AsyncMutex<HashMap<String, CancellationToken>>>,
    idle_monitor_cancel: CancellationToken,
    idle_monitor_started: AtomicBool,
    vault_mutation_lock: Mutex<()>,
    _logging_guard: Option<LoggingGuard>,
}

impl AppContext {
    /// Opens a production [`AppContext`] resolving `<DATA_ROOT>` via [`DataRootResolver`]
    /// and initializing SQLite WAL, [`VaultManager`], redacted daily logging, and all engines.
    pub fn open(opts: AppInitOptions) -> AppResult<Arc<Self>> {
        Self::open_with_vault(opts, |paths, mode, brand| {
            VaultManager::open(paths.root(), mode, &brand.app_id)
        })
    }

    /// Opens an [`AppContext`] with an injectable [`VaultManager`] builder (used by tests to
    /// inject `InMemoryDekStorage` and fast Argon2id parameters without touching host keyrings).
    pub fn open_with_vault<F>(opts: AppInitOptions, vault_factory: F) -> AppResult<Arc<Self>>
    where
        F: FnOnce(&DataRootPaths, RuntimeMode, &BrandConfig) -> AppResult<VaultManager>,
    {
        let brand = BrandConfig::embedded().clone();
        let resolved = DataRootResolver::resolve_default(
            opts.cli_data_dir,
            opts.exe_dir_override,
            &brand.data_dir_name,
        )?;
        let paths = DataRootPaths::new(resolved.root);
        paths.ensure_layout()?;

        let logging_guard = if opts.enable_file_logging {
            let guard = init_redacted_file_logger(&paths.logs_dir(), opts.log_to_stderr);
            tracing::info!(
                target: "cfm_app::state",
                runtime_mode = ?resolved.mode,
                "app_context_initialized"
            );
            Some(guard)
        } else {
            None
        };

        let db = Arc::new(Database::open(&paths.db_path())?);
        let repo = Arc::new(SqliteStorageRepo::new(Arc::clone(&db), paths.clone()));
        let repo_dyn: Arc<dyn StorageRepo> = repo.clone();
        let vault = Arc::new(vault_factory(&paths, resolved.mode, &brand)?);

        let events = Arc::new(EventBus::new());
        let runtime_statuses = Arc::new(RwLock::new(HashMap::new()));
        let agent_launched_profiles = Arc::new(RwLock::new(HashMap::new()));
        let human_takeovers = Arc::new(RwLock::new(HashMap::new()));
        events.add_sink(Arc::new(RuntimeStatusMirrorSink {
            statuses: Arc::clone(&runtime_statuses),
            agent_launched: Arc::clone(&agent_launched_profiles),
        }));

        let geoip = Arc::new(GeoIpResolver::new(paths.clone()));
        let proxy_checker = Arc::new(ProxyHealthChecker::new(
            Arc::clone(&repo_dyn),
            Arc::clone(&vault),
            Arc::clone(&geoip),
            ProxyCheckConfig::default(),
        ));
        let kernel_manager = Arc::new(KernelManager::new(paths.clone(), Arc::clone(&repo_dyn)));
        let kernel_downloader =
            Arc::new(KernelDownloader::new(paths.clone(), Arc::clone(&repo_dyn)));
        let release_client = Arc::new(ReleaseClient::for_brand(&brand));
        let paths_arc = Arc::new(paths.clone());
        let lease_manager = Arc::new(LeaseManager::new(paths.clone(), Arc::clone(&repo_dyn)));
        let supervisor = Arc::new(ProcessSupervisor::new(Arc::clone(
            lease_manager.inspector(),
        )));
        let engine = Arc::new(CamoufoxEngine::with_shared_runtime(
            paths.clone(),
            Arc::clone(&repo_dyn),
            Arc::clone(&lease_manager),
            Arc::clone(&supervisor),
        ));
        let chromium_engine = Arc::new(ChromiumEngine::new(
            paths_arc,
            Arc::clone(&repo_dyn),
            Arc::clone(&lease_manager),
            Arc::clone(&supervisor),
        ));
        let trash_manager = Arc::new(TrashManager::new(paths.clone(), (*repo).clone()));
        let backup_manager = Arc::new(BackupManager::new(paths.clone(), Arc::clone(&db)));
        let extension_store = Arc::new(ExtensionStore::new(paths.clone(), Arc::clone(&repo_dyn)));
        let archive_io = Arc::new(CfmpArchiveIo::new(
            paths.clone(),
            Arc::clone(&repo_dyn),
            Arc::clone(&vault),
        ));
        let capability_gate: Arc<dyn CapabilityGate> = Arc::new(CommunityCapabilityGate);
        let idle_monitor_cancel = CancellationToken::new();

        let ctx = Arc::new(Self {
            brand,
            runtime_mode: resolved.mode,
            paths,
            db,
            repo,
            vault,
            capability_gate,
            events,
            runtime_statuses,
            agent_launched_profiles,
            human_takeovers,
            audit_log_tx: Mutex::new(None),
            local_api_bound_port: AtomicU16::new(0),
            geoip,
            proxy_checker,
            kernel_manager,
            kernel_downloader,
            release_client,
            lease_manager,
            supervisor,
            engine,
            chromium_engine,
            trash_manager,
            backup_manager,
            extension_store,
            archive_io,
            active_downloads: Arc::new(AsyncMutex::new(HashMap::new())),
            idle_monitor_cancel,
            idle_monitor_started: AtomicBool::new(false),
            vault_mutation_lock: Mutex::new(()),
            _logging_guard: logging_guard,
        });

        ctx.ensure_idle_monitor_started();

        Ok(ctx)
    }

    /// Idempotently arms the background 5-second Vault idle auto-lock monitor task.
    ///
    /// No-ops safely if called synchronously outside a Tokio runtime (so Tauri desktop
    /// `setup()` can subsequently invoke it once its async runtime is entered).
    pub fn ensure_idle_monitor_started(self: &Arc<Self>) {
        if self.idle_monitor_cancel.is_cancelled() || tokio::runtime::Handle::try_current().is_err()
        {
            return;
        }
        if self
            .idle_monitor_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let weak: Weak<Self> = Arc::downgrade(self);
        let cancel = self.idle_monitor_cancel.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(IDLE_CHECK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // consume initial immediate tick
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let Some(strong) = weak.upgrade() else {
                            break;
                        };
                        let _ = strong.check_vault_idle_timeout();
                    }
                }
            }
        });
    }

    /// Returns `true` if the background Vault idle auto-lock monitor has been armed.
    pub fn is_idle_monitor_started(&self) -> bool {
        self.idle_monitor_started.load(Ordering::SeqCst)
    }

    /// Explicit desktop startup maintenance (invoked ONLY by Tauri `setup()`, NEVER inside
    /// `AppContext::open()`, keeping `cfm-cli` commands strictly deterministic):
    /// 1. Purges expired Trash profiles older than `trash_retention_days`.
    /// 2. Creates a rolling online DB backup if no backup exists within the last 24 hours.
    pub async fn run_startup_maintenance(self: &Arc<Self>) {
        self.recover_stale_leases();

        if let Err(err) = self.trash_service().cleanup_expired_trash() {
            tracing::warn!(
                target: "cfm_app::state",
                error_code = err.code.as_str(),
                "startup expired trash cleanup failed"
            );
        }

        let now_ms = Utc::now().timestamp_millis();
        let needs_backup = match self.backup_manager.list_backups() {
            Ok(list) => list.first().is_none_or(|latest| {
                now_ms.saturating_sub(latest.created_at) >= STARTUP_BACKUP_MAX_AGE_MS
            }),
            Err(_) => false,
        };

        if needs_backup {
            let bm = Arc::clone(&self.backup_manager);
            let res = tokio::task::spawn_blocking(move || bm.create_backup_now()).await;
            if let Ok(Err(err)) = res {
                tracing::warn!(
                    target: "cfm_app::state",
                    error_code = err.code.as_str(),
                    "startup rolling backup failed"
                );
            }
        }
    }

    /// Serializes explicit Vault security mutations (`unlock`, `lock`, `enable_master_password`,
    /// `change_master_password`, `disable_master_password`, `set_idle_lock_minutes`) against
    /// concurrent idle-timeout checks and event emission.
    pub(crate) fn lock_vault_mutation(&self) -> MutexGuard<'_, ()> {
        match self.vault_mutation_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Evaluates Vault idle timeout and emits `onigiri://vault-status-changed` (`idle_timeout`)
    /// while the caller already holds [`Self::vault_mutation_lock`].
    pub(crate) fn check_vault_idle_timeout_locked(&self) -> bool {
        let now_ms = Utc::now().timestamp_millis();
        let transitioned = self.vault.check_idle_timeout(now_ms);
        if transitioned {
            let status = self.vault.status();
            self.events
                .emit(AppEvent::VaultStatusChanged(VaultStatusChanged {
                    mode: status.mode,
                    unlocked: status.unlocked,
                    portable_unprotected: status.portable_unprotected,
                    reason: VaultStatusChangeReason::IdleTimeout,
                }));
        }
        transitioned
    }

    /// Evaluates Vault idle timeout and emits `onigiri://vault-status-changed` (`idle_timeout`)
    /// if the Vault transitioned from unlocked to locked.
    ///
    /// Passive polling endpoints MUST call this method and NEVER [`Self::touch_vault_activity`].
    ///
    /// Uses non-blocking `try_lock` so an in-flight explicit Vault security mutation (such as
    /// multi-second Argon2id KDF or idle-policy tightening) is never raced by the background
    /// idle monitor or a passive status poll, and Tokio worker threads are never blocked.
    pub fn check_vault_idle_timeout(&self) -> bool {
        match self.vault_mutation_lock.try_lock() {
            Ok(_guard) => self.check_vault_idle_timeout_locked(),
            Err(TryLockError::Poisoned(poisoned)) => {
                let _guard = poisoned.into_inner();
                self.check_vault_idle_timeout_locked()
            }
            Err(TryLockError::WouldBlock) => false,
        }
    }

    /// Checks idle timeout first, then refreshes Vault activity timestamp ONLY if still unlocked.
    ///
    /// Acquires `vault_mutation_lock` non-blockingly via `try_lock` and returns early on
    /// `WouldBlock` without refreshing `last_activity_ms`, preventing concurrent callers from
    /// rescuing an already-expired vault while an explicit Vault security mutation is in flight.
    pub fn touch_vault_activity(&self) {
        let _guard = match self.vault_mutation_lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        if !self.check_vault_idle_timeout_locked() && self.vault.is_unlocked() {
            self.vault.touch_activity(Utc::now().timestamp_millis());
        }
    }

    /// Process-local status only. Keep ownership checks, CDP and shutdown scoped to this
    /// supervisor; use [`Self::visible_runtime_statuses`] for UI/list/bootstrap snapshots.
    /// A detached browser never becomes locally managed by appearing in a snapshot.
    pub fn runtime_status_of(&self, profile_id: Uuid) -> ProfileRuntimeStatus {
        self.runtime_statuses
            .read()
            .ok()
            .and_then(|map| map.get(&profile_id).copied())
            .unwrap_or(ProfileRuntimeStatus::Idle)
    }

    /// Merge non-owned live leases into a read-only snapshot, not into the event mirror.
    /// Probe only actual leases (one bulk query, never one query per idle profile). Re-read
    /// on each refresh: an external process has no local supervisor to emit its exit.
    pub(crate) fn visible_runtime_statuses(
        &self,
    ) -> AppResult<HashMap<Uuid, ProfileRuntimeStatus>> {
        let mut statuses = self
            .runtime_statuses
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for lease in self.repo.list_leases()? {
            if matches!(
                statuses.get(&lease.profile_id),
                None | Some(ProfileRuntimeStatus::Crashed)
            ) && self.lease_manager.has_live_browser(&lease)?
            {
                statuses.insert(lease.profile_id, ProfileRuntimeStatus::ExternalRunning);
            }
        }
        Ok(statuses)
    }

    /// Synchronous, non-blocking snapshot of currently active profile display names for the
    /// Tauri `WindowEvent::CloseRequested` guard (never blocks the UI main thread).
    pub fn running_profiles_for_close_guard(&self) -> Vec<String> {
        let active_ids: Vec<Uuid> = match self.runtime_statuses.read() {
            Ok(map) => map
                .iter()
                .filter(|(_, status)| {
                    matches!(
                        status,
                        ProfileRuntimeStatus::CheckingProxy
                            | ProfileRuntimeStatus::Starting
                            | ProfileRuntimeStatus::Running
                            | ProfileRuntimeStatus::Stopping
                    )
                })
                .map(|(id, _)| *id)
                .collect(),
            Err(_) => Vec::new(),
        };

        let mut names: Vec<String> = active_ids
            .into_iter()
            .map(|id| {
                self.repo
                    .get_profile(id)
                    .ok()
                    .flatten()
                    .map(|p| p.name)
                    .unwrap_or_else(|| id.to_string())
            })
            .collect();
        names.sort();
        names
    }

    /// Cancels the background idle monitor and all active kernel download tokens without
    /// terminating or detaching running browser instances.
    pub async fn cancel_active_downloads(&self) {
        self.idle_monitor_cancel.cancel();

        let mut downloads = self.active_downloads.lock().await;
        for (_, token) in downloads.drain() {
            token.cancel();
        }
    }

    /// Recovers stale (dead or reused-PID) SQLite profile leases across BOTH engines via
    /// the shared [`LeaseManager`], returning the count of reclaimed lease rows.
    pub fn recover_stale_leases(&self) -> u32 {
        let mut recovered = 0u32;
        if let Ok(leases) = self.repo.list_leases() {
            for lease in leases {
                if self
                    .lease_manager
                    .recover_stale_lease(lease.profile_id)
                    .unwrap_or(false)
                {
                    recovered = recovered.saturating_add(1);
                }
            }
        }
        recovered
    }

    /// Lists all currently running profile IDs supervised across BOTH engines via the shared
    /// [`ProcessSupervisor`].
    pub async fn running_profile_ids(&self) -> Vec<Uuid> {
        self.supervisor.running_profile_ids().await
    }

    /// Stops all currently running profiles across BOTH engines via the shared
    /// [`ProcessSupervisor`] and awaits complete teardown.
    pub async fn stop_all(&self) -> AppResult<()> {
        self.supervisor.stop_all(DEFAULT_STOP_GRACE_PERIOD).await
    }

    /// Detaches all currently running profiles across BOTH engines via the shared
    /// [`ProcessSupervisor`] without terminating them.
    pub async fn detach_all(&self) -> AppResult<()> {
        self.supervisor.detach_all().await
    }

    /// Toggles Windows Job Object `KILL_ON_JOB_CLOSE` across all active profiles for BOTH
    /// engines via the shared [`ProcessSupervisor`] (no-op on Unix).
    pub async fn set_kill_on_close_all(&self, enabled: bool) -> AppResult<()> {
        self.supervisor.set_kill_on_close_all(enabled).await
    }

    /// Cancels background monitors/downloads and detaches running browsers cleanly without
    /// killing them (used when the user chooses to keep browsers running on desktop exit).
    pub async fn detach_and_cancel_background(&self) -> AppResult<()> {
        self.cancel_active_downloads().await;
        self.detach_all().await
    }

    /// Cleanly cancels background monitors/downloads and terminates all running browsers,
    /// loopback proxy bridges, and leases across BOTH engines.
    pub async fn shutdown(&self) -> AppResult<()> {
        self.cancel_active_downloads().await;
        self.stop_all().await
    }

    // --- Accessors ---

    pub fn brand(&self) -> &BrandConfig {
        &self.brand
    }

    pub fn runtime_mode(&self) -> RuntimeMode {
        self.runtime_mode
    }

    pub fn paths(&self) -> &DataRootPaths {
        &self.paths
    }

    pub fn db(&self) -> &Arc<Database> {
        &self.db
    }

    pub fn repo(&self) -> &Arc<SqliteStorageRepo> {
        &self.repo
    }

    pub fn repo_dyn(&self) -> Arc<dyn StorageRepo> {
        self.repo.clone()
    }

    pub fn vault(&self) -> &Arc<VaultManager> {
        &self.vault
    }

    pub fn capability_gate(&self) -> &Arc<dyn CapabilityGate> {
        &self.capability_gate
    }

    pub fn events(&self) -> &Arc<EventBus> {
        &self.events
    }

    pub fn geoip(&self) -> &Arc<GeoIpResolver> {
        &self.geoip
    }

    pub fn proxy_checker(&self) -> &Arc<ProxyHealthChecker> {
        &self.proxy_checker
    }

    pub fn kernel_manager(&self) -> &Arc<KernelManager> {
        &self.kernel_manager
    }

    pub fn kernel_downloader(&self) -> &Arc<KernelDownloader> {
        &self.kernel_downloader
    }

    pub fn release_client(&self) -> &Arc<ReleaseClient> {
        &self.release_client
    }

    pub fn engine(&self) -> &Arc<CamoufoxEngine> {
        &self.engine
    }

    pub fn chromium_engine(&self) -> &Arc<ChromiumEngine> {
        &self.chromium_engine
    }

    pub fn lease_manager(&self) -> &Arc<LeaseManager> {
        &self.lease_manager
    }

    pub fn supervisor(&self) -> &Arc<ProcessSupervisor> {
        &self.supervisor
    }

    pub fn engine_for(&self, kind: EngineKind) -> Arc<dyn BrowserEngine> {
        match kind {
            EngineKind::Camoufox => self.engine.clone(),
            EngineKind::Chromium => self.chromium_engine.clone(),
        }
    }

    pub fn trash_manager(&self) -> &Arc<TrashManager> {
        &self.trash_manager
    }

    pub fn backup_manager(&self) -> &Arc<BackupManager> {
        &self.backup_manager
    }

    pub fn extension_store(&self) -> &Arc<ExtensionStore> {
        &self.extension_store
    }

    pub fn archive_io(&self) -> &Arc<CfmpArchiveIo> {
        &self.archive_io
    }

    pub fn active_downloads(&self) -> &Arc<AsyncMutex<HashMap<String, CancellationToken>>> {
        &self.active_downloads
    }

    // --- Zero-Trust Agent Coordination Helpers ---

    pub fn set_local_api_bound_port(&self, port: u16) {
        self.local_api_bound_port.store(port, Ordering::SeqCst);
    }

    pub fn local_api_bound_port(&self) -> Option<u16> {
        let port = self.local_api_bound_port.load(Ordering::SeqCst);
        if port == 0 {
            None
        } else {
            Some(port)
        }
    }

    pub fn mark_profile_agent_launched(&self, profile_id: Uuid) {
        if let Ok(mut map) = self.agent_launched_profiles.write() {
            map.insert(profile_id, None);
        }
    }

    pub fn mark_profile_agent_launched_by(&self, profile_id: Uuid, agent_key_id: Uuid) {
        if let Ok(mut map) = self.agent_launched_profiles.write() {
            map.insert(profile_id, Some(agent_key_id));
        }
    }

    pub fn is_profile_agent_launched(&self, profile_id: Uuid) -> bool {
        self.agent_launched_profiles
            .read()
            .map(|map| map.contains_key(&profile_id))
            .unwrap_or(false)
    }

    pub fn is_profile_agent_launched_by(&self, profile_id: Uuid, agent_key_id: Uuid) -> bool {
        self.agent_launched_profiles
            .read()
            .map(|map| map.get(&profile_id) == Some(&Some(agent_key_id)))
            .unwrap_or(false)
    }

    pub fn clear_profile_agent_launched(&self, profile_id: Uuid) {
        if let Ok(mut map) = self.agent_launched_profiles.write() {
            map.remove(&profile_id);
        }
    }

    pub fn take_agent_launched_profiles(&self) -> Vec<Uuid> {
        match self.agent_launched_profiles.write() {
            Ok(mut map) => map.drain().map(|(pid, _)| pid).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn active_agent_profile_count(&self) -> usize {
        self.agent_launched_profiles
            .read()
            .map(|map| map.len())
            .unwrap_or(0)
    }

    /// Non-blocking enqueue for hot-path callers (such as `ProxyBridgeServer::on_egress_blocked`)
    /// so `synchronous = FULL` SQLite audit writes never stall Tokio async reactor threads.
    pub fn enqueue_security_audit_log(&self, entry: NewSecurityAuditLog) {
        let sender = {
            let mut guard = match self.audit_log_tx.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(ref tx) = *guard {
                if !tx.is_closed() {
                    Some(tx.clone())
                } else {
                    *guard = None;
                    None
                }
            } else {
                None
            }
        };

        let tx = if let Some(tx) = sender {
            Some(tx)
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let mut guard = match self.audit_log_tx.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(ref existing) = *guard {
                if !existing.is_closed() {
                    Some(existing.clone())
                } else {
                    None
                }
            } else {
                let (tx, mut rx) =
                    tokio::sync::mpsc::channel::<NewSecurityAuditLog>(AUDIT_LOG_QUEUE_CAPACITY);
                let repo = Arc::clone(&self.repo);
                handle.spawn(async move {
                    while let Some(first) = rx.recv().await {
                        let mut batch = Vec::with_capacity(16);
                        batch.push(first);
                        while batch.len() < 64 {
                            match rx.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                        let repo_c = Arc::clone(&repo);
                        let _ = tokio::task::spawn_blocking(move || {
                            for item in batch {
                                AgentService::persist_audit_log_to_repo(&repo_c, &item);
                            }
                        })
                        .await;
                    }
                });
                *guard = Some(tx.clone());
                Some(tx)
            }
        } else {
            None
        };

        if let Some(tx) = tx {
            if let Err(err) = tx.try_send(entry) {
                tracing::warn!(
                    target: "cfm_app::audit",
                    reason = match err {
                        tokio::sync::mpsc::error::TrySendError::Full(_) => "queue_full",
                        tokio::sync::mpsc::error::TrySendError::Closed(_) => "queue_closed",
                    },
                    "dropped_async_security_audit_log"
                );
            }
        } else {
            AgentService::persist_audit_log_to_repo(&self.repo, &entry);
        }
    }

    pub fn insert_human_takeover(&self, req: HumanTakeoverRequest) {
        let _ = self.try_insert_human_takeover(req);
    }

    /// Inserts a pending human takeover request iff fewer than `MAX_PENDING_HUMAN_TAKEOVERS`
    /// pending entries are currently queued (checked atomically under the write lock).
    pub fn try_insert_human_takeover(&self, req: HumanTakeoverRequest) -> bool {
        let Ok(mut map) = self.human_takeovers.write() else {
            return false;
        };
        if req.status == HumanTakeoverStatus::Pending {
            let pending_count = map
                .values()
                .filter(|r| r.status == HumanTakeoverStatus::Pending)
                .count();
            if pending_count >= MAX_PENDING_HUMAN_TAKEOVERS {
                return false;
            }
        }
        map.insert(req.id, req);
        // Keep all pending entries and cap resolved history to 200 items
        if map.len() > 250 {
            let mut resolved_ids: Vec<(Uuid, i64)> = map
                .values()
                .filter(|r| r.status != HumanTakeoverStatus::Pending)
                .map(|r| (r.id, r.created_at))
                .collect();
            if resolved_ids.len() > 200 {
                resolved_ids.sort_by_key(|(_, ts)| *ts);
                let excess = resolved_ids.len() - 200;
                for (old_id, _) in resolved_ids.into_iter().take(excess) {
                    map.remove(&old_id);
                }
            }
        }
        true
    }

    pub fn pending_human_takeover_count(&self) -> u32 {
        self.human_takeovers
            .read()
            .map(|map| {
                map.values()
                    .filter(|r| r.status == HumanTakeoverStatus::Pending)
                    .count() as u32
            })
            .unwrap_or(0)
    }

    pub fn list_human_takeovers(&self, only_pending: bool) -> Vec<HumanTakeoverRequest> {
        let mut list: Vec<HumanTakeoverRequest> = self
            .human_takeovers
            .read()
            .map(|map| {
                map.values()
                    .filter(|r| !only_pending || r.status == HumanTakeoverStatus::Pending)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    pub fn get_human_takeover(&self, id: Uuid) -> Option<HumanTakeoverRequest> {
        self.human_takeovers
            .read()
            .ok()
            .and_then(|map| map.get(&id).cloned())
    }

    pub fn resolve_human_takeover(
        &self,
        id: Uuid,
        status: HumanTakeoverStatus,
        resolved_at: i64,
    ) -> Option<HumanTakeoverRequest> {
        let mut map = self.human_takeovers.write().ok()?;
        let entry = map.get_mut(&id)?;
        if entry.status == HumanTakeoverStatus::Pending {
            entry.status = status;
            entry.resolved_at = Some(resolved_at);
        }
        Some(entry.clone())
    }

    pub fn reject_all_pending_takeovers(&self, resolved_at: i64) -> u32 {
        let Ok(mut map) = self.human_takeovers.write() else {
            return 0;
        };
        let mut count = 0u32;
        for req in map.values_mut() {
            if req.status == HumanTakeoverStatus::Pending {
                req.status = HumanTakeoverStatus::Rejected;
                req.resolved_at = Some(resolved_at);
                count = count.saturating_add(1);
            }
        }
        count
    }

    // --- Service Factories ---

    pub fn agent_service(self: &Arc<Self>) -> AgentService {
        AgentService::new(Arc::clone(self))
    }

    pub fn vault_service(self: &Arc<Self>) -> VaultService {
        VaultService::new(Arc::clone(self))
    }

    pub fn settings_service(self: &Arc<Self>) -> SettingsService {
        SettingsService::new(Arc::clone(self))
    }

    pub fn trash_service(self: &Arc<Self>) -> TrashService {
        TrashService::new(Arc::clone(self))
    }

    pub fn extension_service(self: &Arc<Self>) -> ExtensionService {
        ExtensionService::new(Arc::clone(self))
    }

    pub fn kernel_service(self: &Arc<Self>) -> KernelService {
        KernelService::new(Arc::clone(self))
    }

    pub fn proxy_service(self: &Arc<Self>) -> ProxyService {
        ProxyService::new(Arc::clone(self))
    }

    pub fn profile_service(self: &Arc<Self>) -> ProfileService {
        ProfileService::new(Arc::clone(self))
    }
}

impl Drop for AppContext {
    fn drop(&mut self) {
        self.idle_monitor_cancel.cancel();
    }
}
