//! Chromium-family direct-drive browser engine (`ChromiumEngine`, implementing `BrowserEngine`),
//! loopback CDP endpoint resolution, live/headless DPAPI-safe cookie sync, and cross-machine
//! encrypted `.onp` cookie snapshot serialization.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cfm_domain::models::{
    BrowserWindowPolicy, CookieFormat, CookieImportMode, CookieImportStats, EngineKind, LaunchPlan,
    PrepareLaunchRequest, ProcessExitInfo, RunningInstance,
};
use cfm_domain::traits::{BrowserEngine, ExitCallback, StorageRepo};
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::paths::DataRootPaths;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use uuid::Uuid;

use crate::camoufox::{infer_profile_uuid, validate_regular_executable, validate_startup_urls};
use crate::cdp::{
    try_read_devtools_active_port, validate_loopback_ws_url, wait_for_devtools_active_port,
    CdpClient, DEFAULT_CDP_TIMEOUT, DEVTOOLS_ACTIVE_PORT_FILENAME, DEVTOOLS_POLL_INTERVAL,
};
use crate::cookies::{
    normalize_cookie_host, NormalizedCookie, SAMESITE_LAX, SAMESITE_NONE, SAMESITE_STRICT,
    SAMESITE_UNSET,
};
use crate::lease::{probe_lock_file_nonblocking, LeaseGuard, LeaseManager};
use crate::platform::{
    configure_command_for_process_tree, primary_monitor_logical_work_area, ProcessTreeHandle,
};
use crate::process::{ProcessSupervisor, SpawnAttachments};
use crate::user_js::ensure_non_symlink_dir;
use crate::window_geometry::resolve_launch_window_size;

#[cfg(windows)]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(8);
#[cfg(not(windows))]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(5);

const HEADLESS_DEVTOOLS_TIMEOUT: Duration = Duration::from_secs(15);
const HEADLESS_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADLESS_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Current JSON schema version for encrypted `.onp` `cookies_snapshot.json` payloads.
pub const COOKIE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Maximum allowed UTF-8 JSON byte length for `cookies_snapshot.json` (aligned with `cfm-storage`).
pub const MAX_COOKIE_SNAPSHOT_BYTES: usize = cfm_storage::MAX_CFMP_MANIFEST_BYTES as usize;

/// Child-process environment variables recognized by Chromium (`google_apis`) to suppress the
/// "Google API keys are missing" infobar on unbranded open-source builds without mutating host env.
const CHROMIUM_SUPPRESS_API_KEYS_ENV: [(&str, &str); 3] = [
    ("GOOGLE_API_KEY", "no"),
    ("GOOGLE_DEFAULT_CLIENT_ID", "no"),
    ("GOOGLE_DEFAULT_CLIENT_SECRET", "no"),
];

/// Pure-Rust Chromium-family engine sharing [`LeaseManager`] and [`ProcessSupervisor`] with
/// [`CamoufoxEngine`](crate::CamoufoxEngine).
#[derive(Clone)]
pub struct ChromiumEngine {
    paths: Arc<DataRootPaths>,
    repo: Arc<dyn StorageRepo>,
    leases: Arc<LeaseManager>,
    supervisor: Arc<ProcessSupervisor>,
    grace_period: Duration,
}

impl ChromiumEngine {
    /// Creates a [`ChromiumEngine`] backed by the shared data root, repository, lease manager,
    /// and process supervisor.
    pub fn new(
        paths: Arc<DataRootPaths>,
        repo: Arc<dyn StorageRepo>,
        leases: Arc<LeaseManager>,
        supervisor: Arc<ProcessSupervisor>,
    ) -> Self {
        Self {
            paths,
            repo,
            leases,
            supervisor,
            grace_period: DEFAULT_STOP_GRACE_PERIOD,
        }
    }

    pub fn with_grace_period(mut self, grace_period: Duration) -> Self {
        self.grace_period = grace_period;
        self
    }

    pub fn paths(&self) -> &Arc<DataRootPaths> {
        &self.paths
    }

    pub fn lease_manager(&self) -> &Arc<LeaseManager> {
        &self.leases
    }

    pub fn supervisor(&self) -> &Arc<ProcessSupervisor> {
        &self.supervisor
    }

    /// Validates inputs, prepares the Chromium CLI argument vector, removes stale
    /// `DevToolsActivePort` when CDP is enabled, and returns a [`LaunchPlan`].
    ///
    /// Security invariants:
    /// - Rejects caller-injected `--remote-allow-origins`, `--remote-debugging-port`, or
    ///   `--remote-debugging-address` flags in `req.chromium_args`.
    /// - Emits `--remote-debugging-address=127.0.0.1` and `--remote-debugging-port=0` ONLY when
    ///   `req.cdp_enabled == true` (NEVER `--remote-allow-origins=*`).
    /// - Emits a loopback SOCKS5 + DNS sinkhole guard automatically if `req.bridge_port` is `Some`
    ///   and `req.chromium_args` does not already include `--proxy-server`.
    pub fn prepare_launch(&self, req: &PrepareLaunchRequest) -> AppResult<LaunchPlan> {
        validate_regular_executable(&req.kernel_binary_path)?;
        ensure_non_symlink_dir(&req.browser_data_dir)?;

        if req.bridge_port == Some(0) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "bridge_port")
                .with_param("reason", "port_zero"));
        }

        for arg in &req.chromium_args {
            if arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "chromium_args")
                    .with_param("reason", "invalid_control_char"));
            }
            if is_forbidden_chromium_arg(arg) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "chromium_args")
                    .with_param("reason", "forbidden_cdp_flag"));
            }
        }

        let validated_urls = validate_startup_urls(&req.startup_urls)?;

        let mut ext_entries = Vec::with_capacity(req.extension_dirs.len());
        for ext_dir in &req.extension_dirs {
            let raw = ext_dir.to_string_lossy();
            if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "extension_dirs")
                    .with_param("reason", "invalid_extension_dir"));
            }
            if raw.contains(',') {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "extension_dirs")
                    .with_param("reason", "comma_in_path"));
            }
            match fs::symlink_metadata(ext_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "path")
                        .with_param("reason", "outside_data_root"));
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(AppError::new(ErrorCode::IoError)
                        .with_param("operation", "symlink_metadata")
                        .with_param("path", raw.into_owned()));
                }
            }
            ext_entries.push(raw.into_owned());
        }

        let resolved_window_size = match req.window_size {
            Some((0, _)) | Some((_, 0)) => {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "window_size")
                    .with_param("reason", "invalid_dimensions"));
            }
            Some((w, h)) => Some((w, h)),
            None => resolve_launch_window_size(
                BrowserWindowPolicy::default(),
                primary_monitor_logical_work_area(),
                &serde_json::Map::new(),
                &req.camou_config,
            )
            .map(|sz| (sz.width, sz.height)),
        };

        let mut args = Vec::with_capacity(12 + req.chromium_args.len() + validated_urls.len());
        args.push(format!(
            "--user-data-dir={}",
            req.browser_data_dir.to_string_lossy()
        ));
        args.push("--no-first-run".to_string());
        args.push("--no-default-browser-check".to_string());
        args.push("--disable-background-networking".to_string());

        if let Some((w, h)) = resolved_window_size {
            args.push(format!("--window-size={w},{h}"));
        }

        if !ext_entries.is_empty() {
            args.push(format!("--load-extension={}", ext_entries.join(",")));
        }

        if req.cdp_enabled {
            remove_stale_devtools_active_port(&req.browser_data_dir)?;
            args.push("--remote-debugging-address=127.0.0.1".to_string());
            args.push("--remote-debugging-port=0".to_string());
        }

        if let Some(port) = req.bridge_port {
            if !has_proxy_server_flag(&req.chromium_args) {
                args.push(format!("--proxy-server=socks5://127.0.0.1:{port}"));
                args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string());
                args.push("--disable-quic".to_string());
            }
        }

        args.extend(req.chromium_args.iter().cloned());
        args.extend(validated_urls);
        if let Err(error) = crate::browser_theme::chromium(
            &req.browser_data_dir,
            req.browser_theme_color.as_deref(),
        ) {
            tracing::warn!(code = ?error.code, "Could not apply Chromium window theme");
        }

        let env_vars = CHROMIUM_SUPPRESS_API_KEYS_ENV
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();

        Ok(LaunchPlan {
            profile_id: req.profile_id,
            executable: req.kernel_binary_path.clone(),
            args,
            env_vars,
            browser_data_dir: req.browser_data_dir.clone(),
            bridge_port: req.bridge_port,
            cdp_port: None,
        })
    }

    /// Spawns a prepared Chromium [`LaunchPlan`] via the shared [`ProcessSupervisor`], ensuring
    /// `engine_kind = EngineKind::Chromium` (so Firefox log tags and `CAMOU_*` env stripping are
    /// NOT applied) and clearing any stale `DevToolsActivePort` immediately before spawn.
    pub async fn spawn_with_attachments(
        &self,
        plan: LaunchPlan,
        mut attachments: SpawnAttachments,
    ) -> AppResult<RunningInstance> {
        if plan_enables_cdp(&plan.args) {
            remove_stale_devtools_active_port(&plan.browser_data_dir)?;
        }
        attachments.engine_kind = EngineKind::Chromium;
        self.supervisor
            .spawn_with_attachments(plan, attachments)
            .await
    }

    /// Stops all currently supervised profiles via the shared supervisor and awaits full teardown.
    pub async fn stop_all(&self) -> AppResult<()> {
        self.supervisor.stop_all(self.grace_period).await
    }

    /// Waits for `profile_id` to exit and returns its [`ProcessExitInfo`].
    pub async fn wait_for_exit(&self, profile_id: Uuid) -> AppResult<ProcessExitInfo> {
        self.supervisor.wait_for_exit(profile_id).await
    }

    /// Waits for `<browser_data_dir>/DevToolsActivePort`, returns `(port, "ws://127.0.0.1:<port><ws_path>")`,
    /// and records `cdp_port` onto the active SQLite `profile_leases` row when `browser_data_dir`
    /// belongs to an active leased profile (`.../profiles/<uuid>/browser_data`).
    pub async fn resolve_running_cdp_endpoint(
        &self,
        browser_data_dir: &Path,
        timeout: Duration,
    ) -> AppResult<(u16, String)> {
        let (port, ws_path) = wait_for_devtools_active_port(browser_data_dir, timeout).await?;
        let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
        let _ = validate_loopback_ws_url(&ws_url)?;

        if let Some(profile_id) = infer_profile_uuid(browser_data_dir) {
            if self.repo.get_lease(profile_id)?.is_some() {
                let _ = self.leases.update_cdp_port(profile_id, Some(port))?;
            }
        }

        Ok((port, ws_url))
    }

    /// Same as [`Self::resolve_running_cdp_endpoint`] with an explicit `profile_id` whose active
    /// lease row MUST receive the resolved `cdp_port`.
    pub async fn resolve_running_cdp_endpoint_for_profile(
        &self,
        profile_id: Uuid,
        browser_data_dir: &Path,
        timeout: Duration,
    ) -> AppResult<(u16, String)> {
        let (port, ws_path) = wait_for_devtools_active_port(browser_data_dir, timeout).await?;
        let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
        let _ = validate_loopback_ws_url(&ws_url)?;
        let _ = self.leases.update_cdp_port(profile_id, Some(port))?;
        Ok((port, ws_url))
    }

    /// Exports cookies for a Chromium profile via loopback CDP `Storage.getCookies`.
    ///
    /// - `is_running && cdp_enabled`: attaches to the live profile's `DevToolsActivePort`.
    /// - `is_running && !cdp_enabled`: fails with `ProfileMustBeIdleForCookies(reason="cdp_disabled_while_running")`.
    /// - `!is_running`: spawns a short-lived offline headless Chromium (`--headless=new` with a dead
    ///   SOCKS5 sinkhole proxy + `--host-resolver-rules` + `--disable-quic`), reads cookies over CDP,
    ///   calls `Browser.close`, waits up to 5s, and forcefully sweeps any remaining subprocesses.
    pub async fn export_cookies_cdp(
        &self,
        profile_id: Uuid,
        kernel_binary: &Path,
        browser_data_dir: &Path,
        is_running: bool,
        cdp_enabled: bool,
    ) -> AppResult<Vec<NormalizedCookie>> {
        if is_running {
            if !cdp_enabled {
                return Err(cdp_disabled_while_running_error(profile_id));
            }
            let (port, ws_path) =
                wait_for_devtools_active_port(browser_data_dir, DEFAULT_CDP_TIMEOUT).await?;
            if self.repo.get_lease(profile_id)?.is_some() {
                let _ = self.leases.update_cdp_port(profile_id, Some(port));
            }
            let mut client =
                CdpClient::connect_loopback(port, &ws_path, DEFAULT_CDP_TIMEOUT).await?;
            return client.get_all_cookies().await;
        }

        self.ensure_not_supervised_for_cookies(profile_id, browser_data_dir)
            .await?;
        validate_regular_executable(kernel_binary)?;

        match fs::symlink_metadata(browser_data_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "path")
                        .with_param("reason", "outside_data_root"));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => {
                return Err(AppError::new(ErrorCode::CookieDatabaseError)
                    .with_param("reason", "dir_metadata_failed"));
            }
        }

        let _lock = self.acquire_offline_cookie_lock(profile_id, browser_data_dir)?;
        run_headless_cdp_operation(kernel_binary, browser_data_dir, |client| {
            Box::pin(async move { client.get_all_cookies().await })
        })
        .await
    }

    /// Imports cookies into a Chromium profile via loopback CDP `Storage.setCookies`.
    ///
    /// - `is_running && cdp_enabled`: attaches to the live profile's `DevToolsActivePort`.
    /// - `is_running && !cdp_enabled`: fails with `ProfileMustBeIdleForCookies(reason="cdp_disabled_while_running")`.
    /// - `!is_running`: spawns a short-lived offline headless Chromium with a dead SOCKS5 sinkhole
    ///   proxy, imports cookies via CDP so Chromium encrypts them with the OS keystore (e.g. DPAPI),
    ///   sends `Browser.close` so SQLite flushes cleanly, waits up to 5s, and sweeps any survivors.
    pub async fn import_cookies_cdp(
        &self,
        profile_id: Uuid,
        kernel_binary: &Path,
        browser_data_dir: &Path,
        cookies: &[NormalizedCookie],
        is_running: bool,
        cdp_enabled: bool,
    ) -> AppResult<usize> {
        self.import_cookies_cdp_with_mode(
            profile_id,
            kernel_binary,
            browser_data_dir,
            cookies,
            is_running,
            cdp_enabled,
            false,
        )
        .await
    }

    /// Imports cookies into a Chromium profile via loopback CDP `Storage.setCookies`, optionally
    /// invoking `Storage.clearCookies` first when `replace_existing` is `true` (`CookieImportMode::Replace`).
    #[allow(clippy::too_many_arguments)]
    pub async fn import_cookies_cdp_with_mode(
        &self,
        profile_id: Uuid,
        kernel_binary: &Path,
        browser_data_dir: &Path,
        cookies: &[NormalizedCookie],
        is_running: bool,
        cdp_enabled: bool,
        replace_existing: bool,
    ) -> AppResult<usize> {
        if is_running {
            if !cdp_enabled {
                return Err(cdp_disabled_while_running_error(profile_id));
            }
            let (port, ws_path) =
                wait_for_devtools_active_port(browser_data_dir, DEFAULT_CDP_TIMEOUT).await?;
            if self.repo.get_lease(profile_id)?.is_some() {
                let _ = self.leases.update_cdp_port(profile_id, Some(port));
            }
            let mut client =
                CdpClient::connect_loopback(port, &ws_path, DEFAULT_CDP_TIMEOUT).await?;
            if replace_existing {
                client.clear_cookies().await?;
            }
            if cookies.is_empty() {
                return Ok(0);
            }
            return client.set_cookies(cookies).await;
        }

        self.ensure_not_supervised_for_cookies(profile_id, browser_data_dir)
            .await?;
        validate_regular_executable(kernel_binary)?;
        ensure_non_symlink_dir(browser_data_dir)?;

        if cookies.is_empty() && !replace_existing {
            return Ok(0);
        }

        let _lock = self.acquire_offline_cookie_lock(profile_id, browser_data_dir)?;
        let owned_cookies = cookies.to_vec();
        run_headless_cdp_operation(kernel_binary, browser_data_dir, move |client| {
            Box::pin(async move {
                if replace_existing {
                    client.clear_cookies().await?;
                }
                if owned_cookies.is_empty() {
                    return Ok(0);
                }
                client.set_cookies(&owned_cookies).await
            })
        })
        .await
    }

    async fn ensure_not_supervised_for_cookies(
        &self,
        profile_id: Uuid,
        browser_data_dir: &Path,
    ) -> AppResult<()> {
        if self.supervisor.is_profile_active(profile_id).await
            || self
                .supervisor
                .is_browser_data_dir_active(browser_data_dir)
                .await
        {
            return Err(AppError::new(ErrorCode::ProfileMustBeIdleForCookies)
                .with_param("profile_id", profile_id.to_string()));
        }
        Ok(())
    }

    fn acquire_offline_cookie_lock(
        &self,
        profile_id: Uuid,
        browser_data_dir: &Path,
    ) -> AppResult<OfflineCookieLock> {
        if let Some(profile) = self.repo.get_profile(profile_id)? {
            if profile.deleted_at.is_some() {
                return Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", profile_id.to_string()));
            }
            let guard = self.leases.acquire(profile_id).map_err(|err| {
                if err.code == ErrorCode::ProfileAlreadyRunning {
                    AppError::new(ErrorCode::ProfileMustBeIdleForCookies)
                        .with_param("profile_id", profile_id.to_string())
                } else {
                    err
                }
            })?;
            return Ok(OfflineCookieLock::Lease(Box::new(guard)));
        }

        let sibling_probe = if let Some(parent) = browser_data_dir.parent() {
            let lock_path = parent.join("profile.lock");
            probe_lock_file_nonblocking(
                &lock_path,
                Some(profile_id),
                ErrorCode::ProfileMustBeIdleForCookies,
            )?
        } else {
            None
        };
        Ok(OfflineCookieLock::File(sibling_probe))
    }
}

#[allow(dead_code)]
enum OfflineCookieLock {
    Lease(Box<LeaseGuard>),
    File(Option<crate::lease::ProfileLock>),
}

#[async_trait]
impl BrowserEngine for ChromiumEngine {
    fn engine_id(&self) -> &'static str {
        "chromium"
    }

    async fn prepare_launch(&self, req: PrepareLaunchRequest) -> Result<LaunchPlan, AppError> {
        ChromiumEngine::prepare_launch(self, &req)
    }

    async fn spawn(&self, plan: LaunchPlan) -> Result<RunningInstance, AppError> {
        self.spawn_with_attachments(plan, SpawnAttachments::for_engine(EngineKind::Chromium))
            .await
    }

    async fn monitor(
        &self,
        instance: RunningInstance,
        on_exit: ExitCallback,
    ) -> Result<(), AppError> {
        self.supervisor.monitor(instance, on_exit).await
    }

    async fn stop(&self, profile_id: Uuid) -> Result<(), AppError> {
        self.supervisor.stop(profile_id, self.grace_period).await
    }

    async fn import_cookies(
        &self,
        _browser_data_dir: &Path,
        _format: CookieFormat,
        _mode: CookieImportMode,
        _payload: &str,
    ) -> Result<CookieImportStats, AppError> {
        Err(AppError::new(ErrorCode::CookieDatabaseError)
            .with_param("reason", "use_cdp_cookie_api"))
    }

    async fn export_cookies(
        &self,
        _browser_data_dir: &Path,
        _format: CookieFormat,
    ) -> Result<String, AppError> {
        Err(AppError::new(ErrorCode::CookieDatabaseError)
            .with_param("reason", "use_cdp_cookie_api"))
    }
}

#[derive(Serialize, Deserialize)]
struct CookieSnapshotPayload {
    schema_version: u32,
    cookies: Vec<CookieSnapshotEntry>,
}

#[derive(Serialize, Deserialize)]
struct CookieSnapshotEntry {
    name: String,
    value: String,
    host: String,
    path: String,
    expiry_secs: i64,
    is_secure: bool,
    is_http_only: bool,
    same_site: i32,
    #[serde(default)]
    origin_attributes: String,
    #[serde(default)]
    is_partitioned: bool,
}

/// Serializes normalized cookies into a bounded UTF-8 JSON snapshot for encrypted `.onp` archives.
pub fn serialize_cookie_snapshot(cookies: &[NormalizedCookie]) -> AppResult<Vec<u8>> {
    let entries: Vec<CookieSnapshotEntry> = cookies
        .iter()
        .map(|c| CookieSnapshotEntry {
            name: c.name.clone(),
            value: c.value.clone(),
            host: c.host.clone(),
            path: c.path.clone(),
            expiry_secs: c.expiry_secs,
            is_secure: c.is_secure,
            is_http_only: c.is_http_only,
            same_site: c.same_site,
            origin_attributes: c.origin_attributes.clone(),
            is_partitioned: c.is_partitioned,
        })
        .collect();

    let payload = CookieSnapshotPayload {
        schema_version: COOKIE_SNAPSHOT_SCHEMA_VERSION,
        cookies: entries,
    };

    let bytes = serde_json::to_vec(&payload).map_err(|_| {
        AppError::new(ErrorCode::CookieDatabaseError).with_param("reason", "snapshot_encode_failed")
    })?;
    if bytes.len() > MAX_COOKIE_SNAPSHOT_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cookie_snapshot_json")
            .with_param("reason", "cookie_snapshot_too_large"));
    }
    Ok(bytes)
}

/// Deserializes and validates a UTF-8 JSON cookie snapshot extracted from an encrypted `.onp` archive.
pub fn deserialize_cookie_snapshot(bytes: &[u8]) -> AppResult<Vec<NormalizedCookie>> {
    if bytes.len() > MAX_COOKIE_SNAPSHOT_BYTES {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cookie_snapshot_json")
            .with_param("reason", "cookie_snapshot_too_large"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        AppError::new(ErrorCode::InvalidCookieFormat)
            .with_param("format", "json_snapshot")
            .with_param("reason", "invalid_utf8")
    })?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text).trim();
    if trimmed.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidCookieFormat)
            .with_param("format", "json_snapshot")
            .with_param("reason", "empty_payload"));
    }

    let payload: CookieSnapshotPayload = serde_json::from_str(trimmed).map_err(|_| {
        AppError::new(ErrorCode::InvalidCookieFormat)
            .with_param("format", "json_snapshot")
            .with_param("reason", "invalid_json")
    })?;
    if payload.schema_version != COOKIE_SNAPSHOT_SCHEMA_VERSION {
        return Err(AppError::new(ErrorCode::InvalidCookieFormat)
            .with_param("format", "json_snapshot")
            .with_param("reason", "unsupported_schema_version"));
    }

    let mut out = Vec::with_capacity(payload.cookies.len());
    for entry in payload.cookies {
        if entry.name.trim().is_empty()
            || has_control_chars(&entry.name)
            || has_control_chars(&entry.value)
            || has_control_chars(&entry.path)
            || has_control_chars(&entry.origin_attributes)
        {
            return Err(AppError::new(ErrorCode::InvalidCookieFormat)
                .with_param("format", "json_snapshot")
                .with_param("reason", "invalid_cookie_entry"));
        }
        let host_only = !entry.host.trim().starts_with('.');
        let Some(host) = normalize_cookie_host(&entry.host, Some(host_only)) else {
            return Err(AppError::new(ErrorCode::InvalidCookieFormat)
                .with_param("format", "json_snapshot")
                .with_param("reason", "invalid_domain"));
        };
        if !matches!(
            entry.same_site,
            SAMESITE_NONE | SAMESITE_LAX | SAMESITE_STRICT | SAMESITE_UNSET
        ) {
            return Err(AppError::new(ErrorCode::InvalidCookieFormat)
                .with_param("format", "json_snapshot")
                .with_param("reason", "invalid_same_site"));
        }
        let path = if entry.path.trim().is_empty() {
            "/".to_string()
        } else if entry.path.trim().starts_with('/') {
            entry.path.trim().to_string()
        } else {
            format!("/{}", entry.path.trim())
        };
        out.push(NormalizedCookie {
            name: entry.name,
            value: entry.value,
            host,
            path,
            expiry_secs: entry.expiry_secs,
            is_secure: entry.is_secure,
            is_http_only: entry.is_http_only,
            same_site: entry.same_site,
            origin_attributes: entry.origin_attributes,
            is_partitioned: entry.is_partitioned,
        });
    }
    Ok(out)
}

async fn run_headless_cdp_operation<T, F>(
    kernel_binary: &Path,
    browser_data_dir: &Path,
    op: F,
) -> AppResult<T>
where
    F: for<'a> FnOnce(
        &'a mut CdpClient,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = AppResult<T>> + Send + 'a>,
    >,
{
    remove_stale_devtools_active_port(browser_data_dir)?;

    let args = build_headless_cookie_args(browser_data_dir);
    let mut cmd = tokio::process::Command::new(kernel_binary);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for (k, v) in CHROMIUM_SUPPRESS_API_KEYS_ENV {
        cmd.env(k, v);
    }
    if let Some(exe_dir) = kernel_binary.parent() {
        if !exe_dir.as_os_str().is_empty() && exe_dir.is_dir() {
            cmd.current_dir(exe_dir);
        }
    }
    configure_command_for_process_tree(&mut cmd);

    let mut child = cmd.spawn().map_err(|err| {
        tracing::error!(
            engine = "Chromium",
            io_kind = ?err.kind(),
            "failed to spawn headless Chromium process for cookie sync"
        );
        AppError::new(ErrorCode::ProcessSpawnFailed).with_param("reason", "os_spawn_failed")
    })?;

    let tree_handle =
        ProcessTreeHandle::attach(&child).unwrap_or_else(|_| ProcessTreeHandle::detached());
    // Ensure cancelling/dropping this future cannot leak headless chrome.exe subprocesses on Windows.
    let _ = tree_handle.set_kill_on_close(true);

    let op_result: AppResult<T> = async {
        let (port, ws_path) = wait_for_headless_devtools_port(
            browser_data_dir,
            &mut child,
            HEADLESS_DEVTOOLS_TIMEOUT,
        )
        .await?;
        let mut client = CdpClient::connect_loopback(port, &ws_path, DEFAULT_CDP_TIMEOUT).await?;
        let res = op(&mut client).await;
        let _ = client.browser_close().await;
        drop(client);
        res
    }
    .await;

    shutdown_headless_child(&tree_handle, &mut child).await;
    let _ = remove_stale_devtools_active_port(browser_data_dir);
    op_result
}

async fn wait_for_headless_devtools_port(
    user_data_dir: &Path,
    child: &mut tokio::process::Child,
    timeout: Duration,
) -> AppResult<(u16, String)> {
    let deadline = Instant::now() + timeout;
    let port_file = user_data_dir.join(DEVTOOLS_ACTIVE_PORT_FILENAME);

    loop {
        if let Some(parsed) = try_read_devtools_active_port(user_data_dir, &port_file)? {
            return Ok(parsed);
        }

        if let Ok(Some(status)) = child.try_wait() {
            return Err(AppError::new(ErrorCode::ProcessCrashed).with_param(
                "exit_code",
                status
                    .code()
                    .map_or_else(|| "signal".to_string(), |c| c.to_string()),
            ));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AppError::new(ErrorCode::NetworkError)
                .with_param("reason", "devtools_active_port_timeout"));
        }
        tokio::time::sleep(remaining.min(DEVTOOLS_POLL_INTERVAL)).await;
    }
}

async fn shutdown_headless_child(
    tree_handle: &ProcessTreeHandle,
    child: &mut tokio::process::Child,
) {
    // Allow graceful exit (up to 5s) after `Browser.close` so Chromium flushes DPAPI cookies cleanly.
    let exited_cleanly = tokio::time::timeout(HEADLESS_CLOSE_TIMEOUT, child.wait())
        .await
        .is_ok_and(|res| res.is_ok());

    if exited_cleanly {
        let _ = tree_handle
            .terminate_gracefully(child, HEADLESS_DRAIN_TIMEOUT)
            .await;
    } else {
        // Grace period elapsed or wait failed: escalate immediately to hard tree kill.
        let _ = tree_handle
            .terminate_gracefully(child, Duration::ZERO)
            .await;
        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

fn build_headless_cookie_args(browser_data_dir: &Path) -> Vec<String> {
    vec![
        "--headless=new".to_string(),
        format!("--user-data-dir={}", browser_data_dir.to_string_lossy()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-background-networking".to_string(),
        "--remote-debugging-address=127.0.0.1".to_string(),
        "--remote-debugging-port=0".to_string(),
        "--proxy-server=socks5://127.0.0.1:1".to_string(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
        "--disable-quic".to_string(),
    ]
}

fn is_forbidden_chromium_arg(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    lower.contains("--remote-allow-origins")
        || lower.contains("--remote-debugging-port")
        || lower.contains("--remote-debugging-address")
        || lower.contains("--remote-debugging-pipe")
        || lower.starts_with("-remote-allow-origins")
        || lower.starts_with("-remote-debugging-port")
        || lower.starts_with("-remote-debugging-address")
        || lower.starts_with("-remote-debugging-pipe")
}

fn has_proxy_server_flag(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.trim().to_ascii_lowercase();
        lower == "--proxy-server" || lower.starts_with("--proxy-server=")
    })
}

fn plan_enables_cdp(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.trim().to_ascii_lowercase();
        lower == "--remote-debugging-port" || lower.starts_with("--remote-debugging-port=")
    })
}

fn remove_stale_devtools_active_port(browser_data_dir: &Path) -> AppResult<()> {
    let port_file = browser_data_dir.join(DEVTOOLS_ACTIVE_PORT_FILENAME);
    match fs::symlink_metadata(&port_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
            match fs::remove_file(&port_file) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
                Err(_) => Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "remove_file")
                    .with_param("path", port_file.to_string_lossy().into_owned())),
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(AppError::new(ErrorCode::IoError)
            .with_param("operation", "symlink_metadata")
            .with_param("path", port_file.to_string_lossy().into_owned())),
    }
}

fn cdp_disabled_while_running_error(profile_id: Uuid) -> AppError {
    AppError::new(ErrorCode::ProfileMustBeIdleForCookies)
        .with_param("profile_id", profile_id.to_string())
        .with_param("reason", "cdp_disabled_while_running")
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use cfm_domain::models::{NetworkPolicy, Profile, ProfileFingerprint, TargetOs};
    use cfm_fingerprint::PresetCatalog;
    use cfm_storage::db::Database;
    use cfm_storage::repo::SqliteStorageRepo;
    use chrono::Utc;
    use futures_util::{SinkExt as _, StreamExt as _};
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::protocol::Message;

    use super::*;

    struct TestChromiumEnv {
        tmp: tempfile::TempDir,
        paths: Arc<DataRootPaths>,
        repo: Arc<SqliteStorageRepo>,
        leases: Arc<LeaseManager>,
        engine: ChromiumEngine,
        fake_bin: PathBuf,
    }

    fn setup_chromium_engine() -> TestChromiumEnv {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = Arc::new(DataRootPaths::new(tmp.path().to_path_buf()));
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, (*paths).clone()));
        let leases = Arc::new(LeaseManager::new((*paths).clone(), repo.clone()));
        let supervisor = Arc::new(ProcessSupervisor::default());
        let engine = ChromiumEngine::new(
            Arc::clone(&paths),
            repo.clone(),
            Arc::clone(&leases),
            supervisor,
        );
        let fake_bin = tmp.path().join("chrome-fake.exe");
        fs::write(&fake_bin, b"fake-chrome").expect("write fake bin");
        TestChromiumEnv {
            tmp,
            paths,
            repo,
            leases,
            engine,
            fake_bin,
        }
    }

    fn seed_chromium_profile(repo: &SqliteStorageRepo, cdp_enabled: bool) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let hw = PresetCatalog::global().default_for_os(TargetOs::Windows);
        let profile = Profile {
            id,
            name: format!("Chr-{id}"),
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
            engine_kind: EngineKind::Chromium,
            cdp_enabled,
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
            engine_type: "chromium".to_string(),
            preset_id: hw.preset_id.clone(),
            target_os: hw.target_os,
            hardware: hw,
            network_policy: NetworkPolicy::default(),
            custom_overrides: json!({}),
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };
        repo.upsert_profile(&profile, &fp).expect("seed profile");
        id
    }

    fn base_request(
        profile_id: Uuid,
        kernel_binary_path: PathBuf,
        browser_data_dir: PathBuf,
    ) -> PrepareLaunchRequest {
        PrepareLaunchRequest {
            browser_theme_color: None,
            profile_id,
            kernel_binary_path,
            kernel_resources_dir: PathBuf::new(),
            browser_data_dir,
            startup_urls: vec!["https://example.com".to_string()],
            bridge_port: None,
            target_os: TargetOs::Windows,
            camou_config: json!({}),
            camou_prefs: None,
            engine_kind: EngineKind::Chromium,
            chromium_args: vec!["--fingerprint=seed-1".to_string()],
            extension_dirs: vec![],
            cdp_enabled: false,
            window_size: Some((1280, 720)),
        }
    }

    #[test]
    fn prepare_launch_cdp_disabled_omits_remote_debugging_flags() {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);
        let req = base_request(pid, env.fake_bin, bd.clone());

        let plan = env.engine.prepare_launch(&req).expect("prepare_launch");
        assert!(bd.is_dir(), "browser_data_dir must be created");
        assert_eq!(
            plan.env_vars,
            vec![
                ("GOOGLE_API_KEY".to_string(), "no".to_string()),
                ("GOOGLE_DEFAULT_CLIENT_ID".to_string(), "no".to_string()),
                ("GOOGLE_DEFAULT_CLIENT_SECRET".to_string(), "no".to_string()),
            ]
        );
        assert_eq!(plan.cdp_port, None);
        assert!(plan
            .args
            .contains(&format!("--user-data-dir={}", bd.to_string_lossy())));
        assert!(plan.args.contains(&"--no-first-run".to_string()));
        assert!(plan
            .args
            .contains(&"--no-default-browser-check".to_string()));
        assert!(plan
            .args
            .contains(&"--disable-background-networking".to_string()));
        assert!(plan.args.contains(&"--window-size=1280,720".to_string()));
        assert!(plan.args.contains(&"--fingerprint=seed-1".to_string()));
        assert_eq!(
            plan.args.last().map(String::as_str),
            Some("https://example.com")
        );
        assert!(plan
            .args
            .iter()
            .all(|a| !a.contains("--remote-debugging-port")
                && !a.contains("--remote-debugging-address")
                && !a.contains("--remote-allow-origins")));
    }

    #[test]
    fn prepare_launch_cdp_enabled_emits_loopback_port_zero_without_allow_origins_and_clears_stale()
    {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(&bd).expect("mkdir bd");
        let stale = bd.join(DEVTOOLS_ACTIVE_PORT_FILENAME);
        fs::write(&stale, b"9222\n/devtools/browser/stale").expect("write stale");

        let mut req = base_request(pid, env.fake_bin, bd);
        req.cdp_enabled = true;
        req.window_size = None; // Exercise resolve_launch_window_size fallback

        let plan = env.engine.prepare_launch(&req).expect("prepare_launch");
        assert!(!stale.exists(), "stale DevToolsActivePort must be removed");
        assert!(plan
            .args
            .contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(plan.args.contains(&"--remote-debugging-port=0".to_string()));
        assert!(plan
            .args
            .iter()
            .any(|a| a.starts_with("--window-size=") && a.contains(',')));
        assert!(
            plan.args
                .iter()
                .all(|a| !a.to_ascii_lowercase().contains("remote-allow-origins")),
            "NEVER emit --remote-allow-origins=*"
        );
    }

    #[test]
    fn prepare_launch_rejects_caller_injected_cdp_flags() {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);

        for forbidden in [
            "--remote-allow-origins=*",
            "--REMOTE-ALLOW-ORIGINS=https://evil.example",
            "--remote-debugging-port=9222",
            "--remote-debugging-port",
            "--remote-debugging-address=0.0.0.0",
            "-remote-allow-origins=*",
            "  --remote-debugging-port=0  ",
        ] {
            let mut req = base_request(pid, env.fake_bin.clone(), bd.clone());
            req.chromium_args = vec![forbidden.to_string()];
            let err = env
                .engine
                .prepare_launch(&req)
                .expect_err(&format!("must reject {forbidden}"));
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("forbidden_cdp_flag")
            );
        }
    }

    #[test]
    fn prepare_launch_joins_load_extension_dirs_and_rejects_commas() {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);
        let ext_a = env.tmp.path().join("ext_a");
        let ext_b = env.tmp.path().join("ext_b");
        fs::create_dir_all(&ext_a).expect("ext_a");
        fs::create_dir_all(&ext_b).expect("ext_b");

        let mut req = base_request(pid, env.fake_bin.clone(), bd.clone());
        req.extension_dirs = vec![ext_a.clone(), ext_b.clone()];
        let plan = env.engine.prepare_launch(&req).expect("prepare");
        let expected = format!(
            "--load-extension={},{}",
            ext_a.to_string_lossy(),
            ext_b.to_string_lossy()
        );
        assert!(plan.args.contains(&expected));

        // Comma inside path rejected to prevent --load-extension argument injection
        let mut bad_req = base_request(pid, env.fake_bin, bd);
        bad_req.extension_dirs = vec![env.tmp.path().join("ext,bad")];
        let err = env
            .engine
            .prepare_launch(&bad_req)
            .expect_err("comma must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("comma_in_path")
        );
    }

    #[test]
    fn headless_cookie_args_enforce_offline_sinkhole_and_loopback_cdp() {
        let dir = Path::new("/tmp/chr-cookie-test");
        let args = build_headless_cookie_args(dir);
        assert!(args.contains(&"--headless=new".to_string()));
        assert!(args.contains(&"--user-data-dir=/tmp/chr-cookie-test".to_string()));
        assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
        assert!(args.contains(&"--remote-debugging-port=0".to_string()));
        assert!(args.contains(&"--proxy-server=socks5://127.0.0.1:1".to_string()));
        assert!(
            args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string())
        );
        assert!(args.contains(&"--disable-quic".to_string()));
        assert!(args.iter().all(|a| !a.contains("--remote-allow-origins")));
    }

    #[test]
    fn cookie_snapshot_json_round_trips_and_enforces_size_limit() {
        let cookies = vec![
            NormalizedCookie {
                name: "auth".to_string(),
                value: "tok-123".to_string(),
                host: ".example.com".to_string(),
                path: "/".to_string(),
                expiry_secs: 1_900_000_000,
                is_secure: true,
                is_http_only: true,
                same_site: SAMESITE_STRICT,
                origin_attributes: String::new(),
                is_partitioned: true,
            },
            NormalizedCookie {
                name: "sess".to_string(),
                value: "abc".to_string(),
                host: "example.org".to_string(),
                path: "/account".to_string(),
                expiry_secs: 0,
                is_secure: false,
                is_http_only: false,
                same_site: SAMESITE_UNSET,
                origin_attributes: String::new(),
                is_partitioned: false,
            },
        ];

        let encoded = serialize_cookie_snapshot(&cookies).expect("serialize");
        let decoded = deserialize_cookie_snapshot(&encoded).expect("deserialize");
        assert_eq!(decoded, cookies);

        // Oversized buffer rejected before parsing
        let huge = vec![b' '; MAX_COOKIE_SNAPSHOT_BYTES + 1];
        let err = deserialize_cookie_snapshot(&huge).expect_err("oversized must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("cookie_snapshot_too_large")
        );

        // Wrong schema version rejected
        let bad_ver = br#"{"schema_version":99,"cookies":[]}"#;
        let ver_err = deserialize_cookie_snapshot(bad_ver).expect_err("bad version");
        assert_eq!(ver_err.code, ErrorCode::InvalidCookieFormat);
    }

    #[tokio::test]
    async fn resolve_endpoint_records_lease_cdp_port_and_live_cookie_api_works() {
        let env = setup_chromium_engine();
        let pid = seed_chromium_profile(&env.repo, true);
        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(&bd).expect("mkdir bd");

        // Trait methods explicitly direct callers to CDP cookie API
        assert_eq!(env.engine.engine_id(), "chromium");
        let trait_exp = BrowserEngine::export_cookies(&env.engine, &bd, CookieFormat::Json)
            .await
            .expect_err("trait export rejected");
        assert_eq!(trait_exp.code, ErrorCode::CookieDatabaseError);
        assert_eq!(
            trait_exp.params.get("reason").map(String::as_str),
            Some("use_cdp_cookie_api")
        );
        let trait_imp = BrowserEngine::import_cookies(
            &env.engine,
            &bd,
            CookieFormat::Json,
            CookieImportMode::Merge,
            "[]",
        )
        .await
        .expect_err("trait import rejected");
        assert_eq!(trait_imp.code, ErrorCode::CookieDatabaseError);
        assert_eq!(
            trait_imp.params.get("reason").map(String::as_str),
            Some("use_cdp_cookie_api")
        );

        // Running with cdp_enabled=false returns ProfileMustBeIdleForCookies(reason="cdp_disabled_while_running")
        let disabled_err = env
            .engine
            .export_cookies_cdp(pid, &env.fake_bin, &bd, true, false)
            .await
            .expect_err("cdp disabled must fail");
        assert_eq!(disabled_err.code, ErrorCode::ProfileMustBeIdleForCookies);
        assert_eq!(
            disabled_err.params.get("reason").map(String::as_str),
            Some("cdp_disabled_while_running")
        );

        // Acquire active lease and serve mock CDP socket
        let guard = env.leases.acquire(pid).expect("acquire lease");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let ws_path = "/devtools/browser/live-uuid";
        fs::write(
            bd.join(DEVTOOLS_ACTIVE_PORT_FILENAME),
            format!("{port}\n{ws_path}"),
        )
        .expect("write DevToolsActivePort");

        let (resolved_port, resolved_url) = env
            .engine
            .resolve_running_cdp_endpoint(&bd, Duration::from_secs(2))
            .await
            .expect("resolve endpoint");
        assert_eq!(resolved_port, port);
        assert_eq!(resolved_url, format!("ws://127.0.0.1:{port}{ws_path}"));
        assert_eq!(
            env.repo
                .get_lease(pid)
                .expect("get lease")
                .unwrap()
                .cdp_port,
            Some(port)
        );

        // Serve 2 consecutive connections: import_cookies_cdp then export_cookies_cdp
        let srv = tokio::spawn(async move {
            let mut bag: Vec<Value> = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut ws = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("ws accept");
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    let req: Value = serde_json::from_str(text.as_str()).expect("json");
                    let id = req["id"].as_u64().expect("id");
                    match req["method"].as_str().expect("method") {
                        "Storage.setCookies" => {
                            bag = req["params"]["cookies"].as_array().expect("arr").clone();
                            ws.send(Message::Text(
                                json!({ "id": id, "result": {} }).to_string().into(),
                            ))
                            .await
                            .expect("reply");
                        }
                        "Storage.getCookies" => {
                            ws.send(Message::Text(
                                json!({ "id": id, "result": { "cookies": bag } })
                                    .to_string()
                                    .into(),
                            ))
                            .await
                            .expect("reply");
                        }
                        other => panic!("unexpected live cdp method: {other}"),
                    }
                }
            }
        });

        let sample = vec![NormalizedCookie {
            name: "live_tok".to_string(),
            value: "v1".to_string(),
            host: "example.com".to_string(),
            path: "/".to_string(),
            expiry_secs: 1_900_000_000,
            is_secure: true,
            is_http_only: true,
            same_site: SAMESITE_LAX,
            origin_attributes: String::new(),
            is_partitioned: false,
        }];
        let count = env
            .engine
            .import_cookies_cdp(pid, &env.fake_bin, &bd, &sample, true, true)
            .await
            .expect("live import");
        assert_eq!(count, 1);

        let exported = env
            .engine
            .export_cookies_cdp(pid, &env.fake_bin, &bd, true, true)
            .await
            .expect("live export");
        assert_eq!(exported, sample);

        srv.await.expect("srv join");
        guard.release().expect("release");
    }

    #[test]
    fn prepare_launch_injects_proxy_guard_only_when_bridge_set_and_flag_absent() {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);

        let mut req = base_request(pid, env.fake_bin.clone(), bd.clone());
        req.bridge_port = Some(18080);
        let plan = env.engine.prepare_launch(&req).expect("prepare");
        assert!(plan
            .args
            .contains(&"--proxy-server=socks5://127.0.0.1:18080".to_string()));
        assert!(plan
            .args
            .contains(&"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string()));
        assert!(plan.args.contains(&"--disable-quic".to_string()));

        // When caller already passed --proxy-server=..., do NOT duplicate it
        let mut req_custom = base_request(pid, env.fake_bin, bd);
        req_custom.bridge_port = Some(18080);
        req_custom
            .chromium_args
            .push("--proxy-server=socks5://127.0.0.1:18080".to_string());
        let plan_custom = env.engine.prepare_launch(&req_custom).expect("prepare");
        assert_eq!(
            plan_custom
                .args
                .iter()
                .filter(|a| a.starts_with("--proxy-server="))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn replace_mode_invokes_storage_clear_cookies_before_set_cookies() {
        let env = setup_chromium_engine();
        let pid = Uuid::new_v4();
        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(&bd).expect("bd");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let ws_path = "/devtools/browser/replace-test";
        fs::write(
            bd.join(DEVTOOLS_ACTIVE_PORT_FILENAME),
            format!("{port}\n{ws_path}"),
        )
        .expect("write DevToolsActivePort");

        let srv = tokio::spawn(async move {
            let mut methods = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut ws = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("ws accept");
                while let Some(Ok(Message::Text(text))) = ws.next().await {
                    let req: Value = serde_json::from_str(text.as_str()).expect("json");
                    let id = req["id"].as_u64().expect("id");
                    let method = req["method"].as_str().expect("method").to_string();
                    methods.push(method);
                    ws.send(Message::Text(
                        json!({ "id": id, "result": {} }).to_string().into(),
                    ))
                    .await
                    .expect("reply");
                }
            }
            methods
        });

        let sample = vec![NormalizedCookie {
            name: "replaced".to_string(),
            value: "v2".to_string(),
            host: "example.net".to_string(),
            path: "/".to_string(),
            expiry_secs: 1_900_000_000,
            is_secure: true,
            is_http_only: false,
            same_site: SAMESITE_LAX,
            origin_attributes: String::new(),
            is_partitioned: false,
        }];
        let count = env
            .engine
            .import_cookies_cdp_with_mode(pid, &env.fake_bin, &bd, &sample, true, true, true)
            .await
            .expect("replace import");
        assert_eq!(count, 1);

        // Empty list with replace_existing=true MUST still clear existing cookies.
        let cleared = env
            .engine
            .import_cookies_cdp_with_mode(pid, &env.fake_bin, &bd, &[], true, true, true)
            .await
            .expect("replace empty clear");
        assert_eq!(cleared, 0);

        let methods = srv.await.expect("srv join");
        assert_eq!(
            methods,
            vec![
                "Storage.clearCookies",
                "Storage.setCookies",
                "Storage.clearCookies",
            ]
        );
    }

    #[test]
    fn prepare_launch_rejects_remote_debugging_pipe_flags() {
        let env = setup_chromium_engine();
        let bd = env.tmp.path().join("bd_pipe");
        fs::create_dir_all(&bd).expect("bd");

        for flag in ["--remote-debugging-pipe", "-remote-debugging-pipe"] {
            let req = PrepareLaunchRequest {
                browser_theme_color: None,
                profile_id: Uuid::new_v4(),
                kernel_binary_path: env.fake_bin.clone(),
                kernel_resources_dir: env.tmp.path().to_path_buf(),
                browser_data_dir: bd.clone(),
                startup_urls: vec![],
                bridge_port: None,
                target_os: TargetOs::Linux,
                camou_config: serde_json::json!({}),
                camou_prefs: None,
                engine_kind: EngineKind::Chromium,
                chromium_args: vec![flag.to_string()],
                extension_dirs: vec![],
                cdp_enabled: false,
                window_size: Some((1280, 720)),
            };
            let err = env.engine.prepare_launch(&req).unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("forbidden_cdp_flag")
            );
        }
    }
}
