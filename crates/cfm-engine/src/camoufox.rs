//! `CamoufoxEngine` implementing `cfm_domain::traits::BrowserEngine` verbatim plus high-level
//! launch orchestration (`F030`, `F031`), cookie idle-guard wrappers (`F032`), and lifecycle
//! controls (`stop_all`, `detach_all`, `set_kill_on_close_all`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cfm_domain::events::ProfileStatusChanged;
use cfm_domain::kernel_layout::{camoufox_layout_candidates, KernelLayout};
use cfm_domain::models::TargetOs;
use cfm_domain::models::{
    BrowserWindowPolicy, BrowserWindowSizeMode, CookieFormat, CookieImportMode, CookieImportStats,
    EngineKind, KernelRecord, LaunchPlan, PreflightReport, PrepareLaunchRequest, ProcessExitInfo,
    ProfileRuntimeStatus, ProxyHealthReport, ResolvedProxyUpstream, RunningInstance,
    BROWSER_WINDOW_MAX_HEIGHT, BROWSER_WINDOW_MAX_WIDTH, BROWSER_WINDOW_MIN_HEIGHT,
    BROWSER_WINDOW_MIN_WIDTH,
};
use cfm_domain::traits::{BrowserEngine, ExitCallback, StorageRepo};
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_fingerprint::{
    AssembleRequest, CoherenceChecker, FingerprintAssembler, PreflightInput, PreflightProxyState,
    PropertiesSchema, ProxyGeoInput,
};
use cfm_proxy::{ProxyBridgeServer, ProxyHealthChecker};
use cfm_storage::paths::DataRootPaths;
use chrono::Utc;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::cookies::FirefoxCookieStore;
use crate::env_chunk::{chunk_camou_config_for_host, chunk_camou_prefs_for_host};
use crate::lease::{
    probe_lock_file_nonblocking, validate_profile_ancestors_no_create, LeaseManager,
};
use crate::platform::{primary_monitor_logical_work_area, ScreenWorkArea};
use crate::process::{ProcessSupervisor, SpawnAttachments, StatusCallback};
use crate::user_js::{write_launch_user_js, write_linux_fontconfig};
use crate::window_geometry::{resolve_launch_window_size, sync_xulstore_window_geometry};

#[cfg(windows)]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(8);
#[cfg(not(windows))]
const DEFAULT_STOP_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Resolved executable, resources directory, and optional bundled uBO directory for a kernel.
/// Keeps `cfm-engine` strictly acyclic (zero dependency on `cfm-kernel`): the executable /
/// resources layout candidates come from the shared `cfm_domain::kernel_layout` single source
/// of truth that `cfm-kernel` also uses (new Camoucat names first, legacy Camoufox fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKernel {
    pub version: String,
    pub firefox_major: u32,
    pub binary_path: PathBuf,
    pub resources_dir: PathBuf,
    pub ubo_dir: Option<PathBuf>,
}

impl ResolvedKernel {
    /// Resolves a persisted [`KernelRecord`] under `<DATA_ROOT>/kernels/` with symlink
    /// containment validation matching `cfm-kernel`'s cross-platform layout.
    pub fn from_record(paths: &DataRootPaths, record: &KernelRecord) -> AppResult<Self> {
        let layout = select_host_kernel_layout(paths, record);
        Self::from_record_with_subpaths(
            paths,
            record,
            layout.binary_rel_path,
            layout.resources_rel_path,
        )
    }

    fn from_record_with_subpaths(
        paths: &DataRootPaths,
        record: &KernelRecord,
        bin_subpath: &str,
        resources_subpath: &str,
    ) -> AppResult<Self> {
        let outside_err = || {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "outside_data_root")
        };

        let kernel_dir = paths.resolve_relative_path(&record.dir_rel_path)?;
        let kernel_meta = fs::symlink_metadata(&kernel_dir).map_err(|_| {
            AppError::new(ErrorCode::KernelBinaryMissing)
                .with_param("path", kernel_dir.to_string_lossy().into_owned())
        })?;
        if kernel_meta.file_type().is_symlink() || !kernel_meta.file_type().is_dir() {
            return Err(outside_err());
        }

        let kernel_rel = paths.to_relative_path(&kernel_dir)?;
        if !kernel_rel.starts_with("kernels/") {
            return Err(outside_err());
        }
        let kernel_prefix = format!("{kernel_rel}/");

        // Validate every intermediate directory and leaf executable of `bin_subpath`
        let binary_path =
            validate_kernel_file_subpath(paths, &kernel_dir, &kernel_prefix, bin_subpath)?;

        // Validate every component of `resources_subpath` (e.g. macOS Camoufox.app/Contents/Resources)
        let resources_dir = if resources_subpath.is_empty() {
            kernel_dir.clone()
        } else {
            validate_kernel_resources_subpath(
                paths,
                &kernel_dir,
                &kernel_prefix,
                resources_subpath,
            )?
        };

        // Validate bundled uBO directory (explicit ubo_rel_path OR fallback `<resources>/addons/UBO`)
        let ubo_dir = if let Some(ref ubo_rel) = record.ubo_rel_path {
            let candidate = paths.resolve_relative_path(ubo_rel)?;
            let Some(rel_under_kernel) = ubo_rel.strip_prefix(&kernel_prefix) else {
                return Err(outside_err());
            };
            validate_optional_contained_dir(
                paths,
                &kernel_dir,
                &kernel_prefix,
                rel_under_kernel,
                &candidate,
            )?
        } else {
            let candidate = resources_dir.join("addons").join("UBO");
            validate_optional_contained_dir(
                paths,
                &resources_dir,
                &kernel_prefix,
                "addons/UBO",
                &candidate,
            )?
        };

        Ok(Self {
            version: record.version.clone(),
            firefox_major: record.firefox_major,
            binary_path,
            resources_dir,
            ubo_dir,
        })
    }
}

fn validate_kernel_file_subpath(
    paths: &DataRootPaths,
    kernel_dir: &Path,
    kernel_prefix: &str,
    subpath: &str,
) -> AppResult<PathBuf> {
    let outside_err = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root")
    };
    let parts: Vec<&str> = subpath.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = kernel_dir.to_path_buf();
    let last_idx = parts.len().saturating_sub(1);

    for (idx, comp) in parts.iter().enumerate() {
        cur.push(comp);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AppError::new(ErrorCode::KernelBinaryMissing).with_param(
                    "path",
                    kernel_dir.join(subpath).to_string_lossy().into_owned(),
                ));
            }
            Err(_) => {
                return Err(AppError::new(ErrorCode::KernelBinaryMissing)
                    .with_param("path", cur.to_string_lossy().into_owned()));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(outside_err());
        }
        if idx < last_idx {
            if !meta.file_type().is_dir() {
                return Err(outside_err());
            }
        } else if !meta.file_type().is_file() {
            return Err(outside_err());
        }
    }

    let bin_rel = paths.to_relative_path(&cur)?;
    if !bin_rel.starts_with(kernel_prefix) {
        return Err(outside_err());
    }
    Ok(cur)
}

fn validate_kernel_resources_subpath(
    paths: &DataRootPaths,
    kernel_dir: &Path,
    kernel_prefix: &str,
    resources_subpath: &str,
) -> AppResult<PathBuf> {
    let outside_err = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root")
    };
    let mut cur = kernel_dir.to_path_buf();
    let mut missing = false;
    for comp in resources_subpath.split('/').filter(|s| !s.is_empty()) {
        cur.push(comp);
        if missing {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_err());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing = true;
            }
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "symlink_metadata")
                    .with_param("path", cur.to_string_lossy().into_owned()));
            }
        }
    }

    let res_rel = paths.to_relative_path(&cur)?;
    if !res_rel.starts_with(kernel_prefix) {
        return Err(outside_err());
    }
    Ok(cur)
}

fn validate_optional_contained_dir(
    paths: &DataRootPaths,
    base_dir: &Path,
    kernel_prefix: &str,
    rel_subpath: &str,
    candidate: &Path,
) -> AppResult<Option<PathBuf>> {
    let outside_err = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root")
    };

    let mut cur = base_dir.to_path_buf();
    for comp in rel_subpath.split('/').filter(|s| !s.is_empty()) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_err());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(AppError::new(ErrorCode::IoError)
                    .with_param("operation", "symlink_metadata")
                    .with_param("path", cur.to_string_lossy().into_owned()));
            }
        }
    }

    let rel = paths.to_relative_path(candidate)?;
    if !rel.starts_with(kernel_prefix) {
        return Err(outside_err());
    }
    Ok(Some(candidate.to_path_buf()))
}

/// Picks the host kernel layout candidate to validate (strictly, fail-closed) for `record`.
///
/// Order: the first candidate whose executable and every intermediate component are plain
/// (non-symlinked) entries; otherwise the first candidate whose executable entry exists in any
/// form (so a symlinked binary surfaces the precise `outside_data_root` rejection); otherwise
/// the newest name (so `KernelBinaryMissing` reports the preferred path).
fn select_host_kernel_layout(paths: &DataRootPaths, record: &KernelRecord) -> KernelLayout {
    let candidates = camoufox_layout_candidates(TargetOs::host());
    let Ok(kernel_dir) = paths.resolve_relative_path(&record.dir_rel_path) else {
        return candidates[0];
    };
    let join = |rel: &str| {
        let mut p = kernel_dir.clone();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            p.push(seg);
        }
        p
    };
    let is_plain_regular_file = |rel: &str| {
        let mut cur = kernel_dir.clone();
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, seg) in segs.iter().enumerate() {
            cur.push(seg);
            let Ok(meta) = fs::symlink_metadata(&cur) else {
                return false;
            };
            if meta.file_type().is_symlink() {
                return false;
            }
            let last = idx + 1 == segs.len();
            if (last && !meta.file_type().is_file()) || (!last && !meta.file_type().is_dir()) {
                return false;
            }
        }
        !segs.is_empty()
    };
    candidates
        .iter()
        .find(|l| is_plain_regular_file(l.binary_rel_path))
        .or_else(|| {
            candidates
                .iter()
                .find(|l| fs::symlink_metadata(join(l.binary_rel_path)).is_ok())
        })
        .copied()
        .unwrap_or(candidates[0])
}

/// High-level profile launch request orchestrated by [`CamoufoxEngine::launch_profile`].
pub struct LaunchProfileRequest {
    pub profile_id: Uuid,
    pub resolved_kernel: Option<ResolvedKernel>,
    pub proxy_upstream: Option<ResolvedProxyUpstream>,
    pub proxy_checker: Option<Arc<ProxyHealthChecker>>,
    pub preflight_proxy_report: Option<ProxyHealthReport>,
    pub extra_addon_dirs: Vec<PathBuf>,
    pub strict_proxy_mode: Option<bool>,
    pub browser_window_policy: Option<BrowserWindowPolicy>,
    pub host_work_area: Option<ScreenWorkArea>,
    pub force_ignore_warnings: bool,
    /// Explicit opt-in to inject `extensions.update.enabled = false` into `user.js` and
    /// `CAMOU_PREFS` for this launch. Defaults to `false` (leaving Firefox behavior unchanged).
    pub disable_extension_auto_updates: bool,
    pub on_status: Option<StatusCallback>,
    pub on_exit: Option<ExitCallback>,
}

/// Output returned after a successful orchestrated profile launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchProfileResult {
    pub instance: RunningInstance,
    pub preflight: PreflightReport,
    pub filtered_keys: Vec<String>,
}

/// Pure-Rust Camoufox direct-drive engine (`BrowserEngine` implementation + orchestrator).
#[derive(Clone)]
pub struct CamoufoxEngine {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
    leases: Arc<LeaseManager>,
    supervisor: Arc<ProcessSupervisor>,
    grace_period: Duration,
    disable_extension_auto_updates: bool,
}

impl CamoufoxEngine {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>) -> Self {
        let leases = Arc::new(LeaseManager::new(paths.clone(), Arc::clone(&repo)));
        let supervisor = Arc::new(ProcessSupervisor::new(Arc::clone(leases.inspector())));
        Self::with_shared_runtime(paths, repo, leases, supervisor)
    }

    pub fn with_lease_manager(
        paths: DataRootPaths,
        repo: Arc<dyn StorageRepo>,
        leases: Arc<LeaseManager>,
    ) -> Self {
        let supervisor = Arc::new(ProcessSupervisor::new(Arc::clone(leases.inspector())));
        Self::with_shared_runtime(paths, repo, leases, supervisor)
    }

    /// Constructs a [`CamoufoxEngine`] sharing an existing [`LeaseManager`] and
    /// [`ProcessSupervisor`] (so `cfm-app` can coordinate Camoufox and Chromium under one pool).
    pub fn with_shared_runtime(
        paths: DataRootPaths,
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
            disable_extension_auto_updates: false,
        }
    }

    pub fn with_grace_period(mut self, grace_period: Duration) -> Self {
        self.grace_period = grace_period;
        self
    }

    /// Explicit opt-in to disable Firefox silent background extension auto-updates
    /// (`extensions.update.enabled = false` in `user.js` and `CAMOU_PREFS`). Defaults to `false`.
    pub fn with_disable_extension_auto_updates(mut self, disable: bool) -> Self {
        self.disable_extension_auto_updates = disable;
        self
    }

    pub fn lease_manager(&self) -> &Arc<LeaseManager> {
        &self.leases
    }

    pub fn supervisor(&self) -> &ProcessSupervisor {
        &self.supervisor
    }

    pub fn shared_supervisor(&self) -> &Arc<ProcessSupervisor> {
        &self.supervisor
    }

    /// Full 11-step `F031` launch orchestration with RAII rollback on ANY failure:
    /// Lease -> Profile/Fingerprint -> Kernel -> Proxy Preflight -> Coherence Preflight ->
    /// Loopback Bridge -> Fingerprint Assemble -> `prepare_launch` ->
    /// Spawn + Bind Child + Emit `Running` (synchronously before supervisor task) ->
    /// `record_profile_launch` (ONCE).
    pub async fn launch_profile(
        &self,
        req: LaunchProfileRequest,
    ) -> AppResult<LaunchProfileResult> {
        self.launch_profile_with_egress(req, None, None).await
    }

    /// Variant of [`Self::launch_profile`] attaching an optional Rust network-layer
    /// [`cfm_proxy::EgressPolicy`] (enforced on both proxied and direct-mode launches).
    pub async fn launch_profile_with_egress(
        &self,
        req: LaunchProfileRequest,
        egress_policy: Option<cfm_proxy::EgressPolicy>,
        on_egress_blocked: Option<cfm_proxy::EgressBlockedCallback>,
    ) -> AppResult<LaunchProfileResult> {
        // Step 1: Acquire exclusive dual lease (profile.lock + SQLite profile_leases)
        let lease_guard = self.leases.acquire(req.profile_id)?;
        let on_status = req.on_status.clone();
        let mut emitted_in_progress = false;

        let fail = |err: AppError, emitted: bool, cb: &Option<StatusCallback>| -> AppError {
            if emitted {
                emit_status(
                    cb,
                    req.profile_id,
                    ProfileRuntimeStatus::Idle,
                    Some(err.clone()),
                );
            }
            err
        };

        // Step 2: Load Profile & ProfileFingerprint
        let profile = match self.repo.get_profile(req.profile_id) {
            Ok(Some(p)) if p.deleted_at.is_none() => p,
            Ok(Some(_)) => {
                return Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", req.profile_id.to_string()));
            }
            Ok(None) => {
                return Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", req.profile_id.to_string()));
            }
            Err(err) => return Err(err),
        };

        let fingerprint = match self.repo.get_profile_fingerprint(req.profile_id) {
            Ok(Some(fp)) => fp,
            Ok(None) => {
                return Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", req.profile_id.to_string()));
            }
            Err(err) => return Err(err),
        };

        // Step 3: Resolve kernel binary, resources dir, uBO dir & properties.json schema
        let kernel = match req.resolved_kernel {
            Some(k) => {
                validate_regular_executable(&k.binary_path)?;
                k
            }
            None => self.resolve_profile_kernel(profile.kernel_version.as_deref())?,
        };
        let schema = PropertiesSchema::load_from_kernel_path(&kernel.resources_dir);

        // Step 4: Effective strict_proxy_mode & default browser window policy
        let global_strict_proxy = match req.strict_proxy_mode {
            Some(v) => v,
            None => self.load_global_strict_proxy_setting()?,
        };
        let window_policy = match req.browser_window_policy {
            Some(p) => p,
            None => self.load_browser_window_policy()?,
        };
        let host_work_area = req
            .host_work_area
            .or_else(primary_monitor_logical_work_area);

        // Step 5: Proxy preflight check
        let mut live_proxy_report: Option<ProxyHealthReport> = None;
        let mut cached_proxy_geo: Option<ProxyGeoInput> = None;
        let mut proxy_host_port: Option<(String, u16)> = None;
        let mut auth_failed = false;
        let mut unreachable = false;
        let mut unchecked_node = None;

        if let Some(proxy_id) = profile.proxy_id {
            emit_status(
                &on_status,
                req.profile_id,
                ProfileRuntimeStatus::CheckingProxy,
                None,
            );
            emitted_in_progress = true;

            let proxy_node = match self.repo.get_proxy(proxy_id) {
                Ok(Some(node)) if node.deleted_at.is_none() => node,
                Ok(_) => {
                    return Err(fail(
                        AppError::new(ErrorCode::ProxyNotFound)
                            .with_param("proxy_id", proxy_id.to_string()),
                        emitted_in_progress,
                        &on_status,
                    ));
                }
                Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
            };

            if req.proxy_upstream.is_none() {
                return Err(fail(
                    AppError::new(ErrorCode::ProxyNotFound)
                        .with_param("proxy_id", proxy_id.to_string()),
                    emitted_in_progress,
                    &on_status,
                ));
            }

            proxy_host_port = Some((proxy_node.host.clone(), proxy_node.port));
            if has_node_cached_geo(&proxy_node) {
                cached_proxy_geo = Some(ProxyGeoInput::from(&proxy_node));
            }

            if let Some(report) = req.preflight_proxy_report {
                if report.health_status == cfm_domain::models::ProxyHealthStatus::Error {
                    unreachable = true;
                } else {
                    live_proxy_report = Some(report);
                }
            } else if let Some(checker) = req.proxy_checker {
                match checker.check_proxy(proxy_id, None).await {
                    Ok(report) => {
                        if report.health_status == cfm_domain::models::ProxyHealthStatus::Error {
                            unreachable = true;
                        } else {
                            live_proxy_report = Some(report);
                        }
                    }
                    Err(err) if err.code == ErrorCode::ProxyAuthFailed => {
                        auth_failed = true;
                    }
                    Err(err) if err.code == ErrorCode::ProxyUnreachable => {
                        unreachable = true;
                    }
                    Err(err) if err.code == ErrorCode::GeoIpLookupFailed => {
                        if cached_proxy_geo.is_some() {
                            tracing::warn!(
                                profile_id = %req.profile_id,
                                "remote GeoIP endpoints failed on reachable proxy; continuing with cached GeoIP while keeping ProxyBridgeServer active"
                            );
                        } else if !req.force_ignore_warnings {
                            return Err(fail(err, emitted_in_progress, &on_status));
                        } else {
                            tracing::warn!(
                                profile_id = %req.profile_id,
                                "bypassing GeoIpLookupFailed under force_ignore_warnings; keeping ProxyBridgeServer active"
                            );
                        }
                    }
                    Err(err) => {
                        // VaultLocked, DatabaseError, etc. are hard non-ignorable failures
                        return Err(fail(err, emitted_in_progress, &on_status));
                    }
                }
            } else {
                unchecked_node = Some(proxy_node);
            }
        }

        let proxy_state = if let Some((ref host, port)) = proxy_host_port {
            if auth_failed {
                PreflightProxyState::AuthFailed { host, port }
            } else if unreachable {
                PreflightProxyState::Unreachable { host, port }
            } else if let Some(ref report) = live_proxy_report {
                if report.health_status == cfm_domain::models::ProxyHealthStatus::Unchecked {
                    PreflightProxyState::Unchecked {
                        host,
                        port,
                        cached_geo: Some(ProxyGeoInput::from(report)),
                    }
                } else {
                    PreflightProxyState::Healthy {
                        host,
                        port,
                        geo: ProxyGeoInput::from(report),
                    }
                }
            } else if let Some(ref node) = unchecked_node {
                PreflightProxyState::from_proxy_node(node)
            } else {
                PreflightProxyState::Unchecked {
                    host,
                    port,
                    cached_geo: cached_proxy_geo.clone(),
                }
            }
        } else {
            PreflightProxyState::NoProxy
        };

        let resolved_state_label = match &proxy_state {
            PreflightProxyState::NoProxy => "NoProxy",
            PreflightProxyState::Healthy { .. } => "Healthy",
            PreflightProxyState::Unchecked { .. } => "Unchecked",
            PreflightProxyState::Unreachable { .. } => "Unreachable",
            PreflightProxyState::AuthFailed { .. } => "AuthFailed",
        };
        tracing::debug!(
            target: "cfm_engine::camoufox",
            profile_id = %req.profile_id,
            has_cached_geo = cached_proxy_geo.is_some(),
            resolved_proxy_state = resolved_state_label,
            force_ignore_warnings = req.force_ignore_warnings,
            "camoufox preflight proxy state resolved"
        );

        // Step 6: Coherence & schema preflight (hard blockers NEVER bypassed by force_ignore_warnings!)
        let preflight_result = CoherenceChecker::validate_preflight_with_schema(
            &PreflightInput {
                profile_id: req.profile_id,
                fingerprint: &fingerprint,
                global_strict_proxy,
                proxy_state,
            },
            &schema,
        );

        if preflight_result.should_block_launch(req.force_ignore_warnings) {
            let primary_err = preflight_result
                .blocking_errors
                .iter()
                .find(|i| !i.force_ignorable)
                .or_else(|| preflight_result.blocking_errors.first())
                .map(|i| i.error.clone())
                .unwrap_or_else(|| {
                    AppError::new(ErrorCode::InternalError).with_param("detail", "preflight_failed")
                });
            tracing::warn!(
                target: "cfm_engine::camoufox",
                profile_id = %req.profile_id,
                resolved_proxy_state = resolved_state_label,
                blocking_code = primary_err.code.as_str(),
                "camoufox launch blocked by preflight"
            );
            return Err(fail(primary_err, emitted_in_progress, &on_status));
        }

        // Step 7: Emit Starting and spin up per-profile loopback ProxyBridgeServer (Kill-Switch!)
        emit_status(
            &on_status,
            req.profile_id,
            ProfileRuntimeStatus::Starting,
            None,
        );
        emitted_in_progress = true;

        let mut bridge: Option<ProxyBridgeServer> = None;
        let mut bridge_port: Option<u16> = None;
        if profile.proxy_id.is_some() {
            if let Some(upstream) = req.proxy_upstream {
                let bridge_cfg = cfm_proxy::ProxyBridgeConfig {
                    // Browser pages open 6-12 parallel sockets at once; tolerate brief 4G/residential
                    // proxy rotations while keeping ZERO direct host fallback and 1-hit auth kill.
                    max_consecutive_upstream_failures: 15,
                    egress_policy,
                    on_egress_blocked,
                    ..cfm_proxy::ProxyBridgeConfig::default()
                };
                let server = match ProxyBridgeServer::start_with_config(
                    upstream,
                    CancellationToken::new(),
                    bridge_cfg,
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
                };
                bridge_port = Some(server.local_port());
                bridge = Some(server);
            }
        } else if let Some(policy) = egress_policy.filter(cfm_proxy::EgressPolicy::has_domain_rules)
        {
            let server = match ProxyBridgeServer::start_direct_egress_firewall(
                policy,
                on_egress_blocked,
                CancellationToken::new(),
            )
            .await
            {
                Ok(s) => s,
                Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
            };
            bridge_port = Some(server.local_port());
            bridge = Some(server);
        }

        // Step 8: Assemble CAMOU_CONFIG + CAMOU_PREFS
        let live_geo = live_proxy_report.as_ref().map(ProxyGeoInput::from);
        let effective_proxy_geo = live_geo.as_ref().or(cached_proxy_geo.as_ref());

        let assembled = match FingerprintAssembler::assemble_with_schema(
            &AssembleRequest {
                fingerprint: &fingerprint,
                kernel_firefox_major: Some(kernel.firefox_major),
                kernel_resources_dir: Some(&kernel.resources_dir),
                ubo_addon_dir: kernel.ubo_dir.as_deref(),
                ubo_enabled: profile.ubo_enabled,
                mounted_extension_dirs: &req.extra_addon_dirs,
                proxy_geo: effective_proxy_geo,
            },
            &schema,
        ) {
            Ok(a) => a,
            Err(err) => {
                if let Some(b) = bridge.take() {
                    b.shutdown().await;
                }
                return Err(fail(err, emitted_in_progress, &on_status));
            }
        };

        let disable_ext_updates =
            self.disable_extension_auto_updates || req.disable_extension_auto_updates;
        let mut prefs_map = serde_json::Map::new();
        if let Some(ref lang) = assembled.resolved_network.navigator_language {
            prefs_map.insert("intl.locale.requested".to_string(), json!(lang));
        }
        if disable_ext_updates {
            prefs_map.insert("extensions.update.enabled".to_string(), json!(false));
        }
        let camou_prefs = if prefs_map.is_empty() {
            None
        } else {
            Some(serde_json::Value::Object(prefs_map))
        };

        let target_window_size = resolve_launch_window_size(
            window_policy,
            host_work_area,
            &fingerprint.hardware.properties,
            &assembled.camou_config,
        );

        // Step 9: Prepare LaunchPlan (writes user.js, Linux FONTCONFIG_FILE, chunks env vars)
        let browser_data_dir = self.paths.profile_browser_data_dir(req.profile_id);
        let plan = match self
            .prepare_launch(PrepareLaunchRequest {
                profile_id: req.profile_id,
                kernel_binary_path: kernel.binary_path,
                kernel_resources_dir: kernel.resources_dir,
                browser_data_dir,
                browser_theme_color: profile.browser_theme_color,
                startup_urls: profile.startup_urls,
                bridge_port,
                target_os: fingerprint.target_os,
                camou_config: assembled.camou_config,
                camou_prefs,
                engine_kind: EngineKind::Camoufox,
                chromium_args: Vec::new(),
                extension_dirs: Vec::new(),
                cdp_enabled: false,
                window_size: None,
            })
            .await
        {
            Ok(p) => p,
            Err(err) => {
                if let Some(b) = bridge.take() {
                    b.shutdown().await;
                }
                return Err(fail(err, emitted_in_progress, &on_status));
            }
        };

        // Apply default browser window size via Firefox's native xulstore.json (skipped when
        // explicit custom_overrides window size keys are set, or when remember_geometry is ON
        // and the profile already has saved window dimensions).
        if let Some(window_size) = target_window_size {
            if let Err(err) = sync_xulstore_window_geometry(
                &plan.browser_data_dir,
                window_size,
                window_policy.remember_geometry,
            ) {
                if let Some(b) = bridge.take() {
                    b.shutdown().await;
                }
                return Err(fail(err, emitted_in_progress, &on_status));
            }
        }

        // Step 10: Spawn child, transfer bridge + lease_guard ownership, and bind child PID
        let instance = match self
            .supervisor
            .spawn_with_attachments(
                plan,
                SpawnAttachments {
                    engine_kind: EngineKind::Camoufox,
                    bridge,
                    lease: Some(lease_guard),
                    on_status: on_status.clone(),
                    on_exit: req.on_exit,
                },
            )
            .await
        {
            Ok(inst) => inst,
            Err(err) => return Err(fail(err, emitted_in_progress, &on_status)),
        };

        // Step 11: Record launch stats ONCE (never again on exit).
        // Note: `ProfileRuntimeStatus::Running` was already emitted synchronously inside
        // `spawn_with_attachments` strictly before spawning the exit supervisor task.
        if let Err(err) = self
            .repo
            .record_profile_launch(req.profile_id, instance.started_at)
        {
            tracing::warn!(
                profile_id = %req.profile_id,
                error_code = err.code.as_str(),
                "failed to record profile launch stats"
            );
        }

        let filtered_keys: Vec<String> =
            assembled.filtered_keys.into_iter().map(|d| d.key).collect();
        let preflight = preflight_result.to_domain_report(filtered_keys.clone());

        Ok(LaunchProfileResult {
            instance,
            preflight,
            filtered_keys,
        })
    }

    /// Stops all currently running profiles and awaits complete teardown.
    pub async fn stop_all(&self) -> AppResult<()> {
        self.supervisor.stop_all(self.grace_period).await
    }

    /// Detaches all running browsers without terminating them ("Keep browsers running").
    pub async fn detach_all(&self) -> AppResult<()> {
        self.supervisor.detach_all().await
    }

    /// Lists all currently running profile IDs supervised by this engine.
    pub async fn running_profile_ids(&self) -> Vec<Uuid> {
        self.supervisor.running_profile_ids().await
    }

    /// Toggles Windows Job Object `KILL_ON_JOB_CLOSE` across all active profiles.
    pub async fn set_kill_on_close_all(&self, enabled: bool) -> AppResult<()> {
        self.supervisor.set_kill_on_close_all(enabled).await
    }

    /// Waits for `profile_id` to finish exiting and returns its [`ProcessExitInfo`].
    pub async fn wait_for_exit(&self, profile_id: Uuid) -> AppResult<ProcessExitInfo> {
        self.supervisor.wait_for_exit(profile_id).await
    }

    /// High-level cookie import enforcing strict `Idle` guard and ancestor symlink containment
    /// on `profile_id`.
    pub async fn import_profile_cookies(
        &self,
        profile_id: Uuid,
        format: CookieFormat,
        mode: CookieImportMode,
        payload: &str,
    ) -> AppResult<CookieImportStats> {
        self.ensure_profile_idle_for_cookies(profile_id).await?;
        validate_profile_ancestors_no_create(&self.paths, profile_id, true)?;
        let browser_data_dir = self.paths.profile_browser_data_dir(profile_id);
        let payload_owned = payload.to_string();
        tokio::task::spawn_blocking(move || {
            FirefoxCookieStore::import_cookies(&browser_data_dir, format, mode, &payload_owned)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "cookie_task_join_failed")
        })?
    }

    /// High-level cookie export enforcing strict `Idle` guard and ancestor symlink containment
    /// on `profile_id` without creating missing directories.
    pub async fn export_profile_cookies(
        &self,
        profile_id: Uuid,
        format: CookieFormat,
    ) -> AppResult<String> {
        self.ensure_profile_idle_for_cookies(profile_id).await?;
        validate_profile_ancestors_no_create(&self.paths, profile_id, true)?;
        let browser_data_dir = self.paths.profile_browser_data_dir(profile_id);
        tokio::task::spawn_blocking(move || {
            FirefoxCookieStore::export_cookies(&browser_data_dir, format)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "cookie_task_join_failed")
        })?
    }

    async fn ensure_profile_idle_for_cookies(&self, profile_id: Uuid) -> AppResult<()> {
        if self.supervisor.is_profile_active(profile_id).await {
            return Err(AppError::new(ErrorCode::ProfileMustBeIdleForCookies)
                .with_param("profile_id", profile_id.to_string()));
        }
        self.leases
            .ensure_idle(profile_id, ErrorCode::ProfileMustBeIdleForCookies)
    }

    async fn ensure_browser_dir_idle_for_cookies(&self, browser_data_dir: &Path) -> AppResult<()> {
        if self
            .supervisor
            .is_browser_data_dir_active(browser_data_dir)
            .await
        {
            let pid_str = infer_profile_uuid(browser_data_dir)
                .map(|u| u.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            return Err(AppError::new(ErrorCode::ProfileMustBeIdleForCookies)
                .with_param("profile_id", pid_str));
        }

        let inferred_uuid = infer_profile_uuid(browser_data_dir);
        if let Some(profile_id) = inferred_uuid {
            self.leases
                .ensure_idle(profile_id, ErrorCode::ProfileMustBeIdleForCookies)?;
            if browser_data_dir == self.paths.profile_browser_data_dir(profile_id) {
                validate_profile_ancestors_no_create(&self.paths, profile_id, true)?;
            }
        }

        if let Some(parent) = browser_data_dir.parent() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "path")
                        .with_param("reason", "outside_data_root"));
                }
            }
            let sibling_lock = parent.join("profile.lock");
            let _ = probe_lock_file_nonblocking(
                &sibling_lock,
                inferred_uuid,
                ErrorCode::ProfileMustBeIdleForCookies,
            )?;
        }

        Ok(())
    }

    fn resolve_profile_kernel(&self, pinned_version: Option<&str>) -> AppResult<ResolvedKernel> {
        let record = match pinned_version.map(str::trim).filter(|s| !s.is_empty()) {
            Some(version) => self.repo.get_kernel(version)?.ok_or_else(|| {
                AppError::new(ErrorCode::KernelNotFound)
                    .with_param("version", version.to_string())
                    .with_param("engine", EngineKind::Camoufox.as_str())
            })?,
            None => self
                .repo
                .get_active_kernel_for_engine(EngineKind::Camoufox)?
                .ok_or_else(|| {
                    AppError::new(ErrorCode::KernelNotInstalled)
                        .with_param("engine", EngineKind::Camoufox.as_str())
                })?,
        };
        ResolvedKernel::from_record(&self.paths, &record)
    }

    fn load_global_strict_proxy_setting(&self) -> AppResult<bool> {
        match self.repo.get_setting_raw("strict_proxy_mode")? {
            Some(raw) => Ok(serde_json::from_str::<bool>(&raw).unwrap_or(false)),
            None => Ok(false),
        }
    }

    fn load_browser_window_policy(&self) -> AppResult<BrowserWindowPolicy> {
        let mut policy = BrowserWindowPolicy::default();
        if let Some(raw) = self.repo.get_setting_raw("browser_window_mode")? {
            if let Ok(mode) = serde_json::from_str::<BrowserWindowSizeMode>(&raw) {
                policy.mode = mode;
            }
        }
        if let Some(raw) = self.repo.get_setting_raw("browser_window_width")? {
            if let Ok(w) = serde_json::from_str::<u32>(&raw) {
                if (BROWSER_WINDOW_MIN_WIDTH..=BROWSER_WINDOW_MAX_WIDTH).contains(&w) {
                    policy.custom_width = w;
                }
            }
        }
        if let Some(raw) = self.repo.get_setting_raw("browser_window_height")? {
            if let Ok(h) = serde_json::from_str::<u32>(&raw) {
                if (BROWSER_WINDOW_MIN_HEIGHT..=BROWSER_WINDOW_MAX_HEIGHT).contains(&h) {
                    policy.custom_height = h;
                }
            }
        }
        if let Some(raw) = self.repo.get_setting_raw("remember_window_geometry")? {
            if let Ok(remember) = serde_json::from_str::<bool>(&raw) {
                policy.remember_geometry = remember;
            }
        }
        Ok(policy)
    }
}

#[async_trait]
impl BrowserEngine for CamoufoxEngine {
    fn engine_id(&self) -> &'static str {
        "camoufox"
    }

    async fn prepare_launch(&self, req: PrepareLaunchRequest) -> Result<LaunchPlan, AppError> {
        validate_regular_executable(&req.kernel_binary_path)?;

        let validated_urls = validate_startup_urls(&req.startup_urls)?;

        let disable_ext_updates = self.disable_extension_auto_updates
            || prefs_disable_extension_auto_updates(req.camou_prefs.as_ref());

        // Write controlled user.js (idempotent managed block, symlink-safe)
        let theme_ready = match crate::browser_theme::firefox(
            &req.browser_data_dir,
            req.browser_theme_color.as_deref(),
        ) {
            Ok(()) => req.browser_theme_color.is_some(),
            Err(error) => {
                tracing::warn!(code = ?error.code, "Could not apply Firefox window theme");
                false
            }
        };
        write_launch_user_js(
            &req.browser_data_dir,
            req.bridge_port,
            disable_ext_updates,
            theme_ready,
        )?;

        // Chunk CAMOU_CONFIG_1..N and optional CAMOU_PREFS_1..N for the HOST OS
        let mut env_vars = Vec::new();
        env_vars.push(("MOZ_NEW_INSTANCE".to_string(), "1".to_string()));
        env_vars.extend(chunk_camou_config_for_host(&req.camou_config)?);
        let effective_prefs =
            merge_disable_ext_updates_pref(req.camou_prefs, self.disable_extension_auto_updates);
        if let Some(ref prefs) = effective_prefs {
            env_vars.extend(chunk_camou_prefs_for_host(prefs)?);
        }

        // Linux FONTCONFIG_FILE generation (sibling <profile_dir>/fontconfig.conf)
        if cfg!(target_os = "linux") {
            let fontconfig_path = req
                .browser_data_dir
                .parent()
                .map(|p| p.join("fontconfig.conf"))
                .unwrap_or_else(|| req.browser_data_dir.join("fontconfig.conf"));
            if let Some(written) =
                write_linux_fontconfig(&req.kernel_resources_dir, req.target_os, &fontconfig_path)?
            {
                env_vars.push((
                    "FONTCONFIG_FILE".to_string(),
                    written.to_string_lossy().into_owned(),
                ));
            }
        }

        // CLI arguments: NEVER pass CAMOU_CONFIG / CAMOU_PREFS via CLI args
        let args = build_launch_args_for_os(
            cfg!(target_os = "windows"),
            &req.browser_data_dir,
            validated_urls,
        );

        Ok(LaunchPlan {
            profile_id: req.profile_id,
            executable: req.kernel_binary_path,
            args,
            env_vars,
            browser_data_dir: req.browser_data_dir,
            bridge_port: req.bridge_port,
            cdp_port: None,
        })
    }

    async fn spawn(&self, plan: LaunchPlan) -> Result<RunningInstance, AppError> {
        self.supervisor
            .spawn_with_attachments(plan, SpawnAttachments::for_engine(EngineKind::Camoufox))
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
        browser_data_dir: &Path,
        format: CookieFormat,
        mode: CookieImportMode,
        payload: &str,
    ) -> Result<CookieImportStats, AppError> {
        self.ensure_browser_dir_idle_for_cookies(browser_data_dir)
            .await?;
        let dir_owned = browser_data_dir.to_path_buf();
        let payload_owned = payload.to_string();
        tokio::task::spawn_blocking(move || {
            FirefoxCookieStore::import_cookies(&dir_owned, format, mode, &payload_owned)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "cookie_task_join_failed")
        })?
    }

    async fn export_cookies(
        &self,
        browser_data_dir: &Path,
        format: CookieFormat,
    ) -> Result<String, AppError> {
        self.ensure_browser_dir_idle_for_cookies(browser_data_dir)
            .await?;
        let dir_owned = browser_data_dir.to_path_buf();
        tokio::task::spawn_blocking(move || FirefoxCookieStore::export_cookies(&dir_owned, format))
            .await
            .map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "cookie_task_join_failed")
            })?
    }
}

/// Validates startup URLs strictly against Firefox CLI flag injection (`-`/`--`) and
/// unsupported schemes (`http://`, `https://`, `about:` only).
pub fn validate_startup_urls(urls: &[String]) -> AppResult<Vec<String>> {
    let mut validated = Vec::new();
    for raw in urls {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "startup_urls")
                .with_param("reason", "invalid_url"));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('-') {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "startup_urls")
                .with_param("reason", "flag_injection"));
        }
        let lower = trimmed.to_ascii_lowercase();
        let allowed_scheme = lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("about:");
        if !allowed_scheme {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "startup_urls")
                .with_param("reason", "invalid_url_scheme"));
        }
        if let Some(about_target) = lower.strip_prefix("about:") {
            if about_target.trim().is_empty()
                || about_target.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "startup_urls")
                    .with_param("reason", "invalid_url"));
            }
        } else {
            url::Url::parse(trimmed).map_err(|_| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "startup_urls")
                    .with_param("reason", "invalid_url")
            })?;
        }
        validated.push(trimmed.to_string());
    }
    Ok(validated)
}

fn prefs_disable_extension_auto_updates(prefs: Option<&serde_json::Value>) -> bool {
    prefs
        .and_then(serde_json::Value::as_object)
        .and_then(|map| map.get("extensions.update.enabled"))
        .and_then(serde_json::Value::as_bool)
        == Some(false)
}

fn merge_disable_ext_updates_pref(
    prefs: Option<serde_json::Value>,
    disable_from_engine: bool,
) -> Option<serde_json::Value> {
    if !disable_from_engine {
        return prefs;
    }
    match prefs {
        Some(serde_json::Value::Object(mut map)) => {
            map.entry("extensions.update.enabled".to_string())
                .or_insert_with(|| json!(false));
            Some(serde_json::Value::Object(map))
        }
        Some(other) => Some(other),
        None => Some(json!({ "extensions.update.enabled": false })),
    }
}

pub(crate) fn validate_regular_executable(path: &Path) -> AppResult<()> {
    if path.as_os_str().is_empty() {
        return Err(AppError::new(ErrorCode::KernelBinaryMissing).with_param("path", ""));
    }
    let meta = fs::symlink_metadata(path).map_err(|_| {
        AppError::new(ErrorCode::KernelBinaryMissing)
            .with_param("path", path.to_string_lossy().into_owned())
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::new(ErrorCode::KernelBinaryMissing)
            .with_param("path", path.to_string_lossy().into_owned()));
    }
    Ok(())
}

pub(crate) fn infer_profile_uuid(browser_data_dir: &Path) -> Option<Uuid> {
    let parent_name = browser_data_dir.parent()?.file_name()?.to_str()?;
    Uuid::parse_str(parent_name).ok()
}

fn has_node_cached_geo(node: &cfm_domain::models::ProxyNode) -> bool {
    node.last_exit_ip.is_some()
        || node.last_country.is_some()
        || node.last_timezone.is_some()
        || (node.last_latitude.is_some() && node.last_longitude.is_some())
}

fn emit_status(
    cb: &Option<StatusCallback>,
    profile_id: Uuid,
    status: ProfileRuntimeStatus,
    error: Option<AppError>,
) {
    if let Some(callback) = cb {
        callback(ProfileStatusChanged {
            profile_id,
            status,
            exit_code: None,
            error,
            timestamp: Utc::now().timestamp_millis(),
        });
    }
}

/// Builds the Camoufox CLI argument vector for the target host OS.
///
/// On Windows, Firefox/Camoufox ships with its Launcher Process enabled by default:
/// without `-wait-for-browser`, the initial `camoufox.exe` process spawns the real
/// browser process and immediately exits with code `0`, which causes
/// [`ProcessSupervisor`](crate::process::ProcessSupervisor) to tear down the Windows
/// Job Object and kill the newly spawned browser before its window appears.
/// Passing `-wait-for-browser` and `-foreground` matches Playwright / Mozilla `mach run`
/// semantics so the launcher waits for the real browser and forwards its exit code.
pub(crate) fn build_launch_args_for_os(
    is_windows: bool,
    browser_data_dir: &Path,
    validated_urls: Vec<String>,
) -> Vec<String> {
    let extra = if is_windows { 6 } else { 4 };
    let mut args = Vec::with_capacity(extra + validated_urls.len());
    args.push("-profile".to_string());
    args.push(browser_data_dir.to_string_lossy().into_owned());
    args.push("-new-instance".to_string());
    args.push("-no-remote".to_string());
    if is_windows {
        args.push("-wait-for-browser".to_string());
        args.push("-foreground".to_string());
    }
    args.extend(validated_urls);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_launch_args_include_wait_for_browser_and_foreground_before_urls() {
        let dir = Path::new("/tmp/prof/browser_data");
        let urls = vec!["https://example.com".to_string()];

        let win_args = build_launch_args_for_os(true, dir, urls.clone());
        assert_eq!(
            win_args,
            vec![
                "-profile",
                "/tmp/prof/browser_data",
                "-new-instance",
                "-no-remote",
                "-wait-for-browser",
                "-foreground",
                "https://example.com",
            ]
        );

        let posix_args = build_launch_args_for_os(false, dir, urls);
        assert_eq!(
            posix_args,
            vec![
                "-profile",
                "/tmp/prof/browser_data",
                "-new-instance",
                "-no-remote",
                "https://example.com",
            ]
        );
    }

    #[test]
    fn startup_url_validator_blocks_flag_injection_and_unsupported_schemes() {
        let ok = validate_startup_urls(&[
            "  https://example.com/path ".into(),
            "about:blank".into(),
            "about:preferences#privacy".into(),
            "   ".into(),
        ])
        .expect("valid urls");
        assert_eq!(
            ok,
            vec![
                "https://example.com/path",
                "about:blank",
                "about:preferences#privacy"
            ]
        );

        for bad in [
            "--headless",
            "-jsconsole",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "about:",
            "about:   ",
            "about:blank --headless",
            "https://example.com/\tfoo",
            "https://example.com/\x07bel",
            "https://example.com/\x1b[31m",
            "https://example.com/\x7fdel",
        ] {
            let err = validate_startup_urls(&[bad.to_string()]).expect_err("must reject");
            assert_eq!(err.code, ErrorCode::ValidationFailed);
        }
    }

    #[test]
    fn load_browser_window_policy_reads_persisted_settings_and_ignores_invalid_values() {
        use cfm_domain::models::{DEFAULT_BROWSER_WINDOW_HEIGHT, DEFAULT_BROWSER_WINDOW_WIDTH};
        use cfm_storage::db::Database;
        use cfm_storage::repo::SqliteStorageRepo;

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let engine = CamoufoxEngine::new(paths, repo.clone());

        assert_eq!(
            engine.load_browser_window_policy().expect("default policy"),
            BrowserWindowPolicy::default()
        );

        let now = Utc::now().timestamp_millis();
        repo.set_setting_raw("browser_window_mode", "\"custom\"", now)
            .unwrap();
        repo.set_setting_raw("browser_window_width", "1280", now)
            .unwrap();
        repo.set_setting_raw("browser_window_height", "720", now)
            .unwrap();
        repo.set_setting_raw("remember_window_geometry", "false", now)
            .unwrap();
        assert_eq!(
            engine.load_browser_window_policy().expect("custom policy"),
            BrowserWindowPolicy {
                mode: BrowserWindowSizeMode::Custom,
                custom_width: 1280,
                custom_height: 720,
                remember_geometry: false,
            }
        );

        // Out-of-range / corrupt persisted values degrade safely back to defaults
        repo.set_setting_raw("browser_window_mode", "\"unknown_mode\"", now)
            .unwrap();
        repo.set_setting_raw("browser_window_width", "100", now)
            .unwrap();
        repo.set_setting_raw("browser_window_height", "99999", now)
            .unwrap();
        repo.set_setting_raw("remember_window_geometry", "\"yes\"", now)
            .unwrap();
        assert_eq!(
            engine
                .load_browser_window_policy()
                .expect("fallback policy"),
            BrowserWindowPolicy {
                mode: BrowserWindowSizeMode::QuarterScreen,
                custom_width: DEFAULT_BROWSER_WINDOW_WIDTH,
                custom_height: DEFAULT_BROWSER_WINDOW_HEIGHT,
                remember_geometry: true,
            }
        );
    }

    #[tokio::test]
    async fn shared_runtime_and_opt_in_extension_auto_update_disable() {
        use cfm_domain::models::TargetOs;
        use cfm_storage::db::Database;
        use cfm_storage::repo::SqliteStorageRepo;

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let leases = Arc::new(LeaseManager::new(paths.clone(), repo.clone()));
        let supervisor = Arc::new(ProcessSupervisor::default());

        let engine = CamoufoxEngine::with_shared_runtime(
            paths.clone(),
            repo.clone(),
            Arc::clone(&leases),
            Arc::clone(&supervisor),
        );
        assert!(Arc::ptr_eq(engine.lease_manager(), &leases));
        assert!(Arc::ptr_eq(engine.shared_supervisor(), &supervisor));

        let fake_bin = tmp.path().join("camoufox-fake");
        fs::write(&fake_bin, b"bin").expect("fake bin");
        let res_dir = tmp.path().join("res");
        fs::create_dir_all(&res_dir).expect("res dir");
        let profile_id = Uuid::new_v4();
        let bd_dir = paths.profile_browser_data_dir(profile_id);

        let base_req = PrepareLaunchRequest {
            browser_theme_color: None,
            profile_id,
            kernel_binary_path: fake_bin.clone(),
            kernel_resources_dir: res_dir.clone(),
            browser_data_dir: bd_dir.clone(),
            startup_urls: vec![],
            bridge_port: None,
            target_os: TargetOs::Windows,
            camou_config: json!({}),
            camou_prefs: None,
            engine_kind: EngineKind::Camoufox,
            chromium_args: vec![],
            extension_dirs: vec![],
            cdp_enabled: false,
            window_size: None,
        };

        // Default leaves extensions.update.enabled absent from user.js and CAMOU_PREFS
        let plan_default = engine
            .prepare_launch(base_req.clone())
            .await
            .expect("default prepare");
        assert_eq!(plan_default.cdp_port, None);
        assert!(plan_default
            .env_vars
            .iter()
            .all(|(k, _)| !k.starts_with("CAMOU_PREFS")));
        let ujs_default = fs::read_to_string(bd_dir.join("user.js")).expect("read user.js");
        assert!(!ujs_default.contains("extensions.update.enabled"));

        // Explicit opt-in via engine builder writes pref into both user.js and CAMOU_PREFS_1
        let opt_in_engine = engine.clone().with_disable_extension_auto_updates(true);
        let plan_opt_in = opt_in_engine
            .prepare_launch(base_req.clone())
            .await
            .expect("opt-in prepare");
        let prefs_val = plan_opt_in
            .env_vars
            .iter()
            .find(|(k, _)| k == "CAMOU_PREFS_1")
            .map(|(_, v)| v.as_str())
            .expect("CAMOU_PREFS_1 present");
        assert!(prefs_val.contains("extensions.update.enabled"));
        assert!(prefs_val.contains("false"));
        let ujs_opt_in = fs::read_to_string(bd_dir.join("user.js")).expect("read user.js");
        assert!(ujs_opt_in.contains("user_pref(\"extensions.update.enabled\", false);"));

        // Explicit opt-in back to default removes the managed line idempotently
        let _ = engine
            .prepare_launch(base_req)
            .await
            .expect("revert default");
        let ujs_reverted = fs::read_to_string(bd_dir.join("user.js")).expect("read user.js");
        assert!(!ujs_reverted.contains("extensions.update.enabled"));
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use cfm_domain::models::{
        NetworkPolicy, Profile, ProfileFingerprint, ProxyHealthStatus, ProxyNode, ProxyProtocol,
        SecretBlobUpdate, TargetOs,
    };
    use cfm_fingerprint::PresetCatalog;
    use cfm_storage::db::Database;
    use cfm_storage::repo::SqliteStorageRepo;
    use serde_json::{json, Value};

    use super::*;

    fn setup_engine_fixture() -> (
        tempfile::TempDir,
        DataRootPaths,
        Arc<SqliteStorageRepo>,
        CamoufoxEngine,
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let engine = CamoufoxEngine::new(paths.clone(), repo.clone())
            .with_grace_period(Duration::from_millis(300));
        (tmp, paths, repo, engine)
    }

    fn create_mock_kernel(
        paths: &DataRootPaths,
        repo: &SqliteStorageRepo,
        dump_file: &Path,
        sleep_secs: u64,
    ) -> KernelRecord {
        use std::os::unix::fs::PermissionsExt;

        let version = "v159.0-beta.43";
        let kernel_dir = paths.kernels_dir().join(format!("camoufox-{version}"));
        fs::create_dir_all(kernel_dir.join("addons").join("UBO")).expect("mkdir ubo");
        let bin_path = kernel_dir.join("camoufox-bin");
        // Publish the fixture atomically so readers never see just the
        // arguments line before the configuration has been written.
        let script = format!(
            "#!/bin/sh\n\
             dump=\"{}\"\n\
             {{\n\
               echo \"ARGS=$*\"\n\
               echo \"MOZ_NEW_INSTANCE=$MOZ_NEW_INSTANCE\"\n\
               echo \"CAMOU_CONFIG_1=$CAMOU_CONFIG_1\"\n\
               echo \"CAMOU_CONFIG_2=$CAMOU_CONFIG_2\"\n\
               echo \"CAMOU_PREFS_1=$CAMOU_PREFS_1\"\n\
             }} > \"$dump.$$\" && mv \"$dump.$$\" \"$dump\"\n\
             sleep {}\n",
            dump_file.display(),
            sleep_secs
        );
        fs::write(&bin_path, script).expect("write mock bin");
        let mut perms = fs::metadata(&bin_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin_path, perms).expect("chmod");

        let record = KernelRecord {
            version: version.to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            binary_path_override: None,
            dir_rel_path: format!("kernels/camoufox-{version}"),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: Some(format!("kernels/camoufox-{version}/addons/UBO")),
            is_active: true,
            installed_at: Utc::now().timestamp_millis(),
        };
        repo.upsert_kernel(&record).expect("upsert kernel");
        record
    }

    fn seed_profile_with_opts(
        repo: &SqliteStorageRepo,
        proxy_id: Option<Uuid>,
        ubo_enabled: bool,
        network_policy: NetworkPolicy,
        custom_overrides: Value,
        startup_urls: Vec<String>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let hw = PresetCatalog::global().default_for_os(TargetOs::Linux);
        let profile = Profile {
            id,
            name: format!("Test-{id}"),
            group_id: None,
            proxy_id,
            kernel_version: None,
            startup_urls,
            notes: String::new(),
            status_badge: None,
            color: None,
            avatar_icon: None,
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            engine_kind: EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled,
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
            network_policy,
            custom_overrides,
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };
        repo.upsert_profile(&profile, &fp).expect("seed profile");
        id
    }

    fn seed_proxy(repo: &SqliteStorageRepo, host: &str, port: u16) -> ProxyNode {
        let now = Utc::now().timestamp_millis();
        let node = ProxyNode {
            id: Uuid::new_v4(),
            name: "LocalProxy".to_string(),
            protocol: ProxyProtocol::Http,
            host: host.to_string(),
            port,
            username: None,
            has_password: false,
            last_exit_ip: Some("203.0.113.5".to_string()),
            last_country: Some("US".to_string()),
            last_city: Some("New York".to_string()),
            last_timezone: Some("America/New_York".to_string()),
            last_latitude: Some(40.7128),
            last_longitude: Some(-74.0060),
            last_latency_ms: Some(12),
            health_status: ProxyHealthStatus::Ok,
            last_checked_at: Some(now),
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        repo.upsert_proxy(&node, SecretBlobUpdate::Keep)
            .expect("seed proxy");
        node
    }

    #[tokio::test]
    async fn full_launch_orchestration_strict_proxy_tz_mismatch_ubo_bridge_cookies_and_stats() {
        let (_tmp, paths, repo, engine) = setup_engine_fixture();
        let dump_file = paths.root().join("launch_dump.txt");
        let _kernel = create_mock_kernel(&paths, &repo, &dump_file, 30);

        // 1. Strict proxy mode without proxy -> ProxyRequiredInStrictMode + lease auto-released
        let direct_id = seed_profile_with_opts(
            &repo,
            None,
            true,
            NetworkPolicy::default(),
            json!({}),
            vec!["https://example.com".into()],
        );
        let err = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: direct_id,
                resolved_kernel: None,
                proxy_upstream: None,
                proxy_checker: None,
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(true),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect_err("strict mode must block");
        assert_eq!(err.code, ErrorCode::ProxyRequiredInStrictMode);
        assert!(repo.get_lease(direct_id).expect("lease").is_none());

        // Retrying with force_ignore_warnings = true succeeds, appends uBO, increments launch_count ONCE
        let res = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: direct_id,
                resolved_kernel: None,
                proxy_upstream: None,
                proxy_checker: None,
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(true),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: true,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("force ignore must launch");
        assert!(res.instance.pid > 0);
        assert!(res.instance.bridge_port.is_none());

        // Strict Idle guard blocks BOTH cookie import AND export while running!
        let imp_err = engine
            .import_profile_cookies(direct_id, CookieFormat::Json, CookieImportMode::Merge, "[]")
            .await
            .expect_err("import must block while running");
        assert_eq!(imp_err.code, ErrorCode::ProfileMustBeIdleForCookies);

        let exp_err = engine
            .export_profile_cookies(direct_id, CookieFormat::Json)
            .await
            .expect_err("export must block while running");
        assert_eq!(exp_err.code, ErrorCode::ProfileMustBeIdleForCookies);

        // Wait briefly for mock script to write dump file
        for _ in 0..40 {
            if dump_file.exists() && fs::metadata(&dump_file).map(|m| m.len()).unwrap_or(0) > 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let dump = fs::read_to_string(&dump_file).expect("read dump");
        assert!(dump.contains("-new-instance"));
        assert!(dump.contains("-no-remote"));
        assert!(dump.contains("https://example.com"));
        assert!(!dump.contains("ARGS=--"));
        assert!(dump.contains("MOZ_NEW_INSTANCE=1"));
        assert!(dump.contains("addons/UBO"));

        // Stop cleanly -> awaits full teardown -> immediate cookie import succeeds!
        engine.stop(direct_id).await.expect("stop");
        assert!(repo.get_lease(direct_id).expect("lease").is_none());
        let p_after = repo.get_profile(direct_id).expect("get").expect("profile");
        assert_eq!(p_after.launch_count, 1);
        assert!(p_after.last_used_at.is_some());

        engine
            .import_profile_cookies(
                direct_id,
                CookieFormat::Json,
                CookieImportMode::Merge,
                r#"[{"domain":"example.com","name":"k","value":"v","path":"/"}]"#,
            )
            .await
            .expect("cookie import after stop succeeds");

        // 2. Proxied launch with TimezoneMismatch -> blocked & lease released -> force_ignore starts real ProxyBridgeServer
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dummy upstream");
        let upstream_addr = listener.local_addr().expect("addr");
        let proxy_node = seed_proxy(&repo, "127.0.0.1", upstream_addr.port());
        let proxied_id = seed_profile_with_opts(
            &repo,
            Some(proxy_node.id),
            false,
            NetworkPolicy {
                timezone_override: Some("Europe/Berlin".to_string()),
                ..NetworkPolicy::default()
            },
            json!({}),
            vec![],
        );

        let report = ProxyHealthReport {
            proxy_id: proxy_node.id,
            exit_ip: Some("203.0.113.5".to_string()),
            country: Some("US".to_string()),
            city: Some("New York".to_string()),
            timezone: Some("America/New_York".to_string()),
            latitude: Some(40.7128),
            longitude: Some(-74.0060),
            latency_ms: Some(15),
            health_status: ProxyHealthStatus::Ok,
            checked_at: Utc::now().timestamp_millis(),
        };
        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: upstream_addr.port(),
            username: None,
            password: None,
        };

        let tz_err = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: proxied_id,
                resolved_kernel: None,
                proxy_upstream: Some(upstream.clone()),
                proxy_checker: None,
                preflight_proxy_report: Some(report.clone()),
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect_err("tz mismatch must block");
        assert_eq!(tz_err.code, ErrorCode::TimezoneMismatch);
        assert!(repo.get_lease(proxied_id).expect("lease").is_none());

        // Force ignore launches with real loopback ProxyBridgeServer & ubo_enabled=false omits UBO
        let _ = fs::remove_file(&dump_file);
        let proxied_res = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: proxied_id,
                resolved_kernel: None,
                proxy_upstream: Some(upstream),
                proxy_checker: None,
                preflight_proxy_report: Some(report),
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: true,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("proxied launch with force ignore");
        let bport = proxied_res
            .instance
            .bridge_port
            .expect("loopback bridge port assigned");
        assert!(bport > 0);

        // Verify user.js points to loopback bridge port
        let ujs = fs::read_to_string(paths.profile_browser_data_dir(proxied_id).join("user.js"))
            .expect("read user.js");
        assert!(ujs.contains(&format!(
            "user_pref(\"network.proxy.socks_port\", {bport});"
        )));

        for _ in 0..40 {
            if dump_file.exists() && fs::metadata(&dump_file).map(|m| m.len()).unwrap_or(0) > 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let dump2 = fs::read_to_string(&dump_file).expect("read dump2");
        assert!(!dump2.contains("addons/UBO"));

        // stop_all tears down everything cleanly
        engine.stop_all().await.expect("stop_all");
        assert!(engine.running_profile_ids().await.is_empty());
        assert!(repo.get_lease(proxied_id).expect("lease").is_none());
    }

    #[tokio::test]
    async fn hard_blockers_invalid_override_cannot_be_bypassed_by_force_ignore() {
        let (_tmp, paths, repo, engine) = setup_engine_fixture();
        let dump_file = paths.root().join("never_created.txt");
        let _kernel = create_mock_kernel(&paths, &repo, &dump_file, 1);

        let bad_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({ "navigator.hardwareConcurrency": "sixteen" }),
            vec![],
        );

        let err = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: bad_id,
                resolved_kernel: None,
                proxy_upstream: None,
                proxy_checker: None,
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: true,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect_err("hard blocker must NEVER be bypassed");
        assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
        assert!(repo.get_lease(bad_id).expect("lease").is_none());
        assert!(!dump_file.exists());
    }

    #[tokio::test]
    async fn live_407_proxy_auth_failed_is_hard_blocker_and_unreachable_bypass_keeps_bridge() {
        use cfm_crypto::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
        use cfm_domain::models::{RuntimeMode, VaultKeyStorage};
        use cfm_proxy::{GeoIpResolver, ProxyCheckConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_tmp, paths, repo, engine) = setup_engine_fixture();
        let dump_file = paths.root().join("auth_test_dump.txt");
        let _kernel = create_mock_kernel(&paths, &repo, &dump_file, 10);

        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                RuntimeMode::Installed,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                Argon2KdfParams::default(),
                Utc::now().timestamp_millis(),
            )
            .expect("open vault"),
        );

        // Mock HTTP proxy that always responds 407 Proxy Authentication Required
        let listener_407 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 407 mock");
        let port_407 = listener_407.local_addr().expect("addr").port();
        let server_407 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_407.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        // Reserve a guaranteed-closed port for ProxyUnreachable check
        let closed_port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind temp");
            l.local_addr().expect("addr").port()
        };

        // Dummy GeoIP endpoint URL (never reached because proxy returns 407 or refuses connect)
        let geoip = Arc::new(GeoIpResolver::with_endpoints(
            paths.clone(),
            vec!["http://127.0.0.1:9/geo".to_string()],
        ));
        let checker = Arc::new(ProxyHealthChecker::new(
            repo.clone(),
            vault,
            geoip,
            ProxyCheckConfig {
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(2),
                max_concurrency: 2,
                ..ProxyCheckConfig::default()
            },
        ));

        // 1. HTTP 407 -> ProxyAuthFailed MUST block EVEN WHEN force_ignore_warnings == true!
        let node_407 = seed_proxy(&repo, "127.0.0.1", port_407);
        let prof_407 = seed_profile_with_opts(
            &repo,
            Some(node_407.id),
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        let err = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_407,
                resolved_kernel: None,
                proxy_upstream: Some(ResolvedProxyUpstream {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_string(),
                    port: port_407,
                    username: Some("baduser".to_string()),
                    password: Some("badpass".to_string()),
                }),
                proxy_checker: Some(Arc::clone(&checker)),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: true,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect_err("407 ProxyAuthFailed must NEVER be bypassed");
        assert_eq!(err.code, ErrorCode::ProxyAuthFailed);
        assert!(repo.get_lease(prof_407).expect("lease").is_none());

        // 2. Closed port -> ProxyUnreachable blocks when force_ignore=false, launches with loopback bridge when true
        let node_dead = seed_proxy(&repo, "127.0.0.1", closed_port);
        let prof_dead = seed_profile_with_opts(
            &repo,
            Some(node_dead.id),
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        let upstream_dead = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: closed_port,
            username: None,
            password: None,
        };

        let unreach_err = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_dead,
                resolved_kernel: None,
                proxy_upstream: Some(upstream_dead.clone()),
                proxy_checker: Some(Arc::clone(&checker)),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect_err("unreachable must block without force ignore");
        assert_eq!(unreach_err.code, ErrorCode::ProxyUnreachable);
        assert!(repo.get_lease(prof_dead).expect("lease").is_none());

        let launched = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_dead,
                resolved_kernel: None,
                proxy_upstream: Some(upstream_dead),
                proxy_checker: Some(checker),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: true,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("force ignore unreachable still routes via bridge");
        assert!(launched.instance.bridge_port.is_some());
        engine.stop(prof_dead).await.expect("stop");

        server_407.abort();
    }

    #[tokio::test]
    async fn detach_all_preserves_running_child_and_lease_and_sibling_lock_blocks_browser_engine_cookies(
    ) {
        let (_tmp, paths, repo, engine) = setup_engine_fixture();
        let dump_file = paths.root().join("detach_dump.txt");
        let _kernel = create_mock_kernel(&paths, &repo, &dump_file, 1);

        let profile_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );

        let res = engine
            .launch_profile(LaunchProfileRequest {
                profile_id,
                resolved_kernel: None,
                proxy_upstream: None,
                proxy_checker: None,
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("launch");

        // Detach preserves SQLite lease row while clearing supervisor map
        engine.detach_all().await.expect("detach_all");
        assert!(engine.running_profile_ids().await.is_empty());
        let lease_row = repo
            .get_lease(profile_id)
            .expect("get lease")
            .expect("detached lease row must remain in SQLite");
        assert_eq!(lease_row.pid, res.instance.pid);

        // Wait for 1s mock script to exit naturally, then LeaseManager auto-reclaims stale lease!
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let reclaimed = engine
            .lease_manager()
            .acquire(profile_id)
            .expect("expired detached lease auto-reclaims");

        // Independently verify BrowserEngine::import_cookies & export_cookies honor sibling profile.lock
        let browser_dir = paths.profile_browser_data_dir(profile_id);
        let imp_err = BrowserEngine::import_cookies(
            &engine,
            &browser_dir,
            CookieFormat::Json,
            CookieImportMode::Merge,
            "[]",
        )
        .await
        .expect_err("sibling lock must block BrowserEngine::import_cookies");
        assert_eq!(imp_err.code, ErrorCode::ProfileMustBeIdleForCookies);

        let exp_err = BrowserEngine::export_cookies(&engine, &browser_dir, CookieFormat::Json)
            .await
            .expect_err("sibling lock must block BrowserEngine::export_cookies");
        assert_eq!(exp_err.code, ErrorCode::ProfileMustBeIdleForCookies);

        reclaimed.release().expect("release");
    }

    #[test]
    fn resolved_kernel_rejects_symlinked_macos_resources_and_fallback_addons_ubo() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tmp");
        let data_root = tmp.path().join("data_root");
        let outside = tmp.path().join("outside_ubo");
        fs::create_dir_all(outside.join("UBO")).expect("mkdir outside UBO");

        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().expect("layout");

        // Case 1: ubo_rel_path == None with symlinked `addons/` dir -> MUST reject
        let k1_dir = paths.kernels_dir().join("camoufox-v159-k1");
        fs::create_dir_all(&k1_dir).expect("mkdir k1");
        fs::write(k1_dir.join("camoufox-bin"), "#!/bin/sh\n").expect("write bin");
        symlink(&outside, k1_dir.join("addons")).expect("symlink addons");
        let rec1 = KernelRecord {
            version: "v159-k1".to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-v159-k1".to_string(),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: None,
            is_active: false,
            installed_at: 1,
        };
        let err1 = ResolvedKernel::from_record(&paths, &rec1)
            .expect_err("symlinked addons/ fallback must be rejected");
        assert_eq!(err1.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err1.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Case 2: ubo_rel_path == None with missing addons/UBO -> Ok(ubo_dir = None)
        let k2_dir = paths.kernels_dir().join("camoufox-v159-k2");
        fs::create_dir_all(&k2_dir).expect("mkdir k2");
        fs::write(k2_dir.join("camoufox-bin"), "#!/bin/sh\n").expect("write bin");
        let rec2 = KernelRecord {
            version: "v159-k2".to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-v159-k2".to_string(),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: None,
            is_active: false,
            installed_at: 1,
        };
        let resolved2 = ResolvedKernel::from_record(&paths, &rec2).expect("minimal kernel ok");
        assert!(resolved2.ubo_dir.is_none());

        // Case 3: macOS `Camoufox.app/Contents/Resources` symlinked outside kernel dir -> MUST reject
        let k3_dir = paths.kernels_dir().join("camoufox-v159-mac");
        let mac_contents = k3_dir.join("Camoufox.app").join("Contents");
        fs::create_dir_all(mac_contents.join("MacOS")).expect("mkdir macos");
        fs::write(mac_contents.join("MacOS").join("camoufox"), "#!/bin/sh\n").expect("write mac");
        symlink(&outside, mac_contents.join("Resources")).expect("symlink Resources");
        let rec3 = KernelRecord {
            version: "v159-mac".to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-v159-mac".to_string(),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: None,
            is_active: false,
            installed_at: 1,
        };
        let err3 = ResolvedKernel::from_record_with_subpaths(
            &paths,
            &rec3,
            "Camoufox.app/Contents/MacOS/camoufox",
            "Camoufox.app/Contents/Resources",
        )
        .expect_err("symlinked macOS Resources must be rejected");
        assert_eq!(err3.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err3.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
    }

    #[test]
    fn resolved_kernel_accepts_renamed_camoucat_and_legacy_camoufox_layouts() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().join("data_root"));
        paths.ensure_layout().expect("layout");
        let candidates = camoufox_layout_candidates(TargetOs::host());
        let new_bin = candidates[0].binary_rel_path;
        let old_bin = candidates[1].binary_rel_path;

        let make_record = |name: &str| KernelRecord {
            version: name.to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: Some("daijro/camoucat".to_string()),
            binary_path_override: None,
            dir_rel_path: format!("kernels/camoufox-{name}"),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: None,
            is_active: false,
            installed_at: 1,
        };
        let write_bin = |dir: &Path, rel: &str| {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).expect("mkdir");
            fs::write(&p, "#!/bin/sh\n").expect("write bin");
        };
        let ends_with = |p: &Path, rel: &str| p.to_string_lossy().replace('\\', "/").ends_with(rel);

        // Renamed (>= v159.0-beta.45) kernel: only the new binary exists.
        let new_dir = paths.kernels_dir().join("camoufox-159.0-beta.47");
        write_bin(&new_dir, new_bin);
        let r = ResolvedKernel::from_record(&paths, &make_record("159.0-beta.47"))
            .expect("camoucat kernel resolves");
        assert!(ends_with(&r.binary_path, new_bin));

        // Legacy kernel installed before the rename keeps working without migration.
        let old_dir = paths.kernels_dir().join("camoufox-159.0-beta.43");
        write_bin(&old_dir, old_bin);
        let r = ResolvedKernel::from_record(&paths, &make_record("159.0-beta.43"))
            .expect("legacy camoufox kernel resolves");
        assert!(ends_with(&r.binary_path, old_bin));

        // Both present: the new name wins.
        let both_dir = paths.kernels_dir().join("camoufox-both");
        write_bin(&both_dir, new_bin);
        write_bin(&both_dir, old_bin);
        let r = ResolvedKernel::from_record(&paths, &make_record("both")).expect("both");
        assert!(ends_with(&r.binary_path, new_bin));

        // Symlinked new binary is never followed; the regular legacy binary is used instead.
        let mixed_dir = paths.kernels_dir().join("camoufox-mixed");
        write_bin(&mixed_dir, old_bin);
        let outside = tmp.path().join("outside-bin");
        fs::write(&outside, "#!/bin/sh\n").expect("write outside");
        let link = mixed_dir.join(new_bin);
        fs::create_dir_all(link.parent().unwrap()).expect("mkdir");
        symlink(&outside, &link).expect("symlink new bin");
        let r = ResolvedKernel::from_record(&paths, &make_record("mixed")).expect("mixed");
        assert!(ends_with(&r.binary_path, old_bin));

        // Only a symlinked binary escaping the kernel dir: fail closed.
        let evil_dir = paths.kernels_dir().join("camoufox-evil");
        let evil_link = evil_dir.join(new_bin);
        fs::create_dir_all(evil_link.parent().unwrap()).expect("mkdir");
        symlink(&outside, &evil_link).expect("symlink evil");
        assert!(ResolvedKernel::from_record(&paths, &make_record("evil")).is_err());

        // Nothing installed: KernelBinaryMissing.
        fs::create_dir_all(paths.kernels_dir().join("camoufox-empty")).expect("mkdir empty");
        let err =
            ResolvedKernel::from_record(&paths, &make_record("empty")).expect_err("missing binary");
        assert_eq!(err.code, ErrorCode::KernelBinaryMissing);
    }

    #[tokio::test]
    async fn cookie_wrappers_reject_symlinked_profile_dir_outside_root_and_cross_profile_without_side_effects(
    ) {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tmp");
        let data_root = tmp.path().join("data_root");
        let outside = tmp.path().join("outside_escape");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let engine = CamoufoxEngine::new(paths.clone(), repo.clone());

        // Fresh profile export does NOT create directories
        let fresh_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        let empty_export = engine
            .export_profile_cookies(fresh_id, CookieFormat::Json)
            .await
            .expect("fresh export");
        assert_eq!(empty_export, "[]");
        assert!(!paths.profile_dir(fresh_id).exists());

        // Case 1: profiles/<id> symlinked outside <DATA_ROOT>
        let escape_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        symlink(&outside, paths.profile_dir(escape_id)).expect("symlink outside");

        let imp_err = engine
            .import_profile_cookies(
                escape_id,
                CookieFormat::Json,
                CookieImportMode::Merge,
                r#"[{"domain":"example.com","name":"k","value":"v","path":"/"}]"#,
            )
            .await
            .expect_err("symlink escape import must fail");
        assert_eq!(imp_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            imp_err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
        assert!(!outside.join("browser_data").exists());

        let exp_err = engine
            .export_profile_cookies(escape_id, CookieFormat::Json)
            .await
            .expect_err("symlink escape export must fail");
        assert_eq!(exp_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            exp_err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Case 2: profiles/<id> symlinked to another profile profiles/<victim_id>
        let victim_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        engine
            .import_profile_cookies(
                victim_id,
                CookieFormat::Json,
                CookieImportMode::Replace,
                r#"[{"domain":"victim.example","name":"tok","value":"secret","path":"/"}]"#,
            )
            .await
            .expect("seed victim cookies");

        let attacker_id = seed_profile_with_opts(
            &repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        symlink(paths.profile_dir(victim_id), paths.profile_dir(attacker_id))
            .expect("symlink cross-profile");

        let cross_exp = engine
            .export_profile_cookies(attacker_id, CookieFormat::Json)
            .await
            .expect_err("cross-profile export must fail");
        assert_eq!(cross_exp.code, ErrorCode::ValidationFailed);
        assert_eq!(
            cross_exp.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        let cross_imp = engine
            .import_profile_cookies(
                attacker_id,
                CookieFormat::Json,
                CookieImportMode::Replace,
                "[]",
            )
            .await
            .expect_err("cross-profile import must fail");
        assert_eq!(cross_imp.code, ErrorCode::ValidationFailed);
        assert_eq!(
            cross_imp.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Victim cookies remain completely intact
        let victim_exported = engine
            .export_profile_cookies(victim_id, CookieFormat::Json)
            .await
            .expect("victim export");
        assert!(victim_exported.contains("victim.example"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multithread_fast_crash_with_slow_record_profile_launch_emits_strictly_monotonic_starting_running_crashed(
    ) {
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        use cfm_domain::models::{
            AccountSecretsEnc, BackupInfo, ExtensionRecord, Group, GroupWithCount, ProfileAccount,
            ProfileFilter, ProfileLease, ProxyUsage, Tag, TagWithCount,
        };

        struct SlowLaunchRecordRepo {
            inner: Arc<SqliteStorageRepo>,
            delay: Duration,
        }

        impl StorageRepo for SlowLaunchRecordRepo {
            fn list_profiles(&self, filter: &ProfileFilter) -> Result<Vec<Profile>, AppError> {
                self.inner.list_profiles(filter)
            }
            fn list_trashed_profiles(&self) -> Result<Vec<Profile>, AppError> {
                self.inner.list_trashed_profiles()
            }
            fn get_profile(&self, id: Uuid) -> Result<Option<Profile>, AppError> {
                self.inner.get_profile(id)
            }
            fn upsert_profile(
                &self,
                profile: &Profile,
                fp: &ProfileFingerprint,
            ) -> Result<(), AppError> {
                self.inner.upsert_profile(profile, fp)
            }
            fn update_profile(&self, profile: &Profile) -> Result<(), AppError> {
                self.inner.update_profile(profile)
            }
            fn soft_delete_profile(&self, id: Uuid, deleted_at: i64) -> Result<(), AppError> {
                self.inner.soft_delete_profile(id, deleted_at)
            }
            fn restore_profile(&self, id: Uuid, updated_at: i64) -> Result<(), AppError> {
                self.inner.restore_profile(id, updated_at)
            }
            fn purge_profile(&self, id: Uuid) -> Result<(), AppError> {
                self.inner.purge_profile(id)
            }
            fn list_expired_trash_profiles(
                &self,
                cutoff_ms: i64,
            ) -> Result<Vec<Profile>, AppError> {
                self.inner.list_expired_trash_profiles(cutoff_ms)
            }
            fn record_profile_launch(&self, id: Uuid, launched_at: i64) -> Result<(), AppError> {
                // Deliberately simulate slow synchronous SQLite fsync window while 0ms child crashes
                std::thread::sleep(self.delay);
                self.inner.record_profile_launch(id, launched_at)
            }
            fn assign_profile_proxy(
                &self,
                profile_id: Uuid,
                proxy_id: Option<Uuid>,
                updated_at: i64,
            ) -> Result<(), AppError> {
                self.inner
                    .assign_profile_proxy(profile_id, proxy_id, updated_at)
            }
            fn get_profile_fingerprint(
                &self,
                profile_id: Uuid,
            ) -> Result<Option<ProfileFingerprint>, AppError> {
                self.inner.get_profile_fingerprint(profile_id)
            }
            fn upsert_profile_fingerprint(&self, fp: &ProfileFingerprint) -> Result<(), AppError> {
                self.inner.upsert_profile_fingerprint(fp)
            }
            fn list_groups_with_counts(&self) -> Result<Vec<GroupWithCount>, AppError> {
                self.inner.list_groups_with_counts()
            }
            fn get_group(&self, id: Uuid) -> Result<Option<Group>, AppError> {
                self.inner.get_group(id)
            }
            fn upsert_group(&self, group: &Group) -> Result<(), AppError> {
                self.inner.upsert_group(group)
            }
            fn delete_group(&self, id: Uuid) -> Result<(), AppError> {
                self.inner.delete_group(id)
            }
            fn list_tags_with_counts(&self) -> Result<Vec<TagWithCount>, AppError> {
                self.inner.list_tags_with_counts()
            }
            fn get_tag(&self, id: Uuid) -> Result<Option<Tag>, AppError> {
                self.inner.get_tag(id)
            }
            fn upsert_tag(&self, tag: &Tag) -> Result<(), AppError> {
                self.inner.upsert_tag(tag)
            }
            fn delete_tag(&self, id: Uuid) -> Result<(), AppError> {
                self.inner.delete_tag(id)
            }
            fn list_profile_tags(&self, profile_id: Uuid) -> Result<Vec<Tag>, AppError> {
                self.inner.list_profile_tags(profile_id)
            }
            fn set_profile_tags(&self, profile_id: Uuid, tag_ids: &[Uuid]) -> Result<(), AppError> {
                self.inner.set_profile_tags(profile_id, tag_ids)
            }
            fn list_proxies(&self) -> Result<Vec<ProxyNode>, AppError> {
                self.inner.list_proxies()
            }
            fn get_proxy(&self, id: Uuid) -> Result<Option<ProxyNode>, AppError> {
                self.inner.get_proxy(id)
            }
            fn get_proxy_password_enc(&self, id: Uuid) -> Result<Option<Vec<u8>>, AppError> {
                self.inner.get_proxy_password_enc(id)
            }
            fn upsert_proxy(
                &self,
                proxy: &ProxyNode,
                password_enc: SecretBlobUpdate,
            ) -> Result<(), AppError> {
                self.inner.upsert_proxy(proxy, password_enc)
            }
            fn update_proxy_health(&self, report: &ProxyHealthReport) -> Result<(), AppError> {
                self.inner.update_proxy_health(report)
            }
            fn delete_proxy(&self, id: Uuid) -> Result<(), AppError> {
                self.inner.delete_proxy(id)
            }
            fn get_proxy_usage(&self, proxy_id: Uuid) -> Result<ProxyUsage, AppError> {
                self.inner.get_proxy_usage(proxy_id)
            }
            fn list_all_proxy_usages(&self) -> Result<Vec<ProxyUsage>, AppError> {
                self.inner.list_all_proxy_usages()
            }
            fn list_profile_accounts(
                &self,
                profile_id: Uuid,
            ) -> Result<Vec<ProfileAccount>, AppError> {
                self.inner.list_profile_accounts(profile_id)
            }
            fn get_profile_account(
                &self,
                account_id: Uuid,
            ) -> Result<Option<ProfileAccount>, AppError> {
                self.inner.get_profile_account(account_id)
            }
            fn get_account_secrets_enc(
                &self,
                account_id: Uuid,
            ) -> Result<Option<AccountSecretsEnc>, AppError> {
                self.inner.get_account_secrets_enc(account_id)
            }
            fn list_profile_totp_secrets_enc(
                &self,
                profile_ids: &[Uuid],
            ) -> Result<Vec<AccountSecretsEnc>, AppError> {
                self.inner.list_profile_totp_secrets_enc(profile_ids)
            }
            fn upsert_profile_account(
                &self,
                account: &ProfileAccount,
                secret_notes_enc: SecretBlobUpdate,
                totp_secret_enc: SecretBlobUpdate,
            ) -> Result<(), AppError> {
                self.inner
                    .upsert_profile_account(account, secret_notes_enc, totp_secret_enc)
            }
            fn delete_profile_account(&self, account_id: Uuid) -> Result<(), AppError> {
                self.inner.delete_profile_account(account_id)
            }
            fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, AppError> {
                self.inner.list_extensions()
            }
            fn get_extension(&self, id: Uuid) -> Result<Option<ExtensionRecord>, AppError> {
                self.inner.get_extension(id)
            }
            fn upsert_extension(&self, extension: &ExtensionRecord) -> Result<(), AppError> {
                self.inner.upsert_extension(extension)
            }
            fn set_extension_default(
                &self,
                id: Uuid,
                enabled_by_default: bool,
                updated_at: i64,
            ) -> Result<(), AppError> {
                self.inner
                    .set_extension_default(id, enabled_by_default, updated_at)
            }
            fn set_extension_strict_integrity(
                &self,
                id: Uuid,
                strict_integrity: bool,
                updated_at: i64,
            ) -> Result<(), AppError> {
                self.inner
                    .set_extension_strict_integrity(id, strict_integrity, updated_at)
            }
            fn update_extension_hashes(
                &self,
                id: Uuid,
                xpi_sha256: Option<&str>,
                tree_sha256: Option<&str>,
                updated_at: i64,
            ) -> Result<(), AppError> {
                self.inner
                    .update_extension_hashes(id, xpi_sha256, tree_sha256, updated_at)
            }
            fn delete_extension(&self, id: Uuid) -> Result<(), AppError> {
                self.inner.delete_extension(id)
            }
            fn list_profile_extensions(
                &self,
                profile_id: Uuid,
            ) -> Result<Vec<ExtensionRecord>, AppError> {
                self.inner.list_profile_extensions(profile_id)
            }
            fn set_profile_extensions(
                &self,
                profile_id: Uuid,
                extension_ids: &[Uuid],
            ) -> Result<(), AppError> {
                self.inner.set_profile_extensions(profile_id, extension_ids)
            }
            fn list_leases(&self) -> Result<Vec<ProfileLease>, AppError> {
                self.inner.list_leases()
            }
            fn get_lease(&self, profile_id: Uuid) -> Result<Option<ProfileLease>, AppError> {
                self.inner.get_lease(profile_id)
            }
            fn try_acquire_lease(&self, lease: &ProfileLease) -> Result<bool, AppError> {
                self.inner.try_acquire_lease(lease)
            }
            fn replace_lease(&self, lease: &ProfileLease) -> Result<(), AppError> {
                self.inner.replace_lease(lease)
            }
            fn update_lease_heartbeat(
                &self,
                profile_id: Uuid,
                heartbeat_at: i64,
            ) -> Result<(), AppError> {
                self.inner.update_lease_heartbeat(profile_id, heartbeat_at)
            }
            fn release_lease(&self, profile_id: Uuid) -> Result<(), AppError> {
                self.inner.release_lease(profile_id)
            }
            fn list_kernels(&self) -> Result<Vec<KernelRecord>, AppError> {
                self.inner.list_kernels()
            }
            fn get_kernel(&self, version: &str) -> Result<Option<KernelRecord>, AppError> {
                self.inner.get_kernel(version)
            }
            fn get_active_kernel_for_engine(
                &self,
                engine_kind: EngineKind,
            ) -> Result<Option<KernelRecord>, AppError> {
                self.inner.get_active_kernel_for_engine(engine_kind)
            }
            fn get_active_kernel(&self) -> Result<Option<KernelRecord>, AppError> {
                self.inner.get_active_kernel()
            }
            fn upsert_kernel(&self, kernel: &KernelRecord) -> Result<(), AppError> {
                self.inner.upsert_kernel(kernel)
            }
            fn set_active_kernel_for_engine(
                &self,
                engine_kind: EngineKind,
                version: &str,
            ) -> Result<(), AppError> {
                self.inner
                    .set_active_kernel_for_engine(engine_kind, version)
            }
            fn set_active_kernel(&self, version: &str) -> Result<(), AppError> {
                self.inner.set_active_kernel(version)
            }
            fn delete_kernel(&self, version: &str) -> Result<(), AppError> {
                self.inner.delete_kernel(version)
            }
            fn count_running_profiles_for_kernel_and_engine(
                &self,
                engine_kind: EngineKind,
                version: &str,
            ) -> Result<u32, AppError> {
                self.inner
                    .count_running_profiles_for_kernel_and_engine(engine_kind, version)
            }
            fn count_running_profiles_for_kernel(&self, version: &str) -> Result<u32, AppError> {
                self.inner.count_running_profiles_for_kernel(version)
            }
            fn get_setting_raw(&self, key: &str) -> Result<Option<String>, AppError> {
                self.inner.get_setting_raw(key)
            }
            fn set_setting_raw(
                &self,
                key: &str,
                value_json: &str,
                updated_at: i64,
            ) -> Result<(), AppError> {
                self.inner.set_setting_raw(key, value_json, updated_at)
            }
            fn list_settings_raw(&self) -> Result<BTreeMap<String, String>, AppError> {
                self.inner.list_settings_raw()
            }
            fn create_backup(&self) -> Result<BackupInfo, AppError> {
                self.inner.create_backup()
            }
            fn list_backups(&self) -> Result<Vec<BackupInfo>, AppError> {
                self.inner.list_backups()
            }
        }

        let tmp = tempfile::tempdir().expect("tmp");
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().expect("layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("db"));
        let inner_repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));

        // Seed 0ms immediate-crash mock kernel (`exit 77`)
        let kernel_dir = paths.kernels_dir().join("camoufox-v159-crash");
        fs::create_dir_all(&kernel_dir).expect("mkdir kernel");
        let bin_path = kernel_dir.join("camoufox-bin");
        fs::write(&bin_path, "#!/bin/sh\nexit 77\n").expect("write crash bin");
        let mut perms = fs::metadata(&bin_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin_path, perms).expect("chmod");
        inner_repo
            .upsert_kernel(&KernelRecord {
                version: "v159-crash".to_string(),
                firefox_major: 159,
                engine_kind: EngineKind::Camoufox,
                dialect: None,
                source_repo: None,
                binary_path_override: None,
                dir_rel_path: "kernels/camoufox-v159-crash".to_string(),
                sha256: "b".repeat(64),
                source: "offline".to_string(),
                ubo_rel_path: None,
                is_active: true,
                installed_at: Utc::now().timestamp_millis(),
            })
            .expect("upsert crash kernel");

        let slow_repo: Arc<dyn StorageRepo> = Arc::new(SlowLaunchRecordRepo {
            inner: Arc::clone(&inner_repo),
            delay: Duration::from_millis(80),
        });
        let engine = CamoufoxEngine::new(paths, slow_repo);
        let profile_id = seed_profile_with_opts(
            &inner_repo,
            None,
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );

        for _ in 0..3 {
            let events: Arc<std::sync::Mutex<Vec<ProfileStatusChanged>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            let events_cb = Arc::clone(&events);

            engine
                .launch_profile(LaunchProfileRequest {
                    profile_id,
                    resolved_kernel: None,
                    proxy_upstream: None,
                    proxy_checker: None,
                    preflight_proxy_report: None,
                    extra_addon_dirs: vec![],
                    strict_proxy_mode: Some(false),
                    browser_window_policy: None,
                    host_work_area: None,
                    force_ignore_warnings: false,
                    disable_extension_auto_updates: false,
                    on_status: Some(Arc::new(move |ev| {
                        events_cb.lock().expect("lock").push(ev);
                    })),
                    on_exit: None,
                })
                .await
                .expect("launch crash kernel");

            let exit_info = engine.wait_for_exit(profile_id).await.expect("wait exit");
            assert!(!exit_info.clean_stop);
            assert_eq!(exit_info.exit_code, Some(77));

            let recorded = events.lock().expect("lock");
            let seq: Vec<ProfileRuntimeStatus> = recorded.iter().map(|e| e.status).collect();
            assert_eq!(
                seq,
                vec![
                    ProfileRuntimeStatus::Starting,
                    ProfileRuntimeStatus::Running,
                    ProfileRuntimeStatus::Crashed,
                ]
            );
            assert_eq!(recorded[2].exit_code, Some(77));
            assert_eq!(
                recorded[2].error.as_ref().map(|e| e.code),
                Some(ErrorCode::ProcessCrashed)
            );
        }
    }

    #[tokio::test]
    async fn working_proxy_under_geoip_429_launches_repeatedly_without_false_proxy_unreachable() {
        use cfm_crypto::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
        use cfm_domain::models::{RuntimeMode, VaultKeyStorage};
        use cfm_proxy::{GeoIpResolver, ProxyCheckConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_test_writer()
            .try_init();

        let (_tmp, paths, repo, engine) = setup_engine_fixture();
        let dump_file = paths.root().join("geoip_429_launch_dump.txt");
        let _kernel = create_mock_kernel(&paths, &repo, &dump_file, 10);

        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                RuntimeMode::Installed,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                Argon2KdfParams {
                    m_kib: 1024,
                    t_cost: 1,
                    p_cost: 1,
                },
                Utc::now().timestamp_millis(),
            )
            .expect("open vault"),
        );

        // Working HTTP proxy returning HTTP 429 from the upstream GeoIP endpoint (tunnel is alive!).
        let listener_429 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 429 proxy");
        let port_429 = listener_429.local_addr().expect("addr").port();
        let server_429 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_429.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"error\":\"rate_limited\"}",
                        )
                        .await;
                });
            }
        });

        let geoip = Arc::new(GeoIpResolver::with_endpoints(
            paths.clone(),
            vec!["http://127.0.0.1:9/geo".to_string()],
        ));
        let checker = Arc::new(ProxyHealthChecker::new(
            repo.clone(),
            vault,
            geoip,
            ProxyCheckConfig {
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(2),
                max_concurrency: 2,
                ..ProxyCheckConfig::default()
            },
        ));

        let proxy_node = seed_proxy(&repo, "127.0.0.1", port_429);
        let prof_id = seed_profile_with_opts(
            &repo,
            Some(proxy_node.id),
            false,
            NetworkPolicy::default(),
            json!({}),
            vec![],
        );
        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: port_429,
            username: None,
            password: None,
        };

        // Launch #1 under GeoIP 429: succeeds using cached GeoIP with ProxyBridgeServer active.
        let launch_1 = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_id,
                resolved_kernel: None,
                proxy_upstream: Some(upstream.clone()),
                proxy_checker: Some(Arc::clone(&checker)),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("launch #1 under GeoIP 429 must succeed using cached GeoIP");
        assert!(launch_1.instance.bridge_port.is_some());
        engine.stop(prof_id).await.expect("stop launch #1");

        // Launch #2 immediately after under GeoIP 429: MUST NOT fail with false ProxyUnreachable!
        let launch_2 = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_id,
                resolved_kernel: None,
                proxy_upstream: Some(upstream.clone()),
                proxy_checker: Some(Arc::clone(&checker)),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect("launch #2 under GeoIP 429 must not fail with false ProxyUnreachable");
        assert!(launch_2.instance.bridge_port.is_some());
        engine.stop(prof_id).await.expect("stop launch #2");

        // Case B: Proxy had a stale prior Error status in SQLite (with cached GeoIP), then came back
        // online while GeoIP endpoints return 429 -> must still launch without false ProxyUnreachable!
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id: proxy_node.id,
            exit_ip: None,
            country: None,
            city: None,
            timezone: None,
            latitude: None,
            longitude: None,
            latency_ms: None,
            health_status: ProxyHealthStatus::Error,
            checked_at: Utc::now().timestamp_millis(),
        })
        .expect("mark stale prior Error");

        let launch_3 = engine
            .launch_profile(LaunchProfileRequest {
                profile_id: prof_id,
                resolved_kernel: None,
                proxy_upstream: Some(upstream),
                proxy_checker: Some(checker),
                preflight_proxy_report: None,
                extra_addon_dirs: vec![],
                strict_proxy_mode: Some(false),
                browser_window_policy: None,
                host_work_area: None,
                force_ignore_warnings: false,
                disable_extension_auto_updates: false,
                on_status: None,
                on_exit: None,
            })
            .await
            .expect(
                "recovered working proxy with prior Error + cached GeoIP under 429 must launch",
            );
        assert!(launch_3.instance.bridge_port.is_some());
        engine.stop(prof_id).await.expect("stop launch #3");

        server_429.abort();
    }
}
