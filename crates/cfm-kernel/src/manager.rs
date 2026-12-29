//! Offline `.zip`/`.tar.zst` kernel import, BYO local Chromium registration, multi-version
//! isolation, engine-scoped active kernel switching (`KernelUaSynced`), safe deletion
//! (`KernelInUse` + symlink-escape defense), and runtime binary/resource/uBO path resolvers (`F019`).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cfm_domain::events::KernelUaSynced;
use cfm_domain::models::{ChromiumDialect, EngineKind, KernelRecord, ProfileFilter, TargetOs};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::DataRootPaths;
use chrono::Utc;
use data_encoding::HEXLOWER;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::downloader::{
    compute_file_sha256_blocking, extract_and_validate_kernel_archive, publish_extracted_kernel,
    verify_regular_rel_file_under, KernelDownloadRequest, KernelDownloader, KernelMeta,
    ProgressCallback, PublishKernelParams,
};
use crate::provider::{
    detect_archive_format, detect_chromium_version, ensure_windows_sxs_manifest,
    extract_dotted_quad_version, parse_chromium_major, KernelArchiveFormat, KernelProvider,
};
use crate::release::{
    parse_platform_asset_name, ReleaseClient, ReleaseFetchOptions, RemoteKernelManifest,
    RemoteKernelRelease,
};
use crate::{
    ensure_safe_kernels_dir, io_error, lock_kernel_ops, outside_data_root_error,
    parse_firefox_major, strip_camoufox_release_prefix, validate_kernel_dir_rel_path,
    validate_kernel_version, KernelPlatform,
};

#[derive(Debug, Deserialize)]
struct CamoufoxVersionJson {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    release: Option<String>,
}

/// Resolves and verifies the executable path for a managed or BYO [`KernelRecord`] on the host
/// platform. Exported for `cfm-engine` / `cfm-app` so binary resolution has a single source of truth.
pub fn resolve_kernel_binary_path(
    paths: &DataRootPaths,
    record: &KernelRecord,
) -> AppResult<PathBuf> {
    resolve_kernel_binary_path_for_platform(paths, record, KernelPlatform::current())
}

/// Resolves and verifies the executable path for a managed or BYO [`KernelRecord`] for an
/// explicit [`KernelPlatform`].
pub fn resolve_kernel_binary_path_for_platform(
    paths: &DataRootPaths,
    record: &KernelRecord,
    platform: KernelPlatform,
) -> AppResult<PathBuf> {
    if let Some(override_raw) = record.binary_path_override.as_deref() {
        let trimmed = override_raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(AppError::new(ErrorCode::KernelBinaryMissing)
                .with_param("path", override_raw.to_string()));
        }
        let path = Path::new(trimmed);
        let canonical = fs::canonicalize(path).map_err(|_| {
            AppError::new(ErrorCode::KernelBinaryMissing).with_param("path", trimmed.to_string())
        })?;
        let meta = fs::metadata(&canonical).map_err(|_| {
            AppError::new(ErrorCode::KernelBinaryMissing).with_param("path", trimmed.to_string())
        })?;
        if !meta.file_type().is_file() {
            return Err(AppError::new(ErrorCode::KernelBinaryMissing)
                .with_param("path", trimmed.to_string()));
        }
        return Ok(normalize_canonical_path(canonical));
    }

    let dir = resolve_managed_kernel_dir(paths, record)?;
    // Probe every layout candidate (new Camoucat names first, legacy Camoufox names as fallback)
    // so kernels installed before and after the upstream rename both resolve without migration.
    let Some(layout) = platform.resolve_installed_layout_for_engine(&dir, record.engine_kind)
    else {
        let bin_rel = platform.binary_rel_path_for_engine(record.engine_kind);
        return Err(AppError::new(ErrorCode::KernelBinaryMissing)
            .with_param("path", format!("{}/{bin_rel}", record.dir_rel_path)));
    };
    let expected_full_rel = format!("{}/{}", record.dir_rel_path, layout.binary_rel_path);

    let bin_path = paths.resolve_relative_path(&expected_full_rel)?;
    let verified_rel = paths.to_relative_path(&bin_path)?;
    if verified_rel != expected_full_rel {
        return Err(outside_data_root_error());
    }

    Ok(bin_path)
}

fn resolve_managed_kernel_dir(paths: &DataRootPaths, record: &KernelRecord) -> AppResult<PathBuf> {
    validate_kernel_dir_rel_path(&record.dir_rel_path)?;
    let _ = ensure_safe_kernels_dir(paths)?;
    let dir = paths.resolve_relative_path(&record.dir_rel_path)?;

    let meta = fs::symlink_metadata(&dir).map_err(|_| {
        AppError::new(ErrorCode::KernelBinaryMissing)
            .with_param("path", record.dir_rel_path.clone())
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(outside_data_root_error());
    }

    let verified_rel = paths.to_relative_path(&dir)?;
    if verified_rel != record.dir_rel_path {
        return Err(outside_data_root_error());
    }

    Ok(dir)
}

/// Manages installed multi-version Camoufox & Chromium kernels under `<DATA_ROOT>/kernels/`
/// as well as BYO custom external Chromium binaries.
pub struct KernelManager {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
    platform: KernelPlatform,
}

impl KernelManager {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>) -> Self {
        Self::with_platform(paths, repo, KernelPlatform::current())
    }

    pub fn with_platform(
        paths: DataRootPaths,
        repo: Arc<dyn StorageRepo>,
        platform: KernelPlatform,
    ) -> Self {
        Self {
            paths,
            repo,
            platform,
        }
    }

    pub fn platform(&self) -> KernelPlatform {
        self.platform
    }

    /// Discovers upstream remote releases for `engine_kind` and an optional validated `owner/repo`
    /// override (e.g. `aliasmode/aliasmode-chromium` for Chromium).
    pub async fn list_remote_releases_for_engine(
        &self,
        engine_kind: EngineKind,
        source_repo_override: Option<&str>,
        opts: &ReleaseFetchOptions,
    ) -> AppResult<Vec<RemoteKernelRelease>> {
        let client = ReleaseClient::for_engine(engine_kind, source_repo_override)?;
        client.fetch_releases(opts).await
    }

    /// Resolves `version` from upstream releases for `engine_kind` (matching namespaced `version`,
    /// `tag_name`, or raw dotted-quad `chromium_version`), downloads with HTTP `Range` resume,
    /// verifies SHA-256, extracts `.zip` or `.tar.zst`, synthesizes Windows SxS manifest when
    /// needed, and atomically publishes & records the kernel.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_and_install_for_engine(
        &self,
        engine_kind: EngineKind,
        source_repo_override: Option<&str>,
        version: &str,
        opts: &ReleaseFetchOptions,
        source: &str,
        cancel: CancellationToken,
        on_progress: Option<ProgressCallback>,
    ) -> AppResult<KernelRecord> {
        let trimmed = version.trim();
        let normalized_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .unwrap_or(trimmed);
        validate_kernel_version(normalized_v)?;

        let provider = KernelProvider::for_engine(engine_kind, source_repo_override)?;
        let client = ReleaseClient::for_provider(provider.clone());

        let releases = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(AppError::new(ErrorCode::DownloadCancelled)
                    .with_param("version", normalized_v));
            }
            res = client.fetch_releases(opts) => res?,
        };

        let release = select_matching_release(releases, &provider, trimmed, normalized_v)
            .ok_or_else(|| {
                AppError::new(ErrorCode::KernelNotFound).with_param("version", normalized_v)
            })?;

        let mut req = KernelDownloadRequest::from_release(&release);
        req.proxy = opts.proxy.clone();
        req.platform = opts.platform;
        req.source = source.to_string();

        let downloader = KernelDownloader::new(self.paths.clone(), Arc::clone(&self.repo));
        downloader
            .download_and_install(req, cancel, on_progress)
            .await
    }

    /// Imports a local offline Camoufox `.zip` archive (delegates to
    /// [`Self::import_offline_archive_for_engine`] with [`EngineKind::Camoufox`]).
    pub fn import_offline_kernel(
        &self,
        zip_path: &Path,
        version_override: Option<&str>,
    ) -> AppResult<KernelRecord> {
        self.import_offline_archive_for_engine(
            zip_path,
            EngineKind::Camoufox,
            None,
            version_override,
        )
    }

    /// Imports a local offline `.zip` (Camoufox or Chromium) or `.tar.zst` (Chromium) archive
    /// with full Zip-Slip / symlink containment validation, streaming SHA-256 computation,
    /// hang-safe version detection (NEVER running `chrome.exe --version`), Windows SxS manifest
    /// synthesis when required, `kernel.meta.json` generation, and relative-path DB persistence.
    pub fn import_offline_archive_for_engine(
        &self,
        archive_path: &Path,
        engine_kind: EngineKind,
        dialect: Option<ChromiumDialect>,
        version_override: Option<&str>,
    ) -> AppResult<KernelRecord> {
        // Fail fast on invalid `version_override` BEFORE touching `<DATA_ROOT>/kernels/` or reading disk.
        let validated_override = normalize_version_override(version_override)?;

        let meta = fs::metadata(archive_path).map_err(|_| {
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "file_not_found")
        })?;
        if !meta.is_file() {
            return Err(
                AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "not_a_file")
            );
        }
        if meta.len() > crate::downloader::MAX_EXTRACTED_BYTES {
            return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                .with_param("reason", "archive_too_large"));
        }

        match engine_kind {
            EngineKind::Camoufox => {
                let sha256 = compute_file_sha256_blocking(archive_path, None, "")?;

                let extracted = extract_and_validate_kernel_archive(
                    archive_path,
                    &self.paths,
                    self.platform,
                    EngineKind::Camoufox,
                    KernelArchiveFormat::Zip,
                    None,
                    "",
                )?;

                let (version, interface_version) = detect_offline_version(
                    &extracted.publish_src,
                    self.platform,
                    archive_path,
                    validated_override.as_deref(),
                )?;

                let firefox_major = parse_firefox_major(&version)
                    .or_else(|| {
                        read_application_ini_version(&extracted.publish_src, self.platform)
                            .as_deref()
                            .and_then(parse_firefox_major)
                    })
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::InvalidKernelArchive)
                            .with_param("reason", "invalid_version")
                    })?;

                publish_extracted_kernel(
                    &self.paths,
                    self.repo.as_ref(),
                    extracted,
                    PublishKernelParams {
                        version: &version,
                        firefox_major,
                        engine_kind: EngineKind::Camoufox,
                        dialect: None,
                        source_repo: None,
                        chromium_version: None,
                        sha256: &sha256,
                        source: "offline",
                        platform: self.platform,
                        interface_version,
                    },
                )
            }
            EngineKind::Chromium => {
                let format = detect_archive_format(archive_path)?;
                let sha256 = compute_file_sha256_blocking(archive_path, None, "")?;

                let extracted = extract_and_validate_kernel_archive(
                    archive_path,
                    &self.paths,
                    self.platform,
                    EngineKind::Chromium,
                    format,
                    None,
                    "",
                )?;

                let resolved_dialect = dialect.unwrap_or(ChromiumDialect::Apostate);
                let bin_rel = self
                    .platform
                    .binary_rel_path_for_engine(EngineKind::Chromium);
                let bin_path = join_rel_posix(&extracted.publish_src, bin_rel);
                let allow_exec = self.platform.os == TargetOs::host();

                let detected = detect_chromium_version(
                    &extracted.publish_src,
                    Some(&bin_path),
                    Some(archive_path),
                    Some(resolved_dialect),
                    allow_exec,
                );

                let version = if let Some(ref ov) = validated_override {
                    ov.clone()
                } else {
                    let prefix = detected.inferred_prefix.unwrap_or("chromium");
                    let candidate = if detected.version.starts_with(&format!("{prefix}-")) {
                        detected.version.clone()
                    } else {
                        format!("{prefix}-{}", detected.version)
                    };
                    validate_kernel_version(&candidate)?;
                    candidate
                };

                let chromium_version_opt =
                    extract_dotted_quad_version(&detected.version).or_else(|| {
                        validated_override
                            .as_deref()
                            .and_then(extract_dotted_quad_version)
                    });

                if self.platform.os == TargetOs::Windows {
                    if let Some(ref quad) = chromium_version_opt {
                        ensure_windows_sxs_manifest(&extracted.publish_src, quad)?;
                    }
                }

                let firefox_major = parse_chromium_major(&version)
                    .or_else(|| {
                        chromium_version_opt
                            .as_deref()
                            .and_then(parse_chromium_major)
                    })
                    .unwrap_or(0);

                publish_extracted_kernel(
                    &self.paths,
                    self.repo.as_ref(),
                    extracted,
                    PublishKernelParams {
                        version: &version,
                        firefox_major,
                        engine_kind: EngineKind::Chromium,
                        dialect: Some(resolved_dialect),
                        source_repo: None,
                        chromium_version: chromium_version_opt.as_deref(),
                        sha256: &sha256,
                        source: "offline",
                        platform: self.platform,
                        interface_version: 1,
                    },
                )
            }
        }
    }

    /// Registers a user-supplied external Chromium executable (BYO) without copying or mutating
    /// files in the user's folder. Deleting the returned record via [`Self::delete_kernel`]
    /// removes ONLY the SQLite row and NEVER touches the external binary or directory.
    pub fn register_custom_kernel(
        &self,
        binary_path: &Path,
        dialect: ChromiumDialect,
        label: Option<&str>,
    ) -> AppResult<KernelRecord> {
        if binary_path.as_os_str().is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "binary_path")
                .with_param("reason", "empty"));
        }
        if let Some(raw_str) = binary_path.to_str() {
            if raw_str.trim().is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "binary_path")
                    .with_param("reason", "empty"));
            }
            if raw_str.contains('\0') {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "binary_path")
                    .with_param("reason", "invalid_path"));
            }
        }

        let meta = fs::metadata(binary_path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                AppError::new(ErrorCode::KernelBinaryMissing)
                    .with_param("path", binary_path.display().to_string())
            } else {
                io_error("stat_custom_kernel", &binary_path.display().to_string())
            }
        })?;
        if !meta.file_type().is_file() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "binary_path")
                .with_param("reason", "not_a_regular_file"));
        }

        let canonical_raw = fs::canonicalize(binary_path).map_err(|_| {
            AppError::new(ErrorCode::KernelBinaryMissing)
                .with_param("path", binary_path.display().to_string())
        })?;
        let canonical_meta = fs::metadata(&canonical_raw).map_err(|_| {
            AppError::new(ErrorCode::KernelBinaryMissing)
                .with_param("path", binary_path.display().to_string())
        })?;
        if !canonical_meta.file_type().is_file() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "binary_path")
                .with_param("reason", "not_a_regular_file"));
        }

        let canonical = normalize_canonical_path(canonical_raw);
        let path_str = canonical
            .to_str()
            .ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "binary_path")
                    .with_param("reason", "non_utf8_path")
            })?
            .to_string();

        let version = match label.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_label) => sanitize_byo_label(raw_label)?,
            None => {
                let mut hasher = Sha256::new();
                hasher.update(path_str.as_bytes());
                let full_hex = HEXLOWER.encode(&hasher.finalize());
                format!("byo-{}", &full_hex[..8])
            }
        };

        let _kernel_lock = lock_kernel_ops(&self.paths)?;

        if self.repo.get_kernel(&version)?.is_some() {
            return Err(AppError::new(ErrorCode::DuplicateName)
                .with_param("entity", "kernel")
                .with_param("name", version));
        }

        let sha256 = compute_file_sha256_blocking(&canonical, None, "")?;

        let parent_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
        let allow_exec = self.platform.os == TargetOs::host();
        let detected = detect_chromium_version(
            parent_dir,
            Some(&canonical),
            None,
            Some(dialect),
            allow_exec,
        );
        let firefox_major = parse_chromium_major(&detected.version).unwrap_or(0);

        let is_active = self
            .repo
            .get_active_kernel_for_engine(EngineKind::Chromium)?
            .is_none();

        let record = KernelRecord {
            version,
            firefox_major,
            engine_kind: EngineKind::Chromium,
            dialect: Some(dialect),
            source_repo: None,
            binary_path_override: Some(path_str),
            dir_rel_path: String::new(),
            sha256,
            source: "custom_byo".to_string(),
            ubo_rel_path: None,
            is_active,
            installed_at: Utc::now().timestamp_millis(),
        };

        self.repo.upsert_kernel(&record)?;
        Ok(record)
    }

    pub fn list_installed_kernels(&self) -> AppResult<Vec<KernelRecord>> {
        self.repo.list_kernels()
    }

    /// Lists installed kernels belonging strictly to `engine_kind`.
    pub fn list_kernels_for_engine(&self, engine_kind: EngineKind) -> AppResult<Vec<KernelRecord>> {
        Ok(self
            .repo
            .list_kernels()?
            .into_iter()
            .filter(|k| k.engine_kind == engine_kind)
            .collect())
    }

    pub fn get_kernel(&self, version: &str) -> AppResult<Option<KernelRecord>> {
        self.repo.get_kernel(version)
    }

    /// Returns the active Camoufox kernel (delegates to [`Self::get_active_kernel_for_engine`]).
    pub fn get_active_kernel(&self) -> AppResult<Option<KernelRecord>> {
        self.get_active_kernel_for_engine(EngineKind::Camoufox)
    }

    /// Returns the active kernel for `engine_kind`.
    pub fn get_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
    ) -> AppResult<Option<KernelRecord>> {
        self.repo.get_active_kernel_for_engine(engine_kind)
    }

    /// Switches the global active Camoufox kernel (delegates to
    /// [`Self::set_active_kernel_for_engine`] with [`EngineKind::Camoufox`]).
    pub fn set_active_kernel(&self, version: &str) -> AppResult<KernelUaSynced> {
        self.set_active_kernel_for_engine(EngineKind::Camoufox, version)
    }

    /// Switches the active kernel version for `engine_kind` without disturbing the active kernel
    /// of the other engine, returning a [`KernelUaSynced`] summary counting non-trashed profiles
    /// of `engine_kind` following the engine default (`kernel_version.is_none()`).
    pub fn set_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
        version: &str,
    ) -> AppResult<KernelUaSynced> {
        // Strictly serialize active-kernel switching with delete/publish under `.kernel.lock -> db.lock_conn()`.
        let _kernel_lock = lock_kernel_ops(&self.paths)?;

        let record = self.repo.get_kernel(version)?.ok_or_else(|| {
            AppError::new(ErrorCode::KernelNotFound).with_param("version", version)
        })?;
        if record.engine_kind != engine_kind {
            return Err(AppError::new(ErrorCode::KernelNotFound)
                .with_param("version", version)
                .with_param("reason", "engine_kind_mismatch"));
        }

        // Verify on-disk containment & executable binary integrity before activating.
        let _binary = self.resolve_kernel_binary(&record)?;

        let old_version = self
            .repo
            .get_active_kernel_for_engine(engine_kind)?
            .map(|k| k.version);
        self.repo
            .set_active_kernel_for_engine(engine_kind, version)?;

        let affected_profiles = if old_version.as_deref() == Some(version) {
            0
        } else {
            self.repo
                .list_profiles(&ProfileFilter::default())?
                .into_iter()
                .filter(|p| p.engine_kind == engine_kind && p.kernel_version.is_none())
                .count() as u32
        };

        Ok(KernelUaSynced {
            old_version,
            new_version: version.to_string(),
            affected_profiles,
        })
    }

    /// Safely deletes an installed kernel version after enforcing:
    /// 1. Zero active leases for its engine (`count_running_profiles_for_kernel_and_engine == 0`).
    /// 2. For BYO custom kernels (`binary_path_override.is_some()`): removes ONLY the DB record
    ///    and NEVER deletes the user's external binary or directory.
    /// 3. For managed kernels: strict M1-grade symlink containment under `<DATA_ROOT>/kernels/`
    ///    and DB deletion with rollback if filesystem removal fails.
    pub fn delete_kernel(&self, version: &str) -> AppResult<()> {
        let _kernel_lock = lock_kernel_ops(&self.paths)?;

        let record = self.repo.get_kernel(version)?.ok_or_else(|| {
            AppError::new(ErrorCode::KernelNotFound).with_param("version", version)
        })?;

        let running = self
            .repo
            .count_running_profiles_for_kernel_and_engine(record.engine_kind, version)?;
        if running > 0 {
            return Err(AppError::new(ErrorCode::KernelInUse)
                .with_param("version", version)
                .with_param("count", running.to_string()));
        }

        // BYO custom local binary: remove ONLY the SQLite record — NEVER touch external disk paths!
        if record.binary_path_override.is_some() {
            self.repo.delete_kernel(version)?;
            return Ok(());
        }

        validate_kernel_dir_rel_path(&record.dir_rel_path)?;
        let _kernels_dir = ensure_safe_kernels_dir(&self.paths)?;
        let target_dir = self.paths.resolve_relative_path(&record.dir_rel_path)?;

        let dir_exists = match fs::symlink_metadata(&target_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(outside_data_root_error());
                }
                let verified_rel = self.paths.to_relative_path(&target_dir)?;
                if verified_rel != record.dir_rel_path {
                    return Err(outside_data_root_error());
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(_) => return Err(io_error("stat_kernel_dir", &record.dir_rel_path)),
        };

        self.repo.delete_kernel(version)?;

        if dir_exists && fs::remove_dir_all(&target_dir).is_err() {
            // Restore DB record so state remains consistent with disk.
            let _ = self.repo.upsert_kernel(&record);
            return Err(io_error("remove_kernel_dir", &record.dir_rel_path));
        }

        Ok(())
    }

    /// Resolves and verifies the on-disk directory of a managed kernel inside `<DATA_ROOT>/kernels/`.
    pub fn resolve_kernel_dir(&self, record: &KernelRecord) -> AppResult<PathBuf> {
        if record.binary_path_override.is_some() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "kernel")
                .with_param("reason", "custom_byo_no_managed_dir"));
        }
        resolve_managed_kernel_dir(&self.paths, record)
    }

    /// Resolves and verifies the executable path for an installed managed or BYO kernel.
    pub fn resolve_kernel_binary(&self, record: &KernelRecord) -> AppResult<PathBuf> {
        resolve_kernel_binary_path_for_platform(&self.paths, record, self.platform)
    }

    /// Resolves the resources directory (`<kernel_dir>` on Win/Linux, `*.app/Contents/Resources`
    /// on macOS, or parent dir of the validated executable for BYO custom kernels).
    pub fn resolve_kernel_resources_dir(&self, record: &KernelRecord) -> AppResult<PathBuf> {
        if record.binary_path_override.is_some() {
            let bin = self.resolve_kernel_binary(record)?;
            return bin.parent().map(Path::to_path_buf).ok_or_else(|| {
                AppError::new(ErrorCode::KernelBinaryMissing)
                    .with_param("path", bin.display().to_string())
            });
        }

        let dir = self.resolve_kernel_dir(record)?;
        let res_rel = self
            .platform
            .resolve_installed_layout_for_engine(&dir, record.engine_kind)
            .map_or_else(
                || {
                    self.platform
                        .resources_rel_path_for_engine(record.engine_kind)
                },
                |layout| layout.resources_rel_path,
            );
        if res_rel.is_empty() {
            return Ok(dir);
        }

        let full_rel = format!("{}/{res_rel}", record.dir_rel_path);
        let res_path = self.paths.resolve_relative_path(&full_rel)?;
        let meta = fs::symlink_metadata(&res_path)
            .map_err(|_| io_error("stat_kernel_resources", &full_rel))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(outside_data_root_error());
        }
        let verified_rel = self.paths.to_relative_path(&res_path)?;
        if verified_rel != full_rel {
            return Err(outside_data_root_error());
        }
        Ok(res_path)
    }

    /// Resolves the bundled uBlock Origin directory for Camoufox kernels if recorded and present.
    pub fn resolve_ubo_dir(&self, record: &KernelRecord) -> AppResult<Option<PathBuf>> {
        if record.engine_kind == EngineKind::Chromium || record.binary_path_override.is_some() {
            return Ok(None);
        }
        // Enforce identical `<DATA_ROOT>/kernels/` containment before resolving any child path.
        let _kernel_dir = self.resolve_kernel_dir(record)?;
        let Some(ref ubo_rel) = record.ubo_rel_path else {
            return Ok(None);
        };
        let prefix = format!("{}/", record.dir_rel_path);
        if !ubo_rel.starts_with(&prefix) {
            return Err(outside_data_root_error());
        }

        let ubo_path = self.paths.resolve_relative_path(ubo_rel)?;
        let meta = match fs::symlink_metadata(&ubo_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(io_error("stat_ubo_dir", ubo_rel)),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(outside_data_root_error());
        }
        let verified_rel = self.paths.to_relative_path(&ubo_path)?;
        if verified_rel != *ubo_rel {
            return Err(outside_data_root_error());
        }
        if !verify_regular_rel_file_under(&ubo_path, "manifest.json") {
            return Ok(None);
        }
        Ok(Some(ubo_path))
    }

    /// Reads and parses `kernel.meta.json` from a managed installed kernel directory.
    pub fn read_kernel_meta(&self, record: &KernelRecord) -> AppResult<KernelMeta> {
        if record.binary_path_override.is_some() {
            return Err(io_error("read_kernel_meta", "custom_byo"));
        }
        let dir = self.resolve_kernel_dir(record)?;
        let meta_rel = format!("{}/kernel.meta.json", record.dir_rel_path);
        if !verify_regular_rel_file_under(&dir, "kernel.meta.json") {
            return Err(io_error("read_kernel_meta", &meta_rel));
        }
        let meta_path = dir.join("kernel.meta.json");
        let raw =
            fs::read_to_string(&meta_path).map_err(|_| io_error("read_kernel_meta", &meta_rel))?;
        serde_json::from_str(&raw).map_err(|_| io_error("parse_kernel_meta", &meta_rel))
    }
}

fn normalize_canonical_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && rest.len() < 248
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'\\'
                {
                    let candidate = PathBuf::from(rest);
                    if fs::metadata(&candidate).is_ok_and(|m| m.file_type().is_file()) {
                        return candidate;
                    }
                }
            }
        }
    }
    path
}

fn sanitize_byo_label(raw: &str) -> AppResult<String> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "label")
            .with_param("reason", "invalid_label")
    };

    if raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains('\0')
        || raw.contains("..")
    {
        return Err(invalid());
    }

    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-') {
            if ch == '-' {
                if !prev_dash {
                    cleaned.push('-');
                    prev_dash = true;
                }
            } else {
                cleaned.push(ch);
                prev_dash = false;
            }
        } else if !prev_dash {
            cleaned.push('-');
            prev_dash = true;
        }
    }

    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    if trimmed.is_empty() {
        return Err(invalid());
    }

    let mut prefixed = if trimmed.starts_with("byo-") {
        trimmed.to_string()
    } else {
        format!("byo-{trimmed}")
    };
    if prefixed.len() > 128 {
        prefixed.truncate(128);
        while prefixed.ends_with('.') || prefixed.ends_with('-') {
            prefixed.pop();
        }
    }
    if prefixed == "byo" || prefixed.is_empty() {
        return Err(invalid());
    }
    validate_kernel_version(&prefixed).map_err(|_| invalid())?;
    Ok(prefixed)
}

fn select_matching_release(
    releases: Vec<RemoteKernelRelease>,
    provider: &KernelProvider,
    trimmed: &str,
    normalized_v: &str,
) -> Option<RemoteKernelRelease> {
    // Pass 1: exact release key or tag_name so older patch releases sharing a Chromium version
    // (e.g. `apostate-155.0.8059.31-v0.5.0`) never resolve to a newer sibling (`v0.5.1`).
    if let Some(pos) = releases
        .iter()
        .position(|r| r.version == trimmed || r.version == normalized_v || r.tag_name == trimmed)
    {
        return Some(releases.into_iter().nth(pos).expect("index in bounds"));
    }

    // Pass 2: backwards-compatible fallback for legacy un-tagged `apostate-<chromium_version>`
    // or bare dotted-quad `chromium_version` (selects the latest matching release).
    releases.into_iter().find(|r| {
        r.chromium_version.as_deref() == Some(trimmed)
            || r.chromium_version.as_deref() == Some(normalized_v)
            || r.chromium_version
                .as_deref()
                .and_then(|cv| provider.namespace_version(cv).ok())
                .as_deref()
                == Some(trimmed)
    })
}

fn normalize_version_override(version_override: Option<&str>) -> AppResult<Option<String>> {
    let Some(raw_override) = version_override.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let normalized = raw_override
        .strip_prefix('v')
        .or_else(|| raw_override.strip_prefix('V'))
        .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .unwrap_or(raw_override);
    validate_kernel_version(normalized)?;
    Ok(Some(normalized.to_string()))
}

fn detect_offline_version(
    kernel_root: &Path,
    platform: KernelPlatform,
    zip_path: &Path,
    validated_override: Option<&str>,
) -> AppResult<(String, u32)> {
    let manifest_info = read_extracted_manifest(kernel_root, platform);
    let interface_version = manifest_info.as_ref().map_or(1, |m| m.interface.max(1));

    // 1. Explicit caller override takes highest priority.
    if let Some(normalized) = validated_override {
        validate_kernel_version(normalized)?;
        return Ok((normalized.to_string(), interface_version));
    }

    // 2. Extracted `manifest.json` tag (stripped of leading `v`).
    if let Some(tag) = manifest_info.as_ref().and_then(|m| m.tag.as_deref()) {
        let candidate = tag.trim().strip_prefix('v').unwrap_or(tag.trim());
        if validate_kernel_version(candidate).is_ok() {
            return Ok((candidate.to_string(), interface_version));
        }
    }

    // 3. Extracted `version.json` (`{ "version": "159.0", "release": "beta.43" }`).
    if let Some(ver) = read_version_json(kernel_root, platform) {
        if validate_kernel_version(&ver).is_ok() {
            return Ok((ver, interface_version));
        }
    }

    // 4. Zip filename (`camoucat-|camoufox-<ver>-<os>.<arch>.zip` or `camoucat-|camoufox-<ver>.zip`)
    //    — takes precedence over Firefox `application.ini` so `-beta.XX` suffixes are preserved.
    if let Some(file_name) = zip_path.file_name().and_then(|n| n.to_str()) {
        if let Some((ver, _plat)) = parse_platform_asset_name(file_name) {
            return Ok((ver, interface_version));
        }
        if let Some(stem) =
            strip_camoufox_release_prefix(file_name).and_then(|s| s.strip_suffix(".zip"))
        {
            if validate_kernel_version(stem).is_ok() {
                return Ok((stem.to_string(), interface_version));
            }
        }
    }

    // 5. Fallback: extracted `application.ini` (`Version=159.0`) when archive was renamed.
    if let Some(ver) = read_application_ini_version(kernel_root, platform) {
        if validate_kernel_version(&ver).is_ok() {
            return Ok((ver, interface_version));
        }
    }

    Err(AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "unknown_version"))
}

fn join_rel_posix(root: &Path, rel: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        path.push(seg);
    }
    path
}

/// Distinct non-empty Camoufox resources dirs for `platform` (new Camoucat bundle first).
fn camoufox_resources_rel_candidates(platform: KernelPlatform) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for layout in platform.layout_candidates_for_engine(EngineKind::Camoufox) {
        let res = layout.resources_rel_path;
        if !res.is_empty() && !out.contains(&res) {
            out.push(res);
        }
    }
    out
}

fn metadata_rel_candidates(platform: KernelPlatform, file_name: &str) -> Vec<String> {
    let mut candidates = vec![file_name.to_string()];
    for res_rel in camoufox_resources_rel_candidates(platform) {
        candidates.push(format!("{res_rel}/{file_name}"));
    }
    candidates
}

fn read_extracted_manifest(
    kernel_root: &Path,
    platform: KernelPlatform,
) -> Option<RemoteKernelManifest> {
    for rel in metadata_rel_candidates(platform, "manifest.json") {
        if !verify_regular_rel_file_under(kernel_root, &rel) {
            continue;
        }
        let path = join_rel_posix(kernel_root, &rel);
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<RemoteKernelManifest>(&raw) {
                return Some(parsed);
            }
        }
    }
    None
}

fn read_version_json(kernel_root: &Path, platform: KernelPlatform) -> Option<String> {
    for rel in metadata_rel_candidates(platform, "version.json") {
        if !verify_regular_rel_file_under(kernel_root, &rel) {
            continue;
        }
        let path = join_rel_posix(kernel_root, &rel);
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<CamoufoxVersionJson>(&raw) else {
            continue;
        };
        let Some(ver) = parsed.version.map(|v| v.trim().to_string()) else {
            continue;
        };
        if ver.is_empty() {
            continue;
        }
        return match parsed
            .release
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(rel_tag) => Some(format!("{ver}-{rel_tag}")),
            None => Some(ver),
        };
    }
    None
}

fn read_application_ini_version(kernel_root: &Path, platform: KernelPlatform) -> Option<String> {
    let resources = camoufox_resources_rel_candidates(platform);
    let candidates: Vec<String> = if resources.is_empty() {
        vec!["application.ini".to_string()]
    } else {
        resources
            .iter()
            .map(|res| format!("{res}/application.ini"))
            .collect()
    };
    let rel = candidates
        .into_iter()
        .find(|rel| verify_regular_rel_file_under(kernel_root, rel))?;
    let path = join_rel_posix(kernel_root, &rel);
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Version=") {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;

    use cfm_domain::models::{Profile, ProfileFingerprint, ProfileLease, TargetOs};
    use cfm_storage::{Database, SqliteStorageRepo};
    use tempfile::TempDir;
    use uuid::Uuid;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;
    use crate::{KernelArch, KernelLayout};

    fn setup_manager(
        platform: KernelPlatform,
    ) -> (
        TempDir,
        DataRootPaths,
        Arc<SqliteStorageRepo>,
        KernelManager,
    ) {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let manager = KernelManager::with_platform(paths.clone(), repo.clone(), platform);
        (tmp, paths, repo, manager)
    }

    fn write_test_zip(
        path: &Path,
        platform: KernelPlatform,
        wrapper_dir: Option<&str>,
        include_ubo: bool,
        manifest_tag: Option<&str>,
    ) {
        let file = File::create(path).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default();

        let prefix = wrapper_dir.map(|d| format!("{d}/")).unwrap_or_default();
        zw.start_file(format!("{prefix}{}", platform.binary_rel_path()), opts)
            .unwrap();
        zw.write_all(b"#!/bin/sh\necho camoufox\n").unwrap();

        if include_ubo {
            zw.start_file(
                format!("{prefix}{}/manifest.json", platform.ubo_rel_subpath()),
                opts,
            )
            .unwrap();
            zw.write_all(br#"{"manifest_version":2,"name":"uBO"}"#)
                .unwrap();
        }

        if let Some(tag) = manifest_tag {
            zw.start_file(format!("{prefix}manifest.json"), opts)
                .unwrap();
            let body = serde_json::json!({
                "schema": 1,
                "tag": tag,
                "interface": 2
            })
            .to_string();
            zw.write_all(body.as_bytes()).unwrap();
        }

        zw.finish().unwrap();
    }

    fn insert_profile(
        repo: &SqliteStorageRepo,
        name: &str,
        kernel_version: Option<&str>,
        trashed: bool,
    ) -> Uuid {
        insert_profile_for_engine(repo, name, EngineKind::Camoufox, kernel_version, trashed)
    }

    fn insert_profile_for_engine(
        repo: &SqliteStorageRepo,
        name: &str,
        engine_kind: EngineKind,
        kernel_version: Option<&str>,
        trashed: bool,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let profile = Profile {
            id,
            name: name.to_string(),
            engine_kind,
            cdp_enabled: false,
            group_id: None,
            proxy_id: None,
            kernel_version: kernel_version.map(str::to_string),
            startup_urls: vec![],
            notes: String::new(),
            status_badge: None,
            color: None,
            avatar_icon: None,
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            ubo_enabled: engine_kind == EngineKind::Camoufox,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: 1_000,
            updated_at: 1_000,
            deleted_at: None,
        };
        let fp = ProfileFingerprint {
            profile_id: id,
            engine_type: engine_kind.as_str().to_string(),
            preset_id: "win11-rtx4060".to_string(),
            target_os: TargetOs::Windows,
            hardware: cfm_domain::models::PinnedHardware {
                preset_id: "win11-rtx4060".to_string(),
                target_os: TargetOs::Windows,
                os_version: "11".to_string(),
                display_label: "Win11 RTX 4060".to_string(),
                gpu_summary: "NVIDIA RTX 4060".to_string(),
                memory_gb: 16,
                properties: serde_json::Map::new(),
            },
            network_policy: cfm_domain::models::NetworkPolicy::default(),
            custom_overrides: serde_json::json!({}),
            pinned_at: 1_000,
            revision: 1,
            updated_at: 1_000,
        };
        repo.upsert_profile(&profile, &fp).unwrap();
        if trashed {
            repo.soft_delete_profile(id, 2_000).unwrap();
        }
        id
    }

    #[test]
    fn offline_import_valid_zip_win_linux_macos_and_single_wrapper() {
        for (platform, zip_name, wrapper) in [
            (
                KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                "camoufox-159.0-beta.43-lin.x86_64.zip",
                None,
            ),
            (
                KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64),
                "camoufox-159.0-beta.43-win.x86_64.zip",
                Some("camoufox-159.0-beta.43"),
            ),
            (
                KernelPlatform::new(TargetOs::Macos, KernelArch::Arm64),
                "custom-offline.zip",
                None,
            ),
        ] {
            let (tmp, _paths, _repo, manager) = setup_manager(platform);
            let zip_path = tmp.path().join(zip_name);
            let manifest_tag = if zip_name == "custom-offline.zip" {
                Some("v158.2-beta.5")
            } else {
                None
            };
            write_test_zip(&zip_path, platform, wrapper, true, manifest_tag);

            let rec = manager
                .import_offline_kernel(&zip_path, None)
                .expect("offline import succeeds");
            assert_eq!(rec.source, "offline");
            assert!(rec.is_active);
            assert!(rec.dir_rel_path.starts_with("kernels/camoufox-"));
            assert!(!rec.dir_rel_path.contains('\\'));
            assert!(rec.ubo_rel_path.is_some());

            let bin = manager
                .resolve_kernel_binary(&rec)
                .expect("binary resolves");
            assert!(bin.is_file());
            let ubo = manager.resolve_ubo_dir(&rec).expect("ubo resolves");
            assert!(ubo.is_some());
            let meta = manager.read_kernel_meta(&rec).expect("meta reads");
            assert_eq!(meta.version, rec.version);
            assert_eq!(meta.platform, platform.platform_id());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&bin).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o755);
            }
        }
    }

    #[test]
    fn offline_import_rejects_missing_binary_corrupt_zip_zip_slip_and_duplicate() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, _repo, manager) = setup_manager(platform);

        // 1. Corrupt non-zip file -> InvalidKernelArchive
        let corrupt = tmp.path().join("camoufox-159.0-lin.x86_64.zip");
        fs::write(&corrupt, b"not a zip archive").unwrap();
        let err = manager
            .import_offline_kernel(&corrupt, None)
            .expect_err("corrupt zip fails");
        assert_eq!(err.code, ErrorCode::InvalidKernelArchive);

        // 2. Valid zip missing platform binary -> InvalidKernelArchive
        let no_bin = tmp.path().join("camoufox-159.0-lin.x86_64.zip");
        {
            let f = File::create(&no_bin).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("README.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"hello").unwrap();
            zw.finish().unwrap();
        }
        let err = manager
            .import_offline_kernel(&no_bin, None)
            .expect_err("missing binary fails");
        assert_eq!(err.code, ErrorCode::InvalidKernelArchive);

        // 3. Zip-Slip archive -> ZipSlipDetected
        let slip = tmp.path().join("camoufox-159.0-lin.x86_64.zip");
        {
            let f = File::create(&slip).unwrap();
            let mut zw = ZipWriter::new(f);
            zw.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        let err = manager
            .import_offline_kernel(&slip, None)
            .expect_err("zip slip fails");
        assert_eq!(err.code, ErrorCode::ZipSlipDetected);

        // 4. Duplicate version -> DuplicateName (no overwrite)
        let valid = tmp.path().join("camoufox-159.0-beta.43-lin.x86_64.zip");
        write_test_zip(&valid, platform, None, false, None);
        manager
            .import_offline_kernel(&valid, None)
            .expect("first import ok");
        let err = manager
            .import_offline_kernel(&valid, None)
            .expect_err("second import must reject overwrite");
        assert_eq!(err.code, ErrorCode::DuplicateName);
    }

    #[test]
    fn multi_version_isolation_and_set_active_kernel_ua_sync_count() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, repo, manager) = setup_manager(platform);

        let zip_158 = tmp.path().join("camoufox-158.0-lin.x86_64.zip");
        let zip_159 = tmp.path().join("camoufox-159.0-beta.43-lin.x86_64.zip");
        write_test_zip(&zip_158, platform, None, false, None);
        write_test_zip(&zip_159, platform, None, true, None);

        let k158 = manager.import_offline_kernel(&zip_158, None).unwrap();
        let k159 = manager.import_offline_kernel(&zip_159, None).unwrap();
        assert!(k158.is_active);
        assert!(!k159.is_active);
        assert_eq!(manager.list_installed_kernels().unwrap().len(), 2);

        // 2 active default-following profiles, 1 pinned to 158.0, 1 trashed default-following.
        let _p1 = insert_profile(&repo, "Default A", None, false);
        let _p2 = insert_profile(&repo, "Default B", None, false);
        let _p3 = insert_profile(&repo, "Pinned 158", Some("158.0"), false);
        let _p4 = insert_profile(&repo, "Trashed Default", None, true);

        let synced = manager.set_active_kernel("159.0-beta.43").unwrap();
        assert_eq!(synced.old_version.as_deref(), Some("158.0"));
        assert_eq!(synced.new_version, "159.0-beta.43");
        assert_eq!(synced.affected_profiles, 2);

        // Re-activating same version affects 0 profiles.
        let noop = manager.set_active_kernel("159.0-beta.43").unwrap();
        assert_eq!(noop.old_version.as_deref(), Some("159.0-beta.43"));
        assert_eq!(noop.affected_profiles, 0);

        // Removing binary on disk makes set_active_kernel return KernelBinaryMissing.
        let bin_158 = manager.resolve_kernel_binary(&k158).unwrap();
        fs::remove_file(&bin_158).unwrap();
        let err = manager
            .set_active_kernel("158.0")
            .expect_err("missing binary blocks activation");
        assert_eq!(err.code, ErrorCode::KernelBinaryMissing);
    }

    #[test]
    fn delete_kernel_guards_pinned_and_active_default_leases() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths, repo, manager) = setup_manager(platform);

        let zip_158 = tmp.path().join("camoufox-158.0-lin.x86_64.zip");
        let zip_159 = tmp.path().join("camoufox-159.0-lin.x86_64.zip");
        write_test_zip(&zip_158, platform, None, false, None);
        write_test_zip(&zip_159, platform, None, false, None);
        manager.import_offline_kernel(&zip_158, None).unwrap();
        manager.import_offline_kernel(&zip_159, None).unwrap();
        manager.set_active_kernel("159.0").unwrap();

        let pinned_profile = insert_profile(&repo, "Pinned 158", Some("158.0"), false);
        let default_profile = insert_profile(&repo, "Default 159", None, false);

        // Acquire active lease on pinned 158 profile -> delete 158 blocked with KernelInUse(count=1).
        repo.try_acquire_lease(&ProfileLease {
            profile_id: pinned_profile,
            pid: 4242,
            process_start_time: 100,
            bridge_port: None,
            cdp_port: None,
            acquired_at: 1000,
            heartbeat_at: 1000,
            clear_on_exit: Default::default(),
        })
        .unwrap();

        let err = manager
            .delete_kernel("158.0")
            .expect_err("pinned lease blocks delete");
        assert_eq!(err.code, ErrorCode::KernelInUse);
        assert_eq!(err.params.get("version").map(String::as_str), Some("158.0"));
        assert_eq!(err.params.get("count").map(String::as_str), Some("1"));
        assert!(paths.kernels_dir().join("camoufox-158.0").exists());

        // Acquire active lease on default-following profile -> delete active 159 blocked!
        repo.try_acquire_lease(&ProfileLease {
            profile_id: default_profile,
            pid: 4243,
            process_start_time: 101,
            bridge_port: None,
            cdp_port: None,
            acquired_at: 1000,
            heartbeat_at: 1000,
            clear_on_exit: Default::default(),
        })
        .unwrap();

        let err_active = manager
            .delete_kernel("159.0")
            .expect_err("default-following lease blocks active kernel delete");
        assert_eq!(err_active.code, ErrorCode::KernelInUse);
        assert_eq!(
            err_active.params.get("count").map(String::as_str),
            Some("1")
        );

        // Release both leases -> both deletes succeed cleanly!
        repo.release_lease(pinned_profile).unwrap();
        repo.release_lease(default_profile).unwrap();
        manager.delete_kernel("158.0").expect("delete 158 ok");
        manager.delete_kernel("159.0").expect("delete 159 ok");
        assert!(!paths.kernels_dir().join("camoufox-158.0").exists());
        assert!(!paths.kernels_dir().join("camoufox-159.0").exists());
        assert!(manager.list_installed_kernels().unwrap().is_empty());
        assert!(manager.get_active_kernel().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn delete_kernel_symlink_escape_rejected_and_legitimate_symlinked_data_root_works() {
        use std::os::unix::fs::symlink;

        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths, _repo, manager) = setup_manager(platform);

        let zip_158 = tmp.path().join("camoufox-158.0-lin.x86_64.zip");
        write_test_zip(&zip_158, platform, None, false, None);
        manager.import_offline_kernel(&zip_158, None).unwrap();

        // Replace `kernels/camoufox-158.0` with symlink to outside target dir.
        let outside = tmp.path().join("outside_precious");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"do not delete").unwrap();
        let kernel_dir = paths.kernels_dir().join("camoufox-158.0");
        fs::remove_dir_all(&kernel_dir).unwrap();
        symlink(&outside, &kernel_dir).unwrap();

        let err = manager
            .delete_kernel("158.0")
            .expect_err("symlinked kernel dir must be rejected");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
        assert!(outside.join("keep.txt").exists());

        // Legitimate symlinked `<DATA_ROOT>` (`sym_root -> real_root`) still works end-to-end.
        let real_root = tmp.path().join("real_data_root");
        fs::create_dir_all(&real_root).unwrap();
        let sym_root = tmp.path().join("sym_data_root");
        symlink(&real_root, &sym_root).unwrap();

        let sym_paths = DataRootPaths::new(sym_root);
        sym_paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&sym_paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, sym_paths.clone()));
        let sym_mgr = KernelManager::with_platform(sym_paths, repo, platform);

        let rec = sym_mgr.import_offline_kernel(&zip_158, None).unwrap();
        assert_eq!(rec.dir_rel_path, "kernels/camoufox-158.0");
        sym_mgr.set_active_kernel("158.0").unwrap();
        sym_mgr.delete_kernel("158.0").unwrap();
    }

    #[test]
    fn offline_import_rejects_bad_version_override_before_touching_filesystem() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        // Create only db dir so `kernels/` does NOT exist yet.
        fs::create_dir_all(paths.db_dir()).unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let manager = KernelManager::with_platform(paths.clone(), repo, platform);

        let valid_zip = tmp.path().join("camoufox-159.0-lin.x86_64.zip");
        write_test_zip(&valid_zip, platform, None, false, None);

        for bad_override in [
            "../evil",
            "1.0/../../x",
            ".hidden",
            "..",
            ".",
            "-flag",
            "159.0.",
            "1.0\\evil",
            "C:1.0",
            "1.0\0x",
        ] {
            let err = manager
                .import_offline_kernel(&valid_zip, Some(bad_override))
                .expect_err("bad version_override must fail fast");
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "expected ValidationFailed for {bad_override:?}"
            );
            assert!(
                !paths.kernels_dir().exists(),
                "kernels/ dir must NOT be created on bad version_override {bad_override:?}"
            );
        }
    }

    #[test]
    fn offline_import_prefers_camoufox_zip_filename_over_coarse_application_ini_and_checks_macos_resources(
    ) {
        let lin = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, _repo, manager) = setup_manager(lin);

        let write_zip_with_app_ini = |path: &Path| {
            let f = File::create(path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file(lin.binary_rel_path(), opts).unwrap();
            zw.write_all(b"#!/bin/sh\necho camoufox\n").unwrap();
            zw.start_file("application.ini", opts).unwrap();
            zw.write_all(b"[App]\nName=Camoufox\nVersion=159.0\n")
                .unwrap();
            zw.finish().unwrap();
        };

        let zip_b42 = tmp.path().join("camoufox-159.0-beta.42-lin.x86_64.zip");
        let zip_b43 = tmp.path().join("camoufox-159.0-beta.43-lin.x86_64.zip");
        write_zip_with_app_ini(&zip_b42);
        write_zip_with_app_ini(&zip_b43);

        let r42 = manager
            .import_offline_kernel(&zip_b42, None)
            .expect("beta.42 installs cleanly");
        let r43 = manager
            .import_offline_kernel(&zip_b43, None)
            .expect("beta.43 installs side-by-side without colliding on 159.0");
        assert_eq!(r42.version, "159.0-beta.42");
        assert_eq!(r43.version, "159.0-beta.43");
        assert_eq!(manager.list_installed_kernels().unwrap().len(), 2);

        // macOS `Camoufox.app/Contents/Resources/version.json` & `manifest.json` lookup
        let mac = KernelPlatform::new(TargetOs::Macos, KernelArch::Arm64);
        let (tmp_m, _paths_m, _repo_m, mgr_m) = setup_manager(mac);
        let mac_zip = tmp_m.path().join("renamed-archive.zip");
        {
            let f = File::create(&mac_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file(mac.binary_rel_path(), opts).unwrap();
            zw.write_all(b"#!/bin/sh\necho mac\n").unwrap();
            zw.start_file(format!("{}/version.json", mac.resources_rel_path()), opts)
                .unwrap();
            zw.write_all(br#"{"version":"159.0","release":"beta.44"}"#)
                .unwrap();
            zw.start_file(format!("{}/manifest.json", mac.resources_rel_path()), opts)
                .unwrap();
            zw.write_all(br#"{"schema":1,"interface":3}"#).unwrap();
            zw.finish().unwrap();
        }
        let rec_m = mgr_m
            .import_offline_kernel(&mac_zip, None)
            .expect("macOS resources metadata resolves");
        assert_eq!(rec_m.version, "159.0-beta.44");
        let meta_m = mgr_m.read_kernel_meta(&rec_m).unwrap();
        assert_eq!(meta_m.interface_version, 3);
    }

    fn write_entries_zip(path: &Path, entries: &[(String, &[u8])]) {
        let f = File::create(path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        for (name, body) in entries {
            zw.start_file(name.as_str(), opts).unwrap();
            zw.write_all(body).unwrap();
        }
        zw.finish().unwrap();
    }

    fn camoucat_layout(platform: KernelPlatform) -> KernelLayout {
        platform.layout_candidates_for_engine(EngineKind::Camoufox)[0]
    }

    #[test]
    fn offline_import_renamed_camoucat_layouts_win_linux_macos_and_wrapper() {
        for (platform, zip_name, wrapper) in [
            (
                KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64),
                "camoucat-159.0-beta.47-lin.x86_64.zip",
                None,
            ),
            (
                KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64),
                "camoucat-159.0-beta.47-win.x86_64.zip",
                Some("camoucat-159.0-beta.47"),
            ),
            (
                // Single top-level `Camoucat.app` must be treated as the bundle, not a wrapper.
                KernelPlatform::new(TargetOs::Macos, KernelArch::Arm64),
                "camoucat-159.0-beta.47-mac.arm64.zip",
                None,
            ),
        ] {
            let layout = camoucat_layout(platform);
            assert!(layout
                .binary_rel_path
                .to_ascii_lowercase()
                .contains("camoucat"));
            let (tmp, _paths, _repo, manager) = setup_manager(platform);
            let zip_path = tmp.path().join(zip_name);
            let prefix = wrapper.map(|d| format!("{d}/")).unwrap_or_default();
            write_entries_zip(
                &zip_path,
                &[
                    (
                        format!("{prefix}{}", layout.binary_rel_path),
                        b"#!/bin/sh\necho camoucat\n",
                    ),
                    (
                        format!("{prefix}{}/manifest.json", layout.ubo_rel_subpath),
                        br#"{"manifest_version":2,"name":"uBO"}"#,
                    ),
                ],
            );

            let rec = manager
                .import_offline_kernel(&zip_path, None)
                .expect("renamed camoucat archive imports");
            assert_eq!(rec.version, "159.0-beta.47");
            // Install dir naming intentionally stays `camoufox-<ver>`.
            assert_eq!(rec.dir_rel_path, "kernels/camoufox-159.0-beta.47");
            assert_eq!(
                rec.ubo_rel_path.as_deref(),
                Some(format!("kernels/camoufox-159.0-beta.47/{}", layout.ubo_rel_subpath).as_str())
            );

            let bin = manager
                .resolve_kernel_binary(&rec)
                .expect("binary resolves");
            assert!(bin.is_file());
            assert!(bin
                .to_string_lossy()
                .replace('\\', "/")
                .ends_with(layout.binary_rel_path));
            assert!(manager
                .resolve_ubo_dir(&rec)
                .expect("ubo resolves")
                .is_some());

            let res = manager
                .resolve_kernel_resources_dir(&rec)
                .expect("resources");
            if layout.resources_rel_path.is_empty() {
                assert!(res.ends_with("camoufox-159.0-beta.47"));
            } else {
                assert!(res
                    .to_string_lossy()
                    .replace('\\', "/")
                    .ends_with(layout.resources_rel_path));
            }

            let meta = manager.read_kernel_meta(&rec).expect("meta reads");
            assert_eq!(meta.binary_rel_path, layout.binary_rel_path);
            assert_eq!(meta.resources_rel_path, layout.resources_rel_path);
        }
    }

    #[test]
    fn camoucat_version_detection_uses_filename_stem_then_application_ini_fallback() {
        let lin = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, _repo, manager) = setup_manager(lin);
        let bin = camoucat_layout(lin).binary_rel_path.to_string();

        // `camoucat-<ver>.zip` stem form.
        let stem_zip = tmp.path().join("camoucat-159.0-beta.46.zip");
        write_entries_zip(&stem_zip, &[(bin.clone(), b"#!/bin/sh\n")]);
        let r46 = manager.import_offline_kernel(&stem_zip, None).unwrap();
        assert_eq!(r46.version, "159.0-beta.46");

        // User-renamed archive: falls back to `application.ini` (`Vendor=Camoucat`).
        let renamed = tmp.path().join("my-download.zip");
        write_entries_zip(
            &renamed,
            &[
                (bin, b"#!/bin/sh\n"),
                (
                    "application.ini".to_string(),
                    b"[App]\nVendor=Camoucat\nName=Camoucat\nRemotingName=camoucat\nVersion=159.0-beta.47\n",
                ),
            ],
        );
        let r47 = manager.import_offline_kernel(&renamed, None).unwrap();
        assert_eq!(r47.version, "159.0-beta.47");

        // macOS: `application.ini` lives in `Camoucat.app/Contents/Resources`.
        let mac = KernelPlatform::new(TargetOs::Macos, KernelArch::Arm64);
        let (tmp_m, _paths_m, _repo_m, mgr_m) = setup_manager(mac);
        let mac_layout = camoucat_layout(mac);
        let mac_zip = tmp_m.path().join("renamed-mac.zip");
        write_entries_zip(
            &mac_zip,
            &[
                (mac_layout.binary_rel_path.to_string(), b"#!/bin/sh\n"),
                (
                    format!("{}/application.ini", mac_layout.resources_rel_path),
                    b"[App]\nName=Camoucat\nVersion=159.0-beta.47\n",
                ),
            ],
        );
        let rm = mgr_m.import_offline_kernel(&mac_zip, None).unwrap();
        assert_eq!(rm.version, "159.0-beta.47");
    }

    #[test]
    fn legacy_camoufox_and_renamed_camoucat_kernels_coexist_and_switch() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, repo, manager) = setup_manager(platform);

        let legacy_zip = tmp.path().join("camoufox-159.0-beta.43-lin.x86_64.zip");
        write_test_zip(&legacy_zip, platform, None, true, None);
        let renamed_zip = tmp.path().join("camoucat-159.0-beta.47-lin.x86_64.zip");
        write_entries_zip(
            &renamed_zip,
            &[("camoucat-bin".to_string(), b"#!/bin/sh\necho camoucat\n")],
        );

        let legacy = manager.import_offline_kernel(&legacy_zip, None).unwrap();
        let renamed = manager.import_offline_kernel(&renamed_zip, None).unwrap();
        assert!(legacy.is_active);
        assert_eq!(legacy.dir_rel_path, "kernels/camoufox-159.0-beta.43");
        assert_eq!(renamed.dir_rel_path, "kernels/camoufox-159.0-beta.47");

        let legacy_bin = manager.resolve_kernel_binary(&legacy).unwrap();
        assert!(legacy_bin.ends_with("camoufox-bin"));
        let renamed_bin = manager.resolve_kernel_binary(&renamed).unwrap();
        assert!(renamed_bin.ends_with("camoucat-bin"));

        let _follow = insert_profile(&repo, "Default", None, false);
        let _pinned = insert_profile(&repo, "Pinned b43", Some("159.0-beta.43"), false);

        let up = manager.set_active_kernel("159.0-beta.47").unwrap();
        assert_eq!(up.old_version.as_deref(), Some("159.0-beta.43"));
        assert_eq!(up.affected_profiles, 1);
        let down = manager.set_active_kernel("159.0-beta.43").unwrap();
        assert_eq!(down.new_version, "159.0-beta.43");
        assert_eq!(down.affected_profiles, 1);
    }

    #[test]
    fn both_binaries_prefer_camoucat_and_symlinked_binary_is_never_followed() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, _paths, _repo, manager) = setup_manager(platform);

        let zip = tmp.path().join("camoucat-159.0-beta.47-lin.x86_64.zip");
        write_entries_zip(
            &zip,
            &[
                ("camoufox-bin".to_string(), b"#!/bin/sh\necho legacy\n"),
                ("camoucat-bin".to_string(), b"#!/bin/sh\necho new\n"),
            ],
        );
        let rec = manager.import_offline_kernel(&zip, None).unwrap();
        let bin = manager.resolve_kernel_binary(&rec).unwrap();
        assert!(bin.ends_with("camoucat-bin"));
        assert_eq!(
            manager.read_kernel_meta(&rec).unwrap().binary_rel_path,
            "camoucat-bin"
        );

        #[cfg(unix)]
        {
            // Replace the preferred binary with a symlink: it must be skipped (legacy fallback),
            // and when no regular candidate remains resolution fails closed.
            let dir = bin.parent().unwrap().to_path_buf();
            fs::remove_file(&bin).unwrap();
            std::os::unix::fs::symlink(dir.join("camoufox-bin"), dir.join("camoucat-bin")).unwrap();
            let fallback = manager.resolve_kernel_binary(&rec).unwrap();
            assert!(fallback.ends_with("camoufox-bin"));

            fs::remove_file(dir.join("camoufox-bin")).unwrap();
            let outside = tmp.path().join("outside-bin");
            fs::write(&outside, b"#!/bin/sh\n").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("camoufox-bin")).unwrap();
            let err = manager
                .resolve_kernel_binary(&rec)
                .expect_err("symlinked binaries are rejected");
            assert_eq!(err.code, ErrorCode::KernelBinaryMissing);
        }
    }

    #[test]
    fn resolve_ubo_dir_enforces_kernels_dir_containment() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (_tmp, paths, _repo, manager) = setup_manager(platform);
        let rogue_dir = paths.root().join("rogue/addons/UBO");
        fs::create_dir_all(&rogue_dir).unwrap();
        fs::write(rogue_dir.join("manifest.json"), b"{}").unwrap();

        let synthetic = KernelRecord {
            version: "159.0".to_string(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            binary_path_override: None,
            dir_rel_path: "rogue".to_string(),
            sha256: "a".repeat(64),
            source: "offline".to_string(),
            ubo_rel_path: Some("rogue/addons/UBO".to_string()),
            is_active: false,
            installed_at: 1,
        };
        let err = manager
            .resolve_ubo_dir(&synthetic)
            .expect_err("non-kernels dir_rel_path must be rejected");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }

    fn write_chromium_test_zip(
        path: &Path,
        platform: KernelPlatform,
        wrapper_dir: Option<&str>,
        manifest_lock_ver: Option<&str>,
        include_sxs_manifest: Option<&str>,
    ) {
        let file = File::create(path).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        let prefix = wrapper_dir.map(|d| format!("{d}/")).unwrap_or_default();

        zw.start_file(
            format!(
                "{prefix}{}",
                platform.binary_rel_path_for_engine(EngineKind::Chromium)
            ),
            opts,
        )
        .unwrap();
        zw.write_all(b"fake-chrome").unwrap();

        if platform.os == TargetOs::Windows {
            zw.start_file(format!("{prefix}chrome_elf.dll"), opts)
                .unwrap();
            zw.write_all(b"MZ-elf").unwrap();
        }
        for res in ["icudtl.dat", "resources.pak", "v8_context_snapshot.bin"] {
            zw.start_file(format!("{prefix}{res}"), opts).unwrap();
            zw.write_all(b"res").unwrap();
        }
        zw.start_file(format!("{prefix}locales/en-US.pak"), opts)
            .unwrap();
        zw.write_all(b"pak").unwrap();

        if let Some(lock_ver) = manifest_lock_ver {
            zw.start_file(format!("{prefix}build/MANIFEST.lock"), opts)
                .unwrap();
            zw.write_all(format!("chromium_version = \"{lock_ver}\"\n").as_bytes())
                .unwrap();
        }
        if let Some(sxs_ver) = include_sxs_manifest {
            zw.start_file(format!("{prefix}{sxs_ver}.manifest"), opts)
                .unwrap();
            zw.write_all(b"<upstream-manifest/>\n").unwrap();
        }
        zw.finish().unwrap();
    }

    #[test]
    fn byo_custom_kernel_register_resolve_lease_guard_and_delete_preserves_user_files() {
        let platform = KernelPlatform::current();
        let (tmp, paths, repo, manager) = setup_manager(platform);

        // External user folder completely outside `<DATA_ROOT>`
        let ext_dir = tmp.path().join("user_ungoogled_155.0.8059.31");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_bin = ext_dir.join(if cfg!(windows) {
            "chrome.exe"
        } else {
            "chrome"
        });
        let sibling_file = ext_dir.join("precious_user_file.txt");
        fs::write(&ext_bin, b"not-a-real-browser-binary").unwrap();
        fs::write(&sibling_file, b"keep-me-forever").unwrap();

        // Validation guards: empty, whitespace, missing, directory, traversal label
        assert_eq!(
            manager
                .register_custom_kernel(Path::new(""), ChromiumDialect::Vanilla, None)
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            manager
                .register_custom_kernel(
                    &ext_dir.join("missing.exe"),
                    ChromiumDialect::Vanilla,
                    None
                )
                .unwrap_err()
                .code,
            ErrorCode::KernelBinaryMissing
        );
        assert_eq!(
            manager
                .register_custom_kernel(&ext_dir, ChromiumDialect::Vanilla, None)
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            manager
                .register_custom_kernel(&ext_bin, ChromiumDialect::Vanilla, Some("../escape"))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );

        // Default hash-based version key (`byo-<8-hex>`)
        let byo_auto = manager
            .register_custom_kernel(&ext_bin, ChromiumDialect::FingerprintChromium, None)
            .expect("BYO registration succeeds");
        assert!(byo_auto.version.starts_with("byo-"));
        assert_eq!(byo_auto.version.len(), 12);
        assert_eq!(byo_auto.engine_kind, EngineKind::Chromium);
        assert_eq!(byo_auto.dialect, Some(ChromiumDialect::FingerprintChromium));
        assert_eq!(byo_auto.source, "custom_byo");
        assert_eq!(byo_auto.dir_rel_path, "");
        assert_eq!(byo_auto.firefox_major, 155);
        assert!(byo_auto.binary_path_override.is_some());
        assert!(byo_auto.is_active);

        // Duplicate registration without label hits DuplicateName
        assert_eq!(
            manager
                .register_custom_kernel(&ext_bin, ChromiumDialect::FingerprintChromium, None)
                .unwrap_err()
                .code,
            ErrorCode::DuplicateName
        );

        // Sanitized custom label
        let byo_labeled = manager
            .register_custom_kernel(&ext_bin, ChromiumDialect::Vanilla, Some("My Chrome 155!"))
            .expect("labeled BYO registration succeeds");
        assert_eq!(byo_labeled.version, "byo-My-Chrome-155");
        assert!(!byo_labeled.is_active);

        // Exported standalone resolver matches external binary path
        let resolved = resolve_kernel_binary_path(&paths, &byo_auto).unwrap();
        assert_eq!(
            fs::canonicalize(&resolved).unwrap(),
            fs::canonicalize(&ext_bin).unwrap()
        );
        assert_eq!(manager.resolve_ubo_dir(&byo_auto).unwrap(), None);

        // Active Camoufox lease must NOT block deleting active Chromium BYO kernel!
        let fox_profile =
            insert_profile_for_engine(&repo, "Fox Running", EngineKind::Camoufox, None, false);
        repo.try_acquire_lease(&ProfileLease {
            profile_id: fox_profile,
            pid: 9001,
            process_start_time: 10,
            bridge_port: None,
            cdp_port: None,
            acquired_at: 1000,
            heartbeat_at: 1000,
            clear_on_exit: Default::default(),
        })
        .unwrap();

        // Active Chromium lease DOES block deleting active Chromium BYO kernel!
        let chr_profile =
            insert_profile_for_engine(&repo, "Chrome Running", EngineKind::Chromium, None, false);
        repo.try_acquire_lease(&ProfileLease {
            profile_id: chr_profile,
            pid: 9002,
            process_start_time: 11,
            bridge_port: None,
            cdp_port: Some(9222),
            acquired_at: 1000,
            heartbeat_at: 1000,
            clear_on_exit: Default::default(),
        })
        .unwrap();
        assert_eq!(
            manager.delete_kernel(&byo_auto.version).unwrap_err().code,
            ErrorCode::KernelInUse
        );

        // Release Chromium lease (keep Camoufox lease!) -> BYO deletes DB row ONLY!
        repo.release_lease(chr_profile).unwrap();
        manager
            .delete_kernel(&byo_auto.version)
            .expect("BYO delete succeeds when only Camoufox is running");
        manager.delete_kernel(&byo_labeled.version).unwrap();
        assert!(manager.get_kernel(&byo_auto.version).unwrap().is_none());

        // CRITICAL: user's external binary, sibling file, and directory MUST remain untouched!
        assert!(ext_bin.is_file());
        assert_eq!(fs::read(&ext_bin).unwrap(), b"not-a-real-browser-binary");
        assert!(sibling_file.is_file());
        assert_eq!(fs::read(&sibling_file).unwrap(), b"keep-me-forever");
        assert!(ext_dir.is_dir());
    }

    #[test]
    fn independent_active_kernels_per_engine_and_offline_chromium_zip_tar_zst_imports() {
        let win = KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64);
        let (tmp, paths, repo, manager) = setup_manager(win);

        // Install 2 Camoufox kernels
        let fox_158 = tmp.path().join("camoufox-158.0-win.x86_64.zip");
        let fox_159 = tmp.path().join("camoufox-159.0-win.x86_64.zip");
        write_test_zip(&fox_158, win, None, false, None);
        write_test_zip(&fox_159, win, None, false, None);
        let k_fox_158 = manager.import_offline_kernel(&fox_158, None).unwrap();
        let k_fox_159 = manager.import_offline_kernel(&fox_159, None).unwrap();
        assert!(k_fox_158.is_active);
        assert!(!k_fox_159.is_active);

        // Install stock Apostate Windows ZIP (omits SxS manifest -> MUST synthesize!)
        let ap_zip = tmp.path().join("apostate-155.0.8059.31-windows-x64.zip");
        write_chromium_test_zip(
            &ap_zip,
            win,
            Some("apostate-155.0.8059.31-windows-x64"),
            Some("155.0.8059.31"),
            None,
        );
        let k_ap = manager
            .import_offline_archive_for_engine(&ap_zip, EngineKind::Chromium, None, None)
            .expect("offline Apostate ZIP imports cleanly");
        assert_eq!(k_ap.version, "apostate-155.0.8059.31");
        assert_eq!(k_ap.firefox_major, 155);
        assert_eq!(k_ap.engine_kind, EngineKind::Chromium);
        assert_eq!(k_ap.dialect, Some(ChromiumDialect::Apostate));
        assert!(k_ap.is_active, "first Chromium kernel auto-activates");

        // Camoufox active kernel MUST still be 158.0!
        assert_eq!(
            manager
                .get_active_kernel_for_engine(EngineKind::Camoufox)
                .unwrap()
                .map(|k| k.version),
            Some("158.0".to_string())
        );

        let sxs_path = paths
            .kernels_dir()
            .join("apostate-155.0.8059.31")
            .join("155.0.8059.31.manifest");
        assert!(sxs_path.is_file(), "SxS manifest must be synthesized");

        // Install AliasMode Windows ZIP that already ships its own upstream SxS manifest -> preserved!
        let am_zip = tmp
            .path()
            .join("aliasmode-chromium-156.0.9000.1-windows-x64.zip");
        write_chromium_test_zip(&am_zip, win, None, None, Some("156.0.9000.1"));
        let k_am = manager
            .import_offline_archive_for_engine(&am_zip, EngineKind::Chromium, None, None)
            .expect("offline AliasMode ZIP imports cleanly");
        assert_eq!(k_am.version, "aliasmode-156.0.9000.1");
        assert_eq!(k_am.firefox_major, 156);
        assert!(
            !k_am.is_active,
            "second Chromium kernel does not displace first"
        );
        assert_eq!(
            fs::read_to_string(
                paths
                    .kernels_dir()
                    .join("aliasmode-156.0.9000.1")
                    .join("156.0.9000.1.manifest")
            )
            .unwrap(),
            "<upstream-manifest/>\n"
        );

        // Engine-filtered listing
        assert_eq!(
            manager
                .list_kernels_for_engine(EngineKind::Camoufox)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            manager
                .list_kernels_for_engine(EngineKind::Chromium)
                .unwrap()
                .len(),
            2
        );

        // Create profiles for both engines
        insert_profile_for_engine(&repo, "Fox Default 1", EngineKind::Camoufox, None, false);
        insert_profile_for_engine(&repo, "Fox Default 2", EngineKind::Camoufox, None, false);
        insert_profile_for_engine(&repo, "Chr Default 1", EngineKind::Chromium, None, false);
        insert_profile_for_engine(
            &repo,
            "Chr Pinned",
            EngineKind::Chromium,
            Some("apostate-155.0.8059.31"),
            false,
        );
        insert_profile_for_engine(&repo, "Chr Trashed", EngineKind::Chromium, None, true);

        // Cross-engine activation must fail with KernelNotFound(engine_kind_mismatch)
        let mismatch = manager
            .set_active_kernel_for_engine(EngineKind::Camoufox, "aliasmode-156.0.9000.1")
            .unwrap_err();
        assert_eq!(mismatch.code, ErrorCode::KernelNotFound);
        assert_eq!(
            mismatch.params.get("reason").map(String::as_str),
            Some("engine_kind_mismatch")
        );

        // Switching Chromium active kernel counts ONLY the 1 non-trashed default-following Chromium profile
        let synced = manager
            .set_active_kernel_for_engine(EngineKind::Chromium, "aliasmode-156.0.9000.1")
            .unwrap();
        assert_eq!(
            synced.old_version.as_deref(),
            Some("apostate-155.0.8059.31")
        );
        assert_eq!(synced.new_version, "aliasmode-156.0.9000.1");
        assert_eq!(synced.affected_profiles, 1);

        // Both engines hold independent active kernels simultaneously!
        assert_eq!(
            manager.get_active_kernel().unwrap().map(|k| k.version),
            Some("158.0".to_string())
        );
        assert_eq!(
            manager
                .get_active_kernel_for_engine(EngineKind::Chromium)
                .unwrap()
                .map(|k| k.version),
            Some("aliasmode-156.0.9000.1".to_string())
        );

        // Offline `.tar.zst` import on Linux platform with fallback `"custom"` version
        let lin = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp_l, _paths_l, _repo_l, mgr_l) = setup_manager(lin);
        let tzst_path = tmp_l.path().join("renamed-build.tar.zst");
        fs::write(
            &tzst_path,
            crate::archive::tests::build_valid_chromium_tar_zst(lin, Some("unwrapped-chr")),
        )
        .unwrap();
        let k_custom = mgr_l
            .import_offline_archive_for_engine(
                &tzst_path,
                EngineKind::Chromium,
                Some(ChromiumDialect::Vanilla),
                None,
            )
            .expect("renamed Chromium .tar.zst falls back cleanly to custom");
        assert_eq!(k_custom.version, "chromium-custom");
        assert_eq!(k_custom.firefox_major, 0);
        assert_eq!(k_custom.dialect, Some(ChromiumDialect::Vanilla));
        assert!(mgr_l.resolve_kernel_binary(&k_custom).unwrap().is_file());
    }

    #[test]
    fn select_matching_release_prefers_exact_patch_and_supports_legacy_untagged_fallback() {
        let provider = KernelProvider::for_engine(EngineKind::Chromium, None).unwrap();
        let make = |tag: &str, sha: &str| RemoteKernelRelease {
            tag_name: tag.to_string(),
            version: format!("apostate-155.0.8059.31-{tag}"),
            firefox_major: 155,
            engine_kind: EngineKind::Chromium,
            dialect: Some(ChromiumDialect::Apostate),
            source_repo: Some("heretic-tech/apostate".to_string()),
            archive_format: KernelArchiveFormat::Zip,
            chromium_version: Some("155.0.8059.31".to_string()),
            prerelease: false,
            published_at: Some("2026-10-05T08:00:00Z".to_string()),
            asset_name: "apostate-155.0.8059.31-windows-x64.zip".to_string(),
            download_url: format!("https://example.com/{tag}.zip"),
            size_bytes: 1234,
            sha256: Some(sha.to_string()),
            interface_version: 1,
            manifest: None,
            apostate_manifest: None,
        };
        let list = vec![make("v0.5.1", "8e55"), make("v0.5.0", "4e13")];

        // Exact older patch key resolves strictly to v0.5.0.
        let older = select_matching_release(
            list.clone(),
            &provider,
            "apostate-155.0.8059.31-v0.5.0",
            "apostate-155.0.8059.31-v0.5.0",
        )
        .expect("v0.5.0 must match");
        assert_eq!(older.tag_name, "v0.5.0");
        assert_eq!(older.sha256.as_deref(), Some("4e13"));

        // Tag match resolves strictly to v0.5.0.
        let by_tag = select_matching_release(list.clone(), &provider, "v0.5.0", "0.5.0")
            .expect("tag v0.5.0 must match");
        assert_eq!(by_tag.version, "apostate-155.0.8059.31-v0.5.0");

        // Legacy un-tagged key falls back to the latest (first) release v0.5.1.
        let legacy = select_matching_release(
            list.clone(),
            &provider,
            "apostate-155.0.8059.31",
            "apostate-155.0.8059.31",
        )
        .expect("legacy key must fall back to latest");
        assert_eq!(legacy.tag_name, "v0.5.1");

        // Bare dotted-quad falls back to latest v0.5.1.
        let quad = select_matching_release(list, &provider, "155.0.8059.31", "155.0.8059.31")
            .expect("bare chromium_version must fall back to latest");
        assert_eq!(quad.tag_name, "v0.5.1");
    }
}
