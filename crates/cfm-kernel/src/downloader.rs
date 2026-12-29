//! Resumable HTTP `Range` kernel download, cancellation, throttled progress reporting,
//! streaming SHA-256 verification, and zip-slip/symlink hardened extraction (`F018`).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cfm_domain::events::{KernelDownloadPhase, KernelDownloadProgress};
use cfm_domain::models::{ChromiumDialect, EngineKind, KernelRecord, TargetOs};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::DataRootPaths;
use chrono::Utc;
use data_encoding::HEXLOWER;
use reqwest::header::{CONTENT_RANGE, ETAG, IF_RANGE, LAST_MODIFIED, RANGE};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use specta::Type;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::archive::{
    extract_and_validate_kernel_tar_zst, finalize_and_create_symlinks,
    locate_kernel_root_and_binary_for_engine, validate_contained_symlink_target,
    validate_symlink_set, verify_chromium_siblings, PendingSymlink, MAX_SYMLINK_TARGET_BYTES,
};
use crate::provider::{
    detect_chromium_dotted_quad_passive, ensure_windows_sxs_manifest, extract_dotted_quad_version,
    install_dir_name_for_engine, is_dotted_quad_version, KernelArchiveFormat,
};
use crate::release::RemoteKernelRelease;
use crate::{
    build_http_client, classify_reqwest_error, ensure_safe_downloads_dir, ensure_safe_kernels_dir,
    io_error, lock_kernel_ops, normalize_sha256_hex, outside_data_root_error, redact_url_for_log,
    try_lock_version_download, validate_kernel_version, verify_safe_regular_or_missing,
    KernelLayout, KernelPlatform, KernelProxyConfig,
};

/// Upper bound on entries accepted in a kernel archive (`.zip` or `.tar.zst`).
pub(crate) const MAX_ZIP_ENTRIES: usize = 100_000;
/// Upper bound on total decompressed archive size (8 GiB zip/zstd-bomb cap).
pub(crate) const MAX_EXTRACTED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Upper bound on compressed download size (8 GiB cap matching extracted zip limit).
const MAX_DOWNLOAD_BYTES: u64 = MAX_EXTRACTED_BYTES;
/// Persist `.state.json` at least every 1 MiB written during download.
const STATE_SAVE_BYTE_INTERVAL: u64 = 1024 * 1024;
/// Persist `.state.json` at least every 1 second during download.
const STATE_SAVE_TIME_INTERVAL: Duration = Duration::from_secs(1);

/// Progress sink invoked with throttled [`KernelDownloadProgress`] updates.
pub type ProgressCallback = Arc<dyn Fn(KernelDownloadProgress) + Send + Sync>;

/// Parameters for downloading, verifying, and installing a kernel archive (Camoufox or Chromium).
#[derive(Debug, Clone)]
pub struct KernelDownloadRequest {
    pub version: String,
    /// Firefox major version for Camoufox, or Chromium major version for Chromium kernels.
    pub firefox_major: u32,
    pub engine_kind: EngineKind,
    pub dialect: Option<ChromiumDialect>,
    pub source_repo: Option<String>,
    pub archive_format: KernelArchiveFormat,
    /// Optional raw dotted-quad Chromium version (e.g. `155.0.8059.31`) for Windows SxS synthesis.
    pub chromium_version: Option<String>,
    pub download_url: String,
    pub expected_sha256: Option<String>,
    pub expected_size: Option<u64>,
    pub source: String,
    pub interface_version: u32,
    pub proxy: KernelProxyConfig,
    pub platform: KernelPlatform,
    pub connect_timeout: Duration,
    pub progress_throttle: Duration,
    pub chunk_read_timeout: Duration,
}

/// Backward-compatible alias for [`KernelDownloadRequest`].
pub type DownloadKernelRequest = KernelDownloadRequest;

impl KernelDownloadRequest {
    pub fn new(
        version: impl Into<String>,
        firefox_major: u32,
        download_url: impl Into<String>,
    ) -> Self {
        Self {
            version: version.into(),
            firefox_major,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: None,
            archive_format: KernelArchiveFormat::Zip,
            chromium_version: None,
            download_url: download_url.into(),
            expected_sha256: None,
            expected_size: None,
            source: "github".to_string(),
            interface_version: 1,
            proxy: KernelProxyConfig::System,
            platform: KernelPlatform::current(),
            connect_timeout: Duration::from_secs(20),
            progress_throttle: Duration::from_millis(100),
            chunk_read_timeout: Duration::from_secs(60),
        }
    }

    /// Builds a [`KernelDownloadRequest`] preserving all dual-core metadata from a discovered
    /// [`RemoteKernelRelease`].
    pub fn from_release(release: &RemoteKernelRelease) -> Self {
        let mut req = Self::new(
            release.version.clone(),
            release.firefox_major,
            release.download_url.clone(),
        );
        req.engine_kind = release.engine_kind;
        req.dialect = release.dialect;
        req.source_repo = release.source_repo.clone();
        req.archive_format = release.archive_format;
        req.chromium_version = release.chromium_version.clone();
        req.expected_sha256 = release.sha256.clone();
        req.expected_size = (release.size_bytes > 0).then_some(release.size_bytes);
        req.interface_version = release.interface_version.max(1);
        req
    }
}

/// Persisted HTTP `Range` resume metadata stored at `<DATA_ROOT>/kernels/.downloads/<ver>.state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadResumeState {
    pub version: String,
    /// Userinfo-redacted URL (never contains proxy or URL credentials).
    pub url: String,
    pub expected_sha256: Option<String>,
    pub total_bytes: Option<u64>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub downloaded_bytes: u64,
    pub updated_at: i64,
}

/// Metadata written to `<DATA_ROOT>/kernels/<dir>/kernel.meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct KernelMeta {
    pub version: String,
    pub firefox_major: u32,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub dialect: Option<ChromiumDialect>,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub chromium_version: Option<String>,
    pub sha256: String,
    pub source: String,
    pub installed_at: i64,
    pub platform: String,
    pub binary_rel_path: String,
    pub resources_rel_path: String,
    pub ubo_rel_path: Option<String>,
    pub interface_version: u32,
}

/// Resumable downloader & hardened installer for Camoufox kernel archives.
pub struct KernelDownloader {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
}

impl KernelDownloader {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>) -> Self {
        Self { paths, repo }
    }

    /// Downloads (with HTTP `Range` resume), verifies SHA-256, extracts with strict Zip-Slip
    /// & symlink protection, writes `kernel.meta.json`, atomically publishes to
    /// `<DATA_ROOT>/kernels/camoufox-<version>/`, and persists the `KernelRecord`.
    pub async fn download_and_install(
        &self,
        req: KernelDownloadRequest,
        cancel: CancellationToken,
        on_progress: Option<ProgressCallback>,
    ) -> AppResult<KernelRecord> {
        validate_kernel_version(&req.version)?;
        if req.firefox_major == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "firefox_major")
                .with_param("reason", "invalid_firefox_major"));
        }

        let expected_sha256 = match req.expected_sha256.as_deref() {
            Some(raw) => Some(normalize_sha256_hex(raw).ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "expected_sha256")
                    .with_param("reason", "invalid_sha256")
            })?),
            None => None,
        };

        let kernels_dir = ensure_safe_kernels_dir(&self.paths)?;
        let downloads_dir = ensure_safe_downloads_dir(&self.paths)?;

        // Never overwrite an already-installed kernel version.
        let final_dir =
            kernels_dir.join(install_dir_name_for_engine(req.engine_kind, &req.version));
        if self.repo.get_kernel(&req.version)?.is_some() || final_dir.symlink_metadata().is_ok() {
            return Err(AppError::new(ErrorCode::DuplicateName)
                .with_param("entity", "kernel")
                .with_param("name", req.version));
        }

        // Serialize concurrent downloads of the exact same version.
        let _dl_lock = try_lock_version_download(&self.paths, &req.version)?;

        let part_name = format!("{}.part", req.version);
        let state_name = format!("{}.state.json", req.version);
        let part_path = downloads_dir.join(&part_name);
        let state_path = downloads_dir.join(&state_name);
        let part_rel = format!("kernels/.downloads/{part_name}");
        let state_rel = format!("kernels/.downloads/{state_name}");

        verify_safe_regular_or_missing(&self.paths, &part_path, &part_rel)?;
        verify_safe_regular_or_missing(&self.paths, &state_path, &state_rel)?;

        if cancel.is_cancelled() {
            emit_progress(
                &on_progress,
                &req.version,
                KernelDownloadPhase::Cancelled,
                0,
                req.expected_size,
                0,
                None,
            );
            return Err(
                AppError::new(ErrorCode::DownloadCancelled).with_param("version", req.version)
            );
        }

        let redacted_url = redact_url_for_log(&req.download_url);

        // Initialize resume state from existing `.part` and `.state.json`.
        let (mut resume_offset, mut saved_state) = init_resume_state(
            &part_path,
            &state_path,
            &req.version,
            &redacted_url,
            expected_sha256.as_deref(),
            req.expected_size,
        )?;

        let mut total_bytes = saved_state
            .as_ref()
            .and_then(|s| s.total_bytes)
            .or(req.expected_size);

        // Fast-path: if `.state.json` explicitly recorded full completion matching `.part` length
        // from the same source (or a verified identical expected SHA-256 across mirrors),
        // proceed directly to SHA-256 verification without an extra HTTP request.
        let already_complete = resume_offset > 0
            && saved_state.as_ref().is_some_and(|s| {
                let same_source = s.url == redacted_url
                    || (expected_sha256.is_some()
                        && s.expected_sha256.as_deref() == expected_sha256.as_deref());
                same_source
                    && s.expected_sha256.as_deref() == expected_sha256.as_deref()
                    && s.total_bytes == Some(resume_offset)
            })
            && req.expected_size.is_none_or(|e| e == resume_offset);

        let downloaded_bytes = if already_complete {
            resume_offset
        } else {
            // Downloader client MUST NOT set an overall request timeout (large multi-hundred-MB downloads).
            let client = build_http_client(&req.proxy, req.connect_timeout, None)?;
            self.transfer_resumable(
                &client,
                &req,
                &redacted_url,
                expected_sha256.as_deref(),
                &part_path,
                &state_path,
                &mut resume_offset,
                &mut saved_state,
                &mut total_bytes,
                &cancel,
                &on_progress,
            )
            .await?
        };

        // Phase: Streaming SHA-256 Verification
        emit_progress(
            &on_progress,
            &req.version,
            KernelDownloadPhase::Verifying,
            downloaded_bytes,
            total_bytes.or(Some(downloaded_bytes)),
            0,
            None,
        );

        let part_for_hash = part_path.clone();
        let cancel_for_hash = cancel.clone();
        let ver_for_hash = req.version.clone();
        let actual_sha256 = tokio::task::spawn_blocking(move || {
            compute_file_sha256_blocking(&part_for_hash, Some(&cancel_for_hash), &ver_for_hash)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "sha256_task_join_failed")
        })?;

        let actual_sha256 = match actual_sha256 {
            Ok(hex) => hex,
            Err(err) => {
                let phase = if err.code == ErrorCode::DownloadCancelled {
                    KernelDownloadPhase::Cancelled
                } else {
                    KernelDownloadPhase::Failed
                };
                emit_progress(
                    &on_progress,
                    &req.version,
                    phase,
                    downloaded_bytes,
                    total_bytes,
                    0,
                    if phase == KernelDownloadPhase::Failed {
                        Some(err.clone())
                    } else {
                        None
                    },
                );
                return Err(err);
            }
        };

        if let Some(expected) = expected_sha256 {
            if actual_sha256 != expected {
                // Corrupt archive MUST be removed alongside its resume state.
                remove_file_if_exists(&part_path);
                remove_file_if_exists(&state_path);
                let err = AppError::new(ErrorCode::KernelChecksumMismatch)
                    .with_param("expected", expected)
                    .with_param("actual", actual_sha256);
                emit_progress(
                    &on_progress,
                    &req.version,
                    KernelDownloadPhase::Failed,
                    downloaded_bytes,
                    total_bytes,
                    0,
                    Some(err.clone()),
                );
                return Err(err);
            }
        }

        // Phase: Zip-Slip & Symlink-Hardened Extraction + Atomic Publish
        emit_progress(
            &on_progress,
            &req.version,
            KernelDownloadPhase::Extracting,
            downloaded_bytes,
            total_bytes.or(Some(downloaded_bytes)),
            0,
            None,
        );

        let paths = self.paths.clone();
        let repo = Arc::clone(&self.repo);
        let part_for_extract = part_path.clone();
        let state_for_cleanup = state_path.clone();
        let cancel_for_extract = cancel.clone();
        let req_for_extract = req.clone();
        let sha_for_publish = actual_sha256.clone();

        let install_res: AppResult<KernelRecord> = tokio::task::spawn_blocking(move || {
            let extracted = match extract_and_validate_kernel_archive(
                &part_for_extract,
                &paths,
                req_for_extract.platform,
                req_for_extract.engine_kind,
                req_for_extract.archive_format,
                Some(&cancel_for_extract),
                &req_for_extract.version,
            ) {
                Ok(ex) => ex,
                Err(err) => {
                    // Terminal archive corruption / Zip-Slip MUST delete poisoned `.part` + `.state.json`
                    // so subsequent retries (or switched mirrors) download fresh instead of wedging forever.
                    if matches!(
                        err.code,
                        ErrorCode::InvalidKernelArchive | ErrorCode::ZipSlipDetected
                    ) {
                        remove_file_if_exists(&part_for_extract);
                        remove_file_if_exists(&state_for_cleanup);
                    }
                    return Err(err);
                }
            };

            let resolved_chromium_version = if req_for_extract.engine_kind == EngineKind::Chromium {
                let cv = req_for_extract
                    .chromium_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| is_dotted_quad_version(v))
                    .map(str::to_string)
                    .or_else(|| extract_dotted_quad_version(&req_for_extract.version))
                    .or_else(|| detect_chromium_dotted_quad_passive(&extracted.publish_src, None));
                if req_for_extract.platform.os == TargetOs::Windows {
                    if let Some(ref quad) = cv {
                        ensure_windows_sxs_manifest(&extracted.publish_src, quad)?;
                    }
                }
                cv
            } else {
                None
            };

            let record = publish_extracted_kernel(
                &paths,
                repo.as_ref(),
                extracted,
                PublishKernelParams {
                    version: &req_for_extract.version,
                    firefox_major: req_for_extract.firefox_major,
                    engine_kind: req_for_extract.engine_kind,
                    dialect: req_for_extract.dialect,
                    source_repo: req_for_extract.source_repo.as_deref(),
                    chromium_version: resolved_chromium_version.as_deref(),
                    sha256: &sha_for_publish,
                    source: &req_for_extract.source,
                    platform: req_for_extract.platform,
                    interface_version: req_for_extract.interface_version.max(1),
                },
            )?;

            remove_file_if_exists(&part_for_extract);
            remove_file_if_exists(&state_for_cleanup);
            Ok(record)
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "extract_task_join_failed")
        })?;

        match install_res {
            Ok(record) => {
                emit_progress(
                    &on_progress,
                    &req.version,
                    KernelDownloadPhase::Completed,
                    downloaded_bytes,
                    total_bytes.or(Some(downloaded_bytes)),
                    0,
                    None,
                );
                Ok(record)
            }
            Err(err) => {
                let phase = if err.code == ErrorCode::DownloadCancelled {
                    KernelDownloadPhase::Cancelled
                } else {
                    KernelDownloadPhase::Failed
                };
                emit_progress(
                    &on_progress,
                    &req.version,
                    phase,
                    downloaded_bytes,
                    total_bytes,
                    0,
                    if phase == KernelDownloadPhase::Failed {
                        Some(err.clone())
                    } else {
                        None
                    },
                );
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn transfer_resumable(
        &self,
        client: &reqwest::Client,
        req: &KernelDownloadRequest,
        redacted_url: &str,
        expected_sha256: Option<&str>,
        part_path: &Path,
        state_path: &Path,
        resume_offset: &mut u64,
        saved_state: &mut Option<DownloadResumeState>,
        total_bytes: &mut Option<u64>,
        cancel: &CancellationToken,
        on_progress: &Option<ProgressCallback>,
    ) -> AppResult<u64> {
        for attempt in 0..2 {
            if cancel.is_cancelled() {
                emit_progress(
                    on_progress,
                    &req.version,
                    KernelDownloadPhase::Cancelled,
                    *resume_offset,
                    *total_bytes,
                    0,
                    None,
                );
                return Err(
                    AppError::new(ErrorCode::DownloadCancelled).with_param("version", &req.version)
                );
            }

            let same_url = saved_state.as_ref().is_some_and(|s| s.url == redacted_url);

            let mut request_builder = client.get(&req.download_url);
            if *resume_offset > 0 {
                request_builder =
                    request_builder.header(RANGE, format!("bytes={}-", *resume_offset));
                if same_url {
                    if let Some(etag) = saved_state
                        .as_ref()
                        .and_then(|s| s.etag.as_deref())
                        .filter(|e| !e.starts_with("W/") && !e.starts_with("w/"))
                    {
                        request_builder = request_builder.header(IF_RANGE, etag);
                    } else if let Some(lm) = saved_state
                        .as_ref()
                        .and_then(|s| s.last_modified.as_deref())
                    {
                        request_builder = request_builder.header(IF_RANGE, lm);
                    }
                }
            }

            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    emit_progress(
                        on_progress,
                        &req.version,
                        KernelDownloadPhase::Cancelled,
                        *resume_offset,
                        *total_bytes,
                        0,
                        None,
                    );
                    return Err(AppError::new(ErrorCode::DownloadCancelled)
                        .with_param("version", &req.version));
                }
                res = request_builder.send() => {
                    match res {
                        Ok(resp) => resp,
                        Err(err) => {
                            let app_err = classify_reqwest_error(&err, &req.proxy, redacted_url);
                            emit_progress(
                                on_progress,
                                &req.version,
                                KernelDownloadPhase::Failed,
                                *resume_offset,
                                *total_bytes,
                                0,
                                Some(app_err.clone()),
                            );
                            return Err(app_err);
                        }
                    }
                }
            };

            let status = resp.status();
            let resp_etag = header_str(&resp, ETAG);
            let resp_last_modified = header_str(&resp, LAST_MODIFIED);
            let resp_content_range = header_str(&resp, CONTENT_RANGE);

            let mut downloaded_bytes: u64;
            let expected_response_len: Option<u64>;
            let mut file: tokio::fs::File;

            match status {
                StatusCode::PARTIAL_CONTENT => {
                    let prev_total = saved_state.as_ref().and_then(|s| s.total_bytes);
                    let valid_range = resp_content_range
                        .as_deref()
                        .and_then(parse_content_range)
                        .and_then(|cr| match cr {
                            ParsedContentRange::Range { start, end, total }
                                if *resume_offset > 0
                                    && start == *resume_offset
                                    && end >= start
                                    && total.is_none_or(|t| {
                                        end < t && prev_total.is_none_or(|pt| pt == t)
                                    }) =>
                            {
                                Some((start, end, total))
                            }
                            _ => None,
                        });

                    let validators_match = if same_url {
                        let saved_etag = saved_state.as_ref().and_then(|s| s.etag.as_deref());
                        let saved_lm = saved_state
                            .as_ref()
                            .and_then(|s| s.last_modified.as_deref());
                        let etag_ok = match (saved_etag, resp_etag.as_deref()) {
                            (Some(se), Some(re)) => se == re,
                            _ => true,
                        };
                        let lm_ok = match (saved_lm, resp_last_modified.as_deref()) {
                            (Some(slm), Some(rlm)) => slm == rlm,
                            _ => true,
                        };
                        etag_ok && lm_ok
                    } else {
                        true
                    };

                    let Some((start, end, cr_total)) = valid_range.filter(|_| validators_match)
                    else {
                        // Stale or mismatched partial range -> wipe and restart cleanly from byte 0 once.
                        remove_file_if_exists(part_path);
                        remove_file_if_exists(state_path);
                        *resume_offset = 0;
                        *saved_state = None;
                        *total_bytes = req.expected_size;
                        if attempt == 0 {
                            continue;
                        }
                        let err = AppError::new(ErrorCode::NetworkError)
                            .with_param("endpoint", redacted_url)
                            .with_param("reason", "invalid_content_range");
                        return Err(fail_with_progress(
                            on_progress,
                            &req.version,
                            0,
                            *total_bytes,
                            err,
                        ));
                    };

                    let range_len = end - start + 1;
                    expected_response_len = Some(range_len);
                    *total_bytes = cr_total
                        .or_else(|| resp.content_length().map(|cl| start.saturating_add(cl)))
                        .or(*total_bytes)
                        .or(req.expected_size);
                    downloaded_bytes = start;

                    if total_bytes.is_some_and(|t| t > MAX_DOWNLOAD_BYTES)
                        || downloaded_bytes.saturating_add(range_len) > MAX_DOWNLOAD_BYTES
                    {
                        remove_file_if_exists(part_path);
                        remove_file_if_exists(state_path);
                        let err = AppError::new(ErrorCode::NetworkError)
                            .with_param("endpoint", redacted_url)
                            .with_param("reason", "oversized_body");
                        return Err(fail_with_progress(
                            on_progress,
                            &req.version,
                            downloaded_bytes,
                            *total_bytes,
                            err,
                        ));
                    }

                    let mut opened = tokio::fs::OpenOptions::new()
                        .write(true)
                        .open(part_path)
                        .await
                        .map_err(|_| {
                            fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                io_error("open_part_resume", &req.version),
                            )
                        })?;
                    opened.set_len(start).await.map_err(|_| {
                        fail_with_progress(
                            on_progress,
                            &req.version,
                            downloaded_bytes,
                            *total_bytes,
                            io_error("truncate_part_resume", &req.version),
                        )
                    })?;
                    opened.seek(SeekFrom::Start(start)).await.map_err(|_| {
                        fail_with_progress(
                            on_progress,
                            &req.version,
                            downloaded_bytes,
                            *total_bytes,
                            io_error("seek_part_resume", &req.version),
                        )
                    })?;
                    file = opened;
                }
                StatusCode::OK => {
                    // Server sent full body (either fresh download, Range ignored, or If-Range failed).
                    // Clear saved resume state so stale ETag/Last-Modified are never inherited.
                    downloaded_bytes = 0;
                    *resume_offset = 0;
                    *saved_state = None;
                    expected_response_len = resp.content_length();
                    *total_bytes = resp.content_length().or(req.expected_size);

                    if total_bytes.is_some_and(|t| t > MAX_DOWNLOAD_BYTES)
                        || expected_response_len.is_some_and(|e| e > MAX_DOWNLOAD_BYTES)
                    {
                        remove_file_if_exists(part_path);
                        remove_file_if_exists(state_path);
                        let err = AppError::new(ErrorCode::NetworkError)
                            .with_param("endpoint", redacted_url)
                            .with_param("reason", "oversized_body");
                        return Err(fail_with_progress(
                            on_progress,
                            &req.version,
                            0,
                            *total_bytes,
                            err,
                        ));
                    }

                    file = tokio::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(part_path)
                        .await
                        .map_err(|_| {
                            fail_with_progress(
                                on_progress,
                                &req.version,
                                0,
                                *total_bytes,
                                io_error("create_part", &req.version),
                            )
                        })?;
                }
                StatusCode::RANGE_NOT_SATISFIABLE if *resume_offset > 0 => {
                    if let Some(ParsedContentRange::Unsatisfiable { total: Some(t) }) =
                        resp_content_range.as_deref().and_then(parse_content_range)
                    {
                        if t > 0 && *resume_offset == t {
                            *total_bytes = Some(t);
                            return Ok(*resume_offset);
                        }
                    }

                    // Oversized/stale `.part`: wipe and restart from byte 0 once.
                    remove_file_if_exists(part_path);
                    remove_file_if_exists(state_path);
                    *resume_offset = 0;
                    *saved_state = None;
                    *total_bytes = req.expected_size;
                    if attempt == 0 {
                        continue;
                    }
                    let err = AppError::new(ErrorCode::NetworkError)
                        .with_param("endpoint", redacted_url)
                        .with_param("reason", "http_416");
                    emit_progress(
                        on_progress,
                        &req.version,
                        KernelDownloadPhase::Failed,
                        0,
                        *total_bytes,
                        0,
                        Some(err.clone()),
                    );
                    return Err(err);
                }
                StatusCode::PROXY_AUTHENTICATION_REQUIRED => {
                    let err = if let KernelProxyConfig::Upstream(up) = &req.proxy {
                        AppError::new(ErrorCode::ProxyAuthFailed)
                            .with_param("host", up.host.trim().to_string())
                            .with_param("port", up.port.to_string())
                    } else {
                        AppError::new(ErrorCode::NetworkError)
                            .with_param("endpoint", redacted_url)
                            .with_param("reason", "http_407")
                    };
                    emit_progress(
                        on_progress,
                        &req.version,
                        KernelDownloadPhase::Failed,
                        *resume_offset,
                        *total_bytes,
                        0,
                        Some(err.clone()),
                    );
                    return Err(err);
                }
                other => {
                    let err = AppError::new(ErrorCode::NetworkError)
                        .with_param("endpoint", redacted_url)
                        .with_param("reason", format!("http_{}", other.as_u16()));
                    emit_progress(
                        on_progress,
                        &req.version,
                        KernelDownloadPhase::Failed,
                        *resume_offset,
                        *total_bytes,
                        0,
                        Some(err.clone()),
                    );
                    return Err(err);
                }
            }

            let effective_etag = resp_etag.or_else(|| {
                if same_url {
                    saved_state.as_ref().and_then(|s| s.etag.clone())
                } else {
                    None
                }
            });
            let effective_last_modified = resp_last_modified.or_else(|| {
                if same_url {
                    saved_state.as_ref().and_then(|s| s.last_modified.clone())
                } else {
                    None
                }
            });

            let mut current_state = DownloadResumeState {
                version: req.version.clone(),
                url: redacted_url.to_string(),
                expected_sha256: expected_sha256.map(str::to_string),
                total_bytes: *total_bytes,
                etag: effective_etag,
                last_modified: effective_last_modified,
                downloaded_bytes,
                updated_at: Utc::now().timestamp_millis(),
            };
            save_resume_state_atomic(state_path, &current_state).map_err(|err| {
                fail_with_progress(
                    on_progress,
                    &req.version,
                    downloaded_bytes,
                    *total_bytes,
                    err,
                )
            })?;

            // Emit initial Downloading progress event.
            emit_progress(
                on_progress,
                &req.version,
                KernelDownloadPhase::Downloading,
                downloaded_bytes,
                *total_bytes,
                0,
                None,
            );

            let mut resp = resp;
            let mut received_this_response: u64 = 0;
            let mut bytes_since_state_save: u64 = 0;
            let mut last_state_save = Instant::now();
            let mut last_progress_emit = Instant::now();
            let mut speed_window_start = Instant::now();
            let mut speed_window_bytes: u64 = 0;
            let mut smoothed_speed_bps: f64 = 0.0;

            loop {
                let next_chunk = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let _ = file.flush().await;
                        let _ = file.sync_data().await;
                        current_state.downloaded_bytes = downloaded_bytes;
                        current_state.updated_at = Utc::now().timestamp_millis();
                        let _ = save_resume_state_atomic(state_path, &current_state);
                        emit_progress(
                            on_progress,
                            &req.version,
                            KernelDownloadPhase::Cancelled,
                            downloaded_bytes,
                            *total_bytes,
                            0,
                            None,
                        );
                        return Err(AppError::new(ErrorCode::DownloadCancelled)
                            .with_param("version", &req.version));
                    }
                    chunk_res = tokio::time::timeout(req.chunk_read_timeout, resp.chunk()) => {
                        chunk_res
                    }
                };

                match next_chunk {
                    Ok(Ok(Some(chunk))) => {
                        if chunk.is_empty() {
                            continue;
                        }

                        // Strict upper-bound enforcement BEFORE writing the chunk to disk.
                        let chunk_len = chunk.len() as u64;
                        let next_received = received_this_response.saturating_add(chunk_len);
                        let next_downloaded = downloaded_bytes.saturating_add(chunk_len);
                        let exceeds_expected_resp =
                            expected_response_len.is_some_and(|e| next_received > e);
                        let exceeds_total = total_bytes.is_some_and(|t| next_downloaded > t);
                        let exceeds_hard_cap = next_downloaded > MAX_DOWNLOAD_BYTES;

                        if exceeds_expected_resp || exceeds_total || exceeds_hard_cap {
                            drop(file);
                            remove_file_if_exists(part_path);
                            remove_file_if_exists(state_path);
                            let err = AppError::new(ErrorCode::NetworkError)
                                .with_param("endpoint", redacted_url)
                                .with_param("reason", "oversized_body");
                            return Err(fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                err,
                            ));
                        }

                        if file.write_all(&chunk).await.is_err() {
                            let _ = file.flush().await;
                            current_state.downloaded_bytes = downloaded_bytes;
                            current_state.updated_at = Utc::now().timestamp_millis();
                            let _ = save_resume_state_atomic(state_path, &current_state);
                            let err = io_error("write_part", &req.version);
                            return Err(fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                err,
                            ));
                        }

                        downloaded_bytes = next_downloaded;
                        received_this_response = next_received;
                        bytes_since_state_save = bytes_since_state_save.saturating_add(chunk_len);
                        speed_window_bytes = speed_window_bytes.saturating_add(chunk_len);

                        let now = Instant::now();
                        let speed_elapsed = now.duration_since(speed_window_start);
                        if speed_elapsed >= Duration::from_millis(100) {
                            let instant_bps =
                                (speed_window_bytes as f64) / speed_elapsed.as_secs_f64();
                            smoothed_speed_bps = if smoothed_speed_bps == 0.0 {
                                instant_bps
                            } else {
                                0.3 * instant_bps + 0.7 * smoothed_speed_bps
                            };
                            speed_window_start = now;
                            speed_window_bytes = 0;
                        }

                        if bytes_since_state_save >= STATE_SAVE_BYTE_INTERVAL
                            || now.duration_since(last_state_save) >= STATE_SAVE_TIME_INTERVAL
                        {
                            let _ = file.flush().await;
                            current_state.downloaded_bytes = downloaded_bytes;
                            current_state.updated_at = Utc::now().timestamp_millis();
                            let _ = save_resume_state_atomic(state_path, &current_state);
                            bytes_since_state_save = 0;
                            last_state_save = now;
                        }

                        if now.duration_since(last_progress_emit) >= req.progress_throttle {
                            emit_progress(
                                on_progress,
                                &req.version,
                                KernelDownloadPhase::Downloading,
                                downloaded_bytes,
                                *total_bytes,
                                smoothed_speed_bps.round() as u64,
                                None,
                            );
                            last_progress_emit = now;
                        }
                    }
                    Ok(Ok(None)) => {
                        let oversized_total = total_bytes
                            .is_some_and(|expected_total| downloaded_bytes > expected_total);
                        let oversized_response = expected_response_len
                            .is_some_and(|expected_len| received_this_response > expected_len);
                        if oversized_total
                            || oversized_response
                            || downloaded_bytes > MAX_DOWNLOAD_BYTES
                        {
                            drop(file);
                            remove_file_if_exists(part_path);
                            remove_file_if_exists(state_path);
                            let err = AppError::new(ErrorCode::NetworkError)
                                .with_param("endpoint", redacted_url)
                                .with_param("reason", "oversized_body");
                            return Err(fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                err,
                            ));
                        }

                        file.flush().await.map_err(|_| {
                            fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                io_error("flush_part", &req.version),
                            )
                        })?;
                        file.sync_data().await.map_err(|_| {
                            fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                io_error("sync_part", &req.version),
                            )
                        })?;
                        current_state.downloaded_bytes = downloaded_bytes;
                        current_state.updated_at = Utc::now().timestamp_millis();
                        save_resume_state_atomic(state_path, &current_state).map_err(|err| {
                            fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                err,
                            )
                        })?;

                        // Truncated-body guard: preserve `.part` + `.state.json` for resume.
                        let truncated_total = total_bytes
                            .is_some_and(|expected_total| downloaded_bytes < expected_total);
                        let truncated_response = expected_response_len
                            .is_some_and(|expected_len| received_this_response < expected_len);

                        if truncated_total || truncated_response {
                            let err = AppError::new(ErrorCode::NetworkError)
                                .with_param("endpoint", redacted_url)
                                .with_param("reason", "truncated_body");
                            return Err(fail_with_progress(
                                on_progress,
                                &req.version,
                                downloaded_bytes,
                                *total_bytes,
                                err,
                            ));
                        }

                        // Final Downloading progress update before transitioning to Verifying.
                        emit_progress(
                            on_progress,
                            &req.version,
                            KernelDownloadPhase::Downloading,
                            downloaded_bytes,
                            total_bytes.or(Some(downloaded_bytes)),
                            smoothed_speed_bps.round() as u64,
                            None,
                        );
                        return Ok(downloaded_bytes);
                    }
                    Ok(Err(stream_err)) => {
                        // Preserve `.part` + `.state.json` on mid-stream network interruption.
                        let _ = file.flush().await;
                        let _ = file.sync_data().await;
                        current_state.downloaded_bytes = downloaded_bytes;
                        current_state.updated_at = Utc::now().timestamp_millis();
                        let _ = save_resume_state_atomic(state_path, &current_state);

                        let err = classify_reqwest_error(&stream_err, &req.proxy, redacted_url);
                        emit_progress(
                            on_progress,
                            &req.version,
                            KernelDownloadPhase::Failed,
                            downloaded_bytes,
                            *total_bytes,
                            0,
                            Some(err.clone()),
                        );
                        return Err(err);
                    }
                    Err(_elapsed) => {
                        let _ = file.flush().await;
                        let _ = file.sync_data().await;
                        current_state.downloaded_bytes = downloaded_bytes;
                        current_state.updated_at = Utc::now().timestamp_millis();
                        let _ = save_resume_state_atomic(state_path, &current_state);

                        let err = AppError::new(ErrorCode::NetworkError)
                            .with_param("endpoint", redacted_url)
                            .with_param("reason", "chunk_timeout");
                        emit_progress(
                            on_progress,
                            &req.version,
                            KernelDownloadPhase::Failed,
                            downloaded_bytes,
                            *total_bytes,
                            0,
                            Some(err.clone()),
                        );
                        return Err(err);
                    }
                }
            }
        }

        let err = AppError::new(ErrorCode::NetworkError)
            .with_param("endpoint", redacted_url)
            .with_param("reason", "resume_exhausted");
        emit_progress(
            on_progress,
            &req.version,
            KernelDownloadPhase::Failed,
            *resume_offset,
            *total_bytes,
            0,
            Some(err.clone()),
        );
        Err(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedContentRange {
    Range {
        start: u64,
        end: u64,
        total: Option<u64>,
    },
    Unsatisfiable {
        total: Option<u64>,
    },
}

fn parse_content_range(header: &str) -> Option<ParsedContentRange> {
    let trimmed = header.trim();
    let prefix = trimmed.as_bytes().get(..6)?;
    if !prefix.eq_ignore_ascii_case(b"bytes ") {
        return None;
    }
    let rest = trimmed[6..].trim();

    let (range_part, total_part) = rest.split_once('/')?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(total_part.trim().parse::<u64>().ok()?)
    };

    if range_part.trim() == "*" {
        return Some(ParsedContentRange::Unsatisfiable { total });
    }

    let (start_str, end_str) = range_part.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let end = end_str.trim().parse::<u64>().ok()?;
    Some(ParsedContentRange::Range { start, end, total })
}

fn header_str(resp: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn init_resume_state(
    part_path: &Path,
    state_path: &Path,
    version: &str,
    redacted_url: &str,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
) -> AppResult<(u64, Option<DownloadResumeState>)> {
    let part_len = match fs::symlink_metadata(part_path) {
        Ok(meta) if meta.file_type().is_file() => meta.len(),
        Ok(_) => return Err(outside_data_root_error()),
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        Err(_) => return Err(io_error("stat_part", version)),
    };

    if part_len == 0 {
        remove_file_if_exists(state_path);
        return Ok((0, None));
    }

    let state = match fs::read_to_string(state_path) {
        Ok(raw) => match serde_json::from_str::<DownloadResumeState>(&raw) {
            Ok(s) => Some(s),
            Err(_) => {
                // Corrupt state JSON -> reset download cleanly.
                remove_file_if_exists(part_path);
                remove_file_if_exists(state_path);
                return Ok((0, None));
            }
        },
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(_) => {
            remove_file_if_exists(part_path);
            remove_file_if_exists(state_path);
            return Ok((0, None));
        }
    };

    if let Some(mut st) = state {
        let sha_disagrees = st.expected_sha256.as_deref() != expected_sha256;
        let url_changed = st.url != redacted_url;
        let unsafe_cross_url = url_changed
            && !(expected_sha256.is_some() && st.expected_sha256.as_deref() == expected_sha256);
        let size_conflict = matches!((st.total_bytes, expected_size), (Some(a), Some(b)) if a != b);
        let oversized = st.total_bytes.is_some_and(|t| part_len > t)
            || expected_size.is_some_and(|t| part_len > t)
            || part_len > MAX_DOWNLOAD_BYTES;

        if st.version != version || sha_disagrees || unsafe_cross_url || size_conflict || oversized
        {
            remove_file_if_exists(part_path);
            remove_file_if_exists(state_path);
            return Ok((0, None));
        }

        if url_changed {
            // Content-addressed mirror switch (identical expected SHA-256): drop URL-specific validators.
            st.etag = None;
            st.last_modified = None;
        }
        return Ok((part_len, Some(st)));
    }

    if expected_size.is_some_and(|t| part_len > t) || part_len > MAX_DOWNLOAD_BYTES {
        remove_file_if_exists(part_path);
        return Ok((0, None));
    }

    Ok((part_len, None))
}

fn save_resume_state_atomic(state_path: &Path, state: &DownloadResumeState) -> AppResult<()> {
    let parent = state_path
        .parent()
        .ok_or_else(|| io_error("save_resume_state", "missing_parent"))?;
    let tmp_path = parent.join(format!(".state-{}.tmp", Uuid::new_v4()));
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|_| io_error("serialize_resume_state", &state.version))?;

    let write_result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, state_path)?;
        Ok(())
    })();

    if write_result.is_err() {
        remove_file_if_exists(&tmp_path);
        return Err(io_error("save_resume_state", &state.version));
    }
    Ok(())
}

fn emit_progress(
    cb: &Option<ProgressCallback>,
    version: &str,
    phase: KernelDownloadPhase,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    speed_bps: u64,
    error: Option<AppError>,
) {
    if let Some(callback) = cb {
        callback(KernelDownloadProgress {
            version: version.to_string(),
            phase,
            downloaded_bytes,
            total_bytes,
            speed_bps,
            error,
        });
    }
}

fn fail_with_progress(
    cb: &Option<ProgressCallback>,
    version: &str,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    err: AppError,
) -> AppError {
    emit_progress(
        cb,
        version,
        KernelDownloadPhase::Failed,
        downloaded_bytes,
        total_bytes,
        0,
        Some(err.clone()),
    );
    err
}

pub(crate) fn remove_file_if_exists(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Computes the streaming lowercase SHA-256 hex digest of a file (64 KiB buffer)
/// with cooperative cancellation checks.
pub(crate) fn compute_file_sha256_blocking(
    path: &Path,
    cancel: Option<&CancellationToken>,
    version_for_cancel: &str,
) -> AppResult<String> {
    let mut file =
        File::open(path).map_err(|_| io_error("open_for_sha256", &path.display().to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    loop {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(AppError::new(ErrorCode::DownloadCancelled)
                .with_param("version", version_for_cancel));
        }
        let n = file
            .read(&mut buf)
            .map_err(|_| io_error("read_for_sha256", &path.display().to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(HEXLOWER.encode(&hasher.finalize()))
}

/// Strict cross-platform Zip-Slip path validator.
///
/// Explicitly rejects leading `/`, `\`, `..`, `:`, `\0`, empty intermediate segments,
/// and drive prefixes on ALL platforms — never relying solely on `zip 9.9`'s `enclosed_name()`,
/// which silently strips leading root/prefix components.
pub fn validate_zip_entry_path(raw_name: &str) -> AppResult<(PathBuf, bool)> {
    let zip_slip =
        || AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name.to_string());

    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.contains('\\')
        || raw_name.starts_with('/')
    {
        return Err(zip_slip());
    }

    if raw_name == "./" {
        return Ok((PathBuf::new(), true));
    }

    let is_dir = raw_name.ends_with('/');
    let trimmed = raw_name.strip_suffix('/').unwrap_or(raw_name);
    if trimmed.is_empty() {
        return Err(zip_slip());
    }

    let mut rel_path = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(zip_slip());
        }
        rel_path.push(seg);
    }

    if !is_dir && rel_path.as_os_str().is_empty() {
        return Err(zip_slip());
    }

    Ok((rel_path, is_dir))
}

/// RAII staging directory guard guaranteeing automatic cleanup on drop unless disarmed.
pub(crate) struct StagingDirGuard {
    root: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self { root, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

pub(crate) struct ExtractedKernelStaging {
    pub(crate) staging_guard: StagingDirGuard,
    pub(crate) staging_root: PathBuf,
    pub(crate) publish_src: PathBuf,
    pub(crate) has_ubo: bool,
    /// Layout actually detected in the archive (new Camoucat or legacy Camoufox names).
    pub(crate) layout: KernelLayout,
}

pub(crate) struct PublishKernelParams<'a> {
    pub(crate) version: &'a str,
    pub(crate) firefox_major: u32,
    pub(crate) engine_kind: EngineKind,
    pub(crate) dialect: Option<ChromiumDialect>,
    pub(crate) source_repo: Option<&'a str>,
    pub(crate) chromium_version: Option<&'a str>,
    pub(crate) sha256: &'a str,
    pub(crate) source: &'a str,
    pub(crate) platform: KernelPlatform,
    pub(crate) interface_version: u32,
}

/// Dispatches extraction & layout validation for `.zip` and `.tar.zst` kernel archives.
pub(crate) fn extract_and_validate_kernel_archive(
    archive_path: &Path,
    paths: &DataRootPaths,
    platform: KernelPlatform,
    engine_kind: EngineKind,
    format: KernelArchiveFormat,
    cancel: Option<&CancellationToken>,
    version_for_cancel: &str,
) -> AppResult<ExtractedKernelStaging> {
    match format {
        KernelArchiveFormat::Zip => extract_and_validate_kernel_zip_for_engine(
            archive_path,
            paths,
            platform,
            engine_kind,
            cancel,
            version_for_cancel,
        ),
        KernelArchiveFormat::TarZst => extract_and_validate_kernel_tar_zst(
            archive_path,
            paths,
            platform,
            engine_kind,
            cancel,
            version_for_cancel,
        ),
    }
}

/// Extracts a Camoufox `.zip` into an ephemeral staging directory under `<DATA_ROOT>/kernels/`,
/// enforcing strict Zip-Slip, symlink/special-file rejection, zip-bomb caps, executable layout
/// verification, and Unix `0o755` permission hardening.
#[cfg(test)]
pub(crate) fn extract_and_validate_kernel_zip(
    zip_path: &Path,
    paths: &DataRootPaths,
    platform: KernelPlatform,
    cancel: Option<&CancellationToken>,
    version_for_cancel: &str,
) -> AppResult<ExtractedKernelStaging> {
    extract_and_validate_kernel_zip_for_engine(
        zip_path,
        paths,
        platform,
        EngineKind::Camoufox,
        cancel,
        version_for_cancel,
    )
}

/// Extracts a Camoufox or Chromium `.zip` archive with strict Zip-Slip protection, zip-bomb caps,
/// POSIX file-type allowlisting, and (for Chromium ONLY) contained relative symlink support
/// required by macOS `Chromium.app` framework bundles.
pub(crate) fn extract_and_validate_kernel_zip_for_engine(
    zip_path: &Path,
    paths: &DataRootPaths,
    platform: KernelPlatform,
    engine_kind: EngineKind,
    cancel: Option<&CancellationToken>,
    version_for_cancel: &str,
) -> AppResult<ExtractedKernelStaging> {
    let kernels_dir = ensure_safe_kernels_dir(paths)?;
    let staging_root = kernels_dir.join(format!(".staging-{}", Uuid::new_v4()));
    fs::create_dir_all(&staging_root)
        .map_err(|_| io_error("create_staging_dir", "kernels/.staging"))?;
    let staging_guard = StagingDirGuard::new(staging_root.clone());

    let file = File::open(zip_path).map_err(|_| {
        AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "cannot_open_archive")
    })?;
    let mut archive = zip::ZipArchive::new(file).map_err(|_| {
        AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "invalid_zip")
    })?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "too_many_entries")
        );
    }

    let allow_contained_symlinks = engine_kind == EngineKind::Chromium;
    let mut total_extracted: u64 = 0;
    let mut copy_buf = [0u8; 64 * 1024];
    let mut pending_symlinks: Vec<PendingSymlink> = Vec::new();

    for idx in 0..archive.len() {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(AppError::new(ErrorCode::DownloadCancelled)
                .with_param("version", version_for_cancel));
        }

        let mut entry = archive.by_index(idx).map_err(|_| {
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "corrupt_zip_entry")
        })?;

        let raw_name = entry
            .name()
            .map_err(|_| {
                AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "invalid_entry_name")
            })?
            .into_owned();

        let unix_mode = entry.unix_mode();
        let posix_type = unix_mode.map(|mode| mode & 0o170000);
        let is_symlink = entry.is_symlink() || posix_type == Some(0o120000);

        // Explicit POSIX file-type allowlist: regular files (0o100000), directories (0o040000),
        // unset DOS type bits (0), and (for Chromium ONLY) relative symlinks (0o120000).
        // Unconditionally blocks FIFOs, char/block devices, sockets, and whiteouts (0o160000).
        let forbidden_posix_type = posix_type.is_some_and(|ft| match ft {
            0 | 0o100000 | 0o040000 => false,
            0o120000 => !allow_contained_symlinks,
            _ => true,
        });
        if (!allow_contained_symlinks && is_symlink) || forbidden_posix_type {
            return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
        }

        let (rel_path, name_is_dir) = validate_zip_entry_path(&raw_name)?;
        let is_dir = !is_symlink && (name_is_dir || entry.is_dir());

        if !rel_path.as_os_str().is_empty() && entry.enclosed_name().is_none() {
            return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
        }

        if rel_path.as_os_str().is_empty() {
            if is_symlink {
                return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
            }
            // Benign "./" root directory entry.
            continue;
        }

        if is_symlink {
            if name_is_dir {
                return Err(AppError::new(ErrorCode::ZipSlipDetected)
                    .with_param("entry", raw_name)
                    .with_param("reason", "invalid_symlink_path"));
            }
            let mut target_bytes = Vec::new();
            entry
                .by_ref()
                .take((MAX_SYMLINK_TARGET_BYTES + 1) as u64)
                .read_to_end(&mut target_bytes)
                .map_err(|_| {
                    AppError::new(ErrorCode::InvalidKernelArchive)
                        .with_param("reason", "corrupt_zip_stream")
                })?;
            if target_bytes.len() > MAX_SYMLINK_TARGET_BYTES {
                return Err(AppError::new(ErrorCode::ZipSlipDetected)
                    .with_param("entry", raw_name)
                    .with_param("reason", "symlink_target_too_long"));
            }
            total_extracted = total_extracted.saturating_add(target_bytes.len() as u64);
            if total_extracted > MAX_EXTRACTED_BYTES {
                return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "archive_too_large"));
            }
            let target = String::from_utf8(target_bytes).map_err(|_| {
                AppError::new(ErrorCode::ZipSlipDetected)
                    .with_param("entry", raw_name.clone())
                    .with_param("reason", "invalid_symlink_target")
            })?;
            validate_contained_symlink_target(&rel_path, &target)?;
            pending_symlinks.push(PendingSymlink {
                raw_name,
                rel_path,
                target,
            });
            continue;
        }

        let target_path = staging_root.join(&rel_path);
        ensure_no_symlink_components(&staging_root, &rel_path)?;

        if is_dir {
            fs::create_dir_all(&target_path)
                .map_err(|_| io_error("extract_create_dir", &raw_name))?;
            apply_sanitized_unix_mode(&target_path, unix_mode, true)?;
            continue;
        }

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|_| io_error("extract_create_parent", &raw_name))?;
        }

        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.file_type().is_symlink() {
                return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
            }
        }

        let mut out_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&target_path)
            .map_err(|_| io_error("extract_create_file", &raw_name))?;

        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(AppError::new(ErrorCode::DownloadCancelled)
                    .with_param("version", version_for_cancel));
            }
            let n = entry.read(&mut copy_buf).map_err(|_| {
                AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "corrupt_zip_stream")
            })?;
            if n == 0 {
                break;
            }
            total_extracted = total_extracted.saturating_add(n as u64);
            if total_extracted > MAX_EXTRACTED_BYTES {
                return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "archive_too_large"));
            }
            out_file
                .write_all(&copy_buf[..n])
                .map_err(|_| io_error("extract_write_file", &raw_name))?;
        }

        out_file
            .flush()
            .map_err(|_| io_error("extract_flush_file", &raw_name))?;
        apply_sanitized_unix_mode(&target_path, unix_mode, false)?;
    }

    // Validate multi-hop symlink chains before inspecting binary layout.
    validate_symlink_set(&pending_symlinks)?;

    // Locate and validate platform binary (flat root or single wrapper directory).
    let (publish_src, binary_path, layout) =
        locate_kernel_root_and_binary_for_engine(&staging_root, platform, engine_kind)?;

    // Re-validate against `publish_src` and materialize deferred relative symlinks.
    finalize_and_create_symlinks(&staging_root, &publish_src, &pending_symlinks)?;

    if engine_kind == EngineKind::Chromium {
        verify_chromium_siblings(&publish_src, platform)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))
            .map_err(|_| io_error("chmod_kernel_binary", layout.binary_rel_path))?;
    }
    #[cfg(not(unix))]
    let _ = &binary_path;

    // Detect bundled uBlock Origin (`<resources>/addons/UBO/manifest.json`) for Camoufox.
    let has_ubo = if engine_kind == EngineKind::Camoufox && !layout.ubo_rel_subpath.is_empty() {
        let ubo_manifest_rel = format!("{}/manifest.json", layout.ubo_rel_subpath);
        verify_regular_rel_file_under(&publish_src, &ubo_manifest_rel)
    } else {
        false
    };

    Ok(ExtractedKernelStaging {
        staging_guard,
        staging_root,
        publish_src,
        has_ubo,
        layout,
    })
}

pub(crate) fn ensure_no_symlink_components(base: &Path, rel: &Path) -> AppResult<()> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(AppError::new(ErrorCode::ZipSlipDetected)
                .with_param("entry", rel.display().to_string()));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AppError::new(ErrorCode::ZipSlipDetected)
                    .with_param("entry", rel.display().to_string()));
            }
            Ok(_) | Err(_) => {}
        }
    }
    Ok(())
}

pub(crate) fn apply_sanitized_unix_mode(
    path: &Path,
    unix_mode: Option<u32>,
    is_dir: bool,
) -> AppResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(raw_mode) = unix_mode {
            // Strip setuid/setgid/sticky bits and ensure owner read/write (+exec for dirs).
            let floor = if is_dir { 0o700 } else { 0o600 };
            let sanitized = (raw_mode & 0o777) | floor;
            fs::set_permissions(path, fs::Permissions::from_mode(sanitized))
                .map_err(|_| io_error("set_permissions", &path.display().to_string()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, unix_mode, is_dir);
    }
    Ok(())
}

pub(crate) fn verify_regular_rel_file_under(root: &Path, rel_posix: &str) -> bool {
    let mut cur = root.to_path_buf();
    let segments: Vec<&str> = rel_posix.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.file_type().is_file() {
                return false;
            }
        } else if !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

/// Writes `kernel.meta.json`, atomically renames the staged kernel directory into
/// `<DATA_ROOT>/kernels/<dir_name>/` under `.kernel.lock`, and commits the DB row
/// with filesystem rollback on DB failure.
pub(crate) fn publish_extracted_kernel(
    paths: &DataRootPaths,
    repo: &dyn StorageRepo,
    mut extracted: ExtractedKernelStaging,
    params: PublishKernelParams<'_>,
) -> AppResult<KernelRecord> {
    validate_kernel_version(params.version)?;
    let _kernel_lock = lock_kernel_ops(paths)?;

    let kernels_dir = ensure_safe_kernels_dir(paths)?;
    let dir_name = install_dir_name_for_engine(params.engine_kind, params.version);
    let expected_dir_rel = format!("kernels/{dir_name}");
    let final_dir = kernels_dir.join(&dir_name);

    // Refuse overwriting an existing kernel version.
    if repo.get_kernel(params.version)?.is_some() || final_dir.symlink_metadata().is_ok() {
        return Err(AppError::new(ErrorCode::DuplicateName)
            .with_param("entity", "kernel")
            .with_param("name", params.version));
    }

    let installed_at = Utc::now().timestamp_millis();
    let ubo_rel_path = if extracted.has_ubo && params.engine_kind == EngineKind::Camoufox {
        Some(format!(
            "{expected_dir_rel}/{}",
            extracted.layout.ubo_rel_subpath
        ))
    } else {
        None
    };

    let meta = KernelMeta {
        version: params.version.to_string(),
        firefox_major: params.firefox_major,
        engine_kind: params.engine_kind,
        dialect: params.dialect,
        source_repo: params.source_repo.map(str::to_string),
        chromium_version: params.chromium_version.map(str::to_string),
        sha256: params.sha256.to_string(),
        source: params.source.to_string(),
        installed_at,
        platform: params.platform.platform_id(),
        // Record the layout actually detected on disk (field names/types unchanged so older
        // `kernel.meta.json` files keep deserializing).
        binary_rel_path: extracted.layout.binary_rel_path.to_string(),
        resources_rel_path: extracted.layout.resources_rel_path.to_string(),
        ubo_rel_path: ubo_rel_path.clone(),
        interface_version: params.interface_version,
    };

    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|_| io_error("serialize_kernel_meta", &expected_dir_rel))?;
    let meta_path = extracted.publish_src.join("kernel.meta.json");
    let mut meta_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&meta_path)
        .map_err(|_| io_error("write_kernel_meta", &expected_dir_rel))?;
    meta_file
        .write_all(&meta_bytes)
        .map_err(|_| io_error("write_kernel_meta", &expected_dir_rel))?;
    meta_file
        .sync_all()
        .map_err(|_| io_error("sync_kernel_meta", &expected_dir_rel))?;
    drop(meta_file);

    // Atomic rename within `<DATA_ROOT>/kernels/`.
    fs::rename(&extracted.publish_src, &final_dir)
        .map_err(|_| io_error("publish_kernel_dir", &expected_dir_rel))?;

    if extracted.publish_src == extracted.staging_root {
        extracted.staging_guard.disarm();
    }
    // If publish_src was an unwrapped child dir, `staging_guard` cleans up the empty outer staging root on Drop.

    let verified_dir_rel = paths.to_relative_path(&final_dir)?;
    if verified_dir_rel != expected_dir_rel {
        let _ = fs::remove_dir_all(&final_dir);
        return Err(outside_data_root_error());
    }

    let verified_ubo_rel = if let Some(ref ubo_rel) = ubo_rel_path {
        let ubo_abs = paths.resolve_relative_path(ubo_rel)?;
        let checked = paths.to_relative_path(&ubo_abs)?;
        if checked != *ubo_rel {
            let _ = fs::remove_dir_all(&final_dir);
            return Err(outside_data_root_error());
        }
        Some(checked)
    } else {
        None
    };

    // Auto-activate ONLY if no kernel is currently active for THIS engine_kind;
    // subsequent installs and installs of the other engine preserve active versions independently.
    let is_active = repo
        .get_active_kernel_for_engine(params.engine_kind)?
        .is_none();

    let record = KernelRecord {
        version: params.version.to_string(),
        firefox_major: params.firefox_major,
        engine_kind: params.engine_kind,
        dialect: params.dialect,
        source_repo: params.source_repo.map(str::to_string),
        binary_path_override: None,
        dir_rel_path: verified_dir_rel,
        sha256: params.sha256.to_string(),
        source: params.source.to_string(),
        ubo_rel_path: verified_ubo_rel,
        is_active,
        installed_at,
    };

    if let Err(db_err) = repo.upsert_kernel(&record) {
        let _ = fs::remove_dir_all(&final_dir);
        return Err(db_err);
    }

    Ok(record)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    use cfm_domain::models::TargetOs;
    use cfm_storage::{Database, SqliteStorageRepo};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;
    use crate::KernelArch;

    pub(crate) fn build_valid_kernel_zip(platform: KernelPlatform, include_ubo: bool) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zip.start_file(platform.binary_rel_path(), opts).unwrap();
            // Deterministic pseudo-random bytes so Deflate output stays >= 32 KiB for Range resume & cancel tests.
            let mut state: u32 = 0x1234_5678;
            let mut payload = Vec::with_capacity(36 * 1024);
            for _ in 0..(36 * 1024) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                payload.push((state >> 24) as u8);
            }
            zip.write_all(&payload).unwrap();

            zip.start_file("properties.json", opts).unwrap();
            zip.write_all(br#"{"timezone":{"type":"str"}}"#).unwrap();

            if include_ubo {
                let ubo_manifest = format!("{}/manifest.json", platform.ubo_rel_subpath());
                zip.start_file(ubo_manifest, opts).unwrap();
                zip.write_all(br#"{"manifest_version":2,"name":"uBlock Origin"}"#)
                    .unwrap();
            }
            zip.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        assert!(bytes.len() > 24 * 1024);
        bytes
    }

    fn sha256_bytes(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        HEXLOWER.encode(&h.finalize())
    }

    fn make_downloader() -> (
        TempDir,
        DataRootPaths,
        Arc<SqliteStorageRepo>,
        KernelDownloader,
    ) {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let downloader = KernelDownloader::new(paths.clone(), repo.clone());
        (tmp, paths, repo, downloader)
    }

    #[derive(Clone)]
    enum MockBehavior {
        FullAndRange {
            data: Arc<Vec<u8>>,
            etag: String,
        },
        MultiCut {
            data: Arc<Vec<u8>>,
            etag: String,
            cut_points: Vec<usize>,
            attempt: Arc<AtomicUsize>,
            seen_ranges: Arc<StdMutex<Vec<Option<String>>>>,
        },
        IgnoreRange200 {
            data: Arc<Vec<u8>>,
        },
        EtagMismatchOnce {
            data: Arc<Vec<u8>>,
            attempt: Arc<AtomicUsize>,
        },
        Always416 {
            reported_total: usize,
            data: Arc<Vec<u8>>,
            attempt: Arc<AtomicUsize>,
        },
        SlowChunked {
            data: Arc<Vec<u8>>,
            chunk_size: usize,
            delay: Duration,
            etag: String,
        },
    }

    async fn spawn_download_server(
        behavior: MockBehavior,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/kernel.zip", listener.local_addr().unwrap());

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let behavior = behavior.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let range_hdr = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_string());
                    let range_start = range_hdr.as_deref().and_then(|r| {
                        r.strip_prefix("bytes=")
                            .and_then(|s| s.strip_suffix('-'))
                            .and_then(|s| s.parse::<usize>().ok())
                    });

                    match behavior {
                        MockBehavior::FullAndRange { data, etag } => {
                            let total = data.len();
                            if let Some(start) = range_start {
                                if start >= total {
                                    let resp = format!(
                                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    return;
                                }
                                let slice = &data[start..];
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    total - 1,
                                    slice.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.write_all(slice).await;
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.write_all(&data).await;
                            }
                        }
                        MockBehavior::MultiCut {
                            data,
                            etag,
                            cut_points,
                            attempt,
                            seen_ranges,
                        } => {
                            seen_ranges.lock().unwrap().push(range_hdr.clone());
                            let idx = attempt.fetch_add(1, Ordering::SeqCst);
                            let total = data.len();
                            let start = range_start.unwrap_or(0);
                            let send_end = cut_points.get(idx).copied().unwrap_or(total).min(total);

                            if start > 0 {
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    total - 1,
                                    total - start
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            let _ = stream.write_all(&data[start..send_end]).await;
                            let _ = stream.flush().await;
                            // Drop connection abruptly at cut point!
                        }
                        MockBehavior::IgnoreRange200 { data } => {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(&data).await;
                        }
                        MockBehavior::EtagMismatchOnce { data, attempt } => {
                            let idx = attempt.fetch_add(1, Ordering::SeqCst);
                            let total = data.len();
                            if idx == 0 {
                                if let Some(start) = range_start {
                                    let slice = &data[start..];
                                    let resp = format!(
                                        "HTTP/1.1 206 Partial Content\r\nETag: \"v2-changed\"\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        total - 1,
                                        slice.len()
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    let _ = stream.write_all(slice).await;
                                    let _ = stream.shutdown().await;
                                    return;
                                }
                            }
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"v2-changed\"\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.write_all(&data).await;
                        }
                        MockBehavior::Always416 {
                            reported_total,
                            data,
                            attempt,
                        } => {
                            let idx = attempt.fetch_add(1, Ordering::SeqCst);
                            if idx == 0 && range_start.is_some() {
                                let resp = format!(
                                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{reported_total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                let _ = stream.write_all(&data).await;
                            }
                        }
                        MockBehavior::SlowChunked {
                            data,
                            chunk_size,
                            delay,
                            etag,
                        } => {
                            let total = data.len();
                            let start = range_start.unwrap_or(0);
                            if start > 0 {
                                let resp = format!(
                                    "HTTP/1.1 206 Partial Content\r\nETag: {etag}\r\nContent-Range: bytes {start}-{}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    total - 1,
                                    total - start
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            let mut pos = start;
                            while pos < total {
                                let end = (pos + chunk_size).min(total);
                                if stream.write_all(&data[pos..end]).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                                pos = end;
                                tokio::time::sleep(delay).await;
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        (url, handle)
    }

    #[test]
    fn validate_zip_entry_path_rejects_all_traversal_vectors() {
        assert_eq!(
            validate_zip_entry_path("addons/UBO/manifest.json").unwrap(),
            (PathBuf::from("addons/UBO/manifest.json"), false)
        );
        assert_eq!(
            validate_zip_entry_path("addons/UBO/").unwrap(),
            (PathBuf::from("addons/UBO"), true)
        );

        for evil in [
            "",
            "/",
            "/etc/passwd",
            "../evil.txt",
            "a/../../evil.txt",
            "a/../b",
            "a\\b\\evil.exe",
            "C:/Windows/evil.dll",
            "C:\\Windows\\evil.dll",
            "sub/D:ads.txt",
            "a//b",
            "file\0.txt",
            ".",
            "foo/.",
            "foo/./bar",
            "./evil.txt",
            "foo/./",
        ] {
            let err = validate_zip_entry_path(evil).expect_err("must reject hostile entry");
            assert_eq!(err.code, ErrorCode::ZipSlipDetected, "failed on {evil:?}");
        }

        // Benign root directory entry `./` remains allowed.
        assert_eq!(
            validate_zip_entry_path("./").unwrap(),
            (PathBuf::new(), true)
        );

        // K1: parse_content_range must never panic on multi-byte UTF-8.
        for non_ascii in ["中文测试", "🔥🔥🔥", "a中文test", "bytes：1-2/3"] {
            assert_eq!(parse_content_range(non_ascii), None);
        }
    }

    #[tokio::test]
    async fn full_download_verify_extract_ubo_and_meta_happy_path() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, true));
        let expected_sha = sha256_bytes(&zip_bytes);

        let (url, handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: Arc::clone(&zip_bytes),
            etag: "\"v159\"".to_string(),
        })
        .await;

        let (_tmp, paths, repo, downloader) = make_downloader();
        let phases = Arc::new(StdMutex::new(Vec::new()));
        let phases_cb = Arc::clone(&phases);
        let cb: ProgressCallback = Arc::new(move |p| {
            phases_cb.lock().unwrap().push(p.phase);
        });

        let mut req = KernelDownloadRequest::new("159.0-beta.43", 159, url);
        req.expected_sha256 = Some(expected_sha.clone());
        req.expected_size = Some(zip_bytes.len() as u64);
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;
        req.progress_throttle = Duration::from_millis(0);

        let record = downloader
            .download_and_install(req, CancellationToken::new(), Some(cb))
            .await
            .expect("download & install succeeds");

        assert_eq!(record.version, "159.0-beta.43");
        assert_eq!(record.firefox_major, 159);
        assert_eq!(record.dir_rel_path, "kernels/camoufox-159.0-beta.43");
        assert_eq!(record.sha256, expected_sha);
        assert_eq!(
            record.ubo_rel_path.as_deref(),
            Some("kernels/camoufox-159.0-beta.43/addons/UBO")
        );
        assert!(record.is_active);

        // Verify DB persistence, kernel.meta.json, Unix 0o755, and .part cleanup.
        assert_eq!(repo.get_kernel("159.0-beta.43").unwrap(), Some(record));
        let meta_path = paths
            .kernels_dir()
            .join("camoufox-159.0-beta.43")
            .join("kernel.meta.json");
        let meta: KernelMeta =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(meta.version, "159.0-beta.43");
        assert_eq!(meta.binary_rel_path, "camoufox-bin");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bin_path = paths
                .kernels_dir()
                .join("camoufox-159.0-beta.43")
                .join("camoufox-bin");
            let mode = fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-beta.43.part")
            .exists());
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-beta.43.state.json")
            .exists());

        let recorded = phases.lock().unwrap().clone();
        assert!(recorded.contains(&KernelDownloadPhase::Downloading));
        assert!(recorded.contains(&KernelDownloadPhase::Verifying));
        assert!(recorded.contains(&KernelDownloadPhase::Extracting));
        assert_eq!(recorded.last(), Some(&KernelDownloadPhase::Completed));

        handle.abort();
    }

    #[tokio::test]
    async fn resumable_download_206_multi_cut_mid_stream_disconnect() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);
        let total = zip_bytes.len();
        let cut1 = total / 3;
        let cut2 = (total * 2) / 3;
        let seen_ranges = Arc::new(StdMutex::new(Vec::new()));

        let (url, handle) = spawn_download_server(MockBehavior::MultiCut {
            data: Arc::clone(&zip_bytes),
            etag: "\"multi-cut-v1\"".to_string(),
            cut_points: vec![cut1, cut2],
            attempt: Arc::new(AtomicUsize::new(0)),
            seen_ranges: Arc::clone(&seen_ranges),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let make_req = || {
            let mut req = KernelDownloadRequest::new("159.0-cut", 159, url.clone());
            req.expected_sha256 = Some(expected_sha.clone());
            req.expected_size = Some(total as u64);
            req.proxy = KernelProxyConfig::Direct;
            req.platform = platform;
            req
        };

        // Attempt 1 cuts at cut1 -> NetworkError, `.part` preserved!
        let err1 = downloader
            .download_and_install(make_req(), CancellationToken::new(), None)
            .await
            .expect_err("cut 1 should fail");
        assert_eq!(err1.code, ErrorCode::NetworkError);
        let part_path = paths.kernels_dir().join(".downloads/159.0-cut.part");
        assert_eq!(fs::metadata(&part_path).unwrap().len() as usize, cut1);

        // Attempt 2 resumes from cut1, cuts at cut2 -> NetworkError, `.part` grows to cut2!
        let err2 = downloader
            .download_and_install(make_req(), CancellationToken::new(), None)
            .await
            .expect_err("cut 2 should fail");
        assert_eq!(err2.code, ErrorCode::NetworkError);
        assert_eq!(fs::metadata(&part_path).unwrap().len() as usize, cut2);

        // Attempt 3 resumes from cut2 and finishes!
        let rec = downloader
            .download_and_install(make_req(), CancellationToken::new(), None)
            .await
            .expect("attempt 3 completes via 206 resume");
        assert_eq!(rec.sha256, expected_sha);

        let ranges = seen_ranges.lock().unwrap().clone();
        assert_eq!(
            ranges,
            vec![
                None,
                Some(format!("bytes={cut1}-")),
                Some(format!("bytes={cut2}-")),
            ]
        );

        handle.abort();
    }

    #[tokio::test]
    async fn server_ignores_range_200_ok_truncates_and_restarts_cleanly() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);
        let (url, handle) = spawn_download_server(MockBehavior::IgnoreRange200 {
            data: Arc::clone(&zip_bytes),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let dl_dir = paths.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        // Pre-seed `.part` with junk prefix to prove 200 OK truncates rather than appending!
        fs::write(dl_dir.join("159.0-200.part"), vec![0xAA; 2048]).unwrap();

        let mut req = KernelDownloadRequest::new("159.0-200", 159, url);
        req.expected_sha256 = Some(expected_sha.clone());
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;

        let rec = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect("200 OK restart succeeds");
        assert_eq!(rec.sha256, expected_sha);

        handle.abort();
    }

    #[tokio::test]
    async fn etag_mismatch_on_206_resets_and_restarts_from_zero() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);
        let (url, handle) = spawn_download_server(MockBehavior::EtagMismatchOnce {
            data: Arc::clone(&zip_bytes),
            attempt: Arc::new(AtomicUsize::new(0)),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let dl_dir = paths.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        // Pre-seed `.part` with wrong bytes + old ETag `"v1-old"`.
        fs::write(dl_dir.join("159.0-etag.part"), vec![0xFF; 1024]).unwrap();
        let old_state = DownloadResumeState {
            version: "159.0-etag".to_string(),
            url: url.clone(),
            expected_sha256: Some(expected_sha.clone()),
            total_bytes: Some(zip_bytes.len() as u64),
            etag: Some("\"v1-old\"".to_string()),
            last_modified: None,
            downloaded_bytes: 1024,
            updated_at: 1,
        };
        fs::write(
            dl_dir.join("159.0-etag.state.json"),
            serde_json::to_vec(&old_state).unwrap(),
        )
        .unwrap();

        let mut req = KernelDownloadRequest::new("159.0-etag", 159, url);
        req.expected_sha256 = Some(expected_sha.clone());
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;

        let rec = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect("etag mismatch triggers clean restart from 0");
        assert_eq!(rec.sha256, expected_sha);

        handle.abort();
    }

    #[tokio::test]
    async fn http_416_exact_complete_verifies_and_oversized_restarts() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);

        // Subcase A: `.part` is already exact full valid zip (no `.state.json`) -> 416 exact total -> verify succeeds!
        let (url_a, handle_a) = spawn_download_server(MockBehavior::Always416 {
            reported_total: zip_bytes.len(),
            data: Arc::clone(&zip_bytes),
            attempt: Arc::new(AtomicUsize::new(0)),
        })
        .await;
        let (_tmp_a, paths_a, _repo_a, dl_a) = make_downloader();
        let dl_dir_a = paths_a.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir_a).unwrap();
        fs::write(dl_dir_a.join("159.0-416a.part"), &*zip_bytes).unwrap();

        let mut req_a = KernelDownloadRequest::new("159.0-416a", 159, url_a);
        req_a.expected_sha256 = Some(expected_sha.clone());
        req_a.proxy = KernelProxyConfig::Direct;
        req_a.platform = platform;
        let rec_a = dl_a
            .download_and_install(req_a, CancellationToken::new(), None)
            .await
            .expect("416 exact complete verifies cleanly");
        assert_eq!(rec_a.sha256, expected_sha);
        handle_a.abort();

        // Subcase B: `.part` is oversized -> 416 with smaller total -> wipes and restarts from 0!
        let (url_b, handle_b) = spawn_download_server(MockBehavior::Always416 {
            reported_total: zip_bytes.len(),
            data: Arc::clone(&zip_bytes),
            attempt: Arc::new(AtomicUsize::new(0)),
        })
        .await;
        let (_tmp_b, paths_b, _repo_b, dl_b) = make_downloader();
        let dl_dir_b = paths_b.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir_b).unwrap();
        let mut oversized = (*zip_bytes).clone();
        oversized.extend_from_slice(&[0u8; 512]);
        fs::write(dl_dir_b.join("159.0-416b.part"), oversized).unwrap();

        let mut req_b = KernelDownloadRequest::new("159.0-416b", 159, url_b);
        req_b.expected_sha256 = Some(expected_sha.clone());
        req_b.proxy = KernelProxyConfig::Direct;
        req_b.platform = platform;
        let rec_b = dl_b
            .download_and_install(req_b, CancellationToken::new(), None)
            .await
            .expect("416 oversized resets and restarts");
        assert_eq!(rec_b.sha256, expected_sha);
        handle_b.abort();
    }

    #[tokio::test]
    async fn cancellation_token_preserves_part_and_resumes_to_completion() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);

        let (url, handle) = spawn_download_server(MockBehavior::SlowChunked {
            data: Arc::clone(&zip_bytes),
            chunk_size: 2048,
            delay: Duration::from_millis(20),
            etag: "\"cancel-test\"".to_string(),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let cb: ProgressCallback = Arc::new(move |p| {
            if p.phase == KernelDownloadPhase::Downloading && p.downloaded_bytes >= 4096 {
                cancel_trigger.cancel();
            }
        });

        let mut req1 = KernelDownloadRequest::new("159.0-cancel", 159, url.clone());
        req1.expected_sha256 = Some(expected_sha.clone());
        req1.proxy = KernelProxyConfig::Direct;
        req1.platform = platform;
        req1.progress_throttle = Duration::from_millis(0);

        let err = downloader
            .download_and_install(req1, cancel, Some(cb))
            .await
            .expect_err("must cancel mid-download");
        assert_eq!(err.code, ErrorCode::DownloadCancelled);
        assert_eq!(
            err.params.get("version").map(String::as_str),
            Some("159.0-cancel")
        );

        // Verify `.part` and `.state.json` preserved for resume.
        let part_path = paths.kernels_dir().join(".downloads/159.0-cancel.part");
        let state_path = paths
            .kernels_dir()
            .join(".downloads/159.0-cancel.state.json");
        assert!(part_path.exists());
        assert!(state_path.exists());
        let partial_len = fs::metadata(&part_path).unwrap().len();
        assert!(partial_len >= 4096 && (partial_len as usize) < zip_bytes.len());

        // Resume with a fresh CancellationToken -> succeeds!
        let mut req2 = KernelDownloadRequest::new("159.0-cancel", 159, url);
        req2.expected_sha256 = Some(expected_sha.clone());
        req2.proxy = KernelProxyConfig::Direct;
        req2.platform = platform;
        let rec = downloader
            .download_and_install(req2, CancellationToken::new(), None)
            .await
            .expect("resumed download succeeds");
        assert_eq!(rec.sha256, expected_sha);

        handle.abort();
    }

    #[tokio::test]
    async fn checksum_mismatch_deletes_corrupt_part_and_state() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let wrong_sha = "0".repeat(64);
        let actual_sha = sha256_bytes(&zip_bytes);

        let (url, handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: Arc::clone(&zip_bytes),
            etag: "\"corrupt\"".to_string(),
        })
        .await;

        let (_tmp, paths, repo, downloader) = make_downloader();
        let mut req = KernelDownloadRequest::new("159.0-badsha", 159, url);
        req.expected_sha256 = Some(wrong_sha.clone());
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;

        let err = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect_err("sha mismatch must fail");
        assert_eq!(err.code, ErrorCode::KernelChecksumMismatch);
        assert_eq!(
            err.params.get("expected").map(String::as_str),
            Some(wrong_sha.as_str())
        );
        assert_eq!(
            err.params.get("actual").map(String::as_str),
            Some(actual_sha.as_str())
        );

        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-badsha.part")
            .exists());
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-badsha.state.json")
            .exists());
        assert!(repo.get_kernel("159.0-badsha").unwrap().is_none());

        handle.abort();
    }

    #[test]
    fn zip_slip_traversal_absolute_backslash_drive_and_symlink_rejected() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        let hostile_names = [
            "../../evil.txt",
            "/etc/cron.d/evil",
            "C:\\Windows\\evil.dll",
            "sub/D:ads.txt",
        ];

        for (i, hostile) in hostile_names.iter().enumerate() {
            let zip_file = tmp.path().join(format!("hostile_{i}.zip"));
            {
                let f = File::create(&zip_file).unwrap();
                let mut zw = ZipWriter::new(f);
                let opts = SimpleFileOptions::default();
                zw.start_file(*hostile, opts).unwrap();
                zw.write_all(b"evil").unwrap();
                zw.finish().unwrap();
            }

            let err = extract_and_validate_kernel_zip(&zip_file, &paths, platform, None, "159.0")
                .err()
                .expect("hostile zip must be rejected");
            assert_eq!(err.code, ErrorCode::ZipSlipDetected, "case {hostile}");
            assert!(!tmp.path().join("evil.txt").exists());
        }

        // Symlink entry via ZipWriter::add_symlink
        let sym_zip = tmp.path().join("hostile_symlink.zip");
        {
            let f = File::create(&sym_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.add_symlink("escape_link", "/etc/passwd", opts).unwrap();
            zw.finish().unwrap();
        }
        let err = extract_and_validate_kernel_zip(&sym_zip, &paths, platform, None, "159.0")
            .err()
            .expect("symlink zip entry must be rejected");
        assert_eq!(err.code, ErrorCode::ZipSlipDetected);

        // Verify staging dirs were auto-cleaned by RAII StagingDirGuard.
        let leftover_staging = fs::read_dir(paths.kernels_dir())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().starts_with(".staging-"));
        assert!(!leftover_staging);
    }

    #[tokio::test]
    async fn duplicate_version_refuses_overwrite() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let expected_sha = sha256_bytes(&zip_bytes);

        let (url, handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: Arc::clone(&zip_bytes),
            etag: "\"dup\"".to_string(),
        })
        .await;

        let (_tmp, _paths, _repo, downloader) = make_downloader();
        let make_req = || {
            let mut req = KernelDownloadRequest::new("159.0-dup", 159, url.clone());
            req.expected_sha256 = Some(expected_sha.clone());
            req.proxy = KernelProxyConfig::Direct;
            req.platform = platform;
            req
        };

        downloader
            .download_and_install(make_req(), CancellationToken::new(), None)
            .await
            .expect("first install succeeds");

        let err = downloader
            .download_and_install(make_req(), CancellationToken::new(), None)
            .await
            .expect_err("duplicate version must fail");
        assert_eq!(err.code, ErrorCode::DuplicateName);

        handle.abort();
    }

    #[tokio::test]
    async fn invalid_version_traversal_rejected_before_network() {
        let (_tmp, _paths, _repo, downloader) = make_downloader();
        let req = KernelDownloadRequest::new("../escape", 159, "http://127.0.0.1:1/kernel.zip");
        let err = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect_err("traversal version must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }

    #[tokio::test]
    async fn extraction_failure_cleans_poisoned_part_and_state_so_retry_succeeds() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let good_zip = Arc::new(build_valid_kernel_zip(platform, false));
        let good_sha = sha256_bytes(&good_zip);

        // Case 1: InvalidKernelArchive (corrupt bytes) -> deletes `.part` + `.state.json`, retry hits healthy server!
        let bad_payload = Arc::new(b"not a valid zip archive at all".to_vec());
        let (bad_url, bad_handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: bad_payload,
            etag: "\"bad-1\"".to_string(),
        })
        .await;
        let (good_url, good_handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: Arc::clone(&good_zip),
            etag: "\"good-1\"".to_string(),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let mut req_bad = KernelDownloadRequest::new("159.0-retry", 159, bad_url);
        req_bad.proxy = KernelProxyConfig::Direct;
        req_bad.platform = platform;

        let err = downloader
            .download_and_install(req_bad, CancellationToken::new(), None)
            .await
            .expect_err("corrupt archive must fail extraction");
        assert_eq!(err.code, ErrorCode::InvalidKernelArchive);
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-retry.part")
            .exists());
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-retry.state.json")
            .exists());

        let mut req_good = KernelDownloadRequest::new("159.0-retry", 159, good_url.clone());
        req_good.proxy = KernelProxyConfig::Direct;
        req_good.platform = platform;
        let rec = downloader
            .download_and_install(req_good, CancellationToken::new(), None)
            .await
            .expect("retry against healthy URL must succeed");
        assert_eq!(rec.sha256, good_sha);

        // Case 2: ZipSlipDetected -> also deletes `.part` + `.state.json` so retry succeeds!
        let slip_zip_bytes = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cursor);
                zw.start_file("../escape.txt", SimpleFileOptions::default())
                    .unwrap();
                zw.write_all(b"evil").unwrap();
                zw.finish().unwrap();
            }
            Arc::new(cursor.into_inner())
        };
        let (slip_url, slip_handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: slip_zip_bytes,
            etag: "\"slip-1\"".to_string(),
        })
        .await;

        let mut req_slip = KernelDownloadRequest::new("159.0-slip-retry", 159, slip_url);
        req_slip.proxy = KernelProxyConfig::Direct;
        req_slip.platform = platform;
        let err_slip = downloader
            .download_and_install(req_slip, CancellationToken::new(), None)
            .await
            .expect_err("zip slip must fail");
        assert_eq!(err_slip.code, ErrorCode::ZipSlipDetected);
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-slip-retry.part")
            .exists());
        assert!(!paths
            .kernels_dir()
            .join(".downloads/159.0-slip-retry.state.json")
            .exists());

        let mut req_good2 = KernelDownloadRequest::new("159.0-slip-retry", 159, good_url);
        req_good2.proxy = KernelProxyConfig::Direct;
        req_good2.platform = platform;
        let rec2 = downloader
            .download_and_install(req_good2, CancellationToken::new(), None)
            .await
            .expect("retry after ZipSlipDetected must succeed");
        assert_eq!(rec2.sha256, good_sha);

        bad_handle.abort();
        slip_handle.abort();
        good_handle.abort();
    }

    #[tokio::test]
    async fn switching_download_url_without_expected_sha256_wipes_prior_part_and_downloads_fresh() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let good_sha = sha256_bytes(&zip_bytes);

        let seen_ranges = Arc::new(StdMutex::new(Vec::<Option<String>>::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_url = format!("http://{}/new-kernel.zip", listener.local_addr().unwrap());
        let seen_c = Arc::clone(&seen_ranges);
        let data_c = Arc::clone(&zip_bytes);

        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let range_hdr = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string());
            seen_c.lock().unwrap().push(range_hdr);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data_c.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&data_c).await;
            let _ = stream.shutdown().await;
        });

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let dl_dir = paths.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir).unwrap();

        // Seed complete-looking `.part` + `.state.json` from an OLD URL with `expected_sha256: None`.
        fs::write(dl_dir.join("159.0-switch.part"), vec![0xDE; 4096]).unwrap();
        let old_state = DownloadResumeState {
            version: "159.0-switch".to_string(),
            url: "http://127.0.0.1:1/old-mirror.zip".to_string(),
            expected_sha256: None,
            total_bytes: Some(4096),
            etag: Some("\"old\"".to_string()),
            last_modified: None,
            downloaded_bytes: 4096,
            updated_at: 1,
        };
        fs::write(
            dl_dir.join("159.0-switch.state.json"),
            serde_json::to_vec(&old_state).unwrap(),
        )
        .unwrap();

        let mut req = KernelDownloadRequest::new("159.0-switch", 159, new_url);
        req.expected_sha256 = None;
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;

        let rec = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect("switched URL without sha256 must download fresh");
        assert_eq!(rec.sha256, good_sha);
        assert_eq!(seen_ranges.lock().unwrap().as_slice(), &[None]);

        handle.abort();
    }

    #[tokio::test]
    async fn oversized_chunked_206_body_aborts_immediately_and_deletes_part_and_state() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let total = zip_bytes.len();
        let resume_pos = 4096usize;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/over206.zip", listener.local_addr().unwrap());
        let data_c = Arc::clone(&zip_bytes);

        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;

            // Claim exact Content-Range for remaining bytes, but stream 2048 extra junk bytes via chunked TE!
            let head = format!(
                "HTTP/1.1 206 Partial Content\r\n\
                 ETag: \"v1\"\r\n\
                 Content-Range: bytes {resume_pos}-{}/{total}\r\n\
                 Transfer-Encoding: chunked\r\n\
                 Connection: close\r\n\r\n",
                total - 1
            );
            let _ = stream.write_all(head.as_bytes()).await;

            let tail = &data_c[resume_pos..];
            let chunk1_hdr = format!("{:x}\r\n", tail.len());
            let _ = stream.write_all(chunk1_hdr.as_bytes()).await;
            let _ = stream.write_all(tail).await;
            let _ = stream.write_all(b"\r\n").await;

            let extra_junk = vec![0x42u8; 2048];
            let chunk2_hdr = format!("{:x}\r\n", extra_junk.len());
            let _ = stream.write_all(chunk2_hdr.as_bytes()).await;
            let _ = stream.write_all(&extra_junk).await;
            let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
            let _ = stream.shutdown().await;
        });

        let (_tmp, paths, repo, downloader) = make_downloader();
        let dl_dir = paths.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir).unwrap();
        fs::write(dl_dir.join("159.0-over206.part"), &zip_bytes[..resume_pos]).unwrap();
        let state = DownloadResumeState {
            version: "159.0-over206".to_string(),
            url: url.clone(),
            expected_sha256: None,
            total_bytes: Some(total as u64),
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            downloaded_bytes: resume_pos as u64,
            updated_at: 1,
        };
        fs::write(
            dl_dir.join("159.0-over206.state.json"),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();

        let failed_events = Arc::new(StdMutex::new(Vec::new()));
        let failed_cb = Arc::clone(&failed_events);
        let cb: ProgressCallback = Arc::new(move |p| {
            if p.phase == KernelDownloadPhase::Failed {
                failed_cb.lock().unwrap().push(p);
            }
        });

        let mut req = KernelDownloadRequest::new("159.0-over206", 159, url);
        req.expected_sha256 = None;
        req.proxy = KernelProxyConfig::Direct;
        req.platform = platform;

        let err = downloader
            .download_and_install(req, CancellationToken::new(), Some(cb))
            .await
            .expect_err("oversized 206 body MUST fail");
        assert_eq!(err.code, ErrorCode::NetworkError);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("oversized_body")
        );
        assert!(!dl_dir.join("159.0-over206.part").exists());
        assert!(!dl_dir.join("159.0-over206.state.json").exists());
        assert!(repo.get_kernel("159.0-over206").unwrap().is_none());
        assert_eq!(failed_events.lock().unwrap().len(), 1);
        assert!(failed_events.lock().unwrap()[0].error.is_some());

        handle.abort();
    }

    #[tokio::test]
    async fn range_200_clears_stale_validators_and_206_checks_last_modified_when_etag_omitted() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let zip_bytes = Arc::new(build_valid_kernel_zip(platform, false));
        let good_sha = sha256_bytes(&zip_bytes);

        // Subcase A: 200 OK full restart WITHOUT ETag/Last-Modified cuts midway -> `.state.json`
        // MUST have `etag: None` and `last_modified: None` (stale validators cleared!).
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_a = format!("http://{}/restart200.zip", listener_a.local_addr().unwrap());
        let data_a = Arc::clone(&zip_bytes);
        let handle_a = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener_a.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                data_a.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&data_a[..4096]).await;
            let _ = stream.shutdown().await;
        });

        let (_tmp_a, paths_a, _repo_a, dl_a) = make_downloader();
        let dl_dir_a = paths_a.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir_a).unwrap();
        fs::write(dl_dir_a.join("159.0-clear.part"), vec![0xAA; 1024]).unwrap();
        let stale_state = DownloadResumeState {
            version: "159.0-clear".to_string(),
            url: url_a.clone(),
            expected_sha256: None,
            total_bytes: Some(zip_bytes.len() as u64),
            etag: Some("\"stale-etag-v1\"".to_string()),
            last_modified: Some("Mon, 01 Jan 2026 00:00:00 GMT".to_string()),
            downloaded_bytes: 1024,
            updated_at: 1,
        };
        fs::write(
            dl_dir_a.join("159.0-clear.state.json"),
            serde_json::to_vec(&stale_state).unwrap(),
        )
        .unwrap();

        let mut req_a = KernelDownloadRequest::new("159.0-clear", 159, url_a);
        req_a.proxy = KernelProxyConfig::Direct;
        req_a.platform = platform;
        let err_a = dl_a
            .download_and_install(req_a, CancellationToken::new(), None)
            .await
            .expect_err("truncated 200 should fail for inspection");
        assert_eq!(err_a.code, ErrorCode::NetworkError);

        let updated_state: DownloadResumeState = serde_json::from_str(
            &fs::read_to_string(dl_dir_a.join("159.0-clear.state.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(updated_state.etag, None);
        assert_eq!(updated_state.last_modified, None);
        handle_a.abort();

        // Subcase B: `.state.json` stores BOTH ETag & Last-Modified; server responds `206`
        // omitting ETag with CHANGED Last-Modified -> detects mismatch, wipes `.part`, restarts cleanly!
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_b = format!("http://{}/lm206.zip", listener_b.local_addr().unwrap());
        let data_b = Arc::clone(&zip_bytes);
        let hits_b = Arc::new(AtomicUsize::new(0));
        let hits_bc = Arc::clone(&hits_b);
        let handle_b = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener_b.accept().await else {
                    break;
                };
                let idx = hits_bc.fetch_add(1, Ordering::SeqCst);
                let data = Arc::clone(&data_b);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let total = data.len();
                    if idx == 0 {
                        let tail = &data[1024..];
                        let resp = format!(
                            "HTTP/1.1 206 Partial Content\r\n\
                             Last-Modified: Tue, 02 Jan 2026 00:00:00 GMT\r\n\
                             Content-Range: bytes 1024-{}/{total}\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n\r\n",
                            total - 1,
                            tail.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(tail).await;
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\n\
                             Last-Modified: Tue, 02 Jan 2026 00:00:00 GMT\r\n\
                             Content-Length: {total}\r\n\
                             Connection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&data).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let (_tmp_b, paths_b, _repo_b, dl_b) = make_downloader();
        let dl_dir_b = paths_b.kernels_dir().join(".downloads");
        fs::create_dir_all(&dl_dir_b).unwrap();
        // Corrupt prefix proves a stale stitch would fail zip extraction!
        fs::write(dl_dir_b.join("159.0-lm.part"), vec![0xFF; 1024]).unwrap();
        let old_lm_state = DownloadResumeState {
            version: "159.0-lm".to_string(),
            url: url_b.clone(),
            expected_sha256: None,
            total_bytes: Some(zip_bytes.len() as u64),
            etag: Some("\"v1-old\"".to_string()),
            last_modified: Some("Mon, 01 Jan 2026 00:00:00 GMT".to_string()),
            downloaded_bytes: 1024,
            updated_at: 1,
        };
        fs::write(
            dl_dir_b.join("159.0-lm.state.json"),
            serde_json::to_vec(&old_lm_state).unwrap(),
        )
        .unwrap();

        let mut req_b = KernelDownloadRequest::new("159.0-lm", 159, url_b);
        req_b.expected_sha256 = None;
        req_b.proxy = KernelProxyConfig::Direct;
        req_b.platform = platform;

        let rec_b = dl_b
            .download_and_install(req_b, CancellationToken::new(), None)
            .await
            .expect("Last-Modified mismatch when ETag omitted must trigger clean restart");
        assert_eq!(rec_b.sha256, good_sha);
        assert_eq!(hits_b.load(Ordering::SeqCst), 2);
        handle_b.abort();
    }

    #[test]
    fn zip_extraction_rejects_exotic_posix_whiteout_mode_via_allowlist() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        // Build a zip with a regular file, then patch its Central Directory external_attr
        // to POSIX whiteout (0o160755 << 16) + Unix creator (version_made_by high byte = 3).
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            zw.start_file(
                "whiteout_entry",
                SimpleFileOptions::default().unix_permissions(0o755),
            )
            .unwrap();
            zw.write_all(b"x").unwrap();
            zw.finish().unwrap();
        }
        let mut raw = cursor.into_inner();
        let cd_pos = raw
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory header");
        raw[cd_pos + 5] = 3; // Unix creator
        let ext_attr: u32 = 0o160755u32 << 16;
        raw[cd_pos + 38..cd_pos + 42].copy_from_slice(&ext_attr.to_le_bytes());

        let zip_file = tmp.path().join("whiteout.zip");
        fs::write(&zip_file, &raw).unwrap();

        let err = extract_and_validate_kernel_zip(&zip_file, &paths, platform, None, "159.0")
            .err()
            .expect("exotic POSIX whiteout file type must be rejected");
        assert_eq!(err.code, ErrorCode::ZipSlipDetected);
    }

    #[test]
    fn chromium_zip_rejects_escaping_symlink_and_missing_siblings() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        // 1. Escaping symlink inside Chromium ZIP -> ZipSlipDetected
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            zw.add_symlink("sub/escape", "../../outside", SimpleFileOptions::default())
                .unwrap();
            zw.finish().unwrap();
        }
        let escape_zip = tmp.path().join("escape.zip");
        fs::write(&escape_zip, cursor.into_inner()).unwrap();
        let err = extract_and_validate_kernel_zip_for_engine(
            &escape_zip,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .err()
        .expect("escaping symlink inside Chromium ZIP must fail");
        assert_eq!(err.code, ErrorCode::ZipSlipDetected);

        // 2. Chromium ZIP with binary but missing sibling resources -> InvalidKernelArchive
        let mut cursor2 = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor2);
            zw.start_file("chrome", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"elf").unwrap();
            zw.finish().unwrap();
        }
        let missing_zip = tmp.path().join("missing.zip");
        fs::write(&missing_zip, cursor2.into_inner()).unwrap();
        let err2 = extract_and_validate_kernel_zip_for_engine(
            &missing_zip,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .err()
        .expect("missing Chromium sibling files must fail");
        assert_eq!(err2.code, ErrorCode::InvalidKernelArchive);
        assert_eq!(
            err2.params.get("reason").map(String::as_str),
            Some("missing_chromium_resources")
        );
    }

    #[tokio::test]
    async fn chromium_windows_download_synthesizes_sxs_manifest_and_persists_metadata() {
        let win = KernelPlatform::new(TargetOs::Windows, KernelArch::X86_64);
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            let prefix = "apostate-155.0.8059.31-windows-x64/";
            for (rel, body) in [
                ("chrome.exe", b"MZ-chrome".as_slice()),
                ("chrome_elf.dll", b"MZ-elf"),
                ("icudtl.dat", b"icu"),
                ("resources.pak", b"res"),
                ("v8_context_snapshot.bin", b"v8"),
                ("locales/en-US.pak", b"loc"),
            ] {
                zw.start_file(format!("{prefix}{rel}"), opts).unwrap();
                zw.write_all(body).unwrap();
            }
            zw.finish().unwrap();
        }
        let zip_bytes = Arc::new(cursor.into_inner());
        let expected_sha = sha256_bytes(&zip_bytes);

        let (url, handle) = spawn_download_server(MockBehavior::FullAndRange {
            data: Arc::clone(&zip_bytes),
            etag: "\"apostate-v0.5.1\"".to_string(),
        })
        .await;

        let (_tmp, paths, _repo, downloader) = make_downloader();
        let mut req = KernelDownloadRequest::new("apostate-155.0.8059.31", 155, url);
        req.engine_kind = EngineKind::Chromium;
        req.dialect = Some(ChromiumDialect::Apostate);
        req.source_repo = Some("heretic-tech/apostate".to_string());
        req.archive_format = KernelArchiveFormat::Zip;
        req.chromium_version = Some("155.0.8059.31".to_string());
        req.expected_sha256 = Some(expected_sha.clone());
        req.expected_size = Some(zip_bytes.len() as u64);
        req.proxy = KernelProxyConfig::Direct;
        req.platform = win;

        let rec = downloader
            .download_and_install(req, CancellationToken::new(), None)
            .await
            .expect("Windows Apostate ZIP downloads and installs cleanly");

        assert_eq!(rec.version, "apostate-155.0.8059.31");
        assert_eq!(rec.firefox_major, 155);
        assert_eq!(rec.engine_kind, EngineKind::Chromium);
        assert_eq!(rec.dialect, Some(ChromiumDialect::Apostate));
        assert_eq!(rec.source_repo.as_deref(), Some("heretic-tech/apostate"));
        assert_eq!(rec.dir_rel_path, "kernels/apostate-155.0.8059.31");
        assert!(rec.is_active);
        assert_eq!(rec.ubo_rel_path, None);

        // Stock Apostate ZIP omitted 155.0.8059.31.manifest -> synthesized beside chrome.exe!
        let kernel_dir = paths.kernels_dir().join("apostate-155.0.8059.31");
        let sxs_path = kernel_dir.join("155.0.8059.31.manifest");
        let sxs_xml = fs::read_to_string(&sxs_path).expect("SxS manifest synthesized");
        assert!(!sxs_xml.contains('\r'));
        assert!(sxs_xml.contains("name='155.0.8059.31'"));
        assert!(sxs_xml.contains("<file name='chrome_elf.dll'/>"));

        let meta: KernelMeta =
            serde_json::from_str(&fs::read_to_string(kernel_dir.join("kernel.meta.json")).unwrap())
                .unwrap();
        assert_eq!(meta.engine_kind, EngineKind::Chromium);
        assert_eq!(meta.dialect, Some(ChromiumDialect::Apostate));
        assert_eq!(meta.source_repo.as_deref(), Some("heretic-tech/apostate"));
        assert_eq!(meta.chromium_version.as_deref(), Some("155.0.8059.31"));
        assert_eq!(meta.binary_rel_path, "chrome.exe");

        handle.abort();
    }
}
