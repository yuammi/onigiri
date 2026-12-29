//! Shared zip-slip, POSIX `S_IFMT`, symlink containment, bounded streaming decompression,
//! and RAII staging helpers used by [`crate::extensions`] (`F033`) and [`crate::archive_io`] (`F035`).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use cfm_domain::{AppError, AppResult, ErrorCode};
use zip::read::ZipFile;
use zip::ZipArchive;

use crate::paths::DataRootPaths;

pub(crate) fn io_error(operation: &str, path: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::IoError)
        .with_param("operation", operation)
        .with_param("path", path.into())
}

pub(crate) fn outside_data_root_error() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "path")
        .with_param("reason", "outside_data_root")
}

/// Strict cross-platform Zip-Slip path validator.
///
/// Explicitly rejects empty names, `\0`, `\`, leading `/`, empty intermediate segments,
/// `.`, `..`, and any segment containing `:` on ALL platforms — never relying solely on
/// `zip 9.9`'s `enclosed_name()`, which silently strips leading root/prefix components.
pub(crate) fn validate_zip_entry_path(raw_name: &str) -> AppResult<(PathBuf, bool)> {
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

/// Validates a single ZIP entry against Zip-Slip traversal, symlinks, and forbidden POSIX
/// file types (FIFOs, sockets, device nodes, whiteouts).
///
/// Returns `(raw_name, rel_path, is_dir)`.
pub(crate) fn inspect_zip_entry_security<R: Read>(
    entry: &ZipFile<'_, R>,
    invalid_code: ErrorCode,
) -> AppResult<(String, PathBuf, bool)> {
    let raw_name = entry
        .name()
        .map_err(|_| AppError::new(invalid_code).with_param("reason", "invalid_entry_name"))?
        .into_owned();

    // Explicit POSIX S_IFMT allowlist: only unset (0, DOS), regular file (0o100000),
    // or directory (0o040000) are permitted. Blocks symlinks (0o120000), FIFOs (0o010000),
    // char/block devices (0o020000/0o060000), sockets (0o140000), and whiteouts (0o160000).
    let forbidden_posix_type = entry
        .unix_mode()
        .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000 | 0o040000));
    if entry.is_symlink() || forbidden_posix_type {
        return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
    }

    let (rel_path, name_is_dir) = validate_zip_entry_path(&raw_name)?;
    let is_dir = name_is_dir || entry.is_dir();

    if !rel_path.as_os_str().is_empty() && entry.enclosed_name().is_none() {
        return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
    }

    Ok((raw_name, rel_path, is_dir))
}

/// Verifies that no existing path component of `rel` under `base` is a symbolic link.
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

/// Applies sanitized Unix file permissions, stripping setuid/setgid/sticky bits and ensuring
/// owner read/write (+execute for directories).
pub(crate) fn apply_sanitized_unix_mode(
    path: &Path,
    unix_mode: Option<u32>,
    is_dir: bool,
) -> AppResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(raw_mode) = unix_mode {
            let floor = if is_dir { 0o700 } else { 0o600 };
            let sanitized = (raw_mode & 0o777) | floor;
            fs::set_permissions(path, fs::Permissions::from_mode(sanitized))
                .map_err(|_| io_error("set_permissions", path.display().to_string()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, unix_mode, is_dir);
    }
    Ok(())
}

/// Verifies every component of `rel_posix` under `root` is a non-symlink directory,
/// and the final leaf is a non-symlink regular file.
pub(crate) fn verify_regular_rel_file_under(root: &Path, rel_posix: &str) -> bool {
    let mut cur = root.to_path_buf();
    let segments: Vec<&str> = rel_posix.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "." || *seg == ".." || seg.contains('\\') || seg.contains(':') {
            return false;
        }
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

/// Reads a verified regular non-symlink file up to `max_bytes` using bounded streaming reads.
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    oversized_err: AppError,
    io_op: &str,
) -> AppResult<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).map_err(|_| io_error(io_op, path.display().to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(outside_data_root_error());
    }
    if meta.len() > max_bytes {
        return Err(oversized_err);
    }
    let file = File::open(path).map_err(|_| io_error(io_op, path.display().to_string()))?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    limited
        .read_to_end(&mut buf)
        .map_err(|_| io_error(io_op, path.display().to_string()))?;
    if buf.len() as u64 > max_bytes {
        return Err(oversized_err);
    }
    Ok(buf)
}

/// Reads a single ZIP entry into memory enforcing `max_bytes` on actual decompressed bytes.
pub(crate) fn read_zip_entry_bounded<R: Read>(
    entry: &mut ZipFile<'_, R>,
    max_bytes: u64,
    invalid_code: ErrorCode,
    oversized_reason: &str,
) -> AppResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = entry
            .read(&mut chunk)
            .map_err(|_| AppError::new(invalid_code).with_param("reason", "corrupt_zip_stream"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(AppError::new(invalid_code).with_param("reason", oversized_reason));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Extracts one file entry from a ZIP archive to `target_path`, streaming in 64 KiB chunks
/// while tracking actual decompressed bytes to defeat lying ZIP headers / zip bombs.
pub(crate) fn extract_entry_to_file<R: Read>(
    entry: &mut ZipFile<'_, R>,
    raw_name: &str,
    target_path: &Path,
    total_extracted: &mut u64,
    max_extracted_bytes: u64,
    invalid_code: ErrorCode,
) -> AppResult<()> {
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|_| io_error("extract_create_parent", raw_name))?;
    }

    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name));
        }
    }

    let mut out_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(target_path)
        .map_err(|_| io_error("extract_create_file", raw_name))?;

    let mut copy_buf = [0u8; 64 * 1024];
    loop {
        let n = entry
            .read(&mut copy_buf)
            .map_err(|_| AppError::new(invalid_code).with_param("reason", "corrupt_zip_stream"))?;
        if n == 0 {
            break;
        }
        *total_extracted = total_extracted.saturating_add(n as u64);
        if *total_extracted > max_extracted_bytes {
            return Err(AppError::new(invalid_code).with_param("reason", "archive_too_large"));
        }
        out_file
            .write_all(&copy_buf[..n])
            .map_err(|_| io_error("extract_write_file", raw_name))?;
    }

    out_file
        .flush()
        .map_err(|_| io_error("extract_flush_file", raw_name))?;
    apply_sanitized_unix_mode(target_path, entry.unix_mode(), false)?;
    Ok(())
}

/// Extracts all entries of `archive` into `staging_root` with full Zip-Slip, POSIX `S_IFMT`,
/// symlink-component, entry-count, and streaming zip-bomb enforcement.
pub(crate) fn extract_zip_archive_to_dir<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    staging_root: &Path,
    max_entries: usize,
    max_extracted_bytes: u64,
    invalid_code: ErrorCode,
) -> AppResult<u64> {
    if archive.len() > max_entries {
        return Err(AppError::new(invalid_code).with_param("reason", "too_many_entries"));
    }

    let mut total_extracted: u64 = 0;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|_| AppError::new(invalid_code).with_param("reason", "corrupt_zip_entry"))?;

        let (raw_name, rel_path, is_dir) = inspect_zip_entry_security(&entry, invalid_code)?;

        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let target_path = staging_root.join(&rel_path);
        ensure_no_symlink_components(staging_root, &rel_path)?;

        if is_dir {
            fs::create_dir_all(&target_path)
                .map_err(|_| io_error("extract_create_dir", &raw_name))?;
            apply_sanitized_unix_mode(&target_path, entry.unix_mode(), true)?;
            continue;
        }

        extract_entry_to_file(
            &mut entry,
            &raw_name,
            &target_path,
            &mut total_extracted,
            max_extracted_bytes,
            invalid_code,
        )?;
    }

    Ok(total_extracted)
}

/// Ensures `dir` inside `<DATA_ROOT>` is a non-symlink directory whose canonical relative path
/// matches `expected_rel`.
pub(crate) fn ensure_contained_non_symlink_dir(
    paths: &DataRootPaths,
    dir: &Path,
    expected_rel: &str,
    create_if_missing: bool,
) -> AppResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(outside_data_root_error());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(());
            }
            fs::create_dir_all(dir).map_err(|_| io_error("create_dir_all", expected_rel))?;
        }
        Err(_) => return Err(io_error("symlink_metadata", expected_rel)),
    }

    let verified_rel = paths.to_relative_path(dir)?;
    if verified_rel != expected_rel {
        return Err(outside_data_root_error());
    }
    Ok(())
}

/// Acquires an exclusive OS file lock on a lock file inside `<DATA_ROOT>/db/` with full
/// M1-grade symlink containment validation (pre- and post-open).
pub(crate) fn lock_db_sidecar_file(
    paths: &DataRootPaths,
    lock_path: &Path,
    expected_rel: &str,
) -> AppResult<File> {
    let db_dir = paths.db_dir();
    ensure_contained_non_symlink_dir(paths, &db_dir, "db", true)?;

    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(outside_data_root_error()),
        Ok(meta) if !meta.is_file() => return Err(io_error("lock_sidecar_file", expected_rel)),
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(io_error("stat_sidecar_lock", expected_rel)),
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|_| io_error("open_sidecar_lock", expected_rel))?;

    let post_meta =
        fs::symlink_metadata(lock_path).map_err(|_| io_error("stat_sidecar_lock", expected_rel))?;
    if post_meta.file_type().is_symlink()
        || !post_meta.is_file()
        || paths.to_relative_path(lock_path)? != expected_rel
    {
        return Err(outside_data_root_error());
    }

    file.lock()
        .map_err(|_| io_error("lock_sidecar_file", expected_rel))?;
    Ok(file)
}

/// RAII staging directory guard that recursively removes `root` on `Drop` unless disarmed.
pub(crate) struct StagingDirGuard {
    root: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self { root, armed: true }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.root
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
