//! Structural `.tar.zst` extraction (`tar 0.4` + `ruzstd 0.9`, zero shell-outs),
//! multi-hop contained relative symlink verification, and Chromium bundle layout validation.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use cfm_domain::models::{EngineKind, TargetOs};
use cfm_domain::{AppError, AppResult, ErrorCode};
use cfm_storage::DataRootPaths;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use tar::{Archive, EntryType};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::downloader::{
    apply_sanitized_unix_mode, ensure_no_symlink_components, validate_zip_entry_path,
    verify_regular_rel_file_under, ExtractedKernelStaging, StagingDirGuard, MAX_EXTRACTED_BYTES,
    MAX_ZIP_ENTRIES,
};
use crate::provider::is_zstd_skippable_magic;
use crate::{
    ensure_safe_kernels_dir, io_error, is_camoufox_macos_app_bundle_name, KernelLayout,
    KernelPlatform,
};

/// Maximum length in bytes permitted for a relative symlink target inside a kernel archive.
pub(crate) const MAX_SYMLINK_TARGET_BYTES: usize = 4096;
/// Maximum symlink dereference hops allowed during multi-hop containment verification.
const MAX_SYMLINK_HOPS: usize = 16;
/// Maximum concatenated Zstandard frames (including skippable frames) per `.tar.zst` archive.
const MAX_ZSTD_FRAMES: usize = 10_000;
/// Slack added above `MAX_EXTRACTED_BYTES` for 512-byte tar headers & trailing EOF zero blocks.
const TAR_STREAM_HEADER_SLACK_BYTES: u64 = 256 * 1024 * 1024;
/// Required sibling regular files alongside the Chromium executable / bundle resources directory.
const CHROMIUM_REQUIRED_FILES: &[&str] =
    &["icudtl.dat", "resources.pak", "v8_context_snapshot.bin"];

/// Represents a validated relative symlink collected during archive extraction and materialized
/// only AFTER all regular files/directories are extracted and multi-hop containment passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingSymlink {
    pub(crate) raw_name: String,
    pub(crate) rel_path: PathBuf,
    pub(crate) target: String,
}

/// Validates that a single relative symlink `link_rel_path -> raw_target` stays strictly inside
/// the extraction root (rejects absolute paths, `\`, `\0`, `:`, empty targets, overlong targets,
/// targets escaping above root, and targets resolving to the root directory itself).
///
/// Returns the normalized root-relative destination path.
pub fn validate_contained_symlink_target(
    link_rel_path: &Path,
    raw_target: &str,
) -> AppResult<PathBuf> {
    let reject = |reason: &'static str| {
        AppError::new(ErrorCode::ZipSlipDetected)
            .with_param("entry", link_rel_path.display().to_string())
            .with_param("reason", reason)
    };

    if raw_target.is_empty()
        || raw_target.len() > MAX_SYMLINK_TARGET_BYTES
        || raw_target.contains('\0')
        || raw_target.contains('\\')
        || raw_target.starts_with('/')
        || raw_target.contains(':')
    {
        return Err(reject("invalid_symlink_target"));
    }

    let mut stack: Vec<String> = Vec::new();
    if let Some(parent) = link_rel_path.parent() {
        for comp in parent.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg
                        .to_str()
                        .ok_or_else(|| reject("invalid_symlink_target"))?;
                    stack.push(s.to_string());
                }
                Component::CurDir => {}
                _ => return Err(reject("symlink_escape")),
            }
        }
    }

    for seg in raw_target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(reject("symlink_escape"));
            }
        } else {
            stack.push(seg.to_string());
        }
    }

    if stack.is_empty() {
        return Err(reject("symlink_points_to_root"));
    }

    let mut normalized = PathBuf::new();
    for seg in stack {
        normalized.push(seg);
    }
    Ok(normalized)
}

/// Validates an entire set of pending relative symlinks against duplicate paths, cycles,
/// single-hop escapes, AND multi-hop symlink chain escapes (e.g. `d1/l2 -> d2/l1/../../outside`).
pub(crate) fn validate_symlink_set(pending: &[PendingSymlink]) -> AppResult<()> {
    let mut table: HashMap<PathBuf, &str> = HashMap::with_capacity(pending.len());
    for link in pending {
        validate_contained_symlink_target(&link.rel_path, &link.target)?;
        if table
            .insert(link.rel_path.clone(), link.target.as_str())
            .is_some()
        {
            return Err(AppError::new(ErrorCode::ZipSlipDetected)
                .with_param("entry", link.raw_name.clone())
                .with_param("reason", "duplicate_symlink"));
        }
    }

    for link in pending {
        let mut queue: VecDeque<String> = VecDeque::new();
        if let Some(parent) = link.rel_path.parent() {
            for comp in parent.components() {
                if let Component::Normal(seg) = comp {
                    if let Some(s) = seg.to_str() {
                        queue.push_back(s.to_string());
                    }
                }
            }
        }
        for seg in link.target.split('/') {
            if !seg.is_empty() && seg != "." {
                queue.push_back(seg.to_string());
            }
        }

        let mut resolved: Vec<String> = Vec::new();
        let mut hops: usize = 0;

        while let Some(seg) = queue.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if resolved.pop().is_none() {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", link.raw_name.clone())
                        .with_param("reason", "symlink_escape"));
                }
                continue;
            }
            resolved.push(seg);

            let mut cur_path = PathBuf::new();
            for part in &resolved {
                cur_path.push(part);
            }
            if let Some(next_target) = table.get(&cur_path) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", link.raw_name.clone())
                        .with_param("reason", "symlink_loop"));
                }
                resolved.pop();
                let target_parts: Vec<&str> = next_target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .collect();
                for part in target_parts.into_iter().rev() {
                    queue.push_front(part.to_string());
                }
            }
        }

        if resolved.is_empty() {
            return Err(AppError::new(ErrorCode::ZipSlipDetected)
                .with_param("entry", link.raw_name.clone())
                .with_param("reason", "symlink_points_to_root"));
        }
    }

    Ok(())
}

/// Re-validates pending symlinks relative to `publish_src` (preventing wrapper-dir boundary
/// escapes when a single top-level directory is unwrapped) and materializes them safely.
pub(crate) fn finalize_and_create_symlinks(
    staging_root: &Path,
    publish_src: &Path,
    pending: &[PendingSymlink],
) -> AppResult<()> {
    if pending.is_empty() {
        return Ok(());
    }

    validate_symlink_set(pending)?;

    let scoped: Vec<PendingSymlink> = if publish_src == staging_root {
        pending.to_vec()
    } else {
        let wrapper_prefix = publish_src.strip_prefix(staging_root).map_err(|_| {
            AppError::new(ErrorCode::ZipSlipDetected).with_param("reason", "invalid_wrapper_dir")
        })?;
        let mut inside = Vec::new();
        for link in pending {
            if let Ok(stripped) = link.rel_path.strip_prefix(wrapper_prefix) {
                inside.push(PendingSymlink {
                    raw_name: link.raw_name.clone(),
                    rel_path: stripped.to_path_buf(),
                    target: link.target.clone(),
                });
            }
        }
        validate_symlink_set(&inside)?;
        inside
    };

    for link in &scoped {
        let link_path = publish_src.join(&link.rel_path);
        ensure_no_symlink_components(publish_src, &link.rel_path)?;
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| io_error("extract_create_parent", &link.raw_name))?;
        }
        if fs::symlink_metadata(&link_path).is_ok() {
            return Err(AppError::new(ErrorCode::ZipSlipDetected)
                .with_param("entry", link.raw_name.clone())
                .with_param("reason", "symlink_clobbers_entry"));
        }

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(Path::new(&link.target), &link_path)
                .map_err(|_| io_error("extract_create_symlink", &link.raw_name))?;
        }
        #[cfg(windows)]
        {
            let resolved_rel = validate_contained_symlink_target(&link.rel_path, &link.target)?;
            let resolved_abs = publish_src.join(resolved_rel);
            let target_is_dir =
                fs::symlink_metadata(&resolved_abs).is_ok_and(|meta| meta.file_type().is_dir());
            let win_target = PathBuf::from(link.target.replace('/', "\\"));
            let res = if target_is_dir {
                std::os::windows::fs::symlink_dir(&win_target, &link_path)
            } else {
                std::os::windows::fs::symlink_file(&win_target, &link_path)
            };
            res.map_err(|_| io_error("extract_create_symlink", &link.raw_name))?;
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(io_error("extract_create_symlink", &link.raw_name));
        }
    }

    Ok(())
}

/// Locates the kernel root (`staging_root` or a single unwrapped non-symlink wrapper dir)
/// and verifies the platform executable for `engine_kind`.
///
/// Camoufox archives are probed against every layout candidate (new Camoucat names first,
/// legacy Camoufox names as fallback); the matched [`KernelLayout`] is returned so callers
/// derive the uBO/resources paths and `kernel.meta.json` from what was actually found.
pub(crate) fn locate_kernel_root_and_binary_for_engine(
    staging_root: &Path,
    platform: KernelPlatform,
    engine_kind: EngineKind,
) -> AppResult<(PathBuf, PathBuf, KernelLayout)> {
    let join_bin = |root: &Path, rel: &str| {
        let mut bin_path = root.to_path_buf();
        for seg in rel.split('/') {
            bin_path.push(seg);
        }
        bin_path
    };

    if let Some(layout) = platform.resolve_installed_layout_for_engine(staging_root, engine_kind) {
        let bin_path = join_bin(staging_root, layout.binary_rel_path);
        return Ok((staging_root.to_path_buf(), bin_path, layout));
    }

    let mut entries = Vec::new();
    let read_dir =
        fs::read_dir(staging_root).map_err(|_| io_error("read_staging_dir", "kernels/.staging"))?;
    for entry in read_dir {
        let entry = entry.map_err(|_| io_error("read_staging_entry", "kernels/.staging"))?;
        let name = entry.file_name();
        if name == "__MACOSX" {
            continue;
        }
        entries.push(entry.path());
    }

    if entries.len() == 1 {
        let candidate = &entries[0];
        // A lone `Camoucat.app` / `Camoufox.app` / `Chromium.app` is the app bundle itself, never
        // a wrapper directory around a kernel root.
        let is_app_bundle = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| match engine_kind {
                EngineKind::Camoufox => is_camoufox_macos_app_bundle_name(n),
                EngineKind::Chromium => n.eq_ignore_ascii_case("Chromium.app"),
            });
        if !is_app_bundle {
            if let Ok(meta) = fs::symlink_metadata(candidate) {
                if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                    if let Some(layout) =
                        platform.resolve_installed_layout_for_engine(candidate, engine_kind)
                    {
                        let bin_path = join_bin(candidate, layout.binary_rel_path);
                        return Ok((candidate.clone(), bin_path, layout));
                    }
                }
            }
        }
    }

    Err(AppError::new(ErrorCode::InvalidKernelArchive)
        .with_param("reason", "missing_kernel_binary"))
}

fn verify_direct_regular_dir_under(root: &Path, rel_posix: &str) -> bool {
    let mut cur = root.to_path_buf();
    let segments: Vec<&str> = rel_posix.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }
    for seg in segments {
        cur.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
    }
    true
}

fn dir_has_chromium_siblings(dir: &Path, allow_macos_lproj: bool) -> bool {
    let has_files = CHROMIUM_REQUIRED_FILES
        .iter()
        .all(|name| verify_regular_rel_file_under(dir, name));
    if !has_files {
        return false;
    }
    if verify_direct_regular_dir_under(dir, "locales") {
        return true;
    }
    if allow_macos_lproj {
        if let Ok(read_dir) = fs::read_dir(dir) {
            return read_dir.filter_map(Result::ok).any(|entry| {
                let name = entry.file_name();
                let is_lproj = name
                    .to_str()
                    .is_some_and(|s| s.to_ascii_lowercase().ends_with(".lproj"));
                is_lproj
                    && fs::symlink_metadata(entry.path())
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            });
        }
    }
    false
}

/// Verifies required Chromium runtime sibling entries (`icudtl.dat`, `resources.pak`,
/// `v8_context_snapshot.bin`, and `locales/` — plus macOS framework `*.lproj` dirs inside
/// `Chromium Framework.framework/Versions/<ver>/Resources`) exist near the located binary.
pub(crate) fn verify_chromium_siblings(
    publish_src: &Path,
    platform: KernelPlatform,
) -> AppResult<()> {
    match platform.os {
        TargetOs::Windows | TargetOs::Linux => {
            if dir_has_chromium_siblings(publish_src, false) {
                return Ok(());
            }
        }
        TargetOs::Macos => {
            let direct_candidates = [
                publish_src.join("Chromium.app/Contents/MacOS"),
                publish_src.join("Chromium.app/Contents/Resources"),
                publish_src.to_path_buf(),
            ];
            for dir in &direct_candidates {
                if dir_has_chromium_siblings(dir, false) {
                    return Ok(());
                }
            }
            let versions_dir = publish_src
                .join("Chromium.app/Contents/Frameworks/Chromium Framework.framework/Versions");
            if let Ok(read_dir) = fs::read_dir(&versions_dir) {
                for entry in read_dir.filter_map(Result::ok) {
                    let path = entry.path();
                    if fs::symlink_metadata(&path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                    {
                        let res_dir = path.join("Resources");
                        if dir_has_chromium_siblings(&res_dir, true) {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    Err(AppError::new(ErrorCode::InvalidKernelArchive)
        .with_param("reason", "missing_chromium_resources"))
}

/// Maximum cumulative skippable-frame payload bytes allowed in a `.tar.zst` archive (64 MiB).
const MAX_ZSTD_SKIPPABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Multi-frame Zstandard reader backed by `ruzstd::decoding::StreamingDecoder` with skippable-frame
/// handling and a hard decompressed byte ceiling against decompression bombs.
struct BoundedZstdReader<R: Read + Seek> {
    active: Option<StreamingDecoder<R, FrameDecoder>>,
    frames_seen: usize,
    total_skipped_bytes: u64,
    total_decompressed: u64,
    max_decompressed: u64,
    limit_exceeded: Arc<AtomicBool>,
}

fn open_next_zstd_frame<R: Read + Seek>(
    mut source: R,
    frame_dec: FrameDecoder,
    frames_seen: &mut usize,
    total_skipped_bytes: &mut u64,
) -> io::Result<Option<StreamingDecoder<R, FrameDecoder>>> {
    loop {
        let pos = source.stream_position()?;
        let mut magic = [0u8; 4];
        let mut read_total = 0usize;
        while read_total < 4 {
            match source.read(&mut magic[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        if read_total == 0 {
            return Ok(None);
        }
        if read_total < 4 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated zstd frame header",
            ));
        }

        *frames_seen += 1;
        if *frames_seen > MAX_ZSTD_FRAMES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "too many zstd frames",
            ));
        }

        if is_zstd_skippable_magic(magic) {
            let mut len_bytes = [0u8; 4];
            source.read_exact(&mut len_bytes)?;
            let skip_len = u32::from_le_bytes(len_bytes) as u64;
            let next_skipped = total_skipped_bytes.saturating_add(skip_len);
            if next_skipped > MAX_ZSTD_SKIPPABLE_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "zstd skippable frames exceed limit",
                ));
            }
            let skipped = io::copy(&mut source.by_ref().take(skip_len), &mut io::sink())?;
            if skipped != skip_len {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated zstd skippable frame",
                ));
            }
            *total_skipped_bytes = next_skipped;
            continue;
        }

        source.seek(SeekFrom::Start(pos))?;
        let decoder = StreamingDecoder::new_with_decoder(source, frame_dec)
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;
        return Ok(Some(decoder));
    }
}

impl<R: Read + Seek> BoundedZstdReader<R> {
    fn new(source: R, max_decompressed: u64, limit_exceeded: Arc<AtomicBool>) -> AppResult<Self> {
        let mut frames_seen = 0usize;
        let mut total_skipped_bytes = 0u64;
        let active = open_next_zstd_frame(
            source,
            FrameDecoder::new(),
            &mut frames_seen,
            &mut total_skipped_bytes,
        )
        .map_err(|_| {
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "invalid_zstd")
        })?;
        if active.is_none() {
            return Err(
                AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "invalid_zstd")
            );
        }
        Ok(Self {
            active,
            frames_seen,
            total_skipped_bytes,
            total_decompressed: 0,
            max_decompressed,
            limit_exceeded,
        })
    }
}

impl<R: Read + Seek> Read for BoundedZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let Some(mut decoder) = self.active.take() else {
                return Ok(0);
            };
            let n = decoder.read(buf)?;
            if n > 0 {
                self.total_decompressed = self.total_decompressed.saturating_add(n as u64);
                if self.total_decompressed > self.max_decompressed {
                    self.limit_exceeded.store(true, Ordering::SeqCst);
                    return Err(io::Error::new(
                        ErrorKind::FileTooLarge,
                        "decompressed zstd stream exceeds limit",
                    ));
                }
                self.active = Some(decoder);
                return Ok(n);
            }
            let (source, frame_dec) = decoder.into_parts();
            self.active = open_next_zstd_frame(
                source,
                frame_dec,
                &mut self.frames_seen,
                &mut self.total_skipped_bytes,
            )?;
        }
    }
}

/// Structurally extracts and validates a `.tar.zst` kernel archive using `ruzstd 0.9`
/// (`StreamingDecoder`) + `tar 0.4` (`Archive`), without ever shelling out to host `tar`/`zstd`.
///
/// Security invariants:
/// - Rejects invalid UTF-8 entry names and all Zip-Slip vectors (empty, `\0`, `\`, leading `/`,
///   `.`, `..`, `:`, empty intermediate segments).
/// - Allows ONLY `EntryType::Regular`, `EntryType::Directory`, and (when `engine_kind == Chromium`)
///   contained relative `EntryType::Symlink` staying strictly inside both `<staging_root>` and the
///   final unwrapped `<publish_src>` (including multi-hop chain & cycle checks).
/// - Unconditionally rejects `Char`, `Block`, `Fifo`, `Link` (hardlinks), `GNUSparse`, `Continuous`,
///   and any unknown special entry type with `ErrorCode::ZipSlipDetected`.
/// - Enforces bounded entry count (`MAX_ZIP_ENTRIES`) and decompressed byte cap (`MAX_EXTRACTED_BYTES`).
pub(crate) fn extract_and_validate_kernel_tar_zst(
    archive_path: &Path,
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

    let file = File::open(archive_path).map_err(|_| {
        AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "cannot_open_archive")
    })?;
    let limit_exceeded = Arc::new(AtomicBool::new(false));
    let stream_cap = MAX_EXTRACTED_BYTES.saturating_add(TAR_STREAM_HEADER_SLACK_BYTES);
    let zstd_reader = BoundedZstdReader::new(
        BufReader::new(file),
        stream_cap,
        Arc::clone(&limit_exceeded),
    )?;
    let mut archive = Archive::new(zstd_reader);
    archive.set_ignore_zeros(false);

    let entries = archive.entries().map_err(|_| {
        if limit_exceeded.load(Ordering::SeqCst) {
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "archive_too_large")
        } else {
            AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "invalid_tar")
        }
    })?;

    let allow_contained_symlinks = engine_kind == EngineKind::Chromium;
    let mut entry_count: usize = 0;
    let mut total_extracted: u64 = 0;
    let mut copy_buf = [0u8; 64 * 1024];
    let mut pending_symlinks: Vec<PendingSymlink> = Vec::new();

    for entry_res in entries {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(AppError::new(ErrorCode::DownloadCancelled)
                .with_param("version", version_for_cancel));
        }

        let mut entry = entry_res.map_err(|_| {
            if limit_exceeded.load(Ordering::SeqCst) {
                AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "archive_too_large")
            } else {
                AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "corrupt_tar_entry")
            }
        })?;

        entry_count += 1;
        if entry_count > MAX_ZIP_ENTRIES {
            return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                .with_param("reason", "too_many_entries"));
        }

        let raw_bytes = entry.path_bytes();
        let raw_name = std::str::from_utf8(&raw_bytes)
            .map_err(|_| {
                AppError::new(ErrorCode::InvalidKernelArchive)
                    .with_param("reason", "invalid_entry_name")
            })?
            .to_string();

        let entry_type = entry.header().entry_type();
        let unix_mode = entry.header().mode().ok();

        let (rel_path, name_is_dir) = validate_zip_entry_path(&raw_name)?;

        match entry_type {
            EntryType::Directory => {
                if rel_path.as_os_str().is_empty() {
                    continue;
                }
                let target_path = staging_root.join(&rel_path);
                ensure_no_symlink_components(&staging_root, &rel_path)?;
                fs::create_dir_all(&target_path)
                    .map_err(|_| io_error("extract_create_dir", &raw_name))?;
                apply_sanitized_unix_mode(&target_path, unix_mode, true)?;
            }
            EntryType::Regular => {
                if rel_path.as_os_str().is_empty() || name_is_dir {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", raw_name)
                        .with_param("reason", "invalid_regular_entry_path"));
                }
                let declared_size = entry.header().size().map_err(|_| {
                    AppError::new(ErrorCode::InvalidKernelArchive)
                        .with_param("reason", "corrupt_tar_entry")
                })?;
                if declared_size > MAX_EXTRACTED_BYTES
                    || total_extracted.saturating_add(declared_size) > MAX_EXTRACTED_BYTES
                {
                    return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                        .with_param("reason", "archive_too_large"));
                }

                let target_path = staging_root.join(&rel_path);
                ensure_no_symlink_components(&staging_root, &rel_path)?;
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|_| io_error("extract_create_parent", &raw_name))?;
                }
                if let Ok(meta) = fs::symlink_metadata(&target_path) {
                    if meta.file_type().is_symlink() {
                        return Err(
                            AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", raw_name)
                        );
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
                        if limit_exceeded.load(Ordering::SeqCst) {
                            AppError::new(ErrorCode::InvalidKernelArchive)
                                .with_param("reason", "archive_too_large")
                        } else {
                            AppError::new(ErrorCode::InvalidKernelArchive)
                                .with_param("reason", "corrupt_tar_stream")
                        }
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
            EntryType::Symlink => {
                if !allow_contained_symlinks || rel_path.as_os_str().is_empty() || name_is_dir {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", raw_name)
                        .with_param("reason", "forbidden_symlink"));
                }
                let Some(link_bytes) = entry.link_name_bytes() else {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", raw_name)
                        .with_param("reason", "missing_symlink_target"));
                };
                if link_bytes.len() > MAX_SYMLINK_TARGET_BYTES {
                    return Err(AppError::new(ErrorCode::ZipSlipDetected)
                        .with_param("entry", raw_name)
                        .with_param("reason", "symlink_target_too_long"));
                }
                let target = std::str::from_utf8(&link_bytes)
                    .map_err(|_| {
                        AppError::new(ErrorCode::ZipSlipDetected)
                            .with_param("entry", raw_name.clone())
                            .with_param("reason", "invalid_symlink_target")
                    })?
                    .to_string();
                total_extracted = total_extracted.saturating_add(target.len() as u64);
                if total_extracted > MAX_EXTRACTED_BYTES {
                    return Err(AppError::new(ErrorCode::InvalidKernelArchive)
                        .with_param("reason", "archive_too_large"));
                }
                validate_contained_symlink_target(&rel_path, &target)?;
                pending_symlinks.push(PendingSymlink {
                    raw_name,
                    rel_path,
                    target,
                });
            }
            // Reject Char, Block, Fifo, Link (hardlinks), Continuous, GNUSparse, and unknown types.
            other => {
                let reason = match other {
                    EntryType::Char => "forbidden_char_device",
                    EntryType::Block => "forbidden_block_device",
                    EntryType::Fifo => "forbidden_fifo",
                    EntryType::Link => "forbidden_hardlink",
                    _ => "forbidden_tar_entry_type",
                };
                return Err(AppError::new(ErrorCode::ZipSlipDetected)
                    .with_param("entry", raw_name)
                    .with_param("reason", reason));
            }
        }
    }

    // Validate multi-hop symlink containment BEFORE inspecting or locating binaries so hostile
    // archives always fail fast with ZipSlipDetected even if they omit the kernel binary.
    validate_symlink_set(&pending_symlinks)?;

    let (publish_src, binary_path, layout) =
        locate_kernel_root_and_binary_for_engine(&staging_root, platform, engine_kind)?;

    // Materialize deferred symlinks after verifying containment inside `publish_src` too.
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

#[cfg(test)]
pub(crate) mod tests {
    use ruzstd::encoding::{compress_to_vec, CompressionLevel};
    use tar::Header;
    use tempfile::TempDir;

    use super::*;
    use crate::KernelArch;

    /// Writes a single raw USTAR tar entry directly so tests can forge hostile names,
    /// link targets, FIFOs, devices, and hardlinks without `tar::Builder` rejecting them.
    fn push_raw_tar_entry(
        tar_buf: &mut Vec<u8>,
        name: &[u8],
        entry_type: EntryType,
        data: &[u8],
        linkname: Option<&[u8]>,
        mode: u32,
    ) {
        let mut header = Header::new_ustar();
        header.set_entry_type(entry_type);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(data.len() as u64);

        let raw = header.as_old_mut();
        assert!(name.len() <= raw.name.len(), "test entry name too long");
        raw.name[..name.len()].copy_from_slice(name);
        if let Some(link) = linkname {
            assert!(link.len() <= raw.linkname.len(), "test linkname too long");
            raw.linkname[..link.len()].copy_from_slice(link);
        }
        header.set_cksum();

        tar_buf.extend_from_slice(header.as_bytes());
        tar_buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_buf.resize(tar_buf.len() + (512 - rem), 0);
        }
    }

    fn finish_tar_zst(mut tar_buf: Vec<u8>) -> Vec<u8> {
        tar_buf.resize(tar_buf.len() + 1024, 0);
        compress_to_vec(tar_buf.as_slice(), CompressionLevel::Fastest)
    }

    pub(crate) fn build_valid_chromium_tar_zst(
        platform: KernelPlatform,
        wrapper_dir: Option<&str>,
    ) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        let prefix = wrapper_dir.map(|d| format!("{d}/")).unwrap_or_default();
        if let Some(dir) = wrapper_dir {
            push_raw_tar_entry(
                &mut tar_buf,
                format!("{dir}/").as_bytes(),
                EntryType::Directory,
                b"",
                None,
                0o755,
            );
        }
        let bin_rel = platform.binary_rel_path_for_engine(EngineKind::Chromium);
        push_raw_tar_entry(
            &mut tar_buf,
            format!("{prefix}{bin_rel}").as_bytes(),
            EntryType::Regular,
            b"fake-chromium-binary",
            None,
            0o755,
        );
        if platform.os == TargetOs::Windows {
            push_raw_tar_entry(
                &mut tar_buf,
                format!("{prefix}chrome_elf.dll").as_bytes(),
                EntryType::Regular,
                b"MZ-elf",
                None,
                0o644,
            );
        }
        for file_name in CHROMIUM_REQUIRED_FILES {
            push_raw_tar_entry(
                &mut tar_buf,
                format!("{prefix}{file_name}").as_bytes(),
                EntryType::Regular,
                b"resource-bytes",
                None,
                0o644,
            );
        }
        push_raw_tar_entry(
            &mut tar_buf,
            format!("{prefix}locales/").as_bytes(),
            EntryType::Directory,
            b"",
            None,
            0o755,
        );
        push_raw_tar_entry(
            &mut tar_buf,
            format!("{prefix}locales/en-US.pak").as_bytes(),
            EntryType::Regular,
            b"pak",
            None,
            0o644,
        );
        finish_tar_zst(tar_buf)
    }

    fn setup_paths() -> (TempDir, DataRootPaths) {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        (tmp, paths)
    }

    #[test]
    fn tar_zst_safe_extraction_unwraps_wrapper_and_validates_siblings() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths) = setup_paths();
        let archive_path = tmp.path().join("apostate-155.0.8059.31-linux-x64.tar.zst");
        fs::write(
            &archive_path,
            build_valid_chromium_tar_zst(platform, Some("apostate-155.0.8059.31-linux-x64")),
        )
        .unwrap();

        let extracted = extract_and_validate_kernel_tar_zst(
            &archive_path,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .expect("valid Chromium .tar.zst extracts cleanly");

        assert!(extracted.publish_src.join("chrome").is_file());
        assert!(extracted.publish_src.join("icudtl.dat").is_file());
        assert!(extracted.publish_src.join("resources.pak").is_file());
        assert!(extracted
            .publish_src
            .join("v8_context_snapshot.bin")
            .is_file());
        assert!(extracted.publish_src.join("locales/en-US.pak").is_file());
        assert!(!extracted.has_ubo);
    }

    #[test]
    fn tar_zst_handles_multi_frame_and_skippable_frame_streams() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths) = setup_paths();

        let mut tar_buf = Vec::new();
        push_raw_tar_entry(
            &mut tar_buf,
            b"chrome",
            EntryType::Regular,
            b"elf",
            None,
            0o755,
        );
        for f in CHROMIUM_REQUIRED_FILES {
            push_raw_tar_entry(
                &mut tar_buf,
                f.as_bytes(),
                EntryType::Regular,
                b"x",
                None,
                0o644,
            );
        }
        push_raw_tar_entry(
            &mut tar_buf,
            b"locales/",
            EntryType::Directory,
            b"",
            None,
            0o755,
        );
        tar_buf.resize(tar_buf.len() + 1024, 0);

        let mid = tar_buf.len() / 2;
        let mut combined = Vec::new();
        // Leading RFC 8878 skippable frame (magic 0x184D2A50, length 3, payload "hi!")
        combined.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        combined.extend_from_slice(&3u32.to_le_bytes());
        combined.extend_from_slice(b"hi!");
        // Two concatenated compressed frames
        combined.extend_from_slice(&compress_to_vec(&tar_buf[..mid], CompressionLevel::Fastest));
        combined.extend_from_slice(&compress_to_vec(
            &tar_buf[mid..],
            CompressionLevel::Uncompressed,
        ));

        let archive_path = tmp.path().join("multi.tar.zst");
        fs::write(&archive_path, &combined).unwrap();

        let extracted = extract_and_validate_kernel_tar_zst(
            &archive_path,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .expect("multi-frame .tar.zst with skippable frame must decode cleanly");
        assert!(extracted.publish_src.join("chrome").is_file());
    }

    #[test]
    fn tar_zst_rejects_zip_slip_escaping_symlinks_fifo_devices_and_hardlinks() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths) = setup_paths();

        // 1. Zip-Slip paths
        for evil_path in [
            b"../escape.txt".as_slice(),
            b"a/../../escape.txt",
            b"/etc/passwd",
            b"sub\\evil.txt",
            b"C:evil.txt",
            b".",
            b"foo/./bar",
            b"./evil.txt",
            b"a//b",
        ] {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(
                &mut tar_buf,
                evil_path,
                EntryType::Regular,
                b"x",
                None,
                0o644,
            );
            let p = tmp.path().join("slip.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("zip slip must fail");
            assert_eq!(
                err.code,
                ErrorCode::ZipSlipDetected,
                "expected ZipSlipDetected for {:?}",
                String::from_utf8_lossy(evil_path)
            );
        }

        // 2. Escaping symlinks (single-hop, absolute, backslash, drive colon, root-target, multi-hop, loop)
        for (link_name, link_target) in [
            (b"escape".as_slice(), b"../outside".as_slice()),
            (b"sub/escape", b"../../outside"),
            (b"abs", b"/etc/passwd"),
            (b"win", b"sub\\file"),
            (b"drive", b"C:secret"),
            (b"sub/toroot", b".."),
        ] {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(
                &mut tar_buf,
                link_name,
                EntryType::Symlink,
                b"",
                Some(link_target),
                0o777,
            );
            let p = tmp.path().join("sym.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("escaping symlink must fail");
            assert_eq!(
                err.code,
                ErrorCode::ZipSlipDetected,
                "expected ZipSlipDetected for {:?} -> {:?}",
                String::from_utf8_lossy(link_name),
                String::from_utf8_lossy(link_target)
            );
        }

        // 2b. Multi-hop symlink chain escaping root (`d1/l2 -> d2/l1/../../outside` where `d1/d2/l1 -> ../../d3`)
        {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(
                &mut tar_buf,
                b"d1/d2/l1",
                EntryType::Symlink,
                b"",
                Some(b"../../d3"),
                0o777,
            );
            push_raw_tar_entry(
                &mut tar_buf,
                b"d1/l2",
                EntryType::Symlink,
                b"",
                Some(b"d2/l1/../../outside"),
                0o777,
            );
            let p = tmp.path().join("multihop.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("multi-hop symlink escape must fail");
            assert_eq!(err.code, ErrorCode::ZipSlipDetected);
        }

        // 2c. Wrapper-directory boundary escape (`wrap/escape -> ../sibling`)
        {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(
                &mut tar_buf,
                b"wrap/chrome",
                EntryType::Regular,
                b"elf",
                None,
                0o755,
            );
            for f in CHROMIUM_REQUIRED_FILES {
                push_raw_tar_entry(
                    &mut tar_buf,
                    format!("wrap/{f}").as_bytes(),
                    EntryType::Regular,
                    b"r",
                    None,
                    0o644,
                );
            }
            push_raw_tar_entry(
                &mut tar_buf,
                b"wrap/locales/",
                EntryType::Directory,
                b"",
                None,
                0o755,
            );
            push_raw_tar_entry(
                &mut tar_buf,
                b"wrap/escape",
                EntryType::Symlink,
                b"",
                Some(b"../sibling"),
                0o777,
            );
            let p = tmp.path().join("wrap_sym.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("wrapper-escaping symlink must fail");
            assert_eq!(err.code, ErrorCode::ZipSlipDetected);
        }

        // 3. Forbidden special entry types: FIFO, Char, Block, Hardlink (Link)
        for (ety, link, expected_reason) in [
            (EntryType::Fifo, None, "forbidden_fifo"),
            (EntryType::Char, None, "forbidden_char_device"),
            (EntryType::Block, None, "forbidden_block_device"),
            (
                EntryType::Link,
                Some(b"other".as_slice()),
                "forbidden_hardlink",
            ),
        ] {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(&mut tar_buf, b"special", ety, b"", link, 0o644);
            let p = tmp.path().join("special.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("special tar entry must fail");
            assert_eq!(err.code, ErrorCode::ZipSlipDetected);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some(expected_reason)
            );
        }

        // 4. Missing required Chromium siblings -> InvalidKernelArchive(missing_chromium_resources)
        {
            let mut tar_buf = Vec::new();
            push_raw_tar_entry(
                &mut tar_buf,
                b"chrome",
                EntryType::Regular,
                b"elf",
                None,
                0o755,
            );
            let p = tmp.path().join("incomplete.tar.zst");
            fs::write(&p, finish_tar_zst(tar_buf)).unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("missing Chromium resources must fail");
            assert_eq!(err.code, ErrorCode::InvalidKernelArchive);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("missing_chromium_resources")
            );
        }

        // 5. Invalid zstd header -> InvalidKernelArchive(invalid_zstd)
        {
            let p = tmp.path().join("bad.tar.zst");
            fs::write(&p, b"not zstd bytes at all").unwrap();
            let err = extract_and_validate_kernel_tar_zst(
                &p,
                &paths,
                platform,
                EngineKind::Chromium,
                None,
                "test",
            )
            .err()
            .expect("invalid zstd must fail");
            assert_eq!(err.code, ErrorCode::InvalidKernelArchive);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("invalid_zstd")
            );
        }
    }

    #[test]
    fn contained_macos_chromium_framework_symlinks_pass_multi_hop_validation() {
        let links = vec![
            PendingSymlink {
                raw_name: "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Versions/Current".into(),
                rel_path: PathBuf::from(
                    "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Versions/Current",
                ),
                target: "155.0.8059.31".into(),
            },
            PendingSymlink {
                raw_name: "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Chromium Framework".into(),
                rel_path: PathBuf::from(
                    "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Chromium Framework",
                ),
                target: "Versions/Current/Chromium Framework".into(),
            },
            PendingSymlink {
                raw_name: "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Resources".into(),
                rel_path: PathBuf::from(
                    "Chromium.app/Contents/Frameworks/Chromium Framework.framework/Resources",
                ),
                target: "Versions/Current/Resources".into(),
            },
        ];
        validate_symlink_set(&links).expect("legitimate macOS framework symlinks are contained");

        // Self-referencing loop rejected
        let loop_links = vec![
            PendingSymlink {
                raw_name: "a".into(),
                rel_path: PathBuf::from("a"),
                target: "b".into(),
            },
            PendingSymlink {
                raw_name: "b".into(),
                rel_path: PathBuf::from("b"),
                target: "a".into(),
            },
        ];
        let err = validate_symlink_set(&loop_links).expect_err("symlink loop must fail");
        assert_eq!(err.code, ErrorCode::ZipSlipDetected);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("symlink_loop")
        );
    }

    #[cfg(unix)]
    #[test]
    fn tar_zst_materializes_contained_relative_symlink_for_chromium() {
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);
        let (tmp, paths) = setup_paths();

        let mut tar_buf = Vec::new();
        push_raw_tar_entry(
            &mut tar_buf,
            b"chrome",
            EntryType::Regular,
            b"elf",
            None,
            0o755,
        );
        for f in CHROMIUM_REQUIRED_FILES {
            push_raw_tar_entry(
                &mut tar_buf,
                f.as_bytes(),
                EntryType::Regular,
                b"r",
                None,
                0o644,
            );
        }
        push_raw_tar_entry(
            &mut tar_buf,
            b"locales/",
            EntryType::Directory,
            b"",
            None,
            0o755,
        );
        push_raw_tar_entry(
            &mut tar_buf,
            b"lib/libfoo.so.1",
            EntryType::Regular,
            b"so",
            None,
            0o644,
        );
        push_raw_tar_entry(
            &mut tar_buf,
            b"lib/libfoo.so",
            EntryType::Symlink,
            b"",
            Some(b"libfoo.so.1"),
            0o777,
        );
        let p = tmp.path().join("contained_sym.tar.zst");
        fs::write(&p, finish_tar_zst(tar_buf)).unwrap();

        let extracted = extract_and_validate_kernel_tar_zst(
            &p,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .expect("contained relative symlink extracts cleanly on Unix");
        let link = extracted.publish_src.join("lib/libfoo.so");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("libfoo.so.1"));
    }

    #[test]
    fn tar_zst_rejects_oversized_skippable_frame_amplification() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();
        let platform = KernelPlatform::new(TargetOs::Linux, KernelArch::X86_64);

        // Skippable frame header claiming 64 MiB + 1 byte must be rejected immediately
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        raw.extend_from_slice(&((MAX_ZSTD_SKIPPABLE_BYTES as u32) + 1).to_le_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        let p = tmp.path().join("skippable_bomb.tar.zst");
        fs::write(&p, &raw).unwrap();

        let err = extract_and_validate_kernel_tar_zst(
            &p,
            &paths,
            platform,
            EngineKind::Chromium,
            None,
            "apostate-155.0.8059.31",
        )
        .err()
        .expect("oversized skippable frame must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidKernelArchive);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("invalid_zstd")
        );
    }
}
