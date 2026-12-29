//! Engine-aware disk usage inspection and strict allowlisted cache cleanup.
//!
//! Shares the exact safe-cache allowlist and hard-forbidden state-path guards with
//! [`crate::archive_io`] so `.onp` `skip_cache` exports and `clean_profile_cache`
//! agree 1:1 and NEVER touch durable browser state (`storage/*`, `IndexedDB`,
//! `Local Extension Settings`, `Local Storage`, `Session Storage`, `Extension State`,
//! `Sync Extension Settings`, `*.sqlite*`, `*-wal`, `*-shm`, `Cookies`, `Local State`,
//! `apostate/identity`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::Path;

use cfm_domain::models::{
    CleanCacheResult, EngineKind, Profile, ProfileDiskUsage, StorageUsageReport,
};
use cfm_domain::{AppError, AppResult, ErrorCode};
use uuid::Uuid;

use crate::archive_io::is_excluded_lock_filename;
use crate::paths::DataRootPaths;
use crate::zip_safe::{ensure_contained_non_symlink_dir, io_error, outside_data_root_error};

/// Top-level directories directly under Camoufox `browser_data/` safe to skip/clean.
pub const CAMOUFOX_SAFE_CACHE_TOP_LEVEL: &[&str] = &[
    "cache2",
    "startupCache",
    "shader-cache",
    "jumpListCache",
    "thumbnails",
    "minidumps",
    "crashes",
];

/// Top-level directories directly under Chromium `browser_data/` safe to skip/clean.
pub const CHROMIUM_SAFE_CACHE_TOP_LEVEL: &[&str] = &[
    "ShaderCache",
    "GrShaderCache",
    "GraphiteDawnCache",
    "Crashpad",
    "Safe Browsing",
];

/// Subdirectories under Chromium `Default/` and `Profile */` safe to skip/clean.
pub const CHROMIUM_SAFE_CACHE_PROFILE_SUBDIRS: &[&str] = &[
    "Cache",
    "Cache_Data",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
];

/// Subdirectories under Chromium `<profile_dir>/Service Worker/` safe to skip/clean.
pub const CHROMIUM_SAFE_CACHE_SERVICE_WORKER_SUBDIRS: &[&str] = &["CacheStorage", "ScriptCache"];

/// Directory / file names that MUST NEVER be skipped as cache or deleted by the cleaner.
const FORBIDDEN_STATE_SEGMENTS: &[&str] = &[
    "storage",
    "indexeddb",
    "local extension settings",
    "local storage",
    "session storage",
    "extension state",
    "sync extension settings",
    "cookies",
    "local state",
];

/// Returns `true` if `seg` is a Chromium user profile subdirectory (`Default` or `Profile *`).
pub(crate) fn is_chromium_profile_subdir(seg: &str) -> bool {
    if seg.eq_ignore_ascii_case("default") {
        return true;
    }
    const PREFIX: &str = "profile ";
    seg.len() > PREFIX.len() && seg[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
}

/// Defense-in-depth guard rejecting any durable browser state segment or SQLite file.
pub fn is_forbidden_state_path(rel_segments: &[&str]) -> bool {
    if rel_segments.len() >= 2
        && rel_segments[0].eq_ignore_ascii_case("apostate")
        && rel_segments[1].eq_ignore_ascii_case("identity")
    {
        return true;
    }

    for seg in rel_segments {
        let lower = seg.to_ascii_lowercase();
        if FORBIDDEN_STATE_SEGMENTS.iter().any(|&f| lower == f) {
            return true;
        }
        if lower.contains(".sqlite") || lower.ends_with("-wal") || lower.ends_with("-shm") {
            return true;
        }
    }

    false
}

/// Returns `true` if `rel_segments` (relative to `browser_data/`) matches the exact root
/// directory of an allowlisted rebuildable cache for `engine_kind`.
pub fn is_safe_cache_dir_root(engine_kind: EngineKind, rel_segments: &[&str]) -> bool {
    if rel_segments.is_empty() || is_forbidden_state_path(rel_segments) {
        return false;
    }

    match engine_kind {
        EngineKind::Camoufox => {
            rel_segments.len() == 1
                && CAMOUFOX_SAFE_CACHE_TOP_LEVEL
                    .iter()
                    .any(|&c| rel_segments[0].eq_ignore_ascii_case(c))
        }
        EngineKind::Chromium => match rel_segments {
            [first] => CHROMIUM_SAFE_CACHE_TOP_LEVEL
                .iter()
                .any(|&c| first.eq_ignore_ascii_case(c)),
            [first, second] => {
                is_chromium_profile_subdir(first)
                    && CHROMIUM_SAFE_CACHE_PROFILE_SUBDIRS
                        .iter()
                        .any(|&c| second.eq_ignore_ascii_case(c))
            }
            [first, second, third] => {
                is_chromium_profile_subdir(first)
                    && second.eq_ignore_ascii_case("Service Worker")
                    && CHROMIUM_SAFE_CACHE_SERVICE_WORKER_SUBDIRS
                        .iter()
                        .any(|&c| third.eq_ignore_ascii_case(c))
            }
            _ => false,
        },
    }
}

/// Returns `true` if `rel_segments` (relative to `browser_data/`) is an allowlisted cache
/// root OR nested inside one, while always returning `false` for hard-forbidden state paths.
pub fn is_safe_cache_rel_path(engine_kind: EngineKind, rel_segments: &[&str]) -> bool {
    if rel_segments.is_empty() || is_forbidden_state_path(rel_segments) {
        return false;
    }

    match engine_kind {
        EngineKind::Camoufox => CAMOUFOX_SAFE_CACHE_TOP_LEVEL
            .iter()
            .any(|&c| rel_segments[0].eq_ignore_ascii_case(c)),
        EngineKind::Chromium => {
            if CHROMIUM_SAFE_CACHE_TOP_LEVEL
                .iter()
                .any(|&c| rel_segments[0].eq_ignore_ascii_case(c))
            {
                return true;
            }
            if !is_chromium_profile_subdir(rel_segments[0]) || rel_segments.len() < 2 {
                return false;
            }
            if CHROMIUM_SAFE_CACHE_PROFILE_SUBDIRS
                .iter()
                .any(|&c| rel_segments[1].eq_ignore_ascii_case(c))
            {
                return true;
            }
            rel_segments.len() >= 3
                && rel_segments[1].eq_ignore_ascii_case("Service Worker")
                && CHROMIUM_SAFE_CACHE_SERVICE_WORKER_SUBDIRS
                    .iter()
                    .any(|&c| rel_segments[2].eq_ignore_ascii_case(c))
        }
    }
}

/// Summarizes global `<DATA_ROOT>` disk footprint across kernels, trash, extensions, logs,
/// durable profile state, and strict allowlisted profile caches without following symlinks.
pub fn inspect_storage_usage(
    paths: &DataRootPaths,
    profiles: &[Profile],
) -> AppResult<StorageUsageReport> {
    let kernels_bytes = sum_dir_bytes_no_follow(&paths.kernels_dir())?;
    let trash_bytes = sum_dir_bytes_no_follow(&paths.trash_dir())?;
    let extensions_bytes = sum_dir_bytes_no_follow(&paths.extensions_dir())?;
    let logs_bytes = sum_dir_bytes_no_follow(&paths.logs_dir())?;

    let engine_by_id: HashMap<Uuid, EngineKind> =
        profiles.iter().map(|p| (p.id, p.engine_kind)).collect();

    let mut profiles_state_bytes: u64 = 0;
    let mut profiles_safe_cache_bytes: u64 = 0;

    let profiles_dir = paths.profiles_dir();
    match fs::symlink_metadata(&profiles_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(outside_data_root_error());
        }
        Ok(_) => {
            if paths.to_relative_path(&profiles_dir)? != "profiles" {
                return Err(outside_data_root_error());
            }
            for entry in read_dir_entries_sorted(&profiles_dir)? {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.file_type().is_file() {
                    profiles_state_bytes = profiles_state_bytes.saturating_add(meta.len());
                    continue;
                }
                if !meta.file_type().is_dir() {
                    continue;
                }

                let engine_kind = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .and_then(|id| engine_by_id.get(&id).copied())
                    .unwrap_or(EngineKind::Camoufox);

                let stats = measure_profile_dir(&path, engine_kind)?;
                profiles_state_bytes = profiles_state_bytes.saturating_add(stats.state_bytes);
                profiles_safe_cache_bytes =
                    profiles_safe_cache_bytes.saturating_add(stats.safe_cache_bytes);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(io_error("stat_profiles_dir", "profiles")),
    }

    let total_bytes = kernels_bytes
        .saturating_add(trash_bytes)
        .saturating_add(extensions_bytes)
        .saturating_add(logs_bytes)
        .saturating_add(profiles_state_bytes)
        .saturating_add(profiles_safe_cache_bytes);

    Ok(StorageUsageReport {
        kernels_bytes,
        trash_bytes,
        extensions_bytes,
        logs_bytes,
        profiles_state_bytes,
        profiles_safe_cache_bytes,
        total_bytes,
    })
}

/// Inspects a single profile's disk footprint (`state_bytes` vs `safe_cache_bytes`) and
/// estimated `.onp` inner-ZIP entry counts (including `1` entry for `manifest.json`).
pub fn inspect_profile_disk_usage(
    paths: &DataRootPaths,
    profile_id: Uuid,
    engine_kind: EngineKind,
) -> AppResult<ProfileDiskUsage> {
    let profiles_dir = paths.profiles_dir();
    ensure_contained_non_symlink_dir(paths, &profiles_dir, "profiles", false)?;

    let profile_dir = paths.profile_dir(profile_id);
    let expected_profile_rel = format!("profiles/{profile_id}");
    ensure_contained_non_symlink_dir(paths, &profile_dir, &expected_profile_rel, false)?;

    let stats = match fs::symlink_metadata(&profile_dir) {
        Ok(_) => measure_profile_dir(&profile_dir, engine_kind)?,
        Err(err) if err.kind() == ErrorKind::NotFound => ProfileDirStats::default(),
        Err(_) => return Err(io_error("stat_profile_dir", &expected_profile_rel)),
    };

    Ok(ProfileDiskUsage {
        profile_id,
        engine_kind,
        state_bytes: stats.state_bytes,
        safe_cache_bytes: stats.safe_cache_bytes,
        total_bytes: stats.state_bytes.saturating_add(stats.safe_cache_bytes),
        estimated_entries_with_cache: 1u64.saturating_add(stats.files_with_cache),
        estimated_entries_without_cache: 1u64.saturating_add(stats.files_without_cache),
    })
}

/// Removes ONLY strict allowlisted rebuildable cache directories inside `browser_data/`
/// for an idle profile.
///
/// Acquires a non-blocking exclusive lock on `profiles/<id>/profile.lock` (returning
/// `ErrorCode::ProfileAlreadyRunning` if locked), validates containment with
/// `ensure_contained_non_symlink_dir`, and never follows symlinks or deletes forbidden
/// state files (`storage/*`, `IndexedDB`, `Local Extension Settings`, `*.sqlite*`, `*-wal`, etc.).
pub fn clean_profile_cache(
    paths: &DataRootPaths,
    profile_id: Uuid,
    engine_kind: EngineKind,
) -> AppResult<CleanCacheResult> {
    let profiles_dir = paths.profiles_dir();
    ensure_contained_non_symlink_dir(paths, &profiles_dir, "profiles", false)?;

    let profile_dir = paths.profile_dir(profile_id);
    let expected_profile_rel = format!("profiles/{profile_id}");
    ensure_contained_non_symlink_dir(paths, &profile_dir, &expected_profile_rel, false)?;

    let Some(_profile_lock) = acquire_non_blocking_profile_lock(paths, profile_id)? else {
        return Ok(CleanCacheResult {
            profile_id,
            engine_kind,
            freed_bytes: 0,
            removed_entries: 0,
            removed_paths: Vec::new(),
            skipped_paths: Vec::new(),
        });
    };

    clean_cache_locked(paths, profile_id, engine_kind, CacheScope::Manual)
}

pub(crate) enum CacheScope {
    Manual,
    OnExit,
}

// Narrow the existing allowlist for unattended cleanup. Preserve crash reports,
// security data, offline sites and any other Chromium user directories.
fn is_exit_cache(segments: &[String]) -> bool {
    match segments {
        [top] => [
            "cache2",
            "startupCache",
            "shader-cache",
            "jumpListCache",
            "thumbnails",
            "ShaderCache",
            "GrShaderCache",
            "GraphiteDawnCache",
        ]
        .iter()
        .any(|name| top.eq_ignore_ascii_case(name)),
        [profile, _] => profile.eq_ignore_ascii_case("Default"),
        [profile, _, kind] => {
            profile.eq_ignore_ascii_case("Default") && kind.eq_ignore_ascii_case("ScriptCache")
        }
        _ => false,
    }
}

pub(crate) fn clean_cache_locked(
    paths: &DataRootPaths,
    profile_id: Uuid,
    engine_kind: EngineKind,
    scope: CacheScope,
) -> AppResult<CleanCacheResult> {
    let browser_data_dir = paths.profile_browser_data_dir(profile_id);
    let expected_bd_rel = format!("profiles/{profile_id}/browser_data");
    ensure_contained_non_symlink_dir(paths, &browser_data_dir, &expected_bd_rel, false)?;

    if matches!(
        fs::symlink_metadata(&browser_data_dir),
        Err(ref err) if err.kind() == ErrorKind::NotFound
    ) {
        return Ok(CleanCacheResult {
            profile_id,
            engine_kind,
            freed_bytes: 0,
            removed_entries: 0,
            removed_paths: Vec::new(),
            skipped_paths: Vec::new(),
        });
    }

    let mut result = CleanCacheResult {
        profile_id,
        engine_kind,
        freed_bytes: 0,
        removed_entries: 0,
        removed_paths: Vec::new(),
        skipped_paths: Vec::new(),
    };

    let candidate_roots = discover_safe_cache_roots(&browser_data_dir, engine_kind)?;

    for rel_segments in candidate_roots {
        if matches!(scope, CacheScope::OnExit) && !is_exit_cache(&rel_segments) {
            continue;
        }
        let rel_posix = rel_segments.join("/");
        let mut expected_rel = expected_bd_rel.clone();
        let mut target = browser_data_dir.clone();
        let mut ancestor_ok = true;

        for (idx, seg) in rel_segments.iter().enumerate() {
            expected_rel.push('/');
            expected_rel.push_str(seg);
            target.push(seg);

            match fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    result.skipped_paths.push(format!("{rel_posix}:symlink"));
                    ancestor_ok = false;
                    break;
                }
                Ok(meta) if !meta.file_type().is_dir() => {
                    if idx + 1 == rel_segments.len() {
                        result.skipped_paths.push(format!("{rel_posix}:not_a_dir"));
                    }
                    ancestor_ok = false;
                    break;
                }
                Ok(_) => {
                    if ensure_contained_non_symlink_dir(paths, &target, &expected_rel, false)
                        .is_err()
                    {
                        result
                            .skipped_paths
                            .push(format!("{rel_posix}:outside_data_root"));
                        ancestor_ok = false;
                        break;
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    ancestor_ok = false;
                    break;
                }
                Err(_) => {
                    result.skipped_paths.push(format!("{rel_posix}:stat_error"));
                    ancestor_ok = false;
                    break;
                }
            }
        }

        if !ancestor_ok {
            continue;
        }

        let mut seg_stack: Vec<String> = rel_segments.clone();
        let mut freed: u64 = 0;
        let mut removed: u64 = 0;
        let mut had_skipped = false;

        remove_dir_contents_safely(
            &target,
            &mut seg_stack,
            &mut freed,
            &mut removed,
            &mut had_skipped,
            &mut result.skipped_paths,
        );

        let mut removed_root = false;
        if !had_skipped {
            match fs::remove_dir(&target) {
                Ok(()) => {
                    removed_root = true;
                }
                Err(_) => {
                    result
                        .skipped_paths
                        .push(format!("{rel_posix}:remove_dir_failed"));
                }
            }
        }

        result.freed_bytes = result.freed_bytes.saturating_add(freed);
        result.removed_entries = result.removed_entries.saturating_add(removed);
        if removed_root || removed > 0 || freed > 0 {
            result.removed_paths.push(rel_posix);
        }
    }

    Ok(result)
}

fn discover_safe_cache_roots(
    browser_data_dir: &Path,
    engine_kind: EngineKind,
) -> AppResult<Vec<Vec<String>>> {
    let mut roots: Vec<Vec<String>> = Vec::new();
    for entry in read_dir_entries_sorted(browser_data_dir)? {
        let os_name = entry.file_name();
        let Some(first) = os_name.to_str() else {
            continue;
        };
        if is_safe_cache_dir_root(engine_kind, &[first]) {
            roots.push(vec![first.to_string()]);
            continue;
        }
        if engine_kind == EngineKind::Chromium && is_chromium_profile_subdir(first) {
            let prof_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&prof_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            for sub in read_dir_entries_sorted(&prof_path)? {
                let sub_os = sub.file_name();
                let Some(second) = sub_os.to_str() else {
                    continue;
                };
                if is_safe_cache_dir_root(engine_kind, &[first, second]) {
                    roots.push(vec![first.to_string(), second.to_string()]);
                    continue;
                }
                if second.eq_ignore_ascii_case("Service Worker") {
                    let sw_path = sub.path();
                    let Ok(sw_meta) = fs::symlink_metadata(&sw_path) else {
                        continue;
                    };
                    if sw_meta.file_type().is_symlink() || !sw_meta.file_type().is_dir() {
                        continue;
                    }
                    for sw_sub in read_dir_entries_sorted(&sw_path)? {
                        let sw_os = sw_sub.file_name();
                        let Some(third) = sw_os.to_str() else {
                            continue;
                        };
                        if is_safe_cache_dir_root(engine_kind, &[first, second, third]) {
                            roots.push(vec![
                                first.to_string(),
                                second.to_string(),
                                third.to_string(),
                            ]);
                        }
                    }
                }
            }
        }
    }
    Ok(roots)
}

fn remove_dir_contents_safely(
    dir: &Path,
    seg_stack: &mut Vec<String>,
    freed_bytes: &mut u64,
    removed_entries: &mut u64,
    had_skipped: &mut bool,
    skipped_paths: &mut Vec<String>,
) {
    let entries = match read_dir_entries_sorted(dir) {
        Ok(entries) => entries,
        Err(_) => {
            *had_skipped = true;
            skipped_paths.push(format!("{}:read_dir_failed", seg_stack.join("/")));
            return;
        }
    };

    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        seg_stack.push(name);
        let rel_posix = seg_stack.join("/");
        let path = entry.path();

        let seg_refs: Vec<&str> = seg_stack.iter().map(String::as_str).collect();
        if is_forbidden_state_path(&seg_refs) {
            *had_skipped = true;
            skipped_paths.push(format!("{rel_posix}:forbidden_state"));
            seg_stack.pop();
            continue;
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                seg_stack.pop();
                continue;
            }
            Err(_) => {
                *had_skipped = true;
                skipped_paths.push(format!("{rel_posix}:stat_error"));
                seg_stack.pop();
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            *had_skipped = true;
            skipped_paths.push(format!("{rel_posix}:symlink"));
            seg_stack.pop();
            continue;
        }

        if meta.file_type().is_dir() {
            let mut child_skipped = false;
            remove_dir_contents_safely(
                &path,
                seg_stack,
                freed_bytes,
                removed_entries,
                &mut child_skipped,
                skipped_paths,
            );
            if child_skipped {
                *had_skipped = true;
            } else if fs::remove_dir(&path).is_err() {
                *had_skipped = true;
                skipped_paths.push(format!("{rel_posix}:remove_dir_failed"));
            }
        } else if meta.file_type().is_file() {
            let file_len = meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    *freed_bytes = freed_bytes.saturating_add(file_len);
                    *removed_entries = removed_entries.saturating_add(1);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(_) => {
                    *had_skipped = true;
                    skipped_paths.push(format!("{rel_posix}:remove_file_failed"));
                }
            }
        } else {
            *had_skipped = true;
            skipped_paths.push(format!("{rel_posix}:special_file"));
        }

        seg_stack.pop();
    }
}

fn acquire_non_blocking_profile_lock(
    paths: &DataRootPaths,
    profile_id: Uuid,
) -> AppResult<Option<File>> {
    let profile_dir = paths.profile_dir(profile_id);
    if matches!(
        fs::symlink_metadata(&profile_dir),
        Err(ref err) if err.kind() == ErrorKind::NotFound
    ) {
        return Ok(None);
    }

    let lock_path = paths.profile_lock_path(profile_id);
    let expected_lock_rel = format!("profiles/{profile_id}/profile.lock");
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(outside_data_root_error());
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(io_error("symlink_metadata", &expected_lock_rel)),
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| io_error("open_profile_lock", &expected_lock_rel))?;

    let post_meta = fs::symlink_metadata(&lock_path)
        .map_err(|_| io_error("symlink_metadata", &expected_lock_rel))?;
    if post_meta.file_type().is_symlink()
        || !post_meta.file_type().is_file()
        || paths.to_relative_path(&lock_path)? != expected_lock_rel
    {
        return Err(outside_data_root_error());
    }

    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
            .with_param("profile_id", profile_id.to_string())),
        Err(TryLockError::Error(_)) => Err(io_error("try_lock_profile", &expected_lock_rel)),
    }
}

#[derive(Default)]
struct ProfileDirStats {
    state_bytes: u64,
    safe_cache_bytes: u64,
    files_with_cache: u64,
    files_without_cache: u64,
}

fn measure_profile_dir(profile_dir: &Path, engine_kind: EngineKind) -> AppResult<ProfileDirStats> {
    let mut stats = ProfileDirStats::default();
    for entry in read_dir_entries_sorted(profile_dir)? {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if meta.file_type().is_dir() && name.to_str() == Some("browser_data") {
            let mut seg_stack = Vec::new();
            walk_browser_data_stats(&path, engine_kind, &mut seg_stack, &mut stats)?;
        } else if meta.file_type().is_dir() {
            stats.state_bytes = stats
                .state_bytes
                .saturating_add(sum_dir_bytes_no_follow(&path)?);
        } else if meta.file_type().is_file() {
            stats.state_bytes = stats.state_bytes.saturating_add(meta.len());
        }
    }
    Ok(stats)
}

fn walk_browser_data_stats(
    dir: &Path,
    engine_kind: EngineKind,
    seg_stack: &mut Vec<String>,
    stats: &mut ProfileDirStats,
) -> AppResult<()> {
    for entry in read_dir_entries_sorted(dir)? {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy().into_owned();
        if is_excluded_lock_filename(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        seg_stack.push(name);
        if meta.file_type().is_dir() {
            walk_browser_data_stats(&path, engine_kind, seg_stack, stats)?;
        } else if meta.file_type().is_file() {
            let refs: Vec<&str> = seg_stack.iter().map(String::as_str).collect();
            stats.files_with_cache = stats.files_with_cache.saturating_add(1);
            if is_safe_cache_rel_path(engine_kind, &refs) {
                stats.safe_cache_bytes = stats.safe_cache_bytes.saturating_add(meta.len());
            } else {
                stats.state_bytes = stats.state_bytes.saturating_add(meta.len());
                stats.files_without_cache = stats.files_without_cache.saturating_add(1);
            }
        }
        seg_stack.pop();
    }
    Ok(())
}

fn sum_dir_bytes_no_follow(dir: &Path) -> AppResult<u64> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(io_error("symlink_metadata", dir.display().to_string())),
    };
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.file_type().is_file() {
        return Ok(meta.len());
    }
    if !meta.file_type().is_dir() {
        return Ok(0);
    }

    let mut total: u64 = 0;
    for entry in read_dir_entries_sorted(dir)? {
        let path = entry.path();
        let Ok(child_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if child_meta.file_type().is_symlink() {
            continue;
        }
        if child_meta.file_type().is_file() {
            total = total.saturating_add(child_meta.len());
        } else if child_meta.file_type().is_dir() {
            total = total.saturating_add(sum_dir_bytes_no_follow(&path)?);
        }
    }
    Ok(total)
}

fn read_dir_entries_sorted(dir: &Path) -> AppResult<Vec<fs::DirEntry>> {
    let mut entries: Vec<fs::DirEntry> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| io_error("read_dir_entry", dir.display().to_string()))?,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(io_error("read_dir", dir.display().to_string())),
    };
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_file(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, data).unwrap();
    }

    fn dummy_profile(id: Uuid, engine_kind: EngineKind) -> Profile {
        Profile {
            id,
            name: "Disk Test".into(),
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
            engine_kind,
            cdp_enabled: false,
            ubo_enabled: true,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        }
    }

    #[test]
    fn allowlist_and_forbidden_state_guards_are_strict() {
        // Camoufox allowlist
        assert!(is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["cache2", "entries", "abc"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["startupCache", "web.bin"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["shader-cache", "s0"]
        ));
        assert!(!is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &[
                "storage",
                "default",
                "https+++example.com",
                "idb",
                "db.sqlite"
            ]
        ));
        assert!(!is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["cookies.sqlite"]
        ));
        assert!(!is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["cookies.sqlite-wal"]
        ));
        // Chromium paths are NOT Camoufox caches
        assert!(!is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["Default", "Cache", "f_0001"]
        ));

        // Chromium allowlist
        assert!(is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["ShaderCache", "data_0"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["Default", "Cache", "data_1"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["Profile 2", "Code Cache", "js", "x"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["Default", "Service Worker", "CacheStorage", "obj"]
        ));
        assert!(is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["Default", "Service Worker", "ScriptCache", "obj"]
        ));
        // Chromium Service Worker Database is NOT allowlisted
        assert!(!is_safe_cache_rel_path(
            EngineKind::Chromium,
            &["Default", "Service Worker", "Database", "000001.ldb"]
        ));
        // Hard-forbidden Chromium state paths
        for forbidden in [
            &["Default", "IndexedDB", "x.ldb"][..],
            &["Default", "Local Extension Settings", "ext", "0001.ldb"][..],
            &["Default", "Local Storage", "leveldb", "0001.ldb"][..],
            &["Default", "Session Storage", "0001.ldb"][..],
            &["Default", "Extension State", "0001.ldb"][..],
            &["Default", "Sync Extension Settings", "ext", "0001.ldb"][..],
            &["Default", "Network", "Cookies"][..],
            &["Default", "Network", "Cookies-wal"][..],
            &["Default", "Network", "Cookies-shm"][..],
            &["Local State"][..],
            &["apostate", "identity"][..],
            &["apostate", "identity", "seed.json"][..],
        ] {
            assert!(
                !is_safe_cache_rel_path(EngineKind::Chromium, forbidden),
                "forbidden path was marked safe: {forbidden:?}"
            );
        }
        // Misplaced SQLite/WAL inside cache dir is still hard-blocked
        assert!(!is_safe_cache_rel_path(
            EngineKind::Camoufox,
            &["cache2", "important.sqlite-wal"]
        ));
    }

    #[test]
    fn clean_profile_cache_never_deletes_durable_state_for_camoufox_or_chromium() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        let cfx_id = Uuid::new_v4();
        let cfx_bd = paths.profile_browser_data_dir(cfx_id);
        write_file(&cfx_bd.join("cache2/entries/a"), &[1u8; 100]);
        write_file(&cfx_bd.join("startupCache/b"), &[2u8; 50]);
        write_file(&cfx_bd.join("thumbnails/t.png"), &[3u8; 25]);
        write_file(&cfx_bd.join("storage/default/site/data.bin"), &[9u8; 400]);
        write_file(&cfx_bd.join("cookies.sqlite"), &[8u8; 200]);
        write_file(&cfx_bd.join("cookies.sqlite-wal"), &[7u8; 30]);
        write_file(&cfx_bd.join("cache2/misplaced.sqlite-wal"), &[6u8; 12]);

        let cfx_usage = inspect_profile_disk_usage(&paths, cfx_id, EngineKind::Camoufox).unwrap();
        assert_eq!(cfx_usage.safe_cache_bytes, 175);
        assert_eq!(cfx_usage.state_bytes, 642);
        assert_eq!(cfx_usage.estimated_entries_with_cache, 1 + 7);
        assert_eq!(cfx_usage.estimated_entries_without_cache, 1 + 4);

        let cfx_clean = clean_profile_cache(&paths, cfx_id, EngineKind::Camoufox).unwrap();
        assert_eq!(cfx_clean.freed_bytes, 175);
        assert_eq!(cfx_clean.removed_entries, 3);
        assert!(!cfx_bd.join("startupCache").exists());
        assert!(!cfx_bd.join("thumbnails").exists());
        assert!(cfx_bd.join("storage/default/site/data.bin").exists());
        assert!(cfx_bd.join("cookies.sqlite").exists());
        assert!(cfx_bd.join("cookies.sqlite-wal").exists());
        assert!(cfx_bd.join("cache2/misplaced.sqlite-wal").exists());
        assert!(cfx_clean
            .skipped_paths
            .iter()
            .any(|s| s.contains("misplaced.sqlite-wal:forbidden_state")));

        let chr_id = Uuid::new_v4();
        let chr_bd = paths.profile_browser_data_dir(chr_id);
        write_file(&chr_bd.join("ShaderCache/s1"), &[1u8; 80]);
        write_file(&chr_bd.join("Default/Cache/c1"), &[2u8; 120]);
        write_file(&chr_bd.join("Default/Code Cache/js/j1"), &[3u8; 60]);
        write_file(
            &chr_bd.join("Default/Service Worker/CacheStorage/sw1"),
            &[4u8; 40],
        );
        write_file(&chr_bd.join("Profile 1/GPUCache/g1"), &[5u8; 20]);
        // Durable state that MUST survive
        write_file(&chr_bd.join("Default/IndexedDB/idb.ldb"), &[9u8; 300]);
        write_file(
            &chr_bd.join("Default/Local Extension Settings/abc/001.ldb"),
            &[9u8; 150],
        );
        write_file(&chr_bd.join("Default/Local Storage/ls.ldb"), &[9u8; 50]);
        write_file(&chr_bd.join("Default/Network/Cookies"), &[9u8; 70]);
        write_file(&chr_bd.join("Default/Network/Cookies-wal"), &[9u8; 10]);
        write_file(
            &chr_bd.join("Default/Service Worker/Database/db.ldb"),
            &[9u8; 45],
        );
        write_file(&chr_bd.join("Local State"), &[9u8; 25]);
        write_file(&chr_bd.join("apostate/identity/id.json"), &[9u8; 35]);

        // Also seed global dirs to verify inspect_storage_usage
        write_file(&paths.kernels_dir().join("k/bin"), &[0u8; 500]);
        write_file(&paths.trash_dir().join("t/old"), &[0u8; 100]);
        write_file(&paths.extensions_dir().join("e/manifest.json"), &[0u8; 60]);
        write_file(&paths.logs_dir().join("cfm.log"), &[0u8; 40]);

        let report = inspect_storage_usage(
            &paths,
            &[
                dummy_profile(cfx_id, EngineKind::Camoufox),
                dummy_profile(chr_id, EngineKind::Chromium),
            ],
        )
        .unwrap();
        assert_eq!(report.kernels_bytes, 500);
        assert_eq!(report.trash_bytes, 100);
        assert_eq!(report.extensions_bytes, 60);
        assert_eq!(report.logs_bytes, 40);
        assert_eq!(report.profiles_safe_cache_bytes, 320);
        assert_eq!(report.profiles_state_bytes, 642 + 685);
        assert_eq!(report.total_bytes, 500 + 100 + 60 + 40 + 320 + 642 + 685);

        let chr_clean = clean_profile_cache(&paths, chr_id, EngineKind::Chromium).unwrap();
        assert_eq!(chr_clean.freed_bytes, 320);
        assert_eq!(chr_clean.removed_entries, 5);
        assert!(!chr_bd.join("ShaderCache").exists());
        assert!(!chr_bd.join("Default/Cache").exists());
        assert!(!chr_bd.join("Default/Code Cache").exists());
        assert!(!chr_bd.join("Default/Service Worker/CacheStorage").exists());
        assert!(!chr_bd.join("Profile 1/GPUCache").exists());

        for must_exist in [
            "Default/IndexedDB/idb.ldb",
            "Default/Local Extension Settings/abc/001.ldb",
            "Default/Local Storage/ls.ldb",
            "Default/Network/Cookies",
            "Default/Network/Cookies-wal",
            "Default/Service Worker/Database/db.ldb",
            "Local State",
            "apostate/identity/id.json",
        ] {
            assert!(
                chr_bd.join(must_exist).exists(),
                "durable state deleted: {must_exist}"
            );
        }
    }

    #[test]
    fn clean_profile_cache_rejects_locked_running_profile() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().unwrap();

        let id = Uuid::new_v4();
        let bd = paths.profile_browser_data_dir(id);
        write_file(&bd.join("cache2/entries/a"), &[1u8; 64]);

        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(paths.profile_lock_path(id))
            .unwrap();
        lock_file.lock().unwrap();

        let err = clean_profile_cache(&paths, id, EngineKind::Camoufox).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert!(bd.join("cache2/entries/a").exists());
    }
}
