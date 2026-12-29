use std::path::Path;
use std::{fs, io};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::TrashProfileEntry;
use cfm_domain::traits::StorageRepo;
use tracing::warn;
use uuid::Uuid;

use crate::paths::DataRootPaths;
use crate::repo::SqliteStorageRepo;

pub const DEFAULT_TRASH_RETENTION_DAYS: u32 = 30;
pub const MS_PER_DAY: i64 = 86_400_000;

fn io_err(operation: &str, path: &Path) -> AppError {
    AppError::new(ErrorCode::IoError)
        .with_param("operation", operation)
        .with_param("path", path.display().to_string())
}

fn outside_data_root_err() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "path")
        .with_param("reason", "outside_data_root")
}

fn is_concurrent_trash_departure(err: &AppError) -> bool {
    err.code == ErrorCode::ProfileNotFound
        || (err.code == ErrorCode::ValidationFailed
            && matches!(
                err.params.get("reason").map(String::as_str),
                Some("must_be_in_trash" | "not_expired")
            ))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

/// Moves a directory atomically when on the same filesystem, falling back to
/// recursive copy + remove on cross-device link (`EXDEV` / `CrossesDevices`).
fn move_dir_safe(src: &Path, dst: &Path) -> Result<(), AppError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|_| io_err("create_dir_all", parent))?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(unix)]
            let is_exdev = err.raw_os_error() == Some(18); // libc::EXDEV
            #[cfg(not(unix))]
            let is_exdev = false;

            if err.kind() == std::io::ErrorKind::CrossesDevices || is_exdev {
                copy_dir_recursive(src, dst).map_err(|_| io_err("copy_dir", dst))?;
                fs::remove_dir_all(src).map_err(|_| io_err("remove_dir_all", src))?;
                Ok(())
            } else {
                Err(io_err("rename_dir", src))
            }
        }
    }
}

/// Removes a directory tree if present, tolerating `NotFound` and transient concurrent
/// unlink races across independent connections/processes.
fn remove_dir_all_if_exists(path: &Path, operation: &str) -> Result<(), AppError> {
    for attempt in 0..3 {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if matches!(
                    fs::symlink_metadata(path),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Ok(());
                }
                if attempt == 2 {
                    return Err(io_err(operation, path));
                }
            }
            Err(_) => {
                if matches!(
                    fs::symlink_metadata(path),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Ok(());
                }
                if attempt == 2 {
                    return Err(io_err(operation, path));
                }
            }
        }
    }
    Ok(())
}

fn compute_dir_size(path: &Path) -> Option<u64> {
    if !path.exists() {
        return None;
    }
    fn walk(p: &Path, total: &mut u64) -> std::io::Result<()> {
        for entry in fs::read_dir(p)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                walk(&entry.path(), total)?;
            } else {
                *total = total.saturating_add(meta.len());
            }
        }
        Ok(())
    }
    let mut total = 0u64;
    walk(path, &mut total).ok()?;
    Some(total)
}

pub struct TrashManager {
    paths: DataRootPaths,
    repo: SqliteStorageRepo,
}

impl TrashManager {
    pub fn new(paths: DataRootPaths, repo: SqliteStorageRepo) -> Self {
        Self { paths, repo }
    }

    /// Acquires an OS-level exclusive file lock on `<DATA_ROOT>/db/.trash.lock`
    /// (`flock(2)` per-OFD on Unix, `LockFileEx` on Windows) so independent
    /// `Database::open` WAL connections and separate OS processes serialize
    /// Trash FS+DB transitions.
    ///
    /// Strict lock hierarchy: `trash_fs_lock -> .trash.lock -> db.lock_conn()`.
    fn lock_trash_file(&self) -> Result<fs::File, AppError> {
        let db_dir = self.paths.db_dir();
        if matches!(
            fs::symlink_metadata(&db_dir),
            Ok(meta) if meta.file_type().is_symlink()
        ) {
            warn!(
                target: "cfm_storage::trash",
                "rejecting symlinked db directory for trash lock"
            );
            return Err(outside_data_root_err());
        }
        fs::create_dir_all(&db_dir).map_err(|_| io_err("create_dir_all", &db_dir))?;
        if self.paths.to_relative_path(&db_dir)? != "db" {
            warn!(
                target: "cfm_storage::trash",
                "rejecting db directory whose canonical path diverges from db"
            );
            return Err(outside_data_root_err());
        }
        let lock_path = self.paths.trash_lock_path();
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::trash",
                    "rejecting symlinked trash lock file"
                );
                return Err(outside_data_root_err());
            }
            Ok(meta) if !meta.is_file() => {
                warn!(
                    target: "cfm_storage::trash",
                    "rejecting non-regular trash lock entry"
                );
                return Err(io_err("lock_trash_file", &lock_path));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(io_err("lock_trash_file", &lock_path)),
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| io_err("lock_trash_file", &lock_path))?;
        let post_meta =
            fs::symlink_metadata(&lock_path).map_err(|_| io_err("lock_trash_file", &lock_path))?;
        if post_meta.file_type().is_symlink()
            || !post_meta.is_file()
            || self.paths.to_relative_path(&lock_path)? != "db/.trash.lock"
        {
            warn!(
                target: "cfm_storage::trash",
                "rejecting trash lock path that is not a regular file at db/.trash.lock"
            );
            return Err(outside_data_root_err());
        }
        file.lock()
            .map_err(|_| io_err("lock_trash_file", &lock_path))?;
        Ok(file)
    }

    /// Soft-deletes a profile atomically: serializes via `trash_fs_lock` and `.trash.lock`,
    /// marks `profiles.deleted_at` FIRST inside an `IMMEDIATE` transaction (verifying no active
    /// lease and immediately blocking concurrent launches), then moves `profiles/<uuid>` to
    /// `trash/<uuid>`, rolling back DB state on FS error.
    pub fn move_to_trash(&self, profile_id: Uuid, now_ms: i64) -> Result<(), AppError> {
        let _trash_guard = self.repo.lock_trash_fs()?;
        let _trash_file_lock = self.lock_trash_file()?;

        let prev_updated_at = self
            .repo
            .get_profile(profile_id)?
            .map(|p| p.updated_at)
            .unwrap_or(now_ms);

        self.repo.soft_delete_profile(profile_id, now_ms)?;

        let src_dir = self.paths.profile_dir(profile_id);
        let dst_dir = self.paths.trash_profile_dir(profile_id);
        if src_dir.exists() {
            let move_res = (|| -> Result<(), AppError> {
                if dst_dir.exists() {
                    fs::remove_dir_all(&dst_dir)
                        .map_err(|_| io_err("remove_stale_trash", &dst_dir))?;
                }
                move_dir_safe(&src_dir, &dst_dir)
            })();

            if let Err(err) = move_res {
                let _ = self.repo.restore_profile(profile_id, prev_updated_at);
                return Err(err);
            }
        }

        Ok(())
    }

    /// Restores a trashed profile: serializes via `trash_fs_lock` and `.trash.lock`, moves
    /// `trash/<uuid>` back to `profiles/<uuid>` (if present, refusing to remove any leased
    /// destination dir), and clears `profiles.deleted_at`. Rolls back FS move on genuine DB
    /// error, cleans up `profiles/<uuid>` if concurrently purged, and never moves an already
    /// active profile back to Trash.
    pub fn restore_from_trash(&self, profile_id: Uuid, now_ms: i64) -> Result<(), AppError> {
        let _trash_guard = self.repo.lock_trash_fs()?;
        let _trash_file_lock = self.lock_trash_file()?;

        let profile = self.repo.get_profile(profile_id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string())
        })?;
        if profile.deleted_at.is_none() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "profile_id")
                .with_param("reason", "not_in_trash"));
        }

        let src_dir = self.paths.trash_profile_dir(profile_id);
        let dst_dir = self.paths.profile_dir(profile_id);
        let moved = if src_dir.exists() {
            if dst_dir.exists() {
                if let Some(lease) = self.repo.get_lease(profile_id)? {
                    return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                        .with_param("profile_id", profile_id.to_string())
                        .with_param("pid", lease.pid.to_string()));
                }
                remove_dir_all_if_exists(&dst_dir, "remove_stale_profile")?;
            }
            move_dir_safe(&src_dir, &dst_dir)?;
            true
        } else {
            false
        };

        if let Err(err) = self.repo.restore_profile(profile_id, now_ms) {
            if moved {
                match err.code {
                    ErrorCode::ProfileNotFound => {
                        let _ = remove_dir_all_if_exists(&dst_dir, "cleanup_purged_profile");
                    }
                    ErrorCode::ValidationFailed => {
                        // Profile is already active in SQLite; never move dst_dir back to trash.
                    }
                    _ => {
                        let _ = move_dir_safe(&dst_dir, &src_dir);
                    }
                }
            }
            return Err(err);
        }

        Ok(())
    }

    /// Permanently purges a trashed profile from SQLite first (serialized via `trash_fs_lock`
    /// and `.trash.lock`, atomically verifying no active lease and `deleted_at IS NOT NULL`),
    /// then removes its directories from disk.
    pub fn purge_from_trash(&self, profile_id: Uuid) -> Result<(), AppError> {
        let _trash_guard = self.repo.lock_trash_fs()?;
        let _trash_file_lock = self.lock_trash_file()?;

        self.repo.purge_trashed_profile(profile_id)?;

        let trash_dir = self.paths.trash_profile_dir(profile_id);
        remove_dir_all_if_exists(&trash_dir, "remove_trash_dir")?;

        let stray_profile_dir = self.paths.profile_dir(profile_id);
        remove_dir_all_if_exists(&stray_profile_dir, "remove_profile_dir")?;

        Ok(())
    }

    /// Permanently purges an expired trashed profile from SQLite first (serialized via
    /// `trash_fs_lock` and `.trash.lock`, atomically verifying no active lease,
    /// `deleted_at IS NOT NULL`, and `deleted_at <= cutoff_ms`), then removes its
    /// directories from disk.
    fn purge_expired_from_trash(&self, profile_id: Uuid, cutoff_ms: i64) -> Result<(), AppError> {
        let _trash_guard = self.repo.lock_trash_fs()?;
        let _trash_file_lock = self.lock_trash_file()?;

        self.repo
            .purge_expired_trashed_profile(profile_id, cutoff_ms)?;

        let trash_dir = self.paths.trash_profile_dir(profile_id);
        remove_dir_all_if_exists(&trash_dir, "remove_trash_dir")?;

        let stray_profile_dir = self.paths.profile_dir(profile_id);
        remove_dir_all_if_exists(&stray_profile_dir, "remove_profile_dir")?;

        Ok(())
    }

    /// Purges all profiles currently in Trash, returning the count removed.
    /// Concurrently purged, restored, or restored-and-launched profiles are skipped cleanly
    /// so the rest of the batch completes, while genuinely corrupt trashed+leased rows still
    /// fail with `ProfileAlreadyRunning`.
    pub fn empty_trash(&self) -> Result<u32, AppError> {
        let trashed = self.repo.list_trashed_profiles()?;
        let mut count = 0u32;
        for profile in trashed {
            match self.purge_from_trash(profile.id) {
                Ok(()) => count += 1,
                Err(err) if is_concurrent_trash_departure(&err) => continue,
                Err(err) if err.code == ErrorCode::ProfileAlreadyRunning => {
                    if !self.repo.is_trashed_with_active_lease(profile.id, None)? {
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(count)
    }

    /// Purges all trashed profiles whose elapsed age in Trash is `>= retention_days * MS_PER_DAY`.
    /// Expiry (`deleted_at <= cutoff_ms`) is re-verified atomically inside `.trash.lock` and an
    /// `IMMEDIATE` SQLite transaction so concurrently restored + freshly re-trashed profiles are
    /// never purged, and concurrently departed (purged, restored, or restored+launched) profiles
    /// are skipped cleanly while genuinely corrupt expired trashed+leased rows still fail.
    pub fn cleanup_expired(&self, now_ms: i64, retention_days: u32) -> Result<Vec<Uuid>, AppError> {
        self.cleanup_expired_with_hook(now_ms, retention_days, |_| {})
    }

    fn cleanup_expired_with_hook<F>(
        &self,
        now_ms: i64,
        retention_days: u32,
        mut on_after_purge: F,
    ) -> Result<Vec<Uuid>, AppError>
    where
        F: FnMut(Uuid),
    {
        let retention_ms = i64::from(retention_days).saturating_mul(MS_PER_DAY);
        let Some(cutoff_ms) = now_ms.checked_sub(retention_ms) else {
            return Ok(Vec::new());
        };
        let expired = self.repo.list_expired_trash_profiles(cutoff_ms)?;
        let mut purged_ids = Vec::with_capacity(expired.len());
        for profile in expired {
            if let Some(deleted_at) = profile.deleted_at {
                if deleted_at <= cutoff_ms {
                    match self.purge_expired_from_trash(profile.id, cutoff_ms) {
                        Ok(()) => {
                            purged_ids.push(profile.id);
                            on_after_purge(profile.id);
                        }
                        Err(err) if is_concurrent_trash_departure(&err) => continue,
                        Err(err) if err.code == ErrorCode::ProfileAlreadyRunning => {
                            if !self
                                .repo
                                .is_trashed_with_active_lease(profile.id, Some(cutoff_ms))?
                            {
                                continue;
                            }
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(purged_ids)
    }

    /// Lists all trashed profiles with computed expiration timestamps, ceil days remaining,
    /// and recursive disk size when present.
    pub fn list_trash(
        &self,
        now_ms: i64,
        retention_days: u32,
    ) -> Result<Vec<TrashProfileEntry>, AppError> {
        let retention_ms = i64::from(retention_days).saturating_mul(MS_PER_DAY);
        let trashed = self.repo.list_trashed_profiles()?;
        let mut entries = Vec::with_capacity(trashed.len());
        for profile in trashed {
            let deleted_at = profile.deleted_at.unwrap_or(now_ms);
            let expires_at = deleted_at.saturating_add(retention_ms);
            let remaining_ms = expires_at.saturating_sub(now_ms).max(0);
            let days_remaining = if remaining_ms == 0 {
                0
            } else {
                u32::try_from(remaining_ms.saturating_add(MS_PER_DAY - 1) / MS_PER_DAY)
                    .unwrap_or(u32::MAX)
            };
            let size_bytes = compute_dir_size(&self.paths.trash_profile_dir(profile.id));
            entries.push(TrashProfileEntry {
                profile,
                deleted_at,
                expires_at,
                days_remaining,
                size_bytes,
            });
        }
        entries.sort_by(|a, b| {
            b.deleted_at
                .cmp(&a.deleted_at)
                .then_with(|| a.profile.id.cmp(&b.profile.id))
        });
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cfm_domain::models::{
        NetworkPolicy, PinnedHardware, Profile, ProfileAccount, ProfileFingerprint, ProfileLease,
        TargetOs, TotpAlgorithm,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::db::Database;
    use crate::SecretBlobUpdate;

    fn sample_profile_and_fp(name: &str) -> (Profile, ProfileFingerprint) {
        let id = Uuid::new_v4();
        let profile = Profile {
            id,
            name: name.into(),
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
            engine_kind: cfm_domain::models::EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled: true,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: 1_000,
            updated_at: 1_000,
            deleted_at: None,
        };
        let fp = ProfileFingerprint {
            profile_id: id,
            engine_type: "camoufox".into(),
            preset_id: "win11-rtx3060".into(),
            target_os: TargetOs::Windows,
            hardware: PinnedHardware {
                preset_id: "win11-rtx3060".into(),
                target_os: TargetOs::Windows,
                os_version: "10.0".into(),
                display_label: "Win 11".into(),
                gpu_summary: "RTX 3060".into(),
                memory_gb: 16,
                properties: serde_json::Map::new(),
            },
            network_policy: NetworkPolicy::default(),
            custom_overrides: serde_json::json!({}),
            pinned_at: 1_000,
            revision: 1,
            updated_at: 1_000,
        };
        (profile, fp)
    }

    #[test]
    fn move_restore_running_guard_and_unlaunched_profile_handling() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = SqliteStorageRepo::new(db, paths.clone());
        let trash = TrashManager::new(paths.clone(), repo.clone());

        // Launched profile with files on disk
        let (p1, fp1) = sample_profile_and_fp("Launched Profile");
        repo.upsert_profile(&p1, &fp1).unwrap();
        fs::create_dir_all(paths.profile_browser_data_dir(p1.id)).unwrap();
        fs::write(
            paths.profile_browser_data_dir(p1.id).join("cookies.sqlite"),
            b"cookie-data-1234",
        )
        .unwrap();

        // Active lease blocks moving to trash
        assert!(repo
            .try_acquire_lease(&ProfileLease {
                profile_id: p1.id,
                pid: 4242,
                process_start_time: 999,
                bridge_port: Some(12345),
                cdp_port: None,
                acquired_at: 1_000,
                heartbeat_at: 1_000,
                clear_on_exit: Default::default(),
            })
            .unwrap());
        let err = trash.move_to_trash(p1.id, 2_000).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params.get("pid").map(String::as_str), Some("4242"));

        // Release lease -> move to trash succeeds
        repo.release_lease(p1.id).unwrap();
        trash.move_to_trash(p1.id, 2_000).unwrap();
        assert!(!paths.profile_dir(p1.id).exists());
        assert!(paths
            .trash_profile_dir(p1.id)
            .join("browser_data")
            .join("cookies.sqlite")
            .exists());
        assert_eq!(
            repo.get_profile(p1.id).unwrap().unwrap().deleted_at,
            Some(2_000)
        );

        // Unlaunched profile (no directory on disk) moves cleanly
        let (p2, fp2) = sample_profile_and_fp("Unlaunched Profile");
        repo.upsert_profile(&p2, &fp2).unwrap();
        trash.move_to_trash(p2.id, 3_000).unwrap();

        // List trash verifies countdown and disk size
        let entries = trash
            .list_trash(3_000, DEFAULT_TRASH_RETENTION_DAYS)
            .unwrap();
        assert_eq!(entries.len(), 2);
        let e1 = entries.iter().find(|e| e.profile.id == p1.id).unwrap();
        assert_eq!(e1.days_remaining, 30);
        assert_eq!(e1.size_bytes, Some(16));
        let e2 = entries.iter().find(|e| e.profile.id == p2.id).unwrap();
        assert_eq!(e2.size_bytes, None);

        // Restore p1 moves directory back and clears deleted_at
        trash.restore_from_trash(p1.id, 4_000).unwrap();
        assert!(paths
            .profile_browser_data_dir(p1.id)
            .join("cookies.sqlite")
            .exists());
        assert!(!paths.trash_profile_dir(p1.id).exists());
        assert_eq!(repo.get_profile(p1.id).unwrap().unwrap().deleted_at, None);

        // Active profile cannot be purged directly without being in Trash
        assert_eq!(
            trash.purge_from_trash(p1.id).unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }

    #[test]
    fn thirty_day_expiry_and_empty_trash_cascade_dependents() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = SqliteStorageRepo::new(db, paths.clone());
        let trash = TrashManager::new(paths.clone(), repo.clone());

        let (p_exp, fp_exp) = sample_profile_and_fp("Expired");
        let (p_keep, fp_keep) = sample_profile_and_fp("Borderline Keep");
        repo.upsert_profile(&p_exp, &fp_exp).unwrap();
        repo.upsert_profile(&p_keep, &fp_keep).unwrap();

        // Add child account to expired profile to verify ON DELETE CASCADE
        let acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p_exp.id,
            service_label: "Google".into(),
            username_or_email: "exp@gmail.com".into(),
            site_origin: None,
            has_password: false,
            has_secret_notes: false,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 1_000,
            updated_at: 1_000,
        };
        repo.upsert_profile_account(&acct, SecretBlobUpdate::Keep, SecretBlobUpdate::Keep)
            .unwrap();

        fs::create_dir_all(paths.profile_browser_data_dir(p_exp.id)).unwrap();
        fs::write(paths.profile_browser_data_dir(p_exp.id).join("f"), b"abc").unwrap();

        let deleted_at = 1_000_000i64;
        trash.move_to_trash(p_exp.id, deleted_at).unwrap();
        trash.move_to_trash(p_keep.id, deleted_at + 1).unwrap();

        let thirty_days = i64::from(DEFAULT_TRASH_RETENTION_DAYS) * MS_PER_DAY;
        // At exact 30d boundary for p_exp, p_keep is at 30d - 1ms
        let purged = trash
            .cleanup_expired(deleted_at + thirty_days, DEFAULT_TRASH_RETENTION_DAYS)
            .unwrap();
        assert_eq!(purged, vec![p_exp.id]);
        assert!(!paths.trash_profile_dir(p_exp.id).exists());
        assert!(repo.get_profile(p_exp.id).unwrap().is_none());
        assert!(repo.get_profile_fingerprint(p_exp.id).unwrap().is_none());
        assert!(repo.list_profile_accounts(p_exp.id).unwrap().is_empty());

        // Borderline profile preserved until empty_trash
        assert!(repo.get_profile(p_keep.id).unwrap().is_some());
        assert_eq!(trash.empty_trash().unwrap(), 1);
        assert!(repo.get_profile(p_keep.id).unwrap().is_none());
    }

    #[test]
    fn list_trash_handles_extreme_i64_timestamps_without_overflow() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = SqliteStorageRepo::new(db, paths.clone());
        let trash = TrashManager::new(paths, repo.clone());

        let (p1, fp1) = sample_profile_and_fp("Extreme Timestamp");
        repo.upsert_profile(&p1, &fp1).unwrap();
        trash.move_to_trash(p1.id, 1_700_000_000_000).unwrap();

        let entries_min = trash
            .list_trash(i64::MIN, DEFAULT_TRASH_RETENTION_DAYS)
            .unwrap();
        assert_eq!(entries_min.len(), 1);
        assert_eq!(entries_min[0].days_remaining, u32::MAX);

        let entries_max = trash
            .list_trash(i64::MAX, DEFAULT_TRASH_RETENTION_DAYS)
            .unwrap();
        assert_eq!(entries_max.len(), 1);
        assert_eq!(entries_max[0].days_remaining, 0);
    }

    #[test]
    fn concurrent_move_to_trash_vs_acquire_lease_has_zero_split_brain() {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = SqliteStorageRepo::new(db, paths.clone());

        for round in 0..30 {
            let (p, fp) = sample_profile_and_fp(&format!("Race Profile {round}"));
            repo.upsert_profile(&p, &fp).unwrap();
            fs::create_dir_all(paths.profile_browser_data_dir(p.id)).unwrap();
            fs::write(
                paths.profile_browser_data_dir(p.id).join("marker.txt"),
                b"ok",
            )
            .unwrap();

            let barrier = Arc::new(Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let paths1 = paths.clone();
            let repo1 = repo.clone();
            let repo2 = repo.clone();
            let pid = p.id;

            let t_trash = std::thread::spawn(move || {
                let trash = TrashManager::new(paths1, repo1);
                b1.wait();
                trash.move_to_trash(pid, 50_000 + round)
            });

            let t_lease = std::thread::spawn(move || {
                b2.wait();
                repo2.try_acquire_lease(&ProfileLease {
                    profile_id: pid,
                    pid: 8000 + round as u32,
                    process_start_time: 12345,
                    bridge_port: Some(16000),
                    cdp_port: None,
                    acquired_at: 50_000 + round,
                    heartbeat_at: 50_000 + round,
                    clear_on_exit: Default::default(),
                })
            });

            let trash_res = t_trash.join().unwrap();
            let lease_res = t_lease.join().unwrap();

            let final_profile = repo.get_profile(pid).unwrap().unwrap();
            let final_lease = repo.get_lease(pid).unwrap();

            // Strict invariant: NEVER simultaneously trashed AND leased
            assert!(
                !(final_profile.deleted_at.is_some() && final_lease.is_some()),
                "split-brain detected on round {round}: trash_res={trash_res:?}, lease_res={lease_res:?}"
            );

            match (&trash_res, &lease_res) {
                (Ok(()), Err(err)) => {
                    assert_eq!(err.code, ErrorCode::ProfileInTrash);
                    assert!(final_profile.deleted_at.is_some());
                    assert!(final_lease.is_none());
                    assert!(paths.trash_profile_dir(pid).exists());
                    assert!(!paths.profile_dir(pid).exists());
                }
                (Err(err), Ok(true)) => {
                    assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
                    assert!(final_profile.deleted_at.is_none());
                    assert!(final_lease.is_some());
                    assert!(paths.profile_dir(pid).exists());
                    assert!(!paths.trash_profile_dir(pid).exists());
                }
                other => panic!("unexpected concurrent outcome on round {round}: {other:?}"),
            }
        }
    }

    fn run_restore_vs_purge_rounds(independent_conns: bool) {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = if independent_conns {
            Arc::new(Database::open(&paths.db_path()).unwrap())
        } else {
            Arc::clone(&db1)
        };
        let repo1 = SqliteStorageRepo::new(db1, paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let setup_trash = TrashManager::new(paths.clone(), repo1.clone());

        for round in 0..50 {
            let (p, fp) = sample_profile_and_fp(&format!("RestoreVsPurge {round}"));
            repo1.upsert_profile(&p, &fp).unwrap();
            let bdata = paths.profile_browser_data_dir(p.id);
            fs::create_dir_all(&bdata).unwrap();
            for i in 0..10 {
                fs::write(bdata.join(format!("file_{i}.dat")), b"profile-browser-data").unwrap();
            }
            setup_trash.move_to_trash(p.id, 10_000 + round).unwrap();

            let barrier = Arc::new(Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();
            let pid = p.id;

            let t_restore = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1);
                b1.wait();
                trash.restore_from_trash(pid, 20_000 + round)
            });

            let t_purge = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2);
                b2.wait();
                trash.purge_from_trash(pid)
            });

            let restore_res = t_restore.join().unwrap();
            let purge_res = t_purge.join().unwrap();

            let final_prof = repo1.get_profile(pid).unwrap();
            let prof_dir = paths.profile_dir(pid);
            let trash_dir = paths.trash_profile_dir(pid);

            // Strict invariant: NEVER both Ok(())
            assert!(
                !(restore_res.is_ok() && purge_res.is_ok()),
                "independent={independent_conns} round {round}: BOTH restore and purge returned Ok(())!"
            );

            match (&restore_res, &purge_res) {
                (Ok(()), Err(err)) => {
                    assert!(
                        matches!(
                            err.code,
                            ErrorCode::ValidationFailed | ErrorCode::ProfileAlreadyRunning
                        ),
                        "unexpected purge error when restore won: {err:?}"
                    );
                    let prof = final_prof.expect("restored profile must still exist in DB");
                    assert!(prof.deleted_at.is_none());
                    assert!(prof_dir.exists(), "restored profile dir must exist");
                    assert!(
                        paths
                            .profile_browser_data_dir(pid)
                            .join("file_9.dat")
                            .exists(),
                        "restored profile data files must remain intact"
                    );
                    assert!(!trash_dir.exists(), "trash dir must be gone after restore");
                }
                (Err(err), Ok(())) => {
                    assert!(
                        matches!(err.code, ErrorCode::ProfileNotFound | ErrorCode::IoError),
                        "unexpected restore error when purge won: {err:?}"
                    );
                    assert!(final_prof.is_none(), "purged profile must be gone from DB");
                    assert!(
                        !prof_dir.exists(),
                        "purged profile must leave no orphan dir in profiles/"
                    );
                    assert!(
                        !trash_dir.exists(),
                        "purged profile must leave no orphan dir in trash/"
                    );
                }
                other => panic!(
                    "independent={independent_conns} round {round}: unexpected outcome {other:?}"
                ),
            }
        }
    }

    #[test]
    fn concurrent_restore_vs_purge_is_mutually_exclusive_shared_and_independent_conns() {
        run_restore_vs_purge_rounds(false);
        run_restore_vs_purge_rounds(true);
    }

    fn run_restore_launch_vs_purge_rounds(independent_conns: bool) {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = if independent_conns {
            Arc::new(Database::open(&paths.db_path()).unwrap())
        } else {
            Arc::clone(&db1)
        };
        let repo1 = SqliteStorageRepo::new(db1, paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let setup_trash = TrashManager::new(paths.clone(), repo1.clone());

        for round in 0..80 {
            let (p, fp) = sample_profile_and_fp(&format!("RestoreLaunchVsPurge {round}"));
            repo1.upsert_profile(&p, &fp).unwrap();
            let bdata = paths.profile_browser_data_dir(p.id);
            fs::create_dir_all(&bdata).unwrap();
            for i in 0..20 {
                fs::write(bdata.join(format!("chunk_{i}.bin")), [0xABu8; 512]).unwrap();
            }
            setup_trash.move_to_trash(p.id, 30_000 + round).unwrap();

            let barrier = Arc::new(Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();
            let pid = p.id;

            let t_restore_launch = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1.clone());
                b1.wait();
                let res = trash.restore_from_trash(pid, 40_000 + round);
                let lease_res = if res.is_ok() {
                    Some(r1.try_acquire_lease(&ProfileLease {
                        profile_id: pid,
                        pid: 7000 + round as u32,
                        process_start_time: 999_000,
                        bridge_port: Some(18000),
                        cdp_port: None,
                        acquired_at: 40_000 + round,
                        heartbeat_at: 40_000 + round,
                        clear_on_exit: Default::default(),
                    }))
                } else {
                    None
                };
                (res, lease_res)
            });

            let t_purge = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2);
                b2.wait();
                trash.purge_from_trash(pid)
            });

            let (restore_res, lease_res) = t_restore_launch.join().unwrap();
            let purge_res = t_purge.join().unwrap();

            let final_prof = repo1.get_profile(pid).unwrap();
            let final_lease = repo1.get_lease(pid).unwrap();
            let prof_dir = paths.profile_dir(pid);
            let trash_dir = paths.trash_profile_dir(pid);

            assert!(
                !(restore_res.is_ok() && purge_res.is_ok()),
                "independent={independent_conns} round {round}: silent purge of restored profile!"
            );

            if final_lease.is_some() {
                assert!(
                    prof_dir.exists(),
                    "independent={independent_conns} round {round}: LIVE RUNNING PROFILE DIR WIPED!"
                );
                for i in 0..20 {
                    assert!(
                        paths
                            .profile_browser_data_dir(pid)
                            .join(format!("chunk_{i}.bin"))
                            .exists(),
                        "independent={independent_conns} round {round}: missing live file chunk_{i}.bin"
                    );
                }
            }

            match (&restore_res, &purge_res) {
                (Ok(()), Err(err)) => {
                    assert!(
                        matches!(
                            err.code,
                            ErrorCode::ProfileAlreadyRunning | ErrorCode::ValidationFailed
                        ),
                        "unexpected purge error when restore+launch won: {err:?}"
                    );
                    assert!(lease_res.unwrap().unwrap());
                    let prof = final_prof.expect("restored running profile must remain in DB");
                    assert!(prof.deleted_at.is_none());
                    assert!(final_lease.is_some());
                    assert!(prof_dir.exists());
                    assert!(!trash_dir.exists());
                }
                (Err(err), Ok(())) => {
                    assert!(
                        matches!(err.code, ErrorCode::ProfileNotFound | ErrorCode::IoError),
                        "unexpected restore error when purge won: {err:?}"
                    );
                    assert!(lease_res.is_none());
                    assert!(final_prof.is_none());
                    assert!(final_lease.is_none());
                    assert!(!prof_dir.exists());
                    assert!(!trash_dir.exists());
                }
                other => panic!(
                    "independent={independent_conns} round {round}: unexpected outcome {other:?}"
                ),
            }
        }
    }

    #[test]
    fn concurrent_restore_launch_vs_purge_never_wipes_running_profile_dir() {
        run_restore_launch_vs_purge_rounds(false);
        run_restore_launch_vs_purge_rounds(true);
    }

    #[test]
    fn cross_connection_double_restore_and_lease_never_destroys_profile_dir() {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo1 = SqliteStorageRepo::new(db1, paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let setup_trash = TrashManager::new(paths.clone(), repo1.clone());

        for round in 0..120i64 {
            let (p, fp) = sample_profile_and_fp(&format!("DoubleRestore {round}"));
            repo1.upsert_profile(&p, &fp).unwrap();
            let bdata = paths.profile_browser_data_dir(p.id);
            fs::create_dir_all(&bdata).unwrap();
            for i in 0..15 {
                fs::write(
                    bdata.join(format!("file_{i}.dat")),
                    format!("payload-{round}-{i}").as_bytes(),
                )
                .unwrap();
            }
            setup_trash.move_to_trash(p.id, 10_000 + round).unwrap();

            let barrier = Arc::new(Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();
            let pid = p.id;

            let t1 = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1);
                b1.wait();
                trash.restore_from_trash(pid, 20_000 + round)
            });

            let t2 = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2.clone());
                b2.wait();
                let res = trash.restore_from_trash(pid, 20_001 + round);
                let lease_res = if res.is_ok() {
                    Some(r2.try_acquire_lease(&ProfileLease {
                        profile_id: pid,
                        pid: 8500 + round as u32,
                        process_start_time: 777_000,
                        bridge_port: Some(18500),
                        cdp_port: None,
                        acquired_at: 20_001 + round,
                        heartbeat_at: 20_001 + round,
                        clear_on_exit: Default::default(),
                    }))
                } else {
                    None
                };
                (res, lease_res)
            });

            let res1 = t1.join().unwrap();
            let (res2, lease2) = t2.join().unwrap();

            let final_prof = repo1
                .get_profile(pid)
                .unwrap()
                .expect("restored profile must exist in DB");
            let final_lease = repo1.get_lease(pid).unwrap();
            let prof_dir = paths.profile_dir(pid);
            let trash_dir = paths.trash_profile_dir(pid);

            assert!(
                final_prof.deleted_at.is_none(),
                "round {round}: restored profile must be active"
            );
            assert!(
                prof_dir.exists(),
                "round {round}: restored/leased profile directory destroyed!"
            );
            assert!(
                !trash_dir.exists(),
                "round {round}: trash dir must not exist after restore"
            );

            match (&res1, &res2) {
                (Ok(()), Err(err)) => {
                    assert_eq!(err.code, ErrorCode::ValidationFailed);
                    assert_eq!(
                        err.params.get("reason").map(String::as_str),
                        Some("not_in_trash")
                    );
                    assert!(lease2.is_none());
                    assert!(final_lease.is_none());
                }
                (Err(err), Ok(())) => {
                    assert_eq!(err.code, ErrorCode::ValidationFailed);
                    assert_eq!(
                        err.params.get("reason").map(String::as_str),
                        Some("not_in_trash")
                    );
                    assert!(lease2.unwrap().unwrap());
                    assert!(final_lease.is_some());
                }
                other => panic!(
                    "round {round}: expected strictly 1 winner and 1 ValidationFailed(not_in_trash), got {other:?}"
                ),
            }

            for i in 0..15 {
                let content = fs::read(
                    paths
                        .profile_browser_data_dir(pid)
                        .join(format!("file_{i}.dat")),
                )
                .unwrap_or_else(|e| {
                    panic!("round {round}: missing restored data file file_{i}.dat: {e}")
                });
                assert_eq!(content, format!("payload-{round}-{i}").as_bytes());
            }
        }
    }

    #[test]
    fn cross_connection_move_to_trash_vs_restore_and_lease_never_steals_live_dir() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo1 = SqliteStorageRepo::new(db1, paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());

        for round in 0..100i64 {
            let (p, fp) = sample_profile_and_fp(&format!("MoveVsRestore {round}"));
            repo1.upsert_profile(&p, &fp).unwrap();
            let bdata = paths.profile_browser_data_dir(p.id);
            fs::create_dir_all(&bdata).unwrap();
            for i in 0..15 {
                fs::write(
                    bdata.join(format!("live_{i}.dat")),
                    format!("live-{round}-{i}").as_bytes(),
                )
                .unwrap();
            }

            let barrier = Arc::new(Barrier::new(2));
            let move_done = Arc::new(AtomicBool::new(false));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let md1 = Arc::clone(&move_done);
            let md2 = Arc::clone(&move_done);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();
            let pid = p.id;

            let t_move = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1);
                b1.wait();
                let res = trash.move_to_trash(pid, 60_000 + round);
                md1.store(true, Ordering::Release);
                res
            });

            let t_restore = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2.clone());
                let acquire = |repo: &SqliteStorageRepo| {
                    repo.try_acquire_lease(&ProfileLease {
                        profile_id: pid,
                        pid: 9200 + round as u32,
                        process_start_time: 888_000,
                        bridge_port: Some(19200),
                        cdp_port: None,
                        acquired_at: 70_000 + round,
                        heartbeat_at: 70_000 + round,
                        clear_on_exit: Default::default(),
                    })
                };
                b2.wait();
                loop {
                    match trash.restore_from_trash(pid, 70_000 + round) {
                        Ok(()) => break (Ok(()), Some(acquire(&r2))),
                        Err(err) => {
                            assert_eq!(err.code, ErrorCode::ValidationFailed);
                            assert_eq!(
                                err.params.get("reason").map(String::as_str),
                                Some("not_in_trash")
                            );
                            if md2.load(Ordering::Acquire) {
                                match trash.restore_from_trash(pid, 70_000 + round) {
                                    Ok(()) => break (Ok(()), Some(acquire(&r2))),
                                    Err(final_err) => break (Err(final_err), None),
                                }
                            }
                            std::thread::yield_now();
                        }
                    }
                }
            });

            let move_res = t_move.join().unwrap();
            let (restore_res, lease_res) = t_restore.join().unwrap();

            assert!(
                move_res.is_ok(),
                "round {round}: move_to_trash failed unexpectedly: {move_res:?}"
            );
            assert!(
                restore_res.is_ok(),
                "round {round}: restore_from_trash failed unexpectedly: {restore_res:?}"
            );
            assert!(
                lease_res.unwrap().unwrap(),
                "round {round}: try_acquire_lease must succeed after restore"
            );

            let final_prof = repo1
                .get_profile(pid)
                .unwrap()
                .expect("profile must still exist in DB");
            let final_lease = repo1.get_lease(pid).unwrap();
            assert!(
                final_prof.deleted_at.is_none(),
                "round {round}: profile must be active"
            );
            assert!(
                final_lease.is_some(),
                "round {round}: live lease must remain active"
            );
            assert!(
                paths.profile_dir(pid).exists(),
                "round {round}: live-leased profile directory was stolen!"
            );
            assert!(
                !paths.trash_profile_dir(pid).exists(),
                "round {round}: trash directory must not exist for live-leased profile!"
            );

            for i in 0..15 {
                let content = fs::read(
                    paths
                        .profile_browser_data_dir(pid)
                        .join(format!("live_{i}.dat")),
                )
                .unwrap_or_else(|e| panic!("round {round}: missing live file live_{i}.dat: {e}"));
                assert_eq!(content, format!("live-{round}-{i}").as_bytes());
            }
        }
    }

    #[test]
    fn restore_defense_in_depth_refuses_to_delete_leased_dir_and_batch_ops_skip_concurrent_departures(
    ) {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo1 = SqliteStorageRepo::new(Arc::clone(&db1), paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let trash1 = TrashManager::new(paths.clone(), repo1.clone());

        // Part 1: Defense-in-depth — even if DB state is corrupt (trashed + active lease)
        // and both trash/<uuid> and profiles/<uuid> exist, restore_from_trash NEVER deletes
        // the leased profiles/<uuid> directory.
        let (p_corrupt, fp_corrupt) = sample_profile_and_fp("Corrupt Leased Trashed");
        repo1.upsert_profile(&p_corrupt, &fp_corrupt).unwrap();
        fs::create_dir_all(paths.profile_browser_data_dir(p_corrupt.id)).unwrap();
        fs::write(
            paths
                .profile_browser_data_dir(p_corrupt.id)
                .join("live.dat"),
            b"do-not-delete",
        )
        .unwrap();
        fs::create_dir_all(paths.trash_profile_dir(p_corrupt.id)).unwrap();
        fs::write(
            paths.trash_profile_dir(p_corrupt.id).join("old.dat"),
            b"stale-trash",
        )
        .unwrap();
        {
            let conn = db1.lock_conn().unwrap();
            conn.execute(
                "UPDATE profiles SET deleted_at = 5000 WHERE id = ?1",
                [p_corrupt.id.to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO profile_leases (profile_id, pid, process_start_time, bridge_port, acquired_at, heartbeat_at) \
                 VALUES (?1, 7777, 100, 15000, 5000, 5000)",
                [p_corrupt.id.to_string()],
            )
            .unwrap();
        }
        let err = trash1.restore_from_trash(p_corrupt.id, 6000).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params.get("pid").map(String::as_str), Some("7777"));
        assert_eq!(
            fs::read(
                paths
                    .profile_browser_data_dir(p_corrupt.id)
                    .join("live.dat")
            )
            .unwrap(),
            b"do-not-delete"
        );
        // Clean up corrupt profile so it does not interfere with batch test below
        repo1.release_lease(p_corrupt.id).unwrap();
        trash1.purge_from_trash(p_corrupt.id).unwrap();

        // Part 2: Concurrent batch resilience for empty_trash & cleanup_expired when another
        // connection restores and purges profiles concurrently during the batch sweep.
        for use_cleanup_expired in [false, true] {
            let mut ids = Vec::new();
            for i in 0..8 {
                let (p, fp) = sample_profile_and_fp(&format!("Batch_{use_cleanup_expired}_{i}"));
                repo1.upsert_profile(&p, &fp).unwrap();
                fs::create_dir_all(paths.profile_browser_data_dir(p.id)).unwrap();
                fs::write(
                    paths.profile_browser_data_dir(p.id).join("keep.txt"),
                    format!("v{i}").as_bytes(),
                )
                .unwrap();
                trash1.move_to_trash(p.id, 1_000 + i).unwrap();
                ids.push(p.id);
            }

            let restore_id = ids[2];
            let purge_id = ids[4];

            let barrier = Arc::new(Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();

            let t_batch = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1);
                b1.wait();
                if use_cleanup_expired {
                    trash
                        .cleanup_expired(
                            1_000 + i64::from(DEFAULT_TRASH_RETENTION_DAYS) * MS_PER_DAY + 100,
                            DEFAULT_TRASH_RETENTION_DAYS,
                        )
                        .map(|v| v.len() as u32)
                } else {
                    trash.empty_trash()
                }
            });

            let t_interleave = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2);
                b2.wait();
                let r_res = trash.restore_from_trash(restore_id, 999_999);
                let p_res = trash.purge_from_trash(purge_id);
                (r_res, p_res)
            });

            let batch_res = t_batch.join().unwrap();
            let (r_res, _p_res) = t_interleave.join().unwrap();

            assert!(
                batch_res.is_ok(),
                "batch op (expired={use_cleanup_expired}) must not abort on concurrent restore/purge: {batch_res:?}"
            );

            // Zero profiles left in Trash
            assert!(
                repo1.list_trashed_profiles().unwrap().is_empty(),
                "all non-restored trashed profiles must have been purged"
            );

            // If restore won, restored profile must remain active with files intact
            if r_res.is_ok() {
                let prof = repo1.get_profile(restore_id).unwrap().unwrap();
                assert!(prof.deleted_at.is_none());
                assert!(paths
                    .profile_browser_data_dir(restore_id)
                    .join("keep.txt")
                    .exists());
            }
        }
    }

    fn run_cleanup_expired_aba_retrash_rounds(independent_conns: bool) {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = if independent_conns {
            Arc::new(Database::open(&paths.db_path()).unwrap())
        } else {
            Arc::clone(&db1)
        };
        let repo1 = SqliteStorageRepo::new(db1, paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let setup_trash = TrashManager::new(paths.clone(), repo1.clone());

        let now_ms = 1_000 + i64::from(DEFAULT_TRASH_RETENTION_DAYS) * MS_PER_DAY + 1_000_000;
        let mut aba_completed_rounds = 0u32;

        for round in 0..5i64 {
            let mut ids = Vec::with_capacity(6);
            for i in 0..6i64 {
                let (p, fp) =
                    sample_profile_and_fp(&format!("AbaRetrash_{independent_conns}_{round}_{i}"));
                repo1.upsert_profile(&p, &fp).unwrap();
                let bdata = paths.profile_browser_data_dir(p.id);
                fs::create_dir_all(&bdata).unwrap();
                for f in 0..10 {
                    fs::write(
                        bdata.join(format!("item_{f}.dat")),
                        format!("payload-{round}-{i}-{f}").as_bytes(),
                    )
                    .unwrap();
                }
                setup_trash
                    .move_to_trash(p.id, 1_000 + round * 100 + i)
                    .unwrap();
                ids.push(p.id);
            }

            let first_id = ids[0];
            let target_id = ids[5];

            // Deterministic mid-snapshot rendezvous (avoids unfair Win32 SRWLOCK starvation
            // while executing real multi-thread SQLite WAL + .trash.lock ABA transitions):
            // 1. t_cleanup snapshots all 6 expired IDs and purges ids[0], releasing all locks.
            // 2. start_aba releases t_aba to restore + freshly re-trash target_id (deleted_at = now_ms).
            // 3. aba_done releases t_cleanup to finish iterating ids[1..=5], including stale target_id.
            let start_aba = Arc::new(Barrier::new(2));
            let aba_done = Arc::new(Barrier::new(2));
            let s1 = Arc::clone(&start_aba);
            let s2 = Arc::clone(&start_aba);
            let d1 = Arc::clone(&aba_done);
            let d2 = Arc::clone(&aba_done);
            let p1 = paths.clone();
            let p2 = paths.clone();
            let r1 = repo1.clone();
            let r2 = repo2.clone();

            let t_cleanup = std::thread::spawn(move || {
                let trash = TrashManager::new(p1, r1);
                trash.cleanup_expired_with_hook(now_ms, DEFAULT_TRASH_RETENTION_DAYS, |purged_id| {
                    if purged_id == first_id {
                        s1.wait();
                        d1.wait();
                    }
                })
            });

            let t_aba = std::thread::spawn(move || {
                let trash = TrashManager::new(p2, r2);
                s2.wait();
                let restore_res = trash.restore_from_trash(target_id, now_ms - 1);
                let retrash_res = if restore_res.is_ok() {
                    Some(trash.move_to_trash(target_id, now_ms))
                } else {
                    None
                };
                d2.wait();
                (restore_res, retrash_res)
            });

            let purged_ids = t_cleanup.join().unwrap().unwrap();
            let (restore_res, retrash_res) = t_aba.join().unwrap();

            // All other 5 expired profiles must be purged
            for &other_id in &ids[..5] {
                assert!(
                    repo1.get_profile(other_id).unwrap().is_none(),
                    "independent={independent_conns} round {round}: expired profile {other_id} was not purged"
                );
            }

            restore_res.expect("mid-snapshot restore must succeed");
            retrash_res
                .expect("re-trash must run after restore")
                .expect("fresh move_to_trash must succeed");
            aba_completed_rounds += 1;

            // Strictly NEVER purge a freshly re-trashed (0-day-old) profile!
            assert!(
                !purged_ids.contains(&target_id),
                "independent={independent_conns} round {round}: freshly re-trashed profile reported as purged!"
            );
            let after = repo1
                .get_profile(target_id)
                .unwrap()
                .expect("freshly re-trashed 0-day-old profile was permanently wiped from SQLite!");
            assert_eq!(after.deleted_at, Some(now_ms));
            for f in 0..10 {
                let data = fs::read(
                    paths
                        .trash_profile_dir(target_id)
                        .join("browser_data")
                        .join(format!("item_{f}.dat")),
                )
                .unwrap_or_else(|e| {
                    panic!("independent={independent_conns} round {round}: missing re-trashed file item_{f}.dat: {e}")
                });
                assert_eq!(data, format!("payload-{round}-5-{f}").as_bytes());
            }

            // Clean up target before next round
            setup_trash.purge_from_trash(target_id).unwrap();
        }

        assert_eq!(
            aba_completed_rounds, 5,
            "independent={independent_conns}: every round must exercise the ABA restore+re-trash window"
        );
    }

    #[test]
    fn cleanup_expired_never_purges_concurrently_retrashed_profile() {
        run_cleanup_expired_aba_retrash_rounds(false);
        run_cleanup_expired_aba_retrash_rounds(true);
    }

    #[test]
    fn empty_trash_and_cleanup_expired_skip_restored_and_launched_profiles() {
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db1 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let db2 = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo1 = SqliteStorageRepo::new(Arc::clone(&db1), paths.clone());
        let repo2 = SqliteStorageRepo::new(db2, paths.clone());
        let trash1 = TrashManager::new(paths.clone(), repo1.clone());

        let now_ms = 1_000 + i64::from(DEFAULT_TRASH_RETENTION_DAYS) * MS_PER_DAY + 500_000;

        // Part 1: Concurrent restore_from_trash + try_acquire_lease during BOTH empty_trash
        // and cleanup_expired must NEVER abort the batch or abandon remaining trashed profiles.
        for use_cleanup_expired in [false, true] {
            let mut restore_launch_wins = 0u32;

            for round in 0..15i64 {
                let mut ids = Vec::with_capacity(10);
                for i in 0..10i64 {
                    let (p, fp) = sample_profile_and_fp(&format!(
                        "BatchLaunch_{use_cleanup_expired}_{round}_{i}"
                    ));
                    repo1.upsert_profile(&p, &fp).unwrap();
                    let bdata = paths.profile_browser_data_dir(p.id);
                    fs::create_dir_all(&bdata).unwrap();
                    for f in 0..20 {
                        fs::write(
                            bdata.join(format!("f_{f}.dat")),
                            format!("data-{round}-{i}-{f}").as_bytes(),
                        )
                        .unwrap();
                    }
                    trash1.move_to_trash(p.id, 1_000 + round * 50 + i).unwrap();
                    ids.push(p.id);
                }

                let target_id = ids[5];

                let barrier = Arc::new(Barrier::new(2));
                let b1 = Arc::clone(&barrier);
                let b2 = Arc::clone(&barrier);
                let p1 = paths.clone();
                let p2 = paths.clone();
                let r1 = repo1.clone();
                let r2 = repo2.clone();

                let t_batch = std::thread::spawn(move || {
                    let trash = TrashManager::new(p1, r1);
                    b1.wait();
                    if use_cleanup_expired {
                        trash
                            .cleanup_expired(now_ms, DEFAULT_TRASH_RETENTION_DAYS)
                            .map(|v| v.len() as u32)
                    } else {
                        trash.empty_trash()
                    }
                });

                let t_restore_launch = std::thread::spawn(move || {
                    let trash = TrashManager::new(p2, r2.clone());
                    b2.wait();
                    let res = trash.restore_from_trash(target_id, now_ms - 10);
                    let lease_res = if res.is_ok() {
                        Some(r2.try_acquire_lease(&ProfileLease {
                            profile_id: target_id,
                            pid: 9400 + round as u32,
                            process_start_time: 555_000,
                            bridge_port: Some(19400),
                            cdp_port: None,
                            acquired_at: now_ms - 10,
                            heartbeat_at: now_ms - 10,
                            clear_on_exit: Default::default(),
                        }))
                    } else {
                        None
                    };
                    (res, lease_res)
                });

                let batch_res = t_batch.join().unwrap();
                let (restore_res, lease_res) = t_restore_launch.join().unwrap();

                assert!(
                    batch_res.is_ok(),
                    "expired={use_cleanup_expired} round {round}: batch aborted on restored+launched profile: {batch_res:?}"
                );

                // ZERO remaining trashed profiles abandoned!
                assert!(
                    repo1.list_trashed_profiles().unwrap().is_empty(),
                    "expired={use_cleanup_expired} round {round}: valid trashed profiles abandoned!"
                );

                if restore_res.is_ok() {
                    restore_launch_wins += 1;
                    assert!(lease_res.unwrap().unwrap());
                    let prof = repo1
                        .get_profile(target_id)
                        .unwrap()
                        .expect("restored+launched profile must stay in DB");
                    assert!(prof.deleted_at.is_none());
                    assert!(repo1.get_lease(target_id).unwrap().is_some());
                    for f in 0..20 {
                        let data = fs::read(
                            paths
                                .profile_browser_data_dir(target_id)
                                .join(format!("f_{f}.dat")),
                        )
                        .unwrap_or_else(|e| {
                            panic!("expired={use_cleanup_expired} round {round}: missing live file f_{f}.dat: {e}")
                        });
                        assert_eq!(data, format!("data-{round}-5-{f}").as_bytes());
                    }
                    // Release lease & delete target before next round
                    repo1.release_lease(target_id).unwrap();
                    trash1.move_to_trash(target_id, now_ms).unwrap();
                    trash1.purge_from_trash(target_id).unwrap();
                }
            }

            assert!(
                restore_launch_wins > 0,
                "expired={use_cleanup_expired}: restore+launch never won across 15 rounds"
            );
        }

        // Part 2: Genuinely corrupt trashed+leased profile MUST STILL fail with
        // ProfileAlreadyRunning in BOTH empty_trash and cleanup_expired!
        let (p_corrupt, fp_corrupt) = sample_profile_and_fp("Corrupt Batch Leased");
        repo1.upsert_profile(&p_corrupt, &fp_corrupt).unwrap();
        fs::create_dir_all(paths.profile_browser_data_dir(p_corrupt.id)).unwrap();
        fs::write(
            paths
                .profile_browser_data_dir(p_corrupt.id)
                .join("live.dat"),
            b"preserve-corrupt-live",
        )
        .unwrap();
        {
            let conn = db1.lock_conn().unwrap();
            conn.execute(
                "UPDATE profiles SET deleted_at = 1000 WHERE id = ?1",
                [p_corrupt.id.to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO profile_leases (profile_id, pid, process_start_time, bridge_port, acquired_at, heartbeat_at) \
                 VALUES (?1, 8888, 200, 18888, 1000, 1000)",
                [p_corrupt.id.to_string()],
            )
            .unwrap();
        }

        let err_empty = trash1.empty_trash().unwrap_err();
        assert_eq!(err_empty.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(
            err_empty.params.get("pid").map(String::as_str),
            Some("8888")
        );

        let err_expired = trash1
            .cleanup_expired(now_ms, DEFAULT_TRASH_RETENTION_DAYS)
            .unwrap_err();
        assert_eq!(err_expired.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(
            err_expired.params.get("pid").map(String::as_str),
            Some("8888")
        );

        assert_eq!(
            fs::read(
                paths
                    .profile_browser_data_dir(p_corrupt.id)
                    .join("live.dat")
            )
            .unwrap(),
            b"preserve-corrupt-live"
        );
    }

    #[cfg(unix)]
    #[test]
    fn db_dir_and_trash_lock_symlinks_are_rejected_without_side_effects() {
        use std::os::unix::fs::PermissionsExt;

        let assert_outside_data_root = |err: AppError| {
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(err.params.get("field").map(String::as_str), Some("path"));
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("outside_data_root")
            );
        };

        let tmp = TempDir::new().unwrap();
        let source_db_dir = tmp.path().join("source_db");
        fs::create_dir_all(&source_db_dir).unwrap();
        let source_db = Arc::new(Database::open(&source_db_dir.join("manager.db")).unwrap());
        let dummy_id = Uuid::new_v4();

        // 1a. <DATA_ROOT>/db symlinked to an empty outside directory
        let outside_victim = tmp.path().join("outside_victim");
        fs::create_dir_all(&outside_victim).unwrap();
        let root_outside = tmp.path().join("root_db_outside");
        fs::create_dir_all(root_outside.join("profiles")).unwrap();
        std::os::unix::fs::symlink(&outside_victim, root_outside.join("db")).unwrap();

        let paths_outside = DataRootPaths::new(root_outside);
        let repo_outside = SqliteStorageRepo::new(Arc::clone(&source_db), paths_outside.clone());
        let trash_outside = TrashManager::new(paths_outside, repo_outside);
        assert_outside_data_root(trash_outside.move_to_trash(dummy_id, 10_000).unwrap_err());
        assert_outside_data_root(
            trash_outside
                .restore_from_trash(dummy_id, 11_000)
                .unwrap_err(),
        );
        assert_outside_data_root(trash_outside.purge_from_trash(dummy_id).unwrap_err());
        assert!(
            fs::read_dir(&outside_victim).unwrap().next().is_none(),
            "outside symlink target of db/ must remain completely empty (zero .trash.lock)"
        );

        // 1b. <DATA_ROOT>/db symlinked to intra-root profiles/
        let root_intra = tmp.path().join("root_db_intra");
        fs::create_dir_all(root_intra.join("profiles")).unwrap();
        std::os::unix::fs::symlink("profiles", root_intra.join("db")).unwrap();

        let paths_intra = DataRootPaths::new(root_intra);
        let repo_intra = SqliteStorageRepo::new(Arc::clone(&source_db), paths_intra.clone());
        let trash_intra = TrashManager::new(paths_intra.clone(), repo_intra);
        assert_outside_data_root(trash_intra.move_to_trash(dummy_id, 10_000).unwrap_err());
        assert_outside_data_root(
            trash_intra
                .restore_from_trash(dummy_id, 11_000)
                .unwrap_err(),
        );
        assert_outside_data_root(trash_intra.purge_from_trash(dummy_id).unwrap_err());
        assert!(
            fs::read_dir(paths_intra.profiles_dir())
                .unwrap()
                .next()
                .is_none(),
            "intra-root symlink target of db/ must remain completely empty"
        );

        // 2. <DATA_ROOT>/db/.trash.lock symlinks (dangling, intra-root vault.key, dir, FIFO)
        let root_lock = tmp.path().join("root_lock_symlinks");
        let paths_lock = DataRootPaths::new(root_lock);
        paths_lock.ensure_layout().unwrap();
        let vault_key_bytes = [0xC3u8; 32];
        fs::write(paths_lock.vault_key_path(), vault_key_bytes).unwrap();
        let db_lock = Arc::new(Database::open(&paths_lock.db_path()).unwrap());
        let repo_lock = SqliteStorageRepo::new(db_lock, paths_lock.clone());
        let trash_lock = TrashManager::new(paths_lock.clone(), repo_lock.clone());

        let (p_live, fp_live) = sample_profile_and_fp("Trash Lock Target");
        repo_lock.upsert_profile(&p_live, &fp_live).unwrap();

        // 2a. Dangling symlink -> outside non-existent file
        let dangling_target = tmp.path().join("outside_created_trash_lock");
        std::os::unix::fs::symlink(&dangling_target, paths_lock.trash_lock_path()).unwrap();
        assert_outside_data_root(trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err());
        assert_outside_data_root(
            trash_lock
                .restore_from_trash(p_live.id, 11_000)
                .unwrap_err(),
        );
        assert_outside_data_root(trash_lock.purge_from_trash(p_live.id).unwrap_err());
        assert!(
            fs::symlink_metadata(&dangling_target).is_err(),
            "dangling .trash.lock symlink target outside <DATA_ROOT> must NEVER be created"
        );
        fs::remove_file(paths_lock.trash_lock_path()).unwrap();

        // 2b. Intra-root symlink -> ../vault.key
        std::os::unix::fs::symlink("../vault.key", paths_lock.trash_lock_path()).unwrap();
        assert_outside_data_root(trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err());
        assert_outside_data_root(
            trash_lock
                .restore_from_trash(p_live.id, 11_000)
                .unwrap_err(),
        );
        assert_outside_data_root(trash_lock.purge_from_trash(p_live.id).unwrap_err());
        assert_eq!(
            fs::read(paths_lock.vault_key_path()).unwrap(),
            vault_key_bytes,
            "vault.key must remain 100% byte-for-byte intact"
        );
        fs::remove_file(paths_lock.trash_lock_path()).unwrap();

        // 2c. Symlink to a directory and symlink to a real Unix FIFO (must never hang!)
        std::os::unix::fs::symlink("../profiles", paths_lock.trash_lock_path()).unwrap();
        assert_outside_data_root(trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err());
        fs::remove_file(paths_lock.trash_lock_path()).unwrap();

        let fifo_target = tmp.path().join("trash_named_pipe");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_target)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(mkfifo_status.success());
        std::os::unix::fs::symlink(&fifo_target, paths_lock.trash_lock_path()).unwrap();
        assert_outside_data_root(trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err());
        fs::remove_file(paths_lock.trash_lock_path()).unwrap();

        // 2d. Direct real FIFO at .trash.lock -> IoError("lock_trash_file") without hanging
        let direct_fifo_status = std::process::Command::new("mkfifo")
            .arg(paths_lock.trash_lock_path())
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(direct_fifo_status.success());
        let err_fifo = trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err();
        assert_eq!(err_fifo.code, ErrorCode::IoError);
        assert_eq!(
            err_fifo.params.get("operation").map(String::as_str),
            Some("lock_trash_file")
        );
        fs::remove_file(paths_lock.trash_lock_path()).unwrap();

        // 3. Preserve existing permission error contracts:
        //    0o555 db/ -> IoError("lock_trash_file"); 0o444 .trash.lock -> IoError("lock_trash_file")
        assert!(!paths_lock.trash_lock_path().exists());
        fs::set_permissions(paths_lock.db_dir(), fs::Permissions::from_mode(0o555)).unwrap();
        let err_ro_db = trash_lock.move_to_trash(p_live.id, 10_000).unwrap_err();
        assert_eq!(err_ro_db.code, ErrorCode::IoError);
        assert_eq!(
            err_ro_db.params.get("operation").map(String::as_str),
            Some("lock_trash_file")
        );
        fs::set_permissions(paths_lock.db_dir(), fs::Permissions::from_mode(0o755)).unwrap();

        // Real transition succeeds once writable; then 0o444 .trash.lock -> IoError("lock_trash_file")
        trash_lock.move_to_trash(p_live.id, 10_000).unwrap();
        fs::set_permissions(
            paths_lock.trash_lock_path(),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        let err_ro_lock = trash_lock
            .restore_from_trash(p_live.id, 11_000)
            .unwrap_err();
        assert_eq!(err_ro_lock.code, ErrorCode::IoError);
        assert_eq!(
            err_ro_lock.params.get("operation").map(String::as_str),
            Some("lock_trash_file")
        );
        fs::set_permissions(
            paths_lock.trash_lock_path(),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // 4. Double-hop symlinked <DATA_ROOT> (sym2 -> sym1 -> real_root) works cleanly
        let real_root = tmp.path().join("trash_double_hop_real");
        fs::create_dir_all(&real_root).unwrap();
        let sym1 = tmp.path().join("trash_double_hop_sym1");
        let sym2 = tmp.path().join("trash_double_hop_sym2");
        std::os::unix::fs::symlink(&real_root, &sym1).unwrap();
        std::os::unix::fs::symlink(&sym1, &sym2).unwrap();

        let sym2_paths = DataRootPaths::new(sym2);
        sym2_paths.ensure_layout().unwrap();
        let sym2_db = Arc::new(Database::open(&sym2_paths.db_path()).unwrap());
        let sym2_repo = SqliteStorageRepo::new(sym2_db, sym2_paths.clone());
        let sym2_trash = TrashManager::new(sym2_paths.clone(), sym2_repo.clone());

        let (p_sym, fp_sym) = sample_profile_and_fp("SymRoot Trash Profile");
        sym2_repo.upsert_profile(&p_sym, &fp_sym).unwrap();
        fs::create_dir_all(sym2_paths.profile_browser_data_dir(p_sym.id)).unwrap();
        fs::write(
            sym2_paths
                .profile_browser_data_dir(p_sym.id)
                .join("state.txt"),
            b"ok",
        )
        .unwrap();

        sym2_trash.move_to_trash(p_sym.id, 20_000).unwrap();
        sym2_trash.restore_from_trash(p_sym.id, 21_000).unwrap();
        sym2_trash.move_to_trash(p_sym.id, 22_000).unwrap();
        sym2_trash.purge_from_trash(p_sym.id).unwrap();
        assert!(sym2_repo.get_profile(p_sym.id).unwrap().is_none());
    }
}
