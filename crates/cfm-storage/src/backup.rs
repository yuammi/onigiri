use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use std::{fs, io};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::BackupInfo;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use rusqlite::backup::{Backup, NO_PROGRESS};
use rusqlite::Connection;
use tracing::warn;
use uuid::Uuid;

use crate::db::Database;
use crate::paths::DataRootPaths;

pub const DEFAULT_MAX_BACKUPS: usize = 7;

fn backup_err(reason: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::BackupFailed).with_param("reason", reason)
}

fn outside_data_root_err() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "path")
        .with_param("reason", "outside_data_root")
}

/// Parses `manager-YYYYMMDD-HHMMSS.db` or `manager-YYYYMMDD-HHMMSS-NNN.db` into
/// `(yyyymmdd, hhmmss, seq)` so sorting is strictly monotonic and immune to both
/// filesystem `mtime` coarseness and the ASCII `'-' (45) < '.' (46)` collision bug.
fn parse_backup_sort_key(file_name: &str) -> Option<(u32, u32, u32)> {
    let stem = file_name.strip_prefix("manager-")?.strip_suffix(".db")?;
    let parts: Vec<&str> = stem.split('-').collect();
    match parts.as_slice() {
        [date_str, time_str] if date_str.len() == 8 && time_str.len() == 6 => {
            let date = date_str.parse::<u32>().ok()?;
            let time = time_str.parse::<u32>().ok()?;
            validate_date_time(date, time)?;
            Some((date, time, 0))
        }
        [date_str, time_str, seq_str]
            if date_str.len() == 8 && time_str.len() == 6 && !seq_str.is_empty() =>
        {
            let date = date_str.parse::<u32>().ok()?;
            let time = time_str.parse::<u32>().ok()?;
            let seq = seq_str.parse::<u32>().ok()?;
            validate_date_time(date, time)?;
            Some((date, time, seq))
        }
        _ => None,
    }
}

fn validate_date_time(yyyymmdd: u32, hhmmss: u32) -> Option<DateTime<Utc>> {
    let year = (yyyymmdd / 10_000) as i32;
    let month = (yyyymmdd / 100) % 100;
    let day = yyyymmdd % 100;
    let hour = hhmmss / 10_000;
    let min = (hhmmss / 100) % 100;
    let sec = hhmmss % 100;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let naive = date.and_hms_opt(hour, min, sec)?;
    Some(Utc.from_utc_datetime(&naive))
}

pub struct BackupManager {
    paths: DataRootPaths,
    db: Arc<Database>,
    max_backups: usize,
}

impl BackupManager {
    pub fn new(paths: DataRootPaths, db: Arc<Database>) -> Self {
        Self::with_max_backups(paths, db, DEFAULT_MAX_BACKUPS)
    }

    pub fn with_max_backups(paths: DataRootPaths, db: Arc<Database>, max_backups: usize) -> Self {
        Self {
            paths,
            db,
            max_backups,
        }
    }

    /// Acquires an OS-level exclusive file lock on `<DATA_ROOT>/db/.backup.lock`
    /// (`flock(2)` per-OFD on Unix, `LockFileEx` on Windows) so concurrent same-second
    /// backups across independent `Database::open` WAL connections and separate OS
    /// processes serialize cleanly without filename collisions or overwrites.
    ///
    /// Strict lock hierarchy: `.backup.lock -> db.lock_conn()`.
    fn lock_backup_file(&self) -> Result<fs::File, AppError> {
        let db_dir = self.paths.db_dir();
        if matches!(
            fs::symlink_metadata(&db_dir),
            Ok(meta) if meta.file_type().is_symlink()
        ) {
            warn!(
                target: "cfm_storage::backup",
                "rejecting symlinked db directory for backup lock"
            );
            return Err(outside_data_root_err());
        }
        fs::create_dir_all(&db_dir).map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to create db directory for backup lock");
            backup_err("lock_backups")
        })?;
        if self.paths.to_relative_path(&db_dir)? != "db" {
            warn!(
                target: "cfm_storage::backup",
                "rejecting db directory whose canonical path diverges from db"
            );
            return Err(outside_data_root_err());
        }
        let lock_path = self.paths.backup_lock_path();
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting symlinked backup lock file"
                );
                return Err(outside_data_root_err());
            }
            Ok(meta) if !meta.is_file() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting non-regular backup lock entry"
                );
                return Err(backup_err("lock_backups"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                warn!(
                    target: "cfm_storage::backup",
                    error = %e,
                    "failed to stat backup lock file"
                );
                return Err(backup_err("lock_backups"));
            }
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                warn!(target: "cfm_storage::backup", error = %e, "failed to open backup lock file");
                backup_err("lock_backups")
            })?;
        let post_meta = fs::symlink_metadata(&lock_path).map_err(|e| {
            warn!(
                target: "cfm_storage::backup",
                error = %e,
                "failed to stat backup lock file after open"
            );
            backup_err("lock_backups")
        })?;
        if post_meta.file_type().is_symlink()
            || !post_meta.is_file()
            || self.paths.to_relative_path(&lock_path)? != "db/.backup.lock"
        {
            warn!(
                target: "cfm_storage::backup",
                "rejecting backup lock path that is not a regular file at db/.backup.lock"
            );
            return Err(outside_data_root_err());
        }
        file.lock().map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to acquire exclusive backup lock");
            backup_err("lock_backups")
        })?;
        Ok(file)
    }

    /// Acquires a read-only OS-level shared file lock on `<DATA_ROOT>/db/.backup.lock`
    /// (`LOCK_SH` via `flock(2)` on Unix / shared `LockFileEx` on Windows) so concurrent
    /// `list_backups()` readers coordinate cleanly with `create_backup_at` and
    /// `prune_old_backups` without ever creating files or mutating a read-only data root.
    ///
    /// Strictly deadlock-free: `list_backups()` holds ONLY this shared lock and acquires
    /// zero other locks.
    fn lock_backup_file_shared(paths: &DataRootPaths) -> Result<Option<fs::File>, AppError> {
        let db_dir = paths.db_dir();
        match fs::symlink_metadata(&db_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting symlinked db directory during list_backups"
                );
                return Err(outside_data_root_err());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                warn!(
                    target: "cfm_storage::backup",
                    error = %e,
                    "db directory unreadable during lock_backup_file_shared; falling back to scan"
                );
                return Ok(None);
            }
            Ok(_) => match paths.to_relative_path(&db_dir) {
                Ok(rel) if rel == "db" => {}
                Ok(_) => {
                    warn!(
                        target: "cfm_storage::backup",
                        "rejecting db directory whose canonical path diverges from db during list_backups"
                    );
                    return Err(outside_data_root_err());
                }
                Err(err) => {
                    if matches!(
                        fs::symlink_metadata(&db_dir),
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                    ) {
                        return Ok(None);
                    }
                    return Err(err);
                }
            },
        }

        let lock_path = paths.backup_lock_path();
        match fs::symlink_metadata(&lock_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting symlinked backup lock file during list_backups"
                );
                return Err(outside_data_root_err());
            }
            Ok(meta) if !meta.is_file() => {
                warn!(
                    target: "cfm_storage::backup",
                    "ignoring non-regular backup lock entry during list_backups; falling back to scan"
                );
                return Ok(None);
            }
            Err(e) => {
                warn!(
                    target: "cfm_storage::backup",
                    error = %e,
                    "backup lock file metadata unreadable during list_backups; falling back to TOCTOU-safe scan"
                );
                return Ok(None);
            }
            Ok(_) => match paths.to_relative_path(&lock_path) {
                Ok(rel) if rel == "db/.backup.lock" => {}
                Ok(_) => {
                    warn!(
                        target: "cfm_storage::backup",
                        "rejecting backup lock file whose canonical path diverges from db/.backup.lock"
                    );
                    return Err(outside_data_root_err());
                }
                Err(err) => {
                    if matches!(
                        fs::symlink_metadata(&lock_path),
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                    ) {
                        return Ok(None);
                    }
                    return Err(err);
                }
            },
        }

        let file = match fs::OpenOptions::new().read(true).open(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                warn!(
                    target: "cfm_storage::backup",
                    error = %e,
                    "backup lock file unreadable during list_backups; falling back to TOCTOU-safe scan"
                );
                return Ok(None);
            }
        };
        file.lock_shared().map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to acquire shared backup lock");
            backup_err("lock_backups")
        })?;
        Ok(Some(file))
    }

    pub fn create_backup_now(&self) -> Result<BackupInfo, AppError> {
        self.create_backup_at(Utc::now())
    }

    /// Creates a consistent SQLite snapshot using `rusqlite::backup::Backup` into an
    /// atomic temporary file, renames it into `<DATA_ROOT>/db/backups/`, and prunes
    /// older snapshots beyond `self.max_backups`.
    pub fn create_backup_at(&self, now: DateTime<Utc>) -> Result<BackupInfo, AppError> {
        let target_date: u32 = now
            .format("%Y%m%d")
            .to_string()
            .parse()
            .map_err(|_| backup_err("invalid_timestamp"))?;
        let target_time: u32 = now
            .format("%H%M%S")
            .to_string()
            .parse()
            .map_err(|_| backup_err("invalid_timestamp"))?;
        let base_stamp = now.format("%Y%m%d-%H%M%S").to_string();

        // Acquire the cross-connection OS backup lock BEFORE the in-process DB connection
        // lock (strict lock hierarchy: `.backup.lock -> db.lock_conn()`), holding both
        // through backups_dir scan, online backup copy, atomic rename, metadata stat, and
        // pruning so concurrent same-second backups across shared or independent connections
        // cannot collide on or overwrite the same sequence filename.
        // Deadlock-free because `list_backups_unlocked` and `prune_old_backups_unlocked`
        // never acquire either lock.
        let _backup_file_lock = self.lock_backup_file()?;
        let src_guard = self
            .db
            .lock_conn()
            .map_err(|_| backup_err("lock_connection"))?;

        let backups_dir = self.paths.backups_dir();
        if matches!(
            fs::symlink_metadata(&backups_dir),
            Ok(meta) if meta.file_type().is_symlink()
        ) {
            warn!(
                target: "cfm_storage::backup",
                "rejecting symlinked backups directory"
            );
            return Err(outside_data_root_err());
        }
        fs::create_dir_all(&backups_dir).map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to create backups directory");
            backup_err("create_backups_dir")
        })?;
        if self.paths.to_relative_path(&backups_dir)? != "db/backups" {
            warn!(
                target: "cfm_storage::backup",
                "rejecting backups directory whose canonical path diverges from db/backups"
            );
            return Err(outside_data_root_err());
        }

        let mut max_existing_seq: Option<u32> = None;
        let entries = fs::read_dir(&backups_dir).map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to read backups directory");
            backup_err("read_backups_dir")
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                warn!(target: "cfm_storage::backup", error = %e, "failed to iterate backups directory");
                backup_err("read_backups_dir")
            })?;
            let entry_path = entry.path();
            if let Some(name) = entry.file_name().to_str() {
                if let Some((d, t, seq)) = parse_backup_sort_key(name) {
                    match fs::symlink_metadata(&entry_path) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            warn!(
                                target: "cfm_storage::backup",
                                file_name = name,
                                "rejecting symlink inside backups directory before creating backup"
                            );
                            return Err(outside_data_root_err());
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            warn!(target: "cfm_storage::backup", error = %e, "failed to stat backup file");
                            return Err(backup_err("stat_backup"));
                        }
                        Ok(_) => {}
                    }
                    if d == target_date && t == target_time {
                        max_existing_seq = Some(max_existing_seq.map_or(seq, |prev| prev.max(seq)));
                    }
                }
            }
        }

        let (file_name, final_path) = match max_existing_seq {
            None => {
                let name = format!("manager-{base_stamp}.db");
                let path = backups_dir.join(&name);
                (name, path)
            }
            Some(prev_max) => {
                let next_seq = prev_max
                    .checked_add(1)
                    .filter(|&s| s <= 999)
                    .ok_or_else(|| backup_err("backup_filename_collision_exhausted"))?;
                let name = format!("manager-{base_stamp}-{next_seq:03}.db");
                let path = backups_dir.join(&name);
                (name, path)
            }
        };

        let tmp_path = backups_dir.join(format!(".manager-{}.tmp", Uuid::new_v4()));

        let copy_result: Result<(), rusqlite::Error> = (|| {
            let mut dst = Connection::open(&tmp_path)?;
            {
                let backup = Backup::new(&src_guard, &mut dst)?;
                backup.run_to_completion(100, Duration::from_millis(5), NO_PROGRESS)?;
            }
            drop(dst);
            Ok(())
        })();

        if let Err(err) = copy_result {
            warn!(target: "cfm_storage::backup", error = %err, "SQLite online backup copy failed");
            let _ = fs::remove_file(&tmp_path);
            return Err(backup_err("online_backup_copy"));
        }

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            warn!(target: "cfm_storage::backup", error = %err, "failed to rename temporary backup file");
            let _ = fs::remove_file(&tmp_path);
            return Err(backup_err("rename_backup"));
        }

        let final_meta = fs::symlink_metadata(&final_path).map_err(|e| {
            warn!(target: "cfm_storage::backup", error = %e, "failed to stat finalized backup file");
            backup_err("stat_backup")
        })?;
        if final_meta.file_type().is_symlink() || !final_meta.is_file() {
            warn!(
                target: "cfm_storage::backup",
                file_name = file_name.as_str(),
                "finalized backup path is not a regular file"
            );
            return Err(outside_data_root_err());
        }
        let size_bytes = final_meta.len();
        let rel_path = self.paths.to_relative_path(&final_path)?;
        let expected_rel = format!("db/backups/{file_name}");
        if rel_path != expected_rel {
            warn!(
                target: "cfm_storage::backup",
                file_name = file_name.as_str(),
                "rejecting finalized backup whose canonical path diverges from db/backups"
            );
            return Err(outside_data_root_err());
        }

        self.prune_old_backups_unlocked(self.max_backups)
            .map_err(|err| {
                warn!(
                    target: "cfm_storage::backup",
                    error_code = err.code.as_str(),
                    "failed to prune older backups"
                );
                if err.code == ErrorCode::ValidationFailed {
                    err
                } else {
                    backup_err("prune_backups")
                }
            })?;

        drop(src_guard);
        drop(_backup_file_lock);

        Ok(BackupInfo {
            file_name,
            rel_path,
            size_bytes,
            created_at: now.timestamp_millis(),
        })
    }

    /// Lists all valid rolling backups in descending chronological order (newest first).
    /// Acquires a read-only shared lock on `<DATA_ROOT>/db/.backup.lock` when present
    /// (without creating any files) and tolerates concurrent prune `NotFound` races while
    /// unconditionally rejecting all symlinks (escaping, dangling, directory, or intra-root)
    /// inside `db/backups/`.
    pub fn list_backups(&self) -> Result<Vec<BackupInfo>, AppError> {
        Self::list_at(&self.paths)
    }

    /// Inventory is available even when the manager database cannot be opened.
    pub fn list_at(paths: &DataRootPaths) -> Result<Vec<BackupInfo>, AppError> {
        let _shared_lock = Self::lock_backup_file_shared(paths)?;
        Self::list_backups_unlocked(paths)
    }

    fn list_backups_unlocked(paths: &DataRootPaths) -> Result<Vec<BackupInfo>, AppError> {
        let db_dir = paths.db_dir();
        match fs::symlink_metadata(&db_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting symlinked db directory during list_backups"
                );
                return Err(outside_data_root_err());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                warn!(target: "cfm_storage::backup", error = %e, "failed to stat db directory");
                return Err(backup_err("read_backups_dir"));
            }
        }
        match paths.to_relative_path(&db_dir) {
            Ok(rel) if rel == "db" => {}
            Ok(_) => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting db directory whose canonical path diverges from db"
                );
                return Err(outside_data_root_err());
            }
            Err(err) => {
                if matches!(
                    fs::symlink_metadata(&db_dir),
                    Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                ) {
                    return Ok(Vec::new());
                }
                return Err(err);
            }
        }

        let backups_dir = paths.backups_dir();
        match fs::symlink_metadata(&backups_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting symlinked backups directory during list_backups"
                );
                return Err(outside_data_root_err());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                warn!(target: "cfm_storage::backup", error = %e, "failed to stat backups directory");
                return Err(backup_err("read_backups_dir"));
            }
        }
        match paths.to_relative_path(&backups_dir) {
            Ok(rel) if rel == "db/backups" => {}
            Ok(_) => {
                warn!(
                    target: "cfm_storage::backup",
                    "rejecting backups directory whose canonical path diverges from db/backups"
                );
                return Err(outside_data_root_err());
            }
            Err(err) => {
                if matches!(
                    fs::symlink_metadata(&backups_dir),
                    Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                ) {
                    return Ok(Vec::new());
                }
                return Err(err);
            }
        }

        let entries = match fs::read_dir(&backups_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                warn!(target: "cfm_storage::backup", error = %e, "failed to read backups directory");
                return Err(backup_err("read_backups_dir"));
            }
        };

        let mut items: Vec<((u32, u32, u32), BackupInfo)> = Vec::new();

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    warn!(target: "cfm_storage::backup", error = %e, "failed to iterate backups directory");
                    return Err(backup_err("read_backups_dir"));
                }
            };
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(sort_key) = parse_backup_sort_key(file_name) else {
                continue;
            };
            // Use a single `fs::symlink_metadata(&path)` (`lstat`) rather than
            // symlink-following `fs::metadata(&path)` so:
            // 1. Concurrent prune `NotFound` races are skipped cleanly without `stat_backup`.
            // 2. ALL symlinks with a backup filename — escaping, dangling, directory, OR
            //    intra-root symlinks pointing to `vault.key`, `db/manager.db`, or another
            //    backup — are unconditionally rejected without following the link.
            // 3. Legitimate symlinked `<DATA_ROOT>` parent paths continue to succeed because
            //    `symlink_metadata` inspects only the final backup entry inside `backups_dir`.
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    warn!(
                        target: "cfm_storage::backup",
                        file_name,
                        "rejecting symlink inside backups directory"
                    );
                    return Err(outside_data_root_err());
                }
                Ok(meta) if !meta.is_file() => continue,
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    warn!(target: "cfm_storage::backup", error = %e, "failed to stat backup file");
                    return Err(backup_err("stat_backup"));
                }
            };
            let created_at = validate_date_time(sort_key.0, sort_key.1)
                .map(|dt| dt.timestamp_millis())
                .unwrap_or_else(|| {
                    meta.modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
                        .unwrap_or(0)
                });
            let rel_path = match paths.to_relative_path(&path) {
                Ok(rel) => rel,
                Err(err) => {
                    if matches!(
                        fs::symlink_metadata(&path),
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                    ) {
                        // Pruned concurrently between symlink_metadata stat and canonicalize.
                        continue;
                    }
                    return Err(err);
                }
            };
            let expected_rel = format!("db/backups/{file_name}");
            if rel_path != expected_rel {
                warn!(
                    target: "cfm_storage::backup",
                    file_name,
                    "rejecting backup entry whose canonical path diverges from db/backups"
                );
                return Err(outside_data_root_err());
            }
            items.push((
                sort_key,
                BackupInfo {
                    file_name: file_name.to_string(),
                    rel_path,
                    size_bytes: meta.len(),
                    created_at,
                },
            ));
        }

        items.sort_by_key(|a| std::cmp::Reverse(a.0));
        Ok(items.into_iter().map(|(_, info)| info).collect())
    }

    /// Deletes older backups beyond `keep`, returning the number of removed files.
    pub fn prune_old_backups(&self, keep: usize) -> Result<usize, AppError> {
        let _backup_file_lock = self.lock_backup_file()?;
        self.prune_old_backups_unlocked(keep)
    }

    fn prune_old_backups_unlocked(&self, keep: usize) -> Result<usize, AppError> {
        let listed = Self::list_backups_unlocked(&self.paths)?;
        let mut removed = 0usize;
        for info in listed.into_iter().skip(keep) {
            let expected_rel = format!("db/backups/{}", info.file_name);
            if info.rel_path != expected_rel {
                warn!(
                    target: "cfm_storage::backup",
                    file_name = info.file_name.as_str(),
                    "refusing to prune backup whose relative path diverges from db/backups"
                );
                return Err(outside_data_root_err());
            }
            let full = self.paths.resolve_relative_path(&info.rel_path)?;
            match fs::symlink_metadata(&full) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                    warn!(
                        target: "cfm_storage::backup",
                        file_name = info.file_name.as_str(),
                        "refusing to prune symlink or non-regular file in backups directory"
                    );
                    return Err(outside_data_root_err());
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    warn!(
                        target: "cfm_storage::backup",
                        file_name = info.file_name.as_str(),
                        error = %err,
                        "failed to stat pruned backup file"
                    );
                    continue;
                }
            }
            match self.paths.to_relative_path(&full) {
                Ok(canon_rel) if canon_rel == expected_rel => {}
                Ok(_) => {
                    warn!(
                        target: "cfm_storage::backup",
                        file_name = info.file_name.as_str(),
                        "refusing to prune backup whose canonical path diverges from db/backups"
                    );
                    return Err(outside_data_root_err());
                }
                Err(err) => {
                    if matches!(
                        fs::symlink_metadata(&full),
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                    ) {
                        continue;
                    }
                    return Err(err);
                }
            }
            match fs::remove_file(&full) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    warn!(
                        target: "cfm_storage::backup",
                        file_name = info.file_name.as_str(),
                        error = %err,
                        "failed to remove pruned backup file"
                    );
                }
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tempfile::TempDir;

    #[test]
    fn online_backup_captures_latest_wal_writes_and_passes_integrity_check() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        {
            let conn = db.lock_conn().unwrap();
            conn.execute(
                "INSERT INTO app_settings (key, value_json, updated_at) VALUES ('language', '\"en-US\"', 12345)",
                [],
            )
            .unwrap();
        }

        let mgr = BackupManager::new(paths.clone(), Arc::clone(&db));
        let info = mgr.create_backup_now().unwrap();
        assert!(info.file_name.starts_with("manager-"));
        assert!(info.file_name.ends_with(".db"));
        assert!(info.rel_path.starts_with("db/backups/manager-"));
        assert!(info.size_bytes > 0);

        // Open backup DB independently and verify integrity + committed WAL row
        let backup_full = paths.resolve_relative_path(&info.rel_path).unwrap();
        let check_conn = Connection::open(&backup_full).unwrap();
        let integrity: String = check_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");

        let val: String = check_conn
            .query_row(
                "SELECT value_json FROM app_settings WHERE key = 'language'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(val, "\"en-US\"");
    }

    #[test]
    fn rapid_same_second_backups_retain_strictly_seven_newest_with_zero_tmp_leftovers() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let mgr = BackupManager::new(paths.clone(), db);

        // 10 backups across the exact same timestamp -> creates base, -001 .. -009
        let fixed_ts = Utc.with_ymd_and_hms(2026, 12, 3, 19, 25, 0).unwrap();
        for _ in 0..10 {
            mgr.create_backup_at(fixed_ts).unwrap();
        }

        let listed = mgr.list_backups().unwrap();
        assert_eq!(listed.len(), DEFAULT_MAX_BACKUPS);

        let names: Vec<&str> = listed.iter().map(|b| b.file_name.as_str()).collect();
        // Newest 7 must be -009 down to -003 (proving base, -001, -002 were pruned!)
        assert_eq!(
            names,
            vec![
                "manager-20261203-192500-009.db",
                "manager-20261203-192500-008.db",
                "manager-20261203-192500-007.db",
                "manager-20261203-192500-006.db",
                "manager-20261203-192500-005.db",
                "manager-20261203-192500-004.db",
                "manager-20261203-192500-003.db",
            ]
        );

        // Ensure zero .tmp leftovers exist
        for entry in fs::read_dir(paths.backups_dir()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.ends_with(".tmp"),
                "unexpected leftover temp file: {name}"
            );
        }
    }

    #[test]
    fn concurrent_same_second_backups_produce_distinct_files_without_overwrites() {
        use std::collections::BTreeSet;
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let fixed_ts = Utc.with_ymd_and_hms(2026, 12, 3, 20, 5, 0).unwrap();

        let thread_count = 6usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for _ in 0..thread_count {
            let p = paths.clone();
            let d = Arc::clone(&db);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mgr = BackupManager::new(p, d);
                b.wait();
                mgr.create_backup_at(fixed_ts)
            }));
        }

        let mut returned_names = BTreeSet::new();
        for h in handles {
            let info = h.join().unwrap().unwrap();
            assert!(
                returned_names.insert(info.file_name.clone()),
                "duplicate filename allocated concurrently: {}",
                info.file_name
            );
        }
        assert_eq!(returned_names.len(), thread_count);

        let listed = BackupManager::new(paths.clone(), db)
            .list_backups()
            .unwrap();
        assert_eq!(listed.len(), thread_count);

        for info in &listed {
            let full = paths.resolve_relative_path(&info.rel_path).unwrap();
            let conn = Connection::open(&full).unwrap();
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
        }
    }

    #[test]
    fn cross_connection_same_second_backups_produce_distinct_files_without_overwrites() {
        use std::collections::BTreeSet;
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();

        let seed_db = Arc::new(Database::open(&paths.db_path()).unwrap());
        {
            let conn = seed_db.lock_conn().unwrap();
            conn.execute(
                "INSERT INTO app_settings (key, value_json, updated_at) VALUES ('backup_sentinel', '\"ok\"', 42)",
                [],
            )
            .unwrap();
        }

        let fixed_ts = Utc.with_ymd_and_hms(2026, 12, 3, 21, 15, 0).unwrap();
        let thread_count = 6usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for _ in 0..thread_count {
            let p = paths.clone();
            let independent_db = Arc::new(Database::open(&paths.db_path()).unwrap());
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mgr = BackupManager::new(p, independent_db);
                b.wait();
                mgr.create_backup_at(fixed_ts)
            }));
        }

        let mut returned_names = BTreeSet::new();
        for h in handles {
            let info = h.join().unwrap().unwrap();
            assert!(
                returned_names.insert(info.file_name.clone()),
                "duplicate filename allocated concurrently across independent connections: {}",
                info.file_name
            );
        }
        assert_eq!(returned_names.len(), thread_count);

        let listed = BackupManager::new(paths.clone(), seed_db)
            .list_backups()
            .unwrap();
        assert_eq!(listed.len(), thread_count);

        for entry in fs::read_dir(paths.backups_dir()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.ends_with(".tmp"),
                "unexpected leftover temp file: {name}"
            );
        }

        for info in &listed {
            let full = paths.resolve_relative_path(&info.rel_path).unwrap();
            let conn = Connection::open(&full).unwrap();
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
            let sentinel: String = conn
                .query_row(
                    "SELECT value_json FROM app_settings WHERE key = 'backup_sentinel'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(sentinel, "\"ok\"");
        }
    }

    #[test]
    fn concurrent_list_backups_during_aggressive_pruning_never_fails() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Barrier;

        let tmp = TempDir::new().unwrap();
        let data_root = tmp.path().join("data_root");
        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().unwrap();

        let seed_db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let reader_mgr = BackupManager::with_max_backups(paths.clone(), Arc::clone(&seed_db), 3);

        // Before any backup is created, list_backups() must stay strictly read-only
        // (never creating .backup.lock) and return empty.
        assert!(reader_mgr.list_backups().unwrap().is_empty());
        assert!(!paths.backup_lock_path().exists());

        let fixed_ts = Utc.with_ymd_and_hms(2026, 12, 3, 21, 45, 0).unwrap();
        let writer_count = 4usize;
        let reader_count = 2usize;
        let iterations_per_writer = 25usize;
        let barrier = Arc::new(Barrier::new(writer_count + reader_count));
        let writers_done = Arc::new(AtomicBool::new(false));
        let total_reads = Arc::new(AtomicUsize::new(0));

        let mut writer_handles = Vec::with_capacity(writer_count);
        for _ in 0..writer_count {
            let p = paths.clone();
            let indep_db = Arc::new(Database::open(&paths.db_path()).unwrap());
            let b = Arc::clone(&barrier);
            writer_handles.push(std::thread::spawn(move || {
                let mgr = BackupManager::with_max_backups(p, indep_db, 3);
                b.wait();
                for _ in 0..iterations_per_writer {
                    mgr.create_backup_at(fixed_ts).unwrap();
                }
            }));
        }

        let mut reader_handles = Vec::with_capacity(reader_count);
        for _ in 0..reader_count {
            let p = paths.clone();
            let indep_db = Arc::new(Database::open(&paths.db_path()).unwrap());
            let b = Arc::clone(&barrier);
            let done = Arc::clone(&writers_done);
            let reads = Arc::clone(&total_reads);
            reader_handles.push(std::thread::spawn(move || {
                let mgr = BackupManager::with_max_backups(p, indep_db, 3);
                b.wait();
                while !done.load(Ordering::Acquire) {
                    let listed = mgr.list_backups().unwrap_or_else(|err| {
                        panic!(
                            "concurrent list_backups() failed during aggressive pruning: {err:?}"
                        )
                    });
                    // Under shared/exclusive lock coordination, readers observe at most max_backups
                    // (or briefly <= max_backups + 1 only before the first lock file exists).
                    assert!(listed.len() <= 4);
                    reads.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        for h in writer_handles {
            h.join().unwrap();
        }
        writers_done.store(true, Ordering::Release);
        for h in reader_handles {
            h.join().unwrap();
        }

        assert!(total_reads.load(Ordering::Relaxed) > 0);
        let final_listed = reader_mgr.list_backups().unwrap();
        assert_eq!(final_listed.len(), 3);
        for info in &final_listed {
            let full = paths.resolve_relative_path(&info.rel_path).unwrap();
            let conn = Connection::open(&full).unwrap();
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
        }

        // Public prune_old_backups() acquires exclusive lock cleanly without self-deadlock
        assert_eq!(reader_mgr.prune_old_backups(2).unwrap(), 1);
        assert_eq!(reader_mgr.list_backups().unwrap().len(), 2);

        // Escaping symlink inside backups/ MUST STILL be rejected with
        // ValidationFailed(outside_data_root) — not swallowed as a TOCTOU NotFound!
        #[cfg(unix)]
        {
            let outside_file = tmp.path().join("outside_secret.db");
            fs::write(&outside_file, b"SECRET_OUTSIDE").unwrap();
            let escape_link = paths.backups_dir().join("manager-20261203-220000.db");
            std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();

            let err = reader_mgr.list_backups().unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("outside_data_root")
            );
            fs::remove_file(&escape_link).unwrap();

            // Dangling symlink with a backup filename must also be rejected
            let dangling_link = paths.backups_dir().join("manager-20261203-220001.db");
            std::os::unix::fs::symlink(tmp.path().join("does_not_exist.db"), &dangling_link)
                .unwrap();
            let err_dangling = reader_mgr.list_backups().unwrap_err();
            assert_eq!(err_dangling.code, ErrorCode::ValidationFailed);
            assert_eq!(
                err_dangling.params.get("reason").map(String::as_str),
                Some("outside_data_root")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn intra_root_symlinks_in_backups_are_rejected_and_never_delete_targets() {
        let assert_outside_data_root = |err: AppError| {
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(err.params.get("field").map(String::as_str), Some("path"));
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("outside_data_root")
            );
        };

        let tmp = TempDir::new().unwrap();
        let data_root = tmp.path().join("data_root");
        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().unwrap();

        // Seed sentinel vault.key and live SQLite database
        let vault_key_bytes = [0xA5u8; 32];
        fs::write(paths.vault_key_path(), vault_key_bytes).unwrap();

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        {
            let conn = db.lock_conn().unwrap();
            conn.execute(
                "INSERT INTO app_settings (key, value_json, updated_at) VALUES ('intra_symlink_sentinel', '\"alive\"', 777)",
                [],
            )
            .unwrap();
        }

        let mgr = BackupManager::with_max_backups(paths.clone(), Arc::clone(&db), 2);
        let ts1 = Utc.with_ymd_and_hms(2026, 12, 3, 21, 0, 0).unwrap();
        let ts2 = Utc.with_ymd_and_hms(2026, 12, 3, 21, 0, 1).unwrap();
        let ts3 = Utc.with_ymd_and_hms(2026, 12, 3, 21, 0, 2).unwrap();

        let _b1 = mgr.create_backup_at(ts1).unwrap();
        let b2 = mgr.create_backup_at(ts2).unwrap();
        let b2_full = paths.resolve_relative_path(&b2.rel_path).unwrap();
        let b2_bytes = fs::read(&b2_full).unwrap();

        let planted_link = paths.backups_dir().join("manager-20200101-000000.db");

        // Variant 1: intra-root symlink pointing to ../../vault.key
        std::os::unix::fs::symlink("../../vault.key", &planted_link).unwrap();
        assert_outside_data_root(mgr.list_backups().unwrap_err());
        assert_outside_data_root(mgr.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr.create_backup_at(ts3).unwrap_err());
        assert_eq!(
            fs::read(paths.vault_key_path()).unwrap(),
            vault_key_bytes,
            "vault.key must remain 100% byte-for-byte intact"
        );
        assert!(
            fs::symlink_metadata(&planted_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink itself must not have been unlinked"
        );
        fs::remove_file(&planted_link).unwrap();
        assert_eq!(mgr.list_backups().unwrap().len(), 2);

        // Variant 2: intra-root symlink pointing to ../manager.db
        std::os::unix::fs::symlink("../manager.db", &planted_link).unwrap();
        assert_outside_data_root(mgr.list_backups().unwrap_err());
        assert_outside_data_root(mgr.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr.create_backup_at(ts3).unwrap_err());
        assert!(
            paths.db_path().exists(),
            "live db/manager.db must remain intact"
        );
        {
            let conn = Connection::open(paths.db_path()).unwrap();
            let integrity: String = conn
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
            let sentinel: String = conn
                .query_row(
                    "SELECT value_json FROM app_settings WHERE key = 'intra_symlink_sentinel'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(sentinel, "\"alive\"");
        }
        fs::remove_file(&planted_link).unwrap();

        // Variant 3: intra-root symlink pointing to newest backup file
        std::os::unix::fs::symlink(&b2.file_name, &planted_link).unwrap();
        assert_outside_data_root(mgr.list_backups().unwrap_err());
        assert_outside_data_root(mgr.prune_old_backups(2).unwrap_err());
        assert_outside_data_root(mgr.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr.create_backup_at(ts3).unwrap_err());
        assert_eq!(
            fs::read(&b2_full).unwrap(),
            b2_bytes,
            "newest backup file must remain 100% byte-for-byte intact"
        );
        fs::remove_file(&planted_link).unwrap();

        // Also reject directory symlinks inside db/backups/ and redirected db/backups symlink
        std::os::unix::fs::symlink("../../profiles", &planted_link).unwrap();
        assert_outside_data_root(mgr.list_backups().unwrap_err());
        assert_outside_data_root(mgr.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr.create_backup_at(ts3).unwrap_err());
        fs::remove_file(&planted_link).unwrap();

        let redirected_root = tmp.path().join("redirected_root");
        let redirected_paths = DataRootPaths::new(redirected_root);
        redirected_paths.ensure_layout().unwrap();
        let redirected_db = Arc::new(Database::open(&redirected_paths.db_path()).unwrap());
        let redirected_mgr = BackupManager::new(redirected_paths.clone(), redirected_db);
        fs::remove_dir(redirected_paths.backups_dir()).unwrap();
        std::os::unix::fs::symlink("../profiles", redirected_paths.backups_dir()).unwrap();
        assert_outside_data_root(redirected_mgr.list_backups().unwrap_err());
        assert_outside_data_root(redirected_mgr.create_backup_at(ts1).unwrap_err());
        assert!(
            fs::read_dir(redirected_paths.profiles_dir())
                .unwrap()
                .next()
                .is_none(),
            "redirected db/backups symlink must never receive backup files"
        );

        // Variant 4: legitimate symlinked <DATA_ROOT> (sym_root -> real_root) works cleanly
        let real_root = tmp.path().join("real_root");
        fs::create_dir_all(&real_root).unwrap();
        let sym_root = tmp.path().join("sym_root");
        std::os::unix::fs::symlink(&real_root, &sym_root).unwrap();

        let sym_paths = DataRootPaths::new(sym_root);
        sym_paths.ensure_layout().unwrap();
        let sym_db = Arc::new(Database::open(&sym_paths.db_path()).unwrap());
        let sym_mgr = BackupManager::with_max_backups(sym_paths.clone(), sym_db, 2);

        let s1 = sym_mgr.create_backup_at(ts1).unwrap();
        assert_eq!(s1.rel_path, format!("db/backups/{}", s1.file_name));
        let s2 = sym_mgr.create_backup_at(ts2).unwrap();
        assert_eq!(s2.rel_path, format!("db/backups/{}", s2.file_name));
        let s3 = sym_mgr.create_backup_at(ts3).unwrap();
        assert_eq!(s3.rel_path, format!("db/backups/{}", s3.file_name));

        let sym_listed = sym_mgr.list_backups().unwrap();
        assert_eq!(sym_listed.len(), 2);
        assert_eq!(sym_listed[0].file_name, s3.file_name);
        assert_eq!(sym_listed[1].file_name, s2.file_name);
        for info in &sym_listed {
            assert_eq!(info.rel_path, format!("db/backups/{}", info.file_name));
        }

        assert_eq!(sym_mgr.prune_old_backups(1).unwrap(), 1);
        let sym_after_prune = sym_mgr.list_backups().unwrap();
        assert_eq!(sym_after_prune.len(), 1);
        assert_eq!(sym_after_prune[0].file_name, s3.file_name);
        let surviving_full = sym_paths
            .resolve_relative_path(&sym_after_prune[0].rel_path)
            .unwrap();
        let surviving_conn = Connection::open(&surviving_full).unwrap();
        let integrity: String = surviving_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
    }

    #[cfg(unix)]
    #[test]
    fn db_dir_and_backup_lock_symlinks_are_rejected_without_side_effects() {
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
        let ts = Utc.with_ymd_and_hms(2026, 12, 3, 22, 30, 0).unwrap();

        // 1a. <DATA_ROOT>/db symlinked to an empty outside directory
        let outside_victim = tmp.path().join("outside_victim");
        fs::create_dir_all(&outside_victim).unwrap();
        let root_outside = tmp.path().join("root_db_outside");
        fs::create_dir_all(root_outside.join("profiles")).unwrap();
        std::os::unix::fs::symlink(&outside_victim, root_outside.join("db")).unwrap();

        let paths_outside = DataRootPaths::new(root_outside);
        let mgr_outside = BackupManager::new(paths_outside, Arc::clone(&source_db));
        assert_outside_data_root(mgr_outside.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_outside.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_outside.list_backups().unwrap_err());
        assert!(
            fs::read_dir(&outside_victim).unwrap().next().is_none(),
            "outside symlink target of db/ must remain completely empty (zero .backup.lock or backups/)"
        );

        // 1b. <DATA_ROOT>/db symlinked to intra-root profiles/
        let root_intra = tmp.path().join("root_db_intra");
        fs::create_dir_all(root_intra.join("profiles")).unwrap();
        std::os::unix::fs::symlink("profiles", root_intra.join("db")).unwrap();

        let paths_intra = DataRootPaths::new(root_intra);
        let mgr_intra = BackupManager::new(paths_intra.clone(), Arc::clone(&source_db));
        assert_outside_data_root(mgr_intra.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_intra.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_intra.list_backups().unwrap_err());
        assert!(
            fs::read_dir(paths_intra.profiles_dir())
                .unwrap()
                .next()
                .is_none(),
            "intra-root symlink target of db/ must remain completely empty"
        );

        // 2. <DATA_ROOT>/db/.backup.lock symlinks (dangling, intra-root vault.key, dir, FIFO)
        let root_lock = tmp.path().join("root_lock_symlinks");
        let paths_lock = DataRootPaths::new(root_lock);
        paths_lock.ensure_layout().unwrap();
        let vault_key_bytes = [0x5Au8; 32];
        fs::write(paths_lock.vault_key_path(), vault_key_bytes).unwrap();
        let db_lock = Arc::new(Database::open(&paths_lock.db_path()).unwrap());
        let mgr_lock = BackupManager::new(paths_lock.clone(), Arc::clone(&db_lock));

        // 2a. Dangling symlink -> outside non-existent file
        let dangling_target = tmp.path().join("outside_created_backup_lock");
        std::os::unix::fs::symlink(&dangling_target, paths_lock.backup_lock_path()).unwrap();
        assert_outside_data_root(mgr_lock.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_lock.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_lock.list_backups().unwrap_err());
        assert!(
            fs::symlink_metadata(&dangling_target).is_err(),
            "dangling .backup.lock symlink target outside <DATA_ROOT> must NEVER be created"
        );
        fs::remove_file(paths_lock.backup_lock_path()).unwrap();

        // 2b. Intra-root symlink -> ../vault.key
        std::os::unix::fs::symlink("../vault.key", paths_lock.backup_lock_path()).unwrap();
        assert_outside_data_root(mgr_lock.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_lock.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_lock.list_backups().unwrap_err());
        assert_eq!(
            fs::read(paths_lock.vault_key_path()).unwrap(),
            vault_key_bytes,
            "vault.key must remain 100% byte-for-byte intact"
        );
        fs::remove_file(paths_lock.backup_lock_path()).unwrap();

        // 2c. Symlink to a directory (non-regular entry)
        std::os::unix::fs::symlink("../profiles", paths_lock.backup_lock_path()).unwrap();
        assert_outside_data_root(mgr_lock.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_lock.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_lock.list_backups().unwrap_err());
        fs::remove_file(paths_lock.backup_lock_path()).unwrap();

        // 2d. Symlink to a real Unix FIFO (must reject immediately without hanging!)
        let fifo_target = tmp.path().join("backup_named_pipe");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_target)
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(mkfifo_status.success());
        std::os::unix::fs::symlink(&fifo_target, paths_lock.backup_lock_path()).unwrap();
        assert_outside_data_root(mgr_lock.create_backup_at(ts).unwrap_err());
        assert_outside_data_root(mgr_lock.prune_old_backups(1).unwrap_err());
        assert_outside_data_root(mgr_lock.list_backups().unwrap_err());
        fs::remove_file(paths_lock.backup_lock_path()).unwrap();

        // 2e. Direct real FIFO at .backup.lock (must never hang!)
        let direct_fifo_status = std::process::Command::new("mkfifo")
            .arg(paths_lock.backup_lock_path())
            .status()
            .expect("mkfifo should be available on Unix");
        assert!(direct_fifo_status.success());
        let err_fifo = mgr_lock.create_backup_at(ts).unwrap_err();
        assert_eq!(err_fifo.code, ErrorCode::BackupFailed);
        assert_eq!(
            err_fifo.params.get("reason").map(String::as_str),
            Some("lock_backups")
        );
        let err_fifo_prune = mgr_lock.prune_old_backups(1).unwrap_err();
        assert_eq!(err_fifo_prune.code, ErrorCode::BackupFailed);
        assert_eq!(
            err_fifo_prune.params.get("reason").map(String::as_str),
            Some("lock_backups")
        );
        assert!(mgr_lock.list_backups().unwrap().is_empty());
        fs::remove_file(paths_lock.backup_lock_path()).unwrap();

        // 3. Preserve P3B contracts: 0o555 db/ -> BackupFailed("lock_backups") on create,
        //    Ok on list_backups() without creating .backup.lock; 0o000 .backup.lock -> graceful fallback;
        //    0o555 backups/ -> BackupFailed("online_backup_copy"); file-blocked backups -> create_backups_dir.
        assert!(!paths_lock.backup_lock_path().exists());
        fs::set_permissions(paths_lock.db_dir(), fs::Permissions::from_mode(0o555)).unwrap();
        let err_ro_db = mgr_lock.create_backup_at(ts).unwrap_err();
        assert_eq!(err_ro_db.code, ErrorCode::BackupFailed);
        assert_eq!(
            err_ro_db.params.get("reason").map(String::as_str),
            Some("lock_backups")
        );
        assert!(mgr_lock.list_backups().unwrap().is_empty());
        assert!(
            !paths_lock.backup_lock_path().exists(),
            "list_backups() on 0o555 db/ must stay read-only and never create .backup.lock"
        );
        fs::set_permissions(paths_lock.db_dir(), fs::Permissions::from_mode(0o755)).unwrap();

        // Real backup succeeds once writable; 0o000 .backup.lock falls back gracefully on list_backups
        let created = mgr_lock.create_backup_at(ts).unwrap();
        fs::set_permissions(
            paths_lock.backup_lock_path(),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let listed_000 = mgr_lock.list_backups().unwrap();
        assert_eq!(listed_000.len(), 1);
        assert_eq!(listed_000[0].file_name, created.file_name);
        fs::set_permissions(
            paths_lock.backup_lock_path(),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // 0o555 backups/ -> BackupFailed("online_backup_copy")
        fs::set_permissions(paths_lock.backups_dir(), fs::Permissions::from_mode(0o555)).unwrap();
        let err_ro_backups = mgr_lock.create_backup_at(ts).unwrap_err();
        assert_eq!(err_ro_backups.code, ErrorCode::BackupFailed);
        assert_eq!(
            err_ro_backups.params.get("reason").map(String::as_str),
            Some("online_backup_copy")
        );
        fs::set_permissions(paths_lock.backups_dir(), fs::Permissions::from_mode(0o755)).unwrap();

        // File-blocked db/backups -> BackupFailed("create_backups_dir")
        let root_blocked = tmp.path().join("root_file_blocked_backups");
        let paths_blocked = DataRootPaths::new(root_blocked);
        paths_blocked.ensure_layout().unwrap();
        fs::remove_dir_all(paths_blocked.backups_dir()).unwrap();
        fs::write(paths_blocked.backups_dir(), b"not-a-dir").unwrap();
        let db_blocked = Arc::new(Database::open(&paths_blocked.db_path()).unwrap());
        let mgr_blocked = BackupManager::new(paths_blocked, db_blocked);
        let err_blocked = mgr_blocked.create_backup_at(ts).unwrap_err();
        assert_eq!(err_blocked.code, ErrorCode::BackupFailed);
        assert_eq!(
            err_blocked.params.get("reason").map(String::as_str),
            Some("create_backups_dir")
        );

        // 4. Double-hop symlinked <DATA_ROOT> (sym2 -> sym1 -> real_root) works cleanly
        let real_root = tmp.path().join("double_hop_real");
        fs::create_dir_all(&real_root).unwrap();
        let sym1 = tmp.path().join("double_hop_sym1");
        let sym2 = tmp.path().join("double_hop_sym2");
        std::os::unix::fs::symlink(&real_root, &sym1).unwrap();
        std::os::unix::fs::symlink(&sym1, &sym2).unwrap();

        let sym2_paths = DataRootPaths::new(sym2);
        sym2_paths.ensure_layout().unwrap();
        let sym2_db = Arc::new(Database::open(&sym2_paths.db_path()).unwrap());
        let sym2_mgr = BackupManager::new(sym2_paths, sym2_db);
        let b_sym = sym2_mgr.create_backup_at(ts).unwrap();
        assert_eq!(b_sym.rel_path, format!("db/backups/{}", b_sym.file_name));
        assert_eq!(sym2_mgr.list_backups().unwrap().len(), 1);
        assert_eq!(sym2_mgr.prune_old_backups(1).unwrap(), 0);
    }
}
