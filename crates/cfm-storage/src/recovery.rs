//! Offline recovery. No live database, vault, or startup services are required.
//! The manager, CLI and MCP share a lifetime lock. A writer holds it exclusively
//! from the second validation through commit (or replay of the original files).
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use specta::Type;
use tempfile::{NamedTempFile, TempDir};
use uuid::Uuid;

use crate::db::MIGRATIONS;
use crate::{BackupInfo, BackupManager, DataRootPaths, Database};

const FILES: [&str; 4] = [
    "manager.db",
    "manager.db-wal",
    "manager.db-shm",
    "manager.db-journal",
];
const PENDING: &str = ".recovery-pending";
const SAFETY: &str = "recovery";

#[derive(Debug, Serialize, Type)]
pub struct RecoveryCatalog {
    pub rolling: Vec<BackupInfo>,
    pub safety: Vec<BackupInfo>,
    pub safety_dir: String,
}

#[derive(Debug, Serialize, Type)]
pub struct RecoveryCounts {
    pub version: i64,
    pub profiles: i64,
    pub groups: i64,
    pub proxies: i64,
}

#[derive(Debug, Serialize, Type)]
pub struct RecoveryPreview {
    pub current: Option<RecoveryCounts>,
    pub backup: RecoveryCounts,
    pub token: String,
}

fn failure(reason: &str) -> AppError {
    AppError::new(ErrorCode::BackupFailed).with_param("reason", reason)
}

fn io_error(_: io::Error) -> AppError {
    failure("recovery_io")
}
fn invalid(_: rusqlite::Error) -> AppError {
    failure("invalid_backup")
}

// Do not follow symlinks, including broken ones, or open devices/FIFOs.
fn check_path(path: &Path, directory: bool) -> AppResult<bool> {
    #[cfg(windows)]
    use std::os::windows::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        // A Windows junction can report is_dir() even though it redirects writes.
        #[cfg(windows)]
        Ok(m) if m.file_attributes() & 0x400 != 0 => Err(failure("unsafe_path")),
        Ok(m) if (directory && m.is_dir()) || (!directory && m.is_file()) => Ok(true),
        Ok(_) => Err(failure("unsafe_path")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error(e)),
    }
}

fn gate(dir: &Path, exclusive: bool) -> AppResult<File> {
    check_path(dir, true)?;
    fs::create_dir_all(dir).map_err(io_error)?;
    let path = dir.join(".recovery.lock");
    check_path(&path, false)?;
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(io_error)?;
    check_path(&path, false)?;
    if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    }
    .map_err(|_| failure("database_busy"))?;
    Ok(file)
}

pub(crate) fn guard_open(path: &Path) -> AppResult<File> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    loop {
        let guard = gate(dir, false)?;
        if !check_path(&dir.join(PENDING), false)? {
            return Ok(guard);
        }
        // Never let SQLite initialize a new empty DB over an interrupted restore.
        drop(guard);
        let _writer = gate(dir, true)?;
        replay_pending(dir)?;
        // Reacquire shared access and check again before handing off to SQLite.
    }
}

fn exclusive(paths: &DataRootPaths) -> AppResult<File> {
    let dir = paths.db_dir();
    let guard = gate(&dir, true)?;
    if paths.to_relative_path(&dir)? != "db" {
        return Err(failure("unsafe_path"));
    }
    replay_pending(&dir)?;
    Ok(guard)
}

fn sync_dir(dir: &Path) -> AppResult<()> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(io_error)?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn staging_dir(dir: &Path) -> AppResult<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".recovery-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(dir).map_err(io_error)
}

fn copy_file(from: &Path, to: &Path) -> AppResult<()> {
    let mut source = File::open(from).map_err(io_error)?;
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut target = options.open(to).map_err(io_error)?;
    io::copy(&mut source, &mut target).map_err(io_error)?;
    target.sync_all().map_err(io_error)
}

/// Raw snapshots deliberately preserve even a corrupt file or uncheckpointed WAL.
/// The hash also covers presence and length, so a missing sidecar cannot be ignored.
fn snapshot(dir: &Path, dest: Option<&Path>) -> AppResult<String> {
    let mut hash = Sha256::new();
    for name in FILES {
        let source = dir.join(name);
        if !check_path(&source, false)? {
            hash.update([0]);
            continue;
        }
        let path = if let Some(out) = dest {
            let copy = out.join(name);
            copy_file(&source, &copy)?;
            copy
        } else {
            source
        };
        let mut f = File::open(&path).map_err(io_error)?;
        hash.update([1]);
        hash.update(f.metadata().map_err(io_error)?.len().to_le_bytes());
        let mut buffer = [0; 16384];
        loop {
            let n = f.read(&mut buffer).map_err(io_error)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
    }
    Ok(data_encoding::HEXLOWER.encode(&hash.finalize()))
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    id: Uuid,
    created_at: i64,
    digest: String,
}

fn read_manifest(path: &Path) -> AppResult<Manifest> {
    if !check_path(path, false)? || fs::metadata(path).map_err(io_error)?.len() > 1024 {
        return Err(failure("invalid_backup"));
    }
    serde_json::from_slice(&fs::read(path).map_err(io_error)?)
        .map_err(|_| failure("invalid_backup"))
}

fn write_manifest(dir: &Path, name: &str, data: &Manifest) -> AppResult<()> {
    let mut file = NamedTempFile::new_in(dir).map_err(io_error)?;
    serde_json::to_writer(&mut file, data).map_err(|_| failure("recovery_io"))?;
    file.flush().map_err(io_error)?;
    file.as_file().sync_all().map_err(io_error)?;
    file.persist_noclobber(dir.join(name))
        .map_err(|e| io_error(e.error))?;
    sync_dir(dir)
}

fn replay_pending(dir: &Path) -> AppResult<()> {
    let marker = dir.join(PENDING);
    if !check_path(&marker, false)? {
        return Ok(());
    }
    let replay = || -> AppResult<()> {
        let manifest = read_manifest(&marker)?;
        let safety = dir.join(SAFETY);
        let original = safety.join(manifest.id.to_string());
        if !check_path(&safety, true)?
            || !check_path(&original, true)?
            || snapshot(&original, None)? != manifest.digest
        {
            return Err(failure("rollback_failed"));
        }
        for name in FILES {
            let path = dir.join(name);
            let existed = check_path(&path, false)?;
            let src = original.join(name);
            if check_path(&src, false)? {
                let mut copy = NamedTempFile::new_in(dir).map_err(io_error)?;
                io::copy(&mut File::open(src).map_err(io_error)?, &mut copy).map_err(io_error)?;
                copy.as_file().sync_all().map_err(io_error)?;
                copy.persist(path).map_err(|e| io_error(e.error))?;
            } else if existed {
                fs::remove_file(path).map_err(io_error)?;
            }
        }
        if snapshot(dir, None)? != manifest.digest {
            return Err(failure("rollback_failed"));
        }
        sync_dir(dir)?;
        fs::remove_file(marker).map_err(io_error)?;
        sync_dir(dir)
    };
    replay().map_err(|_| failure("rollback_failed"))
}

pub fn catalog(paths: &DataRootPaths) -> AppResult<RecoveryCatalog> {
    let _lock = exclusive(paths)?;
    let dir = paths.db_dir().join(SAFETY);
    let mut safety = vec![];
    if check_path(&dir, true)? {
        for entry in fs::read_dir(&dir).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(id) = Uuid::parse_str(&name) else {
                continue;
            };
            if id.to_string() != name || !matches!(check_path(&entry.path(), true), Ok(true)) {
                continue;
            }
            let Ok(meta) = read_manifest(&entry.path().join("manifest.json")) else {
                continue;
            };
            let main = entry.path().join(FILES[0]);
            if meta.id != id || !matches!(check_path(&main, false), Ok(true)) {
                continue;
            }
            safety.push(BackupInfo {
                file_name: name,
                rel_path: format!("db/recovery/{id}/manager.db"),
                size_bytes: fs::metadata(main).map_err(io_error)?.len(),
                created_at: meta.created_at,
            });
        }
        safety.sort_by_key(|info| std::cmp::Reverse(info.created_at));
    }
    Ok(RecoveryCatalog {
        rolling: BackupManager::list_at(paths)?,
        safety,
        safety_dir: dir.to_string_lossy().into_owned(),
    })
}

fn stage_backup(paths: &DataRootPaths, name: &str, out: &Path) -> AppResult<String> {
    if let Ok(id) = Uuid::parse_str(name) {
        let safety = paths.db_dir().join(SAFETY);
        let dir = safety.join(id.to_string());
        if name != id.to_string() || !check_path(&safety, true)? || !check_path(&dir, true)? {
            return Err(failure("backup_missing"));
        }
        let meta = read_manifest(&dir.join("manifest.json"))?;
        let digest = snapshot(&dir, Some(out))?;
        if meta.id != id || meta.digest != digest {
            return Err(failure("invalid_backup"));
        }
        return Ok(digest);
    }
    let entries = BackupManager::list_at(paths)?;
    if !entries
        .iter()
        .any(|b| b.file_name == name && b.rel_path == format!("db/backups/{name}"))
    {
        return Err(failure("backup_missing"));
    }
    let source = paths.backups_dir().join(name);
    if !check_path(&source, false)? {
        return Err(failure("backup_missing"));
    }
    copy_file(&source, &out.join(FILES[0]))?;
    snapshot(out, None)
}

fn schema(conn: &Connection) -> AppResult<Vec<String>> {
    conn.prepare("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name")
        .map_err(invalid)?
        .query_map([], |r| r.get(0))
        .map_err(invalid)?
        .collect::<Result<_, _>>()
        .map_err(invalid)
}

fn verify(conn: &Connection) -> AppResult<RecoveryCounts> {
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")
        .map_err(invalid)?;
    let versions: Vec<i64> = conn
        .prepare("SELECT version FROM _schema_migrations ORDER BY version")
        .map_err(invalid)?
        .query_map([], |r| r.get(0))
        .map_err(invalid)?
        .collect::<Result<_, _>>()
        .map_err(invalid)?;
    if versions.is_empty()
        || versions.len() > MIGRATIONS.len()
        || !versions
            .iter()
            .copied()
            .eq(MIGRATIONS.iter().take(versions.len()).map(|m| m.version))
    {
        return Err(failure("unsupported_version"));
    }
    // Compare with a trusted database at this exact migration, including indexes and triggers.
    let mut reference = Connection::open_in_memory().map_err(invalid)?;
    Database::apply_migrations_with(&mut reference, &MIGRATIONS[..versions.len()])?;
    if schema(conn)? != schema(&reference)?
        || conn
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .map_err(invalid)?
            != "ok"
        || conn
            .prepare("PRAGMA foreign_key_check")
            .map_err(invalid)?
            .exists([])
            .map_err(invalid)?
    {
        return Err(failure("invalid_backup"));
    }
    let count = |sql| conn.query_row(sql, [], |r| r.get(0)).map_err(invalid);
    Ok(RecoveryCounts {
        version: versions[versions.len() - 1],
        profiles: count("SELECT count(*) FROM profiles WHERE deleted_at IS NULL")?,
        groups: count("SELECT count(*) FROM groups WHERE deleted_at IS NULL")?,
        proxies: count("SELECT count(*) FROM proxies WHERE deleted_at IS NULL")?,
    })
}

fn open_copy(dir: &Path) -> AppResult<Connection> {
    // SHM is a transient index. SQLite reconstructs it from the WAL on the private copy.
    let shm = dir.join(FILES[2]);
    if check_path(&shm, false)? {
        fs::remove_file(shm).map_err(io_error)?;
    }
    Connection::open_with_flags(dir.join(FILES[0]), OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(invalid)
}

pub(crate) fn prepare(dir: &Path) -> AppResult<RecoveryCounts> {
    let mut conn = open_copy(dir)?;
    let counts = verify(&conn)?;
    Database::apply_migrations_with(&mut conn, MIGRATIONS)?;
    // Never resurrect detached process records, revoked capabilities or an enabled listener.
    conn.execute_batch(
        "PRAGMA journal_mode=DELETE;
        DELETE FROM profile_leases;
        DELETE FROM work_history WHERE json_extract(receipt,'$.phase') IN ('waiting','running');
        DELETE FROM app_settings WHERE key='local_api_enabled';
        UPDATE agent_keys SET revoked_at=unixepoch()*1000 WHERE revoked_at IS NULL;",
    )
    .map_err(invalid)?;
    verify(&conn)?;
    conn.close().map_err(|(_, e)| invalid(e))?;
    File::options()
        .write(true)
        .open(dir.join(FILES[0]))
        .and_then(|f| f.sync_all())
        .map_err(io_error)?;
    Ok(counts)
}

struct Plan {
    preview: RecoveryPreview,
    candidate: TempDir,
    original: TempDir,
    digest: String,
}

fn plan(
    paths: &DataRootPaths,
    name: &str,
    live: impl Fn(u32, u64) -> AppResult<bool>,
) -> AppResult<Plan> {
    let dir = paths.db_dir();
    let candidate = staging_dir(&dir)?;
    let source = stage_backup(paths, name, candidate.path())?;
    let backup = prepare(candidate.path())?;
    let original = staging_dir(&dir)?;
    let digest = snapshot(&dir, Some(original.path()))?;
    // Keep the raw original immutable. A second copy can safely replay hot journals.
    let inspect = staging_dir(&dir)?;
    snapshot(original.path(), Some(inspect.path()))?;
    let current = if let Ok(conn) = open_copy(inspect.path()) {
        let result = verify(&conn);
        if let Ok(mut stmt) = conn.prepare("SELECT pid,process_start_time FROM profile_leases") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?))) {
                for row in rows {
                    let (pid, start) = row.map_err(invalid)?;
                    if live(
                        pid,
                        start.try_into().map_err(|_| failure("invalid_backup"))?,
                    )? {
                        return Err(failure("database_busy"));
                    }
                }
            }
        }
        result.ok()
    } else {
        None
    };
    let token =
        data_encoding::HEXLOWER.encode(&Sha256::digest(format!("{name}:{source}:{digest}")));
    Ok(Plan {
        preview: RecoveryPreview {
            current,
            backup,
            token,
        },
        candidate,
        original,
        digest,
    })
}

pub fn preview(
    paths: &DataRootPaths,
    name: &str,
    live: impl Fn(u32, u64) -> AppResult<bool>,
) -> AppResult<RecoveryPreview> {
    let _lock = exclusive(paths)?;
    Ok(plan(paths, name, live)?.preview)
}

pub fn restore(
    paths: &DataRootPaths,
    name: &str,
    token: &str,
    live: impl Fn(u32, u64) -> AppResult<bool>,
) -> AppResult<String> {
    let _lock = exclusive(paths)?;
    let plan = plan(paths, name, live)?;
    if plan.preview.token != token {
        return Err(failure("preview_changed"));
    }
    install(&paths.db_dir(), plan, |path| {
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(invalid)?;
        verify(&conn).map(|_| ())
    })
}

fn install(
    dir: &Path,
    plan: Plan,
    post_check: impl FnOnce(&Path) -> AppResult<()>,
) -> AppResult<String> {
    let safety = dir.join(SAFETY);
    if !check_path(&safety, true)? {
        fs::create_dir(&safety).map_err(io_error)?;
    }
    let meta = Manifest {
        id: Uuid::new_v4(),
        created_at: Utc::now().timestamp_millis(),
        digest: plan.digest,
    };
    let original = safety.join(meta.id.to_string());
    write_manifest(plan.original.path(), "manifest.json", &meta)?;
    fs::rename(plan.original.path(), &original).map_err(io_error)?;
    sync_dir(&safety)?;
    sync_dir(dir)?;
    write_manifest(dir, PENDING, &meta)?;
    let switch = || -> AppResult<()> {
        for name in &FILES[1..] {
            let path = dir.join(name);
            if check_path(&path, false)? {
                fs::remove_file(path).map_err(io_error)?;
            }
        }
        let target = dir.join(FILES[0]);
        fs::rename(plan.candidate.path().join(FILES[0]), &target).map_err(io_error)?;
        sync_dir(dir)?;
        post_check(&target)?;
        fs::remove_file(dir.join(PENDING)).map_err(io_error)?;
        Ok(())
    };
    if switch().is_err() {
        replay_pending(dir)?;
        return Err(failure("rolled_back"));
    }
    sync_dir(dir)?;
    Ok(original.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn idle(_: u32, _: u64) -> AppResult<bool> {
        Ok(false)
    }

    fn fixture() -> (TempDir, DataRootPaths, String) {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_owned());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        db.lock_conn().unwrap().execute_batch("
            INSERT INTO profiles(id,name,created_at,updated_at) VALUES ('p','First',1,1);
            INSERT INTO profile_leases(profile_id,pid,process_start_time,acquired_at,heartbeat_at) VALUES ('p',123,42,1,1);
            INSERT INTO app_settings VALUES ('local_api_enabled','true',1);
            INSERT INTO agent_keys(id,name,key_prefix,key_hash_sha256,created_at,updated_at) VALUES ('a','test','test','test',1,1);").unwrap();
        let name = BackupManager::new(paths.clone(), db.clone())
            .create_backup_now()
            .unwrap()
            .file_name;
        db.lock_conn()
            .unwrap()
            .execute_batch(
                "
            DELETE FROM profile_leases;
            INSERT INTO profiles(id,name,created_at,updated_at) VALUES ('p2','Next',1,1);",
            )
            .unwrap();
        (tmp, paths, name)
    }

    #[test]
    fn preview_restore_and_undo_preserve_backups_and_disable_old_grants() {
        let (_tmp, p, name) = fixture();
        let before = snapshot(&p.db_dir(), None).unwrap();
        let backup = fs::read(p.backups_dir().join(&name)).unwrap();
        let view = preview(&p, &name, idle).unwrap();
        assert_eq!(view.current.unwrap().profiles, 2);
        assert_eq!(view.backup.profiles, 1);
        assert_eq!(before, snapshot(&p.db_dir(), None).unwrap());
        let saved = restore(&p, &name, &view.token, idle).unwrap();
        assert_eq!(before, snapshot(Path::new(&saved), None).unwrap());
        assert_eq!(backup, fs::read(p.backups_dir().join(&name)).unwrap());
        {
            let db = Database::open(&p.db_path()).unwrap();
            let conn = db.lock_conn().unwrap();
            for sql in [
                "SELECT count(*) FROM profile_leases",
                "SELECT count(*) FROM app_settings WHERE key='local_api_enabled'",
                "SELECT count(*) FROM agent_keys WHERE revoked_at IS NULL",
            ] {
                assert_eq!(conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
            }
        }
        let inventory = catalog(&p).unwrap();
        assert_eq!(inventory.rolling.len(), 1);
        assert_eq!(inventory.safety.len(), 1);
        let undo = &inventory.safety[0].file_name;
        let view = preview(&p, undo, idle).unwrap();
        assert_eq!(view.backup.profiles, 2);
        restore(&p, undo, &view.token, idle).unwrap();
        assert_eq!(
            preview(&p, &name, idle).unwrap().current.unwrap().profiles,
            2
        );
    }

    #[test]
    fn broken_database_is_recoverable_and_raw_original_is_preserved() {
        let (_tmp, p, name) = fixture();
        fs::write(p.db_path(), b"broken").unwrap();
        assert!(Database::open(&p.db_path()).is_err());
        let view = preview(&p, &name, idle).unwrap();
        assert!(view.current.is_none());
        let saved = restore(&p, &name, &view.token, idle).unwrap();
        assert_eq!(
            fs::read(Path::new(&saved).join(FILES[0])).unwrap(),
            b"broken"
        );
        Database::open(&p.db_path()).unwrap();
    }

    #[test]
    fn stale_preview_or_concurrent_manager_and_live_browser_block_switch() {
        let (_tmp, p, name) = fixture();
        let view = preview(&p, &name, idle).unwrap();
        let db = Database::open(&p.db_path()).unwrap();
        assert_eq!(
            restore(&p, &name, &view.token, idle).unwrap_err().params["reason"],
            "database_busy"
        );
        db.lock_conn().unwrap().execute_batch(
            "INSERT INTO profile_leases(profile_id,pid,process_start_time,acquired_at,heartbeat_at) VALUES ('p',123,42,1,1);").unwrap();
        drop(db);
        assert_eq!(
            preview(&p, &name, |pid, start| Ok((pid, start) == (123, 42)))
                .unwrap_err()
                .params["reason"],
            "database_busy"
        );
        assert_eq!(
            restore(&p, &name, &view.token, idle).unwrap_err().params["reason"],
            "preview_changed"
        );
        let view = preview(&p, &name, idle).unwrap();
        fs::copy(p.db_path(), p.backups_dir().join(&name)).unwrap();
        assert_eq!(
            restore(&p, &name, &view.token, idle).unwrap_err().params["reason"],
            "preview_changed"
        );
        assert!(catalog(&p).unwrap().safety.is_empty());
    }

    #[test]
    fn invalid_unrelated_future_or_modified_schema_never_replaces_database() {
        let (_tmp, p, name) = fixture();
        let before = snapshot(&p.db_dir(), None).unwrap();
        assert!(preview(&p, "../manager.db", idle).is_err());
        let file = p.backups_dir().join(&name);
        for sql in [
            "CREATE TRIGGER extra AFTER INSERT ON groups BEGIN SELECT 1; END",
            "INSERT INTO _schema_migrations VALUES(99,1)",
            "PRAGMA foreign_keys=OFF; UPDATE profiles SET group_id='missing'",
            "DROP TABLE _schema_migrations",
        ] {
            fs::copy(p.db_path(), &file).unwrap();
            Connection::open(&file).unwrap().execute_batch(sql).unwrap();
            assert!(preview(&p, &name, idle).is_err(), "{sql}");
        }
        fs::write(&file, b"bad").unwrap();
        assert!(preview(&p, &name, idle).is_err());
        assert_eq!(before, snapshot(&p.db_dir(), None).unwrap());
    }

    #[test]
    fn post_check_failure_and_crash_replay_restore_exact_file_set() {
        let (_tmp, p, name) = fixture();
        let dir = p.db_dir();
        for suffix in &FILES[1..] {
            fs::write(dir.join(suffix), b"original").unwrap();
        }
        let before = snapshot(&dir, None).unwrap();
        let pending = plan(&p, &name, idle).unwrap();
        let err = install(&dir, pending, |_| Err(failure("simulated"))).unwrap_err();
        assert_eq!(err.params["reason"], "rolled_back");
        assert_eq!(snapshot(&dir, None).unwrap(), before);
        let pending = plan(&p, &name, idle).unwrap();
        let interrupted = std::panic::catch_unwind(|| {
            let _ = install(&dir, pending, |_| {
                panic!("simulated process loss before commit")
            });
        });
        assert!(interrupted.is_err());
        assert!(dir.join(PENDING).exists());
        let _guard = guard_open(&p.db_path()).unwrap();
        assert_eq!(snapshot(&dir, None).unwrap(), before);
        assert!(!dir.join(PENDING).exists());
    }

    #[test]
    fn older_snapshot_migrates_only_on_copy_even_if_manager_file_is_missing() {
        let (_tmp, p, name) = fixture();
        let source = p.backups_dir().join(&name);
        fs::remove_file(&source).unwrap();
        fs::remove_file(p.db_path()).unwrap();
        let mut conn = Connection::open(&source).unwrap();
        Database::apply_migrations_with(&mut conn, &MIGRATIONS[..1]).unwrap();
        drop(conn);
        let view = preview(&p, &name, idle).unwrap();
        assert!(view.current.is_none());
        assert_eq!(view.backup.version, 1);
        assert!(!p.db_path().exists());
        restore(&p, &name, &view.token, idle).unwrap();
        assert_eq!(
            verify(&Connection::open(&source).unwrap()).unwrap().version,
            1
        );
        assert_eq!(
            verify(&Connection::open(p.db_path()).unwrap())
                .unwrap()
                .version,
            MIGRATIONS.last().unwrap().version
        );
    }

    #[test]
    fn uncheckpointed_wal_survives_a_round_trip_through_safety_storage() {
        let (tmp, p, name) = fixture();
        let other = tmp.path().join("other");
        fs::create_dir(&other).unwrap();
        fs::copy(p.db_path(), other.join(FILES[0])).unwrap();
        let conn = Connection::open(other.join(FILES[0])).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
            INSERT INTO groups(id,name,created_at,updated_at) VALUES ('id','in WAL',1,1);",
        )
        .unwrap();
        for file in &FILES[..3] {
            fs::copy(other.join(file), p.db_dir().join(file)).unwrap();
        }
        drop(conn);
        let view = preview(&p, &name, idle).unwrap();
        assert_eq!(view.current.unwrap().groups, 1);
        restore(&p, &name, &view.token, idle).unwrap();
        let safety = catalog(&p).unwrap().safety.remove(0);
        let undo = preview(&p, &safety.file_name, idle).unwrap();
        assert_eq!(undo.backup.groups, 1);
        restore(&p, &safety.file_name, &undo.token, idle).unwrap();
        assert_eq!(
            verify(&Connection::open(p.db_path()).unwrap())
                .unwrap()
                .groups,
            1
        );
    }

    #[test]
    fn incomplete_safety_files_block_new_database_creation_until_repaired() {
        let (_tmp, p, name) = fixture();
        let view = preview(&p, &name, idle).unwrap();
        let saved = restore(&p, &name, &view.token, idle).unwrap();
        let original = Path::new(&saved);
        fs::copy(original.join("manifest.json"), p.db_dir().join(PENDING)).unwrap();
        fs::remove_file(p.db_path()).unwrap();
        fs::write(original.join(FILES[0]), b"truncated").unwrap();
        assert_eq!(catalog(&p).unwrap_err().params["reason"], "rollback_failed");
        assert!(Database::open(&p.db_path()).is_err());
        assert!(!p.db_path().exists());
        assert!(p.db_dir().join(PENDING).exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_do_not_redirect_recovery_writes() {
        use std::os::unix::fs::symlink;
        let (tmp, p, name) = fixture();
        let victim = tmp.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, p.db_dir().join(FILES[1])).unwrap();
        assert!(preview(&p, &name, idle).is_err());
        fs::remove_file(p.db_dir().join(FILES[1])).unwrap();
        let view = preview(&p, &name, idle).unwrap();
        symlink(tmp.path(), p.db_dir().join(SAFETY)).unwrap();
        assert!(restore(&p, &name, &view.token, idle).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    }
}
