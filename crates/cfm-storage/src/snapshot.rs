//! A password-protected workspace snapshot. Restoration only publishes a fresh directory.
use crate::{zip_safe, DataRootPaths, Database};
use cfm_crypto::{CfmpCipher, RedactedSecret};
use cfm_domain::ErrorCode;
use rusqlite::{Connection, OpenFlags};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};
use tempfile::{tempdir_in, tempfile, NamedTempFile};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

const MAX: u64 = 64 * 1024 * 1024 * 1024;
const FILES: usize = 500_000;
const FORMAT: &[u8] = b"onigiri.workspace.v1";
type Result<T> = std::result::Result<T, &'static str>;
type Index = Vec<(PathBuf, u64, SystemTime, bool)>;
// Keep potentially large reads cancellable, including encryption and ZIP extraction.
// A cancelled operation only leaves temporary files owned by RAII guards.
struct CheckedFile<'a>(File, &'a dyn Fn() -> bool);
impl Read for CheckedFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.1)() {
            return Err(io::Error::other("cancelled"));
        }
        self.0.read(buf)
    }
}
impl Seek for CheckedFile<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}
fn index(root: &Path, cancel: &dyn Fn() -> bool) -> Result<Index> {
    fn visit(root: &Path, rel: &Path, out: &mut Index, cancel: &dyn Fn() -> bool) -> Result<()> {
        if cancel() {
            return Err("cancelled");
        }
        let p = root.join(rel);
        let meta = fs::symlink_metadata(&p).map_err(|_| "read_file")?;
        if meta.file_type().is_symlink() || !(meta.is_dir() || meta.is_file()) {
            return Err("unsafe_path");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err("unsafe_path");
            }
        }
        if out.len() >= FILES - 2 {
            return Err("snapshot_limit");
        }
        out.push((
            rel.into(),
            meta.len(),
            meta.modified().map_err(|_| "read_file")?,
            meta.is_dir(),
        ));
        if meta.is_dir() {
            for entry in fs::read_dir(p).map_err(|_| "read_file")? {
                let name = entry.map_err(|_| "read_file")?.file_name();
                if name != "profile.lock" {
                    visit(root, &rel.join(name), out, cancel)?
                }
            }
        }
        Ok(())
    }
    let mut out = vec![];
    for name in [
        "profiles",
        "trash",
        "extensions",
        "vault.meta.json",
        "vault.key",
        "geoip",
        "kernels",
    ] {
        if root.join(name).try_exists().map_err(|_| "read_file")? {
            visit(root, Path::new(name), &mut out, cancel)?
        }
    }
    out.sort_unstable();
    Ok(out)
}
fn version(db: &Connection) -> Result<(u64, i64)> {
    let count: i64 = db
        .query_row("SELECT count(*) FROM profile_leases", [], |r| r.get(0))
        .map_err(|_| "database")?;
    if count != 0 {
        return Err("in_use");
    }
    Ok((
        db.total_changes(),
        db.query_row("PRAGMA data_version", [], |r| r.get(0))
            .map_err(|_| "database")?,
    ))
}
fn outside(root: &Path, parent: &Path) -> Result<PathBuf> {
    let dir = parent.canonicalize().map_err(|_| "read_file")?;
    if !dir.is_dir() || dir.starts_with(root.canonicalize().map_err(|_| "read_file")?) {
        return Err("unsafe_path");
    }
    Ok(dir)
}
fn check(file: &Path) -> Result<()> {
    let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| "database")?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON")
        .map_err(|_| "database")?;
    let status: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|_| "database")?;
    if status != "ok" || db.prepare("SELECT id, revision FROM profiles").is_err() {
        return Err("database");
    }
    Ok(())
}
pub fn save(
    paths: &DataRootPaths,
    db: &Database,
    dest: &Path,
    pw: &RedactedSecret,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    if pw.expose_secret().chars().count() < 10 {
        return Err("password");
    }
    let parent = outside(paths.root(), dest.parent().ok_or("unsafe_path")?)?;
    if dest.exists() {
        return Err("exists");
    }
    let dir = tempfile::tempdir().map_err(|_| "write_file")?;
    let copy = dir.path().join("manager.db");
    let before = {
        let conn = db.lock_conn().map_err(|_| "database")?;
        let before = version(&conn)?;
        conn.backup("main", &copy, None::<fn(rusqlite::backup::Progress)>)
            .map_err(|_| "database")?;
        before
    };
    check(&copy)?;
    let list = index(paths.root(), cancel)?;
    let mut zip = ZipWriter::new(tempfile().map_err(|_| "write_file")?);
    let opts = SimpleFileOptions::default().large_file(true);
    zip.start_file("workspace.version", opts)
        .map_err(|_| "write_file")?;
    zip.write_all(FORMAT).map_err(|_| "write_file")?;
    zip.start_file("db/manager.db", opts)
        .map_err(|_| "write_file")?;
    let mut total = io::copy(&mut File::open(copy).map_err(|_| "database")?, &mut zip)
        .map_err(|_| "write_file")?
        + FORMAT.len() as u64;
    for (rel, size, _, is_dir) in &list {
        let name = rel
            .to_str()
            .ok_or("unsafe_path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        zip_safe::validate_zip_entry_path(&name).map_err(|_| "unsafe_path")?;
        if *is_dir {
            zip.add_directory(name, opts).map_err(|_| "write_file")?;
            continue;
        }
        total = total
            .checked_add(*size)
            .filter(|n| *n <= MAX)
            .ok_or("snapshot_limit")?;
        let f = File::open(paths.root().join(rel)).map_err(|_| "read_file")?;
        #[cfg(unix)]
        let opts = {
            use std::os::unix::fs::PermissionsExt;
            opts.unix_permissions(
                f.metadata().map_err(|_| "read_file")?.permissions().mode() & 0o777,
            )
        };
        zip.start_file(name, opts).map_err(|_| "write_file")?;
        if io::copy(&mut CheckedFile(f, cancel), &mut zip).map_err(|_| "write_file")? != *size {
            return Err("changed");
        }
    }
    let mut file = zip.finish().map_err(|_| "write_file")?;
    let after = {
        let conn = db.lock_conn().map_err(|_| "database")?;
        version(&conn)?
    };
    if before != after || list != index(paths.root(), cancel)? {
        return Err("changed");
    }
    file.rewind().map_err(|_| "read_file")?;
    let mut out = NamedTempFile::new_in(parent).map_err(|_| "write_file")?;
    CfmpCipher::seal_stream_encrypted(&mut CheckedFile(file, cancel), &mut out, pw)
        .map_err(|_| "write_file")?;
    out.as_file().sync_all().map_err(|_| "write_file")?;
    if cancel() {
        return Err("cancelled");
    }
    out.persist_noclobber(dest).map_err(|_| "write_file")?;
    Ok(())
}

pub fn restore(
    paths: &DataRootPaths,
    src: &Path,
    parent: &Path,
    pw: &RedactedSecret,
    id: uuid::Uuid,
    cancel: &dyn Fn() -> bool,
) -> Result<()> {
    let parent = outside(paths.root(), parent)?;
    let dest = parent.join(format!("Onigiri-{id}"));
    if dest.exists() {
        return Err("exists");
    }
    let mut source = CheckedFile(File::open(src).map_err(|_| "read_file")?, cancel);
    let mut plain = tempfile().map_err(|_| "write_file")?;
    let (header, _) = CfmpCipher::open_stream(&mut source, &mut plain, Some(pw), MAX * 2)
        .map_err(|_| "decrypt")?;
    if !header.is_encrypted {
        return Err("decrypt");
    }
    plain.rewind().map_err(|_| "read_file")?;
    let mut archive = ZipArchive::new(CheckedFile(plain, cancel)).map_err(|_| "decrypt")?;
    let stage = tempdir_in(&parent).map_err(|_| "write_file")?;
    zip_safe::extract_zip_archive_to_dir(
        &mut archive,
        stage.path(),
        FILES,
        MAX,
        ErrorCode::BackupFailed,
    )
    .map_err(|_| "unpack")?;
    let marker = stage.path().join("workspace.version");
    if fs::metadata(&marker).map_err(|_| "unpack")?.len() != FORMAT.len() as u64
        || fs::read(&marker).map_err(|_| "unpack")? != FORMAT
    {
        return Err("unpack");
    }
    fs::remove_file(marker).map_err(|_| "write_file")?;
    crate::recovery::prepare(&stage.path().join("db")).map_err(|_| "database")?;
    if cancel() {
        return Err("cancelled");
    }
    fs::rename(stage.path(), dest).map_err(|_| "write_file")?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_workspace_roundtrip() {
        let base = tempfile::tempdir().unwrap();
        let paths = DataRootPaths::new(base.path().join("source"));
        paths.ensure_layout().unwrap();
        let db = Database::open(&paths.db_path()).unwrap();
        let target = base.path().join("test.onb");
        db.lock_conn()
            .unwrap()
            .execute_batch(
                "INSERT INTO app_settings VALUES ('local_api_enabled','true',1);
             INSERT INTO work_history VALUES ('pending','{\"phase\":\"running\"}');",
            )
            .unwrap();
        let secret = RedactedSecret::new("example passphrase");
        fs::write(paths.profiles_dir().join("sample"), "hello").unwrap();
        assert!(save(&paths, &db, &target, &secret, &|| true).is_err());
        assert!(!target.exists());
        save(&paths, &db, &target, &secret, &|| false).unwrap();
        let id = uuid::Uuid::new_v4();
        let dest = base.path().join(format!("Onigiri-{id}"));
        assert!(restore(
            &paths,
            &target,
            base.path(),
            &RedactedSecret::new("wrong"),
            id,
            &|| false
        )
        .is_err());
        assert!(!dest.exists());
        restore(&paths, &target, base.path(), &secret, id, &|| false).unwrap();
        assert_eq!(fs::read(dest.join("profiles/sample")).unwrap(), b"hello");
        let copy = Connection::open(dest.join("db/manager.db")).unwrap();
        for query in [
            "SELECT count(*) FROM app_settings WHERE key='local_api_enabled'",
            "SELECT count(*) FROM work_history",
        ] {
            assert_eq!(
                copy.query_row(query, [], |r| r.get::<_, i64>(0)).unwrap(),
                0
            );
        }
        drop(copy);
        assert!(restore(&paths, &target, base.path(), &secret, id, &|| false).is_err());
        assert!(save(
            &paths,
            &db,
            &paths.root().join("test.onb"),
            &secret,
            &|| false
        )
        .is_err());
    }
}
