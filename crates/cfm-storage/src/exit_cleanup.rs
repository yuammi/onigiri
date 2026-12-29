//! Post-exit cleanup for one managed browser directory. The caller retains
//! profile.lock throughout, including while recovering a detached session.
use std::{fs, io::ErrorKind, path::Path, time::Duration};

use cfm_domain::models::{ClearOnExit, EngineKind};
use cfm_domain::{AppError, AppResult, ErrorCode};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use uuid::Uuid;

use crate::zip_safe::{
    ensure_contained_non_symlink_dir, ensure_no_symlink_components, outside_data_root_error,
};
use crate::DataRootPaths;

fn cleanup_error(category: &str) -> AppError {
    AppError::new(ErrorCode::IoError)
        .with_param("operation", "clear_on_exit")
        .with_param("category", category.to_owned())
}

/// Clear only selected browser stores, never a complete profile. A failure in
/// one category should not prevent the others from being attempted.
pub fn clear_on_exit_locked(
    paths: &DataRootPaths,
    profile_id: Uuid,
    engine: EngineKind,
    policy: ClearOnExit,
    _profile_lock: &fs::File,
) -> AppResult<()> {
    if policy == ClearOnExit::default() {
        return Ok(());
    }
    let dir = paths.profile_browser_data_dir(profile_id);
    let rel = format!("profiles/{profile_id}/browser_data");
    ensure_no_symlink_components(paths.root(), Path::new(&rel))?;
    ensure_contained_non_symlink_dir(paths, &dir, &rel, false)?;
    let mut result = Ok(());
    let mut attempt = |name: &str, outcome: AppResult<()>| {
        if outcome.is_err() && result.is_ok() {
            result = Err(cleanup_error(name));
        }
    };
    if policy.cookies {
        match engine {
            EngineKind::Camoufox => attempt(
                "cookies",
                edit_store(paths, &rel, "cookies.sqlite", |tx| {
                    tx.execute_batch("DELETE FROM moz_cookies")
                }),
            ),
            EngineKind::Chromium => {
                for file in ["Default/Network/Cookies", "Default/Cookies"] {
                    attempt(
                        "cookies",
                        edit_store(paths, &rel, file, |tx| {
                            tx.execute_batch("DELETE FROM cookies")
                        }),
                    );
                }
            }
        }
    }
    if policy.history {
        match engine {
            EngineKind::Camoufox => attempt(
                "history",
                edit_store(paths, &rel, "places.sqlite", clear_places),
            ),
            EngineKind::Chromium => attempt(
                "history",
                edit_store(paths, &rel, "Default/History", clear_history),
            ),
        }
    }
    if policy.cache {
        attempt(
            "cache",
            crate::disk::clean_cache_locked(
                paths,
                profile_id,
                engine,
                crate::disk::CacheScope::OnExit,
            )
            .and_then(|stats| {
                if stats.skipped_paths.is_empty() {
                    Ok(())
                } else {
                    Err(cleanup_error("cache"))
                }
            }),
        );
    }
    result
}

fn edit_store(
    paths: &DataRootPaths,
    rel: &str,
    file: &str,
    edit: fn(&Transaction<'_>) -> rusqlite::Result<()>,
) -> AppResult<()> {
    // SQLite can touch journal sidecars even on open. Reject aliases first
    // and never create missing databases or traverse an imported symlink.
    let base = format!("{rel}/{file}");
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let name = format!("{base}{suffix}");
        let path = paths.root().join(&name);
        ensure_no_symlink_components(paths.root(), Path::new(&name))?;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound && suffix.is_empty() => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_file() && paths.to_relative_path(&path)? == name =>
            {
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                    return Err(outside_data_root_error());
                }
            }
            _ => return Err(outside_data_root_error()),
        }
    }
    let write = || -> rusqlite::Result<()> {
        let mut db = Connection::open_with_flags(
            paths.root().join(base),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_millis(500))?;
        // Imported browser stores must not redirect a deletion to other tables.
        db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
            false,
        )?;
        db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY,
            false,
        )?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA secure_delete=ON;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        edit(&tx)?;
        tx.commit()
    };
    write().map_err(|_| cleanup_error("database"))
}

// History and bookmarks share places.sqlite. Keep bookmarked, annotated and
// otherwise referenced pages and reset their visit metadata in place.
fn clear_places(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch("DELETE FROM moz_historyvisits")?;
    for table in [
        "moz_inputhistory",
        "moz_places_metadata",
        "moz_places_metadata_search_queries",
    ] {
        clear_optional_table(tx, table)?;
    }
    tx.execute_batch(
        "DELETE FROM moz_places WHERE foreign_count = 0
           AND NOT EXISTS (SELECT 1 FROM moz_bookmarks WHERE fk = moz_places.id)
           AND NOT EXISTS (SELECT 1 FROM moz_annos WHERE place_id = moz_places.id);
         UPDATE moz_places SET visit_count = 0, last_visit_date = NULL, typed = 0, frecency = -1;",
    )?;
    if tx.table_exists(None, "moz_origins")? {
        tx.execute_batch(
            "DELETE FROM moz_origins WHERE id NOT IN
            (SELECT origin_id FROM moz_places WHERE origin_id IS NOT NULL)",
        )?;
    }
    Ok(())
}

// Chromium also stores the downloads list in History. Retain it and its
// associated URL chains as well as the browser's schema/version metadata.
fn clear_history(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    for table in [
        "keyword_search_terms",
        "visit_source",
        "context_annotations",
        "content_annotations",
        "clusters_and_visits",
        "cluster_keywords",
        "clusters",
        "segment_usage",
        "segments",
        "visited_links",
        "visit_annotations",
        "history_sync_metadata",
        "duplicate_visits",
    ] {
        clear_optional_table(tx, table)?;
    }
    tx.execute_batch("DELETE FROM visits; DELETE FROM urls;")
}

fn clear_optional_table(tx: &Transaction<'_>, table: &str) -> rusqlite::Result<()> {
    if tx.table_exists(None, table)? {
        // Only internal table names from the two lists above.
        tx.execute(&format!("DELETE FROM {table}"), [])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(dir: &Path, name: &str, schema: &str) -> Connection {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(schema).unwrap();
        conn
    }

    fn rows(db: &Connection, table: &str) -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn each_exit_category_is_independent_for_both_engines() {
        for engine in [EngineKind::Chromium, EngineKind::Camoufox] {
            for mask in 0..8 {
                let temp = tempfile::tempdir().unwrap();
                let paths = DataRootPaths::new(temp.path().into());
                let id = Uuid::new_v4();
                let dir = paths.profile_browser_data_dir(id);
                let chrome = engine == EngineKind::Chromium;
                let (cookie_path, table, cache) = if chrome {
                    ("Default/Network/Cookies", "cookies", "Default/Cache")
                } else {
                    ("cookies.sqlite", "moz_cookies", "cache2")
                };
                let cookies = seed(
                    &dir,
                    cookie_path,
                    &format!("CREATE TABLE {table}(value); INSERT INTO {table} VALUES (1);
                        CREATE TABLE unrelated(id); INSERT INTO unrelated VALUES (1);
                        CREATE TRIGGER extra AFTER DELETE ON {table} BEGIN DELETE FROM unrelated; END;"),
                );
                let history = if chrome {
                    seed(&dir, "Default/History", "CREATE TABLE visits(id); CREATE TABLE urls(id);
                    CREATE TABLE downloads(id); INSERT INTO visits VALUES(1); INSERT INTO urls VALUES(1);
                    INSERT INTO downloads VALUES(1);")
                } else {
                    seed(&dir, "places.sqlite", "CREATE TABLE moz_historyvisits(id);
                    CREATE TABLE moz_origins(id); INSERT INTO moz_origins VALUES(1),(2);
                    CREATE TABLE moz_places(id, foreign_count, visit_count, typed, last_visit_date, frecency, origin_id);
                    INSERT INTO moz_places VALUES (1,0,1,1,1,100,1),(2,1,1,1,1,100,2);
                    CREATE TABLE moz_bookmarks(fk); INSERT INTO moz_bookmarks VALUES(2);
                    CREATE TABLE moz_annos(place_id); INSERT INTO moz_historyvisits VALUES(1);")
                };
                let lock = fs::File::create(paths.profile_lock_path(id)).unwrap();
                lock.try_lock().unwrap();
                fs::create_dir_all(dir.join(cache)).unwrap();
                let asset = dir.join(cache).join("cached-resource");
                fs::write(&asset, "asset").unwrap();
                fs::write(dir.join("logins.json"), "keep").unwrap();
                let keep = [
                    "Default/Service Worker/CacheStorage",
                    "Profile 1/Cache",
                    "Crashpad",
                    "crashes",
                ];
                for path in keep {
                    fs::create_dir_all(dir.join(path)).unwrap();
                    fs::write(dir.join(path).join("data"), "keep").unwrap();
                }
                let policy = ClearOnExit {
                    cookies: mask & 1 != 0,
                    history: mask & 2 != 0,
                    cache: mask & 4 != 0,
                };
                clear_on_exit_locked(&paths, id, engine, policy, &lock).unwrap();
                assert_eq!(rows(&cookies, table), i64::from(!policy.cookies));
                assert_eq!(rows(&cookies, "unrelated"), 1);
                for path in keep {
                    assert!(dir.join(path).join("data").is_file());
                }
                assert_eq!(
                    rows(
                        &history,
                        if chrome {
                            "visits"
                        } else {
                            "moz_historyvisits"
                        }
                    ),
                    i64::from(!policy.history)
                );
                if chrome {
                    assert_eq!(rows(&history, "urls"), i64::from(!policy.history));
                    assert_eq!(rows(&history, "downloads"), 1);
                } else {
                    assert_eq!(rows(&history, "moz_bookmarks"), 1);
                    assert_eq!(
                        rows(&history, "moz_origins"),
                        1 + i64::from(!policy.history)
                    );
                    assert_eq!(rows(&history, "moz_places"), 1 + i64::from(!policy.history));
                }
                assert_eq!(asset.exists(), !policy.cache);
                assert_eq!(fs::read_to_string(dir.join("logins.json")).unwrap(), "keep");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn linked_cookie_sidecar_is_rejected_and_history_still_runs() {
        let temp = tempfile::tempdir().unwrap();
        let paths = DataRootPaths::new(temp.path().into());
        let id = Uuid::new_v4();
        let dir = paths.profile_browser_data_dir(id);
        let db = seed(
            &dir,
            "Default/Cookies",
            "CREATE TABLE cookies(id); INSERT INTO cookies VALUES(1);",
        );
        let history = seed(
            &dir,
            "Default/History",
            "CREATE TABLE visits(id); CREATE TABLE urls(id); INSERT INTO visits VALUES(1);",
        );
        let lock = fs::File::create(paths.profile_lock_path(id)).unwrap();
        lock.try_lock().unwrap();
        std::os::unix::fs::symlink(paths.root().join("other"), dir.join("Default/Cookies-wal"))
            .unwrap();
        let policy = ClearOnExit {
            cookies: true,
            history: true,
            cache: false,
        };
        assert!(clear_on_exit_locked(&paths, id, EngineKind::Chromium, policy, &lock).is_err());
        assert_eq!(rows(&db, "cookies"), 1);
        assert_eq!(rows(&history, "visits"), 0);
        assert!(!paths.root().join("other").exists());
    }
}
