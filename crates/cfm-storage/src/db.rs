use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use cfm_domain::error::{AppError, ErrorCode};
use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior};

#[derive(Debug, Clone, Copy)]
pub(crate) struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "0001_init",
        sql: include_str!("migrations/0001_init.sql"),
    },
    Migration {
        version: 2,
        name: "0002_profile_avatar_icon",
        sql: include_str!("migrations/0002_profile_avatar_icon.sql"),
    },
    Migration {
        version: 3,
        name: "0003_dual_core_and_ext_hashes",
        sql: include_str!("migrations/0003_dual_core_and_ext_hashes.sql"),
    },
    Migration {
        version: 4,
        name: "0004_agent_firewall_and_blind_vault",
        sql: include_str!("migrations/0004_agent_firewall_and_blind_vault.sql"),
    },
    Migration {
        version: 5,
        name: "0005_browser_theme_color",
        sql: include_str!("migrations/0005_browser_theme_color.sql"),
    },
    Migration {
        version: 6,
        name: "0006_clear_on_exit",
        sql: include_str!("migrations/0006_clear_on_exit.sql"),
    },
    Migration {
        version: 7,
        name: "0007_workspace",
        sql: include_str!("migrations/0007_workspace.sql"),
    },
];

pub struct Database {
    conn: Arc<Mutex<Connection>>,
    trash_fs_lock: Arc<Mutex<()>>,
    db_path: Option<PathBuf>,
    // Drop after the SQLite connection, including its last WAL checkpoint.
    _recovery_guard: Option<fs::File>,
}

impl Database {
    /// Opens a file-backed SQLite database in WAL mode with `synchronous=FULL`,
    /// `foreign_keys=ON`, `busy_timeout=5000`, and applies all pending migrations.
    pub fn open(db_path: &Path) -> Result<Self, AppError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|_| {
                AppError::new(ErrorCode::DataRootUnwritable)
                    .with_param("path", parent.display().to_string())
            })?;
        }

        let guard = crate::recovery::guard_open(db_path)?;
        let mut conn = Connection::open(db_path)
            .map_err(|_| AppError::new(ErrorCode::DatabaseError).with_param("operation", "open"))?;
        Self::configure_pragmas(&conn)?;
        Self::apply_migrations_with(&mut conn, MIGRATIONS)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            trash_fs_lock: Arc::new(Mutex::new(())),
            db_path: Some(db_path.to_path_buf()),
            _recovery_guard: Some(guard),
        })
    }

    /// Opens an isolated in-memory SQLite database with full PRAGMAs and migrations applied.
    pub fn open_in_memory() -> Result<Self, AppError> {
        let mut conn = Connection::open_in_memory().map_err(|_| {
            AppError::new(ErrorCode::DatabaseError).with_param("operation", "open_in_memory")
        })?;
        Self::configure_pragmas(&conn)?;
        Self::apply_migrations_with(&mut conn, MIGRATIONS)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            trash_fs_lock: Arc::new(Mutex::new(())),
            db_path: None,
            _recovery_guard: None,
        })
    }

    fn configure_pragmas(conn: &Connection) -> Result<(), AppError> {
        // Order matters: busy_timeout MUST run first so journal_mode=WAL waits cleanly
        // under contention, and foreign_keys=ON MUST execute outside any transaction.
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;\n\
             PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = FULL;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA cache_size = -16384;\n\
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(|_| {
            AppError::new(ErrorCode::DatabaseError).with_param("operation", "configure_pragmas")
        })
    }

    pub(crate) fn apply_migrations_with(
        conn: &mut Connection,
        migrations: &[Migration],
    ) -> Result<(), AppError> {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(|_| {
                AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "init")
            })?;

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS _schema_migrations (\n\
                 version INTEGER PRIMARY KEY,\n\
                 applied_at INTEGER NOT NULL\n\
             );",
        )
        .map_err(|_| {
            AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "0")
        })?;

        let applied: BTreeSet<i64> = {
            let mut stmt = tx
                .prepare("SELECT version FROM _schema_migrations")
                .map_err(|_| {
                    AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "0")
                })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, i64>(0))
                .map_err(|_| {
                    AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "0")
                })?;
            let mut set = BTreeSet::new();
            for row in rows {
                set.insert(row.map_err(|_| {
                    AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "0")
                })?);
            }
            set
        };

        let mut sorted: Vec<Migration> = migrations.to_vec();
        sorted.sort_by_key(|m| m.version);

        for m in sorted {
            if applied.contains(&m.version) {
                continue;
            }
            tracing::debug!(
                version = m.version,
                name = m.name,
                "applying SQLite migration"
            );
            tx.execute_batch(m.sql).map_err(|_| {
                AppError::new(ErrorCode::DatabaseMigrationFailed)
                    .with_param("version", m.version.to_string())
            })?;
            tx.execute(
                "INSERT INTO _schema_migrations (version, applied_at) VALUES (?1, ?2)",
                (m.version, Utc::now().timestamp_millis()),
            )
            .map_err(|_| {
                AppError::new(ErrorCode::DatabaseMigrationFailed)
                    .with_param("version", m.version.to_string())
            })?;
        }

        tx.commit().map_err(|_| {
            AppError::new(ErrorCode::DatabaseMigrationFailed).with_param("version", "commit")
        })?;

        Ok(())
    }

    pub fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, AppError> {
        self.conn.lock().map_err(|_| {
            AppError::new(ErrorCode::DatabaseError).with_param("operation", "lock_connection")
        })
    }

    /// Acquires the process-wide Trash FS+DB transition lock for this `Database` instance.
    ///
    /// Lock ordering invariant: callers MUST acquire `lock_trash_fs()` BEFORE `lock_conn()`,
    /// and MUST NEVER acquire `lock_trash_fs()` while holding `lock_conn()`.
    pub fn lock_trash_fs(&self) -> Result<MutexGuard<'_, ()>, AppError> {
        self.trash_fs_lock.lock().map_err(|_| {
            AppError::new(ErrorCode::DatabaseError).with_param("operation", "lock_trash_fs")
        })
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn file_backed_database_configures_pragmas_and_creates_all_12_tables_and_6_indexes() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("db").join("manager.db");

        let db = Database::open(&db_path).unwrap();
        let conn = db.lock_conn().unwrap();

        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

        let synchronous: i64 = conn
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
        assert_eq!(synchronous, 2); // FULL

        let foreign_keys: i64 = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1);

        let busy_timeout: i64 = conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000);

        let tables: BTreeSet<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();

        for expected in [
            "_schema_migrations",
            "groups",
            "tags",
            "proxies",
            "profiles",
            "profile_fingerprints",
            "profile_accounts",
            "profile_tags",
            "extensions",
            "profile_extensions",
            "profile_leases",
            "kernels",
            "app_settings",
        ] {
            assert!(tables.contains(expected), "missing table {expected}");
        }

        let indexes: BTreeSet<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();

        for expected_idx in [
            "idx_profiles_group_id",
            "idx_profiles_proxy_id",
            "idx_profiles_deleted_at",
            "idx_profile_accounts_profile_id",
            "idx_proxies_deleted_at",
            "idx_extensions_addon_id",
        ] {
            assert!(
                indexes.contains(expected_idx),
                "missing index {expected_idx}"
            );
        }

        drop(conn);
        drop(db);

        // Re-opening is idempotent
        let reopened = Database::open(&db_path).unwrap();
        let conn2 = reopened.lock_conn().unwrap();
        let applied_count: i64 = conn2
            .query_row("SELECT COUNT(*) FROM _schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(applied_count, MIGRATIONS.len() as i64);
    }

    #[test]
    fn migration_v2_adds_nullable_avatar_icon_preserving_existing_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        Database::configure_pragmas(&conn).unwrap();
        Database::apply_migrations_with(&mut conn, &MIGRATIONS[..1]).unwrap();
        conn.execute(
            "INSERT INTO profiles (id, name, created_at, updated_at) VALUES ('p-legacy', 'Legacy', 1, 1)",
            [],
        )
        .unwrap();

        Database::apply_migrations_with(&mut conn, MIGRATIONS).unwrap();
        let avatar_icon: Option<String> = conn
            .query_row(
                "SELECT avatar_icon FROM profiles WHERE id = 'p-legacy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(avatar_icon, None);
        let color: Option<String> = conn
            .query_row(
                "SELECT browser_theme_color FROM profiles WHERE id = 'p-legacy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(color, None);
        let cleanup: String = conn
            .query_row(
                "SELECT clear_on_exit_json FROM profiles WHERE id = 'p-legacy'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<cfm_domain::models::ClearOnExit>(&cleanup).unwrap(),
            Default::default()
        );
    }

    #[test]
    fn migration_v2_to_v3_adds_dual_core_columns_backfills_chromium_and_is_idempotent() {
        let mut conn = Connection::open_in_memory().unwrap();
        Database::configure_pragmas(&conn).unwrap();
        Database::apply_migrations_with(&mut conn, &MIGRATIONS[..2]).unwrap();

        conn.execute(
            "INSERT INTO profiles (id, name, created_at, updated_at) VALUES ('p-cfx', 'Camoufox', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profile_fingerprints (profile_id, engine_type, preset_id, target_os, hardware_json, network_policy_json, pinned_at, updated_at) \
             VALUES ('p-cfx', 'camoufox', 'win11', 'windows', '{}', '{}', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles (id, name, created_at, updated_at) VALUES ('p-chr', 'Chromium', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profile_fingerprints (profile_id, engine_type, preset_id, target_os, hardware_json, network_policy_json, pinned_at, updated_at) \
             VALUES ('p-chr', 'chromium', 'win11', 'windows', '{}', '{}', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO kernels (version, firefox_major, dir_rel_path, sha256, source, is_active, installed_at) \
             VALUES ('159.0', 159, 'kernels/159.0', 'abc', 'github', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO extensions (id, addon_id, name, version, dir_rel_path, created_at, updated_at) \
             VALUES ('e1', 'ext@test', 'Ext', '1.0', 'extensions/e1', 1, 1)",
            [],
        )
        .unwrap();

        Database::apply_migrations_with(&mut conn, MIGRATIONS).unwrap();
        // Re-applying migrations is strictly idempotent.
        Database::apply_migrations_with(&mut conn, MIGRATIONS).unwrap();

        let (cfx_engine, cfx_cdp): (String, i64) = conn
            .query_row(
                "SELECT engine_kind, cdp_enabled FROM profiles WHERE id = 'p-cfx'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(cfx_engine, "camoufox");
        assert_eq!(cfx_cdp, 0);

        let (chr_engine, chr_cdp): (String, i64) = conn
            .query_row(
                "SELECT engine_kind, cdp_enabled FROM profiles WHERE id = 'p-chr'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(chr_engine, "chromium");
        assert_eq!(chr_cdp, 0);

        let k_engine: String = conn
            .query_row(
                "SELECT engine_kind FROM kernels WHERE version = '159.0'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(k_engine, "camoufox");

        let (e_engine, e_xpi, e_tree, e_strict): (String, Option<String>, Option<String>, i64) = conn
            .query_row(
                "SELECT engine_kind, xpi_sha256, tree_sha256, strict_integrity FROM extensions WHERE id = 'e1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(e_engine, "camoufox");
        assert_eq!(e_xpi, None);
        assert_eq!(e_tree, None);
        assert_eq!(e_strict, 0);

        // cdp_port CHECK constraint rejects 0 and 65536
        assert!(conn
            .execute(
                "INSERT INTO profile_leases (profile_id, pid, process_start_time, cdp_port, acquired_at, heartbeat_at) \
                 VALUES ('p-chr', 100, 1, 0, 1, 1)",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO profile_leases (profile_id, pid, process_start_time, cdp_port, acquired_at, heartbeat_at) \
                 VALUES ('p-chr', 100, 1, 65536, 1, 1)",
                [],
            )
            .is_err());
        conn.execute(
            "INSERT INTO profile_leases (profile_id, pid, process_start_time, cdp_port, acquired_at, heartbeat_at) \
             VALUES ('p-chr', 100, 1, 9222, 1, 1)",
            [],
        )
        .unwrap();
    }

    #[test]
    fn failing_migration_rolls_back_atomically() {
        let db = Database::open_in_memory().unwrap();
        let mut conn = db.lock_conn().unwrap();

        let bad_migrations = [
            MIGRATIONS[0],
            MIGRATIONS[1],
            MIGRATIONS[2],
            Migration {
                version: 99,
                name: "0099_broken",
                sql: "CREATE TABLE partial_should_rollback (id INTEGER PRIMARY KEY);\n\
                      THIS IS INVALID SQL SYNTAX;",
            },
        ];

        let err = Database::apply_migrations_with(&mut conn, &bad_migrations).unwrap_err();
        assert_eq!(err.code, ErrorCode::DatabaseMigrationFailed);
        assert_eq!(err.params.get("version").map(String::as_str), Some("99"));

        let partial_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'partial_should_rollback'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(partial_exists, 0);

        let v99_recorded: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM _schema_migrations WHERE version = 99",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v99_recorded, 0);
    }

    #[test]
    fn check_constraints_enforce_domain_invariants() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.lock_conn().unwrap();

        // Invalid proxy protocol
        assert!(conn
            .execute(
                "INSERT INTO proxies (id, name, protocol, host, port, created_at, updated_at) \
                 VALUES ('p1', 'bad', 'ftp', '1.2.3.4', 8080, 1, 1)",
                [],
            )
            .is_err());

        // Invalid port 0 and 70000
        assert!(conn
            .execute(
                "INSERT INTO proxies (id, name, protocol, host, port, created_at, updated_at) \
                 VALUES ('p2', 'bad', 'http', '1.2.3.4', 0, 1, 1)",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO proxies (id, name, protocol, host, port, created_at, updated_at) \
                 VALUES ('p3', 'bad', 'http', '1.2.3.4', 70000, 1, 1)",
                [],
            )
            .is_err());

        // Invalid health_status
        assert!(conn
            .execute(
                "INSERT INTO proxies (id, name, protocol, host, port, health_status, created_at, updated_at) \
                 VALUES ('p4', 'bad', 'http', '1.2.3.4', 8080, 'broken', 1, 1)",
                [],
            )
            .is_err());

        // Insert valid profile for FK children
        conn.execute(
            "INSERT INTO profiles (id, name, created_at, updated_at) VALUES ('prof1', 'P', 1, 1)",
            [],
        )
        .unwrap();

        // Invalid target_os
        assert!(conn
            .execute(
                "INSERT INTO profile_fingerprints (profile_id, preset_id, target_os, hardware_json, network_policy_json, pinned_at, updated_at) \
                 VALUES ('prof1', 'x', 'freebsd', '{}', '{}', 1, 1)",
                [],
            )
            .is_err());

        // Invalid totp_algorithm
        assert!(conn
            .execute(
                "INSERT INTO profile_accounts (id, profile_id, service_label, username_or_email, totp_algorithm, created_at, updated_at) \
                 VALUES ('a1', 'prof1', 'Google', 'u@g.com', 'MD5', 1, 1)",
                [],
            )
            .is_err());
    }

    #[test]
    fn migration_v3_to_v4_adds_agent_keys_audit_logs_and_account_blind_fields() {
        let mut conn = Connection::open_in_memory().unwrap();
        Database::configure_pragmas(&conn).unwrap();
        Database::apply_migrations_with(&mut conn, &MIGRATIONS[..3]).unwrap();

        conn.execute(
            "INSERT INTO profiles (id, name, created_at, updated_at) VALUES ('p1', 'Legacy', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profile_accounts (id, profile_id, service_label, username_or_email, created_at, updated_at) \
             VALUES ('a1', 'p1', 'GitHub', 'dev@example.com', 1, 1)",
            [],
        )
        .unwrap();

        Database::apply_migrations_with(&mut conn, MIGRATIONS).unwrap();
        // Idempotent re-run
        Database::apply_migrations_with(&mut conn, MIGRATIONS).unwrap();

        let (site_origin, pwd_enc): (Option<String>, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT site_origin, password_enc FROM profile_accounts WHERE id = 'a1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(site_origin, None);
        assert_eq!(pwd_enc, None);

        // CHECK constraints on agent_keys and security_audit_logs enforced
        assert!(conn
            .execute(
                "INSERT INTO agent_keys (id, name, key_prefix, key_hash_sha256, rate_limit_rpm, created_at, updated_at) \
                 VALUES ('k1', 'bad', 'oni_ak_', 'hash1', 0, 1, 1)",
                [],
            )
            .is_err());
        assert!(conn
            .execute(
                "INSERT INTO security_audit_logs (created_at, actor_type, action, decision) \
                 VALUES (1, 'unknown_actor', 'test', 'allow')",
                [],
            )
            .is_err());
    }
}
