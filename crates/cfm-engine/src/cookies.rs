//! Schema-adaptive native Firefox `cookies.sqlite` engine (Gecko v17 DDL + legacy v10–v15
//! adaptation), JSON/Netscape parsing & formatting, WAL checkpointing, and atomic `.bak`
//! rollback (`F032`).

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use cfm_domain::models::{CookieFormat, CookieImportMode, CookieImportStats};
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use rusqlite::{
    params_from_iter, types::Value as SqlValue, Connection, OpenFlags, TransactionBehavior,
};
use serde_json::{json, Map, Value};

/// Gecko v17 `cookies.sqlite` user version (Firefox 130+ / Camoufox v159).
pub const FIREFOX_COOKIES_SCHEMA_VERSION: i64 = 17;

/// Upper lifetime cap enforced by Gecko v14+ (400 days in seconds).
pub const MAX_COOKIE_LIFETIME_SECS: i64 = 400 * 86_400;

/// Synthetic future lifetime assigned to imported session cookies (90 days in seconds).
pub const DEFAULT_SESSION_COOKIE_LIFETIME_SECS: i64 = 90 * 86_400;

pub const SAMESITE_NONE: i32 = 0;
pub const SAMESITE_LAX: i32 = 1;
pub const SAMESITE_STRICT: i32 = 2;
pub const SAMESITE_UNSET: i32 = 256;

pub const SCHEME_HTTP: i32 = 1;
pub const SCHEME_HTTPS: i32 = 2;
pub const SCHEME_HTTP_AND_HTTPS: i32 = 3;

const GECKO_V17_DDL: &str = r#"
PRAGMA user_version = 17;
CREATE TABLE moz_cookies (
    id INTEGER PRIMARY KEY,
    originAttributes TEXT NOT NULL DEFAULT '',
    name TEXT,
    value TEXT,
    host TEXT,
    path TEXT,
    expiry INTEGER,
    lastAccessed INTEGER,
    creationTime INTEGER,
    isSecure INTEGER,
    isHttpOnly INTEGER,
    inBrowserElement INTEGER DEFAULT 0,
    sameSite INTEGER DEFAULT 0,
    schemeMap INTEGER DEFAULT 0,
    isPartitionedAttributeSet INTEGER DEFAULT 0,
    updateTime INTEGER,
    CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
"#;

/// Normalized browser cookie record with redacted `Debug` implementation (never logs `value`).
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedCookie {
    pub name: String,
    pub value: String,
    pub host: String,
    pub path: String,
    pub expiry_secs: i64,
    pub is_secure: bool,
    pub is_http_only: bool,
    pub same_site: i32,
    pub origin_attributes: String,
    pub is_partitioned: bool,
}

impl fmt::Debug for NormalizedCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedCookie")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("host", &self.host)
            .field("path", &self.path)
            .field("expiry_secs", &self.expiry_secs)
            .field("is_secure", &self.is_secure)
            .field("is_http_only", &self.is_http_only)
            .field("same_site", &self.same_site)
            .field("origin_attributes", &self.origin_attributes)
            .field("is_partitioned", &self.is_partitioned)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct DetectedCookieSchema {
    expiry_in_ms: bool,
    has_origin_attributes: bool,
    has_base_domain: bool,
    has_in_browser_element: bool,
    has_same_site: bool,
    has_raw_same_site: bool,
    has_scheme_map: bool,
    has_is_partitioned: bool,
    has_update_time: bool,
    has_last_accessed: bool,
    has_creation_time: bool,
    has_is_secure: bool,
    has_is_http_only: bool,
}

/// Pure-`rusqlite` native Firefox `cookies.sqlite` importer/exporter.
pub struct FirefoxCookieStore;

impl FirefoxCookieStore {
    /// Parses JSON (Cookie-Editor, EditThisCookie, Playwright `storageState`) or Netscape
    /// `cookies.txt` into normalized cookies plus count of skipped invalid individual items.
    pub fn parse_cookies(
        format: CookieFormat,
        payload: &str,
        now_secs: i64,
    ) -> AppResult<(Vec<NormalizedCookie>, u32)> {
        match format {
            CookieFormat::Json => parse_json_cookies(payload, now_secs),
            CookieFormat::Netscape => parse_netscape_cookies(payload, now_secs),
        }
    }

    /// Formats normalized cookies into Cookie-Editor JSON or Netscape `cookies.txt`.
    pub fn format_cookies(format: CookieFormat, cookies: &[NormalizedCookie]) -> AppResult<String> {
        match format {
            CookieFormat::Json => format_json_cookies(cookies),
            CookieFormat::Netscape => Ok(format_netscape_cookies(cookies)),
        }
    }

    /// Imports cookies into `<browser_data_dir>/cookies.sqlite` with full payload validation
    /// first, WAL checkpointing, atomic `cookies.sqlite.bak` backup, and verbatim rollback
    /// on any SQLite/IO error.
    pub fn import_cookies(
        browser_data_dir: &Path,
        format: CookieFormat,
        mode: CookieImportMode,
        payload: &str,
    ) -> AppResult<CookieImportStats> {
        let now_secs = Utc::now().timestamp();
        let (cookies, skipped) = Self::parse_cookies(format, payload, now_secs)?;

        ensure_non_symlink_dir(browser_data_dir)?;

        let db_path = browser_data_dir.join("cookies.sqlite");
        let wal_path = browser_data_dir.join("cookies.sqlite-wal");
        let shm_path = browser_data_dir.join("cookies.sqlite-shm");
        let bak_path = browser_data_dir.join("cookies.sqlite.bak");
        let wal_bak_path = browser_data_dir.join("cookies.sqlite-wal.bak");

        for p in [&db_path, &wal_path, &shm_path, &bak_path, &wal_bak_path] {
            reject_symlink_or_non_file(p)?;
        }

        let existed_before = db_path.exists();
        let mut had_wal_bak = false;

        if existed_before {
            // Best-effort checkpoint before copying backup; if DB is corrupt, leave bytes untouched
            // so backup preserves exact pre-import file.
            if let Ok(conn) = Connection::open(&db_path) {
                let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }

            copy_file_synced(&db_path, &bak_path)?;
            if let Ok(meta) = fs::symlink_metadata(&wal_path) {
                if meta.is_file() && meta.len() > 0 {
                    copy_file_synced(&wal_path, &wal_bak_path)?;
                    had_wal_bak = true;
                }
            }
        }

        let import_result = apply_cookies_transaction(&db_path, mode, &cookies, skipped, now_secs);

        match import_result {
            Ok(stats) => {
                let _ = fs::remove_file(&bak_path);
                if had_wal_bak {
                    let _ = fs::remove_file(&wal_bak_path);
                }
                Ok(stats)
            }
            Err(err) => {
                // Connection is strictly dropped before rollback file operations (Windows safe)
                let _ = fs::remove_file(&wal_path);
                let _ = fs::remove_file(&shm_path);
                if existed_before {
                    if let Err(restore_err) = restore_backup_file(&bak_path, &db_path) {
                        tracing::error!(
                            reason = ?restore_err.kind(),
                            "failed to restore cookies.sqlite.bak after import error"
                        );
                    }
                    if had_wal_bak {
                        let _ = restore_backup_file(&wal_bak_path, &wal_path);
                    }
                } else {
                    let _ = fs::remove_file(&db_path);
                }
                Err(err)
            }
        }
    }

    /// Exports cookies from `<browser_data_dir>/cookies.sqlite` in strict read-only mode
    /// (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) with full symlink defense on
    /// `browser_data_dir`, `cookies.sqlite`, `cookies.sqlite-wal`, and `cookies.sqlite-shm`.
    /// Returns an empty JSON array or Netscape header without creating directories when
    /// `browser_data_dir` or `cookies.sqlite` does not yet exist.
    pub fn export_cookies(browser_data_dir: &Path, format: CookieFormat) -> AppResult<String> {
        match fs::symlink_metadata(browser_data_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "path")
                        .with_param("reason", "outside_data_root"));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Self::format_cookies(format, &[]);
            }
            Err(_) => return Err(cookie_db_error("dir_metadata_failed")),
        }

        let db_path = browser_data_dir.join("cookies.sqlite");
        let wal_path = browser_data_dir.join("cookies.sqlite-wal");
        let shm_path = browser_data_dir.join("cookies.sqlite-shm");
        for p in [&db_path, &wal_path, &shm_path] {
            reject_symlink_or_non_file(p)?;
        }

        match fs::symlink_metadata(&db_path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Self::format_cookies(format, &[]);
            }
            Err(_) => return Err(cookie_db_error("file_metadata_failed")),
        }

        let conn = open_cookies_readonly(&db_path, &wal_path, &shm_path)?;

        let Some(schema) = inspect_cookie_schema(&conn)? else {
            return Self::format_cookies(format, &[]);
        };

        let origin_expr = if schema.has_origin_attributes {
            "COALESCE(originAttributes, '')"
        } else {
            "''"
        };
        let secure_expr = if schema.has_is_secure {
            "COALESCE(isSecure, 0)"
        } else {
            "0"
        };
        let http_only_expr = if schema.has_is_http_only {
            "COALESCE(isHttpOnly, 0)"
        } else {
            "0"
        };
        let same_site_expr = if schema.has_same_site {
            "COALESCE(sameSite, 256)"
        } else {
            "256"
        };
        let partitioned_expr = if schema.has_is_partitioned {
            "COALESCE(isPartitionedAttributeSet, 0)"
        } else {
            "0"
        };

        let sql = format!(
            "SELECT COALESCE(name, ''), COALESCE(value, ''), COALESCE(host, ''), COALESCE(path, '/'), \
             COALESCE(expiry, 0), {secure_expr}, {http_only_expr}, {same_site_expr}, \
             {origin_expr}, {partitioned_expr} \
             FROM moz_cookies ORDER BY host ASC, path ASC, name ASC, id ASC"
        );

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| cookie_db_error("query_prepare_failed"))?;
        let rows = stmt
            .query_map([], |row| {
                let raw_expiry: i64 = row.get(4)?;
                let expiry_secs = if schema.expiry_in_ms {
                    raw_expiry / 1_000
                } else {
                    raw_expiry
                };
                let is_secure: i64 = row.get(5)?;
                let is_http_only: i64 = row.get(6)?;
                let same_site: i32 = row.get(7)?;
                let is_partitioned: i64 = row.get(9)?;
                Ok(NormalizedCookie {
                    name: row.get(0)?,
                    value: row.get(1)?,
                    host: row.get(2)?,
                    path: row.get(3)?,
                    expiry_secs,
                    is_secure: is_secure != 0,
                    is_http_only: is_http_only != 0,
                    same_site,
                    origin_attributes: row.get(8)?,
                    is_partitioned: is_partitioned != 0,
                })
            })
            .map_err(|_| cookie_db_error("query_failed"))?;

        let mut cookies = Vec::new();
        for row in rows {
            let cookie = row.map_err(|_| cookie_db_error("row_decode_failed"))?;
            // Skip Firefox nameless/whitespace-only cookies so exported JSON round-trips cleanly
            // through `import_cookies` without relaxing the `L-012` import validation contract.
            if cookie.name.trim().is_empty() {
                continue;
            }
            cookies.push(cookie);
        }

        Self::format_cookies(format, &cookies)
    }
}

fn open_cookies_readonly(
    db_path: &Path,
    wal_path: &Path,
    shm_path: &Path,
) -> AppResult<Connection> {
    let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(db_path, ro_flags) {
        if conn.busy_timeout(std::time::Duration::from_secs(5)).is_ok()
            && conn.execute_batch("PRAGMA query_only = ON;").is_ok()
        {
            match conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0)) {
                Ok(_) => return Ok(conn),
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if matches!(
                        err.code,
                        rusqlite::ErrorCode::CannotOpen | rusqlite::ErrorCode::ReadOnly
                    ) =>
                {
                    drop(conn);
                }
                Err(_) => return Err(cookie_db_error("pragma_user_version_failed")),
            }
        }
    }

    // Fallback strictly for WAL-header DBs whose `-wal` & `-shm` sidecars are absent on disk
    // (e.g. cleanly closed WAL DB inside a read-only directory where SQLite cannot create `-shm`):
    // open via SQLite URI `immutable=1` without ever mutating disk or skipping active WAL frames.
    let wal_absent = matches!(
        fs::symlink_metadata(wal_path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );
    let shm_absent = matches!(
        fs::symlink_metadata(shm_path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound
    );
    if wal_absent && shm_absent {
        if let Some(uri) = build_sqlite_immutable_uri(db_path) {
            let uri_flags = OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let conn = Connection::open_with_flags(&uri, uri_flags)
                .map_err(|_| cookie_db_error("open_failed"))?;
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|_| cookie_db_error("pragma_failed"))?;
            conn.execute_batch("PRAGMA query_only = ON;")
                .map_err(|_| cookie_db_error("pragma_failed"))?;
            return Ok(conn);
        }
    }

    Err(cookie_db_error("open_failed"))
}

fn build_sqlite_immutable_uri(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let normalized = if cfg!(windows) {
        let mut win = raw.replace('\\', "/");
        if win.len() >= 2 && win.as_bytes()[0].is_ascii_alphabetic() && win.as_bytes()[1] == b':' {
            win.insert(0, '/');
        }
        win
    } else {
        raw.to_string()
    };
    let mut encoded = String::with_capacity(normalized.len() + 24);
    encoded.push_str("file:");
    for ch in normalized.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            '\\' => encoded.push_str("%5C"),
            _ => encoded.push(ch),
        }
    }
    encoded.push_str("?immutable=1");
    Some(encoded)
}

fn apply_cookies_transaction(
    db_path: &Path,
    mode: CookieImportMode,
    cookies: &[NormalizedCookie],
    skipped: u32,
    now_secs: i64,
) -> AppResult<CookieImportStats> {
    let mut conn = Connection::open(db_path).map_err(|_| cookie_db_error("open_failed"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|_| cookie_db_error("pragma_failed"))?;
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
        .map_err(|_| cookie_db_error("pragma_failed"))?;

    let schema = match inspect_cookie_schema(&conn)? {
        Some(existing) => existing,
        None => {
            conn.execute_batch(GECKO_V17_DDL)
                .map_err(|_| cookie_db_error("schema_init_failed"))?;
            inspect_cookie_schema(&conn)?.ok_or_else(|| cookie_db_error("schema_init_failed"))?
        }
    };

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| cookie_db_error("tx_begin_failed"))?;

    if mode == CookieImportMode::Replace {
        tx.execute("DELETE FROM moz_cookies", [])
            .map_err(|_| cookie_db_error("replace_delete_failed"))?;
    }

    let now_usec = now_secs.saturating_mul(1_000_000);
    let mut added = 0u32;
    let mut updated = 0u32;

    for cookie in cookies {
        let existing_id: Option<i64> = if schema.has_origin_attributes {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT id FROM moz_cookies \
                     WHERE name = ?1 AND host = ?2 AND path = ?3 AND originAttributes = ?4 \
                     LIMIT 1",
                )
                .map_err(|_| cookie_db_error("lookup_failed"))?;
            let mut rows = stmt
                .query(rusqlite::params![
                    cookie.name,
                    cookie.host,
                    cookie.path,
                    cookie.origin_attributes
                ])
                .map_err(|_| cookie_db_error("lookup_failed"))?;
            match rows.next().map_err(|_| cookie_db_error("lookup_failed"))? {
                Some(row) => Some(row.get(0).map_err(|_| cookie_db_error("lookup_failed"))?),
                None => None,
            }
        } else {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT id FROM moz_cookies WHERE name = ?1 AND host = ?2 AND path = ?3 LIMIT 1",
                )
                .map_err(|_| cookie_db_error("lookup_failed"))?;
            let mut rows = stmt
                .query(rusqlite::params![cookie.name, cookie.host, cookie.path])
                .map_err(|_| cookie_db_error("lookup_failed"))?;
            match rows.next().map_err(|_| cookie_db_error("lookup_failed"))? {
                Some(row) => Some(row.get(0).map_err(|_| cookie_db_error("lookup_failed"))?),
                None => None,
            }
        };

        let stored_expiry = if schema.expiry_in_ms {
            cookie.expiry_secs.saturating_mul(1_000)
        } else {
            cookie.expiry_secs
        };
        let scheme_map = if cookie.is_secure {
            SCHEME_HTTPS
        } else {
            SCHEME_HTTP_AND_HTTPS
        };
        let raw_same_site = if cookie.same_site == SAMESITE_UNSET {
            0
        } else {
            cookie.same_site
        };

        if let Some(id) = existing_id {
            let mut set_clauses: Vec<&str> = Vec::new();
            let mut values: Vec<SqlValue> = Vec::new();

            set_clauses.push("value = ?");
            values.push(SqlValue::Text(cookie.value.clone()));

            set_clauses.push("expiry = ?");
            values.push(SqlValue::Integer(stored_expiry));

            if schema.has_last_accessed {
                set_clauses.push("lastAccessed = ?");
                values.push(SqlValue::Integer(now_usec));
            }
            if schema.has_is_secure {
                set_clauses.push("isSecure = ?");
                values.push(SqlValue::Integer(i64::from(cookie.is_secure)));
            }
            if schema.has_is_http_only {
                set_clauses.push("isHttpOnly = ?");
                values.push(SqlValue::Integer(i64::from(cookie.is_http_only)));
            }
            if schema.has_in_browser_element {
                set_clauses.push("inBrowserElement = ?");
                values.push(SqlValue::Integer(0));
            }
            if schema.has_same_site {
                set_clauses.push("sameSite = ?");
                values.push(SqlValue::Integer(i64::from(cookie.same_site)));
            }
            if schema.has_raw_same_site {
                set_clauses.push("rawSameSite = ?");
                values.push(SqlValue::Integer(i64::from(raw_same_site)));
            }
            if schema.has_scheme_map {
                set_clauses.push("schemeMap = ?");
                values.push(SqlValue::Integer(i64::from(scheme_map)));
            }
            if schema.has_is_partitioned {
                set_clauses.push("isPartitionedAttributeSet = ?");
                values.push(SqlValue::Integer(i64::from(cookie.is_partitioned)));
            }
            if schema.has_update_time {
                set_clauses.push("updateTime = ?");
                values.push(SqlValue::Integer(now_usec));
            }
            if schema.has_base_domain {
                set_clauses.push("baseDomain = ?");
                values.push(SqlValue::Text(compute_legacy_base_domain(&cookie.host)));
            }

            values.push(SqlValue::Integer(id));
            let sql = format!(
                "UPDATE moz_cookies SET {} WHERE id = ?",
                set_clauses.join(", ")
            );
            tx.execute(&sql, params_from_iter(values))
                .map_err(|_| cookie_db_error("update_failed"))?;
            updated += 1;
        } else {
            let mut cols: Vec<&str> = Vec::new();
            let mut values: Vec<SqlValue> = Vec::new();

            if schema.has_origin_attributes {
                cols.push("originAttributes");
                values.push(SqlValue::Text(cookie.origin_attributes.clone()));
            }
            if schema.has_base_domain {
                cols.push("baseDomain");
                values.push(SqlValue::Text(compute_legacy_base_domain(&cookie.host)));
            }

            cols.push("name");
            values.push(SqlValue::Text(cookie.name.clone()));

            cols.push("value");
            values.push(SqlValue::Text(cookie.value.clone()));

            cols.push("host");
            values.push(SqlValue::Text(cookie.host.clone()));

            cols.push("path");
            values.push(SqlValue::Text(cookie.path.clone()));

            cols.push("expiry");
            values.push(SqlValue::Integer(stored_expiry));

            if schema.has_last_accessed {
                cols.push("lastAccessed");
                values.push(SqlValue::Integer(now_usec));
            }
            if schema.has_creation_time {
                cols.push("creationTime");
                values.push(SqlValue::Integer(now_usec));
            }
            if schema.has_is_secure {
                cols.push("isSecure");
                values.push(SqlValue::Integer(i64::from(cookie.is_secure)));
            }
            if schema.has_is_http_only {
                cols.push("isHttpOnly");
                values.push(SqlValue::Integer(i64::from(cookie.is_http_only)));
            }
            if schema.has_in_browser_element {
                cols.push("inBrowserElement");
                values.push(SqlValue::Integer(0));
            }
            if schema.has_same_site {
                cols.push("sameSite");
                values.push(SqlValue::Integer(i64::from(cookie.same_site)));
            }
            if schema.has_raw_same_site {
                cols.push("rawSameSite");
                values.push(SqlValue::Integer(i64::from(raw_same_site)));
            }
            if schema.has_scheme_map {
                cols.push("schemeMap");
                values.push(SqlValue::Integer(i64::from(scheme_map)));
            }
            if schema.has_is_partitioned {
                cols.push("isPartitionedAttributeSet");
                values.push(SqlValue::Integer(i64::from(cookie.is_partitioned)));
            }
            if schema.has_update_time {
                cols.push("updateTime");
                values.push(SqlValue::Integer(now_usec));
            }

            let placeholders = vec!["?"; cols.len()].join(", ");
            let sql = format!(
                "INSERT INTO moz_cookies ({}) VALUES ({})",
                cols.join(", "),
                placeholders
            );
            tx.execute(&sql, params_from_iter(values))
                .map_err(|_| cookie_db_error("insert_failed"))?;
            added += 1;
        }
    }

    tx.commit()
        .map_err(|_| cookie_db_error("tx_commit_failed"))?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    drop(conn);

    Ok(CookieImportStats {
        added,
        updated,
        skipped,
    })
}

fn inspect_cookie_schema(conn: &Connection) -> AppResult<Option<DetectedCookieSchema>> {
    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| cookie_db_error("pragma_user_version_failed"))?;

    let mut stmt = conn
        .prepare("PRAGMA table_info(moz_cookies)")
        .map_err(|_| cookie_db_error("table_info_failed"))?;
    let cols_iter = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|_| cookie_db_error("table_info_failed"))?;

    let mut cols = BTreeSet::new();
    for col in cols_iter {
        cols.insert(col.map_err(|_| cookie_db_error("table_info_failed"))?);
    }

    if cols.is_empty() {
        return Ok(None);
    }

    for required in ["name", "value", "host", "path", "expiry"] {
        if !cols.contains(required) {
            return Err(cookie_db_error("missing_required_columns"));
        }
    }

    let has_update_time = cols.contains("updateTime");
    let expiry_in_ms = user_version >= 16 || (user_version == 0 && has_update_time);

    Ok(Some(DetectedCookieSchema {
        expiry_in_ms,
        has_origin_attributes: cols.contains("originAttributes"),
        has_base_domain: cols.contains("baseDomain"),
        has_in_browser_element: cols.contains("inBrowserElement"),
        has_same_site: cols.contains("sameSite"),
        has_raw_same_site: cols.contains("rawSameSite"),
        has_scheme_map: cols.contains("schemeMap"),
        has_is_partitioned: cols.contains("isPartitionedAttributeSet"),
        has_update_time,
        has_last_accessed: cols.contains("lastAccessed"),
        has_creation_time: cols.contains("creationTime"),
        has_is_secure: cols.contains("isSecure"),
        has_is_http_only: cols.contains("isHttpOnly"),
    }))
}

fn parse_json_cookies(payload: &str, now_secs: i64) -> AppResult<(Vec<NormalizedCookie>, u32)> {
    let trimmed = payload.strip_prefix('\u{FEFF}').unwrap_or(payload).trim();
    if trimmed.is_empty() {
        return Err(invalid_cookie_format("json", "empty_payload"));
    }

    let root: Value =
        serde_json::from_str(trimmed).map_err(|_| invalid_cookie_format("json", "invalid_json"))?;

    let items = if let Some(arr) = root.as_array() {
        arr
    } else if let Some(arr) = root
        .as_object()
        .and_then(|o| o.get("cookies"))
        .and_then(Value::as_array)
    {
        arr
    } else {
        return Err(invalid_cookie_format(
            "json",
            "expected_array_or_storage_state",
        ));
    };

    let mut out = Vec::with_capacity(items.len());
    let mut skipped = 0u32;

    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(invalid_cookie_format("json", "cookie_entry_must_be_object"));
        };

        let Some(name_str) = obj.get("name").and_then(Value::as_str) else {
            return Err(invalid_cookie_format("json", "missing_name"));
        };
        if name_str.trim().is_empty() {
            return Err(invalid_cookie_format("json", "missing_name"));
        }
        let Some(domain_str) = obj
            .get("domain")
            .or_else(|| obj.get("host"))
            .and_then(Value::as_str)
        else {
            return Err(invalid_cookie_format("json", "missing_domain"));
        };
        if domain_str.trim().is_empty() {
            return Err(invalid_cookie_format("json", "missing_domain"));
        }
        let value_str = match obj.get("value") {
            Some(Value::String(s)) => s.as_str(),
            None | Some(Value::Null) => "",
            _ => return Err(invalid_cookie_format("json", "invalid_value")),
        };

        let path_str = match obj.get("path") {
            Some(Value::String(s)) => s.as_str(),
            None | Some(Value::Null) => "/",
            _ => return Err(invalid_cookie_format("json", "invalid_path")),
        };

        let host_only = match obj.get("hostOnly") {
            Some(Value::Bool(b)) => Some(*b),
            None | Some(Value::Null) => None,
            _ => return Err(invalid_cookie_format("json", "invalid_host_only")),
        };
        let is_secure = parse_bool_field(obj, &["secure", "isSecure"], "json")?;
        let is_http_only = parse_bool_field(obj, &["httpOnly", "isHttpOnly"], "json")?;
        let is_session = parse_bool_field(obj, &["session"], "json")?;
        let raw_expiry = parse_json_expiry(obj)?;
        let same_site = parse_json_same_site(obj.get("sameSite"))?;
        let origin_attributes = match obj.get("originAttributes") {
            Some(Value::String(s)) => s.clone(),
            None | Some(Value::Null) => String::new(),
            _ => return Err(invalid_cookie_format("json", "invalid_origin_attributes")),
        };
        let is_partitioned =
            parse_bool_field(obj, &["partitioned", "isPartitionedAttributeSet"], "json")?
                || obj.get("partitionKey").is_some_and(|v| !v.is_null());

        if has_control_chars(name_str)
            || has_control_chars(value_str)
            || has_control_chars(path_str)
        {
            skipped += 1;
            continue;
        }

        let Some(host) = normalize_cookie_host(domain_str, host_only) else {
            skipped += 1;
            continue;
        };

        let path = normalize_cookie_path(path_str);
        let expiry_secs = normalize_expiry_secs(raw_expiry, is_session, now_secs);

        out.push(NormalizedCookie {
            name: name_str.to_string(),
            value: value_str.to_string(),
            host,
            path,
            expiry_secs,
            is_secure,
            is_http_only,
            same_site,
            origin_attributes,
            is_partitioned,
        });
    }

    Ok((out, skipped))
}

fn parse_bool_field(obj: &Map<String, Value>, keys: &[&str], format: &str) -> AppResult<bool> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if val.is_null() {
                continue;
            }
            if let Some(b) = val.as_bool() {
                return Ok(b);
            }
            return Err(invalid_cookie_format(format, "invalid_boolean"));
        }
    }
    Ok(false)
}

fn parse_json_expiry(obj: &Map<String, Value>) -> AppResult<Option<i64>> {
    for key in ["expirationDate", "expires", "expiry"] {
        if let Some(val) = obj.get(key) {
            if val.is_null() {
                continue;
            }
            let Some(num) = val.as_f64() else {
                return Err(invalid_cookie_format("json", "invalid_expiry"));
            };
            if !num.is_finite() {
                return Err(invalid_cookie_format("json", "non_finite_expiry"));
            }
            let secs = if num > 1e11 {
                (num / 1_000.0).trunc() as i64
            } else {
                num.trunc() as i64
            };
            return Ok(Some(secs));
        }
    }
    Ok(None)
}

fn parse_json_same_site(val: Option<&Value>) -> AppResult<i32> {
    match val {
        None | Some(Value::Null) => Ok(SAMESITE_UNSET),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => Ok(SAMESITE_NONE),
            Some(1) => Ok(SAMESITE_LAX),
            Some(2) => Ok(SAMESITE_STRICT),
            Some(256) => Ok(SAMESITE_UNSET),
            _ => Err(invalid_cookie_format("json", "invalid_same_site")),
        },
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" | "unspecified" | "unset" => Ok(SAMESITE_UNSET),
            "none" | "no_restriction" => Ok(SAMESITE_NONE),
            "lax" => Ok(SAMESITE_LAX),
            "strict" => Ok(SAMESITE_STRICT),
            _ => Err(invalid_cookie_format("json", "invalid_same_site")),
        },
        _ => Err(invalid_cookie_format("json", "invalid_same_site")),
    }
}

fn parse_netscape_cookies(payload: &str, now_secs: i64) -> AppResult<(Vec<NormalizedCookie>, u32)> {
    let mut out = Vec::new();
    let mut skipped = 0u32;

    let payload = payload.strip_prefix('\u{FEFF}').unwrap_or(payload);
    for raw_line in payload.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Check `#HttpOnly_` BEFORE skipping `#` comment lines!
        let (is_http_only, body) = if let Some(rest) = line.strip_prefix("#HttpOnly_") {
            (true, rest)
        } else if trimmed.starts_with('#') {
            continue;
        } else {
            (false, line)
        };

        let cols: Vec<&str> = body.split('\t').collect();
        if cols.len() != 7 {
            return Err(invalid_cookie_format("netscape", "invalid_column_count"));
        }

        let domain_raw = cols[0];
        let include_subdomains = parse_netscape_bool(cols[1])?;
        let path_raw = cols[2];
        let is_secure = parse_netscape_bool(cols[3])?;
        let expiry_raw = parse_netscape_expiry(cols[4])?;
        let name = cols[5];
        let value = cols[6];

        if name.trim().is_empty()
            || has_control_chars(name)
            || has_control_chars(value)
            || has_control_chars(path_raw)
        {
            skipped += 1;
            continue;
        }

        let Some(host) = normalize_cookie_host(domain_raw, Some(!include_subdomains)) else {
            skipped += 1;
            continue;
        };

        let path = normalize_cookie_path(path_raw);
        let expiry_secs = normalize_expiry_secs(Some(expiry_raw), expiry_raw <= 0, now_secs);

        out.push(NormalizedCookie {
            name: name.to_string(),
            value: value.to_string(),
            host,
            path,
            expiry_secs,
            is_secure,
            is_http_only,
            same_site: SAMESITE_UNSET,
            origin_attributes: String::new(),
            is_partitioned: false,
        });
    }

    Ok((out, skipped))
}

fn parse_netscape_expiry(raw: &str) -> AppResult<i64> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse::<i64>() {
        return Ok(ts);
    }
    let num = trimmed
        .parse::<f64>()
        .map_err(|_| invalid_cookie_format("netscape", "invalid_expiry"))?;
    if !num.is_finite() {
        return Err(invalid_cookie_format("netscape", "invalid_expiry"));
    }
    let trunc = num.trunc();
    if trunc < (i64::MIN as f64) || trunc >= (i64::MAX as f64) {
        return Err(invalid_cookie_format("netscape", "invalid_expiry"));
    }
    Ok(trunc as i64)
}

fn parse_netscape_bool(raw: &str) -> AppResult<bool> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TRUE" => Ok(true),
        "FALSE" => Ok(false),
        _ => Err(invalid_cookie_format("netscape", "invalid_boolean")),
    }
}

fn format_json_cookies(cookies: &[NormalizedCookie]) -> AppResult<String> {
    let items: Vec<Value> = cookies
        .iter()
        .map(|c| {
            let same_site = match c.same_site {
                SAMESITE_NONE => "no_restriction",
                SAMESITE_LAX => "lax",
                SAMESITE_STRICT => "strict",
                _ => "unspecified",
            };
            let mut obj = Map::new();
            obj.insert("domain".into(), json!(c.host));
            obj.insert("name".into(), json!(c.name));
            obj.insert("value".into(), json!(c.value));
            obj.insert("path".into(), json!(c.path));
            obj.insert("expirationDate".into(), json!(c.expiry_secs));
            obj.insert("hostOnly".into(), json!(!c.host.starts_with('.')));
            obj.insert("httpOnly".into(), json!(c.is_http_only));
            obj.insert("secure".into(), json!(c.is_secure));
            obj.insert("session".into(), json!(false));
            obj.insert("sameSite".into(), json!(same_site));
            if !c.origin_attributes.is_empty() {
                obj.insert("originAttributes".into(), json!(c.origin_attributes));
            }
            if c.is_partitioned {
                obj.insert("partitioned".into(), json!(true));
            }
            Value::Object(obj)
        })
        .collect();

    serde_json::to_string_pretty(&items).map_err(|_| cookie_db_error("json_format_failed"))
}

fn format_netscape_cookies(cookies: &[NormalizedCookie]) -> String {
    let mut out = String::from("# Netscape HTTP Cookie File\n");
    for c in cookies {
        let prefix = if c.is_http_only { "#HttpOnly_" } else { "" };
        let include_subdomains = if c.host.starts_with('.') {
            "TRUE"
        } else {
            "FALSE"
        };
        let secure = if c.is_secure { "TRUE" } else { "FALSE" };
        out.push_str(prefix);
        out.push_str(&c.host);
        out.push('\t');
        out.push_str(include_subdomains);
        out.push('\t');
        out.push_str(&c.path);
        out.push('\t');
        out.push_str(secure);
        out.push('\t');
        out.push_str(&c.expiry_secs.to_string());
        out.push('\t');
        out.push_str(&c.name);
        out.push('\t');
        out.push_str(&c.value);
        out.push('\n');
    }
    out
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn normalize_cookie_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn normalize_expiry_secs(raw: Option<i64>, is_session: bool, now_secs: i64) -> i64 {
    let max_expiry = now_secs.saturating_add(MAX_COOKIE_LIFETIME_SECS);
    if is_session {
        return now_secs
            .saturating_add(DEFAULT_SESSION_COOKIE_LIFETIME_SECS)
            .min(max_expiry);
    }
    match raw {
        Some(ts) if ts > 0 => ts.min(max_expiry),
        _ => now_secs
            .saturating_add(DEFAULT_SESSION_COOKIE_LIFETIME_SECS)
            .min(max_expiry),
    }
}

/// Normalizes a cookie host enforcing leading-dot rules and ensuring IPv4, IPv6, and
/// `localhost` NEVER receive a leading `.`.
pub(crate) fn normalize_cookie_host(raw: &str, host_only: Option<bool>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || has_control_chars(trimmed)
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'#' | b'?' | b'@'))
    {
        return None;
    }

    let raw_had_leading_dot = trimmed.starts_with('.');
    let lower = trimmed.to_ascii_lowercase();
    let bare = lower.trim_start_matches('.').trim_end_matches('.');
    if bare.is_empty() || bare.contains("..") {
        return None;
    }

    // Check IPv6 (with or without square brackets) — reject leading-dot literals
    let unbracketed = bare
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(bare);
    if unbracketed.parse::<Ipv6Addr>().is_ok() {
        if raw_had_leading_dot {
            return None;
        }
        return Some(unbracketed.to_string());
    }

    // Check IPv4 and localhost — reject leading-dot literals and NEVER emit leading dot
    if bare.parse::<Ipv4Addr>().is_ok() || bare == "localhost" {
        if raw_had_leading_dot {
            return None;
        }
        return Some(bare.to_string());
    }

    // Reject stray colons or brackets on non-IPv6 domain names
    if bare.contains(':') || bare.contains('[') || bare.contains(']') {
        return None;
    }

    // Validate DNS label characters
    if bare.split('.').any(|label| label.is_empty()) {
        return None;
    }

    match host_only {
        Some(true) => Some(bare.to_string()),
        Some(false) => Some(format!(".{bare}")),
        None => {
            if raw_had_leading_dot {
                Some(format!(".{bare}"))
            } else {
                Some(bare.to_string())
            }
        }
    }
}

/// Computes `baseDomain` for legacy Firefox `cookies.sqlite` schemas (`user_version <= 10`).
pub(crate) fn compute_legacy_base_domain(host: &str) -> String {
    let bare = host
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string();

    if bare.is_empty()
        || bare == "localhost"
        || bare.parse::<Ipv4Addr>().is_ok()
        || bare.parse::<Ipv6Addr>().is_ok()
    {
        return bare;
    }

    let labels: Vec<&str> = bare.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return bare;
    }

    let suffix2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    const TWO_LEVEL_PUBLIC_SUFFIXES: &[&str] = &[
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
        "or.jp", "ac.jp", "go.jp", "com.cn", "net.cn", "org.cn", "gov.cn", "com.br", "net.br",
        "org.br", "com.hk", "com.tw", "org.tw", "com.sg", "co.kr", "or.kr", "co.in", "net.in",
        "org.in", "co.nz", "co.za", "com.mx", "com.ar", "com.tr", "com.ua", "com.pl", "com.vn",
        "co.id", "co.th", "com.my", "com.ph",
    ];

    if TWO_LEVEL_PUBLIC_SUFFIXES.contains(&suffix2.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

fn cookie_db_error(reason: &str) -> AppError {
    AppError::new(ErrorCode::CookieDatabaseError).with_param("reason", reason)
}

fn invalid_cookie_format(format: &str, detail: &str) -> AppError {
    AppError::new(ErrorCode::InvalidCookieFormat)
        .with_param("format", format)
        .with_param("detail", detail)
}

fn ensure_non_symlink_dir(dir: &Path) -> AppResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|_| cookie_db_error("create_dir_failed"))
        }
        Err(_) => Err(cookie_db_error("dir_metadata_failed")),
    }
}

fn reject_symlink_or_non_file(path: &Path) -> AppResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(cookie_db_error("file_metadata_failed")),
    }
}

fn copy_file_synced(src: &Path, dst: &Path) -> AppResult<()> {
    fs::copy(src, dst).map_err(|_| cookie_db_error("backup_copy_failed"))?;
    if let Ok(file) = fs::File::open(dst) {
        let _ = file.sync_all();
    }
    Ok(())
}

fn restore_backup_file(bak: &Path, dst: &Path) -> std::io::Result<()> {
    if !bak.exists() {
        return Ok(());
    }
    match fs::rename(bak, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(bak, dst)?;
            let _ = fs::remove_file(bak);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_import_creates_exact_gecko_v17_16_column_schema_and_ms_expiry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let payload = json!([
            {
                "domain": ".example.com",
                "name": "sid",
                "value": "super_secret_cookie_value",
                "path": "/",
                "expirationDate": Utc::now().timestamp() + 3600,
                "secure": true,
                "httpOnly": true,
                "sameSite": "unspecified"
            },
            {
                "domain": "127.0.0.1",
                "name": "local_sess",
                "value": "v2",
                "path": "/app",
                "session": true,
                "hostOnly": false,
                "secure": false,
                "httpOnly": false,
                "sameSite": "lax"
            }
        ])
        .to_string();

        let stats = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &payload,
        )
        .expect("import v17");
        assert_eq!(stats.added, 2);
        assert_eq!(stats.updated, 0);
        assert_eq!(stats.skipped, 0);

        let conn = Connection::open(dir.path().join("cookies.sqlite")).expect("open sqlite");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .expect("user_version");
        assert_eq!(version, 17);

        let mut stmt = conn
            .prepare("PRAGMA table_info(moz_cookies)")
            .expect("table_info");
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get(1))
            .expect("query cols")
            .map(|r| r.expect("col"))
            .collect();
        assert_eq!(cols.len(), 16);
        assert!(!cols.contains(&"baseDomain".to_string()));
        assert!(!cols.contains(&"rawSameSite".to_string()));
        assert!(cols.contains(&"updateTime".to_string()));
        assert!(cols.contains(&"isPartitionedAttributeSet".to_string()));

        // Verify ms expiry, µs creationTime/updateTime, sameSite 256, schemeMap 2/3, IPv4 no leading dot
        let (expiry_ms, creation_us, update_us, same_site, scheme_map): (i64, i64, i64, i32, i32) =
            conn.query_row(
                "SELECT expiry, creationTime, updateTime, sameSite, schemeMap \
                 FROM moz_cookies WHERE name = 'sid'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .expect("query sid");
        assert!(expiry_ms > 1_000_000_000_000); // milliseconds!
        assert!(creation_us > 1_000_000_000_000_000); // microseconds!
        assert_eq!(creation_us, update_us);
        assert_eq!(same_site, SAMESITE_UNSET);
        assert_eq!(scheme_map, SCHEME_HTTPS);

        let (host_local, scheme_local): (String, i32) = conn
            .query_row(
                "SELECT host, schemeMap FROM moz_cookies WHERE name = 'local_sess'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query local");
        assert_eq!(host_local, "127.0.0.1"); // IPv4 never gets leading dot
        assert_eq!(scheme_local, SCHEME_HTTP_AND_HTTPS);

        // .bak cleaned up on success
        assert!(!dir.path().join("cookies.sqlite.bak").exists());
    }

    #[test]
    fn legacy_v10_and_v14_schemas_adapt_cleanly_with_seconds_expiry_and_base_domain() {
        // Legacy v10 with baseDomain & seconds expiry
        let v10_dir = tempfile::tempdir().expect("v10 dir");
        {
            let conn = Connection::open(v10_dir.path().join("cookies.sqlite")).expect("open v10");
            conn.execute_batch(
                "PRAGMA user_version = 10;
                 CREATE TABLE moz_cookies (
                     id INTEGER PRIMARY KEY,
                     originAttributes TEXT NOT NULL DEFAULT '',
                     baseDomain TEXT,
                     name TEXT,
                     value TEXT,
                     host TEXT,
                     path TEXT,
                     expiry INTEGER,
                     lastAccessed INTEGER,
                     creationTime INTEGER,
                     isSecure INTEGER,
                     isHttpOnly INTEGER,
                     inBrowserElement INTEGER DEFAULT 0,
                     sameSite INTEGER DEFAULT 0,
                     CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
                 );",
            )
            .expect("init v10");
        }

        let payload = json!({
            "cookies": [
                {
                    "domain": "accounts.google.co.uk",
                    "name": "auth",
                    "value": "tok1",
                    "path": "/",
                    "expires": 4_102_444_800i64,
                    "secure": true,
                    "httpOnly": true,
                    "sameSite": "strict"
                }
            ]
        })
        .to_string();

        let stats = FirefoxCookieStore::import_cookies(
            v10_dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &payload,
        )
        .expect("import into v10");
        assert_eq!(stats.added, 1);

        let conn = Connection::open(v10_dir.path().join("cookies.sqlite")).expect("reopen v10");
        let (base_domain, expiry_secs): (String, i64) = conn
            .query_row(
                "SELECT baseDomain, expiry FROM moz_cookies WHERE name = 'auth'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("read v10");
        assert_eq!(base_domain, "google.co.uk");
        // Stored in seconds AND clamped <= now + 400 days
        assert!(expiry_secs < 10_000_000_000);
        assert!(expiry_secs <= Utc::now().timestamp() + MAX_COOKIE_LIFETIME_SECS + 5);

        // Legacy v14 with rawSameSite & seconds expiry
        let v14_dir = tempfile::tempdir().expect("v14 dir");
        {
            let conn = Connection::open(v14_dir.path().join("cookies.sqlite")).expect("open v14");
            conn.execute_batch(
                "PRAGMA user_version = 14;
                 CREATE TABLE moz_cookies (
                     id INTEGER PRIMARY KEY,
                     originAttributes TEXT NOT NULL DEFAULT '',
                     name TEXT,
                     value TEXT,
                     host TEXT,
                     path TEXT,
                     expiry INTEGER,
                     lastAccessed INTEGER,
                     creationTime INTEGER,
                     isSecure INTEGER,
                     isHttpOnly INTEGER,
                     inBrowserElement INTEGER DEFAULT 0,
                     sameSite INTEGER DEFAULT 0,
                     rawSameSite INTEGER DEFAULT 0,
                     schemeMap INTEGER DEFAULT 0,
                     CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
                 );",
            )
            .expect("init v14");
        }
        let stats14 = FirefoxCookieStore::import_cookies(
            v14_dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &payload,
        )
        .expect("import into v14");
        assert_eq!(stats14.added, 1);
    }

    #[test]
    fn netscape_httponly_and_merge_replace_roundtrip_preserve_creation_time() {
        let dir = tempfile::tempdir().expect("dir");
        let netscape = "\
# Netscape HTTP Cookie File
# Comment line
#HttpOnly_.github.com\tTRUE\t/\tTRUE\t0\tsession_id\tabc123
localhost\tTRUE\t/\tFALSE\t-1\tdev_flag\t1
";
        let s1 = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Netscape,
            CookieImportMode::Merge,
            netscape,
        )
        .expect("netscape import");
        assert_eq!(s1.added, 2);
        assert_eq!(s1.updated, 0);

        let exported_netscape =
            FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Netscape)
                .expect("export netscape");
        assert!(exported_netscape.contains("#HttpOnly_.github.com\tTRUE\t/\tTRUE\t"));
        assert!(exported_netscape.contains("localhost\tFALSE\t/\tFALSE\t"));

        // Capture creationTime before merge update
        let creation_before: i64 = {
            let conn = Connection::open(dir.path().join("cookies.sqlite")).expect("open");
            conn.query_row(
                "SELECT creationTime FROM moz_cookies WHERE name = 'session_id'",
                [],
                |r| r.get(0),
            )
            .expect("creationTime")
        };

        // Merge updates existing and adds new while preserving creationTime
        let merge_json = json!([
            {"domain": ".github.com", "name": "session_id", "value": "updated_val", "path": "/", "httpOnly": true, "secure": true},
            {"domain": "example.org", "name": "fresh", "value": "val2", "path": "/"}
        ])
        .to_string();
        let s2 = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &merge_json,
        )
        .expect("merge import");
        assert_eq!(s2.added, 1);
        assert_eq!(s2.updated, 1);

        let creation_after: i64 = {
            let conn = Connection::open(dir.path().join("cookies.sqlite")).expect("open");
            conn.query_row(
                "SELECT creationTime FROM moz_cookies WHERE name = 'session_id'",
                [],
                |r| r.get(0),
            )
            .expect("creationTime after")
        };
        assert_eq!(creation_after, creation_before);

        // Replace wipes previous cookies atomically
        let replace_json = json!([
            {"domain": "only.example", "name": "only", "value": "1", "path": "/"}
        ])
        .to_string();
        let s3 = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &replace_json,
        )
        .expect("replace import");
        assert_eq!(s3.added, 1);
        let exported_json = FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Json)
            .expect("export json");
        let parsed: Value = serde_json::from_str(&exported_json).expect("parse exported");
        assert_eq!(parsed.as_array().expect("arr").len(), 1);
        assert_eq!(parsed[0]["name"], json!("only"));
    }

    #[test]
    fn bak_rollback_restores_original_cookies_verbatim_on_sql_trigger_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let seed = json!([
            {"domain": ".bank.example", "name": "precious", "value": "keep_me", "path": "/", "secure": true}
        ])
        .to_string();
        FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &seed,
        )
        .expect("seed cookies");

        // Install a BEFORE INSERT trigger that aborts mid-Replace
        {
            let conn = Connection::open(dir.path().join("cookies.sqlite")).expect("open");
            conn.execute_batch(
                "CREATE TRIGGER fail_on_second_insert BEFORE INSERT ON moz_cookies \
                 WHEN NEW.name = 'poison' \
                 BEGIN SELECT RAISE(ABORT, 'simulated_disk_failure'); END;",
            )
            .expect("create trigger");
        }

        let failing_replace = json!([
            {"domain": "a.example", "name": "first", "value": "1", "path": "/"},
            {"domain": "b.example", "name": "poison", "value": "2", "path": "/"}
        ])
        .to_string();

        let err = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &failing_replace,
        )
        .expect_err("trigger must abort import");
        assert_eq!(err.code, ErrorCode::CookieDatabaseError);

        // Original cookie MUST survive intact via .bak restoration
        let exported = FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Json)
            .expect("export after rollback");
        let parsed: Value = serde_json::from_str(&exported).expect("parse");
        assert_eq!(parsed.as_array().expect("arr").len(), 1);
        assert_eq!(parsed[0]["name"], json!("precious"));
        assert_eq!(parsed[0]["value"], json!("keep_me"));
        assert!(!dir.path().join("cookies.sqlite.bak").exists());
    }

    #[test]
    fn debug_output_redacts_cookie_value_and_empty_profile_exports_cleanly() {
        let c = NormalizedCookie {
            name: "auth".to_string(),
            value: "TOP_SECRET_TOKEN_999".to_string(),
            host: ".example.com".to_string(),
            path: "/".to_string(),
            expiry_secs: 1_900_000_000,
            is_secure: true,
            is_http_only: true,
            same_site: SAMESITE_LAX,
            origin_attributes: String::new(),
            is_partitioned: false,
        };
        let dbg = format!("{c:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("TOP_SECRET_TOKEN_999"));

        let empty_dir = tempfile::tempdir().expect("empty");
        assert_eq!(
            FirefoxCookieStore::export_cookies(empty_dir.path(), CookieFormat::Json)
                .expect("empty json"),
            "[]"
        );
        assert_eq!(
            FirefoxCookieStore::export_cookies(empty_dir.path(), CookieFormat::Netscape)
                .expect("empty netscape"),
            "# Netscape HTTP Cookie File\n"
        );
        assert!(!empty_dir.path().join("cookies.sqlite").exists());

        // Malformed payloads fail cleanly with InvalidCookieFormat
        let err_json = FirefoxCookieStore::import_cookies(
            empty_dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            "{bad json",
        )
        .expect_err("bad json");
        assert_eq!(err_json.code, ErrorCode::InvalidCookieFormat);

        let err_net = FirefoxCookieStore::import_cookies(
            empty_dir.path(),
            CookieFormat::Netscape,
            CookieImportMode::Merge,
            "too\tfew\tcols\n",
        )
        .expect_err("bad netscape");
        assert_eq!(err_net.code, ErrorCode::InvalidCookieFormat);
        assert!(!empty_dir.path().join("cookies.sqlite").exists());
    }

    #[test]
    fn corrupt_cookies_db_rolls_back_verbatim_and_ipv6_localhost_never_get_leading_dot() {
        let dir = tempfile::tempdir().expect("dir");
        let db_path = dir.path().join("cookies.sqlite");
        let garbage = b"NOT A VALID SQLITE DATABASE FILE 12345";
        fs::write(&db_path, garbage).expect("write garbage");

        let payload = json!([
            {"domain": "example.com", "name": "k", "value": "v", "path": "/"}
        ])
        .to_string();
        let err = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &payload,
        )
        .expect_err("corrupt db must fail");
        assert_eq!(err.code, ErrorCode::CookieDatabaseError);
        assert_eq!(fs::read(&db_path).expect("read restored"), garbage);
        assert!(!dir.path().join("cookies.sqlite.bak").exists());

        // Host normalization edge cases: IPv6, bracketed IPv6, localhost, IPv4 NEVER get leading dot
        assert_eq!(
            normalize_cookie_host("::1", Some(false)).as_deref(),
            Some("::1")
        );
        assert_eq!(
            normalize_cookie_host("[::1]", Some(false)).as_deref(),
            Some("::1")
        );
        assert_eq!(
            normalize_cookie_host("localhost", Some(false)).as_deref(),
            Some("localhost")
        );
        assert_eq!(
            normalize_cookie_host("127.0.0.1", Some(false)).as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(normalize_cookie_host(".localhost", None), None);
        assert_eq!(normalize_cookie_host(".localhost", Some(false)), None);
        assert_eq!(normalize_cookie_host(".127.0.0.1", None), None);
        assert_eq!(normalize_cookie_host(".127.0.0.1", Some(false)), None);
        assert_eq!(normalize_cookie_host(".::1", None), None);
        assert_eq!(normalize_cookie_host(".", None), None);
        assert_eq!(
            normalize_cookie_host("example.com", Some(false)).as_deref(),
            Some(".example.com")
        );
        assert_eq!(
            normalize_cookie_host(".example.com", Some(true)).as_deref(),
            Some("example.com")
        );

        // Millisecond JSON expiry & Playwright -1 session expiry
        let now = 1_750_000_000i64;
        let ms_payload = json!([
            {"domain": "a.example", "name": "ms", "value": "1", "expirationDate": (now + 7200) as f64 * 1000.0},
            {"domain": "a.example", "name": "sess", "value": "2", "expires": -1}
        ])
        .to_string();
        let (parsed, skipped) =
            FirefoxCookieStore::parse_cookies(CookieFormat::Json, &ms_payload, now).expect("parse");
        assert_eq!(skipped, 0);
        assert_eq!(parsed[0].expiry_secs, now + 7200);
        assert_eq!(
            parsed[1].expiry_secs,
            now + DEFAULT_SESSION_COOKIE_LIFETIME_SECS
        );
    }

    #[test]
    fn json_import_rejects_tab_and_all_ascii_control_chars_preserving_netscape_roundtrip() {
        let dir = tempfile::tempdir().expect("dir");
        let payload = json!([
            {"domain": "example.com", "name": "ok_cookie", "value": "clean_value", "path": "/"},
            {"domain": "example.com", "name": "tab_val", "value": "has\ttab\there", "path": "/"},
            {"domain": "example.com", "name": "tab\tname", "value": "v", "path": "/"},
            {"domain": "example.com", "name": "tab_path", "value": "v", "path": "/a\tb"},
            {"domain": "example.com", "name": "ctl_val", "value": "x\x07y", "path": "/"},
            {"domain": "example.com", "name": "del_val", "value": "x\x7fy", "path": "/"}
        ])
        .to_string();

        let stats = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &payload,
        )
        .expect("import should skip control-char cookies");
        assert_eq!(stats.added, 1);
        assert_eq!(stats.skipped, 5);

        let netscape = FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Netscape)
            .expect("export netscape");
        let (reparsed, reparsed_skipped) = FirefoxCookieStore::parse_cookies(
            CookieFormat::Netscape,
            &netscape,
            Utc::now().timestamp(),
        )
        .expect("reparse netscape must succeed cleanly");
        assert_eq!(reparsed_skipped, 0);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].name, "ok_cookie");
        assert_eq!(reparsed[0].value, "clean_value");
    }

    #[test]
    fn export_cookies_readonly_handles_active_wal_closed_wal_and_missing_dir_without_creating() {
        // 1. Non-existent browser_data_dir returns empty without creating directories
        let root = tempfile::tempdir().expect("root");
        let missing_dir = root.path().join("does_not_exist_yet");
        assert_eq!(
            FirefoxCookieStore::export_cookies(&missing_dir, CookieFormat::Json)
                .expect("missing dir json"),
            "[]"
        );
        assert!(!missing_dir.exists());

        // 2. WAL-mode DB with ACTIVE uncheckpointed -wal / -shm sidecars
        let wal_dir = tempfile::tempdir().expect("wal dir");
        let db_path = wal_dir.path().join("cookies.sqlite");
        let writer = Connection::open(&db_path).expect("open writer");
        writer.execute_batch(GECKO_V17_DDL).expect("init v17");
        writer
            .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .expect("enable wal");
        let now_ms = (Utc::now().timestamp() + 3600) * 1_000;
        let now_us = Utc::now().timestamp() * 1_000_000;
        writer
            .execute(
                "INSERT INTO moz_cookies (originAttributes, name, value, host, path, expiry, \
                 lastAccessed, creationTime, isSecure, isHttpOnly, inBrowserElement, sameSite, \
                 schemeMap, isPartitionedAttributeSet, updateTime) \
                 VALUES ('', 'wal_live', 'from_wal', 'example.com', '/', ?1, ?2, ?2, 1, 1, 0, 1, 2, 0, ?2)",
                rusqlite::params![now_ms, now_us],
            )
            .expect("insert wal frame");
        assert!(wal_dir.path().join("cookies.sqlite-wal").exists());

        let exported_live = FirefoxCookieStore::export_cookies(wal_dir.path(), CookieFormat::Json)
            .expect("readonly export with active WAL/SHM must succeed");
        let parsed_live: Value = serde_json::from_str(&exported_live).expect("parse live");
        assert_eq!(parsed_live.as_array().expect("arr").len(), 1);
        assert_eq!(parsed_live[0]["name"], json!("wal_live"));
        assert_eq!(parsed_live[0]["value"], json!("from_wal"));

        // 3. Cleanly closed WAL-mode DB with -wal and -shm removed on disk
        drop(writer);
        let _ = fs::remove_file(wal_dir.path().join("cookies.sqlite-wal"));
        let _ = fs::remove_file(wal_dir.path().join("cookies.sqlite-shm"));
        assert!(!wal_dir.path().join("cookies.sqlite-wal").exists());
        assert!(!wal_dir.path().join("cookies.sqlite-shm").exists());

        let exported_closed =
            FirefoxCookieStore::export_cookies(wal_dir.path(), CookieFormat::Json)
                .expect("readonly export after clean WAL close must succeed");
        let parsed_closed: Value = serde_json::from_str(&exported_closed).expect("parse closed");
        assert_eq!(parsed_closed.as_array().expect("arr").len(), 1);
        assert_eq!(parsed_closed[0]["name"], json!("wal_live"));

        // 4. Cleanly closed WAL-mode DB inside a read-only directory (0o555) falls back to immutable URI
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let orig_perms = fs::metadata(wal_dir.path()).expect("meta").permissions();
            let mut ro_perms = orig_perms.clone();
            ro_perms.set_mode(0o555);
            fs::set_permissions(wal_dir.path(), ro_perms).expect("chmod 555");

            let res_ro = FirefoxCookieStore::export_cookies(wal_dir.path(), CookieFormat::Json);
            fs::set_permissions(wal_dir.path(), orig_perms).expect("restore perms");

            let exported_ro = res_ro.expect("export in read-only dir must succeed");
            let parsed_ro: Value = serde_json::from_str(&exported_ro).expect("parse ro");
            assert_eq!(parsed_ro.as_array().expect("arr").len(), 1);
            assert_eq!(parsed_ro[0]["name"], json!("wal_live"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn export_cookies_rejects_symlinked_dir_db_wal_and_shm() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("root");
        let real_dir = root.path().join("real_browser_data");
        FirefoxCookieStore::import_cookies(
            &real_dir,
            CookieFormat::Json,
            CookieImportMode::Replace,
            r#"[{"domain":"example.com","name":"secret","value":"v1","path":"/"}]"#,
        )
        .expect("seed real cookies");

        // Case 1: symlinked browser_data_dir
        let link_dir = root.path().join("symlink_browser_data");
        symlink(&real_dir, &link_dir).expect("symlink dir");
        let err_dir = FirefoxCookieStore::export_cookies(&link_dir, CookieFormat::Json)
            .expect_err("symlinked browser_data_dir must fail");
        assert_eq!(err_dir.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err_dir.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Case 2: symlinked cookies.sqlite
        let db_link_dir = root.path().join("db_link_dir");
        fs::create_dir_all(&db_link_dir).expect("mkdir");
        symlink(
            real_dir.join("cookies.sqlite"),
            db_link_dir.join("cookies.sqlite"),
        )
        .expect("symlink db");
        let err_db = FirefoxCookieStore::export_cookies(&db_link_dir, CookieFormat::Json)
            .expect_err("symlinked cookies.sqlite must fail");
        assert_eq!(err_db.code, ErrorCode::ValidationFailed);

        // Case 3: symlinked cookies.sqlite-wal
        let outside_file = root.path().join("outside_wal");
        fs::write(&outside_file, b"outside").expect("write outside");
        let wal_link_dir = root.path().join("wal_link_dir");
        fs::create_dir_all(&wal_link_dir).expect("mkdir");
        fs::copy(
            real_dir.join("cookies.sqlite"),
            wal_link_dir.join("cookies.sqlite"),
        )
        .expect("copy db");
        symlink(&outside_file, wal_link_dir.join("cookies.sqlite-wal")).expect("symlink wal");
        let err_wal = FirefoxCookieStore::export_cookies(&wal_link_dir, CookieFormat::Json)
            .expect_err("symlinked cookies.sqlite-wal must fail");
        assert_eq!(err_wal.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err_wal.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // Case 4: symlinked cookies.sqlite-shm
        let shm_link_dir = root.path().join("shm_link_dir");
        fs::create_dir_all(&shm_link_dir).expect("mkdir");
        fs::copy(
            real_dir.join("cookies.sqlite"),
            shm_link_dir.join("cookies.sqlite"),
        )
        .expect("copy db");
        symlink(&outside_file, shm_link_dir.join("cookies.sqlite-shm")).expect("symlink shm");
        let err_shm = FirefoxCookieStore::export_cookies(&shm_link_dir, CookieFormat::Json)
            .expect_err("symlinked cookies.sqlite-shm must fail");
        assert_eq!(err_shm.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err_shm.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
    }

    #[cfg(unix)]
    #[test]
    fn export_cookies_readonly_immutable_uri_handles_unix_literal_backslash_and_uri_delimiters() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("root");
        // Directory name containing literal backslash, '?', '#', '%', '%20', '+', '&', '=', spaces, and Unicode
        let special_dir = root
            .path()
            .join(r"weird\backslash ? # % %20 + & = dir 中文 🦊");
        fs::create_dir_all(&special_dir).expect("mkdir special");

        let payload = json!([
            {
                "domain": ".example.com",
                "name": "ro_special",
                "value": "ok_value",
                "path": "/",
                "secure": true,
                "httpOnly": true
            }
        ])
        .to_string();

        let stats = FirefoxCookieStore::import_cookies(
            &special_dir,
            CookieFormat::Json,
            CookieImportMode::Replace,
            &payload,
        )
        .expect("import into special dir");
        assert_eq!(stats.added, 1);

        // Cleanly remove WAL sidecars so the read-only 0o555 dir exercises `build_sqlite_immutable_uri`
        let _ = fs::remove_file(special_dir.join("cookies.sqlite-wal"));
        let _ = fs::remove_file(special_dir.join("cookies.sqlite-shm"));
        let db_path = special_dir.join("cookies.sqlite");

        let uri = build_sqlite_immutable_uri(&db_path).expect("build uri");
        assert!(
            uri.contains("%5C"),
            "Unix backslash must be percent-encoded: {uri}"
        );
        assert!(
            uri.contains("%3F"),
            "URI '?' must be percent-encoded: {uri}"
        );
        assert!(
            uri.contains("%23"),
            "URI '#' must be percent-encoded: {uri}"
        );
        assert!(
            uri.contains("%25"),
            "URI '%' must be percent-encoded: {uri}"
        );

        let orig_db_perms = fs::metadata(&db_path).expect("db meta").permissions();
        let orig_dir_perms = fs::metadata(&special_dir).expect("dir meta").permissions();

        let mut ro_db_perms = orig_db_perms.clone();
        ro_db_perms.set_mode(0o444);
        fs::set_permissions(&db_path, ro_db_perms).expect("chmod 444 db");

        let mut ro_dir_perms = orig_dir_perms.clone();
        ro_dir_perms.set_mode(0o555);
        fs::set_permissions(&special_dir, ro_dir_perms).expect("chmod 555 dir");

        let res = FirefoxCookieStore::export_cookies(&special_dir, CookieFormat::Json);

        // Always restore permissions before asserting so tempdir cleanup succeeds
        fs::set_permissions(&special_dir, orig_dir_perms).expect("restore dir perms");
        fs::set_permissions(&db_path, orig_db_perms).expect("restore db perms");

        let exported =
            res.expect("readonly export with literal backslash & URI delimiters must succeed");
        let parsed: Value = serde_json::from_str(&exported).expect("parse exported json");
        assert_eq!(parsed.as_array().expect("arr").len(), 1);
        assert_eq!(parsed[0]["name"], json!("ro_special"));
        assert_eq!(parsed[0]["value"], json!("ok_value"));
    }

    #[test]
    fn normalize_cookie_host_rejects_hash_slash_question_at_preserving_netscape_roundtrip() {
        assert_eq!(normalize_cookie_host("#evil.example.com", None), None);
        assert_eq!(
            normalize_cookie_host(".#evil.example.com", Some(false)),
            None
        );
        assert_eq!(normalize_cookie_host("#HttpOnly_example.com", None), None);
        assert_eq!(normalize_cookie_host("evil.example.com#frag", None), None);
        assert_eq!(normalize_cookie_host("evil.example.com?q=1", None), None);
        assert_eq!(normalize_cookie_host("user@example.com", None), None);
        assert_eq!(normalize_cookie_host("example.com/path", None), None);
        assert_eq!(normalize_cookie_host(r"example.com\path", None), None);

        let dir = tempfile::tempdir().expect("dir");
        let payload = json!([
            {"domain": ".good.example.com", "name": "ok", "value": "val1", "path": "/", "secure": true},
            {"domain": "#evil.example.com", "name": "bad_hash", "value": "v", "path": "/"},
            {"domain": "a?b.example.com", "name": "bad_q", "value": "v", "path": "/"},
            {"domain": "u@example.com", "name": "bad_at", "value": "v", "path": "/"},
            {"domain": "a/b.example.com", "name": "bad_slash", "value": "v", "path": "/"}
        ])
        .to_string();

        let stats = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &payload,
        )
        .expect("import must skip invalid hosts");
        assert_eq!(stats.added, 1);
        assert_eq!(stats.skipped, 4);

        let netscape = FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Netscape)
            .expect("export netscape");
        assert!(!netscape.contains("#evil.example.com"));

        let (reparsed, reparsed_skipped) = FirefoxCookieStore::parse_cookies(
            CookieFormat::Netscape,
            &netscape,
            Utc::now().timestamp(),
        )
        .expect("netscape roundtrip must succeed");
        assert_eq!(reparsed_skipped, 0);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].host, ".good.example.com");
        assert_eq!(reparsed[0].name, "ok");
        assert_eq!(reparsed[0].value, "val1");
    }

    #[test]
    fn empty_domain_or_name_in_json_rejects_with_invalid_cookie_format_without_wiping_replace_target(
    ) {
        let dir = tempfile::tempdir().expect("dir");
        let seed = json!([
            {"domain": ".keep.example.com", "name": "KEEP", "value": "still_here", "path": "/"}
        ])
        .to_string();
        FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &seed,
        )
        .expect("seed existing cookie");

        for (bad_payload, expected_detail) in [
            (
                r#"[{"domain": "", "name": "empty_dom", "value": "v"}]"#,
                "missing_domain",
            ),
            (
                r#"[{"domain": "   ", "name": "ws_dom", "value": "v"}]"#,
                "missing_domain",
            ),
            (
                r#"[{"domain": "example.com", "name": "", "value": "v"}]"#,
                "missing_name",
            ),
            (
                r#"[{"domain": "example.com", "name": "   ", "value": "v"}]"#,
                "missing_name",
            ),
        ] {
            let err = FirefoxCookieStore::import_cookies(
                dir.path(),
                CookieFormat::Json,
                CookieImportMode::Replace,
                bad_payload,
            )
            .expect_err("empty domain/name must fail with InvalidCookieFormat");
            assert_eq!(err.code, ErrorCode::InvalidCookieFormat);
            assert_eq!(err.params.get("format").map(String::as_str), Some("json"));
            assert_eq!(
                err.params.get("detail").map(String::as_str),
                Some(expected_detail)
            );
        }

        // Existing cookies must remain completely untouched after failed Replace attempts
        let exported = FirefoxCookieStore::export_cookies(dir.path(), CookieFormat::Json)
            .expect("export surviving cookies");
        let parsed: Value = serde_json::from_str(&exported).expect("parse exported");
        assert_eq!(parsed.as_array().expect("arr").len(), 1);
        assert_eq!(parsed[0]["name"], json!("KEEP"));
        assert_eq!(parsed[0]["value"], json!("still_here"));

        // Malformed leading-dot IP/localhost/dot hosts are all skipped cleanly (0 added, 3 skipped)
        let invalid_hosts = json!([
            {"domain": ".", "name": "bad1", "value": "v1", "path": "/"},
            {"domain": ".localhost", "name": "bad2", "value": "v2", "path": "/"},
            {"domain": ".127.0.0.1", "name": "bad3", "value": "v3", "path": "/"}
        ])
        .to_string();
        let stats = FirefoxCookieStore::import_cookies(
            dir.path(),
            CookieFormat::Json,
            CookieImportMode::Merge,
            &invalid_hosts,
        )
        .expect("invalid leading-dot literal hosts skipped");
        assert_eq!(stats.added, 0);
        assert_eq!(stats.skipped, 3);
    }

    #[test]
    fn cookie_import_handles_bom_null_value_null_expiry_fallback_float_netscape_and_skips_nameless_on_export(
    ) {
        let now_secs = 1_780_000_000i64;
        let expected_expiry = 1_798_761_600i64;

        // 1. JSON with leading UTF-8 BOM, `value: null`, and `"expirationDate": null` falling back to `"expires"`
        let json_payload = format!(
            "\u{FEFF}[{{\"domain\": \".example.com\", \"name\": \"tok\", \"value\": null, \"path\": \"/\", \"expirationDate\": null, \"expires\": {expected_expiry}}}]"
        );
        let (parsed_json, skipped_json) =
            FirefoxCookieStore::parse_cookies(CookieFormat::Json, &json_payload, now_secs)
                .expect("BOM + null value + null expiry fallback must parse");
        assert_eq!(skipped_json, 0);
        assert_eq!(parsed_json.len(), 1);
        assert_eq!(parsed_json[0].name, "tok");
        assert_eq!(parsed_json[0].value, "");
        assert_eq!(parsed_json[0].expiry_secs, expected_expiry);

        // Non-string/non-null JSON values still rejected as invalid_value
        let bad_val = r#"[{"domain": "example.com", "name": "tok", "value": 123}]"#;
        let err = FirefoxCookieStore::parse_cookies(CookieFormat::Json, bad_val, now_secs)
            .expect_err("numeric value must fail");
        assert_eq!(err.code, ErrorCode::InvalidCookieFormat);
        assert_eq!(
            err.params.get("detail").map(String::as_str),
            Some("invalid_value")
        );

        // 2. Netscape with leading UTF-8 BOM, `#HttpOnly_` on first line, and float expiry (`1798761600.0`)
        let netscape_payload = format!(
            "\u{FEFF}#HttpOnly_.example.com\tTRUE\t/\tTRUE\t{expected_expiry}.0\tsid\tabc123\n\
             example.com\tFALSE\t/\tFALSE\t{expected_expiry}.95\tfrac\txyz\n\
             example.com\tFALSE\t/\tFALSE\t0.0\tsess\tv1\n"
        );
        let (parsed_ns, skipped_ns) =
            FirefoxCookieStore::parse_cookies(CookieFormat::Netscape, &netscape_payload, now_secs)
                .expect("BOM + float Netscape expiry must parse");
        assert_eq!(skipped_ns, 0);
        assert_eq!(parsed_ns.len(), 3);
        assert!(parsed_ns[0].is_http_only);
        assert_eq!(parsed_ns[0].expiry_secs, expected_expiry);
        assert_eq!(parsed_ns[1].expiry_secs, expected_expiry);
        assert_eq!(
            parsed_ns[2].expiry_secs,
            now_secs + DEFAULT_SESSION_COOKIE_LIFETIME_SECS
        );

        for bad_exp in ["NaN", "inf", "-infinity", "not_a_number", "1e30"] {
            let line = format!("example.com\tFALSE\t/\tFALSE\t{bad_exp}\tk\tv\n");
            let err = FirefoxCookieStore::parse_cookies(CookieFormat::Netscape, &line, now_secs)
                .expect_err("non-finite or out-of-range expiry must fail");
            assert_eq!(err.code, ErrorCode::InvalidCookieFormat);
            assert_eq!(
                err.params.get("detail").map(String::as_str),
                Some("invalid_expiry"),
                "wrong detail for {bad_exp}"
            );
        }

        // 3. `export_cookies` skips real Firefox nameless (`name=""` / `NULL`) rows so clone round-trip succeeds
        let src_dir = tempfile::tempdir().expect("src dir");
        let db_path = src_dir.path().join("cookies.sqlite");
        let conn = Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(GECKO_V17_DDL).expect("init ddl");
        conn.execute(
            "INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly, sameSite, originAttributes) \
             VALUES ('', 'nameless_val', 'example.com', '/', ?1, 0, 0, 256, ''), \
                    (NULL, 'null_val', 'example.org', '/', ?1, 0, 0, 256, ''), \
                    ('valid_cookie', 'ok', 'example.com', '/', ?1, 1, 1, 1, '')",
            rusqlite::params![expected_expiry * 1_000],
        )
        .expect("insert seed rows");
        drop(conn);

        let exported_json = FirefoxCookieStore::export_cookies(src_dir.path(), CookieFormat::Json)
            .expect("export json");
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let stats = FirefoxCookieStore::import_cookies(
            dst_dir.path(),
            CookieFormat::Json,
            CookieImportMode::Replace,
            &exported_json,
        )
        .expect("re-import exported json must not fail with missing_name");
        assert_eq!(stats.added, 1);
        assert_eq!(stats.skipped, 0);

        let exported_ns =
            FirefoxCookieStore::export_cookies(src_dir.path(), CookieFormat::Netscape)
                .expect("export netscape");
        assert!(!exported_ns.contains("nameless_val"));
        assert!(!exported_ns.contains("null_val"));
        assert!(exported_ns.contains("valid_cookie"));
    }
}
