use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, MutexGuard};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::{
    AccountSecretsEnc, AgentKeyAuthRecord, AgentKeyRecord, AuditActorType, AuditDecision,
    AuditLogFilter, BackupInfo, ChromiumDialect, EngineKind, ExtensionRecord, Group,
    GroupWithCount, KernelRecord, NetworkPolicy, NewSecurityAuditLog, PinnedHardware, Profile,
    ProfileAccount, ProfileFilter, ProfileFingerprint, ProfileLease, ProxyHealthReport,
    ProxyHealthStatus, ProxyNode, ProxyProtocol, ProxyUsage, SecretBlobUpdate,
    SecurityAuditLogEntry, Tag, TagWithCount, TargetOs, TotpAlgorithm,
};
use cfm_domain::traits::StorageRepo;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, TransactionBehavior};
use uuid::Uuid;

use crate::backup::BackupManager;
use crate::db::Database;
use crate::paths::DataRootPaths;

const SQLITE_CONSTRAINT_UNIQUE: i32 = 2067;

fn db_err(operation: &str) -> AppError {
    AppError::new(ErrorCode::DatabaseError).with_param("operation", operation)
}

fn validation_err(field: &str, reason: &str) -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", field)
        .with_param("reason", reason)
}

fn parse_uuid_col(raw: &str, operation: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw).map_err(|_| db_err(operation))
}

fn parse_opt_uuid_col(raw: Option<String>, operation: &str) -> Result<Option<Uuid>, AppError> {
    raw.map(|s| parse_uuid_col(&s, operation)).transpose()
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    out.push('%');
    for ch in input.to_ascii_lowercase().chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

fn is_unique_constraint(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _) if ffi_err.extended_code == SQLITE_CONSTRAINT_UNIQUE
    )
}

fn blob_update_parts(update: &SecretBlobUpdate) -> (i32, Option<&[u8]>) {
    match update {
        SecretBlobUpdate::Keep => (0, None),
        SecretBlobUpdate::Clear => (1, None),
        SecretBlobUpdate::Set(bytes) => (1, Some(bytes.as_slice())),
    }
}

fn read_cleanup(row: &Row<'_>, index: usize) -> Result<cfm_domain::models::ClearOnExit, AppError> {
    let json: String = row.get(index).map_err(|_| db_err("read_clear_on_exit"))?;
    serde_json::from_str(&json).map_err(|_| db_err("parse_clear_on_exit"))
}

fn map_profile_row(row: &Row<'_>) -> Result<Profile, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_profile"))?;
    let name: String = row.get(1).map_err(|_| db_err("read_profile"))?;
    let group_id_str: Option<String> = row.get(2).map_err(|_| db_err("read_profile"))?;
    let proxy_id_str: Option<String> = row.get(3).map_err(|_| db_err("read_profile"))?;
    let kernel_version: Option<String> = row.get(4).map_err(|_| db_err("read_profile"))?;
    let startup_urls_json: String = row.get(5).map_err(|_| db_err("read_profile"))?;
    let notes: String = row.get(6).map_err(|_| db_err("read_profile"))?;
    let status_badge: Option<String> = row.get(7).map_err(|_| db_err("read_profile"))?;
    let color: Option<String> = row.get(8).map_err(|_| db_err("read_profile"))?;
    let ubo_enabled_int: i64 = row.get(9).map_err(|_| db_err("read_profile"))?;
    let launch_count_int: i64 = row.get(10).map_err(|_| db_err("read_profile"))?;
    let last_used_at: Option<i64> = row.get(11).map_err(|_| db_err("read_profile"))?;
    let revision: i64 = row.get(12).map_err(|_| db_err("read_profile"))?;
    let created_at: i64 = row.get(13).map_err(|_| db_err("read_profile"))?;
    let updated_at: i64 = row.get(14).map_err(|_| db_err("read_profile"))?;
    let deleted_at: Option<i64> = row.get(15).map_err(|_| db_err("read_profile"))?;
    let avatar_icon: Option<String> = row.get(16).map_err(|_| db_err("read_profile"))?;
    let engine_kind_str: String = row.get(17).map_err(|_| db_err("read_profile"))?;
    let cdp_enabled_int: i64 = row.get(18).map_err(|_| db_err("read_profile"))?;

    let startup_urls: Vec<String> =
        serde_json::from_str(&startup_urls_json).map_err(|_| db_err("parse_startup_urls"))?;
    let engine_kind = EngineKind::parse_str(&engine_kind_str)?;

    Ok(Profile {
        id: parse_uuid_col(&id_str, "parse_profile_id")?,
        name,
        group_id: parse_opt_uuid_col(group_id_str, "parse_group_id")?,
        proxy_id: parse_opt_uuid_col(proxy_id_str, "parse_proxy_id")?,
        kernel_version,
        startup_urls,
        notes,
        status_badge,
        color,
        avatar_icon,
        browser_theme_color: row.get(19).map_err(|_| db_err("read_profile"))?,
        clear_on_exit: read_cleanup(row, 20)?,
        engine_kind,
        cdp_enabled: cdp_enabled_int != 0,
        ubo_enabled: ubo_enabled_int != 0,
        launch_count: u64::try_from(launch_count_int).unwrap_or(0),
        last_used_at,
        revision,
        created_at,
        updated_at,
        deleted_at,
    })
}

fn map_fingerprint_row(row: &Row<'_>) -> Result<ProfileFingerprint, AppError> {
    let profile_id_str: String = row.get(0).map_err(|_| db_err("read_fingerprint"))?;
    let engine_type: String = row.get(1).map_err(|_| db_err("read_fingerprint"))?;
    let preset_id: String = row.get(2).map_err(|_| db_err("read_fingerprint"))?;
    let target_os_str: String = row.get(3).map_err(|_| db_err("read_fingerprint"))?;
    let hardware_json: String = row.get(4).map_err(|_| db_err("read_fingerprint"))?;
    let network_policy_json: String = row.get(5).map_err(|_| db_err("read_fingerprint"))?;
    let custom_overrides_json: String = row.get(6).map_err(|_| db_err("read_fingerprint"))?;
    let pinned_at: i64 = row.get(7).map_err(|_| db_err("read_fingerprint"))?;
    let revision: i64 = row.get(8).map_err(|_| db_err("read_fingerprint"))?;
    let updated_at: i64 = row.get(9).map_err(|_| db_err("read_fingerprint"))?;

    let target_os: TargetOs = target_os_str.parse()?;
    let hardware: PinnedHardware =
        serde_json::from_str(&hardware_json).map_err(|_| db_err("parse_hardware_json"))?;
    let network_policy: NetworkPolicy = serde_json::from_str(&network_policy_json)
        .map_err(|_| db_err("parse_network_policy_json"))?;
    let custom_overrides: serde_json::Value = serde_json::from_str(&custom_overrides_json)
        .map_err(|_| db_err("parse_custom_overrides_json"))?;

    Ok(ProfileFingerprint {
        profile_id: parse_uuid_col(&profile_id_str, "parse_profile_id")?,
        engine_type,
        preset_id,
        target_os,
        hardware,
        network_policy,
        custom_overrides,
        pinned_at,
        revision,
        updated_at,
    })
}

fn map_group_row(row: &Row<'_>) -> Result<Group, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_group"))?;
    Ok(Group {
        id: parse_uuid_col(&id_str, "parse_group_id")?,
        name: row.get(1).map_err(|_| db_err("read_group"))?,
        color: row.get(2).map_err(|_| db_err("read_group"))?,
        sort_order: row.get(3).map_err(|_| db_err("read_group"))?,
        revision: row.get(4).map_err(|_| db_err("read_group"))?,
        created_at: row.get(5).map_err(|_| db_err("read_group"))?,
        updated_at: row.get(6).map_err(|_| db_err("read_group"))?,
        deleted_at: row.get(7).map_err(|_| db_err("read_group"))?,
    })
}

fn map_tag_row(row: &Row<'_>) -> Result<Tag, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_tag"))?;
    Ok(Tag {
        id: parse_uuid_col(&id_str, "parse_tag_id")?,
        name: row.get(1).map_err(|_| db_err("read_tag"))?,
        color: row.get(2).map_err(|_| db_err("read_tag"))?,
        revision: row.get(3).map_err(|_| db_err("read_tag"))?,
        created_at: row.get(4).map_err(|_| db_err("read_tag"))?,
        updated_at: row.get(5).map_err(|_| db_err("read_tag"))?,
        deleted_at: row.get(6).map_err(|_| db_err("read_tag"))?,
    })
}

fn map_proxy_row(row: &Row<'_>) -> Result<ProxyNode, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_proxy"))?;
    let protocol_str: String = row.get(2).map_err(|_| db_err("read_proxy"))?;
    let port_int: i64 = row.get(4).map_err(|_| db_err("read_proxy"))?;
    let has_password_int: i64 = row.get(6).map_err(|_| db_err("read_proxy"))?;
    let latency_opt: Option<i64> = row.get(13).map_err(|_| db_err("read_proxy"))?;
    let health_str: String = row.get(14).map_err(|_| db_err("read_proxy"))?;

    Ok(ProxyNode {
        id: parse_uuid_col(&id_str, "parse_proxy_id")?,
        name: row.get(1).map_err(|_| db_err("read_proxy"))?,
        protocol: protocol_str.parse::<ProxyProtocol>()?,
        host: row.get(3).map_err(|_| db_err("read_proxy"))?,
        port: u16::try_from(port_int).map_err(|_| db_err("parse_proxy_port"))?,
        username: row.get(5).map_err(|_| db_err("read_proxy"))?,
        has_password: has_password_int != 0,
        last_exit_ip: row.get(7).map_err(|_| db_err("read_proxy"))?,
        last_country: row.get(8).map_err(|_| db_err("read_proxy"))?,
        last_city: row.get(9).map_err(|_| db_err("read_proxy"))?,
        last_timezone: row.get(10).map_err(|_| db_err("read_proxy"))?,
        last_latitude: row.get(11).map_err(|_| db_err("read_proxy"))?,
        last_longitude: row.get(12).map_err(|_| db_err("read_proxy"))?,
        last_latency_ms: latency_opt.map(|v| u32::try_from(v).unwrap_or(0)),
        health_status: health_str.parse::<ProxyHealthStatus>()?,
        last_checked_at: row.get(15).map_err(|_| db_err("read_proxy"))?,
        revision: row.get(16).map_err(|_| db_err("read_proxy"))?,
        created_at: row.get(17).map_err(|_| db_err("read_proxy"))?,
        updated_at: row.get(18).map_err(|_| db_err("read_proxy"))?,
        deleted_at: row.get(19).map_err(|_| db_err("read_proxy"))?,
    })
}

fn map_account_row(row: &Row<'_>) -> Result<ProfileAccount, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_account"))?;
    let profile_id_str: String = row.get(1).map_err(|_| db_err("read_account"))?;
    let has_notes: i64 = row.get(4).map_err(|_| db_err("read_account"))?;
    let has_totp: i64 = row.get(5).map_err(|_| db_err("read_account"))?;
    let totp_digits: i64 = row.get(6).map_err(|_| db_err("read_account"))?;
    let totp_period: i64 = row.get(7).map_err(|_| db_err("read_account"))?;
    let totp_alg: String = row.get(8).map_err(|_| db_err("read_account"))?;
    let site_origin: Option<String> = row.get(12).map_err(|_| db_err("read_account"))?;
    let has_password: i64 = row.get(13).map_err(|_| db_err("read_account"))?;

    Ok(ProfileAccount {
        id: parse_uuid_col(&id_str, "parse_account_id")?,
        profile_id: parse_uuid_col(&profile_id_str, "parse_profile_id")?,
        service_label: row.get(2).map_err(|_| db_err("read_account"))?,
        username_or_email: row.get(3).map_err(|_| db_err("read_account"))?,
        site_origin,
        has_password: has_password != 0,
        has_secret_notes: has_notes != 0,
        has_totp: has_totp != 0,
        totp_digits: u8::try_from(totp_digits).map_err(|_| db_err("parse_totp_digits"))?,
        totp_period: u32::try_from(totp_period).map_err(|_| db_err("parse_totp_period"))?,
        totp_algorithm: totp_alg.parse::<TotpAlgorithm>()?,
        revision: row.get(9).map_err(|_| db_err("read_account"))?,
        created_at: row.get(10).map_err(|_| db_err("read_account"))?,
        updated_at: row.get(11).map_err(|_| db_err("read_account"))?,
    })
}

fn map_account_secrets_row(row: &Row<'_>) -> Result<AccountSecretsEnc, AppError> {
    let account_id_str: String = row.get(0).map_err(|_| db_err("read_account_secrets"))?;
    let profile_id_str: String = row.get(1).map_err(|_| db_err("read_account_secrets"))?;
    let totp_digits: i64 = row.get(4).map_err(|_| db_err("read_account_secrets"))?;
    let totp_period: i64 = row.get(5).map_err(|_| db_err("read_account_secrets"))?;
    let totp_alg: String = row.get(6).map_err(|_| db_err("read_account_secrets"))?;

    Ok(AccountSecretsEnc {
        account_id: parse_uuid_col(&account_id_str, "parse_account_id")?,
        profile_id: parse_uuid_col(&profile_id_str, "parse_profile_id")?,
        password_enc: row.get(7).map_err(|_| db_err("read_account_secrets"))?,
        secret_notes_enc: row.get(2).map_err(|_| db_err("read_account_secrets"))?,
        totp_secret_enc: row.get(3).map_err(|_| db_err("read_account_secrets"))?,
        totp_digits: u8::try_from(totp_digits).map_err(|_| db_err("parse_totp_digits"))?,
        totp_period: u32::try_from(totp_period).map_err(|_| db_err("parse_totp_period"))?,
        totp_algorithm: totp_alg.parse::<TotpAlgorithm>()?,
    })
}

fn map_extension_row(row: &Row<'_>) -> Result<ExtensionRecord, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_extension"))?;
    let enabled_int: i64 = row.get(6).map_err(|_| db_err("read_extension"))?;
    let engine_kind_str: String = row.get(11).map_err(|_| db_err("read_extension"))?;
    let strict_int: i64 = row.get(14).map_err(|_| db_err("read_extension"))?;
    Ok(ExtensionRecord {
        id: parse_uuid_col(&id_str, "parse_extension_id")?,
        addon_id: row.get(1).map_err(|_| db_err("read_extension"))?,
        name: row.get(2).map_err(|_| db_err("read_extension"))?,
        version: row.get(3).map_err(|_| db_err("read_extension"))?,
        icon_rel_path: row.get(4).map_err(|_| db_err("read_extension"))?,
        dir_rel_path: row.get(5).map_err(|_| db_err("read_extension"))?,
        engine_kind: EngineKind::parse_str(&engine_kind_str)?,
        xpi_sha256: row.get(12).map_err(|_| db_err("read_extension"))?,
        tree_sha256: row.get(13).map_err(|_| db_err("read_extension"))?,
        strict_integrity: strict_int != 0,
        enabled_by_default: enabled_int != 0,
        revision: row.get(7).map_err(|_| db_err("read_extension"))?,
        created_at: row.get(8).map_err(|_| db_err("read_extension"))?,
        updated_at: row.get(9).map_err(|_| db_err("read_extension"))?,
        deleted_at: row.get(10).map_err(|_| db_err("read_extension"))?,
    })
}

fn map_lease_row(row: &Row<'_>) -> Result<ProfileLease, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_lease"))?;
    let pid_int: i64 = row.get(1).map_err(|_| db_err("read_lease"))?;
    let start_int: i64 = row.get(2).map_err(|_| db_err("read_lease"))?;
    let port_opt: Option<i64> = row.get(3).map_err(|_| db_err("read_lease"))?;
    let cdp_port_opt: Option<i64> = row.get(6).map_err(|_| db_err("read_lease"))?;
    Ok(ProfileLease {
        profile_id: parse_uuid_col(&id_str, "parse_profile_id")?,
        pid: u32::try_from(pid_int).map_err(|_| db_err("parse_lease_pid"))?,
        process_start_time: u64::try_from(start_int).unwrap_or(0),
        bridge_port: port_opt
            .map(|p| u16::try_from(p).map_err(|_| db_err("parse_bridge_port")))
            .transpose()?,
        cdp_port: cdp_port_opt
            .map(|p| u16::try_from(p).map_err(|_| db_err("parse_cdp_port")))
            .transpose()?,
        acquired_at: row.get(4).map_err(|_| db_err("read_lease"))?,
        heartbeat_at: row.get(5).map_err(|_| db_err("read_lease"))?,
        clear_on_exit: read_cleanup(row, 7)?,
    })
}

fn map_kernel_row(row: &Row<'_>) -> Result<KernelRecord, AppError> {
    let major_int: i64 = row.get(1).map_err(|_| db_err("read_kernel"))?;
    let active_int: i64 = row.get(6).map_err(|_| db_err("read_kernel"))?;
    let engine_kind_str: String = row.get(8).map_err(|_| db_err("read_kernel"))?;
    let dialect_opt: Option<String> = row.get(9).map_err(|_| db_err("read_kernel"))?;
    Ok(KernelRecord {
        version: row.get(0).map_err(|_| db_err("read_kernel"))?,
        firefox_major: u32::try_from(major_int).unwrap_or(0),
        engine_kind: EngineKind::parse_str(&engine_kind_str)?,
        dialect: dialect_opt
            .as_deref()
            .map(ChromiumDialect::parse_str)
            .transpose()?,
        source_repo: row.get(10).map_err(|_| db_err("read_kernel"))?,
        binary_path_override: row.get(11).map_err(|_| db_err("read_kernel"))?,
        dir_rel_path: row.get(2).map_err(|_| db_err("read_kernel"))?,
        sha256: row.get(3).map_err(|_| db_err("read_kernel"))?,
        source: row.get(4).map_err(|_| db_err("read_kernel"))?,
        ubo_rel_path: row.get(5).map_err(|_| db_err("read_kernel"))?,
        is_active: active_int != 0,
        installed_at: row.get(7).map_err(|_| db_err("read_kernel"))?,
    })
}

const PROFILE_SELECT_COLS: &str = "p.id, p.name, p.group_id, p.proxy_id, p.kernel_version, \
     p.startup_urls_json, p.notes, p.status_badge, p.color, p.ubo_enabled, \
     p.launch_count, p.last_used_at, p.revision, p.created_at, p.updated_at, p.deleted_at, \
     p.avatar_icon, p.engine_kind, p.cdp_enabled, p.browser_theme_color, p.clear_on_exit_json";

const EXTENSION_SELECT_COLS: &str = "e.id, e.addon_id, e.name, e.version, e.icon_rel_path, \
     e.dir_rel_path, e.enabled_by_default, e.revision, e.created_at, e.updated_at, e.deleted_at, \
     e.engine_kind, e.xpi_sha256, e.tree_sha256, e.strict_integrity";

const LEASE_SELECT_COLS: &str = "profile_id, pid, process_start_time, bridge_port, acquired_at, \
     heartbeat_at, cdp_port, clear_on_exit_json";

const KERNEL_SELECT_COLS: &str = "version, firefox_major, dir_rel_path, sha256, source, \
     ubo_rel_path, is_active, installed_at, engine_kind, dialect, source_repo, binary_path_override";

const PROXY_SELECT_COLS: &str = "id, name, protocol, host, port, username, \
     CASE WHEN password_enc IS NOT NULL AND LENGTH(password_enc) > 0 THEN 1 ELSE 0 END, \
     last_exit_ip, last_country, last_city, last_timezone, last_latitude, last_longitude, \
     last_latency_ms, health_status, last_checked_at, revision, created_at, updated_at, deleted_at";

const ACCOUNT_SELECT_COLS: &str = "id, profile_id, service_label, username_or_email, \
     CASE WHEN secret_notes_enc IS NOT NULL AND LENGTH(secret_notes_enc) > 0 THEN 1 ELSE 0 END, \
     CASE WHEN totp_secret_enc IS NOT NULL AND LENGTH(totp_secret_enc) > 0 THEN 1 ELSE 0 END, \
     totp_digits, totp_period, totp_algorithm, revision, created_at, updated_at, \
     site_origin, \
     CASE WHEN password_enc IS NOT NULL AND LENGTH(password_enc) > 0 THEN 1 ELSE 0 END";

fn write_profile_fingerprint(
    conn: &rusqlite::Connection,
    fp: &ProfileFingerprint,
) -> Result<(), AppError> {
    let hardware_json =
        serde_json::to_string(&fp.hardware).map_err(|_| db_err("serialize_hardware_json"))?;
    let network_policy_json = serde_json::to_string(&fp.network_policy)
        .map_err(|_| db_err("serialize_network_policy_json"))?;
    let custom_overrides_json = serde_json::to_string(&fp.custom_overrides)
        .map_err(|_| db_err("serialize_custom_overrides_json"))?;

    conn.execute(
        "INSERT INTO profile_fingerprints (\
            profile_id, engine_type, preset_id, target_os, hardware_json, \
            network_policy_json, custom_overrides_json, pinned_at, revision, updated_at\
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
        ON CONFLICT(profile_id) DO UPDATE SET \
            engine_type = excluded.engine_type, \
            preset_id = excluded.preset_id, \
            target_os = excluded.target_os, \
            hardware_json = excluded.hardware_json, \
            network_policy_json = excluded.network_policy_json, \
            custom_overrides_json = excluded.custom_overrides_json, \
            revision = profile_fingerprints.revision + 1, \
            updated_at = excluded.updated_at",
        params![
            fp.profile_id.to_string(),
            fp.engine_type,
            fp.preset_id,
            fp.target_os.as_str(),
            hardware_json,
            network_policy_json,
            custom_overrides_json,
            fp.pinned_at,
            fp.revision.max(1),
            fp.updated_at,
        ],
    )
    .map_err(|_| db_err("upsert_profile_fingerprint"))?;
    Ok(())
}

fn replace_profile_tags(
    tx: &rusqlite::Transaction<'_>,
    profile_id: Uuid,
    tag_ids: &[Uuid],
) -> Result<(), AppError> {
    tx.execute(
        "DELETE FROM profile_tags WHERE profile_id = ?1",
        [profile_id.to_string()],
    )
    .map_err(|_| db_err("clear_profile_tags"))?;

    let mut seen = BTreeSet::new();
    for &tid in tag_ids {
        if !seen.insert(tid) {
            continue;
        }
        let tag_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM tags WHERE id = ?1 AND deleted_at IS NULL",
                [tid.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_tag_exists"))?;
        if tag_exists.is_none() {
            return Err(AppError::new(ErrorCode::TagNotFound).with_param("tag_id", tid.to_string()));
        }
        tx.execute(
            "INSERT INTO profile_tags (profile_id, tag_id) VALUES (?1, ?2)",
            params![profile_id.to_string(), tid.to_string()],
        )
        .map_err(|_| db_err("insert_profile_tag"))?;
    }
    Ok(())
}

fn replace_profile_extensions(
    tx: &rusqlite::Transaction<'_>,
    profile_id: Uuid,
    extension_ids: &[Uuid],
) -> Result<(), AppError> {
    tx.execute(
        "DELETE FROM profile_extensions WHERE profile_id = ?1",
        [profile_id.to_string()],
    )
    .map_err(|_| db_err("clear_profile_extensions"))?;

    let mut seen = BTreeSet::new();
    for &eid in extension_ids {
        if !seen.insert(eid) {
            continue;
        }
        let ext_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM extensions WHERE id = ?1 AND deleted_at IS NULL",
                [eid.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_extension_exists"))?;
        if ext_exists.is_none() {
            return Err(AppError::new(ErrorCode::ExtensionNotFound)
                .with_param("extension_id", eid.to_string()));
        }
        tx.execute(
            "INSERT INTO profile_extensions (profile_id, extension_id, enabled) VALUES (?1, ?2, 1)",
            params![profile_id.to_string(), eid.to_string()],
        )
        .map_err(|_| db_err("insert_profile_extension"))?;
    }
    Ok(())
}

/// Thread-safe SQLite implementation of [`StorageRepo`].
#[derive(Clone)]
pub struct SqliteStorageRepo {
    db: Arc<Database>,
    paths: Option<DataRootPaths>,
}

impl SqliteStorageRepo {
    /// Production constructor with a configured `DataRootPaths` for rolling online backups.
    pub fn new(db: Arc<Database>, paths: DataRootPaths) -> Self {
        Self {
            db,
            paths: Some(paths),
        }
    }

    /// Lightweight test constructor for in-memory databases without a data root directory.
    pub fn in_memory(db: Arc<Database>) -> Self {
        Self { db, paths: None }
    }

    pub fn database(&self) -> &Arc<Database> {
        &self.db
    }

    pub fn paths(&self) -> Option<&DataRootPaths> {
        self.paths.as_ref()
    }

    pub(crate) fn lock_trash_fs(&self) -> Result<MutexGuard<'_, ()>, AppError> {
        self.db.lock_trash_fs()
    }

    /// Commit a profile edit as a unit. Omitted relationships are preserved;
    /// an explicitly empty list clears that relationship.
    pub fn update_profile_edit(
        &self,
        profile: &Profile,
        fp: Option<&ProfileFingerprint>,
        tag_ids: Option<&[Uuid]>,
        extension_ids: Option<&[Uuid]>,
    ) -> Result<(), AppError> {
        self.update_profile_edit_checked(profile, fp, tag_ids, extension_ids, None)
    }

    /// For deferred edits, check the revision inside the write transaction.
    pub fn update_profile_edit_checked(
        &self,
        profile: &Profile,
        fp: Option<&ProfileFingerprint>,
        tag_ids: Option<&[Uuid]>,
        extension_ids: Option<&[Uuid]>,
        expected: Option<i64>,
    ) -> Result<(), AppError> {
        if fp.is_some_and(|fp| fp.profile_id != profile.id) {
            return Err(validation_err("profile_id", "fingerprint_profile_mismatch"));
        }
        if profile.name.trim().is_empty() {
            return Err(validation_err("name", "empty"));
        }
        let startup_urls_json = serde_json::to_string(&profile.startup_urls)
            .map_err(|_| db_err("serialize_startup_urls"))?;

        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_update_profile"))?;

        if let Some(expected) = expected {
            let current: Option<i64> = tx
                .query_row(
                    "SELECT revision FROM profiles WHERE id=?1 AND deleted_at IS NULL",
                    [profile.id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_edit_version"))?;
            if current != Some(expected) {
                return Err(validation_err("revision", "revision_changed"));
            }
        }
        if let Some(gid) = profile.group_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM groups WHERE id = ?1 AND deleted_at IS NULL",
                    [gid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_group_fk"))?;
            if exists.is_none() {
                return Err(
                    AppError::new(ErrorCode::GroupNotFound).with_param("group_id", gid.to_string())
                );
            }
        }

        if let Some(pid) = profile.proxy_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM proxies WHERE id = ?1 AND deleted_at IS NULL",
                    [pid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_proxy_fk"))?;
            if exists.is_none() {
                return Err(
                    AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", pid.to_string())
                );
            }
        }

        let affected = tx
            .execute(
                "UPDATE profiles SET \
                    name = ?2, \
                    group_id = ?3, \
                    proxy_id = ?4, \
                    kernel_version = ?5, \
                    startup_urls_json = ?6, \
                    notes = ?7, \
                    status_badge = ?8, \
                    color = ?9, \
                    browser_theme_color = ?15, clear_on_exit_json = ?16, \
                    avatar_icon = ?10, \
                    engine_kind = ?11, \
                    cdp_enabled = ?12, \
                    ubo_enabled = ?13, \
                    revision = revision + 1, \
                    updated_at = ?14 \
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![
                    profile.id.to_string(),
                    profile.name,
                    profile.group_id.map(|u| u.to_string()),
                    profile.proxy_id.map(|u| u.to_string()),
                    profile.kernel_version,
                    startup_urls_json,
                    profile.notes,
                    profile.status_badge,
                    profile.color,
                    profile.avatar_icon,
                    profile.engine_kind.as_str(),
                    i64::from(profile.cdp_enabled),
                    i64::from(profile.ubo_enabled),
                    profile.updated_at,
                    profile.browser_theme_color,
                    serde_json::to_string(&profile.clear_on_exit)
                        .map_err(|_| db_err("encode_clear_on_exit"))?,
                ],
            )
            .map_err(|_| db_err("update_profile"))?;

        if affected == 0 {
            let existing: Option<Option<i64>> = tx
                .query_row(
                    "SELECT deleted_at FROM profiles WHERE id = ?1",
                    [profile.id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile"))?;
            return match existing {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", profile.id.to_string())),
                Some(_) => Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", profile.id.to_string())),
            };
        }

        if let Some(fp) = fp {
            write_profile_fingerprint(&tx, fp)?;
        }
        if let Some(ids) = tag_ids {
            replace_profile_tags(&tx, profile.id, ids)?;
        }
        if let Some(ids) = extension_ids {
            replace_profile_extensions(&tx, profile.id, ids)?;
        }

        tx.commit().map_err(|_| db_err("commit_update_profile"))?;
        Ok(())
    }

    /// Atomically verifies no active lease and `deleted_at IS NOT NULL`, then deletes
    /// the trashed profile row (cascading dependents) inside an `IMMEDIATE` transaction.
    pub fn purge_trashed_profile(&self, id: Uuid) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_purge_trashed_profile"))?;

        let existing_pid: Option<i64> = tx
            .query_row(
                "SELECT pid FROM profile_leases WHERE profile_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_lease_for_purge"))?;
        if let Some(pid) = existing_pid {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", id.to_string())
                .with_param("pid", pid.to_string()));
        }

        let affected = tx
            .execute(
                "DELETE FROM profiles WHERE id = ?1 AND deleted_at IS NOT NULL",
                [id.to_string()],
            )
            .map_err(|_| db_err("purge_trashed_profile"))?;

        if affected == 0 {
            let existing: Option<Option<i64>> = tx
                .query_row(
                    "SELECT deleted_at FROM profiles WHERE id = ?1",
                    [id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile_for_purge"))?;
            return match existing {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", id.to_string())),
                Some(None) => Err(validation_err("profile_id", "must_be_in_trash")),
                Some(Some(_)) => Err(db_err("purge_trashed_profile")),
            };
        }

        tx.commit()
            .map_err(|_| db_err("commit_purge_trashed_profile"))?;
        Ok(())
    }

    /// Atomically verifies no active lease, `deleted_at IS NOT NULL`, and
    /// `deleted_at <= cutoff_ms`, then deletes the expired trashed profile row
    /// (cascading dependents) inside an `IMMEDIATE` transaction.
    pub fn purge_expired_trashed_profile(&self, id: Uuid, cutoff_ms: i64) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_purge_expired_trashed_profile"))?;

        let existing_pid: Option<i64> = tx
            .query_row(
                "SELECT pid FROM profile_leases WHERE profile_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_lease_for_purge"))?;
        if let Some(pid) = existing_pid {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", id.to_string())
                .with_param("pid", pid.to_string()));
        }

        let affected = tx
            .execute(
                "DELETE FROM profiles WHERE id = ?1 AND deleted_at IS NOT NULL AND deleted_at <= ?2",
                params![id.to_string(), cutoff_ms],
            )
            .map_err(|_| db_err("purge_expired_trashed_profile"))?;

        if affected == 0 {
            let existing: Option<Option<i64>> = tx
                .query_row(
                    "SELECT deleted_at FROM profiles WHERE id = ?1",
                    [id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile_for_purge"))?;
            return match existing {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", id.to_string())),
                Some(None) => Err(validation_err("profile_id", "must_be_in_trash")),
                Some(Some(_)) => Err(validation_err("profile_id", "not_expired")),
            };
        }

        tx.commit()
            .map_err(|_| db_err("commit_purge_expired_trashed_profile"))?;
        Ok(())
    }

    /// Atomically checks within a single SQLite read snapshot whether the profile is
    /// currently simultaneously trashed (and `<= cutoff_ms` when `Some`) AND holds an
    /// active lease row — distinguishing a genuinely corrupt trashed+leased row from a
    /// profile that concurrently departed Trash via restore + launch.
    pub(crate) fn is_trashed_with_active_lease(
        &self,
        id: Uuid,
        cutoff_ms: Option<i64>,
    ) -> Result<bool, AppError> {
        let conn = self.db.lock_conn()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(\
                    SELECT 1 FROM profiles p \
                    INNER JOIN profile_leases l ON l.profile_id = p.id \
                    WHERE p.id = ?1 \
                      AND p.deleted_at IS NOT NULL \
                      AND (?2 IS NULL OR p.deleted_at <= ?2)\
                 )",
                params![id.to_string(), cutoff_ms],
                |r| r.get(0),
            )
            .map_err(|_| db_err("check_trashed_lease"))?;
        Ok(exists != 0)
    }

    /// Atomically acquires a lease or returns `ErrorCode::ProfileAlreadyRunning` with the active `pid`.
    pub fn acquire_lease_or_err(&self, lease: &ProfileLease) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_acquire_lease"))?;

        let profile_state: Option<Option<i64>> = tx
            .query_row(
                "SELECT deleted_at FROM profiles WHERE id = ?1",
                [lease.profile_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_for_lease"))?;

        match profile_state {
            None => {
                return Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", lease.profile_id.to_string()));
            }
            Some(Some(_)) => {
                return Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", lease.profile_id.to_string()));
            }
            Some(None) => {}
        }

        let existing_pid: Option<i64> = tx
            .query_row(
                "SELECT pid FROM profile_leases WHERE profile_id = ?1",
                [lease.profile_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_existing_lease"))?;

        if let Some(pid) = existing_pid {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", lease.profile_id.to_string())
                .with_param("pid", pid.to_string()));
        }

        tx.execute(
            "INSERT INTO profile_leases \
             (profile_id, pid, process_start_time, bridge_port, cdp_port, acquired_at, heartbeat_at, clear_on_exit_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                lease.profile_id.to_string(),
                i64::from(lease.pid),
                lease.process_start_time as i64,
                lease.bridge_port.map(i64::from),
                lease.cdp_port.map(i64::from),
                lease.acquired_at,
                lease.heartbeat_at,
                serde_json::to_string(&lease.clear_on_exit).map_err(|_| db_err("encode_clear_on_exit"))?,
            ],
        )
        .map_err(|_| db_err("insert_lease"))?;

        tx.commit().map_err(|_| db_err("commit_acquire_lease"))?;
        Ok(())
    }

    /// Bulk-hydrates list-view projections (fingerprint display metadata, primary account
    /// email/TOTP flag, and active tag IDs) for `profile_ids` in a single SQLite connection
    /// lock using chunked indexed `IN` queries, eliminating `O(3N)` N+1 round-trips.
    pub fn hydrate_profiles_bulk(
        &self,
        profile_ids: &[Uuid],
    ) -> Result<ProfileListHydration, AppError> {
        let mut out = ProfileListHydration {
            fingerprints: HashMap::with_capacity(profile_ids.len()),
            accounts: HashMap::with_capacity(profile_ids.len()),
            tag_ids: HashMap::with_capacity(profile_ids.len()),
        };
        if profile_ids.is_empty() {
            return Ok(out);
        }

        #[derive(serde::Deserialize)]
        struct HardwareDisplayProjection {
            #[serde(default)]
            display_label: String,
            #[serde(default)]
            gpu_summary: String,
        }

        const CHUNK_SIZE: usize = 400;
        let conn = self.db.lock_conn()?;

        for chunk in profile_ids.chunks(CHUNK_SIZE) {
            let placeholders = std::iter::repeat_n("?", chunk.len())
                .collect::<Vec<_>>()
                .join(", ");
            let id_strings: Vec<String> = chunk.iter().map(Uuid::to_string).collect();

            // 1. Fingerprint list projection (avoid parsing full fonts/voices/WebGL arrays)
            let fp_sql = format!(
                "SELECT profile_id, preset_id, target_os, hardware_json, custom_overrides_json \
                 FROM profile_fingerprints WHERE profile_id IN ({placeholders})"
            );
            let mut fp_stmt = conn
                .prepare(&fp_sql)
                .map_err(|_| db_err("prepare_hydrate_fingerprints"))?;
            let mut fp_rows = fp_stmt
                .query(params_from_iter(id_strings.iter()))
                .map_err(|_| db_err("query_hydrate_fingerprints"))?;
            while let Some(row) = fp_rows
                .next()
                .map_err(|_| db_err("next_hydrate_fingerprint"))?
            {
                let pid_str: String = row.get(0).map_err(|_| db_err("read_hydrate_fp"))?;
                let pid = parse_uuid_col(&pid_str, "parse_hydrate_fp_id")?;
                let preset_id: String = row.get(1).map_err(|_| db_err("read_hydrate_fp"))?;
                let target_os_str: String = row.get(2).map_err(|_| db_err("read_hydrate_fp"))?;
                let hardware_json: String = row.get(3).map_err(|_| db_err("read_hydrate_fp"))?;
                let custom_overrides_json: String =
                    row.get(4).map_err(|_| db_err("read_hydrate_fp"))?;

                let target_os: TargetOs = target_os_str.parse()?;
                let hw: HardwareDisplayProjection = serde_json::from_str(&hardware_json)
                    .map_err(|_| db_err("parse_hydrate_hardware_json"))?;
                let custom_overrides: serde_json::Value =
                    serde_json::from_str(&custom_overrides_json)
                        .map_err(|_| db_err("parse_hydrate_custom_overrides_json"))?;

                out.fingerprints.insert(
                    pid,
                    ProfileFingerprintSummary {
                        preset_id,
                        target_os,
                        device_label: hw.display_label,
                        gpu_summary: hw.gpu_summary,
                        custom_overrides,
                    },
                );
            }

            // 2. Account list projection (preserves ORDER BY created_at ASC, id ASC)
            let acc_sql = format!(
                "SELECT profile_id, username_or_email, \
                        CASE WHEN totp_secret_enc IS NOT NULL AND LENGTH(totp_secret_enc) > 0 THEN 1 ELSE 0 END \
                 FROM profile_accounts \
                 WHERE profile_id IN ({placeholders}) \
                 ORDER BY created_at ASC, id ASC"
            );
            let mut acc_stmt = conn
                .prepare(&acc_sql)
                .map_err(|_| db_err("prepare_hydrate_accounts"))?;
            let mut acc_rows = acc_stmt
                .query(params_from_iter(id_strings.iter()))
                .map_err(|_| db_err("query_hydrate_accounts"))?;
            while let Some(row) = acc_rows
                .next()
                .map_err(|_| db_err("next_hydrate_account"))?
            {
                let pid_str: String = row.get(0).map_err(|_| db_err("read_hydrate_account"))?;
                let pid = parse_uuid_col(&pid_str, "parse_hydrate_account_pid")?;
                let username: String = row.get(1).map_err(|_| db_err("read_hydrate_account"))?;
                let has_totp_int: i64 = row.get(2).map_err(|_| db_err("read_hydrate_account"))?;

                let entry = out.accounts.entry(pid).or_default();
                if entry.primary_email.is_none() {
                    let trimmed = username.trim();
                    if !trimmed.is_empty() {
                        entry.primary_email = Some(trimmed.to_string());
                    }
                }
                if has_totp_int != 0 {
                    entry.has_totp = true;
                }
            }

            // 3. Active tag IDs projection (preserves ORDER BY LOWER(t.name) ASC)
            let tag_sql = format!(
                "SELECT pt.profile_id, t.id \
                 FROM profile_tags pt \
                 JOIN tags t ON t.id = pt.tag_id \
                 WHERE pt.profile_id IN ({placeholders}) AND t.deleted_at IS NULL \
                 ORDER BY LOWER(t.name) ASC"
            );
            let mut tag_stmt = conn
                .prepare(&tag_sql)
                .map_err(|_| db_err("prepare_hydrate_tags"))?;
            let mut tag_rows = tag_stmt
                .query(params_from_iter(id_strings.iter()))
                .map_err(|_| db_err("query_hydrate_tags"))?;
            while let Some(row) = tag_rows.next().map_err(|_| db_err("next_hydrate_tag"))? {
                let pid_str: String = row.get(0).map_err(|_| db_err("read_hydrate_tag"))?;
                let tid_str: String = row.get(1).map_err(|_| db_err("read_hydrate_tag"))?;
                let pid = parse_uuid_col(&pid_str, "parse_hydrate_tag_pid")?;
                let tid = parse_uuid_col(&tid_str, "parse_hydrate_tag_tid")?;
                out.tag_ids.entry(pid).or_default().push(tid);
            }
        }

        Ok(out)
    }

    /// Updates `password_enc` on an existing `profile_accounts` row using tri-state [`SecretBlobUpdate`].
    pub fn set_account_password_enc(
        &self,
        account_id: Uuid,
        password_enc: SecretBlobUpdate,
    ) -> Result<(), AppError> {
        let (should_update, bytes) = blob_update_parts(&password_enc);
        if should_update == 0 {
            return Ok(());
        }
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE profile_accounts SET password_enc = ?2 WHERE id = ?1",
                params![account_id.to_string(), bytes],
            )
            .map_err(|_| db_err("set_account_password_enc"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::AccountNotFound)
                .with_param("account_id", account_id.to_string()));
        }
        Ok(())
    }

    // ========================================================================
    // Scoped Agent Keys & Security Audit Logs (Migration v4)
    // ========================================================================

    pub fn insert_agent_key(
        &self,
        record: &AgentKeyRecord,
        key_hash_sha256: &str,
    ) -> Result<(), AppError> {
        if record.name.trim().is_empty() {
            return Err(validation_err("name", "empty"));
        }
        if key_hash_sha256.len() != 64 || !key_hash_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(validation_err("key_hash_sha256", "invalid_sha256"));
        }
        if !(1..=10_000).contains(&record.rate_limit_rpm) {
            return Err(validation_err("rate_limit_rpm", "out_of_range"));
        }
        let scopes_json =
            serde_json::to_string(&record.scopes).map_err(|_| db_err("encode_agent_scopes"))?;
        let profiles_json = serde_json::to_string(&record.allowed_profile_ids)
            .map_err(|_| db_err("encode_agent_profiles"))?;
        let domains_json = serde_json::to_string(&record.allowed_domains)
            .map_err(|_| db_err("encode_agent_domains"))?;

        let conn = self.db.lock_conn()?;
        conn.execute(
            "INSERT INTO agent_keys (\
                id, name, key_prefix, key_hash_sha256, scopes_json, \
                allowed_profile_ids_json, allowed_domains_json, rate_limit_rpm, \
                expires_at, revoked_at, last_used_at, created_at, updated_at\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                record.id.to_string(),
                record.name.trim(),
                record.key_prefix,
                key_hash_sha256.to_ascii_lowercase(),
                scopes_json,
                profiles_json,
                domains_json,
                i64::from(record.rate_limit_rpm),
                record.expires_at,
                record.revoked_at,
                record.last_used_at,
                record.created_at,
                record.updated_at,
            ],
        )
        .map_err(|_| db_err("insert_agent_key"))?;
        Ok(())
    }

    pub fn list_agent_keys(&self) -> Result<Vec<AgentKeyRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, key_prefix, scopes_json, allowed_profile_ids_json, \
                        allowed_domains_json, rate_limit_rpm, expires_at, revoked_at, \
                        last_used_at, created_at, updated_at \
                 FROM agent_keys ORDER BY created_at DESC, id ASC",
            )
            .map_err(|_| db_err("prepare_list_agent_keys"))?;
        let mut rows = stmt
            .query([])
            .map_err(|_| db_err("query_list_agent_keys"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_agent_key"))? {
            out.push(map_agent_key_row(row)?);
        }
        Ok(out)
    }

    pub fn list_active_agent_key_auths(&self) -> Result<Vec<AgentKeyAuthRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, key_prefix, scopes_json, allowed_profile_ids_json, \
                        allowed_domains_json, rate_limit_rpm, expires_at, revoked_at, \
                        last_used_at, created_at, updated_at, key_hash_sha256 \
                 FROM agent_keys WHERE revoked_at IS NULL ORDER BY created_at DESC",
            )
            .map_err(|_| db_err("prepare_list_active_agent_keys"))?;
        let mut rows = stmt
            .query([])
            .map_err(|_| db_err("query_list_active_agent_keys"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_active_agent_key"))? {
            let record = map_agent_key_row(row)?;
            let key_hash_sha256: String = row.get(12).map_err(|_| db_err("read_agent_key_hash"))?;
            out.push(AgentKeyAuthRecord {
                record,
                key_hash_sha256,
            });
        }
        Ok(out)
    }

    pub fn revoke_agent_key(&self, id: Uuid, revoked_at: i64) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE agent_keys SET revoked_at = COALESCE(revoked_at, ?2), updated_at = ?2 WHERE id = ?1",
                params![id.to_string(), revoked_at],
            )
            .map_err(|_| db_err("revoke_agent_key"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "agent_key_id")
                .with_param("reason", "not_found"));
        }
        Ok(())
    }

    pub fn revoke_all_agent_keys(&self, revoked_at: i64) -> Result<u32, AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE agent_keys SET revoked_at = ?1, updated_at = ?1 WHERE revoked_at IS NULL",
                [revoked_at],
            )
            .map_err(|_| db_err("revoke_all_agent_keys"))?;
        Ok(affected as u32)
    }

    pub fn touch_agent_key_last_used(&self, id: Uuid, used_at: i64) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let _ = conn
            .execute(
                "UPDATE agent_keys SET last_used_at = ?2 WHERE id = ?1",
                params![id.to_string(), used_at],
            )
            .map_err(|_| db_err("touch_agent_key_last_used"))?;
        Ok(())
    }

    pub fn append_security_audit_log(&self, entry: &NewSecurityAuditLog) -> Result<i64, AppError> {
        let conn = self.db.lock_conn()?;
        conn.execute(
            "INSERT INTO security_audit_logs (\
                created_at, actor_type, agent_key_id, agent_name, \
                profile_id, action, decision, target, reason\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.created_at,
                entry.actor_type.as_str(),
                entry.agent_key_id.map(|u| u.to_string()),
                entry.agent_name,
                entry.profile_id.map(|u| u.to_string()),
                entry.action,
                entry.decision.as_str(),
                entry.target,
                entry.reason,
            ],
        )
        .map_err(|_| db_err("append_security_audit_log"))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_security_audit_logs(
        &self,
        filter: &AuditLogFilter,
    ) -> Result<Vec<SecurityAuditLogEntry>, AppError> {
        self.list_security_audit_logs_scoped(filter, &[])
    }

    /// Lists audit logs with an optional profile-pinning allowlist applied in SQL prior to `LIMIT`.
    /// When `allowed_profile_ids` is non-empty, only rows where `profile_id IS NULL` or
    /// `profile_id IN (allowed_profile_ids)` are returned.
    pub fn list_security_audit_logs_for_agent(
        &self,
        filter: &AuditLogFilter,
        allowed_profile_ids: &[Uuid],
    ) -> Result<Vec<SecurityAuditLogEntry>, AppError> {
        self.list_security_audit_logs_scoped(filter, allowed_profile_ids)
    }

    fn list_security_audit_logs_scoped(
        &self,
        filter: &AuditLogFilter,
        allowed_profile_ids: &[Uuid],
    ) -> Result<Vec<SecurityAuditLogEntry>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut sql = String::from(
            "SELECT id, created_at, actor_type, agent_key_id, agent_name, \
                    profile_id, action, decision, target, reason \
             FROM security_audit_logs WHERE 1=1",
        );
        let mut binds: Vec<SqlValue> = Vec::new();
        if let Some(decision) = filter.decision {
            sql.push_str(" AND decision = ?");
            binds.push(SqlValue::Text(decision.as_str().to_string()));
        }
        if let Some(pid) = filter.profile_id {
            sql.push_str(" AND profile_id = ?");
            binds.push(SqlValue::Text(pid.to_string()));
        }
        if let Some(kid) = filter.agent_key_id {
            sql.push_str(" AND agent_key_id = ?");
            binds.push(SqlValue::Text(kid.to_string()));
        }
        if !allowed_profile_ids.is_empty() {
            sql.push_str(" AND (profile_id IS NULL OR profile_id IN (");
            for (idx, pid) in allowed_profile_ids.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push('?');
                binds.push(SqlValue::Text(pid.to_string()));
            }
            sql.push_str("))");
        }
        let limit = i64::from(filter.limit.unwrap_or(100).clamp(1, 500));
        sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");
        binds.push(SqlValue::Integer(limit));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_audit_logs"))?;
        let mut rows = stmt
            .query(params_from_iter(binds.iter()))
            .map_err(|_| db_err("query_list_audit_logs"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_audit_log"))? {
            let actor_str: String = row.get(2).map_err(|_| db_err("read_audit_log"))?;
            let agent_key_id_str: Option<String> =
                row.get(3).map_err(|_| db_err("read_audit_log"))?;
            let profile_id_str: Option<String> =
                row.get(5).map_err(|_| db_err("read_audit_log"))?;
            let decision_str: String = row.get(7).map_err(|_| db_err("read_audit_log"))?;
            out.push(SecurityAuditLogEntry {
                id: row.get(0).map_err(|_| db_err("read_audit_log"))?,
                created_at: row.get(1).map_err(|_| db_err("read_audit_log"))?,
                actor_type: actor_str.parse::<AuditActorType>()?,
                agent_key_id: parse_opt_uuid_col(agent_key_id_str, "parse_audit_agent_key_id")?,
                agent_name: row.get(4).map_err(|_| db_err("read_audit_log"))?,
                profile_id: parse_opt_uuid_col(profile_id_str, "parse_audit_profile_id")?,
                action: row.get(6).map_err(|_| db_err("read_audit_log"))?,
                decision: decision_str.parse::<AuditDecision>()?,
                target: row.get(8).map_err(|_| db_err("read_audit_log"))?,
                reason: row.get(9).map_err(|_| db_err("read_audit_log"))?,
            });
        }
        Ok(out)
    }

    pub fn prune_old_security_audit_logs(&self, retain_latest: usize) -> Result<u64, AppError> {
        self.prune_old_security_audit_logs_partitioned(retain_latest, retain_latest.min(500))
    }

    /// Prunes authenticated/human/system rows and unauthenticated `api.auth_failed` rows in
    /// separate partitions so unauthenticated auth-failure floods can NEVER evict historical
    /// authenticated security audit logs.
    pub fn prune_old_security_audit_logs_partitioned(
        &self,
        retain_auth_latest: usize,
        retain_unauth_latest: usize,
    ) -> Result<u64, AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_prune_security_audit_logs"))?;
        let auth_deleted = tx
            .execute(
                "DELETE FROM security_audit_logs \
                 WHERE NOT (agent_key_id IS NULL AND action = 'api.auth_failed') \
                   AND id NOT IN (\
                       SELECT id FROM security_audit_logs \
                       WHERE NOT (agent_key_id IS NULL AND action = 'api.auth_failed') \
                       ORDER BY id DESC LIMIT ?1\
                   )",
                [retain_auth_latest as i64],
            )
            .map_err(|_| db_err("prune_security_audit_logs"))?;
        let unauth_deleted = tx
            .execute(
                "DELETE FROM security_audit_logs \
                 WHERE agent_key_id IS NULL AND action = 'api.auth_failed' \
                   AND id NOT IN (\
                       SELECT id FROM security_audit_logs \
                       WHERE agent_key_id IS NULL AND action = 'api.auth_failed' \
                       ORDER BY id DESC LIMIT ?1\
                   )",
                [retain_unauth_latest as i64],
            )
            .map_err(|_| db_err("prune_security_audit_logs"))?;
        tx.commit()
            .map_err(|_| db_err("commit_prune_security_audit_logs"))?;
        Ok((auth_deleted + unauth_deleted) as u64)
    }
}

fn map_agent_key_row(row: &Row<'_>) -> Result<AgentKeyRecord, AppError> {
    let id_str: String = row.get(0).map_err(|_| db_err("read_agent_key"))?;
    let scopes_json: String = row.get(3).map_err(|_| db_err("read_agent_key"))?;
    let profiles_json: String = row.get(4).map_err(|_| db_err("read_agent_key"))?;
    let domains_json: String = row.get(5).map_err(|_| db_err("read_agent_key"))?;
    let rpm_int: i64 = row.get(6).map_err(|_| db_err("read_agent_key"))?;
    Ok(AgentKeyRecord {
        id: parse_uuid_col(&id_str, "parse_agent_key_id")?,
        name: row.get(1).map_err(|_| db_err("read_agent_key"))?,
        key_prefix: row.get(2).map_err(|_| db_err("read_agent_key"))?,
        scopes: serde_json::from_str(&scopes_json).map_err(|_| db_err("parse_agent_scopes"))?,
        allowed_profile_ids: serde_json::from_str(&profiles_json)
            .map_err(|_| db_err("parse_agent_profiles"))?,
        allowed_domains: serde_json::from_str(&domains_json)
            .map_err(|_| db_err("parse_agent_domains"))?,
        rate_limit_rpm: u32::try_from(rpm_int).unwrap_or(120),
        expires_at: row.get(7).map_err(|_| db_err("read_agent_key"))?,
        revoked_at: row.get(8).map_err(|_| db_err("read_agent_key"))?,
        last_used_at: row.get(9).map_err(|_| db_err("read_agent_key"))?,
        created_at: row.get(10).map_err(|_| db_err("read_agent_key"))?,
        updated_at: row.get(11).map_err(|_| db_err("read_agent_key"))?,
    })
}

/// Lightweight fingerprint summary returned by [`SqliteStorageRepo::hydrate_profiles_bulk`].
#[derive(Debug, Clone)]
pub struct ProfileFingerprintSummary {
    pub preset_id: String,
    pub target_os: TargetOs,
    pub device_label: String,
    pub gpu_summary: String,
    pub custom_overrides: serde_json::Value,
}

/// Lightweight account summary returned by [`SqliteStorageRepo::hydrate_profiles_bulk`].
#[derive(Debug, Clone, Default)]
pub struct ProfileAccountSummary {
    pub primary_email: Option<String>,
    pub has_totp: bool,
}

/// Bulk-hydrated list-view metadata returned by [`SqliteStorageRepo::hydrate_profiles_bulk`].
#[derive(Debug, Clone, Default)]
pub struct ProfileListHydration {
    pub fingerprints: HashMap<Uuid, ProfileFingerprintSummary>,
    pub accounts: HashMap<Uuid, ProfileAccountSummary>,
    pub tag_ids: HashMap<Uuid, Vec<Uuid>>,
}

impl StorageRepo for SqliteStorageRepo {
    // ========================================================================
    // Profiles
    // ========================================================================

    fn list_profiles(&self, filter: &ProfileFilter) -> Result<Vec<Profile>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p WHERE 1=1");
        let mut bind_values: Vec<SqlValue> = Vec::new();

        if filter.only_deleted {
            sql.push_str(" AND p.deleted_at IS NOT NULL");
        } else if !filter.include_deleted {
            sql.push_str(" AND p.deleted_at IS NULL");
        }

        if let Some(group_id) = filter.group_id {
            sql.push_str(" AND p.group_id = ?");
            bind_values.push(SqlValue::Text(group_id.to_string()));
        }

        if let Some(proxy_id) = filter.proxy_id {
            sql.push_str(" AND p.proxy_id = ?");
            bind_values.push(SqlValue::Text(proxy_id.to_string()));
        }

        if let Some(tag_id) = filter.tag_id {
            sql.push_str(
                " AND EXISTS (SELECT 1 FROM profile_tags pt WHERE pt.profile_id = p.id AND pt.tag_id = ?)",
            );
            bind_values.push(SqlValue::Text(tag_id.to_string()));
        }

        let search_trimmed = filter
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let ascii_search = search_trimmed.filter(|s| s.is_ascii());
        let unicode_search = search_trimmed.filter(|s| !s.is_ascii());

        if let Some(search) = ascii_search {
            let pat = escape_like_pattern(search);
            sql.push_str(
                " AND (\
                    LOWER(p.name) LIKE ? ESCAPE '\\' \
                    OR LOWER(p.notes) LIKE ? ESCAPE '\\' \
                    OR EXISTS (SELECT 1 FROM profile_accounts pa WHERE pa.profile_id = p.id AND LOWER(pa.username_or_email) LIKE ? ESCAPE '\\') \
                    OR EXISTS (SELECT 1 FROM profile_tags pt JOIN tags t ON t.id = pt.tag_id WHERE pt.profile_id = p.id AND t.deleted_at IS NULL AND LOWER(t.name) LIKE ? ESCAPE '\\')\
                )",
            );
            for _ in 0..4 {
                bind_values.push(SqlValue::Text(pat.clone()));
            }
        }

        sql.push_str(" ORDER BY p.created_at DESC, p.id ASC");

        let mut out = {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|_| db_err("prepare_list_profiles"))?;
            let mut rows = stmt
                .query(params_from_iter(bind_values.iter()))
                .map_err(|_| db_err("query_list_profiles"))?;

            let mut profiles = Vec::new();
            while let Some(row) = rows.next().map_err(|_| db_err("next_profile"))? {
                profiles.push(map_profile_row(row)?);
            }
            profiles
        };

        if let Some(search) = unicode_search {
            let needle_lower = search.to_lowercase();
            let mut acct_stmt = conn
                .prepare("SELECT username_or_email FROM profile_accounts WHERE profile_id = ?1")
                .map_err(|_| db_err("prepare_unicode_search_accounts"))?;
            let mut tag_stmt = conn
                .prepare(
                    "SELECT t.name FROM profile_tags pt \
                     JOIN tags t ON t.id = pt.tag_id \
                     WHERE pt.profile_id = ?1 AND t.deleted_at IS NULL",
                )
                .map_err(|_| db_err("prepare_unicode_search_tags"))?;

            let mut filtered = Vec::with_capacity(out.len());
            for profile in out {
                if profile.name.to_lowercase().contains(&needle_lower)
                    || profile.notes.to_lowercase().contains(&needle_lower)
                {
                    filtered.push(profile);
                    continue;
                }

                let pid_str = profile.id.to_string();
                let mut matched = false;
                {
                    let mut acct_rows = acct_stmt
                        .query([pid_str.as_str()])
                        .map_err(|_| db_err("query_unicode_search_accounts"))?;
                    while let Some(row) = acct_rows
                        .next()
                        .map_err(|_| db_err("next_unicode_search_account"))?
                    {
                        let username: String = row.get(0).map_err(|_| db_err("read_account"))?;
                        if username.to_lowercase().contains(&needle_lower) {
                            matched = true;
                            break;
                        }
                    }
                }
                if !matched {
                    let mut tag_rows = tag_stmt
                        .query([pid_str.as_str()])
                        .map_err(|_| db_err("query_unicode_search_tags"))?;
                    while let Some(row) = tag_rows
                        .next()
                        .map_err(|_| db_err("next_unicode_search_tag"))?
                    {
                        let tag_name: String = row.get(0).map_err(|_| db_err("read_tag"))?;
                        if tag_name.to_lowercase().contains(&needle_lower) {
                            matched = true;
                            break;
                        }
                    }
                }
                if matched {
                    filtered.push(profile);
                }
            }
            out = filtered;
        }

        Ok(out)
    }

    fn list_trashed_profiles(&self) -> Result<Vec<Profile>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {PROFILE_SELECT_COLS} FROM profiles p \
             WHERE p.deleted_at IS NOT NULL ORDER BY p.deleted_at DESC, p.id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_trashed"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_trashed"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_trashed"))? {
            out.push(map_profile_row(row)?);
        }
        Ok(out)
    }

    fn get_profile(&self, id: Uuid) -> Result<Option<Profile>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {PROFILE_SELECT_COLS} FROM profiles p WHERE p.id = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_profile"))?;
        let mut rows = stmt
            .query([id.to_string()])
            .map_err(|_| db_err("query_get_profile"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_get_profile"))? {
            Ok(Some(map_profile_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_profile(&self, profile: &Profile, fp: &ProfileFingerprint) -> Result<(), AppError> {
        if profile.name.trim().is_empty() {
            return Err(validation_err("name", "empty"));
        }
        if fp.profile_id != profile.id {
            return Err(validation_err("profile_id", "fingerprint_profile_mismatch"));
        }

        let startup_urls_json = serde_json::to_string(&profile.startup_urls)
            .map_err(|_| db_err("serialize_startup_urls"))?;
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_upsert_profile"))?;

        if let Some(gid) = profile.group_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM groups WHERE id = ?1 AND deleted_at IS NULL",
                    [gid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_group_fk"))?;
            if exists.is_none() {
                return Err(
                    AppError::new(ErrorCode::GroupNotFound).with_param("group_id", gid.to_string())
                );
            }
        }

        if let Some(pid) = profile.proxy_id {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM proxies WHERE id = ?1 AND deleted_at IS NULL",
                    [pid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_proxy_fk"))?;
            if exists.is_none() {
                return Err(
                    AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", pid.to_string())
                );
            }
        }

        tx.execute(
            "INSERT INTO profiles (\
                id, name, group_id, proxy_id, kernel_version, startup_urls_json, notes, \
                status_badge, color, avatar_icon, engine_kind, cdp_enabled, ubo_enabled, \
                launch_count, last_used_at, revision, created_at, updated_at, deleted_at, browser_theme_color, clear_on_exit_json\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21) \
            ON CONFLICT(id) DO UPDATE SET \
                name = excluded.name, \
                group_id = excluded.group_id, \
                proxy_id = excluded.proxy_id, \
                kernel_version = excluded.kernel_version, \
                startup_urls_json = excluded.startup_urls_json, \
                notes = excluded.notes, \
                status_badge = excluded.status_badge, \
                color = excluded.color, \
                browser_theme_color = excluded.browser_theme_color, clear_on_exit_json = excluded.clear_on_exit_json, \
                avatar_icon = excluded.avatar_icon, \
                engine_kind = excluded.engine_kind, \
                cdp_enabled = excluded.cdp_enabled, \
                ubo_enabled = excluded.ubo_enabled, \
                launch_count = excluded.launch_count, \
                last_used_at = excluded.last_used_at, \
                revision = profiles.revision + 1, \
                updated_at = excluded.updated_at, \
                deleted_at = excluded.deleted_at",
            params![
                profile.id.to_string(),
                profile.name,
                profile.group_id.map(|u| u.to_string()),
                profile.proxy_id.map(|u| u.to_string()),
                profile.kernel_version,
                startup_urls_json,
                profile.notes,
                profile.status_badge,
                profile.color,
                profile.avatar_icon,
                profile.engine_kind.as_str(),
                i64::from(profile.cdp_enabled),
                i64::from(profile.ubo_enabled),
                profile.launch_count as i64,
                profile.last_used_at,
                profile.revision.max(1),
                profile.created_at,
                profile.updated_at,
                profile.deleted_at,
                profile.browser_theme_color,
                serde_json::to_string(&profile.clear_on_exit).map_err(|_| db_err("encode_clear_on_exit"))?,
            ],
        )
        .map_err(|_| db_err("upsert_profile"))?;

        write_profile_fingerprint(&tx, fp)?;

        tx.commit().map_err(|_| db_err("commit_upsert_profile"))?;
        Ok(())
    }

    fn update_profile(&self, profile: &Profile) -> Result<(), AppError> {
        self.update_profile_edit(profile, None, None, None)
    }

    fn soft_delete_profile(&self, id: Uuid, deleted_at: i64) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_soft_delete_profile"))?;

        let existing_pid: Option<i64> = tx
            .query_row(
                "SELECT pid FROM profile_leases WHERE profile_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_lease_for_soft_delete"))?;
        if let Some(pid) = existing_pid {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", id.to_string())
                .with_param("pid", pid.to_string()));
        }

        let affected = tx
            .execute(
                "UPDATE profiles SET deleted_at = ?2, updated_at = ?2, revision = revision + 1 \
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![id.to_string(), deleted_at],
            )
            .map_err(|_| db_err("soft_delete_profile"))?;

        if affected == 0 {
            let existing: Option<Option<i64>> = tx
                .query_row(
                    "SELECT deleted_at FROM profiles WHERE id = ?1",
                    [id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile"))?;
            return match existing {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", id.to_string())),
                Some(_) => Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", id.to_string())),
            };
        }

        tx.commit()
            .map_err(|_| db_err("commit_soft_delete_profile"))?;
        Ok(())
    }

    fn restore_profile(&self, id: Uuid, updated_at: i64) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_restore_profile"))?;

        let affected = tx
            .execute(
                "UPDATE profiles SET deleted_at = NULL, updated_at = ?2, revision = revision + 1 \
                 WHERE id = ?1 AND deleted_at IS NOT NULL",
                params![id.to_string(), updated_at],
            )
            .map_err(|_| db_err("restore_profile"))?;

        if affected == 0 {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM profiles WHERE id = ?1",
                    [id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile"))?;
            return match exists {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", id.to_string())),
                Some(_) => Err(validation_err("profile_id", "not_in_trash")),
            };
        }

        tx.commit().map_err(|_| db_err("commit_restore_profile"))?;
        Ok(())
    }

    fn purge_profile(&self, id: Uuid) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_purge_profile"))?;

        let existing_pid: Option<i64> = tx
            .query_row(
                "SELECT pid FROM profile_leases WHERE profile_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_lease_for_purge"))?;
        if let Some(pid) = existing_pid {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", id.to_string())
                .with_param("pid", pid.to_string()));
        }

        let affected = tx
            .execute("DELETE FROM profiles WHERE id = ?1", [id.to_string()])
            .map_err(|_| db_err("purge_profile"))?;
        if affected == 0 {
            return Err(
                AppError::new(ErrorCode::ProfileNotFound).with_param("profile_id", id.to_string())
            );
        }

        tx.commit().map_err(|_| db_err("commit_purge_profile"))?;
        Ok(())
    }

    fn list_expired_trash_profiles(&self, cutoff_ms: i64) -> Result<Vec<Profile>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {PROFILE_SELECT_COLS} FROM profiles p \
             WHERE p.deleted_at IS NOT NULL AND p.deleted_at <= ?1 \
             ORDER BY p.deleted_at ASC, p.id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_expired"))?;
        let mut rows = stmt
            .query([cutoff_ms])
            .map_err(|_| db_err("query_list_expired"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_expired"))? {
            out.push(map_profile_row(row)?);
        }
        Ok(out)
    }

    fn record_profile_launch(&self, id: Uuid, launched_at: i64) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE profiles \
                 SET launch_count = launch_count + 1, \
                     last_used_at = ?2, \
                     updated_at = ?2, \
                     revision = revision + 1 \
                 WHERE id = ?1",
                params![id.to_string(), launched_at],
            )
            .map_err(|_| db_err("record_profile_launch"))?;
        if affected == 0 {
            return Err(
                AppError::new(ErrorCode::ProfileNotFound).with_param("profile_id", id.to_string())
            );
        }
        Ok(())
    }

    fn assign_profile_proxy(
        &self,
        profile_id: Uuid,
        proxy_id: Option<Uuid>,
        updated_at: i64,
    ) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        if let Some(pid) = proxy_id {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM proxies WHERE id = ?1 AND deleted_at IS NULL",
                    [pid.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_proxy_exists"))?;
            if exists.is_none() {
                return Err(
                    AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", pid.to_string())
                );
            }
        }

        let affected = conn
            .execute(
                "UPDATE profiles \
                 SET proxy_id = ?2, updated_at = ?3, revision = revision + 1 \
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![
                    profile_id.to_string(),
                    proxy_id.map(|u| u.to_string()),
                    updated_at
                ],
            )
            .map_err(|_| db_err("assign_profile_proxy"))?;

        if affected == 0 {
            let existing: Option<Option<i64>> = conn
                .query_row(
                    "SELECT deleted_at FROM profiles WHERE id = ?1",
                    [profile_id.to_string()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| db_err("check_profile"))?;
            return match existing {
                None => Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", profile_id.to_string())),
                Some(_) => Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", profile_id.to_string())),
            };
        }
        Ok(())
    }

    // ========================================================================
    // Profile Fingerprints
    // ========================================================================

    fn get_profile_fingerprint(
        &self,
        profile_id: Uuid,
    ) -> Result<Option<ProfileFingerprint>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT profile_id, engine_type, preset_id, target_os, hardware_json, \
                        network_policy_json, custom_overrides_json, pinned_at, revision, updated_at \
                 FROM profile_fingerprints WHERE profile_id = ?1",
            )
            .map_err(|_| db_err("prepare_get_fingerprint"))?;
        let mut rows = stmt
            .query([profile_id.to_string()])
            .map_err(|_| db_err("query_get_fingerprint"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_fingerprint"))? {
            Ok(Some(map_fingerprint_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_profile_fingerprint(&self, fp: &ProfileFingerprint) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let profile_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1",
                [fp.profile_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_exists"))?;
        if profile_exists.is_none() {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", fp.profile_id.to_string()));
        }

        write_profile_fingerprint(&conn, fp)
    }

    // ========================================================================
    // Groups
    // ========================================================================

    fn list_groups_with_counts(&self) -> Result<Vec<GroupWithCount>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT g.id, g.name, g.color, g.sort_order, g.revision, g.created_at, g.updated_at, g.deleted_at, \
                        COUNT(p.id) AS profile_count \
                 FROM groups g \
                 LEFT JOIN profiles p ON p.group_id = g.id AND p.deleted_at IS NULL \
                 WHERE g.deleted_at IS NULL \
                 GROUP BY g.id \
                 ORDER BY g.sort_order ASC, LOWER(g.name) ASC",
            )
            .map_err(|_| db_err("prepare_list_groups"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_groups"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_group"))? {
            let group = map_group_row(row)?;
            let count_int: i64 = row.get(8).map_err(|_| db_err("read_group_count"))?;
            out.push(GroupWithCount {
                group,
                profile_count: u32::try_from(count_int).unwrap_or(0),
            });
        }
        Ok(out)
    }

    fn get_group(&self, id: Uuid) -> Result<Option<Group>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, color, sort_order, revision, created_at, updated_at, deleted_at \
                 FROM groups WHERE id = ?1",
            )
            .map_err(|_| db_err("prepare_get_group"))?;
        let mut rows = stmt
            .query([id.to_string()])
            .map_err(|_| db_err("query_get_group"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_group"))? {
            Ok(Some(map_group_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_group(&self, group: &Group) -> Result<(), AppError> {
        let trimmed = group.name.trim();
        if trimmed.is_empty() {
            return Err(validation_err("name", "empty"));
        }
        let conn = self.db.lock_conn()?;

        let dup: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM groups WHERE LOWER(name) = LOWER(?1) AND id != ?2 AND deleted_at IS NULL",
                params![trimmed, group.id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_duplicate_group"))?;

        if dup.is_some() {
            return Err(AppError::new(ErrorCode::DuplicateName)
                .with_param("entity", "group")
                .with_param("name", trimmed.to_string()));
        }

        conn.execute(
            "INSERT INTO groups (id, name, color, sort_order, revision, created_at, updated_at, deleted_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(id) DO UPDATE SET \
                 name = excluded.name, \
                 color = excluded.color, \
                 sort_order = excluded.sort_order, \
                 revision = groups.revision + 1, \
                 updated_at = excluded.updated_at, \
                 deleted_at = excluded.deleted_at",
            params![
                group.id.to_string(),
                trimmed,
                group.color,
                group.sort_order,
                group.revision.max(1),
                group.created_at,
                group.updated_at,
                group.deleted_at,
            ],
        )
        .map_err(|_| db_err("upsert_group"))?;
        Ok(())
    }

    fn delete_group(&self, id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute("DELETE FROM groups WHERE id = ?1", [id.to_string()])
            .map_err(|_| db_err("delete_group"))?;
        if affected == 0 {
            return Err(
                AppError::new(ErrorCode::GroupNotFound).with_param("group_id", id.to_string())
            );
        }
        Ok(())
    }

    // ========================================================================
    // Tags & Profile-Tag Links
    // ========================================================================

    fn list_tags_with_counts(&self) -> Result<Vec<TagWithCount>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT t.id, t.name, t.color, t.revision, t.created_at, t.updated_at, t.deleted_at, \
                        COUNT(p.id) AS profile_count \
                 FROM tags t \
                 LEFT JOIN profile_tags pt ON pt.tag_id = t.id \
                 LEFT JOIN profiles p ON p.id = pt.profile_id AND p.deleted_at IS NULL \
                 WHERE t.deleted_at IS NULL \
                 GROUP BY t.id \
                 ORDER BY LOWER(t.name) ASC",
            )
            .map_err(|_| db_err("prepare_list_tags"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_tags"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_tag"))? {
            let tag = map_tag_row(row)?;
            let count_int: i64 = row.get(7).map_err(|_| db_err("read_tag_count"))?;
            out.push(TagWithCount {
                tag,
                profile_count: u32::try_from(count_int).unwrap_or(0),
            });
        }
        Ok(out)
    }

    fn get_tag(&self, id: Uuid) -> Result<Option<Tag>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, color, revision, created_at, updated_at, deleted_at \
                 FROM tags WHERE id = ?1",
            )
            .map_err(|_| db_err("prepare_get_tag"))?;
        let mut rows = stmt
            .query([id.to_string()])
            .map_err(|_| db_err("query_get_tag"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_tag"))? {
            Ok(Some(map_tag_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_tag(&self, tag: &Tag) -> Result<(), AppError> {
        let trimmed = tag.name.trim();
        if trimmed.is_empty() {
            return Err(validation_err("name", "empty"));
        }
        let conn = self.db.lock_conn()?;

        let dup: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM tags WHERE LOWER(name) = LOWER(?1) AND id != ?2 AND deleted_at IS NULL",
                params![trimmed, tag.id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_duplicate_tag"))?;
        if dup.is_some() {
            return Err(AppError::new(ErrorCode::DuplicateName)
                .with_param("entity", "tag")
                .with_param("name", trimmed.to_string()));
        }

        conn.execute(
            "INSERT INTO tags (id, name, color, revision, created_at, updated_at, deleted_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(id) DO UPDATE SET \
                 name = excluded.name, \
                 color = excluded.color, \
                 revision = tags.revision + 1, \
                 updated_at = excluded.updated_at, \
                 deleted_at = excluded.deleted_at",
            params![
                tag.id.to_string(),
                trimmed,
                tag.color,
                tag.revision.max(1),
                tag.created_at,
                tag.updated_at,
                tag.deleted_at,
            ],
        )
        .map_err(|err| {
            if is_unique_constraint(&err) {
                AppError::new(ErrorCode::DuplicateName)
                    .with_param("entity", "tag")
                    .with_param("name", trimmed.to_string())
            } else {
                db_err("upsert_tag")
            }
        })?;
        Ok(())
    }

    fn delete_tag(&self, id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute("DELETE FROM tags WHERE id = ?1", [id.to_string()])
            .map_err(|_| db_err("delete_tag"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::TagNotFound).with_param("tag_id", id.to_string()));
        }
        Ok(())
    }

    fn list_profile_tags(&self, profile_id: Uuid) -> Result<Vec<Tag>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT t.id, t.name, t.color, t.revision, t.created_at, t.updated_at, t.deleted_at \
                 FROM tags t \
                 JOIN profile_tags pt ON pt.tag_id = t.id \
                 WHERE pt.profile_id = ?1 AND t.deleted_at IS NULL \
                 ORDER BY LOWER(t.name) ASC",
            )
            .map_err(|_| db_err("prepare_list_profile_tags"))?;
        let mut rows = stmt
            .query([profile_id.to_string()])
            .map_err(|_| db_err("query_list_profile_tags"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_profile_tag"))? {
            out.push(map_tag_row(row)?);
        }
        Ok(out)
    }

    fn set_profile_tags(&self, profile_id: Uuid, tag_ids: &[Uuid]) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_set_profile_tags"))?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1",
                [profile_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_exists"))?;
        if exists.is_none() {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string()));
        }

        replace_profile_tags(&tx, profile_id, tag_ids)?;

        tx.commit().map_err(|_| db_err("commit_set_profile_tags"))?;
        Ok(())
    }

    // ========================================================================
    // Proxies & Anti-Correlation Occupancy
    // ========================================================================

    fn list_proxies(&self) -> Result<Vec<ProxyNode>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {PROXY_SELECT_COLS} FROM proxies WHERE deleted_at IS NULL \
             ORDER BY created_at DESC, id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_proxies"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_proxies"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_proxy"))? {
            out.push(map_proxy_row(row)?);
        }
        Ok(out)
    }

    fn get_proxy(&self, id: Uuid) -> Result<Option<ProxyNode>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {PROXY_SELECT_COLS} FROM proxies WHERE id = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_proxy"))?;
        let mut rows = stmt
            .query([id.to_string()])
            .map_err(|_| db_err("query_get_proxy"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_proxy"))? {
            Ok(Some(map_proxy_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn get_proxy_password_enc(&self, id: Uuid) -> Result<Option<Vec<u8>>, AppError> {
        let conn = self.db.lock_conn()?;
        let row: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT password_enc FROM proxies WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("get_proxy_password_enc"))?;

        match row {
            None => {
                Err(AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", id.to_string()))
            }
            Some(bytes) => Ok(bytes),
        }
    }

    fn upsert_proxy(
        &self,
        proxy: &ProxyNode,
        password_enc: SecretBlobUpdate,
    ) -> Result<(), AppError> {
        if proxy.host.trim().is_empty() {
            return Err(validation_err("host", "empty"));
        }
        if proxy.port == 0 {
            return Err(validation_err("port", "out_of_range"));
        }

        let (update_pw, pw_bytes) = blob_update_parts(&password_enc);
        let conn = self.db.lock_conn()?;
        conn.execute(
            "INSERT INTO proxies (\
                id, name, protocol, host, port, username, password_enc, \
                last_exit_ip, last_country, last_city, last_timezone, \
                last_latitude, last_longitude, last_latency_ms, health_status, \
                last_checked_at, revision, created_at, updated_at, deleted_at\
            ) VALUES (\
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20\
            ) ON CONFLICT(id) DO UPDATE SET \
                name = excluded.name, \
                protocol = excluded.protocol, \
                host = excluded.host, \
                port = excluded.port, \
                username = excluded.username, \
                password_enc = CASE WHEN ?21 = 1 THEN excluded.password_enc ELSE proxies.password_enc END, \
                last_exit_ip = excluded.last_exit_ip, \
                last_country = excluded.last_country, \
                last_city = excluded.last_city, \
                last_timezone = excluded.last_timezone, \
                last_latitude = excluded.last_latitude, \
                last_longitude = excluded.last_longitude, \
                last_latency_ms = excluded.last_latency_ms, \
                health_status = excluded.health_status, \
                last_checked_at = excluded.last_checked_at, \
                revision = proxies.revision + 1, \
                updated_at = excluded.updated_at, \
                deleted_at = excluded.deleted_at",
            params![
                proxy.id.to_string(),
                proxy.name,
                proxy.protocol.as_str(),
                proxy.host.trim(),
                i64::from(proxy.port),
                proxy.username,
                pw_bytes,
                proxy.last_exit_ip,
                proxy.last_country,
                proxy.last_city,
                proxy.last_timezone,
                proxy.last_latitude,
                proxy.last_longitude,
                proxy.last_latency_ms.map(i64::from),
                proxy.health_status.as_str(),
                proxy.last_checked_at,
                proxy.revision.max(1),
                proxy.created_at,
                proxy.updated_at,
                proxy.deleted_at,
                update_pw,
            ],
        )
        .map_err(|_| db_err("upsert_proxy"))?;
        Ok(())
    }

    fn update_proxy_health(&self, report: &ProxyHealthReport) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = if report.health_status == ProxyHealthStatus::Error {
            conn.execute(
                "UPDATE proxies SET \
                    last_exit_ip = COALESCE(?2, last_exit_ip), \
                    last_country = COALESCE(?3, last_country), \
                    last_city = COALESCE(?4, last_city), \
                    last_timezone = COALESCE(?5, last_timezone), \
                    last_latitude = COALESCE(?6, last_latitude), \
                    last_longitude = COALESCE(?7, last_longitude), \
                    last_latency_ms = NULL, \
                    health_status = ?8, \
                    last_checked_at = ?9, \
                    updated_at = ?9, \
                    revision = revision + 1 \
                 WHERE id = ?1",
                params![
                    report.proxy_id.to_string(),
                    report.exit_ip,
                    report.country,
                    report.city,
                    report.timezone,
                    report.latitude,
                    report.longitude,
                    report.health_status.as_str(),
                    report.checked_at,
                ],
            )
        } else {
            conn.execute(
                "UPDATE proxies SET \
                    last_exit_ip = ?2, \
                    last_country = ?3, \
                    last_city = ?4, \
                    last_timezone = ?5, \
                    last_latitude = ?6, \
                    last_longitude = ?7, \
                    last_latency_ms = ?8, \
                    health_status = ?9, \
                    last_checked_at = ?10, \
                    updated_at = ?10, \
                    revision = revision + 1 \
                 WHERE id = ?1",
                params![
                    report.proxy_id.to_string(),
                    report.exit_ip,
                    report.country,
                    report.city,
                    report.timezone,
                    report.latitude,
                    report.longitude,
                    report.latency_ms.map(i64::from),
                    report.health_status.as_str(),
                    report.checked_at,
                ],
            )
        }
        .map_err(|_| db_err("update_proxy_health"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ProxyNotFound)
                .with_param("proxy_id", report.proxy_id.to_string()));
        }
        Ok(())
    }

    fn delete_proxy(&self, id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute("DELETE FROM proxies WHERE id = ?1", [id.to_string()])
            .map_err(|_| db_err("delete_proxy"))?;
        if affected == 0 {
            return Err(
                AppError::new(ErrorCode::ProxyNotFound).with_param("proxy_id", id.to_string())
            );
        }
        Ok(())
    }

    fn get_proxy_usage(&self, proxy_id: Uuid) -> Result<ProxyUsage, AppError> {
        let conn = self.db.lock_conn()?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM proxies WHERE id = ?1",
                [proxy_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_proxy_exists"))?;
        if exists.is_none() {
            return Err(AppError::new(ErrorCode::ProxyNotFound)
                .with_param("proxy_id", proxy_id.to_string()));
        }

        let mut stmt = conn
            .prepare(
                "SELECT id, name FROM profiles \
                 WHERE proxy_id = ?1 AND deleted_at IS NULL \
                 ORDER BY LOWER(name) ASC, id ASC",
            )
            .map_err(|_| db_err("prepare_proxy_usage"))?;
        let mut rows = stmt
            .query([proxy_id.to_string()])
            .map_err(|_| db_err("query_proxy_usage"))?;

        let mut profile_ids = Vec::new();
        let mut profile_names = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_proxy_usage"))? {
            let pid_str: String = row.get(0).map_err(|_| db_err("read_proxy_usage"))?;
            let pname: String = row.get(1).map_err(|_| db_err("read_proxy_usage"))?;
            profile_ids.push(parse_uuid_col(&pid_str, "parse_profile_id")?);
            profile_names.push(pname);
        }

        Ok(ProxyUsage {
            proxy_id,
            count: profile_ids.len() as u32,
            profile_ids,
            profile_names,
        })
    }

    fn list_all_proxy_usages(&self) -> Result<Vec<ProxyUsage>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT px.id, p.id, p.name \
                 FROM proxies px \
                 LEFT JOIN profiles p ON p.proxy_id = px.id AND p.deleted_at IS NULL \
                 WHERE px.deleted_at IS NULL \
                 ORDER BY px.created_at DESC, px.id ASC, LOWER(p.name) ASC, p.id ASC",
            )
            .map_err(|_| db_err("prepare_list_proxy_usages"))?;
        let mut rows = stmt
            .query([])
            .map_err(|_| db_err("query_list_proxy_usages"))?;

        let mut usages: Vec<ProxyUsage> = Vec::new();
        let mut index_by_proxy: BTreeMap<Uuid, usize> = BTreeMap::new();

        while let Some(row) = rows.next().map_err(|_| db_err("next_proxy_usage"))? {
            let proxy_id_str: String = row.get(0).map_err(|_| db_err("read_proxy_usage"))?;
            let proxy_id = parse_uuid_col(&proxy_id_str, "parse_proxy_id")?;
            let prof_id_opt: Option<String> = row.get(1).map_err(|_| db_err("read_proxy_usage"))?;
            let prof_name_opt: Option<String> =
                row.get(2).map_err(|_| db_err("read_proxy_usage"))?;

            let idx = if let Some(&existing_idx) = index_by_proxy.get(&proxy_id) {
                existing_idx
            } else {
                let next_idx = usages.len();
                index_by_proxy.insert(proxy_id, next_idx);
                usages.push(ProxyUsage {
                    proxy_id,
                    count: 0,
                    profile_ids: Vec::new(),
                    profile_names: Vec::new(),
                });
                next_idx
            };

            if let (Some(pid_s), Some(pname)) = (prof_id_opt, prof_name_opt) {
                let usage = &mut usages[idx];
                usage
                    .profile_ids
                    .push(parse_uuid_col(&pid_s, "parse_profile_id")?);
                usage.profile_names.push(pname);
                usage.count = usage.profile_ids.len() as u32;
            }
        }

        Ok(usages)
    }

    // ========================================================================
    // Profile Accounts & Encrypted Blobs
    // ========================================================================

    fn list_profile_accounts(&self, profile_id: Uuid) -> Result<Vec<ProfileAccount>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {ACCOUNT_SELECT_COLS} FROM profile_accounts \
             WHERE profile_id = ?1 ORDER BY created_at ASC, id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_accounts"))?;
        let mut rows = stmt
            .query([profile_id.to_string()])
            .map_err(|_| db_err("query_list_accounts"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_account"))? {
            out.push(map_account_row(row)?);
        }
        Ok(out)
    }

    fn get_profile_account(&self, account_id: Uuid) -> Result<Option<ProfileAccount>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {ACCOUNT_SELECT_COLS} FROM profile_accounts WHERE id = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_account"))?;
        let mut rows = stmt
            .query([account_id.to_string()])
            .map_err(|_| db_err("query_get_account"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_account"))? {
            Ok(Some(map_account_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn get_account_secrets_enc(
        &self,
        account_id: Uuid,
    ) -> Result<Option<AccountSecretsEnc>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, profile_id, secret_notes_enc, totp_secret_enc, \
                        totp_digits, totp_period, totp_algorithm, password_enc \
                 FROM profile_accounts WHERE id = ?1",
            )
            .map_err(|_| db_err("prepare_get_account_secrets"))?;
        let mut rows = stmt
            .query([account_id.to_string()])
            .map_err(|_| db_err("query_get_account_secrets"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_account_secrets"))? {
            Ok(Some(map_account_secrets_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn list_profile_totp_secrets_enc(
        &self,
        profile_ids: &[Uuid],
    ) -> Result<Vec<AccountSecretsEnc>, AppError> {
        if profile_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut unique_ids = Vec::with_capacity(profile_ids.len());
        let mut seen = BTreeSet::new();
        for &id in profile_ids {
            if seen.insert(id) {
                unique_ids.push(SqlValue::Text(id.to_string()));
            }
        }

        let placeholders = vec!["?"; unique_ids.len()].join(", ");
        let sql = format!(
            "SELECT id, profile_id, secret_notes_enc, totp_secret_enc, \
                    totp_digits, totp_period, totp_algorithm, password_enc \
             FROM profile_accounts \
             WHERE profile_id IN ({placeholders}) \
               AND totp_secret_enc IS NOT NULL \
               AND LENGTH(totp_secret_enc) > 0 \
             ORDER BY profile_id ASC, created_at ASC, id ASC"
        );

        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_totp_secrets"))?;
        let mut rows = stmt
            .query(params_from_iter(unique_ids.iter()))
            .map_err(|_| db_err("query_list_totp_secrets"))?;

        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_totp_secrets"))? {
            out.push(map_account_secrets_row(row)?);
        }
        Ok(out)
    }

    fn upsert_profile_account(
        &self,
        account: &ProfileAccount,
        secret_notes_enc: SecretBlobUpdate,
        totp_secret_enc: SecretBlobUpdate,
    ) -> Result<(), AppError> {
        if account.service_label.trim().is_empty() {
            return Err(validation_err("service_label", "empty"));
        }
        if !matches!(account.totp_digits, 6 | 8) {
            return Err(validation_err("totp_digits", "must_be_6_or_8"));
        }
        if account.totp_period == 0 {
            return Err(validation_err("totp_period", "must_be_positive"));
        }

        let conn = self.db.lock_conn()?;
        let profile_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1",
                [account.profile_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_exists"))?;
        if profile_exists.is_none() {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", account.profile_id.to_string()));
        }

        let (update_notes, notes_bytes) = blob_update_parts(&secret_notes_enc);
        let (update_totp, totp_bytes) = blob_update_parts(&totp_secret_enc);

        conn.execute(
            "INSERT INTO profile_accounts (\
                id, profile_id, service_label, username_or_email, site_origin, \
                secret_notes_enc, totp_secret_enc, totp_digits, totp_period, \
                totp_algorithm, revision, created_at, updated_at\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
            ON CONFLICT(id) DO UPDATE SET \
                service_label = excluded.service_label, \
                username_or_email = excluded.username_or_email, \
                site_origin = excluded.site_origin, \
                secret_notes_enc = CASE WHEN ?14 = 1 THEN excluded.secret_notes_enc ELSE profile_accounts.secret_notes_enc END, \
                totp_secret_enc = CASE WHEN ?15 = 1 THEN excluded.totp_secret_enc ELSE profile_accounts.totp_secret_enc END, \
                totp_digits = excluded.totp_digits, \
                totp_period = excluded.totp_period, \
                totp_algorithm = excluded.totp_algorithm, \
                revision = profile_accounts.revision + 1, \
                updated_at = excluded.updated_at",
            params![
                account.id.to_string(),
                account.profile_id.to_string(),
                account.service_label.trim(),
                account.username_or_email,
                account.site_origin,
                notes_bytes,
                totp_bytes,
                i64::from(account.totp_digits),
                i64::from(account.totp_period),
                account.totp_algorithm.as_str(),
                account.revision.max(1),
                account.created_at,
                account.updated_at,
                update_notes,
                update_totp,
            ],
        )
        .map_err(|_| db_err("upsert_profile_account"))?;

        Ok(())
    }

    fn set_account_password_enc(
        &self,
        account_id: Uuid,
        password_enc: SecretBlobUpdate,
    ) -> Result<(), AppError> {
        SqliteStorageRepo::set_account_password_enc(self, account_id, password_enc)
    }

    fn delete_profile_account(&self, account_id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "DELETE FROM profile_accounts WHERE id = ?1",
                [account_id.to_string()],
            )
            .map_err(|_| db_err("delete_profile_account"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::AccountNotFound)
                .with_param("account_id", account_id.to_string()));
        }
        Ok(())
    }

    // ========================================================================
    // Extensions & Profile-Extension Links
    // ========================================================================

    fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {EXTENSION_SELECT_COLS} \
             FROM extensions e WHERE e.deleted_at IS NULL ORDER BY LOWER(e.name) ASC, e.id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_extensions"))?;
        let mut rows = stmt
            .query([])
            .map_err(|_| db_err("query_list_extensions"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_extension"))? {
            out.push(map_extension_row(row)?);
        }
        Ok(out)
    }

    fn get_extension(&self, id: Uuid) -> Result<Option<ExtensionRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {EXTENSION_SELECT_COLS} FROM extensions e WHERE e.id = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_extension"))?;
        let mut rows = stmt
            .query([id.to_string()])
            .map_err(|_| db_err("query_get_extension"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_extension"))? {
            Ok(Some(map_extension_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_extension(&self, extension: &ExtensionRecord) -> Result<(), AppError> {
        if extension.name.trim().is_empty() || extension.addon_id.trim().is_empty() {
            return Err(validation_err("extension", "empty_name_or_addon_id"));
        }
        let conn = self.db.lock_conn()?;
        conn.execute(
            "INSERT INTO extensions (\
                id, addon_id, name, version, icon_rel_path, dir_rel_path, \
                engine_kind, xpi_sha256, tree_sha256, strict_integrity, \
                enabled_by_default, revision, created_at, updated_at, deleted_at\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
            ON CONFLICT(id) DO UPDATE SET \
                addon_id = excluded.addon_id, \
                name = excluded.name, \
                version = excluded.version, \
                icon_rel_path = excluded.icon_rel_path, \
                dir_rel_path = excluded.dir_rel_path, \
                engine_kind = excluded.engine_kind, \
                xpi_sha256 = excluded.xpi_sha256, \
                tree_sha256 = excluded.tree_sha256, \
                strict_integrity = excluded.strict_integrity, \
                enabled_by_default = excluded.enabled_by_default, \
                revision = extensions.revision + 1, \
                updated_at = excluded.updated_at, \
                deleted_at = excluded.deleted_at",
            params![
                extension.id.to_string(),
                extension.addon_id,
                extension.name,
                extension.version,
                extension.icon_rel_path,
                extension.dir_rel_path,
                extension.engine_kind.as_str(),
                extension.xpi_sha256,
                extension.tree_sha256,
                i64::from(extension.strict_integrity),
                i64::from(extension.enabled_by_default),
                extension.revision.max(1),
                extension.created_at,
                extension.updated_at,
                extension.deleted_at,
            ],
        )
        .map_err(|_| db_err("upsert_extension"))?;
        Ok(())
    }

    fn set_extension_default(
        &self,
        id: Uuid,
        enabled_by_default: bool,
        updated_at: i64,
    ) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE extensions SET enabled_by_default = ?2, updated_at = ?3, revision = revision + 1 \
                 WHERE id = ?1",
                params![id.to_string(), i64::from(enabled_by_default), updated_at],
            )
            .map_err(|_| db_err("set_extension_default"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ExtensionNotFound)
                .with_param("extension_id", id.to_string()));
        }
        Ok(())
    }

    fn set_extension_strict_integrity(
        &self,
        id: Uuid,
        strict_integrity: bool,
        updated_at: i64,
    ) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE extensions SET strict_integrity = ?2, updated_at = ?3, revision = revision + 1 \
                 WHERE id = ?1",
                params![id.to_string(), i64::from(strict_integrity), updated_at],
            )
            .map_err(|_| db_err("set_extension_strict_integrity"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ExtensionNotFound)
                .with_param("extension_id", id.to_string()));
        }
        Ok(())
    }

    fn update_extension_hashes(
        &self,
        id: Uuid,
        xpi_sha256: Option<&str>,
        tree_sha256: Option<&str>,
        updated_at: i64,
    ) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE extensions SET xpi_sha256 = ?2, tree_sha256 = ?3, updated_at = ?4, revision = revision + 1 \
                 WHERE id = ?1",
                params![id.to_string(), xpi_sha256, tree_sha256, updated_at],
            )
            .map_err(|_| db_err("update_extension_hashes"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ExtensionNotFound)
                .with_param("extension_id", id.to_string()));
        }
        Ok(())
    }

    fn delete_extension(&self, id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute("DELETE FROM extensions WHERE id = ?1", [id.to_string()])
            .map_err(|_| db_err("delete_extension"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ExtensionNotFound)
                .with_param("extension_id", id.to_string()));
        }
        Ok(())
    }

    fn list_profile_extensions(&self, profile_id: Uuid) -> Result<Vec<ExtensionRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {EXTENSION_SELECT_COLS} \
             FROM extensions e \
             JOIN profile_extensions pe ON pe.extension_id = e.id \
             WHERE pe.profile_id = ?1 AND pe.enabled = 1 AND e.deleted_at IS NULL \
             ORDER BY LOWER(e.name) ASC, e.id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_profile_extensions"))?;
        let mut rows = stmt
            .query([profile_id.to_string()])
            .map_err(|_| db_err("query_list_profile_extensions"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_profile_extension"))? {
            out.push(map_extension_row(row)?);
        }
        Ok(out)
    }

    fn set_profile_extensions(
        &self,
        profile_id: Uuid,
        extension_ids: &[Uuid],
    ) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_set_profile_extensions"))?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM profiles WHERE id = ?1",
                [profile_id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_exists"))?;
        if exists.is_none() {
            return Err(AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string()));
        }

        replace_profile_extensions(&tx, profile_id, extension_ids)?;

        tx.commit()
            .map_err(|_| db_err("commit_set_profile_extensions"))?;
        Ok(())
    }

    // ========================================================================
    // Profile Leases
    // ========================================================================

    fn list_leases(&self) -> Result<Vec<ProfileLease>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql =
            format!("SELECT {LEASE_SELECT_COLS} FROM profile_leases ORDER BY acquired_at ASC");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_leases"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_leases"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_lease"))? {
            out.push(map_lease_row(row)?);
        }
        Ok(out)
    }

    fn get_lease(&self, profile_id: Uuid) -> Result<Option<ProfileLease>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {LEASE_SELECT_COLS} FROM profile_leases WHERE profile_id = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_lease"))?;
        let mut rows = stmt
            .query([profile_id.to_string()])
            .map_err(|_| db_err("query_get_lease"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_lease"))? {
            Ok(Some(map_lease_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn try_acquire_lease(&self, lease: &ProfileLease) -> Result<bool, AppError> {
        match self.acquire_lease_or_err(lease) {
            Ok(()) => Ok(true),
            Err(err) if err.code == ErrorCode::ProfileAlreadyRunning => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn replace_lease(&self, lease: &ProfileLease) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_replace_lease"))?;

        let profile_state: Option<Option<i64>> = tx
            .query_row(
                "SELECT deleted_at FROM profiles WHERE id = ?1",
                [lease.profile_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_profile_for_lease"))?;

        match profile_state {
            None => {
                return Err(AppError::new(ErrorCode::ProfileNotFound)
                    .with_param("profile_id", lease.profile_id.to_string()));
            }
            Some(Some(_)) => {
                return Err(AppError::new(ErrorCode::ProfileInTrash)
                    .with_param("profile_id", lease.profile_id.to_string()));
            }
            Some(None) => {}
        }

        tx.execute(
            "INSERT OR REPLACE INTO profile_leases \
             (profile_id, pid, process_start_time, bridge_port, cdp_port, acquired_at, heartbeat_at, clear_on_exit_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                lease.profile_id.to_string(),
                i64::from(lease.pid),
                lease.process_start_time as i64,
                lease.bridge_port.map(i64::from),
                lease.cdp_port.map(i64::from),
                lease.acquired_at,
                lease.heartbeat_at,
                serde_json::to_string(&lease.clear_on_exit).map_err(|_| db_err("encode_clear_on_exit"))?,
            ],
        )
        .map_err(|_| db_err("replace_lease"))?;

        tx.commit().map_err(|_| db_err("commit_replace_lease"))?;
        Ok(())
    }

    fn update_lease_heartbeat(&self, profile_id: Uuid, heartbeat_at: i64) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute(
                "UPDATE profile_leases SET heartbeat_at = ?2 WHERE profile_id = ?1",
                params![profile_id.to_string(), heartbeat_at],
            )
            .map_err(|_| db_err("update_lease_heartbeat"))?;
        if affected == 0 {
            return Err(AppError::new(ErrorCode::ProfileNotRunning)
                .with_param("profile_id", profile_id.to_string()));
        }
        Ok(())
    }

    fn release_lease(&self, profile_id: Uuid) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        conn.execute(
            "DELETE FROM profile_leases WHERE profile_id = ?1",
            [profile_id.to_string()],
        )
        .map_err(|_| db_err("release_lease"))?;
        Ok(())
    }

    // ========================================================================
    // Kernels
    // ========================================================================

    fn list_kernels(&self) -> Result<Vec<KernelRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {KERNEL_SELECT_COLS} FROM kernels ORDER BY installed_at DESC, version DESC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_list_kernels"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_kernels"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_kernel"))? {
            out.push(map_kernel_row(row)?);
        }
        Ok(out)
    }

    fn get_kernel(&self, version: &str) -> Result<Option<KernelRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!("SELECT {KERNEL_SELECT_COLS} FROM kernels WHERE version = ?1");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_kernel"))?;
        let mut rows = stmt
            .query([version])
            .map_err(|_| db_err("query_get_kernel"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_kernel"))? {
            Ok(Some(map_kernel_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn get_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
    ) -> Result<Option<KernelRecord>, AppError> {
        let conn = self.db.lock_conn()?;
        let sql = format!(
            "SELECT {KERNEL_SELECT_COLS} FROM kernels WHERE engine_kind = ?1 AND is_active = 1 LIMIT 1"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|_| db_err("prepare_get_active_kernel"))?;
        let mut rows = stmt
            .query([engine_kind.as_str()])
            .map_err(|_| db_err("query_get_active_kernel"))?;
        if let Some(row) = rows.next().map_err(|_| db_err("next_active_kernel"))? {
            Ok(Some(map_kernel_row(row)?))
        } else {
            Ok(None)
        }
    }

    fn upsert_kernel(&self, kernel: &KernelRecord) -> Result<(), AppError> {
        if kernel.version.trim().is_empty() {
            return Err(validation_err("version", "empty"));
        }
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_upsert_kernel"))?;

        if kernel.is_active {
            tx.execute(
                "UPDATE kernels SET is_active = 0 WHERE engine_kind = ?1 AND version != ?2",
                params![kernel.engine_kind.as_str(), kernel.version.as_str()],
            )
            .map_err(|_| db_err("clear_active_kernels"))?;
        }

        tx.execute(
            "INSERT INTO kernels (\
                version, firefox_major, dir_rel_path, sha256, source, \
                ubo_rel_path, is_active, installed_at, \
                engine_kind, dialect, source_repo, binary_path_override\
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
            ON CONFLICT(version) DO UPDATE SET \
                firefox_major = excluded.firefox_major, \
                dir_rel_path = excluded.dir_rel_path, \
                sha256 = excluded.sha256, \
                source = excluded.source, \
                ubo_rel_path = excluded.ubo_rel_path, \
                is_active = excluded.is_active, \
                installed_at = excluded.installed_at, \
                engine_kind = excluded.engine_kind, \
                dialect = excluded.dialect, \
                source_repo = excluded.source_repo, \
                binary_path_override = excluded.binary_path_override",
            params![
                kernel.version,
                i64::from(kernel.firefox_major),
                kernel.dir_rel_path,
                kernel.sha256,
                kernel.source,
                kernel.ubo_rel_path,
                i64::from(kernel.is_active),
                kernel.installed_at,
                kernel.engine_kind.as_str(),
                kernel.dialect.map(|d| d.as_str()),
                kernel.source_repo,
                kernel.binary_path_override,
            ],
        )
        .map_err(|_| db_err("upsert_kernel"))?;

        tx.commit().map_err(|_| db_err("commit_upsert_kernel"))?;
        Ok(())
    }

    fn set_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
        version: &str,
    ) -> Result<(), AppError> {
        let mut conn = self.db.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| db_err("begin_set_active_kernel"))?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM kernels WHERE version = ?1 AND engine_kind = ?2",
                params![version, engine_kind.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| db_err("check_kernel_exists"))?;
        if exists.is_none() {
            return Err(
                AppError::new(ErrorCode::KernelNotFound).with_param("version", version.to_string())
            );
        }

        tx.execute(
            "UPDATE kernels SET is_active = 0 WHERE engine_kind = ?1",
            [engine_kind.as_str()],
        )
        .map_err(|_| db_err("clear_active_kernels"))?;
        tx.execute(
            "UPDATE kernels SET is_active = 1 WHERE version = ?1 AND engine_kind = ?2",
            params![version, engine_kind.as_str()],
        )
        .map_err(|_| db_err("activate_kernel"))?;

        tx.commit()
            .map_err(|_| db_err("commit_set_active_kernel"))?;
        Ok(())
    }

    fn delete_kernel(&self, version: &str) -> Result<(), AppError> {
        let conn = self.db.lock_conn()?;
        let affected = conn
            .execute("DELETE FROM kernels WHERE version = ?1", [version])
            .map_err(|_| db_err("delete_kernel"))?;
        if affected == 0 {
            return Err(
                AppError::new(ErrorCode::KernelNotFound).with_param("version", version.to_string())
            );
        }
        Ok(())
    }

    fn count_running_profiles_for_kernel_and_engine(
        &self,
        engine_kind: EngineKind,
        version: &str,
    ) -> Result<u32, AppError> {
        let conn = self.db.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) \
                 FROM profile_leases pl \
                 JOIN profiles p ON p.id = pl.profile_id \
                 WHERE p.engine_kind = ?1 \
                   AND (\
                       p.kernel_version = ?2 \
                       OR (p.kernel_version IS NULL AND EXISTS (\
                           SELECT 1 FROM kernels k \
                           WHERE k.version = ?2 AND k.engine_kind = ?1 AND k.is_active = 1\
                       ))\
                   )",
                params![engine_kind.as_str(), version],
                |r| r.get(0),
            )
            .map_err(|_| db_err("count_running_profiles_for_kernel"))?;
        Ok(u32::try_from(count).unwrap_or(0))
    }

    // ========================================================================
    // App Settings KV
    // ========================================================================

    fn get_setting_raw(&self, key: &str) -> Result<Option<String>, AppError> {
        let conn = self.db.lock_conn()?;
        conn.query_row(
            "SELECT value_json FROM app_settings WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| db_err("get_setting_raw"))
    }

    fn set_setting_raw(
        &self,
        key: &str,
        value_json: &str,
        updated_at: i64,
    ) -> Result<(), AppError> {
        if key.trim().is_empty() {
            return Err(validation_err("key", "empty"));
        }
        let conn = self.db.lock_conn()?;
        conn.execute(
            "INSERT INTO app_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, updated_at],
        )
        .map_err(|_| db_err("set_setting_raw"))?;
        Ok(())
    }

    fn list_settings_raw(&self) -> Result<BTreeMap<String, String>, AppError> {
        let conn = self.db.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT key, value_json FROM app_settings ORDER BY key ASC")
            .map_err(|_| db_err("prepare_list_settings"))?;
        let mut rows = stmt.query([]).map_err(|_| db_err("query_list_settings"))?;
        let mut map = BTreeMap::new();
        while let Some(row) = rows.next().map_err(|_| db_err("next_setting"))? {
            let k: String = row.get(0).map_err(|_| db_err("read_setting"))?;
            let v: String = row.get(1).map_err(|_| db_err("read_setting"))?;
            map.insert(k, v);
        }
        Ok(map)
    }

    // ========================================================================
    // Rolling Online DB Backups
    // ========================================================================

    fn create_backup(&self) -> Result<BackupInfo, AppError> {
        let paths = self.paths.as_ref().ok_or_else(|| {
            AppError::new(ErrorCode::BackupFailed).with_param("reason", "no_data_root_configured")
        })?;
        BackupManager::new(paths.clone(), Arc::clone(&self.db)).create_backup_now()
    }

    fn list_backups(&self) -> Result<Vec<BackupInfo>, AppError> {
        let Some(paths) = self.paths.as_ref() else {
            return Ok(Vec::new());
        };
        BackupManager::new(paths.clone(), Arc::clone(&self.db)).list_backups()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_repo() -> SqliteStorageRepo {
        let db = Arc::new(Database::open_in_memory().unwrap());
        SqliteStorageRepo::in_memory(db)
    }

    fn make_profile(
        name: &str,
        group_id: Option<Uuid>,
        proxy_id: Option<Uuid>,
    ) -> (Profile, ProfileFingerprint) {
        let id = Uuid::new_v4();
        let profile = Profile {
            id,
            name: name.into(),
            group_id,
            proxy_id,
            kernel_version: None,
            startup_urls: vec![
                "https://mail.google.com".into(),
                "https://ads.google.com".into(),
            ],
            notes: "VIP 100%_real note".into(),
            status_badge: Some("warm".into()),
            color: Some("#2563eb".into()),
            avatar_icon: None,
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            engine_kind: EngineKind::Camoufox,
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
            preset_id: "win11-rtx4060".into(),
            target_os: TargetOs::Windows,
            hardware: PinnedHardware {
                preset_id: "win11-rtx4060".into(),
                target_os: TargetOs::Windows,
                os_version: "10.0".into(),
                display_label: "Win 11 · RTX 4060".into(),
                gpu_summary: "RTX 4060".into(),
                memory_gb: 32,
                properties: serde_json::Map::new(),
            },
            network_policy: NetworkPolicy::default(),
            custom_overrides: serde_json::json!({"navigator.hardwareConcurrency": 8}),
            pinned_at: 1_000,
            revision: 1,
            updated_at: 1_000,
        };
        (profile, fp)
    }

    #[test]
    fn profiles_fingerprints_search_and_filters() {
        let repo = test_repo();

        let grp = Group {
            id: Uuid::new_v4(),
            name: "Google Ads".into(),
            color: Some("#0ea5e9".into()),
            sort_order: 1,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_group(&grp).unwrap();

        let tag = Tag {
            id: Uuid::new_v4(),
            name: "high-trust".into(),
            color: None,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_tag(&tag).unwrap();

        let (mut p1, fp1) = make_profile("Ads Account Alpha", Some(grp.id), None);
        let (p2, fp2) = make_profile("YouTube Beta", None, None);
        repo.upsert_profile(&p1, &fp1).unwrap();
        repo.upsert_profile(&p2, &fp2).unwrap();
        repo.set_profile_tags(p1.id, &[tag.id, tag.id]).unwrap();

        // Add account on p1 for email search
        let acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p1.id,
            service_label: "Google".into(),
            username_or_email: "alex.ads@gmail.com".into(),
            site_origin: None,
            has_password: false,
            has_secret_notes: false,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 200,
            updated_at: 200,
        };
        repo.upsert_profile_account(&acct, SecretBlobUpdate::Keep, SecretBlobUpdate::Keep)
            .unwrap();

        // Revision increments on update
        p1.notes = "Updated 50%_discount note".into();
        p1.updated_at = 2_000;
        repo.update_profile(&p1).unwrap();
        let fetched = repo.get_profile(p1.id).unwrap().unwrap();
        assert_eq!(fetched.revision, 2);
        assert_eq!(fetched.startup_urls.len(), 2);
        assert!(fetched.ubo_enabled);

        // Launch recording
        repo.record_profile_launch(p1.id, 5_000).unwrap();
        let launched = repo.get_profile(p1.id).unwrap().unwrap();
        assert_eq!(launched.launch_count, 1);
        assert_eq!(launched.last_used_at, Some(5_000));
        assert_eq!(launched.revision, 3);

        // Search by name, escaped LIKE wildcard `%_`, account email, and tag name
        let by_email = repo
            .list_profiles(&ProfileFilter {
                search: Some("alex.ads@gmail".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_email.len(), 1);
        assert_eq!(by_email[0].id, p1.id);

        let by_tag_search = repo
            .list_profiles(&ProfileFilter {
                search: Some("high-trust".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_tag_search.len(), 1);

        let by_wildcard = repo
            .list_profiles(&ProfileFilter {
                search: Some("50%_discount".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_wildcard.len(), 1);
        assert_eq!(by_wildcard[0].id, p1.id);

        // Filter by group_id and tag_id
        let by_group = repo
            .list_profiles(&ProfileFilter {
                group_id: Some(grp.id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_group.len(), 1);

        let by_tag = repo
            .list_profiles(&ProfileFilter {
                tag_id: Some(tag.id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_tag.len(), 1);

        // Soft delete exclusion vs only_deleted vs include_deleted
        repo.soft_delete_profile(p2.id, 9_000).unwrap();
        assert_eq!(
            repo.list_profiles(&ProfileFilter::default()).unwrap().len(),
            1
        );
        assert_eq!(
            repo.list_profiles(&ProfileFilter {
                only_deleted: true,
                ..Default::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            repo.list_profiles(&ProfileFilter {
                include_deleted: true,
                ..Default::default()
            })
            .unwrap()
            .len(),
            2
        );
    }

    #[test]
    fn groups_and_tags_counts_duplicates_and_fk_behavior() {
        let repo = test_repo();

        let g_empty = Group {
            id: Uuid::new_v4(),
            name: "Empty Group".into(),
            color: None,
            sort_order: 0,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        let g_used = Group {
            id: Uuid::new_v4(),
            name: "Active Group".into(),
            color: None,
            sort_order: 1,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        repo.upsert_group(&g_empty).unwrap();
        repo.upsert_group(&g_used).unwrap();

        // Duplicate group name (case-insensitive) rejected
        let g_dup = Group {
            id: Uuid::new_v4(),
            name: "active group".into(),
            color: None,
            sort_order: 2,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        assert_eq!(
            repo.upsert_group(&g_dup).unwrap_err().code,
            ErrorCode::DuplicateName
        );

        let (p_active, fp_a) = make_profile("P Active", Some(g_used.id), None);
        let (p_trashed, fp_t) = make_profile("P Trashed", Some(g_used.id), None);
        repo.upsert_profile(&p_active, &fp_a).unwrap();
        repo.upsert_profile(&p_trashed, &fp_t).unwrap();
        repo.soft_delete_profile(p_trashed.id, 500).unwrap();

        let groups = repo.list_groups_with_counts().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(
            groups
                .iter()
                .find(|g| g.group.id == g_empty.id)
                .unwrap()
                .profile_count,
            0
        );
        assert_eq!(
            groups
                .iter()
                .find(|g| g.group.id == g_used.id)
                .unwrap()
                .profile_count,
            1
        );

        // Delete group -> ON DELETE SET NULL on profiles.group_id
        repo.delete_group(g_used.id).unwrap();
        assert_eq!(
            repo.get_profile(p_active.id).unwrap().unwrap().group_id,
            None
        );

        // Tags duplicate + cascade delete
        let t1 = Tag {
            id: Uuid::new_v4(),
            name: "US".into(),
            color: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        let t_dup = Tag {
            id: Uuid::new_v4(),
            name: "us".into(),
            color: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        repo.upsert_tag(&t1).unwrap();
        assert_eq!(
            repo.upsert_tag(&t_dup).unwrap_err().code,
            ErrorCode::DuplicateName
        );
        repo.set_profile_tags(p_active.id, &[t1.id]).unwrap();
        repo.set_profile_tags(p_trashed.id, &[t1.id]).unwrap();
        let tags = repo.list_tags_with_counts().unwrap();
        assert_eq!(tags[0].profile_count, 1);

        repo.delete_tag(t1.id).unwrap();
        assert!(repo.list_profile_tags(p_active.id).unwrap().is_empty());
    }

    #[test]
    fn proxies_secret_isolation_keep_semantics_and_usage_occupancy() {
        let repo = test_repo();
        let proxy_id = Uuid::new_v4();
        let mut proxy = ProxyNode {
            id: proxy_id,
            name: "US Residential #1".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.4".into(),
            port: 1080,
            username: Some("user1".into()),
            has_password: false,
            last_exit_ip: None,
            last_country: None,
            last_city: None,
            last_timezone: None,
            last_latitude: None,
            last_longitude: None,
            last_latency_ms: None,
            health_status: ProxyHealthStatus::Unchecked,
            last_checked_at: None,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };

        let ct = b"\x01encrypted-aead-password-blob".to_vec();
        repo.upsert_proxy(&proxy, SecretBlobUpdate::Set(ct.clone()))
            .unwrap();

        let fetched = repo.get_proxy(proxy_id).unwrap().unwrap();
        assert!(fetched.has_password);
        assert_eq!(
            repo.get_proxy_password_enc(proxy_id).unwrap(),
            Some(ct.clone())
        );

        // Metadata edit with Keep preserves password_enc
        proxy.name = "US Residential #1 Renamed".into();
        proxy.updated_at = 200;
        repo.upsert_proxy(&proxy, SecretBlobUpdate::Keep).unwrap();
        assert_eq!(
            repo.get_proxy_password_enc(proxy_id).unwrap(),
            Some(ct.clone())
        );

        // Update health report
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id,
            exit_ip: Some("198.51.100.4".into()),
            country: Some("US".into()),
            city: Some("New York".into()),
            timezone: Some("America/New_York".into()),
            latitude: Some(40.7128),
            longitude: Some(-74.0060),
            latency_ms: Some(42),
            health_status: ProxyHealthStatus::Ok,
            checked_at: 300,
        })
        .unwrap();
        let healthy = repo.get_proxy(proxy_id).unwrap().unwrap();
        assert_eq!(healthy.health_status, ProxyHealthStatus::Ok);
        assert_eq!(healthy.last_city.as_deref(), Some("New York"));
        assert_eq!(healthy.last_latency_ms, Some(42));

        // Occupancy counts active profiles only
        let (p1, fp1) = make_profile("Gmail 1", None, Some(proxy_id));
        let (p2, fp2) = make_profile("Gmail 2 Trashed", None, Some(proxy_id));
        repo.upsert_profile(&p1, &fp1).unwrap();
        repo.upsert_profile(&p2, &fp2).unwrap();
        repo.soft_delete_profile(p2.id, 400).unwrap();

        let usage = repo.get_proxy_usage(proxy_id).unwrap();
        assert_eq!(usage.count, 1);
        assert_eq!(usage.profile_ids, vec![p1.id]);
        assert_eq!(usage.profile_names, vec!["Gmail 1".to_string()]);

        let all_usages = repo.list_all_proxy_usages().unwrap();
        assert_eq!(all_usages.len(), 1);
        assert_eq!(all_usages[0].count, 1);

        // Clear password explicitly
        repo.upsert_proxy(&proxy, SecretBlobUpdate::Clear).unwrap();
        assert!(!repo.get_proxy(proxy_id).unwrap().unwrap().has_password);
        assert_eq!(repo.get_proxy_password_enc(proxy_id).unwrap(), None);

        // Delete proxy -> ON DELETE SET NULL on profiles.proxy_id
        repo.delete_proxy(proxy_id).unwrap();
        assert_eq!(repo.get_profile(p1.id).unwrap().unwrap().proxy_id, None);
    }

    #[test]
    fn accounts_secret_keep_batch_totp_leases_kernels_extensions_and_settings() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();
        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let repo = SqliteStorageRepo::new(db, paths);

        let (p1, fp1) = make_profile("P1", None, None);
        let (mut p2, fp2) = make_profile("P2", None, None);
        p2.kernel_version = Some("158.0".into());
        repo.upsert_profile(&p1, &fp1).unwrap();
        repo.upsert_profile(&p2, &fp2).unwrap();

        // Accounts + batch TOTP lookup
        let mut a1 = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p1.id,
            service_label: "Google".into(),
            username_or_email: "one@gmail.com".into(),
            site_origin: None,
            has_password: false,
            has_secret_notes: false,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 10,
            updated_at: 10,
        };
        repo.upsert_profile_account(
            &a1,
            SecretBlobUpdate::Set(b"enc-notes".to_vec()),
            SecretBlobUpdate::Set(b"enc-totp".to_vec()),
        )
        .unwrap();

        // Update metadata with Keep preserves both blobs
        a1.service_label = "Google Workspace".into();
        a1.updated_at = 20;
        repo.upsert_profile_account(&a1, SecretBlobUpdate::Keep, SecretBlobUpdate::Keep)
            .unwrap();
        let fetched_acct = repo.get_profile_account(a1.id).unwrap().unwrap();
        assert!(fetched_acct.has_secret_notes);
        assert!(fetched_acct.has_totp);
        assert_eq!(fetched_acct.revision, 2);

        let sec = repo.get_account_secrets_enc(a1.id).unwrap().unwrap();
        assert_eq!(
            sec.secret_notes_enc.as_deref(),
            Some(b"enc-notes".as_slice())
        );
        assert_eq!(sec.totp_secret_enc.as_deref(), Some(b"enc-totp".as_slice()));

        let batch = repo.list_profile_totp_secrets_enc(&[p1.id, p2.id]).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].account_id, a1.id);

        // Kernels single-active switch + running count
        let k158 = KernelRecord {
            version: "158.0".into(),
            firefox_major: 158,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: Some("daijro/camoufox".into()),
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-158.0".into(),
            sha256: "aaa".into(),
            source: "github".into(),
            ubo_rel_path: None,
            is_active: true,
            installed_at: 100,
        };
        let k159 = KernelRecord {
            version: "159.0-beta.43".into(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: Some("daijro/camoufox".into()),
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-159.0-beta.43".into(),
            sha256: "bbb".into(),
            source: "github".into(),
            ubo_rel_path: Some("kernels/camoufox-159.0-beta.43/addons/UBO".into()),
            is_active: false,
            installed_at: 200,
        };
        repo.upsert_kernel(&k158).unwrap();
        repo.upsert_kernel(&k159).unwrap();
        repo.set_active_kernel("159.0-beta.43").unwrap();
        assert_eq!(
            repo.get_active_kernel().unwrap().unwrap().version,
            "159.0-beta.43"
        );
        assert!(!repo.get_kernel("158.0").unwrap().unwrap().is_active);
        assert_eq!(
            repo.set_active_kernel("nonexistent").unwrap_err().code,
            ErrorCode::KernelNotFound
        );

        // Leases: p1 (follows active 159) and p2 (pinned to 158)
        let l1 = ProfileLease {
            profile_id: p1.id,
            pid: 1111,
            process_start_time: 1000,
            bridge_port: Some(10801),
            cdp_port: None,
            acquired_at: 500,
            heartbeat_at: 500,
            clear_on_exit: Default::default(),
        };
        let l2 = ProfileLease {
            profile_id: p2.id,
            pid: 2222,
            process_start_time: 2000,
            bridge_port: None,
            cdp_port: None,
            acquired_at: 501,
            heartbeat_at: 501,
            clear_on_exit: Default::default(),
        };
        assert!(repo.try_acquire_lease(&l1).unwrap());
        assert!(!repo.try_acquire_lease(&l1).unwrap());
        assert_eq!(
            repo.acquire_lease_or_err(&l1).unwrap_err().code,
            ErrorCode::ProfileAlreadyRunning
        );
        assert!(repo.try_acquire_lease(&l2).unwrap());
        repo.update_lease_heartbeat(p1.id, 999).unwrap();
        assert_eq!(repo.get_lease(p1.id).unwrap().unwrap().heartbeat_at, 999);

        assert_eq!(
            repo.count_running_profiles_for_kernel("159.0-beta.43")
                .unwrap(),
            1
        );
        assert_eq!(repo.count_running_profiles_for_kernel("158.0").unwrap(), 1);
        repo.release_lease(p1.id).unwrap();
        assert_eq!(
            repo.count_running_profiles_for_kernel("159.0-beta.43")
                .unwrap(),
            0
        );

        // Extensions + bindings
        let ext = ExtensionRecord {
            id: Uuid::new_v4(),
            addon_id: "uBlock0@raymondhill.net".into(),
            name: "uBlock Origin".into(),
            version: "1.60.0".into(),
            icon_rel_path: None,
            dir_rel_path: "extensions/ubo".into(),
            engine_kind: EngineKind::Camoufox,
            xpi_sha256: None,
            tree_sha256: None,
            strict_integrity: false,
            enabled_by_default: false,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_extension(&ext).unwrap();
        repo.set_extension_default(ext.id, true, 150).unwrap();
        assert!(
            repo.get_extension(ext.id)
                .unwrap()
                .unwrap()
                .enabled_by_default
        );
        repo.set_profile_extensions(p1.id, &[ext.id]).unwrap();
        assert_eq!(repo.list_profile_extensions(p1.id).unwrap().len(), 1);
        repo.delete_extension(ext.id).unwrap();
        assert!(repo.list_profile_extensions(p1.id).unwrap().is_empty());

        // Settings KV
        repo.set_setting_raw("language", "\"zh-CN\"", 100).unwrap();
        repo.set_setting_raw("theme", "\"dark\"", 101).unwrap();
        assert_eq!(
            repo.get_setting_raw("language").unwrap().as_deref(),
            Some("\"zh-CN\"")
        );
        assert_eq!(repo.list_settings_raw().unwrap().len(), 2);

        // Delegated online backup through StorageRepo trait
        let bkp = repo.create_backup().unwrap();
        assert!(bkp.size_bytes > 0);
        assert_eq!(repo.list_backups().unwrap().len(), 1);
    }

    #[test]
    fn update_trashed_profile_rejected_and_leased_profile_blocks_soft_delete_and_purge() {
        let repo = test_repo();
        let (mut p1, fp1) = make_profile("Guarded Profile", None, None);
        repo.upsert_profile(&p1, &fp1).unwrap();

        // Active lease blocks both soft_delete_profile and purge_profile atomically
        let lease = ProfileLease {
            profile_id: p1.id,
            pid: 7777,
            process_start_time: 1_234,
            bridge_port: Some(15000),
            cdp_port: None,
            acquired_at: 1_000,
            heartbeat_at: 1_000,
            clear_on_exit: Default::default(),
        };
        assert!(repo.try_acquire_lease(&lease).unwrap());

        let sd_err = repo.soft_delete_profile(p1.id, 2_000).unwrap_err();
        assert_eq!(sd_err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(sd_err.params.get("pid").map(String::as_str), Some("7777"));

        let purge_err = repo.purge_profile(p1.id).unwrap_err();
        assert_eq!(purge_err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(
            purge_err.params.get("pid").map(String::as_str),
            Some("7777")
        );

        // Release lease -> soft delete succeeds, then update_profile MUST fail with ProfileInTrash
        repo.release_lease(p1.id).unwrap();
        repo.soft_delete_profile(p1.id, 3_000).unwrap();

        let rev_before = repo.get_profile(p1.id).unwrap().unwrap().revision;
        p1.name = "Should Not Mutate".into();
        p1.updated_at = 4_000;
        let upd_err = repo.update_profile(&p1).unwrap_err();
        assert_eq!(upd_err.code, ErrorCode::ProfileInTrash);
        assert_eq!(
            repo.get_profile(p1.id).unwrap().unwrap().revision,
            rev_before
        );

        // Non-existent profile still returns ProfileNotFound
        let (missing, _) = make_profile("Missing", None, None);
        assert_eq!(
            repo.update_profile(&missing).unwrap_err().code,
            ErrorCode::ProfileNotFound
        );
    }

    #[test]
    fn unicode_case_insensitive_search_matches_name_notes_accounts_and_tags() {
        let repo = test_repo();

        let (mut p_uni, fp_uni) = make_profile("ÜBER МОСКВА CAFÉ", None, None);
        p_uni.notes = "Заметка: naïve résumé 100%".into();
        let (p_other, fp_other) = make_profile("Plain English Profile", None, None);
        repo.upsert_profile(&p_uni, &fp_uni).unwrap();
        repo.upsert_profile(&p_other, &fp_other).unwrap();

        let tag_uni = Tag {
            id: Uuid::new_v4(),
            name: "ЕВРОПА-VIP".into(),
            color: None,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_tag(&tag_uni).unwrap();
        repo.set_profile_tags(p_uni.id, &[tag_uni.id]).unwrap();

        let acct_uni = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p_uni.id,
            service_label: "Mail".into(),
            username_or_email: "МЮНХЕН.user@example.com".into(),
            site_origin: None,
            has_password: false,
            has_secret_notes: false,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 100,
            updated_at: 100,
        };
        repo.upsert_profile_account(&acct_uni, SecretBlobUpdate::Keep, SecretBlobUpdate::Keep)
            .unwrap();

        for query in [
            "ÜBER",
            "über",
            "МОСКВА",
            "москва",
            "CAFÉ",
            "café",
            "ЗАМЕТКА",
            "naïve",
            "мюнхен.user",
            "европа-vip",
        ] {
            let results = repo
                .list_profiles(&ProfileFilter {
                    search: Some(query.into()),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                results.len(),
                1,
                "expected 1 match for Unicode query {query:?}"
            );
            assert_eq!(results[0].id, p_uni.id);
        }

        // Literal % in Unicode search is not treated as a wildcard
        assert!(repo
            .list_profiles(&ProfileFilter {
                search: Some("ÜBER%CAFÉ".into()),
                ..Default::default()
            })
            .unwrap()
            .is_empty());
    }

    #[test]
    fn purge_trashed_profile_enforces_trash_and_lease_guards_atomically() {
        let repo = test_repo();

        // Missing profile -> ProfileNotFound
        let missing_id = Uuid::new_v4();
        let err = repo.purge_trashed_profile(missing_id).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileNotFound);

        // Active (non-trashed) profile -> ValidationFailed(must_be_in_trash)
        let (p, fp) = make_profile("Active Profile", None, None);
        repo.upsert_profile(&p, &fp).unwrap();
        let err = repo.purge_trashed_profile(p.id).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("profile_id")
        );
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("must_be_in_trash")
        );
        assert!(repo.get_profile(p.id).unwrap().is_some());

        // Active leased profile -> ProfileAlreadyRunning with active pid
        assert!(repo
            .try_acquire_lease(&ProfileLease {
                profile_id: p.id,
                pid: 5150,
                process_start_time: 1234,
                bridge_port: Some(15000),
                cdp_port: None,
                acquired_at: 200,
                heartbeat_at: 200,
                clear_on_exit: Default::default(),
            })
            .unwrap());
        let err = repo.purge_trashed_profile(p.id).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params.get("pid").map(String::as_str), Some("5150"));

        // Release lease, soft-delete, then purge_trashed_profile succeeds and cascades
        repo.release_lease(p.id).unwrap();
        repo.soft_delete_profile(p.id, 300).unwrap();
        repo.purge_trashed_profile(p.id).unwrap();
        assert!(repo.get_profile(p.id).unwrap().is_none());
        assert!(repo.get_profile_fingerprint(p.id).unwrap().is_none());
    }

    #[test]
    fn purge_expired_trashed_profile_enforces_cutoff_trash_and_lease_guards() {
        let repo = test_repo();
        let cutoff_ms = 5_000i64;

        // 1. Missing profile -> ProfileNotFound
        let missing_id = Uuid::new_v4();
        let err = repo
            .purge_expired_trashed_profile(missing_id, cutoff_ms)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileNotFound);

        // 2. Active (non-trashed) profile -> ValidationFailed(must_be_in_trash)
        let (p, fp) = make_profile("Expiry Guard Profile", None, None);
        repo.upsert_profile(&p, &fp).unwrap();
        let acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p.id,
            service_label: "GitHub".into(),
            username_or_email: "dev@example.com".into(),
            site_origin: None,
            has_password: false,
            has_secret_notes: false,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 100,
            updated_at: 100,
        };
        repo.upsert_profile_account(&acct, SecretBlobUpdate::Keep, SecretBlobUpdate::Keep)
            .unwrap();

        let err = repo
            .purge_expired_trashed_profile(p.id, cutoff_ms)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("profile_id")
        );
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("must_be_in_trash")
        );

        // 3. Leased active profile -> ProfileAlreadyRunning with active pid
        assert!(repo
            .try_acquire_lease(&ProfileLease {
                profile_id: p.id,
                pid: 6262,
                process_start_time: 5678,
                bridge_port: Some(16000),
                cdp_port: None,
                acquired_at: 200,
                heartbeat_at: 200,
                clear_on_exit: Default::default(),
            })
            .unwrap());
        let err = repo
            .purge_expired_trashed_profile(p.id, cutoff_ms)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params.get("pid").map(String::as_str), Some("6262"));

        // 4. Trashed with deleted_at > cutoff_ms (borderline 1ms newer) -> ValidationFailed(not_expired)
        repo.release_lease(p.id).unwrap();
        repo.soft_delete_profile(p.id, cutoff_ms + 1).unwrap();
        let err = repo
            .purge_expired_trashed_profile(p.id, cutoff_ms)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("profile_id")
        );
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("not_expired")
        );
        assert!(repo.get_profile(p.id).unwrap().is_some());

        // 5. Exact boundary deleted_at == cutoff_ms -> purges cleanly and cascades dependents
        repo.restore_profile(p.id, cutoff_ms + 2).unwrap();
        repo.soft_delete_profile(p.id, cutoff_ms).unwrap();
        repo.purge_expired_trashed_profile(p.id, cutoff_ms).unwrap();
        assert!(repo.get_profile(p.id).unwrap().is_none());
        assert!(repo.get_profile_fingerprint(p.id).unwrap().is_none());
        assert!(repo.list_profile_accounts(p.id).unwrap().is_empty());
    }

    #[test]
    fn update_proxy_health_error_preserves_cached_geoip_and_clears_latency() {
        let repo = test_repo();
        let proxy_id = Uuid::new_v4();
        let proxy = ProxyNode {
            id: proxy_id,
            name: "US Residential #1".into(),
            protocol: ProxyProtocol::Http,
            host: "198.51.100.10".into(),
            port: 8080,
            username: Some("alice-cc-US".into()),
            has_password: false,
            last_exit_ip: None,
            last_country: None,
            last_city: None,
            last_timezone: None,
            last_latitude: None,
            last_longitude: None,
            last_latency_ms: None,
            health_status: ProxyHealthStatus::Unchecked,
            last_checked_at: None,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_proxy(&proxy, SecretBlobUpdate::Clear).unwrap();

        // Error on a freshly created proxy leaves all GeoIP fields None.
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id,
            exit_ip: None,
            country: None,
            city: None,
            timezone: None,
            latitude: None,
            longitude: None,
            latency_ms: Some(999),
            health_status: ProxyHealthStatus::Error,
            checked_at: 150,
        })
        .unwrap();
        let initial_err = repo.get_proxy(proxy_id).unwrap().unwrap();
        assert_eq!(initial_err.health_status, ProxyHealthStatus::Error);
        assert_eq!(initial_err.last_exit_ip, None);
        assert_eq!(initial_err.last_latency_ms, None);
        assert_eq!(initial_err.last_checked_at, Some(150));

        // Healthy check populates full cached GeoIP.
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id,
            exit_ip: Some("198.51.100.4".into()),
            country: Some("US".into()),
            city: Some("New York".into()),
            timezone: Some("America/New_York".into()),
            latitude: Some(40.7128),
            longitude: Some(-74.0060),
            latency_ms: Some(42),
            health_status: ProxyHealthStatus::Ok,
            checked_at: 200,
        })
        .unwrap();
        let rev_before_err = repo.get_proxy(proxy_id).unwrap().unwrap().revision;

        // Transient error report with all None GeoIP preserves cached GeoIP and clears latency only.
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id,
            exit_ip: None,
            country: None,
            city: None,
            timezone: None,
            latitude: None,
            longitude: None,
            latency_ms: Some(1500),
            health_status: ProxyHealthStatus::Error,
            checked_at: 300,
        })
        .unwrap();
        let after_err = repo.get_proxy(proxy_id).unwrap().unwrap();
        assert_eq!(after_err.health_status, ProxyHealthStatus::Error);
        assert_eq!(after_err.last_latency_ms, None);
        assert_eq!(after_err.last_checked_at, Some(300));
        assert_eq!(after_err.updated_at, 300);
        assert_eq!(after_err.revision, rev_before_err + 1);
        assert_eq!(after_err.last_exit_ip.as_deref(), Some("198.51.100.4"));
        assert_eq!(after_err.last_country.as_deref(), Some("US"));
        assert_eq!(after_err.last_city.as_deref(), Some("New York"));
        assert_eq!(after_err.last_timezone.as_deref(), Some("America/New_York"));
        assert_eq!(after_err.last_latitude, Some(40.7128));
        assert_eq!(after_err.last_longitude, Some(-74.0060));

        // Subsequent Ok report with rotated IP and city=None replaces GeoIP cleanly (no stale city).
        repo.update_proxy_health(&ProxyHealthReport {
            proxy_id,
            exit_ip: Some("203.0.113.9".into()),
            country: Some("JP".into()),
            city: None,
            timezone: Some("Asia/Tokyo".into()),
            latitude: Some(35.6762),
            longitude: Some(139.6503),
            latency_ms: Some(65),
            health_status: ProxyHealthStatus::Ok,
            checked_at: 400,
        })
        .unwrap();
        let after_ok = repo.get_proxy(proxy_id).unwrap().unwrap();
        assert_eq!(after_ok.health_status, ProxyHealthStatus::Ok);
        assert_eq!(after_ok.last_exit_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(after_ok.last_country.as_deref(), Some("JP"));
        assert_eq!(after_ok.last_city, None);
        assert_eq!(after_ok.last_timezone.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(after_ok.last_latency_ms, Some(65));
    }

    #[test]
    fn dual_core_active_kernels_running_counts_and_extension_hash_helpers_are_isolated() {
        let repo = test_repo();

        let cfx1 = KernelRecord {
            version: "159.0".into(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: Some("daijro/camoufox".into()),
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-159.0".into(),
            sha256: "cfx1".into(),
            source: "github".into(),
            ubo_rel_path: None,
            is_active: true,
            installed_at: 100,
        };
        let chr1 = KernelRecord {
            version: "apostate-155.0.8059.31".into(),
            firefox_major: 155,
            engine_kind: EngineKind::Chromium,
            dialect: Some(ChromiumDialect::Apostate),
            source_repo: Some("heretic-tech/apostate".into()),
            binary_path_override: None,
            dir_rel_path: "kernels/apostate-155.0.8059.31".into(),
            sha256: "chr1".into(),
            source: "github".into(),
            ubo_rel_path: None,
            is_active: true,
            installed_at: 200,
        };
        let chr2 = KernelRecord {
            version: "byo-deadbeef".into(),
            firefox_major: 159,
            engine_kind: EngineKind::Chromium,
            dialect: Some(ChromiumDialect::Vanilla),
            source_repo: None,
            binary_path_override: Some("/opt/chromium/chrome".into()),
            dir_rel_path: "kernels/byo-deadbeef".into(),
            sha256: "chr2".into(),
            source: "custom".into(),
            ubo_rel_path: None,
            is_active: false,
            installed_at: 300,
        };

        repo.upsert_kernel(&cfx1).unwrap();
        // Upserting an active Chromium kernel MUST NOT deactivate Camoufox active kernel
        repo.upsert_kernel(&chr1).unwrap();
        repo.upsert_kernel(&chr2).unwrap();

        assert_eq!(
            repo.get_active_kernel_for_engine(EngineKind::Camoufox)
                .unwrap()
                .unwrap()
                .version,
            "159.0"
        );
        let active_chr = repo
            .get_active_kernel_for_engine(EngineKind::Chromium)
            .unwrap()
            .unwrap();
        assert_eq!(active_chr.version, "apostate-155.0.8059.31");
        assert_eq!(active_chr.dialect, Some(ChromiumDialect::Apostate));
        assert_eq!(
            active_chr.source_repo.as_deref(),
            Some("heretic-tech/apostate")
        );

        // Cross-engine activation returns KernelNotFound without disturbing active rows
        assert_eq!(
            repo.set_active_kernel_for_engine(EngineKind::Chromium, "159.0")
                .unwrap_err()
                .code,
            ErrorCode::KernelNotFound
        );
        repo.set_active_kernel_for_engine(EngineKind::Chromium, "byo-deadbeef")
            .unwrap();
        assert_eq!(
            repo.get_active_kernel_for_engine(EngineKind::Camoufox)
                .unwrap()
                .unwrap()
                .version,
            "159.0"
        );
        let active_byo = repo
            .get_active_kernel_for_engine(EngineKind::Chromium)
            .unwrap()
            .unwrap();
        assert_eq!(active_byo.version, "byo-deadbeef");
        assert_eq!(
            active_byo.binary_path_override.as_deref(),
            Some("/opt/chromium/chrome")
        );

        // Running count scoped by engine_kind so active-following Chromium profile does not block Camoufox delete
        let (p_cfx, fp_cfx) = make_profile("Cfx", None, None);
        let (mut p_chr, mut fp_chr) = make_profile("Chr", None, None);
        p_chr.engine_kind = EngineKind::Chromium;
        p_chr.cdp_enabled = true;
        fp_chr.engine_type = "chromium".into();
        repo.upsert_profile(&p_cfx, &fp_cfx).unwrap();
        repo.upsert_profile(&p_chr, &fp_chr).unwrap();

        let fetched_chr = repo.get_profile(p_chr.id).unwrap().unwrap();
        assert_eq!(fetched_chr.engine_kind, EngineKind::Chromium);
        assert!(fetched_chr.cdp_enabled);

        repo.try_acquire_lease(&ProfileLease {
            profile_id: p_chr.id,
            pid: 9001,
            process_start_time: 100,
            bridge_port: Some(12000),
            cdp_port: Some(9222),
            acquired_at: 10,
            heartbeat_at: 10,
            clear_on_exit: Default::default(),
        })
        .unwrap();
        assert_eq!(
            repo.get_lease(p_chr.id).unwrap().unwrap().cdp_port,
            Some(9222)
        );
        assert_eq!(
            repo.count_running_profiles_for_kernel_and_engine(EngineKind::Camoufox, "159.0")
                .unwrap(),
            0
        );
        assert_eq!(
            repo.count_running_profiles_for_kernel_and_engine(EngineKind::Chromium, "byo-deadbeef")
                .unwrap(),
            1
        );

        // Extension integrity & hash update helpers
        let ext = ExtensionRecord {
            id: Uuid::new_v4(),
            addon_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            name: "Cr Ext".into(),
            version: "1.0.0".into(),
            icon_rel_path: None,
            dir_rel_path: "extensions/crext".into(),
            engine_kind: EngineKind::Chromium,
            xpi_sha256: Some("old_xpi".into()),
            tree_sha256: Some("old_tree".into()),
            strict_integrity: false,
            enabled_by_default: false,
            revision: 1,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        };
        repo.upsert_extension(&ext).unwrap();
        repo.set_extension_strict_integrity(ext.id, true, 200)
            .unwrap();
        repo.update_extension_hashes(ext.id, Some("old_xpi"), Some("new_tree"), 300)
            .unwrap();
        let refreshed = repo.get_extension(ext.id).unwrap().unwrap();
        assert_eq!(refreshed.engine_kind, EngineKind::Chromium);
        assert!(refreshed.strict_integrity);
        assert_eq!(refreshed.xpi_sha256.as_deref(), Some("old_xpi"));
        assert_eq!(refreshed.tree_sha256.as_deref(), Some("new_tree"));
        assert_eq!(refreshed.revision, 3);
    }

    #[test]
    fn agent_keys_audit_logs_and_bulk_hydration_lifecycle() {
        let db = Arc::new(Database::open_in_memory().unwrap());
        let repo = SqliteStorageRepo::in_memory(db);
        let (p, fp) = make_profile("Agent Profile", None, None);
        repo.upsert_profile(&p, &fp).unwrap();

        let t1 = Tag {
            id: Uuid::new_v4(),
            name: "zeta".into(),
            color: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        let t2 = Tag {
            id: Uuid::new_v4(),
            name: "alpha".into(),
            color: None,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        repo.upsert_tag(&t1).unwrap();
        repo.upsert_tag(&t2).unwrap();
        repo.set_profile_tags(p.id, &[t1.id, t2.id]).unwrap();

        let acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: p.id,
            service_label: "GitHub".into(),
            username_or_email: "bot@example.com".into(),
            site_origin: Some("https://github.com".into()),
            has_password: true,
            has_secret_notes: false,
            has_totp: true,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 100,
            updated_at: 100,
        };
        repo.upsert_profile_account(
            &acct,
            SecretBlobUpdate::Keep,
            SecretBlobUpdate::Set(b"enc-totp".to_vec()),
        )
        .unwrap();
        repo.set_account_password_enc(acct.id, SecretBlobUpdate::Set(b"enc-pass".to_vec()))
            .unwrap();

        let loaded = repo.get_profile_account(acct.id).unwrap().unwrap();
        assert_eq!(loaded.site_origin.as_deref(), Some("https://github.com"));
        assert!(loaded.has_password);
        let sec = repo.get_account_secrets_enc(acct.id).unwrap().unwrap();
        assert_eq!(sec.password_enc.as_deref(), Some(b"enc-pass".as_slice()));

        // Bulk hydration matches exact deterministic tag ordering (alpha before zeta)
        let hydrated = repo.hydrate_profiles_bulk(&[p.id]).unwrap();
        assert_eq!(hydrated.tag_ids.get(&p.id), Some(&vec![t2.id, t1.id]));
        let acc_sum = hydrated.accounts.get(&p.id).unwrap();
        assert_eq!(acc_sum.primary_email.as_deref(), Some("bot@example.com"));
        assert!(acc_sum.has_totp);

        // Agent keys lifecycle
        let key_id = Uuid::new_v4();
        let key_rec = AgentKeyRecord {
            id: key_id,
            name: "Claude Code Agent".into(),
            key_prefix: "oni_ak_12345".into(),
            scopes: vec!["profiles:read".into(), "autofill:blind".into()],
            allowed_profile_ids: vec![p.id],
            allowed_domains: vec!["github.com".into(), "*.github.com".into()],
            rate_limit_rpm: 60,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: 1000,
            updated_at: 1000,
        };
        let hash = "a".repeat(64);
        repo.insert_agent_key(&key_rec, &hash).unwrap();
        assert_eq!(repo.list_active_agent_key_auths().unwrap().len(), 1);
        repo.touch_agent_key_last_used(key_id, 2000).unwrap();
        repo.revoke_agent_key(key_id, 3000).unwrap();
        assert_eq!(repo.list_active_agent_key_auths().unwrap().len(), 0);
        assert_eq!(repo.list_agent_keys().unwrap()[0].revoked_at, Some(3000));

        // Security audit logs + filtering + pruning
        for i in 0..5 {
            repo.append_security_audit_log(&NewSecurityAuditLog {
                created_at: 1000 + i,
                actor_type: AuditActorType::Agent,
                agent_key_id: Some(key_id),
                agent_name: Some("Claude Code Agent".into()),
                profile_id: Some(p.id),
                action: if i % 2 == 0 {
                    "egress.blocked".into()
                } else {
                    "blind_fill.allowed".into()
                },
                decision: if i % 2 == 0 {
                    AuditDecision::Deny
                } else {
                    AuditDecision::Allow
                },
                target: Some("evil.example".into()),
                reason: Some("domain_not_allowlisted".into()),
            })
            .unwrap();
        }
        let denies = repo
            .list_security_audit_logs(&AuditLogFilter {
                decision: Some(AuditDecision::Deny),
                ..AuditLogFilter::default()
            })
            .unwrap();
        assert_eq!(denies.len(), 3);
        let pruned = repo.prune_old_security_audit_logs(2).unwrap();
        assert_eq!(pruned, 3);
        assert_eq!(
            repo.list_security_audit_logs(&AuditLogFilter::default())
                .unwrap()
                .len(),
            2
        );

        // Unauthenticated api.auth_failed flood MUST NOT evict authenticated rows
        for i in 0..10 {
            repo.append_security_audit_log(&NewSecurityAuditLog {
                created_at: 2000 + i,
                actor_type: AuditActorType::Agent,
                agent_key_id: None,
                agent_name: None,
                profile_id: None,
                action: "api.auth_failed".into(),
                decision: AuditDecision::Deny,
                target: Some("/v1/health".into()),
                reason: Some("invalid_or_revoked_token".into()),
            })
            .unwrap();
        }
        let part_pruned = repo
            .prune_old_security_audit_logs_partitioned(5, 3)
            .unwrap();
        assert_eq!(part_pruned, 7);
        let remaining = repo
            .list_security_audit_logs(&AuditLogFilter::default())
            .unwrap();
        assert_eq!(
            remaining
                .iter()
                .filter(|r| r.agent_key_id == Some(key_id))
                .count(),
            2,
            "all authenticated audit rows must survive unauthenticated auth_failed pruning"
        );
        assert_eq!(
            remaining
                .iter()
                .filter(|r| r.action == "api.auth_failed" && r.agent_key_id.is_none())
                .count(),
            3
        );
    }
}
