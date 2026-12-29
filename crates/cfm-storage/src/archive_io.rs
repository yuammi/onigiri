//! `.onp` full-profile archive export & import (`F035`):
//! - Streaming `ONIP\x02` binary envelope via [`cfm_crypto::CfmpCipher`] (`0x00` plaintext or
//!   `0x01` Argon2id `65536/3/4` + `aead-stream` `EncryptorBE32<XChaCha20Poly1305>`), with full
//!   backwards compatibility for reading/decrypting legacy `ONIP\x01` archives.
//! - Inner ZIP streamed through private `0o600` RAII temporary files (eliminating 3× RAM OOM)
//!   containing `manifest.json`, `browser_data/` (excluding transient lock files BEFORE symlink
//!   inspection to tolerate Linux Firefox's dangling `lock` symlink), optional decrypted-then-re-encrypted
//!   accounts, and optional bundled extensions.
//! - Strict `Idle` guard on export, Pass-1 full Zip-Slip/symlink/FIFO scan & upfront Vault
//!   re-encryption on import, fresh UUID allocation, and full disk + DB rollback on failure.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cfm_crypto::vault::Argon2KdfParams;
use cfm_crypto::{
    normalize_base32_secret, CfmpCipher, RedactedSecret, VaultManager,
    CFMP_DEFAULT_STREAM_CHUNK_SIZE,
};
use cfm_domain::models::{
    EngineKind, ExtensionRecord, NetworkPolicy, PinnedHardware, Profile, ProfileAccount,
    ProfileFingerprint, SecretBlobUpdate, TargetOs, TotpAlgorithm,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use data_encoding::HEXLOWER;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use specta::Type;
use tracing::warn;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::disk::{is_chromium_profile_subdir, is_safe_cache_dir_root, is_safe_cache_rel_path};
use crate::extensions::{
    compute_extension_tree_sha256, parse_and_validate_chromium_manifest,
    parse_and_validate_manifest, ExtensionStore,
};
use crate::paths::DataRootPaths;
use crate::zip_safe::{
    apply_sanitized_unix_mode, ensure_contained_non_symlink_dir, ensure_no_symlink_components,
    extract_entry_to_file, inspect_zip_entry_security, io_error, outside_data_root_error,
    read_zip_entry_bounded, validate_zip_entry_path, verify_regular_rel_file_under,
    StagingDirGuard,
};

pub const CFMP_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const COOKIE_SNAPSHOT_FILENAME: &str = "cookies_snapshot.json";
pub const MAX_CFMP_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_CFMP_ENTRIES: usize = 50_000;
pub const MAX_CFMP_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_CFMP_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Transient Firefox, Chromium & Onigiri lock filenames excluded during `.onp` pack/unpack
/// (checked case-insensitively BEFORE `symlink_metadata` to skip dangling lock symlinks).
pub const EXCLUDED_LOCK_FILENAMES: &[&str] = &[
    "profile.lock",
    "parent.lock",
    ".parentlock",
    "lock",
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
];

fn default_true() -> bool {
    true
}

/// Configurable bounds for `.onp` archive export/import (smaller caps useful in tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfmpArchiveLimits {
    pub max_archive_bytes: u64,
    pub max_entries: usize,
    pub max_extracted_bytes: u64,
    pub max_manifest_bytes: u64,
}

impl Default for CfmpArchiveLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: MAX_CFMP_ARCHIVE_BYTES,
            max_entries: MAX_CFMP_ENTRIES,
            max_extracted_bytes: MAX_CFMP_EXTRACTED_BYTES,
            max_manifest_bytes: MAX_CFMP_MANIFEST_BYTES,
        }
    }
}

/// Export options selecting accounts, extensions, safe-cache skipping, and optional
/// encrypted inner-ZIP cross-machine cookie snapshot (`cookies_snapshot.json`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CfmpExportOptions {
    #[serde(default = "default_true")]
    pub include_accounts: bool,
    #[serde(default = "default_true")]
    pub include_extensions: bool,
    #[serde(default = "default_true")]
    pub skip_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_snapshot_json: Option<Vec<u8>>,
}

/// Alias matching concise plan terminology.
pub type ExportOptions = CfmpExportOptions;

impl fmt::Debug for CfmpExportOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CfmpExportOptions")
            .field("include_accounts", &self.include_accounts)
            .field("include_extensions", &self.include_extensions)
            .field("skip_cache", &self.skip_cache)
            .field(
                "cookie_snapshot_json",
                &self
                    .cookie_snapshot_json
                    .as_ref()
                    .map(|b| format!("[REDACTED {} bytes]", b.len())),
            )
            .finish()
    }
}

impl Default for CfmpExportOptions {
    fn default() -> Self {
        Self {
            include_accounts: true,
            include_extensions: true,
            skip_cache: true,
            cookie_snapshot_json: None,
        }
    }
}

/// Summary returned after successfully writing a `.onp` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CfmpExportSummary {
    pub profile_id: Uuid,
    pub dest_path: String,
    pub encrypted: bool,
    pub size_bytes: u64,
    pub accounts_exported: u32,
    pub extensions_exported: u32,
    pub exported_at: i64,
}

/// Metadata identifying a referenced extension that could not be matched or installed on import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CfmpExtensionRef {
    pub addon_id: String,
    pub name: String,
    pub version: String,
}

/// Outcome returned after importing a `.onp` archive into the local `<DATA_ROOT>`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CfmpImportResult {
    pub profile: Profile,
    pub was_encrypted: bool,
    pub accounts_imported: u32,
    pub extensions_bound: u32,
    pub missing_extensions: Vec<CfmpExtensionRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_snapshot_json: Option<Vec<u8>>,
}

impl fmt::Debug for CfmpImportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CfmpImportResult")
            .field("profile", &self.profile)
            .field("was_encrypted", &self.was_encrypted)
            .field("accounts_imported", &self.accounts_imported)
            .field("extensions_bound", &self.extensions_bound)
            .field("missing_extensions", &self.missing_extensions)
            .field(
                "cookie_snapshot_json",
                &self
                    .cookie_snapshot_json
                    .as_ref()
                    .map(|b| format!("[REDACTED {} bytes]", b.len())),
            )
            .finish()
    }
}

// ============================================================================
// Internal `manifest.json` Schema (zeroizes decrypted secrets on drop)
// ============================================================================

#[derive(Serialize, Deserialize)]
struct CfmpManifest {
    schema_version: u32,
    exported_at: i64,
    app_version: String,
    #[serde(default)]
    engine_kind: EngineKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cookie_snapshot_rel_path: Option<String>,
    profile: CfmpProfileMeta,
    fingerprint: CfmpFingerprintMeta,
    #[serde(default)]
    accounts: Vec<CfmpAccountEntry>,
    #[serde(default)]
    extensions: Vec<CfmpExtensionMeta>,
    #[serde(default)]
    has_browser_data: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CfmpProfileMeta {
    name: String,
    kernel_version: Option<String>,
    #[serde(default)]
    startup_urls: Vec<String>,
    #[serde(default)]
    notes: String,
    status_badge: Option<String>,
    color: Option<String>,
    #[serde(default)]
    avatar_icon: Option<String>,
    #[serde(default)]
    browser_theme_color: Option<String>,
    #[serde(default)]
    clear_on_exit: cfm_domain::models::ClearOnExit,
    #[serde(default)]
    cdp_enabled: bool,
    #[serde(default = "default_true")]
    ubo_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CfmpFingerprintMeta {
    engine_type: String,
    preset_id: String,
    target_os: TargetOs,
    hardware: PinnedHardware,
    #[serde(default)]
    network_policy: NetworkPolicy,
    #[serde(default = "default_empty_object")]
    custom_overrides: serde_json::Value,
    pinned_at: i64,
}

fn default_empty_object() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct CfmpAccountEntry {
    service_label: String,
    username_or_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    secret_notes: Option<String>,
    totp_secret: Option<String>,
    totp_digits: u8,
    totp_period: u32,
    #[zeroize(skip)]
    totp_algorithm: TotpAlgorithm,
}

impl fmt::Debug for CfmpAccountEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CfmpAccountEntry")
            .field("service_label", &self.service_label)
            .field("username_or_email", &self.username_or_email)
            .field("site_origin", &self.site_origin)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "secret_notes",
                &self.secret_notes.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("totp_digits", &self.totp_digits)
            .field("totp_period", &self.totp_period)
            .field("totp_algorithm", &self.totp_algorithm)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CfmpExtensionMeta {
    addon_id: String,
    name: String,
    version: String,
    #[serde(default)]
    engine_kind: EngineKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xpi_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree_sha256: Option<String>,
    #[serde(default)]
    bundled_prefix: Option<String>,
}

struct PreparedImportAccount {
    account: ProfileAccount,
    password_enc: SecretBlobUpdate,
    secret_notes_enc: SecretBlobUpdate,
    totp_secret_enc: SecretBlobUpdate,
}

struct StagedImportExtension {
    guard: StagingDirGuard,
    parsed: crate::extensions::ParsedExtensionManifest,
    engine_kind: EngineKind,
    xpi_sha256: Option<String>,
    tree_sha256: Option<String>,
}

/// Full-profile `.onp` archive exporter & importer backed by [`DataRootPaths`],
/// [`StorageRepo`], and [`VaultManager`].
pub struct CfmpArchiveIo {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
    vault: Arc<VaultManager>,
    kdf_params: Argon2KdfParams,
    limits: CfmpArchiveLimits,
}

impl CfmpArchiveIo {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>, vault: Arc<VaultManager>) -> Self {
        Self::with_config(
            paths,
            repo,
            vault,
            Argon2KdfParams::default(),
            CfmpArchiveLimits::default(),
        )
    }

    pub fn with_config(
        paths: DataRootPaths,
        repo: Arc<dyn StorageRepo>,
        vault: Arc<VaultManager>,
        kdf_params: Argon2KdfParams,
        limits: CfmpArchiveLimits,
    ) -> Self {
        Self {
            paths,
            repo,
            vault,
            kdf_params,
            limits,
        }
    }

    /// Exports an active, idle profile into a `.onp` archive (plaintext `0x00` or
    /// Argon2id + XChaCha20-Poly1305 encrypted `0x01`) via atomic sibling temp file + rename.
    pub fn export_profile(
        &self,
        profile_id: Uuid,
        dest_path: &Path,
        password: Option<&RedactedSecret>,
        opts: &CfmpExportOptions,
    ) -> AppResult<CfmpExportSummary> {
        if let Some(pw) = password {
            if pw.is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "archive_password")
                    .with_param("reason", "empty"));
            }
        }

        // 1. Verify active, non-trashed profile and fingerprint exist
        let profile = self.repo.get_profile(profile_id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string())
        })?;
        if profile.deleted_at.is_some() {
            return Err(AppError::new(ErrorCode::ProfileInTrash)
                .with_param("profile_id", profile_id.to_string()));
        }
        let fingerprint = self
            .repo
            .get_profile_fingerprint(profile_id)?
            .ok_or_else(|| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "missing_profile_fingerprint")
            })?;

        // 2. Verify profile directory containment and hold non-blocking profile.lock probe
        //    across the entire export walk so concurrent launches cannot mutate browser_data/.
        let profiles_dir = self.paths.profiles_dir();
        ensure_contained_non_symlink_dir(&self.paths, &profiles_dir, "profiles", false)?;

        let profile_dir = self.paths.profile_dir(profile_id);
        let expected_profile_rel = format!("profiles/{profile_id}");
        ensure_contained_non_symlink_dir(&self.paths, &profile_dir, &expected_profile_rel, false)?;

        let _probe_lock = self.probe_profile_lock_for_export(profile_id)?;

        if let Some(lease) = self.repo.get_lease(profile_id)? {
            return Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                .with_param("profile_id", profile_id.to_string())
                .with_param("pid", lease.pid.to_string()));
        }

        // 3. Optional accounts decryption (iterate list_profile_accounts + get_account_secrets_enc
        //    so notes-only accounts are NEVER skipped!)
        let mut exported_accounts = Vec::new();
        if opts.include_accounts {
            let accounts = self.repo.list_profile_accounts(profile_id)?;
            for acct in accounts {
                let secrets = self.repo.get_account_secrets_enc(acct.id)?;
                let (password, secret_notes, totp_secret) = match secrets {
                    Some(sec) => {
                        let pwd = match sec.password_enc {
                            Some(ref blob) if !blob.is_empty() => {
                                let plain = self.vault.decrypt_string(blob)?;
                                Some(plain.expose_secret().to_string())
                            }
                            _ => None,
                        };
                        let notes = match sec.secret_notes_enc {
                            Some(ref blob) if !blob.is_empty() => {
                                let plain = self.vault.decrypt_string(blob)?;
                                Some(plain.expose_secret().to_string())
                            }
                            _ => None,
                        };
                        let totp = match sec.totp_secret_enc {
                            Some(ref blob) if !blob.is_empty() => {
                                let plain = self.vault.decrypt_string(blob)?;
                                Some(plain.expose_secret().to_string())
                            }
                            _ => None,
                        };
                        (pwd, notes, totp)
                    }
                    None => (None, None, None),
                };
                exported_accounts.push(CfmpAccountEntry {
                    service_label: acct.service_label,
                    username_or_email: acct.username_or_email,
                    site_origin: acct.site_origin,
                    password,
                    secret_notes,
                    totp_secret,
                    totp_digits: acct.totp_digits,
                    totp_period: acct.totp_period,
                    totp_algorithm: acct.totp_algorithm,
                });
            }
        }

        // 4. Optional bound extensions collection + on-disk dir verification
        let mut ext_metas = Vec::new();
        let mut ext_bundles: Vec<(String, PathBuf)> = Vec::new();
        if opts.include_extensions {
            let ext_store = ExtensionStore::new(self.paths.clone(), Arc::clone(&self.repo));
            let bound = self.repo.list_profile_extensions(profile_id)?;
            for (idx, ext) in bound.into_iter().enumerate() {
                if ext.deleted_at.is_some() {
                    continue;
                }
                let prefix = format!("extensions/{idx}");
                let bundled_prefix = match ext_store.resolve_extension_dir(&ext) {
                    Ok(abs_dir) => {
                        ext_bundles.push((prefix.clone(), abs_dir));
                        Some(prefix)
                    }
                    Err(_) => None,
                };
                ext_metas.push(CfmpExtensionMeta {
                    addon_id: ext.addon_id,
                    name: ext.name,
                    version: ext.version,
                    engine_kind: ext.engine_kind,
                    xpi_sha256: ext.xpi_sha256,
                    tree_sha256: ext.tree_sha256,
                    bundled_prefix,
                });
            }
        }

        // 5. Inspect browser_data/ directory presence & containment
        let browser_data_dir = self.paths.profile_browser_data_dir(profile_id);
        let expected_bd_rel = format!("profiles/{profile_id}/browser_data");
        let has_browser_data = match fs::symlink_metadata(&browser_data_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_data_root_error());
                }
                if self.paths.to_relative_path(&browser_data_dir)? != expected_bd_rel {
                    return Err(outside_data_root_error());
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(_) => return Err(io_error("stat_browser_data", &expected_bd_rel)),
        };

        // 5b. Checkpoint known SQLite WAL databases while holding the exclusive profile.lock
        if has_browser_data {
            checkpoint_known_sqlite_dbs(&browser_data_dir, profile.engine_kind);
        }

        // Validate optional cross-machine cookie snapshot payload
        let cookie_snapshot_bytes = opts.cookie_snapshot_json.as_deref();
        if let Some(snapshot) = cookie_snapshot_bytes {
            if snapshot.len() as u64 > self.limits.max_manifest_bytes {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "cookie_snapshot_json")
                    .with_param("reason", "cookie_snapshot_too_large"));
            }
        }
        let cookie_snapshot_rel_path =
            cookie_snapshot_bytes.map(|_| COOKIE_SNAPSHOT_FILENAME.to_string());

        let exported_at = Utc::now().timestamp_millis();
        let accounts_exported = exported_accounts.len() as u32;
        let extensions_exported = ext_metas.len() as u32;

        let manifest = CfmpManifest {
            schema_version: CFMP_MANIFEST_SCHEMA_VERSION,
            exported_at,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            engine_kind: profile.engine_kind,
            cookie_snapshot_rel_path,
            profile: CfmpProfileMeta {
                name: profile.name,
                kernel_version: profile.kernel_version,
                startup_urls: profile.startup_urls,
                notes: profile.notes,
                status_badge: profile.status_badge,
                color: profile.color,
                avatar_icon: profile.avatar_icon,
                browser_theme_color: profile.browser_theme_color,
                clear_on_exit: profile.clear_on_exit,
                cdp_enabled: profile.cdp_enabled,
                ubo_enabled: profile.ubo_enabled,
            },
            fingerprint: CfmpFingerprintMeta {
                engine_type: fingerprint.engine_type,
                preset_id: fingerprint.preset_id,
                target_os: fingerprint.target_os,
                hardware: fingerprint.hardware,
                network_policy: fingerprint.network_policy,
                custom_overrides: fingerprint.custom_overrides,
                pinned_at: fingerprint.pinned_at,
            },
            accounts: exported_accounts,
            extensions: ext_metas,
            has_browser_data,
        };

        let manifest_bytes =
            Zeroizing::new(serde_json::to_vec_pretty(&manifest).map_err(|_| {
                AppError::new(ErrorCode::InternalError)
                    .with_param("detail", "serialize_cfmp_manifest")
            })?);

        // Stream plaintext into an OS-cleaned temporary file, never a persistent named ZIP.
        ensure_contained_non_symlink_dir(&self.paths, &profiles_dir, "profiles", true)?;
        let mut inner_zip_file =
            create_inner_zip_temp(&profiles_dir, "create_export_inner_zip_temp")?;
        self.build_inner_zip_to_file(
            &mut inner_zip_file,
            &manifest_bytes,
            cookie_snapshot_bytes,
            has_browser_data.then_some(browser_data_dir.as_path()),
            opts.skip_cache.then_some(profile.engine_kind),
            &ext_bundles,
        )?;
        inner_zip_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| io_error("seek_export_inner_zip", "profiles/.export-zip"))?;

        // 7 & 8. Stream-seal with CfmpCipher (ONIP\x02) into atomic sibling temp file (0o600)
        //        + sync_all + rename, holding strictly O(chunk_size) RAM.
        let dest_parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dest_parent)
            .map_err(|_| io_error("create_export_parent", dest_parent.display().to_string()))?;

        let (mut final_tmp_file, mut final_tmp_guard) =
            create_private_temp_file(dest_parent, ".onp", "create_export_temp")?;

        let mut reader = BufReader::with_capacity(64 * 1024, &mut inner_zip_file);
        let (size_bytes, encrypted) = {
            let mut writer = BufWriter::with_capacity(64 * 1024, &mut final_tmp_file);
            let res = match password {
                Some(pw) => (
                    CfmpCipher::seal_stream_encrypted_with_params(
                        &mut reader,
                        &mut writer,
                        pw,
                        self.kdf_params,
                        CFMP_DEFAULT_STREAM_CHUNK_SIZE,
                    )?,
                    true,
                ),
                None => (
                    CfmpCipher::seal_stream_plaintext(&mut reader, &mut writer)?,
                    false,
                ),
            };
            writer.flush().map_err(|_| {
                io_error(
                    "flush_export_temp",
                    final_tmp_guard.path.display().to_string(),
                )
            })?;
            res
        };
        final_tmp_file.sync_all().map_err(|_| {
            io_error(
                "sync_export_temp",
                final_tmp_guard.path.display().to_string(),
            )
        })?;
        drop(final_tmp_file);
        drop(inner_zip_file);

        fs::rename(&final_tmp_guard.path, dest_path)
            .map_err(|_| io_error("rename_export_file", dest_path.display().to_string()))?;
        final_tmp_guard.disarm();

        Ok(CfmpExportSummary {
            profile_id,
            dest_path: dest_path.display().to_string(),
            encrypted,
            size_bytes,
            accounts_exported,
            extensions_exported,
            exported_at,
        })
    }

    /// Imports a `.onp` archive (`ONIP\x01` or streaming `ONIP\x02`) into `<DATA_ROOT>` with
    /// constant-RAM streaming decryption, Pass-1 full Zip-Slip/symlink/FIFO scanning, upfront
    /// Vault re-encryption, fresh UUID allocation, optional bundled extension installation, and
    /// complete disk + DB rollback on any failure.
    pub fn import_profile(
        &self,
        src_path: &Path,
        password: Option<&RedactedSecret>,
    ) -> AppResult<CfmpImportResult> {
        let meta = fs::metadata(src_path)
            .map_err(|_| io_error("open_archive", src_path.display().to_string()))?;
        if !meta.is_file() {
            return Err(
                AppError::new(ErrorCode::ArchiveInvalidFormat).with_param("reason", "not_a_file")
            );
        }
        if meta.len() > self.limits.max_archive_bytes {
            return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                .with_param("reason", "archive_too_large"));
        }

        // Fast upfront header & password-mode check BEFORE touching <DATA_ROOT> or staging files
        let mut src_file = File::open(src_path)
            .map_err(|_| io_error("open_archive", src_path.display().to_string()))?;
        let header_preview = CfmpCipher::inspect_header_reader(&mut src_file)?;
        if header_preview.is_encrypted && password.is_none() {
            return Err(AppError::new(ErrorCode::ArchivePasswordRequired));
        }
        if !header_preview.is_encrypted && password.is_some() {
            return Err(AppError::new(ErrorCode::ArchiveDecryptionFailed));
        }
        src_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| io_error("seek_archive", src_path.display().to_string()))?;

        // Plaintext must disappear even on abrupt process termination.
        let profiles_dir = self.paths.profiles_dir();
        ensure_contained_non_symlink_dir(&self.paths, &profiles_dir, "profiles", true)?;
        let mut temp_zip_file =
            create_inner_zip_temp(&profiles_dir, "create_import_inner_zip_temp")?;

        let mut src_reader = BufReader::with_capacity(64 * 1024, src_file);
        let (header, _plain_zip_len) = {
            let mut zip_writer = BufWriter::with_capacity(64 * 1024, &mut temp_zip_file);
            let res = CfmpCipher::open_stream(
                &mut src_reader,
                &mut zip_writer,
                password,
                self.limits.max_archive_bytes,
            )?;
            zip_writer
                .flush()
                .map_err(|_| io_error("flush_import_inner_zip", "profiles/.import-zip"))?;
            res
        };
        drop(src_reader);
        temp_zip_file
            .seek(SeekFrom::Start(0))
            .map_err(|_| io_error("seek_import_inner_zip", "profiles/.import-zip"))?;

        let mut archive = ZipArchive::new(temp_zip_file).map_err(|_| {
            AppError::new(ErrorCode::ArchiveInvalidFormat).with_param("reason", "invalid_inner_zip")
        })?;

        if archive.len() > self.limits.max_entries {
            return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                .with_param("reason", "too_many_entries"));
        }

        // ====================================================================
        // PASS 1: Strict security scan of EVERY entry + manifest + upfront Vault encryption
        //         (ZERO disk or DB mutations permitted in Pass 1!)
        // ====================================================================
        let mut manifest_index: Option<usize> = None;
        let mut entry_paths: Vec<(usize, String, PathBuf, bool)> =
            Vec::with_capacity(archive.len());

        for idx in 0..archive.len() {
            let entry = archive.by_index(idx).map_err(|_| {
                AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "corrupt_zip_entry")
            })?;
            let (raw_name, rel_path, is_dir) =
                inspect_zip_entry_security(&entry, ErrorCode::ArchiveInvalidFormat)?;

            if !is_dir && raw_name == "manifest.json" {
                manifest_index = Some(idx);
            }
            entry_paths.push((idx, raw_name, rel_path, is_dir));
        }

        let manifest_idx = manifest_index.ok_or_else(|| {
            AppError::new(ErrorCode::ArchiveInvalidFormat).with_param("reason", "missing_manifest")
        })?;

        let manifest: CfmpManifest = {
            let mut m_entry = archive.by_index(manifest_idx).map_err(|_| {
                AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "corrupt_manifest")
            })?;
            let manifest_bytes = Zeroizing::new(read_zip_entry_bounded(
                &mut m_entry,
                self.limits.max_manifest_bytes,
                ErrorCode::ArchiveInvalidFormat,
                "manifest_too_large",
            )?);
            serde_json::from_slice(&manifest_bytes).map_err(|_| {
                AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "invalid_manifest_json")
            })?
        };

        validate_manifest(&manifest)?;

        // Optional encrypted inner-ZIP cross-machine cookie snapshot (validated in Pass 1)
        let cookie_snapshot_json: Option<Vec<u8>> =
            match manifest.cookie_snapshot_rel_path.as_deref() {
                Some(rel) => {
                    let (_, is_dir) = validate_zip_entry_path(rel)?;
                    if is_dir {
                        return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                            .with_param("reason", "invalid_cookie_snapshot_path"));
                    }
                    let snap_idx = entry_paths
                        .iter()
                        .find_map(|(idx, raw_name, _, entry_is_dir)| {
                            (!*entry_is_dir && raw_name == rel).then_some(*idx)
                        })
                        .ok_or_else(|| {
                            AppError::new(ErrorCode::ArchiveInvalidFormat)
                                .with_param("reason", "missing_cookie_snapshot")
                        })?;
                    let mut s_entry = archive.by_index(snap_idx).map_err(|_| {
                        AppError::new(ErrorCode::ArchiveInvalidFormat)
                            .with_param("reason", "corrupt_cookie_snapshot")
                    })?;
                    let snap_bytes = read_zip_entry_bounded(
                        &mut s_entry,
                        self.limits.max_manifest_bytes,
                        ErrorCode::ArchiveInvalidFormat,
                        "cookie_snapshot_too_large",
                    )?;
                    serde_json::from_slice::<serde_json::Value>(&snap_bytes).map_err(|_| {
                        AppError::new(ErrorCode::ArchiveInvalidFormat)
                            .with_param("reason", "invalid_cookie_snapshot_json")
                    })?;
                    Some(snap_bytes)
                }
                None => None,
            };

        // Allocate fresh UUIDs (zero collision even when re-importing onto the same DB)
        let new_profile_id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();

        // Pre-validate and pre-encrypt ALL accounts under target Vault BEFORE touching disk or DB.
        let mut prepared_accounts = Vec::with_capacity(manifest.accounts.len());
        for acct in &manifest.accounts {
            let label = acct.service_label.trim();
            if label.is_empty() {
                return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "invalid_account_label"));
            }
            if !matches!(acct.totp_digits, 6 | 8) || acct.totp_period == 0 {
                return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "invalid_account_totp_params"));
            }

            let site_origin = cfm_domain::models::normalize_site_origin(acct.site_origin.clone())?;
            let password_enc = match acct.password.as_deref() {
                Some(pwd) if !pwd.is_empty() => {
                    SecretBlobUpdate::Set(self.vault.encrypt_string(pwd)?)
                }
                _ => SecretBlobUpdate::Keep,
            };
            let secret_notes_enc = match acct.secret_notes.as_deref() {
                Some(notes) if !notes.is_empty() => {
                    SecretBlobUpdate::Set(self.vault.encrypt_string(notes)?)
                }
                _ => SecretBlobUpdate::Keep,
            };

            let totp_secret_enc = match acct.totp_secret.as_deref() {
                Some(raw_totp) if !raw_totp.trim().is_empty() => {
                    let normalized = normalize_base32_secret(raw_totp)?;
                    SecretBlobUpdate::Set(self.vault.encrypt_string(normalized.expose_secret())?)
                }
                _ => SecretBlobUpdate::Keep,
            };

            let has_password = matches!(password_enc, SecretBlobUpdate::Set(_));
            let has_secret_notes = matches!(secret_notes_enc, SecretBlobUpdate::Set(_));
            let has_totp = matches!(totp_secret_enc, SecretBlobUpdate::Set(_));

            prepared_accounts.push(PreparedImportAccount {
                account: ProfileAccount {
                    id: Uuid::new_v4(),
                    profile_id: new_profile_id,
                    service_label: label.to_string(),
                    username_or_email: acct.username_or_email.clone(),
                    site_origin,
                    has_password,
                    has_secret_notes,
                    has_totp,
                    totp_digits: acct.totp_digits,
                    totp_period: acct.totp_period,
                    totp_algorithm: acct.totp_algorithm,
                    revision: 1,
                    created_at: now,
                    updated_at: now,
                },
                password_enc,
                secret_notes_enc,
                totp_secret_enc,
            });
        }

        // ====================================================================
        // PASS 2: Staged extraction of browser_data/ + bundled extension resolution
        // ====================================================================
        let profiles_dir = self.paths.profiles_dir();
        ensure_contained_non_symlink_dir(&self.paths, &profiles_dir, "profiles", true)?;

        let staging_root = profiles_dir.join(format!(".import-{new_profile_id}"));
        let staging_bd = staging_root.join("browser_data");
        fs::create_dir_all(&staging_bd)
            .map_err(|_| io_error("create_import_staging", "profiles/.import"))?;
        let mut profile_staging_guard = StagingDirGuard::new(staging_root.clone());

        let mut total_extracted: u64 = cookie_snapshot_json.as_ref().map_or(0, |b| b.len() as u64);
        if total_extracted > self.limits.max_extracted_bytes {
            return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                .with_param("reason", "archive_too_large"));
        }

        for (idx, raw_name, rel_path, is_dir) in &entry_paths {
            let Ok(bd_sub) = rel_path.strip_prefix("browser_data") else {
                continue;
            };
            if bd_sub.as_os_str().is_empty() {
                continue;
            }
            if let Some(file_name) = bd_sub.file_name().and_then(|s| s.to_str()) {
                if !*is_dir && is_excluded_lock_filename(file_name) {
                    continue;
                }
            }

            let target = staging_bd.join(bd_sub);
            ensure_no_symlink_components(&staging_bd, bd_sub)?;

            let mut entry = archive.by_index(*idx).map_err(|_| {
                AppError::new(ErrorCode::ArchiveInvalidFormat)
                    .with_param("reason", "corrupt_zip_entry")
            })?;

            if *is_dir {
                fs::create_dir_all(&target)
                    .map_err(|_| io_error("extract_create_dir", raw_name))?;
                apply_sanitized_unix_mode(&target, entry.unix_mode(), true)?;
            } else {
                extract_entry_to_file(
                    &mut entry,
                    raw_name,
                    &target,
                    &mut total_extracted,
                    self.limits.max_extracted_bytes,
                    ErrorCode::ArchiveInvalidFormat,
                )?;
            }
        }

        // Resolve extensions (match existing, else stage bundled files, else record missing)
        let existing_exts = self.repo.list_extensions()?;
        let mut bound_extension_ids: Vec<Uuid> = Vec::new();
        let mut seen_bound_ids: HashSet<Uuid> = HashSet::new();
        let mut missing_extensions: Vec<CfmpExtensionRef> = Vec::new();
        let mut staged_new_extensions: Vec<StagedImportExtension> = Vec::new();

        let mut bundled_prefix_map: HashMap<String, Vec<(usize, String, PathBuf, bool)>> =
            HashMap::new();
        for ext_meta in &manifest.extensions {
            if let Some(ref prefix) = ext_meta.bundled_prefix {
                let norm_prefix = prefix.trim_end_matches('/').to_string();
                if validate_zip_entry_path(&norm_prefix).is_ok() {
                    bundled_prefix_map.entry(norm_prefix).or_default();
                }
            }
        }
        if !bundled_prefix_map.is_empty() {
            for (idx, raw_name, rel_path, is_dir) in &entry_paths {
                for (prefix, bucket) in &mut bundled_prefix_map {
                    if let Ok(sub) = rel_path.strip_prefix(prefix) {
                        if !sub.as_os_str().is_empty() {
                            bucket.push((*idx, raw_name.clone(), sub.to_path_buf(), *is_dir));
                        }
                    }
                }
            }
        }

        let ext_store = ExtensionStore::new(self.paths.clone(), Arc::clone(&self.repo));
        for ext_meta in &manifest.extensions {
            if let Some(matched) = find_matching_extension(&existing_exts, ext_meta) {
                if seen_bound_ids.insert(matched.id) {
                    bound_extension_ids.push(matched.id);
                }
                continue;
            }

            let maybe_entries = ext_meta
                .bundled_prefix
                .as_deref()
                .map(|p| p.trim_end_matches('/'))
                .and_then(|p| bundled_prefix_map.get(p))
                .filter(|v| !v.is_empty());

            if let Some(entries) = maybe_entries {
                let extensions_dir = self.paths.extensions_dir();
                ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

                let ext_staging = extensions_dir.join(format!(".staging-{}", Uuid::new_v4()));
                fs::create_dir_all(&ext_staging)
                    .map_err(|_| io_error("create_ext_import_staging", "extensions/.staging"))?;
                let ext_guard = StagingDirGuard::new(ext_staging.clone());

                for (idx, raw_name, sub_rel, is_dir) in entries {
                    let target = ext_staging.join(sub_rel);
                    ensure_no_symlink_components(&ext_staging, sub_rel)?;
                    let mut entry = archive.by_index(*idx).map_err(|_| {
                        AppError::new(ErrorCode::ArchiveInvalidFormat)
                            .with_param("reason", "corrupt_zip_entry")
                    })?;
                    if *is_dir {
                        fs::create_dir_all(&target)
                            .map_err(|_| io_error("extract_ext_dir", raw_name))?;
                        apply_sanitized_unix_mode(&target, entry.unix_mode(), true)?;
                    } else {
                        extract_entry_to_file(
                            &mut entry,
                            raw_name,
                            &target,
                            &mut total_extracted,
                            self.limits.max_extracted_bytes,
                            ErrorCode::ArchiveInvalidFormat,
                        )?;
                    }
                }

                let computed_tree = compute_extension_tree_sha256(&ext_staging).ok();
                if let (Some(expected_tree), Some(actual_tree)) =
                    (ext_meta.tree_sha256.as_deref(), computed_tree.as_deref())
                {
                    if !expected_tree.eq_ignore_ascii_case(actual_tree) {
                        return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                            .with_param("reason", "bundled_extension_hash_mismatch"));
                    }
                }
                let parsed_res = match ext_meta.engine_kind {
                    EngineKind::Camoufox => {
                        let seed_hex = compute_seed_hex(&ext_meta.addon_id, &ext_meta.name);
                        parse_and_validate_manifest(
                            &ext_staging,
                            &seed_hex,
                            crate::extensions::MAX_MANIFEST_JSON_BYTES,
                        )
                    }
                    EngineKind::Chromium => {
                        let tree_seed = computed_tree
                            .as_deref()
                            .unwrap_or(ext_meta.addon_id.as_str());
                        parse_and_validate_chromium_manifest(
                            &ext_staging,
                            None,
                            tree_seed,
                            crate::extensions::MAX_MANIFEST_JSON_BYTES,
                        )
                    }
                };
                match parsed_res {
                    Ok(mut parsed) => {
                        // Preserve original Chromium CRX/key ID if bundled without manifest key.
                        if ext_meta.engine_kind == EngineKind::Chromium
                            && is_valid_chromium_addon_id(&ext_meta.addon_id)
                        {
                            parsed.addon_id = ext_meta.addon_id.to_ascii_lowercase();
                        }
                        staged_new_extensions.push(StagedImportExtension {
                            guard: ext_guard,
                            parsed,
                            engine_kind: ext_meta.engine_kind,
                            xpi_sha256: ext_meta.xpi_sha256.clone(),
                            tree_sha256: computed_tree,
                        });
                    }
                    Err(_) => {
                        // Drop ext_guard (auto-cleans staging dir) and record as missing
                        missing_extensions.push(CfmpExtensionRef {
                            addon_id: ext_meta.addon_id.clone(),
                            name: ext_meta.name.clone(),
                            version: ext_meta.version.clone(),
                        });
                    }
                }
            } else {
                missing_extensions.push(CfmpExtensionRef {
                    addon_id: ext_meta.addon_id.clone(),
                    name: ext_meta.name.clone(),
                    version: ext_meta.version.clone(),
                });
            }
        }

        // Validate avatar_icon BEFORE atomic publish so malformed manifests cannot
        // leave orphan directories or extensions on disk.
        let browser_theme_color = cfm_domain::models::normalize_browser_theme_color(
            manifest.profile.browser_theme_color.clone(),
        )?;
        let normalized_avatar_icon =
            cfm_domain::models::normalize_avatar_icon(manifest.profile.avatar_icon.clone())?;

        // ====================================================================
        // Atomic Publish + Complete Disk & DB Rollback on Failure
        // ====================================================================
        let final_profile_dir = self.paths.profile_dir(new_profile_id);
        let expected_final_rel = format!("profiles/{new_profile_id}");
        fs::rename(profile_staging_guard.path(), &final_profile_dir)
            .map_err(|_| io_error("publish_imported_profile_dir", &expected_final_rel))?;
        profile_staging_guard.disarm();

        let mut published_ext_ids: Vec<Uuid> = Vec::new();
        let rollback_all = |repo: &Arc<dyn StorageRepo>,
                            ext_store: &ExtensionStore,
                            profile_id: Uuid,
                            profile_dir: &Path,
                            ext_ids: &[Uuid]| {
            let _ = repo.purge_profile(profile_id);
            let _ = fs::remove_dir_all(profile_dir);
            for &eid in ext_ids {
                let _ = ext_store.delete_extension(eid);
            }
        };

        // Publish any newly extracted bundled extensions
        for mut staged in staged_new_extensions {
            match ext_store.publish_staged_extension_with_meta(
                &mut staged.guard,
                staged.parsed,
                staged.engine_kind,
                staged.xpi_sha256,
                staged.tree_sha256,
            ) {
                Ok(rec) => {
                    published_ext_ids.push(rec.id);
                    if seen_bound_ids.insert(rec.id) {
                        bound_extension_ids.push(rec.id);
                    }
                }
                Err(err) => {
                    rollback_all(
                        &self.repo,
                        &ext_store,
                        new_profile_id,
                        &final_profile_dir,
                        &published_ext_ids,
                    );
                    return Err(err);
                }
            }
        }

        let resolved_engine_kind = if manifest.engine_kind != EngineKind::Camoufox {
            manifest.engine_kind
        } else if manifest
            .fingerprint
            .engine_type
            .trim()
            .eq_ignore_ascii_case("chromium")
        {
            EngineKind::Chromium
        } else {
            EngineKind::Camoufox
        };

        let new_profile = Profile {
            id: new_profile_id,
            name: manifest.profile.name.trim().to_string(),
            group_id: None,
            proxy_id: None,
            kernel_version: manifest.profile.kernel_version.clone(),
            startup_urls: manifest.profile.startup_urls.clone(),
            notes: manifest.profile.notes.clone(),
            status_badge: manifest.profile.status_badge.clone(),
            color: manifest.profile.color.clone(),
            avatar_icon: normalized_avatar_icon,
            browser_theme_color,
            clear_on_exit: manifest.profile.clear_on_exit,
            engine_kind: resolved_engine_kind,
            cdp_enabled: manifest.profile.cdp_enabled,
            ubo_enabled: manifest.profile.ubo_enabled,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        let new_fingerprint = ProfileFingerprint {
            profile_id: new_profile_id,
            engine_type: manifest.fingerprint.engine_type.clone(),
            preset_id: manifest.fingerprint.preset_id.clone(),
            target_os: manifest.fingerprint.target_os,
            hardware: manifest.fingerprint.hardware.clone(),
            network_policy: manifest.fingerprint.network_policy.clone(),
            custom_overrides: manifest.fingerprint.custom_overrides.clone(),
            pinned_at: manifest.fingerprint.pinned_at,
            revision: 1,
            updated_at: now,
        };

        let commit_result: AppResult<()> = (|| {
            self.repo.upsert_profile(&new_profile, &new_fingerprint)?;
            for prep in prepared_accounts {
                let account_id = prep.account.id;
                self.repo.upsert_profile_account(
                    &prep.account,
                    prep.secret_notes_enc,
                    prep.totp_secret_enc,
                )?;
                self.repo
                    .set_account_password_enc(account_id, prep.password_enc)?;
            }
            if !bound_extension_ids.is_empty() {
                self.repo
                    .set_profile_extensions(new_profile_id, &bound_extension_ids)?;
            }
            Ok(())
        })();

        if let Err(err) = commit_result {
            rollback_all(
                &self.repo,
                &ext_store,
                new_profile_id,
                &final_profile_dir,
                &published_ext_ids,
            );
            return Err(err);
        }

        Ok(CfmpImportResult {
            profile: new_profile,
            was_encrypted: header.is_encrypted,
            accounts_imported: manifest.accounts.len() as u32,
            extensions_bound: bound_extension_ids.len() as u32,
            missing_extensions,
            cookie_snapshot_json,
        })
    }

    fn probe_profile_lock_for_export(&self, profile_id: Uuid) -> AppResult<Option<File>> {
        let profile_dir = self.paths.profile_dir(profile_id);
        let expected_profile_rel = format!("profiles/{profile_id}");
        match fs::symlink_metadata(&profile_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_data_root_error());
                }
                if self.paths.to_relative_path(&profile_dir)? != expected_profile_rel {
                    return Err(outside_data_root_error());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(io_error(
                    "symlink_metadata",
                    profile_dir.display().to_string(),
                ));
            }
        }

        let lock_path = self.paths.profile_lock_path(profile_id);
        let expected_lock_rel = format!("profiles/{profile_id}/profile.lock");
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(outside_data_root_error());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(io_error(
                    "symlink_metadata",
                    lock_path.display().to_string(),
                ));
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| io_error("open_profile_lock", lock_path.display().to_string()))?;

        let post_meta = fs::symlink_metadata(&lock_path)
            .map_err(|_| io_error("symlink_metadata", lock_path.display().to_string()))?;
        if post_meta.file_type().is_symlink()
            || !post_meta.file_type().is_file()
            || self.paths.to_relative_path(&lock_path)? != expected_lock_rel
        {
            return Err(outside_data_root_error());
        }

        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => {
                let pid = self
                    .repo
                    .get_lease(profile_id)
                    .ok()
                    .flatten()
                    .map(|l| l.pid)
                    .unwrap_or(0);
                Err(AppError::new(ErrorCode::ProfileAlreadyRunning)
                    .with_param("profile_id", profile_id.to_string())
                    .with_param("pid", pid.to_string()))
            }
            Err(TryLockError::Error(_)) => Err(io_error(
                "try_lock_profile",
                lock_path.display().to_string(),
            )),
        }
    }

    fn build_inner_zip_to_file(
        &self,
        dest_file: &mut File,
        manifest_bytes: &[u8],
        cookie_snapshot_bytes: Option<&[u8]>,
        browser_data_dir: Option<&Path>,
        skip_cache_engine: Option<EngineKind>,
        ext_bundles: &[(String, PathBuf)],
    ) -> AppResult<()> {
        let mut total_raw_bytes: u64 = manifest_bytes.len() as u64;
        if total_raw_bytes > self.limits.max_extracted_bytes {
            return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                .with_param("reason", "archive_too_large"));
        }
        let mut total_entries: usize = 0;

        {
            let buf_writer = BufWriter::with_capacity(64 * 1024, dest_file);
            let mut writer = ZipWriter::new(buf_writer);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

            bump_export_entry_count(&mut total_entries, self.limits.max_entries)?;
            writer
                .start_file("manifest.json", opts)
                .map_err(|_| io_error("zip_write_manifest", "manifest.json"))?;
            writer
                .write_all(manifest_bytes)
                .map_err(|_| io_error("zip_write_manifest", "manifest.json"))?;

            if let Some(snapshot) = cookie_snapshot_bytes {
                total_raw_bytes = total_raw_bytes.saturating_add(snapshot.len() as u64);
                if total_raw_bytes > self.limits.max_extracted_bytes {
                    return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                        .with_param("reason", "archive_too_large"));
                }
                bump_export_entry_count(&mut total_entries, self.limits.max_entries)?;
                writer
                    .start_file(COOKIE_SNAPSHOT_FILENAME, opts)
                    .map_err(|_| io_error("zip_write_cookie_snapshot", COOKIE_SNAPSHOT_FILENAME))?;
                writer
                    .write_all(snapshot)
                    .map_err(|_| io_error("zip_write_cookie_snapshot", COOKIE_SNAPSHOT_FILENAME))?;
            }

            let mut copy_buf = vec![0u8; 64 * 1024];

            if let Some(bd_dir) = browser_data_dir {
                let mut rel_segments = Vec::new();
                let mut state = PackState {
                    skip_lock_files: true,
                    skip_cache_engine,
                    total_entries: &mut total_entries,
                    max_entries: self.limits.max_entries,
                    total_raw_bytes: &mut total_raw_bytes,
                    max_raw_bytes: self.limits.max_extracted_bytes,
                    copy_buf: &mut copy_buf,
                };
                pack_directory_recursive(
                    &mut writer,
                    bd_dir,
                    "browser_data",
                    &mut rel_segments,
                    &mut state,
                )?;
            }

            for (prefix, ext_dir) in ext_bundles {
                let mut rel_segments = Vec::new();
                let mut state = PackState {
                    skip_lock_files: false,
                    skip_cache_engine: None,
                    total_entries: &mut total_entries,
                    max_entries: self.limits.max_entries,
                    total_raw_bytes: &mut total_raw_bytes,
                    max_raw_bytes: self.limits.max_extracted_bytes,
                    copy_buf: &mut copy_buf,
                };
                pack_directory_recursive(
                    &mut writer,
                    ext_dir,
                    prefix,
                    &mut rel_segments,
                    &mut state,
                )?;
            }

            let mut inner_buf = writer
                .finish()
                .map_err(|_| io_error("zip_finish", "inner.zip"))?;
            inner_buf
                .flush()
                .map_err(|_| io_error("zip_flush", "inner.zip"))?;
        }

        Ok(())
    }
}

pub(crate) fn is_excluded_lock_filename(name: &str) -> bool {
    EXCLUDED_LOCK_FILENAMES
        .iter()
        .any(|locked| name.eq_ignore_ascii_case(locked))
}

fn is_valid_chromium_addon_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p' | b'A'..=b'P'))
}

fn bump_export_entry_count(total_entries: &mut usize, max_entries: usize) -> AppResult<()> {
    *total_entries = total_entries.saturating_add(1);
    if *total_entries > max_entries {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("reason", "too_many_entries_export")
            .with_param("max_entries", max_entries.to_string()));
    }
    Ok(())
}

/// Runs best-effort `PRAGMA wal_checkpoint(TRUNCATE)` on known browser SQLite DBs inside
/// `browser_data/` whenever a non-symlink sibling `-wal` file exists. Never fails export.
fn checkpoint_known_sqlite_dbs(browser_data_dir: &Path, engine_kind: EngineKind) {
    let mut candidates: Vec<String> = Vec::new();
    match engine_kind {
        EngineKind::Camoufox => {
            for rel in [
                "cookies.sqlite",
                "places.sqlite",
                "webappsstore.sqlite",
                "permissions.sqlite",
                "formhistory.sqlite",
                "favicons.sqlite",
                "content-prefs.sqlite",
            ] {
                candidates.push(rel.to_string());
            }
        }
        EngineKind::Chromium => {
            if let Ok(rd) = fs::read_dir(browser_data_dir) {
                let mut profile_dirs: Vec<String> = rd
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_str()?.to_string();
                        if !is_chromium_profile_subdir(&name) {
                            return None;
                        }
                        let meta = fs::symlink_metadata(e.path()).ok()?;
                        (!meta.file_type().is_symlink() && meta.file_type().is_dir())
                            .then_some(name)
                    })
                    .collect();
                profile_dirs.sort();
                for pdir in profile_dirs {
                    for leaf in [
                        "Network/Cookies",
                        "Cookies",
                        "History",
                        "Web Data",
                        "Login Data",
                        "Favicons",
                        "Top Sites",
                        "Shortcuts",
                    ] {
                        candidates.push(format!("{pdir}/{leaf}"));
                    }
                }
            }
        }
    }

    for rel in candidates {
        let wal_rel = format!("{rel}-wal");
        if !verify_regular_rel_file_under(browser_data_dir, &rel)
            || !verify_regular_rel_file_under(browser_data_dir, &wal_rel)
        {
            continue;
        }
        let db_path = browser_data_dir.join(&rel);
        let res = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .and_then(|conn| {
            conn.busy_timeout(std::time::Duration::from_millis(1000))?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        });
        if let Err(err) = res {
            warn!(
                target: "cfm_storage::archive_io",
                rel_path = %rel,
                error = %err,
                "best-effort SQLite WAL checkpoint skipped before .onp export"
            );
        }
    }
}

struct PackState<'a> {
    skip_lock_files: bool,
    skip_cache_engine: Option<EngineKind>,
    total_entries: &'a mut usize,
    max_entries: usize,
    total_raw_bytes: &'a mut u64,
    max_raw_bytes: u64,
    copy_buf: &'a mut [u8],
}

fn pack_directory_recursive<W: Write + std::io::Seek>(
    writer: &mut ZipWriter<W>,
    dir: &Path,
    zip_prefix: &str,
    rel_segments: &mut Vec<String>,
    state: &mut PackState<'_>,
) -> AppResult<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|_| io_error("read_dir", dir.display().to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io_error("read_dir_entry", dir.display().to_string()))?;

    entries.sort_by_key(|e| e.file_name());

    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name_str) = os_name.to_str() else {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "invalid_utf8"));
        };

        // CRITICAL: Check excluded lock filenames BEFORE symlink_metadata checks so Linux
        // Firefox's dangling `lock` symlink and Chromium's `SingletonLock` / `SingletonCookie`
        // / `SingletonSocket` dangling symlinks are cleanly skipped!
        if state.skip_lock_files && is_excluded_lock_filename(name_str) {
            continue;
        }

        rel_segments.push(name_str.to_string());

        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| io_error("symlink_metadata", path.display().to_string()))?;

        // Reject any non-lock symlink or special file to prevent host-file exfiltration.
        if meta.file_type().is_symlink() {
            rel_segments.pop();
            return Err(outside_data_root_error());
        }

        let zip_entry_name = format!("{zip_prefix}/{name_str}");
        if meta.file_type().is_dir() {
            if let Some(engine) = state.skip_cache_engine {
                let refs: Vec<&str> = rel_segments.iter().map(String::as_str).collect();
                if is_safe_cache_dir_root(engine, &refs) {
                    rel_segments.pop();
                    continue;
                }
            }
            pack_directory_recursive(writer, &path, &zip_entry_name, rel_segments, state)?;
        } else if meta.file_type().is_file() {
            if let Some(engine) = state.skip_cache_engine {
                let refs: Vec<&str> = rel_segments.iter().map(String::as_str).collect();
                if is_safe_cache_rel_path(engine, &refs) {
                    rel_segments.pop();
                    continue;
                }
            }
            bump_export_entry_count(state.total_entries, state.max_entries)?;
            writer
                .start_file(&zip_entry_name, opts)
                .map_err(|_| io_error("zip_start_file", &zip_entry_name))?;
            let mut file =
                File::open(&path).map_err(|_| io_error("open_export_file", &zip_entry_name))?;
            loop {
                let n = file
                    .read(state.copy_buf)
                    .map_err(|_| io_error("read_export_file", &zip_entry_name))?;
                if n == 0 {
                    break;
                }
                *state.total_raw_bytes = state.total_raw_bytes.saturating_add(n as u64);
                if *state.total_raw_bytes > state.max_raw_bytes {
                    rel_segments.pop();
                    return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
                        .with_param("reason", "archive_too_large"));
                }
                writer
                    .write_all(&state.copy_buf[..n])
                    .map_err(|_| io_error("zip_write_file", &zip_entry_name))?;
            }
        } else {
            // FIFO, socket, or device node
            rel_segments.pop();
            return Err(outside_data_root_error());
        }

        rel_segments.pop();
    }

    Ok(())
}

fn validate_manifest(manifest: &CfmpManifest) -> AppResult<()> {
    if manifest.schema_version != CFMP_MANIFEST_SCHEMA_VERSION {
        return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
            .with_param("reason", "unsupported_schema_version"));
    }
    if manifest.profile.name.trim().is_empty() {
        return Err(AppError::new(ErrorCode::ArchiveInvalidFormat)
            .with_param("reason", "empty_profile_name"));
    }
    if manifest.fingerprint.preset_id.trim().is_empty() {
        return Err(
            AppError::new(ErrorCode::ArchiveInvalidFormat).with_param("reason", "empty_preset_id")
        );
    }
    Ok(())
}

fn find_matching_extension<'a>(
    existing: &'a [ExtensionRecord],
    meta: &CfmpExtensionMeta,
) -> Option<&'a ExtensionRecord> {
    let require_hash_match = meta.bundled_prefix.is_some();
    if require_hash_match && meta.tree_sha256.is_none() && meta.xpi_sha256.is_none() {
        return None;
    }
    existing.iter().find(|e| {
        if e.deleted_at.is_some()
            || e.engine_kind != meta.engine_kind
            || !e.addon_id.eq_ignore_ascii_case(&meta.addon_id)
            || e.version != meta.version
        {
            return false;
        }
        if require_hash_match {
            if let Some(ref expected_tree) = meta.tree_sha256 {
                match e.tree_sha256.as_deref() {
                    Some(actual) if actual.eq_ignore_ascii_case(expected_tree) => {}
                    _ => return false,
                }
            }
            if let Some(ref expected_xpi) = meta.xpi_sha256 {
                match e.xpi_sha256.as_deref() {
                    Some(actual) if actual.eq_ignore_ascii_case(expected_xpi) => {}
                    _ => return false,
                }
            }
        }
        true
    })
}

fn extract_synthetic_temp_seed(addon_id: &str) -> Option<String> {
    let lower = addon_id.trim().to_ascii_lowercase();
    let hex = lower
        .strip_prefix("temp-")?
        .strip_suffix("@onigiri.browser")?;
    if hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_string())
    } else {
        None
    }
}

fn compute_seed_hex(addon_id: &str, name: &str) -> String {
    if let Some(existing_seed) = extract_synthetic_temp_seed(addon_id) {
        return existing_seed;
    }
    let mut hasher = Sha256::new();
    hasher.update(addon_id.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    HEXLOWER.encode(&hasher.finalize())
}

// Unlike the encrypted destination's sibling temp, the plaintext ZIP needs no pathname.
fn create_inner_zip_temp(dir: &Path, io_op: &str) -> AppResult<File> {
    tempfile::tempfile_in(dir).map_err(|_| io_error(io_op, "profiles/archive scratch"))
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_private_temp_file(
    dir: &Path,
    prefix: &str,
    io_op: &str,
) -> AppResult<(File, TempFileGuard)> {
    let tmp_path = dir.join(format!("{prefix}-{}.tmp", Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&tmp_path)
        .map_err(|_| io_error(io_op, tmp_path.display().to_string()))?;
    Ok((file, TempFileGuard::new(tmp_path)))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use cfm_crypto::vault::{InMemoryDekStorage, VaultManager};
    use cfm_crypto::{
        generate_totp_at, CFMP_MAGIC, CFMP_MAGIC_V2, CFMP_MODE_ENCRYPTED, CFMP_MODE_PLAINTEXT,
    };
    use cfm_domain::models::{ProfileLease, RuntimeMode, VaultKeyStorage};
    use tempfile::TempDir;

    use crate::db::Database;
    use crate::repo::SqliteStorageRepo;

    #[test]
    fn inner_zip_is_cleaned_on_process_exit_without_drop() {
        const CHILD_DIR: &str = "CFM_ARCHIVE_TEST_CHILD_DIR";
        if let Some(dir) = std::env::var_os(CHILD_DIR) {
            let mut f = create_inner_zip_temp(Path::new(&dir), "test").unwrap();
            f.write_all(b"fixture").unwrap();
            f.sync_all().unwrap();
            std::process::exit(42); // Intentionally skip Rust destructors.
        }
        let dir = TempDir::new().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "archive_io::tests::inner_zip_is_cleaned_on_process_exit_without_drop",
            ])
            .env(CHILD_DIR, dir.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(42));
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    fn fast_kdf() -> Argon2KdfParams {
        Argon2KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    struct ArchiveTestEnv {
        _tmp: TempDir,
        paths: DataRootPaths,
        repo: Arc<SqliteStorageRepo>,
        vault: Arc<VaultManager>,
        archive_io: CfmpArchiveIo,
    }

    fn setup_env() -> ArchiveTestEnv {
        let tmp = TempDir::new().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().expect("ensure layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("open db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let vault = Arc::new(
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                RuntimeMode::Installed,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                fast_kdf(),
                Utc::now().timestamp_millis(),
            )
            .expect("open vault"),
        );
        let archive_io = CfmpArchiveIo::with_config(
            paths.clone(),
            repo.clone(),
            vault.clone(),
            fast_kdf(),
            CfmpArchiveLimits::default(),
        );
        ArchiveTestEnv {
            _tmp: tmp,
            paths,
            repo,
            vault,
            archive_io,
        }
    }

    fn create_sample_profile(env: &ArchiveTestEnv, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let mut props = serde_json::Map::new();
        props.insert(
            "navigator.userAgent".to_string(),
            serde_json::json!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0"
            ),
        );
        let profile = Profile {
            id,
            name: name.to_string(),
            group_id: None,
            proxy_id: None,
            kernel_version: Some("159.0-beta.43".to_string()),
            startup_urls: vec!["https://example.com".to_string()],
            notes: "Ops profile".to_string(),
            status_badge: Some("VIP".to_string()),
            color: Some("#2563EB".to_string()),
            avatar_icon: None,
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            engine_kind: EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled: true,
            launch_count: 7,
            last_used_at: Some(now),
            revision: 3,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let fp = ProfileFingerprint {
            profile_id: id,
            engine_type: "camoufox".to_string(),
            preset_id: "win11_rtx4060".to_string(),
            target_os: TargetOs::Windows,
            hardware: PinnedHardware {
                preset_id: "win11_rtx4060".to_string(),
                target_os: TargetOs::Windows,
                os_version: "11".to_string(),
                display_label: "Windows 11 RTX 4060".to_string(),
                gpu_summary: "NVIDIA RTX 4060".to_string(),
                memory_gb: 16,
                properties: props,
            },
            network_policy: NetworkPolicy {
                auto_proxy_align: true,
                strict_proxy: Some(true),
                timezone_override: Some("America/New_York".to_string()),
                ..NetworkPolicy::default()
            },
            custom_overrides: serde_json::json!({"fonts:spacing_seed": 42}),
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };
        env.repo
            .upsert_profile(&profile, &fp)
            .expect("upsert profile");

        let bd = env.paths.profile_browser_data_dir(id);
        fs::create_dir_all(bd.join("storage/default")).expect("create bd");
        fs::write(bd.join("prefs.js"), b"user_pref(\"test\", true);\n").expect("write prefs");
        fs::write(bd.join("storage/default/data.txt"), b"nested-payload").expect("write nested");
        // Lock files that MUST be excluded
        fs::write(bd.join("parent.lock"), b"lock").expect("parent.lock");
        fs::write(bd.join(".parentlock"), b"lock").expect(".parentlock");
        fs::write(bd.join("profile.lock"), b"lock").expect("profile.lock");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Dangling Firefox Linux `lock` symlink (`127.0.1.1:+99999`)
            symlink("127.0.1.1:+99999", bd.join("lock")).expect("dangling lock symlink");
        }
        #[cfg(not(unix))]
        {
            fs::write(bd.join("lock"), b"lock").expect("lock");
        }

        id
    }

    #[test]
    fn plaintext_cfmp_roundtrip_excludes_locks_including_dangling_symlink_and_remaps_uuid() {
        let env = setup_env();
        let src_id = create_sample_profile(&env, "Alpha");
        let archive_path = env._tmp.path().join("alpha.onp");

        let summary = env
            .archive_io
            .export_profile(src_id, &archive_path, None, &CfmpExportOptions::default())
            .expect("export plaintext");
        assert!(!summary.encrypted);
        assert_eq!(summary.profile_id, src_id);

        let raw = fs::read(&archive_path).expect("read archive");
        assert_eq!(&raw[..5], CFMP_MAGIC_V2);
        assert_eq!(raw[5], CFMP_MODE_PLAINTEXT);

        // Re-import into same DB -> must get brand-new UUID without mutating original
        let imported = env
            .archive_io
            .import_profile(&archive_path, None)
            .expect("import plaintext");
        assert!(!imported.was_encrypted);
        assert_ne!(imported.profile.id, src_id);
        assert_eq!(imported.profile.name, "Alpha");
        assert_eq!(imported.profile.launch_count, 0);
        assert_eq!(imported.profile.notes, "Ops profile");

        let new_bd = env.paths.profile_browser_data_dir(imported.profile.id);
        assert_eq!(
            fs::read_to_string(new_bd.join("prefs.js")).expect("prefs"),
            "user_pref(\"test\", true);\n"
        );
        assert_eq!(
            fs::read_to_string(new_bd.join("storage/default/data.txt")).expect("nested"),
            "nested-payload"
        );
        for locked in EXCLUDED_LOCK_FILENAMES {
            assert!(
                fs::symlink_metadata(new_bd.join(locked)).is_err(),
                "lock file {locked} must not be imported"
            );
        }

        let fp = env
            .repo
            .get_profile_fingerprint(imported.profile.id)
            .expect("get fp")
            .expect("fp exists");
        assert_eq!(fp.preset_id, "win11_rtx4060");
        assert_eq!(
            fp.network_policy.timezone_override.as_deref(),
            Some("America/New_York")
        );
        assert_eq!(
            fp.custom_overrides,
            serde_json::json!({"fonts:spacing_seed": 42})
        );
    }

    #[test]
    fn encrypted_cfmp_roundtrip_password_errors_and_tamper_detection() {
        let env = setup_env();
        let src_id = create_sample_profile(&env, "Encrypted");
        let archive_path = env._tmp.path().join("enc.onp");
        let pw = RedactedSecret::from("correct-horse-battery");

        let summary = env
            .archive_io
            .export_profile(
                src_id,
                &archive_path,
                Some(&pw),
                &CfmpExportOptions::default(),
            )
            .expect("export encrypted");
        assert!(summary.encrypted);

        let raw = fs::read(&archive_path).expect("read enc");
        assert_eq!(&raw[..5], CFMP_MAGIC_V2);
        assert_eq!(raw[5], CFMP_MODE_ENCRYPTED);

        // Missing password -> ArchivePasswordRequired
        let err_missing = env
            .archive_io
            .import_profile(&archive_path, None)
            .unwrap_err();
        assert_eq!(err_missing.code, ErrorCode::ArchivePasswordRequired);

        // Wrong password -> ArchiveDecryptionFailed
        let wrong = RedactedSecret::from("wrong-password");
        let err_wrong = env
            .archive_io
            .import_profile(&archive_path, Some(&wrong))
            .unwrap_err();
        assert_eq!(err_wrong.code, ErrorCode::ArchiveDecryptionFailed);

        // Tampered ciphertext -> ArchiveDecryptionFailed
        let tampered_path = env._tmp.path().join("tampered.onp");
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        fs::write(&tampered_path, &tampered).expect("write tampered");
        let err_tamper = env
            .archive_io
            .import_profile(&tampered_path, Some(&pw))
            .unwrap_err();
        assert_eq!(err_tamper.code, ErrorCode::ArchiveDecryptionFailed);

        // Bad magic -> ArchiveInvalidFormat
        let bad_path = env._tmp.path().join("bad.onp");
        fs::write(&bad_path, b"NOT_CFMP_DATA").expect("write bad");
        let err_bad = env.archive_io.import_profile(&bad_path, None).unwrap_err();
        assert_eq!(err_bad.code, ErrorCode::ArchiveInvalidFormat);

        // Correct password succeeds
        let imported = env
            .archive_io
            .import_profile(&archive_path, Some(&pw))
            .expect("import encrypted");
        assert!(imported.was_encrypted);
        assert_eq!(imported.profile.name, "Encrypted");
    }

    #[test]
    fn cross_vault_accounts_reencryption_preserves_notes_only_and_totp_and_enforces_vault_locked() {
        let env1 = setup_env();
        let env2 = setup_env();
        let src_id = create_sample_profile(&env1, "CrossVault");
        let now = Utc::now().timestamp_millis();

        // Account 1: Notes-ONLY (no TOTP!) — verifies we do NOT use list_profile_totp_secrets_enc
        let notes_acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: src_id,
            service_label: "Recovery".to_string(),
            username_or_email: "ops@example.com".to_string(),
            site_origin: None,
            has_password: false,
            has_secret_notes: true,
            has_totp: false,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: now,
            updated_at: now,
        };
        let notes_enc = env1
            .vault
            .encrypt_string("recovery-seed-word-list")
            .expect("enc notes");
        env1.repo
            .upsert_profile_account(
                &notes_acct,
                SecretBlobUpdate::Set(notes_enc),
                SecretBlobUpdate::Keep,
            )
            .expect("upsert notes acct");

        // Account 2: TOTP + notes
        let totp_secret_raw = "JBSWY3DPEHPK3PXP";
        let totp_acct = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id: src_id,
            service_label: "GitHub".to_string(),
            username_or_email: "dev@example.com".to_string(),
            site_origin: Some("https://github.com".to_string()),
            has_password: false,
            has_secret_notes: true,
            has_totp: true,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: now,
            updated_at: now,
        };
        let gh_notes_enc = env1.vault.encrypt_string("backup-codes-123").expect("enc");
        let gh_totp_enc = env1.vault.encrypt_string(totp_secret_raw).expect("enc");
        env1.repo
            .upsert_profile_account(
                &totp_acct,
                SecretBlobUpdate::Set(gh_notes_enc),
                SecretBlobUpdate::Set(gh_totp_enc),
            )
            .expect("upsert totp acct");

        // Lock Vault #1 -> export with include_accounts MUST fail with VaultLocked & write 0 files
        let mp1 = RedactedSecret::from("masterpass-one-123");
        env1.vault.enable_master_password(&mp1).expect("enable mp1");
        env1.vault.lock().expect("lock vault1");
        let archive_path = env1._tmp.path().join("cross.onp");
        let err_locked_exp = env1
            .archive_io
            .export_profile(src_id, &archive_path, None, &CfmpExportOptions::default())
            .unwrap_err();
        assert_eq!(err_locked_exp.code, ErrorCode::VaultLocked);
        assert!(!archive_path.exists());

        // Unlock Vault #1 and export
        env1.vault.unlock(&mp1, now).expect("unlock vault1");
        let pw = RedactedSecret::from("archive-pass-456");
        let summary = env1
            .archive_io
            .export_profile(
                src_id,
                &archive_path,
                Some(&pw),
                &CfmpExportOptions::default(),
            )
            .expect("export with accounts");
        assert_eq!(summary.accounts_exported, 2);

        // Lock Vault #2 -> import MUST fail with VaultLocked & leave 0 DB rows / 0 profile dirs
        let mp2 = RedactedSecret::from("masterpass-two-789");
        env2.vault.enable_master_password(&mp2).expect("enable mp2");
        env2.vault.lock().expect("lock vault2");
        let err_locked_imp = env2
            .archive_io
            .import_profile(&archive_path, Some(&pw))
            .unwrap_err();
        assert_eq!(err_locked_imp.code, ErrorCode::VaultLocked);
        assert!(env2
            .repo
            .list_profiles(&cfm_domain::models::ProfileFilter::default())
            .expect("list")
            .is_empty());

        // Unlock Vault #2 (distinct DEK!) and import
        env2.vault.unlock(&mp2, now).expect("unlock vault2");
        let res = env2
            .archive_io
            .import_profile(&archive_path, Some(&pw))
            .expect("import into vault2");
        assert_eq!(res.accounts_imported, 2);

        let imported_accounts = env2
            .repo
            .list_profile_accounts(res.profile.id)
            .expect("list imported accounts");
        assert_eq!(imported_accounts.len(), 2);

        let imp_notes = imported_accounts
            .iter()
            .find(|a| a.service_label == "Recovery")
            .expect("notes acct");
        assert_ne!(imp_notes.id, notes_acct.id);
        let imp_notes_sec = env2
            .repo
            .get_account_secrets_enc(imp_notes.id)
            .expect("get sec")
            .expect("some");
        let plain_notes = env2
            .vault
            .decrypt_string(imp_notes_sec.secret_notes_enc.as_ref().expect("blob"))
            .expect("decrypt notes");
        assert_eq!(plain_notes.expose_secret(), "recovery-seed-word-list");

        let imp_gh = imported_accounts
            .iter()
            .find(|a| a.service_label == "GitHub")
            .expect("gh acct");
        let imp_gh_sec = env2
            .repo
            .get_account_secrets_enc(imp_gh.id)
            .expect("get sec")
            .expect("some");
        let plain_totp = env2
            .vault
            .decrypt_string(imp_gh_sec.totp_secret_enc.as_ref().expect("blob"))
            .expect("decrypt totp");
        let expected_code =
            generate_totp_at(totp_secret_raw, TotpAlgorithm::Sha1, 6, 30, 1_700_000_000)
                .expect("expected totp");
        let actual_code = generate_totp_at(
            plain_totp.expose_secret(),
            TotpAlgorithm::Sha1,
            6,
            30,
            1_700_000_000,
        )
        .expect("actual totp");
        assert_eq!(actual_code.code, expected_code.code);
    }

    #[test]
    fn export_enforces_idle_lease_lock_and_trash_guards() {
        let env = setup_env();
        let pid = create_sample_profile(&env, "RunningProfile");
        let dest = env._tmp.path().join("blocked.onp");
        let now = Utc::now().timestamp_millis();

        // Active SQLite lease -> ProfileAlreadyRunning
        env.repo
            .try_acquire_lease(&ProfileLease {
                profile_id: pid,
                pid: 4242,
                process_start_time: 100,
                bridge_port: None,
                cdp_port: None,
                acquired_at: now,
                heartbeat_at: now,
                clear_on_exit: Default::default(),
            })
            .expect("acquire lease");
        let err_lease = env
            .archive_io
            .export_profile(pid, &dest, None, &CfmpExportOptions::default())
            .unwrap_err();
        assert_eq!(err_lease.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(
            err_lease.params.get("pid").map(String::as_str),
            Some("4242")
        );
        assert!(!dest.exists());
        env.repo.release_lease(pid).expect("release lease");

        // Held OS file lock on profile.lock -> ProfileAlreadyRunning
        let lock_path = env.paths.profile_lock_path(pid);
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .expect("open lock");
        lock_file.lock().expect("lock");
        let err_flock = env
            .archive_io
            .export_profile(pid, &dest, None, &CfmpExportOptions::default())
            .unwrap_err();
        assert_eq!(err_flock.code, ErrorCode::ProfileAlreadyRunning);
        assert!(!dest.exists());
        drop(lock_file);

        // Soft-deleted profile -> ProfileInTrash
        env.repo.soft_delete_profile(pid, now).expect("soft delete");
        let err_trash = env
            .archive_io
            .export_profile(pid, &dest, None, &CfmpExportOptions::default())
            .unwrap_err();
        assert_eq!(err_trash.code, ErrorCode::ProfileInTrash);
    }

    #[test]
    fn adversarial_inner_zip_slip_and_zip_bomb_are_blocked_with_zero_side_effects() {
        let env = setup_env();

        let make_bad_cfmp = |name: &str, entries: &[(&str, &[u8], Option<u32>)]| -> PathBuf {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut cursor);
                for (ename, data, mode) in entries {
                    let mut opts = SimpleFileOptions::default()
                        .compression_method(CompressionMethod::Deflated);
                    if let Some(m) = mode {
                        opts = opts.unix_permissions(*m);
                    }
                    w.start_file(*ename, opts).expect("start_file");
                    w.write_all(data).expect("write");
                }
                w.finish().expect("finish");
            }
            let framed = CfmpCipher::seal_plaintext(&cursor.into_inner());
            let p = env._tmp.path().join(name);
            fs::write(&p, framed).expect("write cfmp");
            p
        };

        let valid_manifest = serde_json::json!({
            "schema_version": 1,
            "exported_at": 1_700_000_000_000_i64,
            "app_version": "0.1.0",
            "profile": {
                "name": "Evil",
                "kernel_version": null,
                "startup_urls": [],
                "notes": "",
                "status_badge": null,
                "color": null,
                "ubo_enabled": true
            },
            "fingerprint": {
                "engine_type": "camoufox",
                "preset_id": "win11_rtx4060",
                "target_os": "windows",
                "hardware": {
                    "preset_id": "win11_rtx4060",
                    "target_os": "windows",
                    "os_version": "11",
                    "display_label": "Win",
                    "gpu_summary": "GPU",
                    "memory_gb": 16,
                    "properties": {}
                },
                "network_policy": {
                    "auto_proxy_align": true,
                    "strict_proxy": null,
                    "timezone_override": null,
                    "locale_language_override": null,
                    "locale_region_override": null,
                    "geolocation_override": null,
                    "webrtc_ipv4_only": true
                },
                "custom_overrides": {},
                "pinned_at": 1_700_000_000_000_i64
            },
            "accounts": [],
            "extensions": [],
            "has_browser_data": true
        })
        .to_string();

        // 1. Traversal entry
        let trav_p = make_bad_cfmp(
            "traversal.onp",
            &[
                ("manifest.json", valid_manifest.as_bytes(), None),
                ("browser_data/../../escape.txt", b"evil", None),
            ],
        );
        let err_trav = env.archive_io.import_profile(&trav_p, None).unwrap_err();
        assert_eq!(err_trav.code, ErrorCode::ZipSlipDetected, "case=traversal");

        // 2. Genuine symlink entry inside inner ZIP
        let sym_p = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                w.start_file("manifest.json", opts).expect("manifest");
                w.write_all(valid_manifest.as_bytes()).expect("write");
                w.add_symlink(
                    "browser_data/link",
                    "/etc/passwd",
                    SimpleFileOptions::default(),
                )
                .expect("add_symlink");
                w.finish().expect("finish");
            }
            let p = env._tmp.path().join("symlink.onp");
            fs::write(&p, CfmpCipher::seal_plaintext(&cursor.into_inner())).expect("write");
            p
        };
        let err_sym = env.archive_io.import_profile(&sym_p, None).unwrap_err();
        assert_eq!(err_sym.code, ErrorCode::ZipSlipDetected, "case=symlink");

        // 3. Genuine crafted POSIX FIFO entry (S_IFIFO = 0o010000) inside inner ZIP
        let fifo_p = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                w.start_file("manifest.json", opts).expect("manifest");
                w.write_all(valid_manifest.as_bytes()).expect("write");
                w.start_file("browser_data/pipe", opts.unix_permissions(0o644))
                    .expect("pipe");
                w.write_all(b"").expect("write");
                w.finish().expect("finish");
            }
            let mut zip_bytes = cursor.into_inner();
            let mut i = 0;
            let mut patched = false;
            while i + 46 <= zip_bytes.len() {
                if &zip_bytes[i..i + 4] == b"PK\x01\x02" {
                    let name_len =
                        u16::from_le_bytes([zip_bytes[i + 28], zip_bytes[i + 29]]) as usize;
                    let ns = i + 46;
                    if ns + name_len <= zip_bytes.len()
                        && &zip_bytes[ns..ns + name_len] == b"browser_data/pipe"
                    {
                        zip_bytes[i + 5] = 3;
                        zip_bytes[i + 38..i + 42]
                            .copy_from_slice(&(0o010644u32 << 16).to_le_bytes());
                        patched = true;
                    }
                }
                i += 1;
            }
            assert!(patched, "patch fifo central dir");
            let p = env._tmp.path().join("fifo.onp");
            fs::write(&p, CfmpCipher::seal_plaintext(&zip_bytes)).expect("write");
            p
        };
        let err_fifo = env.archive_io.import_profile(&fifo_p, None).unwrap_err();
        assert_eq!(err_fifo.code, ErrorCode::ZipSlipDetected, "case=fifo");

        // Zip bomb exceeds max_extracted_bytes -> ArchiveInvalidFormat + clean staging rollback
        let small_io = CfmpArchiveIo::with_config(
            env.paths.clone(),
            env.repo.clone(),
            env.vault.clone(),
            fast_kdf(),
            CfmpArchiveLimits {
                max_archive_bytes: 10 * 1024 * 1024,
                max_entries: 100,
                max_extracted_bytes: 2048,
                max_manifest_bytes: 64 * 1024,
            },
        );
        let big_buf = vec![b'Z'; 32 * 1024];
        let bomb_path = make_bad_cfmp(
            "bomb.onp",
            &[
                ("manifest.json", valid_manifest.as_bytes(), None),
                ("browser_data/huge.bin", &big_buf, None),
            ],
        );
        let err_bomb = small_io.import_profile(&bomb_path, None).unwrap_err();
        assert_eq!(err_bomb.code, ErrorCode::ArchiveInvalidFormat);
        assert_eq!(
            err_bomb.params.get("reason").map(String::as_str),
            Some("archive_too_large")
        );

        // Zero DB profiles or profile directories created
        assert!(env
            .repo
            .list_profiles(&cfm_domain::models::ProfileFilter::default())
            .expect("list")
            .is_empty());
        let leftover: Vec<_> = fs::read_dir(env.paths.profiles_dir())
            .expect("read profiles dir")
            .flatten()
            .collect();
        assert!(leftover.is_empty());
    }

    #[test]
    fn bundled_extension_roundtrip_installs_and_binds_in_target_db() {
        let env1 = setup_env();
        let env2 = setup_env();
        let pid = create_sample_profile(&env1, "WithExt");

        // Import a real .xpi into env1 and bind it to the profile
        let xpi_path = env1._tmp.path().join("helper.xpi");
        {
            let file = File::create(&xpi_path).expect("create xpi");
            let mut w = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let manifest = serde_json::json!({
                "manifest_version": 3,
                "name": "Bundled Helper",
                "version": "1.5.0",
                "browser_specific_settings": { "gecko": { "id": "bundled-helper@example.org" } }
            });
            w.start_file("manifest.json", opts).expect("start");
            w.write_all(manifest.to_string().as_bytes()).expect("write");
            w.finish().expect("finish");
        }
        let store1 = ExtensionStore::new(env1.paths.clone(), env1.repo.clone());
        let ext = store1.import_extension_xpi(&xpi_path).expect("import xpi");
        store1
            .set_profile_extensions(pid, &[ext.id])
            .expect("bind ext");

        let cfmp_path = env1._tmp.path().join("with_ext.onp");
        let summary = env1
            .archive_io
            .export_profile(pid, &cfmp_path, None, &CfmpExportOptions::default())
            .expect("export with ext");
        assert_eq!(summary.extensions_exported, 1);

        // Import into clean env2 -> bundled extension is extracted, registered & bound
        let imported = env2
            .archive_io
            .import_profile(&cfmp_path, None)
            .expect("import with ext");
        assert_eq!(imported.extensions_bound, 1);
        assert!(imported.missing_extensions.is_empty());

        let bound_in_env2 = env2
            .repo
            .list_profile_extensions(imported.profile.id)
            .expect("list env2 bound");
        assert_eq!(bound_in_env2.len(), 1);
        assert_eq!(bound_in_env2[0].addon_id, "bundled-helper@example.org");
        assert_eq!(bound_in_env2[0].version, "1.5.0");

        // Re-importing the same archive into env2 reuses the existing extension without duplicating
        let imported2 = env2
            .archive_io
            .import_profile(&cfmp_path, None)
            .expect("re-import");
        assert_eq!(imported2.extensions_bound, 1);
        assert_eq!(env2.repo.list_extensions().expect("list all").len(), 1);
    }

    #[test]
    fn unsigned_bundled_mv3_extension_deduplicates_across_repeated_cfmp_imports_and_export_locks_unlaunched_dir(
    ) {
        let env1 = setup_env();
        let env2 = setup_env();
        let pid = create_sample_profile(&env1, "UnsignedExtProfile");

        // Create browser_data/ without any pre-existing profile.lock (never-launched profile)
        let bd = env1.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(&bd).expect("create browser_data");
        fs::write(bd.join("prefs.js"), b"user_pref(\"test\", true);\n").expect("write prefs");
        assert!(!env1.paths.profile_lock_path(pid).exists());

        // Build unsigned MV3 .xpi (no explicit Gecko ID -> synthetic temp-<16hex>@onigiri.browser)
        let xpi_path = env1._tmp.path().join("unsigned_mv3.xpi");
        {
            let file = File::create(&xpi_path).expect("create xpi");
            let mut w = ZipWriter::new(file);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let manifest = serde_json::json!({
                "manifest_version": 3,
                "name": "Unsigned MV3 Helper",
                "version": "2.0.0"
            });
            w.start_file("manifest.json", opts).expect("start");
            w.write_all(manifest.to_string().as_bytes()).expect("write");
            w.finish().expect("finish");
        }

        let store1 = ExtensionStore::new(env1.paths.clone(), env1.repo.clone());
        let ext = store1
            .import_extension_xpi(&xpi_path)
            .expect("import unsigned xpi");
        assert!(
            ext.addon_id.starts_with("temp-") && ext.addon_id.ends_with("@onigiri.browser"),
            "unexpected synthetic addon_id: {}",
            ext.addon_id
        );
        store1
            .set_profile_extensions(pid, &[ext.id])
            .expect("bind unsigned ext");

        let cfmp_path = env1._tmp.path().join("unsigned_ext.onp");
        let summary = env1
            .archive_io
            .export_profile(pid, &cfmp_path, None, &CfmpExportOptions::default())
            .expect("export unsigned ext");
        assert_eq!(summary.extensions_exported, 1);
        // Exporting an existing never-launched profile dir creates+locks profile.lock during export
        assert!(env1.paths.profile_lock_path(pid).exists());

        // Import #1 into clean env2 preserves the exact synthetic addon_id
        let imp1 = env2
            .archive_io
            .import_profile(&cfmp_path, None)
            .expect("import 1");
        assert_eq!(imp1.extensions_bound, 1);
        let env2_exts_after_1 = env2.repo.list_extensions().expect("list env2 after 1");
        assert_eq!(env2_exts_after_1.len(), 1);
        assert_eq!(env2_exts_after_1[0].addon_id, ext.addon_id);

        // Import #2 into env2 deduplicates cleanly (still strictly 1 extension record!)
        let imp2 = env2
            .archive_io
            .import_profile(&cfmp_path, None)
            .expect("import 2");
        assert_eq!(imp2.extensions_bound, 1);
        let env2_exts_after_2 = env2.repo.list_extensions().expect("list env2 after 2");
        assert_eq!(
            env2_exts_after_2.len(),
            1,
            "repeated import of unsigned MV3 extension must not duplicate extension records"
        );
        let bound2 = env2
            .repo
            .list_profile_extensions(imp2.profile.id)
            .expect("bound 2");
        assert_eq!(bound2.len(), 1);
        assert_eq!(bound2[0].id, env2_exts_after_1[0].id);
    }

    #[test]
    fn avatar_icon_round_trips_through_onp_archive_and_legacy_manifest_defaults_to_none() {
        let env1 = setup_env();
        let env2 = setup_env();
        let pid = create_sample_profile(&env1, "AvatarRoundTrip");

        let mut profile = env1
            .repo
            .get_profile(pid)
            .expect("get profile")
            .expect("profile exists");
        profile.clear_on_exit.cache = true;
        profile.browser_theme_color = Some("#2876AD".to_string());
        profile.avatar_icon = Some("platform:github".to_string());
        env1.repo
            .update_profile(&profile)
            .expect("save avatar_icon");

        let archive_path = env1._tmp.path().join("avatar_github.onp");
        env1.archive_io
            .export_profile(pid, &archive_path, None, &CfmpExportOptions::default())
            .expect("export avatar profile");

        let imported = env2
            .archive_io
            .import_profile(&archive_path, None)
            .expect("import avatar profile");
        assert_eq!(
            imported.profile.avatar_icon.as_deref(),
            Some("platform:github")
        );

        // Verify persisted in destination DB as well.
        let persisted = env2
            .repo
            .get_profile(imported.profile.id)
            .expect("get imported")
            .expect("imported exists");
        assert!(persisted.clear_on_exit.cache);
        assert_eq!(persisted.browser_theme_color.as_deref(), Some("#2876AD"));
        assert_eq!(persisted.avatar_icon.as_deref(), Some("platform:github"));

        // Verify emoji tokens with multibyte UTF-8 round-trip intact.
        profile.avatar_icon = Some("emoji:🍙".to_string());
        env1.repo
            .update_profile(&profile)
            .expect("save emoji avatar");
        let emoji_archive = env1._tmp.path().join("avatar_emoji.onp");
        env1.archive_io
            .export_profile(pid, &emoji_archive, None, &CfmpExportOptions::default())
            .expect("export emoji profile");
        let imported_emoji = env2
            .archive_io
            .import_profile(&emoji_archive, None)
            .expect("import emoji profile");
        assert_eq!(
            imported_emoji.profile.avatar_icon.as_deref(),
            Some("emoji:🍙")
        );

        // Verify legacy CfmpProfileMeta JSON without `avatar_icon` deserializes as None.
        let legacy_json = serde_json::json!({
            "name": "Legacy",
            "kernel_version": null,
            "startup_urls": [],
            "notes": "",
            "status_badge": null,
            "color": "#3F8E7B",
            "ubo_enabled": true
        });
        let parsed: CfmpProfileMeta =
            serde_json::from_value(legacy_json).expect("legacy CfmpProfileMeta parses");
        assert_eq!(parsed.avatar_icon, None);
        assert_eq!(parsed.browser_theme_color, None);
        assert_eq!(parsed.clear_on_exit, Default::default());
    }

    #[test]
    fn export_rejects_archives_exceeding_max_entries_and_skip_cache_saves_quota() {
        let env = setup_env();
        let pid = create_sample_profile(&env, "ManyFiles");
        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(bd.join("cache2/entries")).unwrap();
        fs::write(bd.join("prefs.js"), b"ok").unwrap();
        for i in 0..8 {
            fs::write(bd.join(format!("cache2/entries/c_{i}")), b"cache").unwrap();
        }

        let capped = CfmpArchiveIo::with_config(
            env.paths.clone(),
            env.repo.clone(),
            env.vault.clone(),
            fast_kdf(),
            CfmpArchiveLimits {
                max_archive_bytes: 10 * 1024 * 1024,
                max_entries: 5,
                max_extracted_bytes: 10 * 1024 * 1024,
                max_manifest_bytes: 1024 * 1024,
            },
        );
        let dest = env._tmp.path().join("capped.onp");

        // Including cache -> 1 manifest + 1 prefs.js + 8 cache files = 10 > 5 -> ValidationFailed
        let err = capped
            .export_profile(
                pid,
                &dest,
                None,
                &CfmpExportOptions {
                    skip_cache: false,
                    ..CfmpExportOptions::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("too_many_entries_export")
        );
        assert!(!dest.exists());

        // Skipping cache (default true) -> 1 manifest + 1 prefs.js = 2 <= 5 -> succeeds!
        capped
            .export_profile(pid, &dest, None, &CfmpExportOptions::default())
            .expect("export succeeds when skip_cache=true");
        assert!(dest.is_file());

        // Verify imported archive preserved prefs.js and omitted cache2
        let env2 = setup_env();
        let imp = env2.archive_io.import_profile(&dest, None).unwrap();
        let imp_bd = env2.paths.profile_browser_data_dir(imp.profile.id);
        assert!(imp_bd.join("prefs.js").is_file());
        assert!(!imp_bd.join("cache2").exists());
    }

    #[test]
    fn export_checkpoints_sqlite_wal_and_ignores_corrupt_wal() {
        let env = setup_env();
        let pid = create_sample_profile(&env, "WalProfile");
        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(&bd).unwrap();

        let cookies_db = bd.join("cookies.sqlite");
        {
            let conn = Connection::open(&cookies_db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;\n\
                 PRAGMA wal_autocheckpoint = 0;\n\
                 CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT);\n\
                 INSERT INTO moz_cookies (name, value) VALUES ('sid', 'wal-committed-value');",
            )
            .unwrap();
            // Keep a second connection briefly or inspect WAL before drop; even after drop,
            // leave an explicit uncheckpointed WAL via SQLITE_FCNTL_PERSIST_WAL / open reader.
            let _reader =
                Connection::open_with_flags(&cookies_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let _tx_count: i64 = _reader
                .query_row("SELECT COUNT(*) FROM moz_cookies", [], |r| r.get(0))
                .unwrap();
            drop(conn);
            // Copy db+wal while reader keeps WAL alive so WAL definitely has uncheckpointed frames
            assert!(bd.join("cookies.sqlite-wal").exists());
        }
        // Recreate WAL frame with reader held open across write then closed cleanly via SQLite
        let raw_db_only = bd.join("places.sqlite");
        fs::write(&raw_db_only, b"not-a-real-sqlite-file").unwrap();
        fs::write(bd.join("places.sqlite-wal"), b"garbage-wal").unwrap();

        // Keep an explicit uncheckpointed WAL snapshot by reopening with wal_autocheckpoint=0
        let dest = env._tmp.path().join("wal.onp");
        {
            let writer = Connection::open(&cookies_db).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode = WAL;\n\
                     PRAGMA wal_autocheckpoint = 0;\n\
                     INSERT INTO moz_cookies (name, value) VALUES ('tok', 'second-frame');",
                )
                .unwrap();
            let wal_len_before = fs::metadata(bd.join("cookies.sqlite-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
            assert!(
                wal_len_before > 0,
                "expected dirty WAL frames before export"
            );

            // Export runs PRAGMA wal_checkpoint(TRUNCATE) on cookies.sqlite and gracefully warns on bogus places.sqlite
            env.archive_io
                .export_profile(pid, &dest, None, &CfmpExportOptions::default())
                .expect("export with WAL checkpoint should succeed");
        }

        // Importing into clean env and opening ONLY main cookies.sqlite (deleting any -wal) preserves both rows!
        let env2 = setup_env();
        let imp = env2.archive_io.import_profile(&dest, None).unwrap();
        let imp_bd = env2.paths.profile_browser_data_dir(imp.profile.id);
        let _ = fs::remove_file(imp_bd.join("cookies.sqlite-wal"));
        let _ = fs::remove_file(imp_bd.join("cookies.sqlite-shm"));

        let check_conn = Connection::open(imp_bd.join("cookies.sqlite")).unwrap();
        let rows: Vec<(String, String)> = check_conn
            .prepare("SELECT name, value FROM moz_cookies ORDER BY id ASC")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows,
            vec![
                ("sid".to_string(), "wal-committed-value".to_string()),
                ("tok".to_string(), "second-frame".to_string()),
            ]
        );
    }

    #[test]
    fn export_skips_chromium_lock_files_and_dangling_singleton_symlink() {
        let env = setup_env();
        let pid = create_sample_profile(&env, "ChromiumLocks");
        let mut prof = env.repo.get_profile(pid).unwrap().unwrap();
        prof.engine_kind = EngineKind::Chromium;
        env.repo.update_profile(&prof).unwrap();

        let bd = env.paths.profile_browser_data_dir(pid);
        fs::create_dir_all(bd.join("Default")).unwrap();
        fs::write(bd.join("Local State"), b"{}").unwrap();
        fs::write(bd.join("Default/LOCK"), b"").unwrap();
        fs::write(bd.join("SingletonCookie"), b"12345").unwrap();
        fs::write(bd.join("SingletonSocket"), b"sock").unwrap();

        let singleton_lock = bd.join("SingletonLock");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("host.local-999999", &singleton_lock).unwrap();
        }
        #[cfg(windows)]
        {
            // Try real dangling symlink (works under Developer Mode/Admin), else regular file.
            if std::os::windows::fs::symlink_file("host.local-999999", &singleton_lock).is_err() {
                fs::write(&singleton_lock, b"dangling-fallback").unwrap();
            }
        }

        let dest = env._tmp.path().join("chr_locks.onp");
        env.archive_io
            .export_profile(pid, &dest, None, &CfmpExportOptions::default())
            .expect("export must skip SingletonLock before symlink_metadata");

        let env2 = setup_env();
        let imp = env2.archive_io.import_profile(&dest, None).unwrap();
        assert_eq!(imp.profile.engine_kind, EngineKind::Chromium);
        let imp_bd = env2.paths.profile_browser_data_dir(imp.profile.id);
        assert!(imp_bd.join("Local State").is_file());
        assert!(!imp_bd.join("SingletonLock").exists());
        assert!(!imp_bd.join("SingletonCookie").exists());
        assert!(!imp_bd.join("SingletonSocket").exists());
        assert!(!imp_bd.join("Default/LOCK").exists());
    }

    #[test]
    fn find_matching_extension_rejects_version_engine_and_hash_drift() {
        let base_ext = ExtensionRecord {
            id: Uuid::new_v4(),
            addon_id: "helper@example.org".into(),
            name: "Helper".into(),
            version: "1.0.0".into(),
            icon_rel_path: None,
            dir_rel_path: "extensions/h".into(),
            engine_kind: EngineKind::Camoufox,
            xpi_sha256: Some("aaaa".into()),
            tree_sha256: Some("bbbb".into()),
            strict_integrity: false,
            enabled_by_default: false,
            revision: 1,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        let existing = vec![base_ext.clone()];

        // Exact match with same hashes succeeds
        let exact = CfmpExtensionMeta {
            addon_id: "helper@example.org".into(),
            name: "Helper".into(),
            version: "1.0.0".into(),
            engine_kind: EngineKind::Camoufox,
            xpi_sha256: Some("aaaa".into()),
            tree_sha256: Some("bbbb".into()),
            bundled_prefix: Some("extensions/0".into()),
        };
        assert_eq!(
            find_matching_extension(&existing, &exact).map(|e| e.id),
            Some(base_ext.id)
        );

        // Version drift MUST NOT match (old .or_else fallback removed!)
        let version_drift = CfmpExtensionMeta {
            version: "2.0.0".into(),
            ..exact.clone()
        };
        assert!(find_matching_extension(&existing, &version_drift).is_none());

        // Cross-engine drift MUST NOT match
        let engine_drift = CfmpExtensionMeta {
            engine_kind: EngineKind::Chromium,
            ..exact.clone()
        };
        assert!(find_matching_extension(&existing, &engine_drift).is_none());

        // tree_sha256 drift with bundled_prefix=Some MUST NOT match
        let tree_drift = CfmpExtensionMeta {
            tree_sha256: Some("cccc".into()),
            ..exact.clone()
        };
        assert!(find_matching_extension(&existing, &tree_drift).is_none());

        // xpi_sha256 drift with bundled_prefix=Some MUST NOT match
        let xpi_drift = CfmpExtensionMeta {
            xpi_sha256: Some("dddd".into()),
            ..exact.clone()
        };
        assert!(find_matching_extension(&existing, &xpi_drift).is_none());

        // Missing local tree_sha256 when bundled archive provides one MUST NOT match
        let mut legacy_local = base_ext;
        legacy_local.tree_sha256 = None;
        assert!(find_matching_extension(&[legacy_local], &exact).is_none());

        // Unbundled reference with same (engine_kind, addon_id, version) still matches
        let unbundled = CfmpExtensionMeta {
            bundled_prefix: None,
            ..tree_drift
        };
        assert!(find_matching_extension(&existing, &unbundled).is_some());
    }

    #[test]
    fn encrypted_onp_cookie_snapshot_round_trips_and_redacts_debug() {
        let env1 = setup_env();
        let env2 = setup_env();
        let pid = create_sample_profile(&env1, "ChromiumCookies");
        let mut prof = env1.repo.get_profile(pid).unwrap().unwrap();
        prof.engine_kind = EngineKind::Chromium;
        prof.cdp_enabled = true;
        env1.repo.update_profile(&prof).unwrap();

        let snapshot =
            br#"[{"name":"session","value":"secret-cookie-xyz","domain":".example.com"}]"#.to_vec();
        let opts = CfmpExportOptions {
            include_accounts: true,
            include_extensions: true,
            skip_cache: true,
            cookie_snapshot_json: Some(snapshot.clone()),
        };
        let opts_dbg = format!("{opts:?}");
        assert!(!opts_dbg.contains("secret-cookie-xyz"));
        assert!(opts_dbg.contains("[REDACTED"));

        let pw = RedactedSecret::from("StrongArchivePass!2026");
        let dest = env1._tmp.path().join("with_cookies.onp");
        env1.archive_io
            .export_profile(pid, &dest, Some(&pw), &opts)
            .expect("export encrypted with cookie snapshot");

        // Ciphertext on disk must NOT contain plaintext cookie secret
        let raw_onp = fs::read(&dest).unwrap();
        assert!(!raw_onp
            .windows(b"secret-cookie-xyz".len())
            .any(|w| w == b"secret-cookie-xyz"));

        let imported = env2
            .archive_io
            .import_profile(&dest, Some(&pw))
            .expect("import encrypted with cookie snapshot");
        assert!(imported.was_encrypted);
        assert_eq!(imported.profile.engine_kind, EngineKind::Chromium);
        assert!(imported.profile.cdp_enabled);
        assert_eq!(
            imported.cookie_snapshot_json.as_deref(),
            Some(snapshot.as_slice())
        );

        let imp_dbg = format!("{imported:?}");
        assert!(!imp_dbg.contains("secret-cookie-xyz"));
        assert!(imp_dbg.contains("[REDACTED"));
    }

    #[test]
    fn legacy_onip_v1_backwards_compat_and_raii_temp_cleanup() {
        let env1 = setup_env();
        let env2 = setup_env();
        let pid = create_sample_profile(&env1, "LegacyV1Compat");
        let bd = env1.paths.profile_browser_data_dir(pid);
        // Write > 150 KiB incompressible-ish payload to span multiple 64 KiB STREAM chunks
        let multi_chunk_data: Vec<u8> = (0..180_000usize)
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 3)) & 0xff) as u8)
            .collect();
        fs::write(bd.join("large_state.bin"), &multi_chunk_data).expect("write state");

        let pw = RedactedSecret::from("Legacy-V1-Pass-2026!");
        let v2_path = env1._tmp.path().join("v2_stream.onp");
        env1.archive_io
            .export_profile(pid, &v2_path, Some(&pw), &CfmpExportOptions::default())
            .expect("export v2");

        // Extract raw inner ZIP from v2 and re-wrap it as legacy ONIP\x01 encrypted AND plaintext
        let v2_bytes = fs::read(&v2_path).expect("read v2");
        assert_eq!(&v2_bytes[..5], CFMP_MAGIC_V2);
        let inner_zip = CfmpCipher::open(&v2_bytes, Some(&pw)).expect("open v2");

        let v1_enc_bytes =
            CfmpCipher::seal_encrypted_with_params(&inner_zip, &pw, fast_kdf()).expect("seal v1");
        assert_eq!(&v1_enc_bytes[..5], CFMP_MAGIC);
        let v1_enc_path = env1._tmp.path().join("legacy_v1_enc.onp");
        fs::write(&v1_enc_path, &v1_enc_bytes).expect("write v1 enc");

        let v1_plain_bytes = CfmpCipher::seal_plaintext(&inner_zip);
        assert_eq!(&v1_plain_bytes[..5], CFMP_MAGIC);
        let v1_plain_path = env1._tmp.path().join("legacy_v1_plain.onp");
        fs::write(&v1_plain_path, &v1_plain_bytes).expect("write v1 plain");

        // Both legacy ONIP\x01 formats MUST import cleanly with byte-identical data
        let imp_v1_enc = env2
            .archive_io
            .import_profile(&v1_enc_path, Some(&pw))
            .expect("import v1 encrypted");
        assert!(imp_v1_enc.was_encrypted);
        assert_eq!(
            fs::read(
                env2.paths
                    .profile_browser_data_dir(imp_v1_enc.profile.id)
                    .join("large_state.bin")
            )
            .expect("read v1 enc state"),
            multi_chunk_data
        );

        let imp_v1_plain = env2
            .archive_io
            .import_profile(&v1_plain_path, None)
            .expect("import v1 plaintext");
        assert!(!imp_v1_plain.was_encrypted);
        assert_eq!(
            fs::read(
                env2.paths
                    .profile_browser_data_dir(imp_v1_plain.profile.id)
                    .join("large_state.bin")
            )
            .expect("read v1 plain state"),
            multi_chunk_data
        );

        // Corrupt a byte in chunk 2 of the v2 stream -> must fail AND leave ZERO .tmp files
        let mut tampered_mid = v2_bytes.clone();
        let mid_idx = tampered_mid.len() - 500;
        tampered_mid[mid_idx] ^= 0x80;
        let bad_v2_path = env1._tmp.path().join("bad_v2_mid.onp");
        fs::write(&bad_v2_path, &tampered_mid).expect("write bad v2");
        let err = env2
            .archive_io
            .import_profile(&bad_v2_path, Some(&pw))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ArchiveDecryptionFailed);

        // Verify zero leftover .export-zip / .import-zip / .onp temp files on either side
        for dir in [env1.paths.profiles_dir(), env2.paths.profiles_dir()] {
            for entry in fs::read_dir(&dir).expect("read profiles dir").flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(
                    !name.ends_with(".tmp") && !name.starts_with(".import-"),
                    "leaked temp entry in {}: {}",
                    dir.display(),
                    name
                );
            }
        }
    }

    #[test]
    fn import_rejects_unhashed_bundled_spoof_and_tampered_bundled_extension_hash() {
        let env = setup_env();
        let src_ext = env._tmp.path().join("legit_ext");
        fs::create_dir_all(&src_ext).expect("mkdir");
        fs::write(
            src_ext.join("manifest.json"),
            br#"{"manifest_version":3,"name":"Legit","version":"1.0.0"}"#,
        )
        .expect("manifest");
        fs::write(src_ext.join("bg.js"), b"console.log('legit');").expect("bg");
        let ext_store = ExtensionStore::new(env.paths.clone(), env.repo.clone());
        let existing = ext_store
            .import_chromium_extension_dir(&src_ext)
            .expect("import legit");

        // 1. find_matching_extension MUST NOT match bundled extension when both hashes are None
        let unhashed_bundled = CfmpExtensionMeta {
            addon_id: existing.addon_id.clone(),
            name: existing.name.clone(),
            version: existing.version.clone(),
            engine_kind: EngineKind::Chromium,
            xpi_sha256: None,
            tree_sha256: None,
            bundled_prefix: Some("extensions/0".into()),
        };
        assert!(
            find_matching_extension(std::slice::from_ref(&existing), &unhashed_bundled).is_none()
        );

        // 2. Tampered bundled extension whose computed tree_sha256 disagrees with manifest MUST fail
        let hw = PinnedHardware {
            preset_id: "linux_mesa".to_string(),
            target_os: TargetOs::Linux,
            os_version: "Ubuntu 24.04".to_string(),
            display_label: "Linux Mesa".to_string(),
            gpu_summary: "Mesa".to_string(),
            memory_gb: 8,
            properties: serde_json::Map::new(),
        };
        let tampered_manifest = serde_json::json!({
            "schema_version": 1,
            "exported_at": 1000,
            "app_version": "0.1.0",
            "engine_kind": "chromium",
            "profile": {
                "name": "TamperedExtProfile",
                "kernel_version": null,
                "startup_urls": [],
                "notes": "",
                "status_badge": null,
                "color": null,
                "cdp_enabled": false,
                "ubo_enabled": false
            },
            "fingerprint": {
                "engine_type": "chromium",
                "preset_id": hw.preset_id,
                "target_os": "linux",
                "hardware": hw,
                "network_policy": NetworkPolicy::default(),
                "custom_overrides": {},
                "pinned_at": 1000
            },
            "accounts": [],
            "extensions": [{
                "addon_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "name": "Tampered",
                "version": "1.0.0",
                "engine_kind": "chromium",
                "xpi_sha256": null,
                "tree_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "bundled_prefix": "extensions/0"
            }],
            "has_browser_data": false
        });
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut zip_buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            w.start_file("manifest.json", opts).unwrap();
            w.write_all(tampered_manifest.to_string().as_bytes())
                .unwrap();
            w.start_file("extensions/0/manifest.json", opts).unwrap();
            w.write_all(br#"{"manifest_version":3,"name":"Tampered","version":"1.0.0"}"#)
                .unwrap();
            w.finish().unwrap();
        }
        let onp = env._tmp.path().join("tampered_ext.onp");
        fs::write(&onp, CfmpCipher::seal_plaintext(&zip_buf.into_inner())).unwrap();

        let err = env.archive_io.import_profile(&onp, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::ArchiveInvalidFormat);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("bundled_extension_hash_mismatch")
        );
    }
}
