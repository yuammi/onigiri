//! Firefox `.xpi` WebExtension store (`F033`): zip-slip & zip-bomb hardened extraction,
//! MV2/MV3 `manifest.json` & case-insensitive `_locales` `__MSG_*__` validation, Gecko ID
//! resolution with deterministic synthetic temp IDs, largest verified PNG/SVG/WebP icon
//! selection, atomic publish & rename-before-delete rollback under `db/.extensions.lock`,
//! and effective profile extension resolution.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cfm_domain::models::{
    EngineKind, ExtensionIntegrityState, ExtensionIntegrityStatus, ExtensionRecord,
};
use cfm_domain::traits::StorageRepo;
use cfm_domain::{AppError, AppResult, ErrorCode};
use chrono::Utc;
use data_encoding::{BASE64, BASE64_NOPAD, HEXLOWER};
use prost::Message;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::warn;
use uuid::Uuid;

use crate::paths::DataRootPaths;
use crate::zip_safe::{
    ensure_contained_non_symlink_dir, ensure_no_symlink_components, extract_zip_archive_to_dir,
    io_error, lock_db_sidecar_file, outside_data_root_error, read_bounded_regular_file,
    validate_zip_entry_path, verify_regular_rel_file_under, StagingDirGuard,
};

pub const MAX_XPI_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_XPI_ENTRIES: usize = 20_000;
pub const MAX_XPI_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_MANIFEST_JSON_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_CRX3_HEADER_BYTES: usize = 1024 * 1024;

const CRX3_MAGIC: &[u8; 4] = b"Cr24";
const CRX3_FORMAT_VERSION: u32 = 3;
const EXTENSIONS_LOCK_REL: &str = "db/.extensions.lock";

/// Minimal Chromium `components/crx_file/crx3.proto` header decoded via `prost`.
#[derive(Clone, PartialEq, Message)]
struct CrxFileHeader {
    #[prost(message, repeated, tag = "2")]
    sha256_with_rsa: Vec<AsymmetricKeyProof>,
    #[prost(message, repeated, tag = "3")]
    sha256_with_ecdsa: Vec<AsymmetricKeyProof>,
    #[prost(bytes = "vec", optional, tag = "10000")]
    signed_header_data: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
struct AsymmetricKeyProof {
    #[prost(bytes = "vec", optional, tag = "1")]
    public_key: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    signature: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
struct SignedData {
    #[prost(bytes = "vec", optional, tag = "1")]
    crx_id: Option<Vec<u8>>,
}

/// Resource limits governing `.xpi` validation and extraction (configurable for fast tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionImportLimits {
    pub max_file_bytes: u64,
    pub max_entries: usize,
    pub max_extracted_bytes: u64,
    pub max_manifest_bytes: u64,
}

impl Default for ExtensionImportLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_XPI_FILE_BYTES,
            max_entries: MAX_XPI_ENTRIES,
            max_extracted_bytes: MAX_XPI_EXTRACTED_BYTES,
            max_manifest_bytes: MAX_MANIFEST_JSON_BYTES,
        }
    }
}

/// Validated metadata extracted from an unpacked Firefox WebExtension directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedExtensionManifest {
    pub(crate) addon_id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    /// Relative POSIX path inside the extension root (e.g. `"icons/128.png"`).
    pub(crate) icon_subpath: Option<String>,
}

/// Local Firefox `.xpi` extension store backed by `<DATA_ROOT>/extensions/` and [`StorageRepo`].
pub struct ExtensionStore {
    paths: DataRootPaths,
    repo: Arc<dyn StorageRepo>,
    limits: ExtensionImportLimits,
}

impl ExtensionStore {
    pub fn new(paths: DataRootPaths, repo: Arc<dyn StorageRepo>) -> Self {
        Self::with_limits(paths, repo, ExtensionImportLimits::default())
    }

    pub fn with_limits(
        paths: DataRootPaths,
        repo: Arc<dyn StorageRepo>,
        limits: ExtensionImportLimits,
    ) -> Self {
        Self {
            paths,
            repo,
            limits,
        }
    }

    pub fn list_extensions(&self) -> AppResult<Vec<ExtensionRecord>> {
        self.repo.list_extensions()
    }

    pub fn get_extension(&self, id: Uuid) -> AppResult<Option<ExtensionRecord>> {
        self.repo.get_extension(id)
    }

    /// Validates, extracts, and atomically publishes a Firefox `.xpi` extension into
    /// `<DATA_ROOT>/extensions/<uuid>/` with relative POSIX paths persisted to SQLite.
    pub fn import_extension_xpi(&self, xpi_path: &Path) -> AppResult<ExtensionRecord> {
        let meta = fs::metadata(xpi_path)
            .map_err(|_| io_error("stat_xpi", xpi_path.display().to_string()))?;
        if !meta.is_file() {
            return Err(
                AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "not_a_file")
            );
        }
        if meta.len() > self.limits.max_file_bytes {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "archive_too_large"));
        }

        let sha256_hex = compute_bounded_file_sha256(xpi_path, self.limits.max_file_bytes)?;

        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

        let staging_root = extensions_dir.join(format!(".staging-{}", Uuid::new_v4()));
        fs::create_dir_all(&staging_root)
            .map_err(|_| io_error("create_extension_staging", "extensions/.staging"))?;
        let mut staging_guard = StagingDirGuard::new(staging_root.clone());

        let file = File::open(xpi_path)
            .map_err(|_| io_error("open_xpi", xpi_path.display().to_string()))?;
        let mut archive = zip::ZipArchive::new(file).map_err(|_| {
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_zip")
        })?;

        extract_zip_archive_to_dir(
            &mut archive,
            &staging_root,
            self.limits.max_entries,
            self.limits.max_extracted_bytes,
            ErrorCode::InvalidAddonManifest,
        )?;

        let parsed = parse_and_validate_manifest(
            &staging_root,
            &sha256_hex,
            self.limits.max_manifest_bytes,
        )?;
        let tree_sha256 = compute_extension_tree_sha256(&staging_root)?;

        self.publish_staged_extension_with_meta(
            &mut staging_guard,
            parsed,
            EngineKind::Camoufox,
            Some(sha256_hex),
            Some(tree_sha256),
        )
    }

    /// Validates, copies (symlink-free, bounded), and atomically publishes an unpacked
    /// Chromium extension directory into `<DATA_ROOT>/extensions/<uuid>/`.
    pub fn import_chromium_extension_dir(&self, src_dir: &Path) -> AppResult<ExtensionRecord> {
        let meta = fs::symlink_metadata(src_dir)
            .map_err(|_| io_error("stat_extension_dir", src_dir.display().to_string()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "not_a_directory"));
        }

        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

        let staging_root = extensions_dir.join(format!(".staging-{}", Uuid::new_v4()));
        fs::create_dir_all(&staging_root)
            .map_err(|_| io_error("create_extension_staging", "extensions/.staging"))?;
        let mut staging_guard = StagingDirGuard::new(staging_root.clone());

        let mut total_entries: usize = 0;
        let mut total_bytes: u64 = 0;
        let mut copy_buf = vec![0u8; 64 * 1024];
        copy_extension_dir_bounded(
            src_dir,
            &staging_root,
            Path::new(""),
            &mut total_entries,
            &mut total_bytes,
            self.limits.max_entries,
            self.limits.max_extracted_bytes,
            &mut copy_buf,
        )?;

        let tree_sha256 = compute_extension_tree_sha256(&staging_root)?;
        let parsed = parse_and_validate_chromium_manifest(
            &staging_root,
            None,
            &tree_sha256,
            self.limits.max_manifest_bytes,
        )?;

        self.publish_staged_extension_with_meta(
            &mut staging_guard,
            parsed,
            EngineKind::Chromium,
            None,
            Some(tree_sha256),
        )
    }

    /// Validates, extracts, and atomically publishes a packed Chromium `.zip` extension.
    pub fn import_chromium_extension_zip(&self, zip_path: &Path) -> AppResult<ExtensionRecord> {
        let meta = fs::metadata(zip_path)
            .map_err(|_| io_error("stat_zip", zip_path.display().to_string()))?;
        if !meta.is_file() {
            return Err(
                AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "not_a_file")
            );
        }
        if meta.len() > self.limits.max_file_bytes {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "archive_too_large"));
        }

        let sha256_hex = compute_bounded_file_sha256(zip_path, self.limits.max_file_bytes)?;

        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

        let staging_root = extensions_dir.join(format!(".staging-{}", Uuid::new_v4()));
        fs::create_dir_all(&staging_root)
            .map_err(|_| io_error("create_extension_staging", "extensions/.staging"))?;
        let mut staging_guard = StagingDirGuard::new(staging_root.clone());

        let file = File::open(zip_path)
            .map_err(|_| io_error("open_zip", zip_path.display().to_string()))?;
        let mut archive = zip::ZipArchive::new(file).map_err(|_| {
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_zip")
        })?;

        extract_zip_archive_to_dir(
            &mut archive,
            &staging_root,
            self.limits.max_entries,
            self.limits.max_extracted_bytes,
            ErrorCode::InvalidAddonManifest,
        )?;

        let tree_sha256 = compute_extension_tree_sha256(&staging_root)?;
        let parsed = parse_and_validate_chromium_manifest(
            &staging_root,
            None,
            &tree_sha256,
            self.limits.max_manifest_bytes,
        )?;

        self.publish_staged_extension_with_meta(
            &mut staging_guard,
            parsed,
            EngineKind::Chromium,
            Some(sha256_hex),
            Some(tree_sha256),
        )
    }

    /// Validates a CRX3 header (`Cr24`, version `3`, `header_len <= 1 MiB`) using `prost`,
    /// strips the CRX3 envelope, safely extracts the ZIP payload, and publishes the extension.
    pub fn import_chromium_extension_crx(&self, crx_path: &Path) -> AppResult<ExtensionRecord> {
        let meta = fs::metadata(crx_path)
            .map_err(|_| io_error("stat_crx", crx_path.display().to_string()))?;
        if !meta.is_file() {
            return Err(
                AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "not_a_file")
            );
        }
        if meta.len() > self.limits.max_file_bytes {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "archive_too_large"));
        }

        let sha256_hex = compute_bounded_file_sha256(crx_path, self.limits.max_file_bytes)?;
        let mut file = File::open(crx_path)
            .map_err(|_| io_error("open_crx", crx_path.display().to_string()))?;
        let (crx_id, zip_offset) = parse_crx3_header_from_reader(&mut file)?;
        let file_len = file
            .metadata()
            .map_err(|_| io_error("stat_crx", crx_path.display().to_string()))?
            .len();
        if file_len > self.limits.max_file_bytes {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "archive_too_large"));
        }
        if zip_offset > file_len {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "truncated_crx_header"));
        }

        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

        let staging_root = extensions_dir.join(format!(".staging-{}", Uuid::new_v4()));
        fs::create_dir_all(&staging_root)
            .map_err(|_| io_error("create_extension_staging", "extensions/.staging"))?;
        let mut staging_guard = StagingDirGuard::new(staging_root.clone());

        let zip_reader = OffsetFileReader::new(file, zip_offset, file_len)?;
        let mut archive = zip::ZipArchive::new(zip_reader).map_err(|_| {
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_zip")
        })?;

        extract_zip_archive_to_dir(
            &mut archive,
            &staging_root,
            self.limits.max_entries,
            self.limits.max_extracted_bytes,
            ErrorCode::InvalidAddonManifest,
        )?;

        let tree_sha256 = compute_extension_tree_sha256(&staging_root)?;
        let parsed = parse_and_validate_chromium_manifest(
            &staging_root,
            crx_id.as_ref(),
            &tree_sha256,
            self.limits.max_manifest_bytes,
        )?;

        self.publish_staged_extension_with_meta(
            &mut staging_guard,
            parsed,
            EngineKind::Chromium,
            Some(sha256_hex),
            Some(tree_sha256),
        )
    }

    /// Publishes an already-validated staged extension directory under `db/.extensions.lock`.
    pub(crate) fn publish_staged_extension_with_meta(
        &self,
        staging_guard: &mut StagingDirGuard,
        parsed: ParsedExtensionManifest,
        engine_kind: EngineKind,
        xpi_sha256: Option<String>,
        tree_sha256: Option<String>,
    ) -> AppResult<ExtensionRecord> {
        let _ext_lock = lock_db_sidecar_file(
            &self.paths,
            &self.paths.extensions_lock_path(),
            EXTENSIONS_LOCK_REL,
        )?;

        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", true)?;

        let ext_uuid = Uuid::new_v4();
        let final_dir = self.paths.extension_dir(ext_uuid);
        let expected_dir_rel = format!("extensions/{ext_uuid}");

        fs::rename(staging_guard.path(), &final_dir)
            .map_err(|_| io_error("publish_extension_dir", &expected_dir_rel))?;
        staging_guard.disarm();

        let rollback_dir = |dir: &Path| {
            let _ = fs::remove_dir_all(dir);
        };

        let verified_dir_rel = match self.paths.to_relative_path(&final_dir) {
            Ok(rel) if rel == expected_dir_rel => rel,
            Ok(_) => {
                rollback_dir(&final_dir);
                return Err(outside_data_root_error());
            }
            Err(err) => {
                rollback_dir(&final_dir);
                return Err(err);
            }
        };

        let icon_rel_path = match parsed.icon_subpath {
            Some(ref sub) => {
                let expected_icon_rel = format!("{verified_dir_rel}/{sub}");
                let icon_abs = final_dir.join(sub);
                match self.paths.to_relative_path(&icon_abs) {
                    Ok(rel) if rel == expected_icon_rel => Some(rel),
                    Ok(_) => {
                        rollback_dir(&final_dir);
                        return Err(outside_data_root_error());
                    }
                    Err(err) => {
                        rollback_dir(&final_dir);
                        return Err(err);
                    }
                }
            }
            None => None,
        };

        let now = Utc::now().timestamp_millis();
        let record = ExtensionRecord {
            id: ext_uuid,
            addon_id: parsed.addon_id,
            name: parsed.name,
            version: parsed.version,
            icon_rel_path,
            dir_rel_path: verified_dir_rel,
            engine_kind,
            xpi_sha256,
            tree_sha256,
            strict_integrity: false,
            enabled_by_default: false,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        if let Err(err) = self.repo.upsert_extension(&record) {
            rollback_dir(&final_dir);
            return Err(err);
        }

        Ok(record)
    }

    /// Updates `enabled_by_default` and returns the refreshed [`ExtensionRecord`].
    pub fn set_extension_default(
        &self,
        id: Uuid,
        enabled_by_default: bool,
    ) -> AppResult<ExtensionRecord> {
        let now = Utc::now().timestamp_millis();
        self.repo
            .set_extension_default(id, enabled_by_default, now)?;
        self.repo.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })
    }

    /// Toggles per-extension `strict_integrity` blocking mode and returns the refreshed record.
    pub fn set_extension_strict_integrity(
        &self,
        id: Uuid,
        strict_integrity: bool,
    ) -> AppResult<ExtensionRecord> {
        let now = Utc::now().timestamp_millis();
        self.repo
            .set_extension_strict_integrity(id, strict_integrity, now)?;
        self.repo.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })
    }

    /// Recomputes the current on-disk `tree_sha256` of an installed extension and saves it
    /// (preserving `xpi_sha256`), e.g. after editing a local unpacked development extension.
    pub fn trust_extension_hash(&self, id: Uuid) -> AppResult<ExtensionRecord> {
        let record = self.repo.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })?;
        let abs_dir = self.resolve_extension_dir(&record)?;
        let actual_tree = compute_extension_tree_sha256(&abs_dir)?;
        let now = Utc::now().timestamp_millis();
        self.repo.update_extension_hashes(
            id,
            record.xpi_sha256.as_deref(),
            Some(&actual_tree),
            now,
        )?;
        self.repo.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })
    }

    /// Verifies an installed extension's on-disk directory tree against its recorded `tree_sha256`.
    pub fn verify_extension_integrity(
        &self,
        record: &ExtensionRecord,
    ) -> AppResult<ExtensionIntegrityStatus> {
        verify_extension_integrity(&self.paths, record)
    }

    /// Safely deletes an extension under `db/.extensions.lock` using rename-before-delete rollback
    /// and strict `<DATA_ROOT>/extensions/<segment>` symlink containment validation.
    pub fn delete_extension(&self, id: Uuid) -> AppResult<()> {
        let _ext_lock = lock_db_sidecar_file(
            &self.paths,
            &self.paths.extensions_lock_path(),
            EXTENSIONS_LOCK_REL,
        )?;

        let record = self.repo.get_extension(id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ExtensionNotFound).with_param("extension_id", id.to_string())
        })?;

        validate_extension_dir_rel_path(&record.dir_rel_path)?;
        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", false)?;

        let target_dir = self.paths.resolve_relative_path(&record.dir_rel_path)?;
        let staged_delete_path = match fs::symlink_metadata(&target_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(outside_data_root_error());
                }
                let verified_rel = self.paths.to_relative_path(&target_dir)?;
                if verified_rel != record.dir_rel_path {
                    return Err(outside_data_root_error());
                }
                let del_dir = extensions_dir.join(format!(".del-{}", Uuid::new_v4()));
                fs::rename(&target_dir, &del_dir)
                    .map_err(|_| io_error("stage_delete_extension_dir", &record.dir_rel_path))?;
                Some(del_dir)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(_) => return Err(io_error("stat_extension_dir", &record.dir_rel_path)),
        };

        if let Err(err) = self.repo.delete_extension(id) {
            if let Some(ref del_dir) = staged_delete_path {
                let _ = fs::rename(del_dir, &target_dir);
            }
            return Err(err);
        }

        if let Some(del_dir) = staged_delete_path {
            if let Err(err) = fs::remove_dir_all(&del_dir) {
                warn!(
                    target: "cfm_storage::extensions",
                    extension_id = %id,
                    error = %err,
                    "failed to remove staged deleted extension directory"
                );
            }
        }

        Ok(())
    }

    pub fn list_profile_extensions(&self, profile_id: Uuid) -> AppResult<Vec<ExtensionRecord>> {
        self.repo.list_profile_extensions(profile_id)
    }

    /// Replaces the explicitly bound extensions for an active (non-trashed) profile.
    pub fn set_profile_extensions(
        &self,
        profile_id: Uuid,
        extension_ids: &[Uuid],
    ) -> AppResult<()> {
        let profile = self.repo.get_profile(profile_id)?.ok_or_else(|| {
            AppError::new(ErrorCode::ProfileNotFound)
                .with_param("profile_id", profile_id.to_string())
        })?;
        if profile.deleted_at.is_some() {
            return Err(AppError::new(ErrorCode::ProfileInTrash)
                .with_param("profile_id", profile_id.to_string()));
        }
        self.repo.set_profile_extensions(profile_id, extension_ids)
    }

    /// Resolves and verifies the on-disk unpacked directory of an installed extension.
    pub fn resolve_extension_dir(&self, record: &ExtensionRecord) -> AppResult<PathBuf> {
        validate_extension_dir_rel_path(&record.dir_rel_path)?;
        let extensions_dir = self.paths.extensions_dir();
        ensure_contained_non_symlink_dir(&self.paths, &extensions_dir, "extensions", false)?;

        let abs_dir = self.paths.resolve_relative_path(&record.dir_rel_path)?;
        let meta = fs::symlink_metadata(&abs_dir)
            .map_err(|_| io_error("stat_extension_dir", &record.dir_rel_path))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(outside_data_root_error());
        }
        let verified_rel = self.paths.to_relative_path(&abs_dir)?;
        if verified_rel != record.dir_rel_path {
            return Err(outside_data_root_error());
        }
        if !verify_regular_rel_file_under(&abs_dir, "manifest.json") {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "missing_manifest"));
        }
        Ok(abs_dir)
    }

    /// Combines globally `enabled_by_default` extensions with profile-bound extensions
    /// filtered strictly to `engine_kind`, deduplicated by both `id` AND `addon_id`
    /// (preferring profile-bound over global default on collision, and newest `updated_at`
    /// on ties) sorted deterministically.
    pub fn resolve_effective_extensions(
        &self,
        profile_id: Uuid,
        engine_kind: EngineKind,
    ) -> AppResult<Vec<ExtensionRecord>> {
        let bound = self.repo.list_profile_extensions(profile_id)?;
        let defaults: Vec<ExtensionRecord> = self
            .repo
            .list_extensions()?
            .into_iter()
            .filter(|e| {
                e.enabled_by_default && e.deleted_at.is_none() && e.engine_kind == engine_kind
            })
            .collect();

        // Map keyed by addon_id -> (is_profile_bound, record)
        let mut by_addon: BTreeMap<String, (bool, ExtensionRecord)> = BTreeMap::new();
        let mut seen_ids: HashSet<Uuid> = HashSet::new();

        for ext in bound {
            if ext.deleted_at.is_some()
                || ext.engine_kind != engine_kind
                || !seen_ids.insert(ext.id)
            {
                continue;
            }
            let key = ext.addon_id.to_ascii_lowercase();
            let replace = match by_addon.get(&key) {
                None => true,
                Some((_, existing)) => {
                    (ext.updated_at, ext.id) > (existing.updated_at, existing.id)
                }
            };
            if replace {
                by_addon.insert(key, (true, ext));
            }
        }

        for ext in defaults {
            if !seen_ids.insert(ext.id) {
                continue;
            }
            let key = ext.addon_id.to_ascii_lowercase();
            let replace = match by_addon.get(&key) {
                None => true,
                Some((true, _)) => false, // Profile-bound always wins over global default
                Some((false, existing)) => {
                    (ext.updated_at, ext.id) > (existing.updated_at, existing.id)
                }
            };
            if replace {
                by_addon.insert(key, (false, ext));
            }
        }

        let mut resolved: Vec<ExtensionRecord> =
            by_addon.into_values().map(|(_, rec)| rec).collect();
        resolved.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(resolved)
    }

    /// Resolves and verifies absolute on-disk directories for all effective extensions of
    /// `profile_id` matching `engine_kind`.
    pub fn resolve_effective_extension_paths(
        &self,
        profile_id: Uuid,
        engine_kind: EngineKind,
    ) -> AppResult<Vec<PathBuf>> {
        let records = self.resolve_effective_extensions(profile_id, engine_kind)?;
        let mut paths_out = Vec::with_capacity(records.len());
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();
        for rec in &records {
            let abs = self.resolve_extension_dir(rec)?;
            if seen_paths.insert(abs.clone()) {
                paths_out.push(abs);
            }
        }
        Ok(paths_out)
    }
}

fn is_ignored_os_metadata_file(name: &str) -> bool {
    name.eq_ignore_ascii_case(".ds_store") || name.eq_ignore_ascii_case("thumbs.db")
}

/// Computes a deterministic SHA-256 hash over an unpacked extension directory tree.
///
/// Sorts regular files lexicographically by UTF-8 POSIX relative path, skips `.DS_Store`
/// and `Thumbs.db`, unconditionally rejects symlinks and special files, and feeds
/// `path_len_le64 || rel_path_utf8 || file_len_le64 || file_bytes` into SHA-256.
pub fn compute_extension_tree_sha256(dir: &Path) -> AppResult<String> {
    let root_meta = fs::symlink_metadata(dir)
        .map_err(|_| io_error("stat_extension_dir", dir.display().to_string()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(outside_data_root_error());
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_tree_files_no_follow(dir, "", &mut files)?;
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    for (rel_posix, abs_path) in files {
        let meta = fs::symlink_metadata(&abs_path)
            .map_err(|_| io_error("stat_extension_file", &rel_posix))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(outside_data_root_error());
        }
        let mut file =
            File::open(&abs_path).map_err(|_| io_error("open_extension_file", &rel_posix))?;
        let declared_len = file
            .metadata()
            .map_err(|_| io_error("stat_extension_file", &rel_posix))?
            .len();

        hasher.update((rel_posix.len() as u64).to_le_bytes());
        hasher.update(rel_posix.as_bytes());
        hasher.update(declared_len.to_le_bytes());

        let mut actual_read: u64 = 0;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|_| io_error("read_extension_file", &rel_posix))?;
            if n == 0 {
                break;
            }
            actual_read = actual_read.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        if actual_read != declared_len {
            return Err(io_error("hash_extension_file_changed", &rel_posix));
        }
    }

    Ok(HEXLOWER.encode(&hasher.finalize()))
}

fn collect_tree_files_no_follow(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> AppResult<()> {
    let entries = fs::read_dir(dir)
        .map_err(|_| io_error("read_dir", dir.display().to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io_error("read_dir_entry", dir.display().to_string()))?;

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name_str) = os_name.to_str() else {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "invalid_utf8"));
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| io_error("symlink_metadata", path.display().to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(outside_data_root_error());
        }
        // Only skip genuine regular files named .DS_Store / Thumbs.db; directories or special
        // files with those names MUST NOT bypass integrity hashing!
        if meta.file_type().is_file() && is_ignored_os_metadata_file(name_str) {
            continue;
        }
        let rel = if prefix.is_empty() {
            name_str.to_string()
        } else {
            format!("{prefix}/{name_str}")
        };
        if meta.file_type().is_dir() {
            collect_tree_files_no_follow(&path, &rel, out)?;
        } else if meta.file_type().is_file() {
            out.push((rel, path));
        } else {
            return Err(outside_data_root_error());
        }
    }

    Ok(())
}

/// Verifies an installed extension's live on-disk directory tree against `record.tree_sha256`.
pub fn verify_extension_integrity(
    paths: &DataRootPaths,
    record: &ExtensionRecord,
) -> AppResult<ExtensionIntegrityStatus> {
    let make_status = |state: ExtensionIntegrityState,
                       actual: Option<String>,
                       detail: Option<String>| ExtensionIntegrityStatus {
        extension_id: record.id,
        state,
        expected_tree_sha256: record.tree_sha256.clone(),
        actual_tree_sha256: actual,
        xpi_sha256: record.xpi_sha256.clone(),
        strict_integrity: record.strict_integrity,
        detail,
    };

    if validate_extension_dir_rel_path(&record.dir_rel_path).is_err() {
        return Ok(make_status(
            ExtensionIntegrityState::Error,
            None,
            Some("outside_data_root".into()),
        ));
    }
    let extensions_dir = paths.extensions_dir();
    if ensure_contained_non_symlink_dir(paths, &extensions_dir, "extensions", false).is_err() {
        return Ok(make_status(
            ExtensionIntegrityState::Error,
            None,
            Some("outside_data_root".into()),
        ));
    }

    let abs_dir = match paths.resolve_relative_path(&record.dir_rel_path) {
        Ok(p) => p,
        Err(_) => {
            return Ok(make_status(
                ExtensionIntegrityState::Error,
                None,
                Some("outside_data_root".into()),
            ));
        }
    };

    match fs::symlink_metadata(&abs_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Ok(make_status(
                ExtensionIntegrityState::Error,
                None,
                Some("outside_data_root".into()),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(make_status(
                ExtensionIntegrityState::Missing,
                None,
                Some("missing_extension_dir".into()),
            ));
        }
        Err(_) => {
            return Ok(make_status(
                ExtensionIntegrityState::Error,
                None,
                Some("stat_extension_dir".into()),
            ));
        }
    }

    match paths.to_relative_path(&abs_dir) {
        Ok(rel) if rel == record.dir_rel_path => {}
        _ => {
            return Ok(make_status(
                ExtensionIntegrityState::Error,
                None,
                Some("outside_data_root".into()),
            ));
        }
    }

    match compute_extension_tree_sha256(&abs_dir) {
        Ok(actual) => match record.tree_sha256.as_deref() {
            None => Ok(make_status(
                ExtensionIntegrityState::Unrecorded,
                Some(actual),
                None,
            )),
            Some(expected) if expected.eq_ignore_ascii_case(&actual) => Ok(make_status(
                ExtensionIntegrityState::Verified,
                Some(actual),
                None,
            )),
            Some(_) => Ok(make_status(
                ExtensionIntegrityState::Mismatch,
                Some(actual),
                Some("tree_sha256_mismatch".into()),
            )),
        },
        Err(err) => Ok(make_status(
            ExtensionIntegrityState::Error,
            None,
            Some(err.to_string()),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_extension_dir_bounded(
    src: &Path,
    dst_root: &Path,
    rel_dir: &Path,
    total_entries: &mut usize,
    total_bytes: &mut u64,
    max_entries: usize,
    max_bytes: u64,
    copy_buf: &mut [u8],
) -> AppResult<()> {
    let mut entries = fs::read_dir(src)
        .map_err(|_| io_error("read_dir", src.display().to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io_error("read_dir_entry", src.display().to_string()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name_str) = os_name.to_str() else {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "invalid_utf8"));
        };
        validate_zip_entry_path(name_str)?;

        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|_| io_error("symlink_metadata", src_path.display().to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(
                AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", name_str.to_string())
            );
        }
        if meta.file_type().is_file() && is_ignored_os_metadata_file(name_str) {
            continue;
        }

        *total_entries = total_entries.saturating_add(1);
        if *total_entries > max_entries {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "too_many_entries"));
        }

        let child_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(name_str)
        } else {
            rel_dir.join(name_str)
        };
        ensure_no_symlink_components(dst_root, &child_rel)?;
        let dst_path = dst_root.join(&child_rel);

        if meta.file_type().is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|_| io_error("copy_ext_create_dir", child_rel.display().to_string()))?;
            copy_extension_dir_bounded(
                &src_path,
                dst_root,
                &child_rel,
                total_entries,
                total_bytes,
                max_entries,
                max_bytes,
                copy_buf,
            )?;
        } else if meta.file_type().is_file() {
            let mut in_file = File::open(&src_path)
                .map_err(|_| io_error("copy_ext_open_file", child_rel.display().to_string()))?;
            let mut out_file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&dst_path)
                .map_err(|_| io_error("copy_ext_create_file", child_rel.display().to_string()))?;
            loop {
                let n = in_file
                    .read(copy_buf)
                    .map_err(|_| io_error("copy_ext_read_file", child_rel.display().to_string()))?;
                if n == 0 {
                    break;
                }
                *total_bytes = total_bytes.saturating_add(n as u64);
                if *total_bytes > max_bytes {
                    return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                        .with_param("reason", "archive_too_large"));
                }
                out_file.write_all(&copy_buf[..n]).map_err(|_| {
                    io_error("copy_ext_write_file", child_rel.display().to_string())
                })?;
            }
            out_file
                .flush()
                .map_err(|_| io_error("copy_ext_flush_file", child_rel.display().to_string()))?;
        } else {
            return Err(
                AppError::new(ErrorCode::ZipSlipDetected).with_param("entry", name_str.to_string())
            );
        }
    }

    Ok(())
}

/// Validates a CRX3 container header (`Cr24` + LE u32 version `3` + LE u32 `header_len <= 1 MiB`)
/// directly from a `Read` stream using `prost` without buffering the trailing ZIP payload in RAM.
/// Returns `(optional_16b_crx_id, zip_payload_byte_offset)`.
fn parse_crx3_header_from_reader<R: Read>(reader: &mut R) -> AppResult<(Option<[u8; 16]>, u64)> {
    let mut prefix = [0u8; 12];
    reader.read_exact(&mut prefix).map_err(|_| {
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "truncated_crx_header")
    })?;
    if &prefix[0..4] != CRX3_MAGIC {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "invalid_crx_magic"));
    }
    let version = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
    if version != CRX3_FORMAT_VERSION {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "unsupported_crx_version"));
    }
    let header_len_u32 = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]);
    let header_len = header_len_u32 as usize;
    if header_len > MAX_CRX3_HEADER_BYTES {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "crx_header_too_large"));
    }
    let zip_offset = 12u64 + (header_len as u64);

    let mut header_bytes = vec![0u8; header_len];
    reader.read_exact(&mut header_bytes).map_err(|_| {
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "truncated_crx_header")
    })?;

    let header = CrxFileHeader::decode(header_bytes.as_slice()).map_err(|_| {
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_crx_header")
    })?;

    let crx_id = match header.signed_header_data {
        Some(signed_bytes) => {
            let signed = SignedData::decode(signed_bytes.as_slice()).map_err(|_| {
                AppError::new(ErrorCode::InvalidAddonManifest)
                    .with_param("reason", "invalid_crx_signed_data")
            })?;
            match signed.crx_id {
                Some(bytes) => {
                    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
                        AppError::new(ErrorCode::InvalidAddonManifest)
                            .with_param("reason", "invalid_crx_id_length")
                    })?;
                    Some(arr)
                }
                None => None,
            }
        }
        None => None,
    };

    Ok((crx_id, zip_offset))
}

/// Bounded sub-file `Read + Seek` view starting at `base_offset` up to `end_offset`, allowing
/// `zip::ZipArchive` to stream directly from disk after stripping a CRX3 envelope.
struct OffsetFileReader {
    file: File,
    base_offset: u64,
    len: u64,
    pos: u64,
}

impl OffsetFileReader {
    fn new(mut file: File, base_offset: u64, end_offset: u64) -> AppResult<Self> {
        let len = end_offset.saturating_sub(base_offset);
        file.seek(SeekFrom::Start(base_offset))
            .map_err(|_| io_error("seek_crx_zip", "crx"))?;
        Ok(Self {
            file,
            base_offset,
            len,
            pos: 0,
        })
    }
}

impl Read for OffsetFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.file.read(&mut buf[..max_read])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for OffsetFileReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 || target > i128::from(self.len) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "seek out of bounded CRX ZIP range",
            ));
        }
        let next_pos = target as u64;
        self.file
            .seek(SeekFrom::Start(self.base_offset + next_pos))?;
        self.pos = next_pos;
        Ok(self.pos)
    }
}

/// Encodes 16 raw bytes into Chrome's canonical 32-character lowercase `[a-p]` extension ID.
fn encode_chromium_id_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push((b'a' + ((b >> 4) & 0x0f)) as char);
        out.push((b'a' + (b & 0x0f)) as char);
    }
    out
}

fn derive_chromium_id_from_manifest_key(
    manifest: &serde_json::Map<String, Value>,
) -> AppResult<Option<String>> {
    let Some(key_val) = manifest.get("key").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(raw_str) = key_val.as_str() else {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "invalid_chromium_key"));
    };
    let compact: String = raw_str
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "invalid_chromium_key"));
    }
    let der = BASE64
        .decode(compact.as_bytes())
        .or_else(|_| BASE64_NOPAD.decode(compact.as_bytes()))
        .map_err(|_| {
            AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "invalid_chromium_key")
        })?;
    if der.is_empty() {
        return Err(AppError::new(ErrorCode::InvalidAddonManifest)
            .with_param("reason", "invalid_chromium_key"));
    }
    let digest = Sha256::digest(&der);
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&digest[..16]);
    Ok(Some(encode_chromium_id_16(&first16)))
}

fn derive_chromium_id_from_tree_sha256(tree_sha256: &str) -> String {
    if let Ok(decoded) = HEXLOWER.decode(tree_sha256.trim().to_ascii_lowercase().as_bytes()) {
        if decoded.len() >= 16 {
            let mut first16 = [0u8; 16];
            first16.copy_from_slice(&decoded[..16]);
            return encode_chromium_id_16(&first16);
        }
    }
    let digest = Sha256::digest(tree_sha256.as_bytes());
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&digest[..16]);
    encode_chromium_id_16(&first16)
}

/// Validates that `dir_rel_path` strictly matches `"extensions/<single_safe_segment>"`.
pub(crate) fn validate_extension_dir_rel_path(dir_rel_path: &str) -> AppResult<()> {
    let Some(segment) = dir_rel_path.strip_prefix("extensions/") else {
        return Err(outside_data_root_error());
    };
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains(':')
        || segment.contains('\0')
        || segment == "."
        || segment == ".."
        || segment.starts_with('.')
    {
        return Err(outside_data_root_error());
    }
    Ok(())
}

struct ValidatedManifestBase {
    manifest_obj: serde_json::Map<String, Value>,
    manifest_version: u64,
    name: String,
    version: String,
    icon_subpath: Option<String>,
}

fn load_validated_manifest_base(
    ext_root: &Path,
    max_manifest_bytes: u64,
) -> AppResult<ValidatedManifestBase> {
    if !verify_regular_rel_file_under(ext_root, "manifest.json") {
        return Err(
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "missing_manifest")
        );
    }

    let raw_bytes = read_bounded_regular_file(
        &ext_root.join("manifest.json"),
        max_manifest_bytes,
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "manifest_too_large"),
        "read_extension_manifest",
    )?;

    let text = std::str::from_utf8(&raw_bytes).map_err(|_| {
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_json")
    })?;
    let trimmed_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    let root_val: Value = serde_json::from_str(trimmed_bom).map_err(|_| {
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_json")
    })?;
    let Value::Object(manifest_obj) = root_val else {
        return Err(
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_json")
        );
    };

    // Strict MV2 / MV3 check
    let manifest_version = manifest_obj
        .get("manifest_version")
        .and_then(Value::as_u64)
        .filter(|v| *v == 2 || *v == 3)
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "unsupported_manifest_version")
        })?;

    // Non-empty version string
    let version = manifest_obj
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "missing_version")
        })?
        .to_string();

    // Name string with __MSG_*__ _locales substitution BEFORE emptiness check
    let raw_name = manifest_obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "missing_name")
        })?;
    let default_locale = manifest_obj.get("default_locale").and_then(Value::as_str);
    let resolved_name =
        resolve_localized_messages(ext_root, raw_name, default_locale, max_manifest_bytes);
    let name = resolved_name.trim().to_string();
    if name.is_empty() {
        return Err(
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "missing_name")
        );
    }

    // Largest verified PNG / SVG / WebP icon
    let icon_subpath = select_best_icon_subpath(ext_root, &manifest_obj, manifest_version);

    Ok(ValidatedManifestBase {
        manifest_obj,
        manifest_version,
        name,
        version,
        icon_subpath,
    })
}

/// Parses and validates an unpacked Firefox WebExtension's `manifest.json`, `_locales`, Gecko ID,
/// and largest verified PNG/SVG/WebP icon.
pub(crate) fn parse_and_validate_manifest(
    ext_root: &Path,
    fallback_seed_hex: &str,
    max_manifest_bytes: u64,
) -> AppResult<ParsedExtensionManifest> {
    let base = load_validated_manifest_base(ext_root, max_manifest_bytes)?;

    // Gecko ID: browser_specific_settings.gecko.id > (MV2 only) applications.gecko.id > synthetic temp ID
    let explicit_id = extract_explicit_gecko_id(&base.manifest_obj, base.manifest_version)?;
    let addon_id = match explicit_id {
        Some(id) => id,
        None => synthetic_temp_addon_id(fallback_seed_hex),
    };

    Ok(ParsedExtensionManifest {
        addon_id,
        name: base.name,
        version: base.version,
        icon_subpath: base.icon_subpath,
    })
}

/// Parses and validates an unpacked Chromium WebExtension's `manifest.json` (skipping Gecko ID
/// checks) and derives the canonical 32-char `[a-p]` Chromium ID in strict priority order:
/// `crx_id` (16B) -> `manifest["key"]` base64 DER pubkey SHA-256[..16] -> `tree_sha256`[..16].
pub(crate) fn parse_and_validate_chromium_manifest(
    ext_root: &Path,
    crx_id: Option<&[u8; 16]>,
    tree_sha256: &str,
    max_manifest_bytes: u64,
) -> AppResult<ParsedExtensionManifest> {
    let base = load_validated_manifest_base(ext_root, max_manifest_bytes)?;

    let addon_id = if let Some(id_bytes) = crx_id {
        encode_chromium_id_16(id_bytes)
    } else if let Some(key_id) = derive_chromium_id_from_manifest_key(&base.manifest_obj)? {
        key_id
    } else {
        derive_chromium_id_from_tree_sha256(tree_sha256)
    };

    Ok(ParsedExtensionManifest {
        addon_id,
        name: base.name,
        version: base.version,
        icon_subpath: base.icon_subpath,
    })
}

fn synthetic_temp_addon_id(seed_hex: &str) -> String {
    let prefix: String = seed_hex
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    let padded = if prefix.len() >= 16 {
        prefix
    } else {
        format!("{prefix:0<16}")
    };
    format!("temp-{padded}@onigiri.browser")
}

fn extract_explicit_gecko_id(
    manifest: &serde_json::Map<String, Value>,
    manifest_version: u64,
) -> AppResult<Option<String>> {
    if let Some(id_val) = manifest
        .get("browser_specific_settings")
        .and_then(Value::as_object)
        .and_then(|bss| bss.get("gecko"))
        .and_then(Value::as_object)
        .and_then(|g| g.get("id"))
        .filter(|v| !v.is_null())
    {
        return validate_explicit_gecko_id_value(id_val).map(Some);
    }

    // Per Firefox Extension.sys.mjs, `applications.gecko.id` is honored ONLY in MV2.
    if manifest_version == 2 {
        if let Some(id_val) = manifest
            .get("applications")
            .and_then(Value::as_object)
            .and_then(|apps| apps.get("gecko"))
            .and_then(Value::as_object)
            .and_then(|g| g.get("id"))
            .filter(|v| !v.is_null())
        {
            return validate_explicit_gecko_id_value(id_val).map(Some);
        }
    }

    Ok(None)
}

fn validate_explicit_gecko_id_value(val: &Value) -> AppResult<String> {
    let Some(raw) = val.as_str() else {
        return Err(
            AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_gecko_id")
        );
    };
    let trimmed = raw.trim();
    if is_valid_gecko_addon_id(trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "invalid_gecko_id"))
    }
}

/// Validates Firefox Add-on ID syntax:
/// - Brace-enclosed UUID `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` (38 chars), OR
/// - Email-like `<local>@<domain>` using `[A-Za-z0-9._-]`.
pub(crate) fn is_valid_gecko_addon_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 255 {
        return false;
    }

    // Form 1: GUID `{8-4-4-4-12}`
    if id.starts_with('{') && id.ends_with('}') {
        let bytes = id.as_bytes();
        if bytes.len() != 38 {
            return false;
        }
        for (i, &b) in bytes.iter().enumerate() {
            match i {
                0 => {
                    if b != b'{' {
                        return false;
                    }
                }
                37 => {
                    if b != b'}' {
                        return false;
                    }
                }
                9 | 14 | 19 | 24 => {
                    if b != b'-' {
                        return false;
                    }
                }
                _ => {
                    if !b.is_ascii_hexdigit() {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    // Form 2: Email-like `<local>@<domain>`
    let Some((local, domain)) = id.split_once('@') else {
        return false;
    };
    if domain.contains('@') || local.is_empty() || domain.is_empty() {
        return false;
    }
    let is_id_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if !local.chars().all(is_id_char) || !domain.chars().all(is_id_char) {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    true
}

fn resolve_localized_messages(
    ext_root: &Path,
    input: &str,
    default_locale: Option<&str>,
    max_manifest_bytes: u64,
) -> String {
    if !input.contains("__MSG_") {
        return input.to_string();
    }

    let locales = build_locale_candidates(default_locale);
    let mut catalogs: Vec<HashMap<String, String>> = Vec::new();
    for locale in &locales {
        if let Some(map) = load_locale_messages(ext_root, locale, max_manifest_bytes) {
            catalogs.push(map);
        }
    }

    if catalogs.is_empty() {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("__MSG_") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + 6..];
        let Some(end_rel) = after_prefix.find("__") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after_prefix[..end_rel];
        let valid_key = !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '-'));
        if valid_key {
            let key_lower = key.to_ascii_lowercase();
            let replacement = catalogs
                .iter()
                .find_map(|catalog| catalog.get(&key_lower).cloned());
            match replacement {
                Some(msg) => out.push_str(&msg),
                None => {
                    out.push_str("__MSG_");
                    out.push_str(key);
                    out.push_str("__");
                }
            }
            rest = &after_prefix[end_rel + 2..];
        } else {
            out.push_str("__MSG_");
            rest = after_prefix;
        }
    }
    out.push_str(rest);
    out
}

fn build_locale_candidates(default_locale: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut push_unique = |cand: &str| {
        let trimmed = cand.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains(':')
            || trimmed.contains('\0')
        {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    };

    if let Some(raw) = default_locale {
        let trimmed = raw.trim();
        push_unique(trimmed);
        if trimmed.contains('-') {
            push_unique(&trimmed.replace('-', "_"));
        } else if trimmed.contains('_') {
            push_unique(&trimmed.replace('_', "-"));
        }
        if let Some((base, _)) = trimmed.split_once(['-', '_']) {
            push_unique(base);
        }
    }

    push_unique("en");
    push_unique("en_US");
    out
}

fn load_locale_messages(
    ext_root: &Path,
    locale: &str,
    max_manifest_bytes: u64,
) -> Option<HashMap<String, String>> {
    let locales_dir = ext_root.join("_locales");
    let locales_meta = fs::symlink_metadata(&locales_dir).ok()?;
    if locales_meta.file_type().is_symlink() || !locales_meta.file_type().is_dir() {
        return None;
    }

    // Case-insensitive lookup inside `_locales/` so `en_US` matches `en_us` on Linux.
    let mut matched_dir_name: Option<String> = None;
    for entry in fs::read_dir(&locales_dir).ok()?.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.eq_ignore_ascii_case(locale) {
            let meta = fs::symlink_metadata(entry.path()).ok()?;
            if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                matched_dir_name = Some(name_str.to_string());
                break;
            }
        }
    }

    let dir_name = matched_dir_name?;
    let rel_messages = format!("_locales/{dir_name}/messages.json");
    if !verify_regular_rel_file_under(ext_root, &rel_messages) {
        return None;
    }

    let raw = read_bounded_regular_file(
        &ext_root.join(&rel_messages),
        max_manifest_bytes,
        AppError::new(ErrorCode::InvalidAddonManifest).with_param("reason", "manifest_too_large"),
        "read_locale_messages",
    )
    .ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    let trimmed_bom = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let parsed: Value = serde_json::from_str(trimmed_bom).ok()?;
    let obj = parsed.as_object()?;

    let mut map = HashMap::with_capacity(obj.len());
    for (k, v) in obj {
        if let Some(msg) = v.get("message").and_then(Value::as_str) {
            map.insert(k.to_ascii_lowercase(), msg.to_string());
        }
    }
    Some(map)
}

fn select_best_icon_subpath(
    ext_root: &Path,
    manifest: &serde_json::Map<String, Value>,
    manifest_version: u64,
) -> Option<String> {
    if let Some(icons_val) = manifest.get("icons") {
        if let Some(best) = pick_best_icon_from_value(ext_root, icons_val) {
            return Some(best);
        }
    }

    let fallback_key = if manifest_version == 3 {
        "action"
    } else {
        "browser_action"
    };
    if let Some(default_icon) = manifest
        .get(fallback_key)
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("default_icon"))
    {
        if let Some(best) = pick_best_icon_from_value(ext_root, default_icon) {
            return Some(best);
        }
    }

    None
}

fn pick_best_icon_from_value(ext_root: &Path, val: &Value) -> Option<String> {
    let mut candidates: Vec<(u32, u8, String)> = Vec::new();

    match val {
        Value::Object(map) => {
            for (size_str, path_val) in map {
                let Ok(size) = size_str.trim().parse::<u32>() else {
                    continue;
                };
                if size == 0 {
                    continue;
                }
                let Some(raw_path) = path_val.as_str() else {
                    continue;
                };
                if let Some((rank, norm_rel)) = validate_icon_candidate(ext_root, raw_path) {
                    candidates.push((size, rank, norm_rel));
                }
            }
        }
        Value::String(raw_path) => {
            if let Some((rank, norm_rel)) = validate_icon_candidate(ext_root, raw_path) {
                candidates.push((1, rank, norm_rel));
            }
        }
        _ => {}
    }

    candidates
        .into_iter()
        .max_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| b.2.cmp(&a.2))
        })
        .map(|(_, _, rel)| rel)
}

fn validate_icon_candidate(ext_root: &Path, raw_path: &str) -> Option<(u8, String)> {
    let trimmed = raw_path.trim();
    // WebExtensions commonly write `"/icons/128.png"` or `"./icons/128.png"`.
    let stripped = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix('/'))
        .unwrap_or(trimmed);

    let (rel_path, is_dir) = validate_zip_entry_path(stripped).ok()?;
    if is_dir || rel_path.as_os_str().is_empty() {
        return None;
    }

    let mut posix_segments = Vec::new();
    for comp in rel_path.components() {
        let std::path::Component::Normal(seg) = comp else {
            return None;
        };
        posix_segments.push(seg.to_str()?);
    }
    let norm_rel = posix_segments.join("/");

    let lower = norm_rel.to_ascii_lowercase();
    let format_rank = if lower.ends_with(".svg") {
        3
    } else if lower.ends_with(".png") {
        2
    } else if lower.ends_with(".webp") {
        1
    } else {
        return None;
    };

    if !verify_regular_rel_file_under(ext_root, &norm_rel) {
        return None;
    }

    Some((format_rank, norm_rel))
}

fn compute_bounded_file_sha256(path: &Path, max_bytes: u64) -> AppResult<String> {
    let mut file =
        File::open(path).map_err(|_| io_error("open_xpi", path.display().to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| io_error("read_xpi", path.display().to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(AppError::new(ErrorCode::InvalidAddonManifest)
                .with_param("reason", "archive_too_large"));
        }
        hasher.update(&buf[..n]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    use crate::db::Database;
    use crate::repo::SqliteStorageRepo;
    use cfm_domain::models::{
        NetworkPolicy, PinnedHardware, Profile, ProfileFingerprint, TargetOs,
    };

    struct TestEnv {
        _tmp: TempDir,
        paths: DataRootPaths,
        repo: Arc<SqliteStorageRepo>,
        store: ExtensionStore,
    }

    fn setup_env() -> TestEnv {
        let tmp = TempDir::new().expect("tempdir");
        let paths = DataRootPaths::new(tmp.path().join("data"));
        paths.ensure_layout().expect("ensure layout");
        let db = Arc::new(Database::open(&paths.db_path()).expect("open db"));
        let repo = Arc::new(SqliteStorageRepo::new(db, paths.clone()));
        let store = ExtensionStore::new(paths.clone(), repo.clone());
        TestEnv {
            _tmp: tmp,
            paths,
            repo,
            store,
        }
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8], Option<u32>)]) {
        let file = File::create(path).expect("create zip");
        let mut writer = zip::ZipWriter::new(file);
        for (name, data, mode) in entries {
            let mut opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            if let Some(m) = mode {
                opts = opts.unix_permissions(*m);
            }
            writer.start_file(*name, opts).expect("start_file");
            writer.write_all(data).expect("write_all");
        }
        writer.finish().expect("finish zip");
    }

    fn create_active_profile(repo: &SqliteStorageRepo, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now().timestamp_millis();
        let profile = Profile {
            id,
            name: name.to_string(),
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
            engine_kind: EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled: true,
            launch_count: 0,
            last_used_at: None,
            revision: 1,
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
                display_label: "Win 11".to_string(),
                gpu_summary: "RTX 4060".to_string(),
                memory_gb: 16,
                properties: serde_json::Map::new(),
            },
            network_policy: NetworkPolicy::default(),
            custom_overrides: serde_json::json!({}),
            pinned_at: now,
            revision: 1,
            updated_at: now,
        };
        repo.upsert_profile(&profile, &fp).expect("upsert profile");
        id
    }

    #[test]
    fn import_mv3_xpi_selects_largest_valid_icon_and_relative_paths() {
        let env = setup_env();
        let xpi = env._tmp.path().join("mv3.xpi");
        let manifest = serde_json::json!({
            "manifest_version": 3,
            "name": "Privacy Helper",
            "version": "1.2.3",
            "browser_specific_settings": {
                "gecko": { "id": "privacy-helper@example.org" }
            },
            "icons": {
                "16": "icons/16.png",
                "48": "/icons/48.webp",
                "128": "./icons/128.png",
                "256": "icons/missing.png",
                "512": "icons/evil.js"
            }
        });
        write_zip(
            &xpi,
            &[
                ("manifest.json", manifest.to_string().as_bytes(), None),
                ("icons/16.png", b"png16", None),
                ("icons/48.webp", b"webp48", None),
                ("icons/128.png", b"png128", None),
                ("icons/evil.js", b"alert(1)", None),
            ],
        );

        let rec = env.store.import_extension_xpi(&xpi).expect("import mv3");
        assert_eq!(rec.addon_id, "privacy-helper@example.org");
        assert_eq!(rec.name, "Privacy Helper");
        assert_eq!(rec.version, "1.2.3");
        assert_eq!(rec.dir_rel_path, format!("extensions/{}", rec.id));
        assert_eq!(
            rec.icon_rel_path.as_deref(),
            Some(format!("extensions/{}/icons/128.png", rec.id).as_str())
        );
        assert!(!rec.enabled_by_default);

        let abs_dir = env.store.resolve_extension_dir(&rec).expect("resolve dir");
        assert!(abs_dir.join("manifest.json").is_file());
    }

    #[test]
    fn mv2_uses_applications_gecko_id_while_mv3_ignores_it_and_generates_deterministic_temp_id() {
        let env = setup_env();

        let mv2_xpi = env._tmp.path().join("mv2.xpi");
        let mv2_manifest = serde_json::json!({
            "manifest_version": 2,
            "name": "Legacy MV2",
            "version": "2.0.0",
            "applications": {
                "gecko": { "id": "{12345678-1234-1234-1234-1234567890ab}" }
            }
        });
        write_zip(
            &mv2_xpi,
            &[("manifest.json", mv2_manifest.to_string().as_bytes(), None)],
        );
        let mv2 = env
            .store
            .import_extension_xpi(&mv2_xpi)
            .expect("import mv2");
        assert_eq!(mv2.addon_id, "{12345678-1234-1234-1234-1234567890ab}");

        let mv3_xpi = env._tmp.path().join("mv3_no_bss.xpi");
        let mv3_manifest = serde_json::json!({
            "manifest_version": 3,
            "name": "Unsigned MV3",
            "version": "3.0.0",
            "applications": {
                "gecko": { "id": "ignored-in-mv3@example.org" }
            }
        });
        write_zip(
            &mv3_xpi,
            &[("manifest.json", mv3_manifest.to_string().as_bytes(), None)],
        );
        let first = env.store.import_extension_xpi(&mv3_xpi).expect("import 1");
        let second = env.store.import_extension_xpi(&mv3_xpi).expect("import 2");
        assert!(first.addon_id.starts_with("temp-"));
        assert!(first.addon_id.ends_with("@onigiri.browser"));
        assert_eq!(first.addon_id, second.addon_id);
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn invalid_gecko_id_and_bad_manifest_versions_are_rejected() {
        let env = setup_env();

        let bad_id = env._tmp.path().join("bad_id.xpi");
        let m1 = serde_json::json!({
            "manifest_version": 3,
            "name": "Bad ID",
            "version": "1.0",
            "browser_specific_settings": { "gecko": { "id": "not-an-email-or-guid" } }
        });
        write_zip(
            &bad_id,
            &[("manifest.json", m1.to_string().as_bytes(), None)],
        );
        let err = env.store.import_extension_xpi(&bad_id).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("invalid_gecko_id")
        );

        let bad_mv = env._tmp.path().join("bad_mv.xpi");
        let m2 = serde_json::json!({
            "manifest_version": 1,
            "name": "Too Old",
            "version": "1.0"
        });
        write_zip(
            &bad_mv,
            &[("manifest.json", m2.to_string().as_bytes(), None)],
        );
        let err2 = env.store.import_extension_xpi(&bad_mv).unwrap_err();
        assert_eq!(err2.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err2.params.get("reason").map(String::as_str),
            Some("unsupported_manifest_version")
        );

        let no_manifest = env._tmp.path().join("no_manifest.xpi");
        write_zip(&no_manifest, &[("background.js", b"console.log(1)", None)]);
        let err3 = env.store.import_extension_xpi(&no_manifest).unwrap_err();
        assert_eq!(err3.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err3.params.get("reason").map(String::as_str),
            Some("missing_manifest")
        );
    }

    #[test]
    fn msg_i18n_case_insensitive_locale_and_bom_are_resolved() {
        let env = setup_env();
        let xpi = env._tmp.path().join("i18n.xpi");
        let manifest_with_bom = format!(
            "\u{FEFF}{}",
            serde_json::json!({
                "manifest_version": 3,
                "name": "__MSG_extName__ (__MSG_fallbackKey__)",
                "version": "1.0.0",
                "default_locale": "en-us",
                "action": { "default_icon": "logo.svg" }
            })
        );
        let en_us_msgs = format!(
            "\u{FEFF}{}",
            serde_json::json!({
                "EXTNAME": { "message": "Localized Shield" }
            })
        );
        let en_msgs = serde_json::json!({
            "fallbackkey": { "message": "Global" }
        })
        .to_string();

        write_zip(
            &xpi,
            &[
                ("manifest.json", manifest_with_bom.as_bytes(), None),
                ("_locales/en_US/messages.json", en_us_msgs.as_bytes(), None),
                ("_locales/en/messages.json", en_msgs.as_bytes(), None),
                ("logo.svg", b"<svg/>", None),
            ],
        );

        let rec = env.store.import_extension_xpi(&xpi).expect("import i18n");
        assert_eq!(rec.name, "Localized Shield (Global)");
        assert_eq!(
            rec.icon_rel_path.as_deref(),
            Some(format!("extensions/{}/logo.svg", rec.id).as_str())
        );
    }

    fn patch_zip_entry_unix_mode(zip_bytes: &mut [u8], target_name: &str, posix_mode: u32) {
        let mut i = 0;
        let mut patched = false;
        while i + 46 <= zip_bytes.len() {
            if &zip_bytes[i..i + 4] == b"PK\x01\x02" {
                let name_len = u16::from_le_bytes([zip_bytes[i + 28], zip_bytes[i + 29]]) as usize;
                let name_start = i + 46;
                if name_start + name_len <= zip_bytes.len()
                    && &zip_bytes[name_start..name_start + name_len] == target_name.as_bytes()
                {
                    // Set version_made_by upper byte = 3 (Unix) and external_file_attributes high 16 bits = posix_mode
                    zip_bytes[i + 5] = 3;
                    let ext_attr = (posix_mode << 16).to_le_bytes();
                    zip_bytes[i + 38..i + 42].copy_from_slice(&ext_attr);
                    patched = true;
                }
            }
            i += 1;
        }
        assert!(
            patched,
            "failed to patch central directory mode for {target_name}"
        );
    }

    #[test]
    fn zip_slip_special_files_and_zip_bomb_are_blocked_cleanly() {
        let env = setup_env();

        // 1. Path traversal entries
        for (label, entry_name) in [
            ("dotdot", "../evil.js"),
            ("abs", "/etc/passwd"),
            ("win_drive", "C:\\evil.js"),
        ] {
            let xpi = env._tmp.path().join(format!("{label}.xpi"));
            write_zip(&xpi, &[(entry_name, b"evil", None)]);
            let err = env.store.import_extension_xpi(&xpi).unwrap_err();
            assert_eq!(err.code, ErrorCode::ZipSlipDetected, "case={label}");
        }

        // 2. Genuine ZIP symlink entry via ZipWriter::add_symlink
        let sym_xpi = env._tmp.path().join("symlink.xpi");
        {
            let file = File::create(&sym_xpi).expect("create sym xpi");
            let mut w = zip::ZipWriter::new(file);
            w.add_symlink("link.js", "/etc/passwd", SimpleFileOptions::default())
                .expect("add_symlink");
            w.finish().expect("finish sym");
        }
        let err_sym = env.store.import_extension_xpi(&sym_xpi).unwrap_err();
        assert_eq!(err_sym.code, ErrorCode::ZipSlipDetected, "case=symlink");

        // 3. Genuine crafted POSIX FIFO entry (S_IFIFO = 0o010000)
        let fifo_xpi = env._tmp.path().join("fifo.xpi");
        write_zip(&fifo_xpi, &[("pipe.js", b"", Some(0o644))]);
        let mut fifo_bytes = fs::read(&fifo_xpi).expect("read fifo xpi");
        patch_zip_entry_unix_mode(&mut fifo_bytes, "pipe.js", 0o010644);
        fs::write(&fifo_xpi, fifo_bytes).expect("write patched fifo xpi");
        let err_fifo = env.store.import_extension_xpi(&fifo_xpi).unwrap_err();
        assert_eq!(err_fifo.code, ErrorCode::ZipSlipDetected, "case=fifo");

        // Verify zero leftover staging directories or DB rows
        assert!(env.store.list_extensions().expect("list").is_empty());
        let leftover: Vec<_> = fs::read_dir(env.paths.extensions_dir())
            .expect("read extensions dir")
            .flatten()
            .collect();
        assert!(leftover.is_empty(), "leftover entries: {leftover:?}");

        // Zip bomb test with small limit
        let small_store = ExtensionStore::with_limits(
            env.paths.clone(),
            env.repo.clone(),
            ExtensionImportLimits {
                max_file_bytes: 1024 * 1024,
                max_entries: 100,
                max_extracted_bytes: 1024,
                max_manifest_bytes: 1024,
            },
        );
        let bomb = env._tmp.path().join("bomb.xpi");
        let big_payload = vec![b'A'; 16 * 1024];
        write_zip(&bomb, &[("big.bin", &big_payload, None)]);
        let err = small_store.import_extension_xpi(&bomb).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("archive_too_large")
        );
        let leftover2: Vec<_> = fs::read_dir(env.paths.extensions_dir())
            .expect("read extensions dir")
            .flatten()
            .collect();
        assert!(leftover2.is_empty());
    }

    #[test]
    fn effective_resolution_dedups_by_id_and_addon_id_and_delete_cleans_up() {
        let env = setup_env();
        let profile_id = create_active_profile(&env.repo, "Main");

        let make_xpi = |filename: &str, addon_id: &str, name: &str, version: &str| {
            let p = env._tmp.path().join(filename);
            let m = serde_json::json!({
                "manifest_version": 3,
                "name": name,
                "version": version,
                "browser_specific_settings": { "gecko": { "id": addon_id } }
            });
            write_zip(&p, &[("manifest.json", m.to_string().as_bytes(), None)]);
            env.store.import_extension_xpi(&p).expect("import")
        };

        let global_ext = make_xpi("global.xpi", "shared@ext.test", "Shared V1", "1.0");
        let bound_override = make_xpi("override.xpi", "shared@ext.test", "Shared V2", "2.0");
        let extra_global = make_xpi("extra.xpi", "extra@ext.test", "Extra", "1.0");

        env.store
            .set_extension_default(global_ext.id, true)
            .expect("default global");
        env.store
            .set_extension_default(extra_global.id, true)
            .expect("default extra");
        env.store
            .set_profile_extensions(profile_id, &[bound_override.id])
            .expect("bind override");

        let effective = env
            .store
            .resolve_effective_extensions(profile_id, EngineKind::Camoufox)
            .expect("resolve effective");
        let ids: Vec<Uuid> = effective.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&bound_override.id));
        assert!(ids.contains(&extra_global.id));
        assert!(!ids.contains(&global_ext.id));

        let paths = env
            .store
            .resolve_effective_extension_paths(profile_id, EngineKind::Camoufox)
            .expect("resolve paths");
        assert_eq!(paths.len(), 2);

        // Chromium resolution MUST NOT leak Camoufox extensions!
        assert!(env
            .store
            .resolve_effective_extensions(profile_id, EngineKind::Chromium)
            .expect("resolve chromium")
            .is_empty());

        // Delete bound_override -> cascades profile_extensions & deletes directory
        let bound_dir = env.paths.extension_dir(bound_override.id);
        assert!(bound_dir.is_dir());
        env.store
            .delete_extension(bound_override.id)
            .expect("delete bound");
        assert!(!bound_dir.exists());
        assert!(env
            .store
            .list_profile_extensions(profile_id)
            .expect("list bound")
            .is_empty());

        // Trashed profile rejects set_profile_extensions
        env.repo
            .soft_delete_profile(profile_id, Utc::now().timestamp_millis())
            .expect("soft delete");
        let trash_err = env
            .store
            .set_profile_extensions(profile_id, &[extra_global.id])
            .unwrap_err();
        assert_eq!(trash_err.code, ErrorCode::ProfileInTrash);
    }

    #[cfg(unix)]
    #[test]
    fn delete_extension_refuses_symlink_escape() {
        use std::os::unix::fs::symlink;
        let env = setup_env();
        let victim = env._tmp.path().join("victim");
        fs::create_dir_all(&victim).expect("victim dir");
        fs::write(victim.join("keep.txt"), b"precious").expect("keep");

        let xpi = env._tmp.path().join("legit.xpi");
        let m = serde_json::json!({
            "manifest_version": 3,
            "name": "Legit",
            "version": "1.0",
            "browser_specific_settings": { "gecko": { "id": "legit@ext.test" } }
        });
        write_zip(&xpi, &[("manifest.json", m.to_string().as_bytes(), None)]);
        let rec = env.store.import_extension_xpi(&xpi).expect("import");

        let ext_dir = env.paths.extension_dir(rec.id);
        fs::remove_dir_all(&ext_dir).expect("remove real dir");
        symlink(&victim, &ext_dir).expect("plant symlink");

        let err = env.store.delete_extension(rec.id).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
        assert!(victim.join("keep.txt").is_file());
    }

    fn build_crx3_bytes(crx_id: Option<&[u8]>, zip_bytes: &[u8]) -> Vec<u8> {
        let signed_header_data = crx_id.map(|id| {
            let sd = SignedData {
                crx_id: Some(id.to_vec()),
            };
            sd.encode_to_vec()
        });
        let header = CrxFileHeader {
            sha256_with_rsa: vec![],
            sha256_with_ecdsa: vec![],
            signed_header_data,
        };
        let header_bytes = header.encode_to_vec();
        let mut out = Vec::with_capacity(12 + header_bytes.len() + zip_bytes.len());
        out.extend_from_slice(b"Cr24");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(zip_bytes);
        out
    }

    #[test]
    fn tree_sha256_is_deterministic_skips_os_metadata_and_verifies_integrity() {
        let env = setup_env();

        let dir_a = env._tmp.path().join("ext_a");
        let dir_b = env._tmp.path().join("ext_b");
        fs::create_dir_all(dir_a.join("sub")).unwrap();
        fs::create_dir_all(dir_b.join("sub")).unwrap();

        // Create files in opposite orders, plus .DS_Store and Thumbs.db in dir_a only
        fs::write(
            dir_a.join("manifest.json"),
            b"{\"manifest_version\":3,\"name\":\"Det\",\"version\":\"1.0\"}",
        )
        .unwrap();
        fs::write(dir_a.join("sub/b.js"), b"console.log('b');").unwrap();
        fs::write(dir_a.join("a.js"), b"console.log('a');").unwrap();
        fs::write(dir_a.join(".DS_Store"), b"mac-junk").unwrap();
        fs::write(dir_a.join("sub/Thumbs.db"), b"win-junk").unwrap();

        fs::write(dir_b.join("a.js"), b"console.log('a');").unwrap();
        fs::write(dir_b.join("sub/b.js"), b"console.log('b');").unwrap();
        fs::write(
            dir_b.join("manifest.json"),
            b"{\"manifest_version\":3,\"name\":\"Det\",\"version\":\"1.0\"}",
        )
        .unwrap();

        let hash_a = compute_extension_tree_sha256(&dir_a).unwrap();
        let hash_b = compute_extension_tree_sha256(&dir_b).unwrap();
        assert_eq!(hash_a, hash_b);
        assert_eq!(hash_a.len(), 64);

        // Import dir_a as Chromium unpacked extension & verify integrity lifecycle
        let rec = env.store.import_chromium_extension_dir(&dir_a).unwrap();
        assert_eq!(rec.engine_kind, EngineKind::Chromium);
        assert_eq!(rec.xpi_sha256, None);
        assert_eq!(rec.tree_sha256.as_deref(), Some(hash_a.as_str()));
        assert!(!rec.strict_integrity);
        assert_eq!(rec.addon_id.len(), 32);
        assert!(rec.addon_id.bytes().all(|b| matches!(b, b'a'..=b'p')));

        let ok_status = verify_extension_integrity(&env.paths, &rec).unwrap();
        assert_eq!(ok_status.state, ExtensionIntegrityState::Verified);

        // Tamper 1 byte -> Mismatch
        let installed_js = env.paths.extension_dir(rec.id).join("a.js");
        fs::write(&installed_js, b"console.log('X');").unwrap();
        let bad_status = env.store.verify_extension_integrity(&rec).unwrap();
        assert_eq!(bad_status.state, ExtensionIntegrityState::Mismatch);
        assert_ne!(
            bad_status.actual_tree_sha256,
            bad_status.expected_tree_sha256
        );

        // Enable strict_integrity & trust new hash -> Verified again
        let strict_rec = env
            .store
            .set_extension_strict_integrity(rec.id, true)
            .unwrap();
        assert!(strict_rec.strict_integrity);
        let trusted = env.store.trust_extension_hash(rec.id).unwrap();
        assert_eq!(
            env.store
                .verify_extension_integrity(&trusted)
                .unwrap()
                .state,
            ExtensionIntegrityState::Verified
        );

        // Missing dir -> Missing
        fs::remove_dir_all(env.paths.extension_dir(rec.id)).unwrap();
        assert_eq!(
            env.store
                .verify_extension_integrity(&trusted)
                .unwrap()
                .state,
            ExtensionIntegrityState::Missing
        );
    }

    #[test]
    fn xpi_persists_both_hashes_and_chromium_zip_crx3_importers_validate_headers() {
        let env = setup_env();
        let pid = create_active_profile(&env.repo, "DualExtProfile");

        // 1. Firefox XPI persists both xpi_sha256 and tree_sha256
        let xpi_path = env._tmp.path().join("fx.xpi");
        let fx_manifest = serde_json::json!({
            "manifest_version": 3,
            "name": "Fx Ext",
            "version": "1.2.3",
            "browser_specific_settings": { "gecko": { "id": "fx@example.org" } }
        });
        write_zip(
            &xpi_path,
            &[("manifest.json", fx_manifest.to_string().as_bytes(), None)],
        );
        let expected_xpi_sha = HEXLOWER.encode(&Sha256::digest(fs::read(&xpi_path).unwrap()));
        let fx_rec = env.store.import_extension_xpi(&xpi_path).unwrap();
        assert_eq!(fx_rec.engine_kind, EngineKind::Camoufox);
        assert_eq!(
            fx_rec.xpi_sha256.as_deref(),
            Some(expected_xpi_sha.as_str())
        );
        assert!(fx_rec.tree_sha256.is_some());

        // 2. Chromium .zip with manifest "key" derives exact SHA-256[..16] -> [a-p] ID
        let fake_der = b"fake-spki-der-public-key-bytes-for-test";
        let key_b64 = BASE64.encode(fake_der);
        let key_digest = Sha256::digest(fake_der);
        let mut expected_key_bytes = [0u8; 16];
        expected_key_bytes.copy_from_slice(&key_digest[..16]);
        let expected_key_id = encode_chromium_id_16(&expected_key_bytes);

        let cr_zip_path = env._tmp.path().join("cr_keyed.zip");
        let cr_manifest = serde_json::json!({
            "manifest_version": 3,
            "name": "Chrome Keyed",
            "version": "2.0.0",
            "key": key_b64
        });
        write_zip(
            &cr_zip_path,
            &[("manifest.json", cr_manifest.to_string().as_bytes(), None)],
        );
        let zip_rec = env
            .store
            .import_chromium_extension_zip(&cr_zip_path)
            .unwrap();
        assert_eq!(zip_rec.engine_kind, EngineKind::Chromium);
        assert_eq!(zip_rec.addon_id, expected_key_id);
        assert!(zip_rec.xpi_sha256.is_some());
        assert!(zip_rec.tree_sha256.is_some());

        // 3. Valid CRX3 derives exact 32-char [a-p] ID from crx_id (16B) beating manifest "key"
        let crx_id_raw: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let zip_raw = fs::read(&cr_zip_path).unwrap();
        let crx_path = env._tmp.path().join("valid.crx");
        fs::write(&crx_path, build_crx3_bytes(Some(&crx_id_raw), &zip_raw)).unwrap();
        let crx_rec = env.store.import_chromium_extension_crx(&crx_path).unwrap();
        assert_eq!(crx_rec.engine_kind, EngineKind::Chromium);
        assert_eq!(crx_rec.addon_id, "abcdefghijklmnopponmlkjihgfedcba");
        assert_eq!(crx_rec.addon_id, encode_chromium_id_16(&crx_id_raw));
        assert_eq!(
            crx_rec.xpi_sha256.as_deref(),
            Some(
                HEXLOWER
                    .encode(&Sha256::digest(fs::read(&crx_path).unwrap()))
                    .as_str()
            )
        );

        // 4. resolve_effective_extensions strictly separates Camoufox and Chromium
        env.store.set_extension_default(fx_rec.id, true).unwrap();
        env.store.set_extension_default(crx_rec.id, true).unwrap();
        env.store
            .set_profile_extensions(pid, &[fx_rec.id, zip_rec.id])
            .unwrap();
        let cfx_eff = env
            .store
            .resolve_effective_extensions(pid, EngineKind::Camoufox)
            .unwrap();
        assert_eq!(cfx_eff.len(), 1);
        assert_eq!(cfx_eff[0].id, fx_rec.id);
        let chr_eff = env
            .store
            .resolve_effective_extensions(pid, EngineKind::Chromium)
            .unwrap();
        assert_eq!(chr_eff.len(), 2);
        assert!(chr_eff
            .iter()
            .all(|e| e.engine_kind == EngineKind::Chromium));

        // 5. Malformed CRX3 headers rejected cleanly
        let bad_cases: [(&str, Vec<u8>, &str); 6] = [
            ("short.crx", b"Cr24\x03".to_vec(), "truncated_crx_header"),
            (
                "magic.crx",
                b"NOPE\x03\x00\x00\x00\x00\x00\x00\x00".to_vec(),
                "invalid_crx_magic",
            ),
            (
                "v2.crx",
                b"Cr24\x02\x00\x00\x00\x00\x00\x00\x00".to_vec(),
                "unsupported_crx_version",
            ),
            (
                "huge_hdr.crx",
                {
                    let mut v = b"Cr24".to_vec();
                    v.extend_from_slice(&3u32.to_le_bytes());
                    v.extend_from_slice(&((MAX_CRX3_HEADER_BYTES as u32) + 1).to_le_bytes());
                    v
                },
                "crx_header_too_large",
            ),
            (
                "trunc_hdr.crx",
                {
                    let mut v = b"Cr24".to_vec();
                    v.extend_from_slice(&3u32.to_le_bytes());
                    v.extend_from_slice(&100u32.to_le_bytes());
                    v.extend_from_slice(&[0u8; 10]);
                    v
                },
                "truncated_crx_header",
            ),
            (
                "bad_id_len.crx",
                build_crx3_bytes(Some(&[1, 2, 3]), &zip_raw),
                "invalid_crx_id_length",
            ),
        ];
        for (fname, bytes, expected_reason) in bad_cases {
            let p = env._tmp.path().join(fname);
            fs::write(&p, bytes).unwrap();
            let err = env.store.import_chromium_extension_crx(&p).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidAddonManifest, "case={fname}");
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some(expected_reason),
                "case={fname}"
            );
        }

        // Invalid protobuf wire bytes inside CRX3 header
        let mut bad_proto = b"Cr24".to_vec();
        bad_proto.extend_from_slice(&3u32.to_le_bytes());
        bad_proto.extend_from_slice(&4u32.to_le_bytes());
        bad_proto.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        bad_proto.extend_from_slice(&zip_raw);
        let bad_proto_path = env._tmp.path().join("bad_proto.crx");
        fs::write(&bad_proto_path, bad_proto).unwrap();
        let err = env
            .store
            .import_chromium_extension_crx(&bad_proto_path)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("invalid_crx_header")
        );
    }

    #[test]
    fn tree_sha256_hashes_ds_store_directories_and_rejects_ds_store_symlinks() {
        let env = setup_env();
        let src = env._tmp.path().join("ds_ext");
        fs::create_dir_all(&src).expect("create src");
        fs::write(
            src.join("manifest.json"),
            br#"{"manifest_version":3,"name":"DsTest","version":"1.0.0"}"#,
        )
        .expect("manifest");
        fs::write(src.join("bg.js"), b"console.log(1);").expect("bg");
        // Legitimate regular file .DS_Store is ignored
        fs::write(src.join(".DS_Store"), b"mac-finder-meta").expect("ds file");

        let rec = env
            .store
            .import_chromium_extension_dir(&src)
            .expect("import clean dir");
        let ext_dir = env.store.resolve_extension_dir(&rec).expect("resolve");
        assert_eq!(
            verify_extension_integrity(&env.paths, &rec)
                .expect("verify")
                .state,
            ExtensionIntegrityState::Verified
        );

        // Attack 1: Hide payload inside a DIRECTORY named .DS_Store -> MUST trigger Mismatch!
        let ds_dir = ext_dir.join(".DS_Store");
        fs::create_dir_all(&ds_dir).expect("mkdir .DS_Store");
        fs::write(ds_dir.join("evil.js"), b"alert(1);").expect("evil.js");
        let status = verify_extension_integrity(&env.paths, &rec).expect("verify after tamper");
        assert_eq!(status.state, ExtensionIntegrityState::Mismatch);
        fs::remove_dir_all(&ds_dir).expect("cleanup");

        // Attack 2: Symlink named .DS_Store -> MUST be rejected (Error / ZipSlipDetected)
        #[cfg(unix)]
        {
            let outside = env._tmp.path().join("outside.txt");
            fs::write(&outside, b"secret").expect("outside");
            std::os::unix::fs::symlink(&outside, ext_dir.join(".DS_Store")).expect("symlink");
            let err = compute_extension_tree_sha256(&ext_dir).unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);

            let src_sym = env._tmp.path().join("ds_sym_src");
            fs::create_dir_all(&src_sym).expect("mkdir");
            fs::write(
                src_sym.join("manifest.json"),
                br#"{"manifest_version":3,"name":"SymTest","version":"1.0.0"}"#,
            )
            .expect("manifest");
            std::os::unix::fs::symlink(&outside, src_sym.join(".DS_Store")).expect("src symlink");
            let imp_err = env
                .store
                .import_chromium_extension_dir(&src_sym)
                .unwrap_err();
            assert_eq!(imp_err.code, ErrorCode::ZipSlipDetected);
        }
    }
}
