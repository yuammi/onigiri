//! Local-first storage layer for Onigiri: dual-mode `DataRootResolver`,
//! SQLite WAL database & versioned migrations, `SqliteStorageRepo` (`StorageRepo`),
//! rolling online backups, 30-day soft-delete Trash management, Firefox `.xpi`
//! extension store (`F033`), and `.onp` full-profile archive I/O (`F035`).

pub mod archive_io;
pub mod backup;
pub mod db;
pub mod disk;
pub mod exit_cleanup;
pub mod extensions;
pub mod paths;
pub mod recovery;
pub mod repo;
pub mod snapshot;
pub mod trash;
mod zip_safe;

pub use archive_io::{
    CfmpArchiveIo, CfmpArchiveLimits, CfmpExportOptions, CfmpExportSummary, CfmpExtensionRef,
    CfmpImportResult, ExportOptions, CFMP_MANIFEST_SCHEMA_VERSION, COOKIE_SNAPSHOT_FILENAME,
    EXCLUDED_LOCK_FILENAMES, MAX_CFMP_ARCHIVE_BYTES, MAX_CFMP_ENTRIES, MAX_CFMP_EXTRACTED_BYTES,
    MAX_CFMP_MANIFEST_BYTES,
};
pub use backup::{BackupManager, DEFAULT_MAX_BACKUPS};
pub use cfm_domain::models::{
    AccountSecretsEnc, BackupInfo, CleanCacheResult, ExtensionIntegrityState,
    ExtensionIntegrityStatus, GroupWithCount, ProfileDiskUsage, ProfileFilter, ProxyUsage,
    SecretBlobUpdate, StorageUsageReport, TagWithCount, TrashProfileEntry,
};
pub use db::Database;
pub use disk::{
    clean_profile_cache, inspect_profile_disk_usage, inspect_storage_usage,
    is_forbidden_state_path, is_safe_cache_dir_root, is_safe_cache_rel_path,
    CAMOUFOX_SAFE_CACHE_TOP_LEVEL, CHROMIUM_SAFE_CACHE_PROFILE_SUBDIRS,
    CHROMIUM_SAFE_CACHE_SERVICE_WORKER_SUBDIRS, CHROMIUM_SAFE_CACHE_TOP_LEVEL,
};
pub use extensions::{
    compute_extension_tree_sha256, verify_extension_integrity, ExtensionImportLimits,
    ExtensionStore, MAX_CRX3_HEADER_BYTES, MAX_MANIFEST_JSON_BYTES, MAX_XPI_ENTRIES,
    MAX_XPI_EXTRACTED_BYTES, MAX_XPI_FILE_BYTES,
};
pub use paths::{DataRootPaths, DataRootResolver, HostPlatform, ResolveEnv, ResolvedDataRoot};
pub use repo::{
    ProfileAccountSummary, ProfileFingerprintSummary, ProfileListHydration, SqliteStorageRepo,
};
pub use trash::{TrashManager, DEFAULT_TRASH_RETENTION_DAYS, MS_PER_DAY};
