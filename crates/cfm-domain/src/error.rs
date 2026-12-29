use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use specta::Type;

/// Complete structured error code enumeration shared across Rust crates and TypeScript IPC.
///
/// Backend layers MUST return structured `AppError { code, params }` rather than
/// hardcoded English/Chinese prose so the frontend renders localized actionable messages.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Type,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InternalError,
    ValidationFailed,
    DuplicateName,
    IoError,
    NetworkError,
    DataRootUnwritable,
    DatabaseError,
    DatabaseMigrationFailed,
    BackupFailed,
    VaultLocked,
    InvalidMasterPassword,
    WeakMasterPassword,
    KeystoreUnavailable,
    VaultCorrupted,
    DecryptionFailed,
    InvalidTotpSecret,
    ProfileNotFound,
    ProfileAlreadyRunning,
    ProfileNotRunning,
    ProfileInTrash,
    ProfileMustBeIdleForCookies,
    GroupNotFound,
    TagNotFound,
    AccountNotFound,
    ProxyNotFound,
    InvalidProxyFormat,
    ProxyUnreachable,
    ProxyAuthFailed,
    ProxyRequiredInStrictMode,
    ProxyBridgeBindFailed,
    GeoIpLookupFailed,
    TimezoneMismatch,
    LocaleRegionMismatch,
    PresetNotFound,
    InvalidFingerprintOverride,
    ConfigSerializationFailed,
    KernelNotInstalled,
    KernelNotFound,
    KernelBinaryMissing,
    KernelInUse,
    KernelReleaseFetchFailed,
    KernelChecksumMismatch,
    InvalidKernelArchive,
    DownloadCancelled,
    ProcessSpawnFailed,
    ProcessCrashed,
    InvalidCookieFormat,
    CookieDatabaseError,
    ExtensionNotFound,
    InvalidAddonManifest,
    ZipSlipDetected,
    ArchiveInvalidFormat,
    ArchivePasswordRequired,
    ArchiveDecryptionFailed,
    CapabilityNotAvailable,
}

impl ErrorCode {
    /// Exhaustive list of all 55 structured error codes.
    pub const ALL: [ErrorCode; 55] = [
        Self::InternalError,
        Self::ValidationFailed,
        Self::DuplicateName,
        Self::IoError,
        Self::NetworkError,
        Self::DataRootUnwritable,
        Self::DatabaseError,
        Self::DatabaseMigrationFailed,
        Self::BackupFailed,
        Self::VaultLocked,
        Self::InvalidMasterPassword,
        Self::WeakMasterPassword,
        Self::KeystoreUnavailable,
        Self::VaultCorrupted,
        Self::DecryptionFailed,
        Self::InvalidTotpSecret,
        Self::ProfileNotFound,
        Self::ProfileAlreadyRunning,
        Self::ProfileNotRunning,
        Self::ProfileInTrash,
        Self::ProfileMustBeIdleForCookies,
        Self::GroupNotFound,
        Self::TagNotFound,
        Self::AccountNotFound,
        Self::ProxyNotFound,
        Self::InvalidProxyFormat,
        Self::ProxyUnreachable,
        Self::ProxyAuthFailed,
        Self::ProxyRequiredInStrictMode,
        Self::ProxyBridgeBindFailed,
        Self::GeoIpLookupFailed,
        Self::TimezoneMismatch,
        Self::LocaleRegionMismatch,
        Self::PresetNotFound,
        Self::InvalidFingerprintOverride,
        Self::ConfigSerializationFailed,
        Self::KernelNotInstalled,
        Self::KernelNotFound,
        Self::KernelBinaryMissing,
        Self::KernelInUse,
        Self::KernelReleaseFetchFailed,
        Self::KernelChecksumMismatch,
        Self::InvalidKernelArchive,
        Self::DownloadCancelled,
        Self::ProcessSpawnFailed,
        Self::ProcessCrashed,
        Self::InvalidCookieFormat,
        Self::CookieDatabaseError,
        Self::ExtensionNotFound,
        Self::InvalidAddonManifest,
        Self::ZipSlipDetected,
        Self::ArchiveInvalidFormat,
        Self::ArchivePasswordRequired,
        Self::ArchiveDecryptionFailed,
        Self::CapabilityNotAvailable,
    ];

    pub fn all() -> &'static [ErrorCode] {
        &Self::ALL
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InternalError => "INTERNAL_ERROR",
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::DuplicateName => "DUPLICATE_NAME",
            Self::IoError => "IO_ERROR",
            Self::NetworkError => "NETWORK_ERROR",
            Self::DataRootUnwritable => "DATA_ROOT_UNWRITABLE",
            Self::DatabaseError => "DATABASE_ERROR",
            Self::DatabaseMigrationFailed => "DATABASE_MIGRATION_FAILED",
            Self::BackupFailed => "BACKUP_FAILED",
            Self::VaultLocked => "VAULT_LOCKED",
            Self::InvalidMasterPassword => "INVALID_MASTER_PASSWORD",
            Self::WeakMasterPassword => "WEAK_MASTER_PASSWORD",
            Self::KeystoreUnavailable => "KEYSTORE_UNAVAILABLE",
            Self::VaultCorrupted => "VAULT_CORRUPTED",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::InvalidTotpSecret => "INVALID_TOTP_SECRET",
            Self::ProfileNotFound => "PROFILE_NOT_FOUND",
            Self::ProfileAlreadyRunning => "PROFILE_ALREADY_RUNNING",
            Self::ProfileNotRunning => "PROFILE_NOT_RUNNING",
            Self::ProfileInTrash => "PROFILE_IN_TRASH",
            Self::ProfileMustBeIdleForCookies => "PROFILE_MUST_BE_IDLE_FOR_COOKIES",
            Self::GroupNotFound => "GROUP_NOT_FOUND",
            Self::TagNotFound => "TAG_NOT_FOUND",
            Self::AccountNotFound => "ACCOUNT_NOT_FOUND",
            Self::ProxyNotFound => "PROXY_NOT_FOUND",
            Self::InvalidProxyFormat => "INVALID_PROXY_FORMAT",
            Self::ProxyUnreachable => "PROXY_UNREACHABLE",
            Self::ProxyAuthFailed => "PROXY_AUTH_FAILED",
            Self::ProxyRequiredInStrictMode => "PROXY_REQUIRED_IN_STRICT_MODE",
            Self::ProxyBridgeBindFailed => "PROXY_BRIDGE_BIND_FAILED",
            Self::GeoIpLookupFailed => "GEO_IP_LOOKUP_FAILED",
            Self::TimezoneMismatch => "TIMEZONE_MISMATCH",
            Self::LocaleRegionMismatch => "LOCALE_REGION_MISMATCH",
            Self::PresetNotFound => "PRESET_NOT_FOUND",
            Self::InvalidFingerprintOverride => "INVALID_FINGERPRINT_OVERRIDE",
            Self::ConfigSerializationFailed => "CONFIG_SERIALIZATION_FAILED",
            Self::KernelNotInstalled => "KERNEL_NOT_INSTALLED",
            Self::KernelNotFound => "KERNEL_NOT_FOUND",
            Self::KernelBinaryMissing => "KERNEL_BINARY_MISSING",
            Self::KernelInUse => "KERNEL_IN_USE",
            Self::KernelReleaseFetchFailed => "KERNEL_RELEASE_FETCH_FAILED",
            Self::KernelChecksumMismatch => "KERNEL_CHECKSUM_MISMATCH",
            Self::InvalidKernelArchive => "INVALID_KERNEL_ARCHIVE",
            Self::DownloadCancelled => "DOWNLOAD_CANCELLED",
            Self::ProcessSpawnFailed => "PROCESS_SPAWN_FAILED",
            Self::ProcessCrashed => "PROCESS_CRASHED",
            Self::InvalidCookieFormat => "INVALID_COOKIE_FORMAT",
            Self::CookieDatabaseError => "COOKIE_DATABASE_ERROR",
            Self::ExtensionNotFound => "EXTENSION_NOT_FOUND",
            Self::InvalidAddonManifest => "INVALID_ADDON_MANIFEST",
            Self::ZipSlipDetected => "ZIP_SLIP_DETECTED",
            Self::ArchiveInvalidFormat => "ARCHIVE_INVALID_FORMAT",
            Self::ArchivePasswordRequired => "ARCHIVE_PASSWORD_REQUIRED",
            Self::ArchiveDecryptionFailed => "ARCHIVE_DECRYPTION_FAILED",
            Self::CapabilityNotAvailable => "CAPABILITY_NOT_AVAILABLE",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AppError {
    pub code: ErrorCode,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            params: BTreeMap::new(),
        }
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(key.into(), value.into());
        self
    }

    pub fn with_params<I, K, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (k, v) in params {
            self.params.insert(k.into(), v.into());
        }
        self
    }
}

impl From<ErrorCode> for AppError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

/// Prints strictly machine-readable `CODE` or `CODE(key1,key2)` (sorted keys only,
/// never parameter values and never natural-language prose) to prevent both
/// backend UX-text coupling and accidental logging of sensitive param values.
impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())?;
        if !self.params.is_empty() {
            f.write_str("(")?;
            for (idx, key) in self.params.keys().enumerate() {
                if idx > 0 {
                    f.write_str(",")?;
                }
                f.write_str(key)?;
            }
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn error_code_count_and_uniqueness() {
        let all = ErrorCode::all();
        assert_eq!(all.len(), 55);

        let unique: BTreeSet<&'static str> = all.iter().map(ErrorCode::as_str).collect();
        assert_eq!(unique.len(), 55);
    }

    #[test]
    fn error_code_serde_matches_as_str_and_round_trips() {
        for &code in ErrorCode::all() {
            let val = serde_json::to_value(code).expect("serialize ErrorCode");
            assert_eq!(val, serde_json::Value::String(code.as_str().to_string()));
            let decoded: ErrorCode = serde_json::from_value(val).expect("deserialize ErrorCode");
            assert_eq!(decoded, code);
        }
    }

    #[test]
    fn app_error_display_is_machine_readable_and_omits_values() {
        let empty = AppError::new(ErrorCode::VaultLocked);
        assert_eq!(empty.to_string(), "VAULT_LOCKED");

        let with_params = AppError::new(ErrorCode::TimezoneMismatch)
            .with_param("proxy_tz", "America/New_York")
            .with_param("profile_tz", "Europe/Berlin");
        let rendered = with_params.to_string();
        assert_eq!(rendered, "TIMEZONE_MISMATCH(profile_tz,proxy_tz)");
        assert!(!rendered.contains("America/New_York"));
        assert!(!rendered.contains("Europe/Berlin"));
    }

    #[test]
    fn app_error_serde_round_trip() {
        let err = AppError::new(ErrorCode::ProxyAuthFailed)
            .with_params([("host", "198.51.100.4"), ("port", "1080")]);
        let json = serde_json::to_string(&err).unwrap();
        let parsed: AppError = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, err);
    }
}
