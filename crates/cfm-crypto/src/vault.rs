use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, RwLock, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::{RuntimeMode, VaultKeyStorage, VaultMode, VaultStatus};
use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::warn;
use zeroize::Zeroizing;

use crate::aead::{
    decrypt_aead, decrypt_aead_with_aad, decrypt_string, encrypt_aead, encrypt_aead_with_aad,
    encrypt_string, AEAD_MIN_CIPHERTEXT_LEN,
};
use crate::secret::{
    generate_random_hex8, generate_random_key, generate_random_salt, internal_err, RedactedSecret,
    SecretKey, KEY_LEN, SALT_LEN,
};

pub const VAULT_META_SCHEMA_VERSION: u32 = 1;
pub const VAULT_META_FILENAME: &str = "vault.meta.json";
pub const VAULT_KEY_FILENAME: &str = "vault.key";
const VAULT_LOCK_FILENAME: &str = ".vault.lock";

pub const DEFAULT_ARGON2_M_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 4;
pub const MIN_MASTER_PASSWORD_LEN: usize = 8;

const MIN_ARGON2_M_KIB: u32 = 64;
const MAX_ARGON2_M_KIB: u32 = 512 * 1024;
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 20;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 16;
const MAX_IDLE_LOCK_MINUTES: u32 = 10_080; // 7 days

const VAULT_WRAP_AAD: &[u8] = b"cfm-vault-dek-wrap-v1";
const VAULT_CHECK_AAD: &[u8] = b"cfm-vault-dek-check-v1";
const DEK_CHECK_PLAINTEXT: &[u8] = b"camoufox-manager-vault-dek-check-v1";

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn io_err(operation: &str, path: &Path) -> AppError {
    AppError::new(ErrorCode::IoError)
        .with_param("operation", operation)
        .with_param("path", path.display().to_string())
}

fn vault_corrupted(reason: &str) -> AppError {
    AppError::new(ErrorCode::VaultCorrupted).with_param("reason", reason)
}

fn vault_changed() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "vault")
        .with_param("reason", "vault_changed_reopen")
}

/// Serialize one open or metadata transaction, not a manager's lifetime. Always lock a
/// separate, stable file: metadata/key files are atomically replaced. Never unlink the
/// lock file (even on failure); dropping the handle or process exit releases the OS lock.
fn lock_vault_root(root: &Path) -> Result<fs::File, AppError> {
    let path = root.join(VAULT_LOCK_FILENAME);
    let lock_err = || io_err("lock_vault", &path);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // Exclusive creation does not follow a dangling link. Never create a missing
    // target via the existing-file branch or open a known pipe/device as a lock.
    let file = match opts.create_new(true).open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                return Err(lock_err());
            }
            opts.create_new(false).open(&path).map_err(|_| lock_err())?
        }
        Err(_) => return Err(lock_err()),
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(lock_err());
    }
    file.lock().map_err(|_| lock_err())?;
    let entry = fs::symlink_metadata(&path).map_err(|_| lock_err())?;
    if !entry.is_file() {
        return Err(lock_err());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let locked = file.metadata().map_err(|_| lock_err())?;
        if (entry.dev(), entry.ino()) != (locked.dev(), locked.ino()) {
            return Err(lock_err());
        }
    }
    Ok(file)
}

fn keystore_unavailable() -> AppError {
    AppError::new(ErrorCode::KeystoreUnavailable).with_param("platform", std::env::consts::OS)
}

fn write_file_atomic_0600(target: &Path, bytes: &[u8], tmp_prefix: &str) -> Result<(), AppError> {
    let parent = target
        .parent()
        .ok_or_else(|| io_err("parent_dir", target))?;
    fs::create_dir_all(parent).map_err(|_| io_err("create_dir_all", parent))?;

    let suffix = generate_random_hex8()?;
    let tmp_path = parent.join(format!(".{tmp_prefix}.tmp.{suffix}"));

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err("write_temp_file", &tmp_path));
    }

    if fs::rename(&tmp_path, target).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err("rename_atomic", target));
    }

    Ok(())
}

fn canonicalize_path_or_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut ancestor = abs.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&ancestor) {
            let mut combined = canon;
            for seg in suffix.into_iter().rev() {
                if seg == ".." {
                    combined.pop();
                } else if seg != "." {
                    combined.push(seg);
                }
            }
            return combined;
        }

        let tail = match ancestor.components().next_back() {
            Some(std::path::Component::Normal(seg)) => Some(seg.to_os_string()),
            Some(std::path::Component::ParentDir) => Some(std::ffi::OsString::from("..")),
            Some(std::path::Component::CurDir) => Some(std::ffi::OsString::from(".")),
            Some(std::path::Component::RootDir | std::path::Component::Prefix(_)) | None => None,
        };

        let Some(seg) = tail else {
            break;
        };
        suffix.push(seg);
        if !ancestor.pop() {
            break;
        }
    }

    abs
}

// ============================================================================
// Argon2id KDF Parameters (Shared by Vault Mode B & .onp Archive Cipher)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2KdfParams {
    fn default() -> Self {
        Self {
            m_kib: DEFAULT_ARGON2_M_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl Argon2KdfParams {
    pub fn validate(&self) -> bool {
        self.p_cost >= MIN_ARGON2_P_COST
            && self.p_cost <= MAX_ARGON2_P_COST
            && self.t_cost >= MIN_ARGON2_T_COST
            && self.t_cost <= MAX_ARGON2_T_COST
            && self.m_kib >= MIN_ARGON2_M_KIB
            && self.m_kib <= MAX_ARGON2_M_KIB
            && self.m_kib >= self.p_cost.saturating_mul(8)
    }

    pub fn derive_key(
        &self,
        password: &[u8],
        salt: &[u8; SALT_LEN],
    ) -> Result<SecretKey, AppError> {
        if !self.validate() {
            return Err(vault_corrupted("invalid_argon2_params"));
        }
        let params = argon2::Params::new(self.m_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|_| vault_corrupted("invalid_argon2_params"))?;
        let hasher =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        hasher
            .hash_password_into(password, salt, &mut *out)
            .map_err(|_| internal_err("argon2_kdf_failed"))?;
        Ok(out)
    }
}

// ============================================================================
// DekStorage Trait & 3 Concrete Implementations
// ============================================================================

pub trait DekStorage: Send + Sync {
    fn load_dek(&self) -> Result<Option<SecretKey>, AppError>;
    fn store_dek(&self, dek: &SecretKey) -> Result<(), AppError>;
    fn delete_dek(&self) -> Result<(), AppError>;
    fn storage_kind(&self) -> VaultKeyStorage;
}

/// OS credential store backend (`keyring 4.2`) guarded by a `Mutex` to avoid
/// concurrent credential-store races (especially on Windows Credential Manager).
pub struct OsKeyringDekStorage {
    service: String,
    account: String,
    lock: Mutex<()>,
}

impl OsKeyringDekStorage {
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            lock: Mutex::new(()),
        }
    }

    /// Returns the deterministic keyring account identifier derived for this vault.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Derives a deterministic per-`data_root` account key so multiple `--data-dir`
    /// instances on the same machine never overwrite each other's DEK.
    ///
    /// Canonicalizes the nearest existing ancestor when `data_root` does not yet exist
    /// so the derived account identifier is identical before and after `create_dir_all`.
    pub fn for_data_root(service: &str, data_root: &Path) -> Self {
        let canonical = canonicalize_path_or_ancestor(data_root);
        let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
        let short_hex = HEXLOWER.encode(&digest[..8]);
        Self::new(service, format!("vault-dek-{short_hex}"))
    }

    fn map_keyring_error(err: keyring::Error) -> AppError {
        match err {
            keyring::Error::NoEntry => internal_err("unexpected_no_entry"),
            keyring::Error::NoDefaultStore
            | keyring::Error::NoStorageAccess(_)
            | keyring::Error::PlatformFailure(_)
            | keyring::Error::NotSupportedByStore(_)
            | keyring::Error::Invalid(_, _) => keystore_unavailable(),
            _ => keystore_unavailable(),
        }
    }

    fn open_entry(&self) -> Result<keyring::Entry, AppError> {
        if keyring::Entry::store_status().is_err() {
            return Err(keystore_unavailable());
        }
        keyring::Entry::new(&self.service, &self.account).map_err(Self::map_keyring_error)
    }
}

impl DekStorage for OsKeyringDekStorage {
    fn load_dek(&self) -> Result<Option<SecretKey>, AppError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| internal_err("keyring_mutex_poisoned"))?;
        let entry = self.open_entry()?;
        match entry.get_secret() {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() != KEY_LEN {
                    return Err(vault_corrupted("invalid_dek_length"));
                }
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                key.copy_from_slice(bytes.as_slice());
                Ok(Some(key))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(Self::map_keyring_error(err)),
        }
    }

    fn store_dek(&self, dek: &SecretKey) -> Result<(), AppError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| internal_err("keyring_mutex_poisoned"))?;
        let entry = self.open_entry()?;
        entry
            .set_secret(dek.as_slice())
            .map_err(Self::map_keyring_error)
    }

    fn delete_dek(&self) -> Result<(), AppError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| internal_err("keyring_mutex_poisoned"))?;
        let entry = self.open_entry()?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(Self::map_keyring_error(err)),
        }
    }

    fn storage_kind(&self) -> VaultKeyStorage {
        VaultKeyStorage::OsKeyring
    }
}

/// File-backed DEK storage (`<DATA_ROOT>/vault.key`) used in Portable Seamless mode
/// or headless Linux `FileFallback` mode. Written atomically with `0o600` on Unix.
pub struct FileDekStorage {
    path: PathBuf,
    kind: VaultKeyStorage,
}

impl FileDekStorage {
    pub fn new(path: PathBuf, kind: VaultKeyStorage) -> Self {
        Self { path, kind }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl DekStorage for FileDekStorage {
    fn load_dek(&self) -> Result<Option<SecretKey>, AppError> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() != KEY_LEN {
                    return Err(vault_corrupted("invalid_vault_key_length"));
                }
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                key.copy_from_slice(bytes.as_slice());
                Ok(Some(key))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(io_err("read_vault_key", &self.path)),
        }
    }

    fn store_dek(&self, dek: &SecretKey) -> Result<(), AppError> {
        write_file_atomic_0600(&self.path, dek.as_slice(), "vault.key")
    }

    fn delete_dek(&self) -> Result<(), AppError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(io_err("metadata", &self.path)),
        };

        if meta.file_type().is_symlink() {
            // Never open or overwrite a symlink target; unlink the symlink itself.
            return match fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(io_err("remove_file", &self.path)),
            };
        }

        if meta.file_type().is_file() {
            let parent = self
                .path
                .parent()
                .ok_or_else(|| io_err("parent_dir", &self.path))?;
            let suffix = generate_random_hex8()?;
            let staging_path = parent.join(format!(".{VAULT_KEY_FILENAME}.del.{suffix}"));

            // Rename BEFORE wiping so a failed unlink/rename (e.g., 0o555 parent dir or
            // locked Windows handle without FILE_SHARE_DELETE) leaves `self.path` 100% intact.
            match fs::rename(&self.path, &staging_path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(_) => return Err(io_err("rename_delete", &self.path)),
            }

            // `self.path` is now atomically gone; zero the staged copy, drop the handle,
            // and unlink the staging file (warning only if staging cleanup fails).
            let wipe_res = (|| -> std::io::Result<()> {
                if fs::symlink_metadata(&staging_path)?.file_type().is_file() {
                    let mut file = OpenOptions::new().write(true).open(&staging_path)?;
                    file.write_all(&[0u8; KEY_LEN])?;
                    file.sync_all()?;
                }
                Ok(())
            })();
            if wipe_res.is_err() {
                warn!(
                    target: "cfm_crypto::vault",
                    "failed to zero staged vault.key file prior to unlink"
                );
            }

            if let Err(err) = fs::remove_file(&staging_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    warn!(
                        target: "cfm_crypto::vault",
                        "failed to remove staged vault.key file after zeroing"
                    );
                }
            }
            return Ok(());
        }

        // Non-file, non-symlink (e.g., directory): never open; return clean IoError via unlink.
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(io_err("remove_file", &self.path)),
        }
    }

    fn storage_kind(&self) -> VaultKeyStorage {
        self.kind
    }
}

/// Deterministic in-memory DEK storage (always `pub` so downstream crates and
/// integration tests can run with zero host OS keyring side effects).
pub struct InMemoryDekStorage {
    dek: Mutex<Option<SecretKey>>,
    kind: VaultKeyStorage,
    unavailable: AtomicBool,
}

impl InMemoryDekStorage {
    pub fn new(kind: VaultKeyStorage) -> Self {
        Self {
            dek: Mutex::new(None),
            kind,
            unavailable: AtomicBool::new(false),
        }
    }

    pub fn unavailable(kind: VaultKeyStorage) -> Self {
        Self {
            dek: Mutex::new(None),
            kind,
            unavailable: AtomicBool::new(true),
        }
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::SeqCst);
    }
}

impl DekStorage for InMemoryDekStorage {
    fn load_dek(&self) -> Result<Option<SecretKey>, AppError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(keystore_unavailable());
        }
        let guard = self
            .dek
            .lock()
            .map_err(|_| internal_err("in_memory_storage_poisoned"))?;
        Ok(guard.clone())
    }

    fn store_dek(&self, dek: &SecretKey) -> Result<(), AppError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(keystore_unavailable());
        }
        let mut guard = self
            .dek
            .lock()
            .map_err(|_| internal_err("in_memory_storage_poisoned"))?;
        *guard = Some(dek.clone());
        Ok(())
    }

    fn delete_dek(&self) -> Result<(), AppError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(keystore_unavailable());
        }
        let mut guard = self
            .dek
            .lock()
            .map_err(|_| internal_err("in_memory_storage_poisoned"))?;
        *guard = None;
        Ok(())
    }

    fn storage_kind(&self) -> VaultKeyStorage {
        self.kind
    }
}

// ============================================================================
// Vault Metadata (`<DATA_ROOT>/vault.meta.json`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultArgon2Meta {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMeta {
    pub schema_version: u32,
    pub mode: VaultMode,
    pub key_storage: VaultKeyStorage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2: Option<VaultArgon2Meta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_dek_b64: Option<String>,
    pub dek_check_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_lock_minutes: Option<u32>,
}

// ============================================================================
// VaultManager
// ============================================================================

struct VaultState {
    meta: VaultMeta,
    dek: Option<SecretKey>,
    stale: bool,
}

impl VaultState {
    fn active_dek(&self) -> Result<&SecretKey, AppError> {
        if self.stale {
            return Err(vault_changed());
        }
        self.dek
            .as_ref()
            .ok_or_else(|| AppError::new(ErrorCode::VaultLocked))
    }
}

pub struct VaultManager {
    data_root: PathBuf,
    runtime_mode: RuntimeMode,
    primary_storage: Box<dyn DekStorage>,
    fallback_storage: Option<Box<dyn DekStorage>>,
    argon2_params: Argon2KdfParams,
    state: RwLock<VaultState>,
    last_activity_ms: AtomicI64,
}

impl VaultManager {
    /// Opens (or initializes) a vault at `data_root` with production Argon2id `(65536, 3, 4)` params.
    pub fn open(
        data_root: impl AsRef<Path>,
        runtime_mode: RuntimeMode,
        keyring_service: &str,
    ) -> Result<Self, AppError> {
        let root = data_root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|_| io_err("create_dir_all", &root))?;
        let (primary, fallback): (Box<dyn DekStorage>, Option<Box<dyn DekStorage>>) =
            match runtime_mode {
                RuntimeMode::Portable => (
                    Box::new(FileDekStorage::new(
                        root.join(VAULT_KEY_FILENAME),
                        VaultKeyStorage::PortableFile,
                    )),
                    None,
                ),
                RuntimeMode::Installed => (
                    Box::new(OsKeyringDekStorage::for_data_root(keyring_service, &root)),
                    Some(Box::new(FileDekStorage::new(
                        root.join(VAULT_KEY_FILENAME),
                        VaultKeyStorage::FileFallback,
                    ))),
                ),
            };

        Self::open_with_config(
            root,
            runtime_mode,
            primary,
            fallback,
            Argon2KdfParams::default(),
            current_epoch_ms(),
        )
    }

    /// Opens (or initializes) a vault with explicit storage backends, KDF params, and timestamp.
    pub fn open_with_config(
        data_root: PathBuf,
        runtime_mode: RuntimeMode,
        primary_storage: Box<dyn DekStorage>,
        fallback_storage: Option<Box<dyn DekStorage>>,
        argon2_params: Argon2KdfParams,
        now_ms: i64,
    ) -> Result<Self, AppError> {
        if !argon2_params.validate() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "argon2_params")
                .with_param("reason", "out_of_bounds"));
        }

        fs::create_dir_all(&data_root).map_err(|_| io_err("create_dir_all", &data_root))?;
        // Hold through both the metadata/key read and any bootstrap store + rollback.
        let _vault_lock = lock_vault_root(&data_root)?;
        let meta_path = data_root.join(VAULT_META_FILENAME);

        let state = if matches!(fs::symlink_metadata(&meta_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            // Never clobber pre-existing key material when vault.meta.json is missing.
            if fs::symlink_metadata(data_root.join(VAULT_KEY_FILENAME)).is_ok() {
                return Err(vault_corrupted("missing_vault_meta"));
            }
            match primary_storage.load_dek() {
                Ok(Some(_)) => return Err(vault_corrupted("missing_vault_meta")),
                Err(err) if err.code == ErrorCode::VaultCorrupted => {
                    return Err(vault_corrupted("missing_vault_meta"));
                }
                Ok(None) | Err(_) => {}
            }
            if let Some(fb) = fallback_storage.as_deref() {
                match fb.load_dek() {
                    Ok(Some(_)) => return Err(vault_corrupted("missing_vault_meta")),
                    Err(err) if err.code == ErrorCode::VaultCorrupted => {
                        return Err(vault_corrupted("missing_vault_meta"));
                    }
                    Ok(None) | Err(_) => {}
                }
            }

            // Fresh initialization (Mode A Seamless)
            let dek = generate_random_key()?;
            let dek_check = encrypt_aead_with_aad(&dek, DEK_CHECK_PLAINTEXT, VAULT_CHECK_AAD)?;
            let dek_check_b64 = BASE64.encode(&dek_check);

            let key_storage = Self::store_seamless_dek(
                runtime_mode,
                primary_storage.as_ref(),
                fallback_storage.as_deref(),
                &dek,
            )?;

            let meta = VaultMeta {
                schema_version: VAULT_META_SCHEMA_VERSION,
                mode: VaultMode::Seamless,
                key_storage,
                argon2: None,
                wrapped_dek_b64: None,
                dek_check_b64,
                idle_lock_minutes: None,
            };
            if let Err(err) = Self::persist_meta(&meta_path, &meta) {
                Self::rollback_seamless_dek(
                    &data_root,
                    key_storage,
                    primary_storage.as_ref(),
                    fallback_storage.as_deref(),
                );
                return Err(err);
            }
            VaultState {
                meta,
                dek: Some(dek),
                stale: false,
            }
        } else {
            let meta = Self::read_meta(&meta_path)?;

            if meta.schema_version != VAULT_META_SCHEMA_VERSION {
                return Err(vault_corrupted("unsupported_schema_version"));
            }

            if let Some(m) = meta.idle_lock_minutes {
                if m == 0 || m > MAX_IDLE_LOCK_MINUTES {
                    return Err(vault_corrupted("invalid_idle_lock_minutes"));
                }
            }

            let dek_check_bytes = BASE64
                .decode(meta.dek_check_b64.as_bytes())
                .map_err(|_| vault_corrupted("invalid_dek_check_b64"))?;
            if dek_check_bytes.len() < AEAD_MIN_CIPHERTEXT_LEN {
                return Err(vault_corrupted("truncated_dek_check"));
            }

            match meta.mode {
                VaultMode::Seamless => {
                    let loaded = Self::load_seamless_dek(
                        &data_root,
                        meta.key_storage,
                        primary_storage.as_ref(),
                        fallback_storage.as_deref(),
                    )?;
                    let dek = loaded.ok_or_else(|| vault_corrupted("missing_dek"))?;
                    Self::verify_dek_check(&dek, &meta.dek_check_b64)?;
                    VaultState {
                        meta,
                        dek: Some(dek),
                        stale: false,
                    }
                }
                VaultMode::MasterPassword => {
                    Self::validate_master_password_meta(&meta)?;
                    VaultState {
                        meta,
                        dek: None,
                        stale: false,
                    }
                }
            }
        };

        Ok(Self {
            data_root,
            runtime_mode,
            primary_storage,
            fallback_storage,
            argon2_params,
            state: RwLock::new(state),
            last_activity_ms: AtomicI64::new(now_ms),
        })
    }

    fn read_meta(path: &Path) -> Result<VaultMeta, AppError> {
        if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            return Err(io_err("read_vault_meta", path));
        }
        let raw = fs::read_to_string(path).map_err(|_| io_err("read_vault_meta", path))?;
        serde_json::from_str(&raw).map_err(|_| vault_corrupted("invalid_meta_json"))
    }

    /// Lock order: instance state -> root file -> storage. The caller holds both
    /// guards through commit/rollback. A file lock alone cannot make a cached
    /// snapshot current. Compare all v1 fields, including the wrapped DEK, not
    /// just mode or timestamp. Never resurrect stale credentials on unlock.
    fn lock_current_state(&self) -> Result<(RwLockWriteGuard<'_, VaultState>, fs::File), AppError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;
        if state.stale {
            return Err(vault_changed());
        }
        let file = lock_vault_root(&self.data_root)?;
        if Self::read_meta(&self.data_root.join(VAULT_META_FILENAME))? != state.meta {
            // Fail closed until reopen, even if a later edit restores identical metadata.
            state.stale = true;
            state.dek = None;
            return Err(vault_changed());
        }
        Ok((state, file))
    }

    fn store_seamless_dek(
        runtime_mode: RuntimeMode,
        primary: &dyn DekStorage,
        fallback: Option<&dyn DekStorage>,
        dek: &SecretKey,
    ) -> Result<VaultKeyStorage, AppError> {
        match primary.store_dek(dek) {
            Ok(()) => Ok(primary.storage_kind()),
            Err(err) if err.code == ErrorCode::KeystoreUnavailable => {
                if runtime_mode == RuntimeMode::Installed {
                    if let Some(fb) = fallback {
                        warn!(
                            target: "cfm_crypto::vault",
                            storage = "file_fallback",
                            "OS keyring unavailable; falling back to local 0600 vault.key file"
                        );
                        fb.store_dek(dek)?;
                        return Ok(fb.storage_kind());
                    }
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    fn rollback_seamless_dek(
        data_root: &Path,
        key_storage: VaultKeyStorage,
        primary_storage: &dyn DekStorage,
        fallback_storage: Option<&dyn DekStorage>,
    ) {
        let cleanup_res = if primary_storage.storage_kind() == key_storage {
            primary_storage.delete_dek()
        } else if let Some(fb) = fallback_storage.filter(|f| f.storage_kind() == key_storage) {
            fb.delete_dek()
        } else {
            FileDekStorage::new(data_root.join(VAULT_KEY_FILENAME), key_storage).delete_dek()
        };
        if let Err(cleanup_err) = cleanup_res {
            warn!(
                target: "cfm_crypto::vault",
                storage = ?key_storage,
                error_code = cleanup_err.code.as_str(),
                "failed to roll back newly stored seamless DEK after vault.meta.json write failure"
            );
        }
    }

    fn load_seamless_dek(
        data_root: &Path,
        key_storage: VaultKeyStorage,
        primary: &dyn DekStorage,
        fallback: Option<&dyn DekStorage>,
    ) -> Result<Option<SecretKey>, AppError> {
        match key_storage {
            VaultKeyStorage::OsKeyring => {
                if primary.storage_kind() == VaultKeyStorage::OsKeyring {
                    primary.load_dek()
                } else {
                    Err(keystore_unavailable())
                }
            }
            VaultKeyStorage::PortableFile | VaultKeyStorage::FileFallback => {
                if primary.storage_kind() == key_storage {
                    primary.load_dek()
                } else if let Some(fb) = fallback.filter(|f| f.storage_kind() == key_storage) {
                    fb.load_dek()
                } else {
                    // Cross-mode open: e.g., Portable folder opened via `--data-dir`
                    FileDekStorage::new(data_root.join(VAULT_KEY_FILENAME), key_storage).load_dek()
                }
            }
            VaultKeyStorage::MasterPassword => Err(vault_corrupted("inconsistent_key_storage")),
        }
    }

    fn persist_meta(meta_path: &Path, meta: &VaultMeta) -> Result<(), AppError> {
        let json = serde_json::to_vec_pretty(meta)
            .map_err(|_| internal_err("serialize_vault_meta_failed"))?;
        write_file_atomic_0600(meta_path, &json, "vault.meta.json")
    }

    fn verify_dek_check(dek: &SecretKey, dek_check_b64: &str) -> Result<(), AppError> {
        let blob = BASE64
            .decode(dek_check_b64.as_bytes())
            .map_err(|_| vault_corrupted("invalid_dek_check_b64"))?;
        let pt = decrypt_aead_with_aad(dek, &blob, VAULT_CHECK_AAD)
            .map_err(|_| vault_corrupted("dek_check_failed"))?;
        if !bool::from(pt.as_slice().ct_eq(DEK_CHECK_PLAINTEXT)) {
            return Err(vault_corrupted("dek_check_failed"));
        }
        Ok(())
    }

    fn validate_master_password_meta(
        meta: &VaultMeta,
    ) -> Result<(Argon2KdfParams, [u8; SALT_LEN], Vec<u8>), AppError> {
        if meta.key_storage != VaultKeyStorage::MasterPassword {
            return Err(vault_corrupted("inconsistent_key_storage"));
        }
        let argon = meta
            .argon2
            .as_ref()
            .ok_or_else(|| vault_corrupted("missing_argon2_meta"))?;
        let params = Argon2KdfParams {
            m_kib: argon.m_kib,
            t_cost: argon.t_cost,
            p_cost: argon.p_cost,
        };
        if !params.validate() {
            return Err(vault_corrupted("invalid_argon2_params"));
        }
        let salt_vec = BASE64
            .decode(argon.salt_b64.as_bytes())
            .map_err(|_| vault_corrupted("invalid_argon2_salt"))?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| vault_corrupted("invalid_argon2_salt_len"))?;

        let wrapped_b64 = meta
            .wrapped_dek_b64
            .as_deref()
            .ok_or_else(|| vault_corrupted("missing_wrapped_dek"))?;
        let wrapped = BASE64
            .decode(wrapped_b64.as_bytes())
            .map_err(|_| vault_corrupted("invalid_wrapped_dek_b64"))?;
        if wrapped.len() < AEAD_MIN_CIPHERTEXT_LEN {
            return Err(vault_corrupted("truncated_wrapped_dek"));
        }
        Ok((params, salt, wrapped))
    }

    fn validate_password_strength(password: &RedactedSecret) -> Result<(), AppError> {
        let raw = password.expose_secret();
        if raw.trim().is_empty() || raw.chars().count() < MIN_MASTER_PASSWORD_LEN {
            return Err(AppError::new(ErrorCode::WeakMasterPassword)
                .with_param("min_length", MIN_MASTER_PASSWORD_LEN.to_string()));
        }
        Ok(())
    }

    fn unwrap_dek_with_password(
        meta: &VaultMeta,
        password: &RedactedSecret,
    ) -> Result<SecretKey, AppError> {
        let (params, salt, wrapped) = Self::validate_master_password_meta(meta)?;
        let kek = params.derive_key(password.as_bytes(), &salt)?;
        let raw_dek = decrypt_aead_with_aad(&kek, &wrapped, VAULT_WRAP_AAD)
            .map_err(|_| AppError::new(ErrorCode::InvalidMasterPassword))?;
        if raw_dek.len() != KEY_LEN {
            return Err(vault_corrupted("invalid_unwrapped_dek_length"));
        }
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(raw_dek.as_slice());
        Self::verify_dek_check(&dek, &meta.dek_check_b64)?;
        Ok(dek)
    }

    fn status_from_state(state: &VaultState) -> VaultStatus {
        let portable_unprotected = state.meta.mode == VaultMode::Seamless
            && matches!(
                state.meta.key_storage,
                VaultKeyStorage::PortableFile | VaultKeyStorage::FileFallback
            );
        VaultStatus {
            mode: state.meta.mode,
            unlocked: state.dek.is_some(),
            key_storage: state.meta.key_storage,
            portable_unprotected,
            idle_lock_minutes: state.meta.idle_lock_minutes,
        }
    }

    pub fn status(&self) -> VaultStatus {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::status_from_state(&guard)
    }

    pub fn key_storage(&self) -> VaultKeyStorage {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.meta.key_storage
    }

    pub fn is_unlocked(&self) -> bool {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.dek.is_some()
    }

    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        let guard = self
            .state
            .read()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;
        let dek = guard.active_dek()?;
        encrypt_aead(dek, plaintext)
    }

    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let guard = self
            .state
            .read()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;
        let dek = guard.active_dek()?;
        decrypt_aead(dek, blob)
    }

    pub fn encrypt_string(&self, plaintext: &str) -> Result<Vec<u8>, AppError> {
        let guard = self
            .state
            .read()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;
        let dek = guard.active_dek()?;
        encrypt_string(dek, plaintext)
    }

    pub fn decrypt_string(&self, blob: &[u8]) -> Result<RedactedSecret, AppError> {
        let guard = self
            .state
            .read()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;
        let dek = guard.active_dek()?;
        decrypt_string(dek, blob)
    }

    /// Transitions Seamless -> MasterPassword by wrapping the existing DEK with Argon2id KEK.
    /// Zero SQLite rows need re-encryption.
    pub fn enable_master_password(
        &self,
        password: &RedactedSecret,
    ) -> Result<VaultStatus, AppError> {
        Self::validate_password_strength(password)?;

        let (mut guard, _vault_lock) = self.lock_current_state()?;

        if guard.meta.mode != VaultMode::Seamless {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "mode")
                .with_param("reason", "master_password_already_enabled"));
        }

        let dek = guard.active_dek()?;

        let salt = generate_random_salt()?;
        let kek = self.argon2_params.derive_key(password.as_bytes(), &salt)?;
        let wrapped = encrypt_aead_with_aad(&kek, dek.as_slice(), VAULT_WRAP_AAD)?;

        let next_meta = VaultMeta {
            schema_version: VAULT_META_SCHEMA_VERSION,
            mode: VaultMode::MasterPassword,
            key_storage: VaultKeyStorage::MasterPassword,
            argon2: Some(VaultArgon2Meta {
                m_kib: self.argon2_params.m_kib,
                t_cost: self.argon2_params.t_cost,
                p_cost: self.argon2_params.p_cost,
                salt_b64: BASE64.encode(&salt),
            }),
            wrapped_dek_b64: Some(BASE64.encode(&wrapped)),
            dek_check_b64: guard.meta.dek_check_b64.clone(),
            idle_lock_minutes: guard.meta.idle_lock_minutes,
        };

        // Crash-safe order: persist wrapped vault.meta.json FIRST, then purge seamless DEK copies.
        let prev_meta = guard.meta.clone();
        let meta_path = self.data_root.join(VAULT_META_FILENAME);
        Self::persist_meta(&meta_path, &next_meta)?;

        let vault_key_path = self.data_root.join(VAULT_KEY_FILENAME);
        let direct_key = FileDekStorage::new(vault_key_path.clone(), VaultKeyStorage::PortableFile);
        if let Err(err) = direct_key.delete_dek() {
            if fs::symlink_metadata(&vault_key_path).is_ok() {
                warn!(
                    target: "cfm_crypto::vault",
                    error_code = err.code.as_str(),
                    "failed to delete plaintext vault.key after persisting master password meta; rolling back vault.meta.json"
                );
                if let Err(rb_err) = Self::persist_meta(&meta_path, &prev_meta) {
                    warn!(
                        target: "cfm_crypto::vault",
                        error_code = rb_err.code.as_str(),
                        "failed to roll back vault.meta.json after vault.key deletion failure"
                    );
                }
                return Err(err);
            }
        }

        if let Err(err) = self.primary_storage.delete_dek() {
            let was_active = prev_meta.key_storage == self.primary_storage.storage_kind();
            if was_active || err.code != ErrorCode::KeystoreUnavailable {
                warn!(
                    target: "cfm_crypto::vault",
                    storage = ?self.primary_storage.storage_kind(),
                    was_active,
                    error_code = err.code.as_str(),
                    "failed to delete primary seamless DEK after enabling master password"
                );
            }
        }
        if let Some(fb) = &self.fallback_storage {
            if let Err(err) = fb.delete_dek() {
                let was_active = prev_meta.key_storage == fb.storage_kind();
                if was_active || err.code != ErrorCode::KeystoreUnavailable {
                    warn!(
                        target: "cfm_crypto::vault",
                        storage = ?fb.storage_kind(),
                        was_active,
                        error_code = err.code.as_str(),
                        "failed to delete fallback seamless DEK after enabling master password"
                    );
                }
            }
        }

        guard.meta = next_meta;
        Ok(Self::status_from_state(&guard))
    }

    /// Unlocks a MasterPassword vault using `password` and updates activity timestamp.
    pub fn unlock(&self, password: &RedactedSecret, now_ms: i64) -> Result<VaultStatus, AppError> {
        let (mut guard, _vault_lock) = self.lock_current_state()?;

        if guard.meta.mode == VaultMode::Seamless && guard.dek.is_some() {
            self.last_activity_ms.store(now_ms, Ordering::SeqCst);
            return Ok(Self::status_from_state(&guard));
        }

        let dek = Self::unwrap_dek_with_password(&guard.meta, password)?;
        guard.dek = Some(dek);
        self.last_activity_ms.store(now_ms, Ordering::SeqCst);
        Ok(Self::status_from_state(&guard))
    }

    /// Locks a MasterPassword vault, immediately zeroing the in-memory DEK.
    pub fn lock(&self) -> Result<VaultStatus, AppError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| internal_err("vault_lock_poisoned"))?;

        if guard.meta.mode != VaultMode::MasterPassword {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "mode")
                .with_param("reason", "master_password_not_enabled"));
        }

        drop(guard.dek.take());
        Ok(Self::status_from_state(&guard))
    }

    /// Changes the Master Password by re-wrapping the existing DEK with a fresh salt and KEK.
    pub fn change_master_password(
        &self,
        current: &RedactedSecret,
        next: &RedactedSecret,
    ) -> Result<VaultStatus, AppError> {
        Self::validate_password_strength(next)?;

        let (mut guard, _vault_lock) = self.lock_current_state()?;

        if guard.meta.mode != VaultMode::MasterPassword {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "mode")
                .with_param("reason", "master_password_not_enabled"));
        }

        let dek = Self::unwrap_dek_with_password(&guard.meta, current)?;
        let new_salt = generate_random_salt()?;
        let new_kek = self.argon2_params.derive_key(next.as_bytes(), &new_salt)?;
        let new_wrapped = encrypt_aead_with_aad(&new_kek, dek.as_slice(), VAULT_WRAP_AAD)?;

        let next_meta = VaultMeta {
            schema_version: VAULT_META_SCHEMA_VERSION,
            mode: VaultMode::MasterPassword,
            key_storage: VaultKeyStorage::MasterPassword,
            argon2: Some(VaultArgon2Meta {
                m_kib: self.argon2_params.m_kib,
                t_cost: self.argon2_params.t_cost,
                p_cost: self.argon2_params.p_cost,
                salt_b64: BASE64.encode(&new_salt),
            }),
            wrapped_dek_b64: Some(BASE64.encode(&new_wrapped)),
            dek_check_b64: guard.meta.dek_check_b64.clone(),
            idle_lock_minutes: guard.meta.idle_lock_minutes,
        };

        let meta_path = self.data_root.join(VAULT_META_FILENAME);
        Self::persist_meta(&meta_path, &next_meta)?;
        guard.meta = next_meta;
        Ok(Self::status_from_state(&guard))
    }

    /// Transitions MasterPassword -> Seamless after verifying `current` password.
    pub fn disable_master_password(
        &self,
        current: &RedactedSecret,
    ) -> Result<VaultStatus, AppError> {
        let (mut guard, _vault_lock) = self.lock_current_state()?;

        if guard.meta.mode != VaultMode::MasterPassword {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "mode")
                .with_param("reason", "master_password_not_enabled"));
        }

        let dek = Self::unwrap_dek_with_password(&guard.meta, current)?;

        // Crash-safe order: store seamless DEK FIRST, then overwrite vault.meta.json.
        let key_storage = Self::store_seamless_dek(
            self.runtime_mode,
            self.primary_storage.as_ref(),
            self.fallback_storage.as_deref(),
            &dek,
        )?;

        let next_meta = VaultMeta {
            schema_version: VAULT_META_SCHEMA_VERSION,
            mode: VaultMode::Seamless,
            key_storage,
            argon2: None,
            wrapped_dek_b64: None,
            dek_check_b64: guard.meta.dek_check_b64.clone(),
            idle_lock_minutes: guard.meta.idle_lock_minutes,
        };

        let meta_path = self.data_root.join(VAULT_META_FILENAME);
        if let Err(err) = Self::persist_meta(&meta_path, &next_meta) {
            Self::rollback_seamless_dek(
                &self.data_root,
                key_storage,
                self.primary_storage.as_ref(),
                self.fallback_storage.as_deref(),
            );
            return Err(err);
        }

        guard.meta = next_meta;
        guard.dek = Some(dek);
        Ok(Self::status_from_state(&guard))
    }

    /// Configures idle auto-lock timeout (`None` or `Some(0)` disables auto-lock).
    pub fn set_idle_lock_minutes(&self, minutes: Option<u32>) -> Result<VaultStatus, AppError> {
        let normalized = match minutes {
            None | Some(0) => None,
            Some(m) if m > MAX_IDLE_LOCK_MINUTES => {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "idle_lock_minutes")
                    .with_param("reason", "exceeds_max"));
            }
            Some(m) => Some(m),
        };

        let (mut guard, _vault_lock) = self.lock_current_state()?;

        if guard.meta.mode == VaultMode::MasterPassword && guard.dek.is_none() {
            return Err(AppError::new(ErrorCode::VaultLocked));
        }

        let mut next_meta = guard.meta.clone();
        next_meta.idle_lock_minutes = normalized;

        let meta_path = self.data_root.join(VAULT_META_FILENAME);
        Self::persist_meta(&meta_path, &next_meta)?;
        guard.meta = next_meta;
        Ok(Self::status_from_state(&guard))
    }

    /// Records user activity without acquiring the state lock.
    pub fn touch_activity(&self, now_ms: i64) {
        self.last_activity_ms.store(now_ms, Ordering::SeqCst);
    }

    /// Locks the vault if `MasterPassword` mode is active, unlocked, idle timeout is set,
    /// and elapsed time since last activity meets or exceeds the threshold.
    /// Returns `true` iff this call transitioned the vault from unlocked to locked.
    pub fn check_idle_timeout(&self, now_ms: i64) -> bool {
        let should_try_lock = {
            let guard = self
                .state
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.meta.mode != VaultMode::MasterPassword || guard.dek.is_none() {
                return false;
            }
            match guard.meta.idle_lock_minutes {
                Some(m) if m > 0 => {
                    let threshold_ms = i64::from(m).saturating_mul(60_000);
                    let last = self.last_activity_ms.load(Ordering::SeqCst);
                    now_ms.saturating_sub(last) >= threshold_ms
                }
                _ => false,
            }
        };

        if !should_try_lock {
            return false;
        }

        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.meta.mode != VaultMode::MasterPassword || guard.dek.is_none() {
            return false;
        }
        if let Some(m) = guard.meta.idle_lock_minutes.filter(|&m| m > 0) {
            let threshold_ms = i64::from(m).saturating_mul(60_000);
            let last = self.last_activity_ms.load(Ordering::SeqCst);
            if now_ms.saturating_sub(last) >= threshold_ms {
                drop(guard.dek.take());
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fast_params() -> Argon2KdfParams {
        Argon2KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn open_portable(root: &Path) -> VaultManager {
        VaultManager::open_with_config(
            root.to_owned(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            1_000,
        )
        .unwrap()
    }

    fn assert_stale(err: AppError) {
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(err.params.get("field").map(String::as_str), Some("vault"));
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("vault_changed_reopen")
        );
    }

    #[test]
    fn concurrent_first_opens_share_one_durable_dek() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("new");
        let start = std::sync::Barrier::new(8);
        let ciphertexts = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let vault =
                            VaultManager::open(&root, RuntimeMode::Portable, "svc").unwrap();
                        vault.encrypt_bytes(b"shared").unwrap()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        let reopened = open_portable(&root);
        for ciphertext in ciphertexts {
            assert_eq!(
                reopened.decrypt_bytes(&ciphertext).unwrap().as_slice(),
                b"shared"
            );
        }
        assert!(root.join(VAULT_LOCK_FILENAME).is_file());
    }

    #[test]
    fn stale_seamless_writers_cannot_undo_password_protection() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let owner = open_portable(root);
        let idle_writer = open_portable(root);
        let password_writer = open_portable(root);
        let ciphertext = idle_writer.encrypt_string("before").unwrap();
        let password = RedactedSecret::from("Synthetic-Protection");
        owner.enable_master_password(&password).unwrap();
        let committed = fs::read(root.join(VAULT_META_FILENAME)).unwrap();

        assert_stale(idle_writer.set_idle_lock_minutes(Some(5)).unwrap_err());
        assert_stale(
            password_writer
                .enable_master_password(&password)
                .unwrap_err(),
        );
        assert!(!idle_writer.is_unlocked());
        assert_stale(idle_writer.decrypt_string(&ciphertext).unwrap_err());
        assert_stale(idle_writer.unlock(&password, 2_000).unwrap_err());
        assert_eq!(fs::read(root.join(VAULT_META_FILENAME)).unwrap(), committed);
        assert!(!root.join(VAULT_KEY_FILENAME).exists());
        let reopened = open_portable(root);
        assert!(!reopened.is_unlocked());
        reopened.unlock(&password, 3_000).unwrap();
        assert_eq!(
            reopened
                .decrypt_string(&ciphertext)
                .unwrap()
                .expose_secret(),
            "before"
        );
    }

    #[test]
    fn same_mode_password_change_rejects_all_stale_password_operations() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let owner = open_portable(root);
        let original = RedactedSecret::from("Synthetic-Original");
        let updated = RedactedSecret::from("Synthetic-Updated");
        owner.enable_master_password(&original).unwrap();
        let idle_writer = open_portable(root);
        idle_writer.unlock(&original, 2_000).unwrap();
        let unlocker = open_portable(root);
        let changer = open_portable(root);
        let disabler = open_portable(root);
        owner.change_master_password(&original, &updated).unwrap();
        let committed = fs::read(root.join(VAULT_META_FILENAME)).unwrap();

        assert_stale(unlocker.unlock(&original, 3_000).unwrap_err());
        assert_stale(
            changer
                .change_master_password(&original, &updated)
                .unwrap_err(),
        );
        assert_stale(disabler.disable_master_password(&original).unwrap_err());
        assert_stale(idle_writer.set_idle_lock_minutes(Some(5)).unwrap_err());
        assert_eq!(fs::read(root.join(VAULT_META_FILENAME)).unwrap(), committed);
        assert!(!root.join(VAULT_KEY_FILENAME).exists());
        let reopened = open_portable(root);
        assert_eq!(
            reopened.unlock(&original, 4_000).unwrap_err().code,
            ErrorCode::InvalidMasterPassword
        );
        reopened.unlock(&updated, 5_000).unwrap();
    }

    #[test]
    fn concurrent_policy_writers_commit_only_one_snapshot() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let a = open_portable(root);
        let b = open_portable(root);
        let start = std::sync::Barrier::new(2);
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                start.wait();
                a.set_idle_lock_minutes(Some(5))
            });
            start.wait();
            let second = b.set_idle_lock_minutes(Some(15));
            (first.join().unwrap(), second)
        });
        let (winner, conflict) = match (first, second) {
            (Ok(winner), Err(err)) | (Err(err), Ok(winner)) => (winner, err),
            _ => panic!("exactly one writer must commit"),
        };
        assert_stale(conflict);
        assert_eq!(
            open_portable(root).status().idle_lock_minutes,
            winner.idle_lock_minutes
        );
    }

    #[test]
    fn root_lock_is_per_transaction_and_survives_metadata_replacement() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let manager = open_portable(root);
        let observer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join(VAULT_LOCK_FILENAME))
            .unwrap();
        manager.set_idle_lock_minutes(Some(5)).unwrap();
        let transaction = manager.lock_current_state().unwrap();
        assert!(matches!(
            observer.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        // Independent roots do not share a lock, nor do idle managers monopolize it.
        let _independent = open_portable(&root.join("another"));
        drop(transaction);
        observer.try_lock().unwrap();
    }

    #[test]
    fn invalid_lock_entry_never_initializes_a_vault() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let lock = root.join(VAULT_LOCK_FILENAME);
        let check = || {
            let err = VaultManager::open(root, RuntimeMode::Portable, "svc")
                .err()
                .unwrap();
            assert_eq!(err.code, ErrorCode::IoError);
            assert!(!root.join(VAULT_META_FILENAME).exists());
            assert!(!root.join(VAULT_KEY_FILENAME).exists());
        };
        fs::create_dir(&lock).unwrap();
        check();
        #[cfg(unix)]
        {
            fs::remove_dir(&lock).unwrap();
            let missing = root.join("missing");
            std::os::unix::fs::symlink(&missing, &lock).unwrap();
            check();
            assert!(!missing.exists());
        }
    }

    #[test]
    fn mode_a_portable_creates_0600_key_and_reopens() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault =
            VaultManager::open(&root, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        let status = vault.status();
        assert_eq!(status.mode, VaultMode::Seamless);
        assert!(status.unlocked);
        assert_eq!(status.key_storage, VaultKeyStorage::PortableFile);
        assert!(status.portable_unprotected);
        assert!(root.join(VAULT_KEY_FILENAME).exists());
        assert!(root.join(VAULT_META_FILENAME).exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root.join(VAULT_KEY_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let ct = vault.encrypt_string("gmail-2fa-secret").unwrap();

        // Reopen in Portable mode
        let reopened =
            VaultManager::open(&root, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        let pt = reopened.decrypt_string(&ct).unwrap();
        assert_eq!(pt.expose_secret(), "gmail-2fa-secret");

        // Cross-mode open: Portable folder opened with RuntimeMode::Installed (`--data-dir`)
        let cross = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Installed,
            Box::new(InMemoryDekStorage::unavailable(VaultKeyStorage::OsKeyring)),
            Some(Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::FileFallback,
            ))),
            fast_params(),
            1_000,
        )
        .unwrap();
        assert_eq!(
            cross.decrypt_string(&ct).unwrap().expose_secret(),
            "gmail-2fa-secret"
        );
    }

    #[test]
    fn mode_a_installed_with_keyring_writes_no_vault_key_and_is_protected() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Installed,
            Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
            Some(Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::FileFallback,
            ))),
            fast_params(),
            1_000,
        )
        .unwrap();

        let status = vault.status();
        assert_eq!(status.mode, VaultMode::Seamless);
        assert!(status.unlocked);
        assert_eq!(status.key_storage, VaultKeyStorage::OsKeyring);
        assert!(!status.portable_unprotected);
        assert!(!root.join(VAULT_KEY_FILENAME).exists());
    }

    #[test]
    fn mode_a_installed_falls_back_to_file_when_keyring_unavailable() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Installed,
            Box::new(InMemoryDekStorage::unavailable(VaultKeyStorage::OsKeyring)),
            Some(Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::FileFallback,
            ))),
            fast_params(),
            1_000,
        )
        .unwrap();

        let status = vault.status();
        assert_eq!(status.key_storage, VaultKeyStorage::FileFallback);
        assert!(status.portable_unprotected);
        assert!(root.join(VAULT_KEY_FILENAME).exists());

        let ct = vault.encrypt_string("fallback-secret").unwrap();

        // Reopen with real OsKeyringDekStorage on headless Linux or unavailable mock
        let reopened = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Installed,
            Box::new(OsKeyringDekStorage::for_data_root(
                "app.onigiri.browser.test",
                &root,
            )),
            Some(Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::FileFallback,
            ))),
            fast_params(),
            2_000,
        )
        .unwrap();
        assert_eq!(
            reopened.decrypt_string(&ct).unwrap().expose_secret(),
            "fallback-secret"
        );
    }

    #[test]
    fn mode_b_full_lifecycle_without_reencrypting_db_rows() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();

        // Encrypt DB ciphertext while in Seamless mode
        let pre_existing_db_ct = vault.encrypt_string("pre-existing-proxy-pass").unwrap();
        assert!(root.join(VAULT_KEY_FILENAME).exists());

        // Weak password rejections
        for weak in ["", "short", "        ", "1234567"] {
            let err = vault
                .enable_master_password(&RedactedSecret::from(weak))
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::WeakMasterPassword);
            assert_eq!(err.params.get("min_length").map(String::as_str), Some("8"));
        }

        // Enable Master Password
        let pw1 = RedactedSecret::from("Correct-Horse-1!");
        let st = vault.enable_master_password(&pw1).unwrap();
        assert_eq!(st.mode, VaultMode::MasterPassword);
        assert!(st.unlocked);
        assert_eq!(st.key_storage, VaultKeyStorage::MasterPassword);
        assert!(!st.portable_unprotected);
        assert!(!root.join(VAULT_KEY_FILENAME).exists());

        // Lock vault -> encrypt/decrypt blocked
        let st_locked = vault.lock().unwrap();
        assert!(!st_locked.unlocked);
        assert_eq!(
            vault.encrypt_string("x").unwrap_err().code,
            ErrorCode::VaultLocked
        );
        assert_eq!(
            vault.decrypt_string(&pre_existing_db_ct).unwrap_err().code,
            ErrorCode::VaultLocked
        );

        // Wrong password fails
        assert_eq!(
            vault
                .unlock(&RedactedSecret::from("Wrong-Password-1!"), 2_000)
                .unwrap_err()
                .code,
            ErrorCode::InvalidMasterPassword
        );

        // Correct password unlocks & decrypts pre-existing DB ciphertext (zero re-encryption!)
        let st_unlocked = vault.unlock(&pw1, 2_000).unwrap();
        assert!(st_unlocked.unlocked);
        assert_eq!(
            vault
                .decrypt_string(&pre_existing_db_ct)
                .unwrap()
                .expose_secret(),
            "pre-existing-proxy-pass"
        );

        // Change master password
        let pw2 = RedactedSecret::from("Battery-Staple-2!");
        assert_eq!(
            vault
                .change_master_password(&RedactedSecret::from("Wrong-Password-1!"), &pw2)
                .unwrap_err()
                .code,
            ErrorCode::InvalidMasterPassword
        );
        vault.change_master_password(&pw1, &pw2).unwrap();

        // Reopen from disk -> starts locked, pw1 fails, pw2 succeeds
        let reopened = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            3_000,
        )
        .unwrap();
        assert!(!reopened.is_unlocked());
        assert_eq!(
            reopened.unlock(&pw1, 3_500).unwrap_err().code,
            ErrorCode::InvalidMasterPassword
        );
        reopened.unlock(&pw2, 3_600).unwrap();
        assert_eq!(
            reopened
                .decrypt_string(&pre_existing_db_ct)
                .unwrap()
                .expose_secret(),
            "pre-existing-proxy-pass"
        );

        // Disable master password
        assert_eq!(
            reopened.disable_master_password(&pw1).unwrap_err().code,
            ErrorCode::InvalidMasterPassword
        );
        let st_seamless = reopened.disable_master_password(&pw2).unwrap();
        assert_eq!(st_seamless.mode, VaultMode::Seamless);
        assert!(st_seamless.unlocked);
        assert_eq!(st_seamless.key_storage, VaultKeyStorage::PortableFile);
        assert!(st_seamless.portable_unprotected);
        assert!(root.join(VAULT_KEY_FILENAME).exists());

        // Reopen in Seamless mode without password -> still decrypts original ciphertext
        let final_open = VaultManager::open_with_config(
            root,
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                tmp.path().join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            4_000,
        )
        .unwrap();
        assert!(final_open.is_unlocked());
        assert_eq!(
            final_open
                .decrypt_string(&pre_existing_db_ct)
                .unwrap()
                .expose_secret(),
            "pre-existing-proxy-pass"
        );
    }

    #[test]
    fn production_argon2_defaults_round_trip_and_persist_meta() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault =
            VaultManager::open(&root, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        let ct = vault.encrypt_string("prod-argon2-secret").unwrap();
        let pw = RedactedSecret::from("Prod-Strong-Pass-2026!");
        vault.enable_master_password(&pw).unwrap();

        let meta: VaultMeta =
            serde_json::from_str(&fs::read_to_string(root.join(VAULT_META_FILENAME)).unwrap())
                .unwrap();
        let argon = meta.argon2.unwrap();
        assert_eq!(argon.m_kib, DEFAULT_ARGON2_M_KIB);
        assert_eq!(argon.t_cost, DEFAULT_ARGON2_T_COST);
        assert_eq!(argon.p_cost, DEFAULT_ARGON2_P_COST);

        let reopened =
            VaultManager::open(&root, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        assert!(!reopened.is_unlocked());
        reopened.unlock(&pw, 10_000).unwrap();
        assert_eq!(
            reopened.decrypt_string(&ct).unwrap().expose_secret(),
            "prod-argon2-secret"
        );
    }

    #[test]
    fn idle_timeout_locks_only_after_threshold_and_respects_activity() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            10_000,
        )
        .unwrap();

        // Seamless mode never auto-locks even with idle_lock_minutes configured
        vault.set_idle_lock_minutes(Some(5)).unwrap();
        assert!(!vault.check_idle_timeout(10_000 + 10 * 60_000));

        let pw = RedactedSecret::from("Idle-Lock-Test-1!");
        vault.enable_master_password(&pw).unwrap();
        vault.touch_activity(100_000);

        // Backward clock skew safe
        assert!(!vault.check_idle_timeout(50_000));
        // Before 5 minutes (300_000 ms)
        assert!(!vault.check_idle_timeout(399_999));
        // Touch resets timer
        vault.touch_activity(350_000);
        assert!(!vault.check_idle_timeout(649_999));
        // Exactly at threshold -> locks
        assert!(vault.check_idle_timeout(650_000));
        assert!(!vault.is_unlocked());
        // Subsequent check returns false (already locked)
        assert!(!vault.check_idle_timeout(700_000));

        // Locked MasterPassword vault rejects idle timeout mutations without auth
        let meta_before = fs::read(root.join(VAULT_META_FILENAME)).unwrap();
        assert_eq!(
            vault.set_idle_lock_minutes(None).unwrap_err().code,
            ErrorCode::VaultLocked
        );
        assert_eq!(
            vault.set_idle_lock_minutes(Some(10)).unwrap_err().code,
            ErrorCode::VaultLocked
        );
        assert_eq!(
            fs::read(root.join(VAULT_META_FILENAME)).unwrap(),
            meta_before
        );

        // Unlocking restores ability to update idle timeout; Some(0) normalizes to None
        vault.unlock(&pw, 700_000).unwrap();
        let st = vault.set_idle_lock_minutes(Some(0)).unwrap();
        assert_eq!(st.idle_lock_minutes, None);
    }

    #[test]
    fn corruption_and_missing_key_detection() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        // Initialize valid Portable vault
        let _vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();

        let meta_backup = fs::read(root.join(VAULT_META_FILENAME)).unwrap();
        let key_backup = fs::read(root.join(VAULT_KEY_FILENAME)).unwrap();

        // Wrong 32-byte key -> dek_check_failed
        fs::write(root.join(VAULT_KEY_FILENAME), [0xAAu8; 32]).unwrap();
        let err = VaultManager::open(&root, RuntimeMode::Portable, "svc")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);

        // Truncated key -> invalid_vault_key_length
        fs::write(root.join(VAULT_KEY_FILENAME), [0xAAu8; 12]).unwrap();
        let err = VaultManager::open(&root, RuntimeMode::Portable, "svc")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);

        // Missing key -> missing_dek
        fs::remove_file(root.join(VAULT_KEY_FILENAME)).unwrap();
        let err = VaultManager::open(&root, RuntimeMode::Portable, "svc")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);

        // Corrupted vault.meta.json
        fs::write(root.join(VAULT_KEY_FILENAME), &key_backup).unwrap();
        fs::write(root.join(VAULT_META_FILENAME), b"{not valid json").unwrap();
        let err = VaultManager::open(&root, RuntimeMode::Portable, "svc")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);

        // Restore valid files -> opens cleanly again
        fs::write(root.join(VAULT_META_FILENAME), &meta_backup).unwrap();
        assert!(VaultManager::open(&root, RuntimeMode::Portable, "svc").is_ok());
    }

    #[test]
    fn keyring_account_is_stable_before_and_after_mkdir_on_symlinked_parent() {
        let tmp = TempDir::new().unwrap();
        let real_parent = tmp.path().join("real_parent");
        fs::create_dir_all(&real_parent).unwrap();

        #[cfg(unix)]
        let parent_for_vault = {
            let link_parent = tmp.path().join("link_parent");
            std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
            link_parent
        };
        #[cfg(not(unix))]
        let parent_for_vault = real_parent;

        let fresh_root = parent_for_vault.join("nested").join("fresh_data_root");
        assert!(!fresh_root.exists());

        let before = OsKeyringDekStorage::for_data_root("app.onigiri.browser", &fresh_root);
        fs::create_dir_all(&fresh_root).unwrap();
        let after = OsKeyringDekStorage::for_data_root("app.onigiri.browser", &fresh_root);

        assert_eq!(before.account(), after.account());
    }

    struct SharedMemoryDekStorage(std::sync::Arc<InMemoryDekStorage>);

    impl DekStorage for SharedMemoryDekStorage {
        fn load_dek(&self) -> Result<Option<SecretKey>, AppError> {
            self.0.load_dek()
        }
        fn store_dek(&self, dek: &SecretKey) -> Result<(), AppError> {
            self.0.store_dek(dek)
        }
        fn delete_dek(&self) -> Result<(), AppError> {
            self.0.delete_dek()
        }
        fn storage_kind(&self) -> VaultKeyStorage {
            self.0.storage_kind()
        }
    }

    #[test]
    fn missing_vault_meta_never_overwrites_existing_file_or_keyring_dek() {
        // Case 1: Portable vault with existing vault.key but deleted vault.meta.json
        let tmp_file = TempDir::new().unwrap();
        let root_file = tmp_file.path().to_path_buf();
        let vault_file =
            VaultManager::open(&root_file, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        let ct_file = vault_file
            .encrypt_string("do-not-clobber-file-dek")
            .unwrap();
        let meta_backup = fs::read(root_file.join(VAULT_META_FILENAME)).unwrap();
        let key_before = fs::read(root_file.join(VAULT_KEY_FILENAME)).unwrap();

        fs::remove_file(root_file.join(VAULT_META_FILENAME)).unwrap();
        let err = VaultManager::open(&root_file, RuntimeMode::Portable, "app.onigiri.browser")
            .err()
            .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("missing_vault_meta")
        );
        // Existing vault.key must remain byte-for-byte untouched
        assert_eq!(
            fs::read(root_file.join(VAULT_KEY_FILENAME)).unwrap(),
            key_before
        );
        // Restoring vault.meta.json recovers the ciphertext
        fs::write(root_file.join(VAULT_META_FILENAME), &meta_backup).unwrap();
        let recovered =
            VaultManager::open(&root_file, RuntimeMode::Portable, "app.onigiri.browser").unwrap();
        assert_eq!(
            recovered.decrypt_string(&ct_file).unwrap().expose_secret(),
            "do-not-clobber-file-dek"
        );

        // Case 2: Installed vault with existing InMemoryDekStorage DEK but deleted vault.meta.json
        let tmp_mem = TempDir::new().unwrap();
        let root_mem = tmp_mem.path().to_path_buf();
        let shared = std::sync::Arc::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring));
        let vault_mem = VaultManager::open_with_config(
            root_mem.clone(),
            RuntimeMode::Installed,
            Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(&shared))),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();
        let ct_mem = vault_mem
            .encrypt_string("do-not-clobber-keyring-dek")
            .unwrap();
        let meta_mem_backup = fs::read(root_mem.join(VAULT_META_FILENAME)).unwrap();
        let dek_before = shared.load_dek().unwrap().unwrap();

        fs::remove_file(root_mem.join(VAULT_META_FILENAME)).unwrap();
        let err = VaultManager::open_with_config(
            root_mem.clone(),
            RuntimeMode::Installed,
            Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(&shared))),
            None,
            fast_params(),
            2_000,
        )
        .err()
        .unwrap();
        assert_eq!(err.code, ErrorCode::VaultCorrupted);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("missing_vault_meta")
        );
        assert_eq!(
            shared.load_dek().unwrap().unwrap().as_slice(),
            dek_before.as_slice()
        );

        fs::write(root_mem.join(VAULT_META_FILENAME), &meta_mem_backup).unwrap();
        let recovered_mem = VaultManager::open_with_config(
            root_mem,
            RuntimeMode::Installed,
            Box::new(SharedMemoryDekStorage(shared)),
            None,
            fast_params(),
            3_000,
        )
        .unwrap();
        assert_eq!(
            recovered_mem
                .decrypt_string(&ct_mem)
                .unwrap()
                .expose_secret(),
            "do-not-clobber-keyring-dek"
        );
    }

    #[test]
    fn open_rejects_inconsistent_master_password_key_storage_and_invalid_idle_lock_bounds() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vault = VaultManager::open_with_config(
            root.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();
        let pw = RedactedSecret::from("Strong-Vault-Pass-1!");
        vault.enable_master_password(&pw).unwrap();

        let valid_meta: VaultMeta =
            serde_json::from_str(&fs::read_to_string(root.join(VAULT_META_FILENAME)).unwrap())
                .unwrap();

        // Inconsistent key_storage in MasterPassword mode must be rejected
        for bad_storage in [
            VaultKeyStorage::PortableFile,
            VaultKeyStorage::OsKeyring,
            VaultKeyStorage::FileFallback,
        ] {
            let mut tampered = valid_meta.clone();
            tampered.key_storage = bad_storage;
            fs::write(
                root.join(VAULT_META_FILENAME),
                serde_json::to_vec_pretty(&tampered).unwrap(),
            )
            .unwrap();
            let err = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Portable,
                Box::new(FileDekStorage::new(
                    root.join(VAULT_KEY_FILENAME),
                    VaultKeyStorage::PortableFile,
                )),
                None,
                fast_params(),
                2_000,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ErrorCode::VaultCorrupted);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("inconsistent_key_storage")
            );
        }

        // Out-of-bounds idle_lock_minutes (0 or > MAX_IDLE_LOCK_MINUTES) must be rejected
        for bad_minutes in [0u32, MAX_IDLE_LOCK_MINUTES + 1, 999_999] {
            let mut tampered = valid_meta.clone();
            tampered.idle_lock_minutes = Some(bad_minutes);
            fs::write(
                root.join(VAULT_META_FILENAME),
                serde_json::to_vec_pretty(&tampered).unwrap(),
            )
            .unwrap();
            let err = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Portable,
                Box::new(FileDekStorage::new(
                    root.join(VAULT_KEY_FILENAME),
                    VaultKeyStorage::PortableFile,
                )),
                None,
                fast_params(),
                2_000,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ErrorCode::VaultCorrupted);
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("invalid_idle_lock_minutes")
            );
        }
    }

    #[test]
    fn enable_and_disable_master_password_rollback_on_io_failure() {
        // 1. enable_master_password rolls back vault.meta.json if vault.key cannot be deleted
        let tmp_en = TempDir::new().unwrap();
        let root_en = tmp_en.path().to_path_buf();
        let vault_en = VaultManager::open_with_config(
            root_en.clone(),
            RuntimeMode::Portable,
            Box::new(FileDekStorage::new(
                root_en.join(VAULT_KEY_FILENAME),
                VaultKeyStorage::PortableFile,
            )),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();

        // Replace vault.key with a directory so fs::remove_file fails while vault.key.exists() == true
        fs::remove_file(root_en.join(VAULT_KEY_FILENAME)).unwrap();
        fs::create_dir(root_en.join(VAULT_KEY_FILENAME)).unwrap();

        let pw = RedactedSecret::from("Rollback-Test-Pass-1!");
        let err = vault_en.enable_master_password(&pw).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(vault_en.status().mode, VaultMode::Seamless);
        let disk_meta: VaultMeta =
            serde_json::from_str(&fs::read_to_string(root_en.join(VAULT_META_FILENAME)).unwrap())
                .unwrap();
        assert_eq!(disk_meta.mode, VaultMode::Seamless);

        // 2. disable_master_password rejects unreadable metadata before storing a seamless DEK
        let tmp_dis = TempDir::new().unwrap();
        let root_dis = tmp_dis.path().to_path_buf();
        let shared = std::sync::Arc::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring));
        let vault_dis = VaultManager::open_with_config(
            root_dis.clone(),
            RuntimeMode::Installed,
            Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(&shared))),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();
        vault_dis.enable_master_password(&pw).unwrap();
        assert!(shared.load_dek().unwrap().is_none());

        // Replace vault.meta.json with a directory so the revision check fails
        fs::remove_file(root_dis.join(VAULT_META_FILENAME)).unwrap();
        fs::create_dir(root_dis.join(VAULT_META_FILENAME)).unwrap();

        let err = vault_dis.disable_master_password(&pw).unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(vault_dis.status().mode, VaultMode::MasterPassword);
        assert!(shared.load_dek().unwrap().is_none());
    }

    #[cfg(unix)]
    struct DirModeRestoreGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for DirModeRestoreGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    #[cfg(unix)]
    #[test]
    fn disable_rolls_back_new_seamless_dek_on_metadata_write_failure() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let shared = std::sync::Arc::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring));
        let vault = VaultManager::open_with_config(
            root.to_owned(),
            RuntimeMode::Installed,
            Box::new(SharedMemoryDekStorage(shared.clone())),
            None,
            fast_params(),
            1_000,
        )
        .unwrap();
        let password = RedactedSecret::from("Synthetic-Rollback");
        vault.enable_master_password(&password).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = DirModeRestoreGuard(root.to_owned());
        let err = vault.disable_master_password(&password).unwrap_err();
        assert_eq!(
            err.params.get("operation").map(String::as_str),
            Some("write_temp_file")
        );
        assert_eq!(vault.status().mode, VaultMode::MasterPassword);
        assert!(shared.load_dek().unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn fresh_init_rolls_back_seamless_dek_when_persist_meta_fails() {
        use std::os::unix::fs::PermissionsExt;

        // Case 1: primary_storage (OsKeyring) is rolled back when persist_meta fails in 0o555 dir
        {
            let tmp = TempDir::new().unwrap();
            let root = tmp.path().join("readonly_primary_root");
            fs::create_dir_all(&root).unwrap();
            // Pre-create the stable lock so the injected failure still exercises rollback.
            drop(lock_vault_root(&root).unwrap());
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let _restore = DirModeRestoreGuard(root.clone());

            let shared_primary =
                std::sync::Arc::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring));
            let err = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Installed,
                Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(
                    &shared_primary,
                ))),
                None,
                fast_params(),
                1_000,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ErrorCode::IoError);
            assert!(
                shared_primary.load_dek().unwrap().is_none(),
                "fresh-init failure must roll back primary_storage DEK"
            );

            // Restore writable permissions -> Launch #2 must succeed cleanly
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let vault = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Installed,
                Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(
                    &shared_primary,
                ))),
                None,
                fast_params(),
                2_000,
            )
            .unwrap();
            assert!(shared_primary.load_dek().unwrap().is_some());
            let ct = vault.encrypt_string("recovered-launch-2-primary").unwrap();
            assert_eq!(
                vault.decrypt_string(&ct).unwrap().expose_secret(),
                "recovered-launch-2-primary"
            );
        }

        // Case 2: fallback_storage (FileFallback) is rolled back when persist_meta fails in 0o555 dir
        {
            let tmp = TempDir::new().unwrap();
            let root = tmp.path().join("readonly_fallback_root");
            fs::create_dir_all(&root).unwrap();
            drop(lock_vault_root(&root).unwrap());
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let _restore = DirModeRestoreGuard(root.clone());

            let shared_fallback =
                std::sync::Arc::new(InMemoryDekStorage::new(VaultKeyStorage::FileFallback));
            let err = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Installed,
                Box::new(InMemoryDekStorage::unavailable(VaultKeyStorage::OsKeyring)),
                Some(Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(
                    &shared_fallback,
                )))),
                fast_params(),
                1_000,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ErrorCode::IoError);
            assert!(
                shared_fallback.load_dek().unwrap().is_none(),
                "fresh-init failure must roll back fallback_storage DEK"
            );

            // Restore writable permissions -> Launch #2 must succeed cleanly
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let vault = VaultManager::open_with_config(
                root.clone(),
                RuntimeMode::Installed,
                Box::new(InMemoryDekStorage::unavailable(VaultKeyStorage::OsKeyring)),
                Some(Box::new(SharedMemoryDekStorage(std::sync::Arc::clone(
                    &shared_fallback,
                )))),
                fast_params(),
                2_000,
            )
            .unwrap();
            assert!(shared_fallback.load_dek().unwrap().is_some());
            let ct = vault.encrypt_string("recovered-launch-2-fallback").unwrap();
            assert_eq!(
                vault.decrypt_string(&ct).unwrap().expose_secret(),
                "recovered-launch-2-fallback"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_dek_storage_delete_dek_never_overwrites_symlink_target() {
        let tmp = TempDir::new().unwrap();
        let victim_path = tmp.path().join("victim_file.txt");
        let original_contents = b"CRITICAL_USER_DATA_DO_NOT_OVERWRITE_0123456789";
        fs::write(&victim_path, original_contents).unwrap();

        let key_link = tmp.path().join(VAULT_KEY_FILENAME);
        std::os::unix::fs::symlink(&victim_path, &key_link).unwrap();

        let storage = FileDekStorage::new(key_link.clone(), VaultKeyStorage::PortableFile);
        storage.delete_dek().unwrap();

        assert!(
            fs::symlink_metadata(&key_link).is_err(),
            "symlink itself must be removed"
        );
        assert_eq!(
            fs::read(&victim_path).unwrap().as_slice(),
            original_contents,
            "symlink target must remain 100% byte-for-byte untouched"
        );

        // Dangling symlink is also cleanly unlinked without error
        let dangling_link = tmp.path().join(VAULT_KEY_FILENAME);
        std::os::unix::fs::symlink(tmp.path().join("nonexistent_target_xyz"), &dangling_link)
            .unwrap();
        storage.delete_dek().unwrap();
        assert!(fs::symlink_metadata(&dangling_link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_dek_storage_delete_dek_preserves_key_when_rename_fails_in_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("ro_dir");
        fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join(VAULT_KEY_FILENAME);

        let storage = FileDekStorage::new(key_path.clone(), VaultKeyStorage::PortableFile);
        let original_dek = generate_random_key().unwrap();
        assert_ne!(*original_dek, [0u8; KEY_LEN]);
        storage.store_dek(&original_dek).unwrap();

        // Confirm vault.key itself is 0o600 writable while parent dir is locked to 0o555
        assert_eq!(
            fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = DirModeRestoreGuard(dir.clone());

        let err = storage.delete_dek().unwrap_err();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(err.code, ErrorCode::IoError);
        assert_eq!(
            err.params.get("operation").map(String::as_str),
            Some("rename_delete")
        );
        assert_eq!(
            fs::read(&key_path).unwrap().as_slice(),
            original_dek.as_slice(),
            "vault.key must remain 100% intact and unzeroed when rename fails"
        );
    }
}
