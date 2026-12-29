use std::fs::{self, OpenOptions};
use std::path::{Component, Path, PathBuf};

use cfm_domain::error::{AppError, ErrorCode};
use cfm_domain::models::RuntimeMode;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    Windows,
    Macos,
    Linux,
}

impl HostPlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

/// Injectable environment snapshot for deterministic, race-free `DataRootResolver`
/// resolution across all 3 priority tiers and all 3 desktop OS platforms.
#[derive(Debug, Clone)]
pub struct ResolveEnv {
    pub platform: HostPlatform,
    pub exe_dir: PathBuf,
    pub cli_data_dir: Option<PathBuf>,
    pub env_cfm_data_dir: Option<String>,
    pub local_app_data: Option<String>,
    pub xdg_data_home: Option<String>,
    pub home_dir: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl ResolveEnv {
    pub fn from_process(
        cli_data_dir: Option<PathBuf>,
        exe_dir_override: Option<PathBuf>,
    ) -> Result<Self, AppError> {
        let exe_dir = match exe_dir_override {
            Some(dir) => dir,
            None => {
                let exe = std::env::current_exe().map_err(|_| {
                    AppError::new(ErrorCode::DataRootUnwritable).with_param("path", "<current_exe>")
                })?;
                exe.parent().map(Path::to_path_buf).ok_or_else(|| {
                    AppError::new(ErrorCode::DataRootUnwritable)
                        .with_param("path", exe.display().to_string())
                })?
            }
        };

        let home_dir = non_empty_env("HOME").or_else(|| non_empty_env("USERPROFILE"));

        Ok(Self {
            platform: HostPlatform::current(),
            exe_dir,
            cli_data_dir,
            env_cfm_data_dir: non_empty_env("CFM_DATA_DIR"),
            local_app_data: non_empty_env("LOCALAPPDATA"),
            xdg_data_home: non_empty_env("XDG_DATA_HOME"),
            home_dir,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDataRoot {
    pub root: PathBuf,
    pub mode: RuntimeMode,
}

pub struct DataRootResolver;

impl DataRootResolver {
    /// Resolves `<DATA_ROOT>` strictly following the 3-tier priority:
    /// 1. Portable Mode: `<exe_dir>/portable.flag` exists OR `<exe_dir>/data/` is a directory.
    /// 2. Explicit Override: `--data-dir` CLI flag > `CFM_DATA_DIR` environment variable.
    /// 3. OS Installed Default using `data_dir_name` from `BrandConfig`.
    pub fn resolve(env: &ResolveEnv, data_dir_name: &str) -> Result<ResolvedDataRoot, AppError> {
        if data_dir_name.trim().is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "data_dir_name")
                .with_param("reason", "empty"));
        }

        // Priority 1: Portable Mode (always beats --data-dir and CFM_DATA_DIR)
        let portable_flag = env.exe_dir.join("portable.flag");
        let portable_data = env.exe_dir.join("data");
        if portable_flag.exists() || portable_data.is_dir() {
            return Ok(ResolvedDataRoot {
                root: portable_data,
                mode: RuntimeMode::Portable,
            });
        }

        // Priority 2: Explicit override (--data-dir > CFM_DATA_DIR)
        if let Some(cli) = env.cli_data_dir.as_ref().filter(|p| {
            !p.as_os_str().is_empty() && p.to_str().is_none_or(|s| !s.trim().is_empty())
        }) {
            return Ok(ResolvedDataRoot {
                root: cli.clone(),
                mode: RuntimeMode::Installed,
            });
        }

        if let Some(env_dir) = env
            .env_cfm_data_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(ResolvedDataRoot {
                root: PathBuf::from(env_dir),
                mode: RuntimeMode::Installed,
            });
        }

        // Priority 3: OS Installed default
        let root =
            match env.platform {
                HostPlatform::Windows => {
                    if let Some(lad) = env
                        .local_app_data
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        PathBuf::from(lad).join(data_dir_name)
                    } else if let Some(home) = env
                        .home_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        PathBuf::from(home)
                            .join("AppData")
                            .join("Local")
                            .join(data_dir_name)
                    } else {
                        return Err(AppError::new(ErrorCode::DataRootUnwritable)
                            .with_param("path", "%LOCALAPPDATA%"));
                    }
                }
                HostPlatform::Macos => {
                    if let Some(home) = env
                        .home_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        PathBuf::from(home)
                            .join("Library")
                            .join("Application Support")
                            .join(data_dir_name)
                    } else {
                        return Err(AppError::new(ErrorCode::DataRootUnwritable)
                            .with_param("path", "$HOME"));
                    }
                }
                HostPlatform::Linux => {
                    if let Some(xdg) = env
                        .xdg_data_home
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        PathBuf::from(xdg).join(data_dir_name)
                    } else if let Some(home) = env
                        .home_dir
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        PathBuf::from(home)
                            .join(".local")
                            .join("share")
                            .join(data_dir_name)
                    } else {
                        return Err(AppError::new(ErrorCode::DataRootUnwritable)
                            .with_param("path", "$HOME"));
                    }
                }
            };

        Ok(ResolvedDataRoot {
            root,
            mode: RuntimeMode::Installed,
        })
    }

    pub fn resolve_default(
        cli_data_dir: Option<PathBuf>,
        exe_dir_override: Option<PathBuf>,
        data_dir_name: &str,
    ) -> Result<ResolvedDataRoot, AppError> {
        let env = ResolveEnv::from_process(cli_data_dir, exe_dir_override)?;
        Self::resolve(&env, data_dir_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataRootPaths {
    root: PathBuf,
}

impl DataRootPaths {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn db_dir(&self) -> PathBuf {
        self.root.join("db")
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_dir().join("manager.db")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.db_dir().join("backups")
    }

    pub fn trash_lock_path(&self) -> PathBuf {
        self.db_dir().join(".trash.lock")
    }

    pub fn backup_lock_path(&self) -> PathBuf {
        self.db_dir().join(".backup.lock")
    }

    pub fn extensions_lock_path(&self) -> PathBuf {
        self.db_dir().join(".extensions.lock")
    }

    pub fn vault_meta_path(&self) -> PathBuf {
        self.root.join("vault.meta.json")
    }

    pub fn vault_key_path(&self) -> PathBuf {
        self.root.join("vault.key")
    }

    pub fn kernels_dir(&self) -> PathBuf {
        self.root.join("kernels")
    }

    pub fn geoip_dir(&self) -> PathBuf {
        self.root.join("geoip")
    }

    pub fn geoip_mmdb_path(&self) -> PathBuf {
        self.geoip_dir().join("geoip.mmdb")
    }

    pub fn extensions_dir(&self) -> PathBuf {
        self.root.join("extensions")
    }

    pub fn extension_dir(&self, id: Uuid) -> PathBuf {
        self.extensions_dir().join(id.to_string())
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }

    pub fn profile_dir(&self, id: Uuid) -> PathBuf {
        self.profiles_dir().join(id.to_string())
    }

    pub fn profile_browser_data_dir(&self, id: Uuid) -> PathBuf {
        self.profile_dir(id).join("browser_data")
    }

    pub fn profile_lock_path(&self, id: Uuid) -> PathBuf {
        self.profile_dir(id).join("profile.lock")
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.root.join("trash")
    }

    pub fn trash_profile_dir(&self, id: Uuid) -> PathBuf {
        self.trash_dir().join(id.to_string())
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Creates the core `<DATA_ROOT>` directory layout and runs a real create-and-delete
    /// write probe to verify the root directory is genuinely writable.
    ///
    /// `db/backups` is created best-effort after `db/` and the write probe succeed so an
    /// obstructed or unwritable backup directory does not abort app startup or healthy DB
    /// reads and instead lets [`crate::backup::BackupManager`] surface
    /// `ErrorCode::BackupFailed` (`reason = "create_backups_dir"`).
    pub fn ensure_layout(&self) -> Result<(), AppError> {
        let unwritable = || {
            AppError::new(ErrorCode::DataRootUnwritable)
                .with_param("path", self.root.display().to_string())
        };

        let dirs = [
            self.root.clone(),
            self.db_dir(),
            self.kernels_dir(),
            self.geoip_dir(),
            self.extensions_dir(),
            self.profiles_dir(),
            self.trash_dir(),
            self.logs_dir(),
        ];

        for dir in &dirs {
            fs::create_dir_all(dir).map_err(|_| unwritable())?;
        }

        let probe_path = self.root.join(format!(
            ".cfm_write_probe_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let probe_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path)
            .map_err(|_| unwritable())?;
        drop(probe_file);
        fs::remove_file(&probe_path).map_err(|_| unwritable())?;

        if let Err(err) = fs::create_dir_all(self.backups_dir()) {
            tracing::warn!(
                target: "cfm_storage::paths",
                error = %err,
                "best-effort creation of db/backups failed during ensure_layout"
            );
        }

        Ok(())
    }

    /// Converts an absolute path inside `<DATA_ROOT>` into a portable POSIX `/` relative path,
    /// defeating direct and ancestor symlink escapes outside `<DATA_ROOT>`.
    pub fn to_relative_path(&self, path: &Path) -> Result<String, AppError> {
        let outside_err = || {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "outside_data_root")
        };
        let traversal_err = || {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "path_traversal")
        };

        // Reject lexical `..` traversal components before any filesystem canonicalization
        // could fold them back inside `<DATA_ROOT>`.
        let check_part = path.strip_prefix(&self.root).unwrap_or(path);
        if check_part
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(traversal_err());
        }

        let stripped = if path.symlink_metadata().is_ok() {
            let canon_root = fs::canonicalize(&self.root).map_err(|_| outside_err())?;
            let canon_path = fs::canonicalize(path).map_err(|_| outside_err())?;
            canon_path
                .strip_prefix(&canon_root)
                .map(Path::to_path_buf)
                .map_err(|_| outside_err())?
        } else {
            let mut ancestor = path.to_path_buf();
            let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
            let mut found_existing_ancestor = false;

            loop {
                if ancestor.symlink_metadata().is_ok() {
                    found_existing_ancestor = true;
                    break;
                }
                let tail = match ancestor.components().next_back() {
                    Some(Component::Normal(seg)) => Some(seg.to_os_string()),
                    Some(Component::CurDir) => None,
                    Some(Component::ParentDir) => return Err(traversal_err()),
                    Some(Component::RootDir | Component::Prefix(_)) | None => break,
                };
                if let Some(seg) = tail {
                    missing_tail.push(seg);
                }
                if !ancestor.pop() {
                    break;
                }
            }

            if self.root.symlink_metadata().is_ok() {
                if !found_existing_ancestor {
                    return Err(outside_err());
                }
                let canon_root = fs::canonicalize(&self.root).map_err(|_| outside_err())?;
                let canon_ancestor = fs::canonicalize(&ancestor).map_err(|_| outside_err())?;
                let mut rel = canon_ancestor
                    .strip_prefix(&canon_root)
                    .map(Path::to_path_buf)
                    .map_err(|_| outside_err())?;
                for seg in missing_tail.into_iter().rev() {
                    rel.push(seg);
                }
                rel
            } else {
                path.strip_prefix(&self.root)
                    .map(Path::to_path_buf)
                    .map_err(|_| outside_err())?
            }
        };

        let mut parts = Vec::new();
        for comp in stripped.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| {
                        AppError::new(ErrorCode::ValidationFailed)
                            .with_param("field", "path")
                            .with_param("reason", "invalid_utf8")
                    })?;
                    if s.contains('/') || s.contains('\\') || s.contains('\0') || s.contains(':') {
                        return Err(traversal_err());
                    }
                    parts.push(s.to_string());
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(traversal_err());
                }
            }
        }

        if parts.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "empty_relative_path"));
        }

        Ok(parts.join("/"))
    }

    /// Resolves a portable POSIX `/` relative path under `<DATA_ROOT>`, rejecting all
    /// cross-platform traversal vectors (`..`, `.`, `\`, leading `/`, `:`, `//`, `\0`).
    pub fn resolve_relative_path(&self, rel: &str) -> Result<PathBuf, AppError> {
        let traversal_err = || {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "path")
                .with_param("reason", "path_traversal")
        };

        if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
            return Err(traversal_err());
        }

        let mut resolved = self.root.clone();
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
                return Err(traversal_err());
            }
            resolved.push(seg);
        }

        Ok(resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn base_env(platform: HostPlatform, exe_dir: PathBuf) -> ResolveEnv {
        ResolveEnv {
            platform,
            exe_dir,
            cli_data_dir: None,
            env_cfm_data_dir: None,
            local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
            xdg_data_home: Some("/home/alice/.xdg-data".into()),
            home_dir: Some("/home/alice".into()),
        }
    }

    #[test]
    fn portable_flag_beats_cli_and_env_overrides() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("portable.flag"), b"").unwrap();

        let mut env = base_env(HostPlatform::Linux, tmp.path().to_path_buf());
        env.cli_data_dir = Some(PathBuf::from("/cli/override"));
        env.env_cfm_data_dir = Some("/env/override".into());

        let resolved = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(resolved.mode, RuntimeMode::Portable);
        assert_eq!(resolved.root, tmp.path().join("data"));
    }

    #[test]
    fn portable_data_dir_triggers_portable_mode_without_flag() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir(tmp.path().join("data")).unwrap();

        let env = base_env(HostPlatform::Windows, tmp.path().to_path_buf());
        let resolved = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(resolved.mode, RuntimeMode::Portable);
        assert_eq!(resolved.root, tmp.path().join("data"));
    }

    #[test]
    fn cli_beats_env_and_empty_env_falls_through_to_os_default() {
        let tmp = TempDir::new().unwrap();

        // CLI > ENV
        let mut env = base_env(HostPlatform::Linux, tmp.path().to_path_buf());
        env.cli_data_dir = Some(PathBuf::from("/custom/cli"));
        env.env_cfm_data_dir = Some("/custom/env".into());
        let r1 = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(r1.mode, RuntimeMode::Installed);
        assert_eq!(r1.root, PathBuf::from("/custom/cli"));

        // ENV > OS default
        env.cli_data_dir = None;
        let r2 = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(r2.mode, RuntimeMode::Installed);
        assert_eq!(r2.root, PathBuf::from("/custom/env"));

        // Whitespace-only CLI falls through to ENV
        env.cli_data_dir = Some(PathBuf::from("   \t\n "));
        let r2_ws = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(r2_ws.mode, RuntimeMode::Installed);
        assert_eq!(r2_ws.root, PathBuf::from("/custom/env"));

        // Empty ENV falls through to OS default
        env.cli_data_dir = None;
        env.env_cfm_data_dir = Some("   ".into());
        let r3 = DataRootResolver::resolve(&env, "Onigiri").unwrap();
        assert_eq!(r3.mode, RuntimeMode::Installed);
        assert_eq!(r3.root, PathBuf::from("/home/alice/.xdg-data/Onigiri"));
    }

    #[test]
    fn os_installed_defaults_cover_windows_macos_linux_and_fallbacks() {
        let tmp = TempDir::new().unwrap();

        // Windows LOCALAPPDATA
        let win = base_env(HostPlatform::Windows, tmp.path().to_path_buf());
        assert_eq!(
            DataRootResolver::resolve(&win, "CustomBrand").unwrap().root,
            PathBuf::from(r"C:\Users\Alice\AppData\Local").join("CustomBrand")
        );

        // Windows fallback to home_dir/AppData/Local
        let mut win_fb = win.clone();
        win_fb.local_app_data = None;
        win_fb.home_dir = Some(r"C:\Users\Bob".into());
        assert_eq!(
            DataRootResolver::resolve(&win_fb, "CustomBrand")
                .unwrap()
                .root,
            PathBuf::from(r"C:\Users\Bob")
                .join("AppData")
                .join("Local")
                .join("CustomBrand")
        );

        // macOS
        let mac = base_env(HostPlatform::Macos, tmp.path().to_path_buf());
        assert_eq!(
            DataRootResolver::resolve(&mac, "CustomBrand").unwrap().root,
            PathBuf::from("/home/alice/Library/Application Support/CustomBrand")
        );

        // Linux XDG fallback to ~/.local/share
        let mut linux = base_env(HostPlatform::Linux, tmp.path().to_path_buf());
        linux.xdg_data_home = Some("".into());
        assert_eq!(
            DataRootResolver::resolve(&linux, "CustomBrand")
                .unwrap()
                .root,
            PathBuf::from("/home/alice/.local/share/CustomBrand")
        );
    }

    #[test]
    fn ensure_layout_creates_subdirs_and_detects_unwritable_root() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("root"));
        paths.ensure_layout().unwrap();

        assert!(paths.db_dir().is_dir());
        assert!(paths.backups_dir().is_dir());
        assert!(paths.kernels_dir().is_dir());
        assert!(paths.geoip_dir().is_dir());
        assert!(paths.extensions_dir().is_dir());
        assert!(paths.profiles_dir().is_dir());
        assert!(paths.trash_dir().is_dir());
        assert!(paths.logs_dir().is_dir());
        assert_eq!(paths.trash_lock_path(), paths.db_dir().join(".trash.lock"));
        assert_eq!(
            paths.backup_lock_path(),
            paths.db_dir().join(".backup.lock")
        );

        // Blocking root path with a regular file fails cleanly with DataRootUnwritable
        let blocked_root = tmp.path().join("blocked_file");
        fs::write(&blocked_root, b"not a dir").unwrap();
        let bad_paths = DataRootPaths::new(blocked_root);
        let err = bad_paths.ensure_layout().unwrap_err();
        assert_eq!(err.code, ErrorCode::DataRootUnwritable);
    }

    #[test]
    fn ensure_layout_tolerates_obstructed_backups_dir_so_backup_manager_reports_backup_failed() {
        use std::sync::Arc;

        use crate::backup::BackupManager;
        use crate::db::Database;

        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().join("root"));
        fs::create_dir_all(paths.db_dir()).unwrap();
        // Block db/backups with a regular file before startup layout check
        fs::write(paths.backups_dir(), b"blocked_not_a_dir").unwrap();

        // ensure_layout must succeed and leave the live DB accessible
        paths.ensure_layout().unwrap();
        assert!(paths.db_dir().is_dir());
        assert!(paths.profiles_dir().is_dir());
        assert!(paths.logs_dir().is_dir());
        assert!(paths.backups_dir().is_file());

        let db = Arc::new(Database::open(&paths.db_path()).unwrap());
        let bm = BackupManager::new(paths.clone(), db);

        let err = bm.create_backup_now().unwrap_err();
        assert_eq!(err.code, ErrorCode::BackupFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("create_backups_dir")
        );

        // list_backups handles a file at db/backups gracefully without panicking
        let list_err = bm.list_backups().unwrap_err();
        assert_eq!(list_err.code, ErrorCode::BackupFailed);
    }

    #[test]
    fn relative_path_round_trip_and_traversal_rejection() {
        let tmp = TempDir::new().unwrap();
        let paths = DataRootPaths::new(tmp.path().to_path_buf());
        paths.ensure_layout().unwrap();

        let target = paths
            .db_dir()
            .join("backups")
            .join("manager-20261203-190000.db");
        let rel = paths.to_relative_path(&target).unwrap();
        assert_eq!(rel, "db/backups/manager-20261203-190000.db");

        let resolved = paths.resolve_relative_path(&rel).unwrap();
        assert_eq!(resolved, target);

        // Outside root rejected
        assert_eq!(
            paths
                .to_relative_path(Path::new("/etc/passwd"))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );

        // Traversal & cross-platform attacks rejected
        for bad in [
            "",
            "../secret",
            "db/../../etc/passwd",
            "/etc/passwd",
            r"C:\evil.txt",
            "C:evil.txt",
            r"a\b",
            "a//b",
            "a/./b",
            "a/b/",
            "bad\0null",
            // Nested Windows drive-prefix traversal attacks
            "profiles/D:/Windows/System32",
            "profiles/C:evil",
            "a/D:",
        ] {
            assert_eq!(
                paths.resolve_relative_path(bad).unwrap_err().code,
                ErrorCode::ValidationFailed,
                "expected traversal rejection for {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn to_relative_path_rejects_direct_dangling_and_ancestor_symlink_escapes() {
        let tmp = TempDir::new().unwrap();
        let data_root = tmp.path().join("data_root");
        let paths = DataRootPaths::new(data_root);
        paths.ensure_layout().unwrap();

        let outside_file = tmp.path().join("outside_secret.txt");
        fs::write(&outside_file, b"TOP_SECRET").unwrap();
        let outside_dir = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();

        // 1. Direct symlink pointing to a file outside <DATA_ROOT>
        let file_escape = paths.profiles_dir().join("escape_file_link");
        std::os::unix::fs::symlink(&outside_file, &file_escape).unwrap();
        let err = paths.to_relative_path(&file_escape).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // 2. Non-existent child under a symlinked directory pointing outside <DATA_ROOT>
        let dir_escape = paths.profiles_dir().join("escape_dir_link");
        std::os::unix::fs::symlink(&outside_dir, &dir_escape).unwrap();
        let nested_new = dir_escape.join("sub").join("newfile.txt");
        let err = paths.to_relative_path(&nested_new).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );

        // 3. Dangling symlink inside <DATA_ROOT>
        let dangling = paths.profiles_dir().join("dangling_link");
        std::os::unix::fs::symlink(tmp.path().join("does_not_exist"), &dangling).unwrap();
        assert_eq!(
            paths.to_relative_path(&dangling).unwrap_err().code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            paths
                .to_relative_path(&dangling.join("child.txt"))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
    }
}
