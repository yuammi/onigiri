//! Dual-core kernel release discovery (`Camoufox` & `Chromium`), resumable download,
//! SHA-256 verification, offline `.zip`/`.tar.zst` archive import, BYO local binary
//! registration, and multi-version isolation (`F017–F019`).

pub mod archive;
pub mod downloader;
pub mod manager;
pub mod provider;
pub mod release;

use std::error::Error as StdError;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cfm_domain::kernel_layout::{camoufox_layout_candidates, camoufox_legacy_layout};
use cfm_domain::models::{EngineKind, ProxyProtocol, ResolvedProxyUpstream, TargetOs};
use cfm_domain::{AppError, AppResult, BrandConfig, ErrorCode};
use cfm_storage::DataRootPaths;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use specta::Type;
use url::Url;
use zeroize::Zeroizing;

pub use archive::validate_contained_symlink_target;
pub use cfm_domain::kernel_layout::{
    is_camoufox_macos_app_bundle_name, strip_camoufox_release_prefix, KernelLayout,
    CAMOUFOX_MACOS_APP_BUNDLE_NAMES, CAMOUFOX_RELEASE_ASSET_PREFIXES,
};
pub use downloader::{
    validate_zip_entry_path, DownloadKernelRequest, DownloadResumeState, KernelDownloadRequest,
    KernelDownloader, KernelMeta, ProgressCallback,
};
pub use manager::{
    resolve_kernel_binary_path, resolve_kernel_binary_path_for_platform, KernelManager,
};
pub use provider::{
    detect_archive_format, ensure_windows_sxs_manifest, extract_dotted_quad_version,
    install_dir_name_for_engine, is_dotted_quad_version, parse_aliasmode_asset_name,
    parse_apostate_asset_name, parse_apostate_manifest, parse_chromium_major,
    parse_fingerprint_explain_chromium_version, parse_manifest_lock_chromium_version,
    validate_github_repo, ApostateAssetManifest, KernelArchiveFormat, KernelProvider,
    KernelProviderKind, ParsedKernelAsset,
};
pub use release::{
    KernelManifestUbo, ReleaseClient, ReleaseFetchOptions, RemoteKernelManifest,
    RemoteKernelRelease, RemoteKernelUbo, DEFAULT_GITHUB_API_BASE, ENV_GITHUB_API_BASE,
};

/// Supported CPU architectures for upstream Camoufox kernel archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum KernelArch {
    X86_64,
    Arm64,
    I686,
}

impl KernelArch {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
            Self::I686 => "i686",
        }
    }

    pub const fn host() -> Self {
        if cfg!(target_arch = "aarch64") {
            Self::Arm64
        } else if cfg!(target_arch = "x86") {
            Self::I686
        } else {
            Self::X86_64
        }
    }
}

const CHROMIUM_WINDOWS_LAYOUT: [KernelLayout; 1] = [KernelLayout {
    binary_rel_path: "chrome.exe",
    resources_rel_path: "",
    ubo_rel_subpath: "",
}];
const CHROMIUM_LINUX_LAYOUT: [KernelLayout; 1] = [KernelLayout {
    binary_rel_path: "chrome",
    resources_rel_path: "",
    ubo_rel_subpath: "",
}];
const CHROMIUM_MACOS_LAYOUT: [KernelLayout; 1] = [KernelLayout {
    binary_rel_path: "Chromium.app/Contents/MacOS/Chromium",
    resources_rel_path: "Chromium.app/Contents/Resources",
    ubo_rel_subpath: "",
}];

/// Target operating system + CPU architecture pair used to select and validate Camoufox archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub struct KernelPlatform {
    pub os: TargetOs,
    pub arch: KernelArch,
}

impl KernelPlatform {
    pub const fn new(os: TargetOs, arch: KernelArch) -> Self {
        Self { os, arch }
    }

    pub const fn current() -> Self {
        Self {
            os: TargetOs::host(),
            arch: KernelArch::host(),
        }
    }

    pub const fn os_key(&self) -> &'static str {
        match self.os {
            TargetOs::Windows => "win",
            TargetOs::Linux => "lin",
            TargetOs::Macos => "mac",
        }
    }

    pub const fn arch_key(&self) -> &'static str {
        self.arch.as_str()
    }

    pub fn platform_id(&self) -> String {
        format!("{}.{}", self.os_key(), self.arch_key())
    }

    /// Legacy (pre-`v159.0-beta.45`) relative POSIX path from a kernel root directory to the
    /// Camoufox executable. New code must probe [`Self::resolve_installed_layout_for_engine`]
    /// instead, which also accepts renamed Camoucat kernels.
    pub const fn binary_rel_path(&self) -> &'static str {
        camoufox_legacy_layout(self.os).binary_rel_path
    }

    /// Legacy relative POSIX path from a kernel root directory to the Camoufox resources directory.
    pub const fn resources_rel_path(&self) -> &'static str {
        camoufox_legacy_layout(self.os).resources_rel_path
    }

    /// Legacy relative POSIX path from a kernel root directory to the bundled uBlock Origin dir.
    pub const fn ubo_rel_subpath(&self) -> &'static str {
        camoufox_legacy_layout(self.os).ubo_rel_subpath
    }

    /// Ordered on-disk layout candidates for `engine_kind` on this platform.
    ///
    /// Camoufox: new Camoucat names first (`camoucat.exe` / `camoucat-bin` / `Camoucat.app`),
    /// legacy Camoufox names as fallback. Chromium: a single fixed layout.
    pub const fn layout_candidates_for_engine(
        &self,
        engine_kind: EngineKind,
    ) -> &'static [KernelLayout] {
        match engine_kind {
            EngineKind::Camoufox => camoufox_layout_candidates(self.os),
            EngineKind::Chromium => match self.os {
                TargetOs::Windows => &CHROMIUM_WINDOWS_LAYOUT,
                TargetOs::Linux => &CHROMIUM_LINUX_LAYOUT,
                TargetOs::Macos => &CHROMIUM_MACOS_LAYOUT,
            },
        }
    }

    /// Ordered executable candidates (relative POSIX paths) for `engine_kind`.
    pub fn binary_rel_path_candidates_for_engine(
        &self,
        engine_kind: EngineKind,
    ) -> Vec<&'static str> {
        self.layout_candidates_for_engine(engine_kind)
            .iter()
            .map(|layout| layout.binary_rel_path)
            .collect()
    }

    /// Probes `kernel_root` for the first layout candidate whose executable is a regular,
    /// non-symlinked file (every intermediate component must be a non-symlinked directory).
    /// New names win over legacy names when both are present.
    pub fn resolve_installed_layout_for_engine(
        &self,
        kernel_root: &Path,
        engine_kind: EngineKind,
    ) -> Option<KernelLayout> {
        self.layout_candidates_for_engine(engine_kind)
            .iter()
            .copied()
            .find(|layout| {
                downloader::verify_regular_rel_file_under(kernel_root, layout.binary_rel_path)
            })
    }

    /// Fixed (first-candidate) relative POSIX path to the executable for `engine_kind`.
    /// For Camoufox this is the legacy name; prefer [`Self::resolve_installed_layout_for_engine`].
    pub const fn binary_rel_path_for_engine(&self, engine_kind: EngineKind) -> &'static str {
        match engine_kind {
            EngineKind::Camoufox => self.binary_rel_path(),
            EngineKind::Chromium => {
                self.layout_candidates_for_engine(engine_kind)[0].binary_rel_path
            }
        }
    }

    /// Fixed relative POSIX path to the resources dir for `engine_kind` (legacy name for Camoufox).
    pub const fn resources_rel_path_for_engine(&self, engine_kind: EngineKind) -> &'static str {
        match engine_kind {
            EngineKind::Camoufox => self.resources_rel_path(),
            EngineKind::Chromium => {
                self.layout_candidates_for_engine(engine_kind)[0].resources_rel_path
            }
        }
    }

    /// Upstream Chromium release platform label (`windows-x64`, `macos-arm64`, `macos-x64`,
    /// `linux-x64`, `linux-arm64`), or `None` for unsupported architectures such as `i686`.
    pub const fn chromium_platform_id(&self) -> Option<&'static str> {
        match (self.os, self.arch) {
            (TargetOs::Windows, KernelArch::X86_64) => Some("windows-x64"),
            (TargetOs::Macos, KernelArch::Arm64) => Some("macos-arm64"),
            (TargetOs::Macos, KernelArch::X86_64) => Some("macos-x64"),
            (TargetOs::Linux, KernelArch::X86_64) => Some("linux-x64"),
            (TargetOs::Linux, KernelArch::Arm64) => Some("linux-arm64"),
            _ => None,
        }
    }
}

impl Default for KernelPlatform {
    fn default() -> Self {
        Self::current()
    }
}

/// Network proxy selection for kernel release discovery and downloads.
///
/// `ResolvedProxyUpstream` implements redacted `Debug`, ensuring proxy passwords
/// never appear in logs or panic output.
#[derive(Debug, Clone, Default)]
pub enum KernelProxyConfig {
    /// Respect OS / environment proxy configuration (`system-proxy`).
    #[default]
    System,
    /// Force direct connections bypassing any environment proxy variables.
    Direct,
    /// Route traffic strictly through a decrypted upstream proxy node (`socks5h://` for SOCKS5).
    Upstream(ResolvedProxyUpstream),
}

/// Validates a Camoufox kernel version string to guarantee safe single-segment filenames.
///
/// Rejects empty strings, whitespace, `.`, `..`, strings longer than 128 bytes,
/// leading/trailing `.`, leading `-`, and any character outside ASCII `[A-Za-z0-9._+-]`.
pub fn validate_kernel_version(version: &str) -> AppResult<&str> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "version")
            .with_param("reason", "invalid_version")
    };

    if version.is_empty()
        || version.len() > 128
        || version == "."
        || version == ".."
        || version.starts_with('.')
        || version.ends_with('.')
        || version.starts_with('-')
    {
        return Err(invalid());
    }

    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(invalid());
    }

    Ok(version)
}

/// Extracts the leading Firefox major version number from a Camoufox version or tag.
///
/// Examples:
/// - `"159.0-beta.43"` -> `Some(159)`
/// - `"v156.0.1-beta.36"` -> `Some(156)`
/// - `"font-bundle-v4"` -> `None`
pub fn parse_firefox_major(version: &str) -> Option<u32> {
    let trimmed = version.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let digits: String = stripped
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    let major = digits.parse::<u32>().ok()?;
    if major == 0 {
        return None;
    }
    Some(major)
}

/// Validates and lowercases a 64-character hexadecimal SHA-256 string.
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Parses a GitHub Release asset digest of the form `"sha256:<64-hex>"` (case-insensitive).
pub fn parse_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let prefix = trimmed.as_bytes().get(..7)?;
    if !prefix.eq_ignore_ascii_case(b"sha256:") {
        return None;
    }
    normalize_sha256_hex(&trimmed[7..])
}

/// Strips any userinfo (`username:password@`) from both the outer URL authority AND any
/// embedded `scheme://userinfo@host` URLs (raw or percent-encoded) inside mirror paths/queries
/// before placing the URL in logs, `.state.json`, or `AppError`.
pub fn redact_url_for_log(raw: &str) -> String {
    let outer_redacted = if let Ok(mut parsed) = Url::parse(raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        parsed.to_string()
    } else if let Some(scheme_pos) = raw.find("://") {
        let after_scheme = &raw[scheme_pos + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            format!("{}://{}", &raw[..scheme_pos], &after_scheme[at_pos + 1..])
        } else {
            raw.to_string()
        }
    } else {
        raw.to_string()
    };

    let raw_embedded_redacted = redact_embedded_raw_scheme_userinfo(&outer_redacted);
    redact_embedded_encoded_scheme_userinfo(&raw_embedded_redacted)
}

fn redact_embedded_raw_scheme_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;

    while let Some(rel_pos) = input[cursor..].find("://") {
        let delim_end = cursor + rel_pos + 3;
        out.push_str(&input[cursor..delim_end]);
        let rest = &input[delim_end..];
        let authority_end = rest
            .find(['/', '?', '#', '&', ' ', '\t', '\r', '\n'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            cursor = delim_end + at_pos + 1;
        } else {
            cursor = delim_end;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn redact_embedded_encoded_scheme_userinfo(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut scan = 0;

    while scan + 9 <= bytes.len() {
        if bytes[scan..scan + 9].eq_ignore_ascii_case(b"%3a%2f%2f") {
            let delim_end = scan + 9;
            out.push_str(&input[cursor..delim_end]);
            let rest = &input[delim_end..];
            let authority_end = find_encoded_authority_end(rest);
            let authority = &rest[..authority_end];

            let skip_len = find_last_encoded_or_raw_at_end(authority).unwrap_or(0);
            cursor = delim_end + skip_len;
            scan = cursor;
        } else {
            scan += 1;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn find_encoded_authority_end(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(
            bytes[i],
            b'/' | b'?' | b'#' | b'&' | b' ' | b'\t' | b'\r' | b'\n'
        ) {
            return i;
        }
        if i + 3 <= bytes.len() {
            let tri = &bytes[i..i + 3];
            if tri.eq_ignore_ascii_case(b"%2f")
                || tri.eq_ignore_ascii_case(b"%3f")
                || tri.eq_ignore_ascii_case(b"%23")
                || tri.eq_ignore_ascii_case(b"%26")
            {
                return i;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn find_last_encoded_or_raw_at_end(authority: &str) -> Option<usize> {
    let raw_end = authority.rfind('@').map(|idx| idx + 1);
    let enc_end = authority.rfind("%40").map(|idx| idx + 3);
    match (raw_end, enc_end) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn escape_percent_for_reqwest_basic_auth(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(raw.replace('%', "%25"))
}

pub(crate) fn format_host_for_uri(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

/// Builds a `reqwest::Client` using native OS TLS (`native-tls`, NEVER `rustls`/`aws-lc-rs`),
/// a brand-derived `User-Agent`, and redacted proxy configuration (`socks5h://` for SOCKS5).
///
/// Pass `request_timeout = None` for large streaming kernel downloads so slow transfers
/// are bounded by per-chunk idle timeouts rather than an overall request timeout.
pub fn build_http_client(
    proxy: &KernelProxyConfig,
    connect_timeout: Duration,
    request_timeout: Option<Duration>,
) -> AppResult<reqwest::Client> {
    let brand = BrandConfig::embedded();
    let user_agent = format!("{}/{}", brand.product_slug, env!("CARGO_PKG_VERSION"));

    let mut builder = reqwest::Client::builder()
        .tls_backend_native()
        .user_agent(user_agent)
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::limited(10));

    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }

    match proxy {
        KernelProxyConfig::System => {}
        KernelProxyConfig::Direct => {
            builder = builder.no_proxy();
        }
        KernelProxyConfig::Upstream(up) => {
            let host = up.host.trim();
            if host.is_empty() || up.port == 0 {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "proxy")
                    .with_param("reason", "invalid_proxy_upstream"));
            }

            let scheme = match up.protocol {
                ProxyProtocol::Http => "http",
                ProxyProtocol::Https => "https",
                // CRITICAL: socks5h forces remote DNS resolution on the proxy.
                ProxyProtocol::Socks5 => "socks5h",
            };
            let proxy_url = format!("{scheme}://{}:{}", format_host_for_uri(host), up.port);
            let mut req_proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|_| {
                    AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "proxy")
                        .with_param("reason", "invalid_proxy_url")
                })?
                .no_proxy(None);

            if up.username.is_some() || up.password.is_some() {
                let escaped_user =
                    escape_percent_for_reqwest_basic_auth(up.username.as_deref().unwrap_or(""));
                let escaped_pass =
                    escape_percent_for_reqwest_basic_auth(up.password.as_deref().unwrap_or(""));
                req_proxy = req_proxy.basic_auth(&escaped_user, &escaped_pass);
            }

            builder = builder.proxy(req_proxy);
        }
    }

    builder.build().map_err(|_| {
        AppError::new(ErrorCode::InternalError).with_param("detail", "http_client_init_failed")
    })
}

pub(crate) fn is_reqwest_proxy_auth_error(err: &reqwest::Error) -> bool {
    if err.status() == Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED) {
        return true;
    }

    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(source) = current {
        let msg = source.to_string().to_ascii_lowercase();
        if msg.contains("proxy authorization required")
            || msg.contains("407 proxy authentication required")
            || msg.contains("credentials not accepted")
            || msg.contains("does not support user/pass authentication")
        {
            return true;
        }
        current = source.source();
    }
    false
}

pub(crate) fn classify_reqwest_error(
    err: &reqwest::Error,
    proxy: &KernelProxyConfig,
    endpoint_redacted: &str,
) -> AppError {
    if is_reqwest_proxy_auth_error(err) {
        if let KernelProxyConfig::Upstream(up) = proxy {
            return AppError::new(ErrorCode::ProxyAuthFailed)
                .with_param("host", up.host.trim().to_string())
                .with_param("port", up.port.to_string());
        }
    }

    let reason = if err.is_timeout() {
        "timeout".to_string()
    } else if err.is_connect() {
        "connect_failed".to_string()
    } else if err.is_body() {
        "body_transfer_failed".to_string()
    } else if err.is_decode() {
        "decode_failed".to_string()
    } else if err.is_redirect() {
        "redirect_failed".to_string()
    } else if let Some(status) = err.status() {
        format!("http_{}", status.as_u16())
    } else {
        "request_failed".to_string()
    };

    AppError::new(ErrorCode::NetworkError)
        .with_param("endpoint", endpoint_redacted)
        .with_param("reason", reason)
}

pub(crate) fn io_error(operation: &str, path: &str) -> AppError {
    AppError::new(ErrorCode::IoError)
        .with_param("operation", operation)
        .with_param("path", path)
}

pub(crate) fn outside_data_root_error() -> AppError {
    AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "path")
        .with_param("reason", "outside_data_root")
}

/// Ensures `<DATA_ROOT>/kernels` exists, is NOT a symlink, and resolves strictly to `"kernels"`.
pub(crate) fn ensure_safe_kernels_dir(paths: &DataRootPaths) -> AppResult<PathBuf> {
    let kernels_dir = paths.kernels_dir();
    match fs::symlink_metadata(&kernels_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(outside_data_root_error());
            }
            if !meta.is_dir() {
                return Err(io_error("ensure_kernels_dir", "kernels"));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&kernels_dir)
                .map_err(|_| io_error("create_kernels_dir", "kernels"))?;
        }
        Err(_) => return Err(io_error("stat_kernels_dir", "kernels")),
    }

    let verified_rel = paths.to_relative_path(&kernels_dir)?;
    if verified_rel != "kernels" {
        return Err(outside_data_root_error());
    }

    Ok(kernels_dir)
}

/// Ensures `<DATA_ROOT>/kernels/.downloads` exists, is NOT a symlink, and resolves strictly to `"kernels/.downloads"`.
pub(crate) fn ensure_safe_downloads_dir(paths: &DataRootPaths) -> AppResult<PathBuf> {
    let kernels_dir = ensure_safe_kernels_dir(paths)?;
    let downloads_dir = kernels_dir.join(".downloads");

    match fs::symlink_metadata(&downloads_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(outside_data_root_error());
            }
            if !meta.is_dir() {
                return Err(io_error("ensure_downloads_dir", "kernels/.downloads"));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&downloads_dir)
                .map_err(|_| io_error("create_downloads_dir", "kernels/.downloads"))?;
        }
        Err(_) => return Err(io_error("stat_downloads_dir", "kernels/.downloads")),
    }

    let verified_rel = paths.to_relative_path(&downloads_dir)?;
    if verified_rel != "kernels/.downloads" {
        return Err(outside_data_root_error());
    }

    Ok(downloads_dir)
}

/// Rejects symlinks and special non-regular files (FIFO/dir/device) at `path`,
/// verifying canonical containment equals `expected_rel`.
pub(crate) fn verify_safe_regular_or_missing(
    paths: &DataRootPaths,
    path: &Path,
    expected_rel: &str,
) -> AppResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(outside_data_root_error());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(io_error("stat_file", expected_rel)),
    }

    let verified_rel = paths.to_relative_path(path)?;
    if verified_rel != expected_rel {
        return Err(outside_data_root_error());
    }

    Ok(())
}

/// Acquires an exclusive OS file lock on `<DATA_ROOT>/kernels/.kernel.lock`
/// with M1-grade symlink and non-regular-file containment validation.
pub(crate) fn lock_kernel_ops(paths: &DataRootPaths) -> AppResult<File> {
    let kernels_dir = ensure_safe_kernels_dir(paths)?;
    let lock_path = kernels_dir.join(".kernel.lock");
    let expected_rel = "kernels/.kernel.lock";

    verify_safe_regular_or_missing(paths, &lock_path, expected_rel)?;

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| io_error("open_kernel_lock", expected_rel))?;

    verify_safe_regular_or_missing(paths, &lock_path, expected_rel)?;

    file.lock()
        .map_err(|_| io_error("lock_kernel_ops", expected_rel))?;
    Ok(file)
}

/// Acquires a non-blocking exclusive OS file lock on `<DATA_ROOT>/kernels/.downloads/<version>.lock`
/// so concurrent downloads of the exact same version fail fast without corrupting `.part`.
pub(crate) fn try_lock_version_download(paths: &DataRootPaths, version: &str) -> AppResult<File> {
    validate_kernel_version(version)?;
    let downloads_dir = ensure_safe_downloads_dir(paths)?;
    let lock_name = format!("{version}.lock");
    let lock_path = downloads_dir.join(&lock_name);
    let expected_rel = format!("kernels/.downloads/{lock_name}");

    verify_safe_regular_or_missing(paths, &lock_path, &expected_rel)?;

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| io_error("open_download_lock", &expected_rel))?;

    verify_safe_regular_or_missing(paths, &lock_path, &expected_rel)?;

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "version")
            .with_param("reason", "download_in_progress")),
        Err(std::fs::TryLockError::Error(_)) => Err(io_error("lock_download", &expected_rel)),
    }
}

/// Validates that a stored kernel `dir_rel_path` strictly addresses a direct child directory
/// under `kernels/` (e.g. `"kernels/camoufox-159.0-beta.43"`), blocking `"kernels"` itself,
/// reserved dot entries, nested paths, or traversal segments.
pub(crate) fn validate_kernel_dir_rel_path(dir_rel_path: &str) -> AppResult<&str> {
    let mut parts = dir_rel_path.split('/');
    let Some(first) = parts.next() else {
        return Err(outside_data_root_error());
    };
    let Some(second) = parts.next() else {
        return Err(outside_data_root_error());
    };
    if parts.next().is_some()
        || first != "kernels"
        || second.is_empty()
        || second == "."
        || second == ".."
        || second.starts_with('.')
        || second.contains('\\')
        || second.contains(':')
        || second.contains('\0')
    {
        return Err(outside_data_root_error());
    }
    Ok(dir_rel_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_validation_and_firefox_major_parsing() {
        assert!(validate_kernel_version("159.0-beta.43").is_ok());
        assert!(validate_kernel_version("156.0.1-beta.36").is_ok());
        assert!(validate_kernel_version("159.0+build_1").is_ok());

        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-flag",
            "../escape",
            "159/0",
            "159\\0",
            "C:159.0",
            "159.0 beta",
            "159.0\0",
            "159.0.",
        ] {
            let err = validate_kernel_version(bad).expect_err("must reject invalid version");
            assert_eq!(err.code, ErrorCode::ValidationFailed);
        }

        assert_eq!(parse_firefox_major("159.0-beta.43"), Some(159));
        assert_eq!(parse_firefox_major("v156.0.1-beta.36"), Some(156));
        assert_eq!(parse_firefox_major("V140"), Some(140));
        assert_eq!(parse_firefox_major("0.1"), None);
        assert_eq!(parse_firefox_major("font-bundle-v4"), None);
    }

    #[test]
    fn parse_sha256_digest_handles_multibyte_utf8_without_panicking() {
        let valid_upper = format!("SHA256:{}", "AB".repeat(32));
        assert_eq!(parse_sha256_digest(&valid_upper), Some("ab".repeat(32)));

        for evil in [
            "sha256：aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "🔥🔥🔥",
            "中文测试",
            "a中文test",
            "\u{FEFF}中文测试",
            "\u{FEFF}a中文测试",
            "sha256:",
            "",
        ] {
            assert_eq!(
                parse_sha256_digest(evil),
                None,
                "must degrade cleanly on {evil:?}"
            );
        }
    }

    #[test]
    fn redact_url_strips_outer_and_embedded_mirror_credentials_without_corrupting_paths() {
        let redacted = redact_url_for_log("https://alice:S3cr3t!Pass@mirror.example.com:8443/api");
        assert!(!redacted.contains("S3cr3t!Pass"));
        assert!(!redacted.contains("alice"));
        assert!(redacted.contains("mirror.example.com:8443/api"));

        let malformed = redact_url_for_log("http://bob:HiddenPw99@not a valid host/path");
        assert!(!malformed.contains("HiddenPw99"));
        assert!(!malformed.contains("bob"));

        // Prefix mirror wrapping raw embedded credentials
        let prefix = redact_url_for_log(
            "https://outer:OUTER_PW@mirror.example.com/ghproxy/https://ghuser:EMBEDDED_SECRET_999@github.com/daijro/camoufox/file.zip",
        );
        assert!(!prefix.contains("OUTER_PW"));
        assert!(!prefix.contains("EMBEDDED_SECRET_999"));
        assert!(!prefix.contains("ghuser"));
        assert_eq!(
            prefix,
            "https://mirror.example.com/ghproxy/https://github.com/daijro/camoufox/file.zip"
        );

        // Template mirror wrapping raw embedded credentials in query
        let tpl_raw = redact_url_for_log(
            "https://mirror.example.com/tpl?u=https://ghuser:TPL_SECRET@github.com/file.zip&k=1",
        );
        assert!(!tpl_raw.contains("TPL_SECRET"));
        assert!(!tpl_raw.contains("ghuser"));
        assert_eq!(
            tpl_raw,
            "https://mirror.example.com/tpl?u=https://github.com/file.zip&k=1"
        );

        // Template mirror wrapping percent-encoded embedded credentials (upper & lower hex)
        let tpl_enc_upper = redact_url_for_log(
            "https://mirror.example.com/tpl?u=https%3A%2F%2Fghuser%3AENC_SECRET%40github.com%2Ffile.zip&k=1",
        );
        assert!(!tpl_enc_upper.contains("ENC_SECRET"));
        assert!(!tpl_enc_upper.contains("ghuser"));
        assert_eq!(
            tpl_enc_upper,
            "https://mirror.example.com/tpl?u=https%3A%2F%2Fgithub.com%2Ffile.zip&k=1"
        );

        let tpl_enc_lower = redact_url_for_log(
            "https://mirror.example.com/tpl?u=https%3a%2f%2fghuser%3aENC_LOW%40github.com%2ffile.zip&k=1",
        );
        assert!(!tpl_enc_lower.contains("ENC_LOW"));
        assert!(!tpl_enc_lower.contains("ghuser"));
        assert_eq!(
            tpl_enc_lower,
            "https://mirror.example.com/tpl?u=https%3a%2f%2fgithub.com%2ffile.zip&k=1"
        );

        // Normal paths/queries containing `@` outside embedded URL authorities MUST stay intact.
        let benign =
            "https://mirror.example.com/users/alice@example.com/repo?email=bob@example.com";
        assert_eq!(redact_url_for_log(benign), benign);

        let benign_embedded =
            "https://mirror.example.com/ghproxy/https://github.com/owner/repo?email=bob@example.com";
        assert_eq!(redact_url_for_log(benign_embedded), benign_embedded);
    }

    #[test]
    fn proxy_config_builds_http_https_and_socks5h_clients_without_leaking_secret() {
        let secret = "CFM_KERNEL_SECRET_PW_42%20%25%FF";
        for protocol in [
            ProxyProtocol::Http,
            ProxyProtocol::Https,
            ProxyProtocol::Socks5,
        ] {
            let up = ResolvedProxyUpstream {
                protocol,
                host: "::1".to_string(),
                port: 1080,
                username: Some("alice%20%25".to_string()),
                password: Some(secret.to_string()),
            };
            let cfg = KernelProxyConfig::Upstream(up);
            let dbg = format!("{cfg:?}");
            assert!(!dbg.contains(secret));
            assert!(dbg.contains("[REDACTED]"));

            let client =
                build_http_client(&cfg, Duration::from_secs(5), None).expect("client should build");
            drop(client);
        }
    }

    #[tokio::test]
    async fn build_http_client_preserves_percent_encoded_proxy_credentials_verbatim() {
        use data_encoding::BASE64;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let expected_user = "alice%20%25%FF@corp";
        let expected_pass = "p:a%20s%251%FF@中";
        let expected_auth = format!(
            "Basic {}",
            BASE64.encode(format!("{expected_user}:{expected_pass}").as_bytes())
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let expected_auth_c = expected_auth.clone();

        let handle = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let auth_hdr = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string());
            let resp = if auth_hdr.as_deref() == Some(expected_auth_c.as_str()) {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
            } else {
                "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let cfg = KernelProxyConfig::Upstream(ResolvedProxyUpstream {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: Some(expected_user.to_string()),
            password: Some(expected_pass.to_string()),
        });
        let client = build_http_client(&cfg, Duration::from_secs(5), Some(Duration::from_secs(5)))
            .expect("client builds");
        let resp = client
            .get("http://example.invalid/check")
            .send()
            .await
            .expect("proxied request succeeds");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "OK");

        handle.abort();
    }
}
