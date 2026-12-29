//! Engine-aware kernel provider definitions (`Camoufox`, `heretic-tech/apostate`,
//! `aliasmode/aliasmode-chromium`), Apostate `.manifest.json` parsing, Windows SxS
//! manifest synthesis, archive format detection, and hang-safe Chromium version discovery.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use cfm_domain::models::{ChromiumDialect, EngineKind, TargetOs};
use cfm_domain::{AppError, AppResult, BrandConfig, ErrorCode};
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::release::{is_valid_release_tag, parse_platform_asset_name};
use crate::{
    io_error, normalize_sha256_hex, outside_data_root_error, parse_firefox_major,
    validate_kernel_version, KernelArch, KernelPlatform,
};

/// Upper bound on local metadata files read during offline/BYO version detection (1 MiB).
const MAX_LOCAL_META_BYTES: u64 = 1024 * 1024;
/// Upper bound on `--fingerprint-explain` stdout capture (256 KiB; real output is ~4.5 KiB).
const MAX_EXPLAIN_STDOUT_BYTES: usize = 256 * 1024;
/// Strict execution timeout for `--fingerprint-explain` probing (<= 5s per M1 spike contract).
const FINGERPRINT_EXPLAIN_TIMEOUT: Duration = Duration::from_secs(4);
/// ZIP local file header, empty archive EOCD, and spanned archive signatures.
const ZIP_MAGIC_LOCAL: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_MAGIC_EMPTY: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP_MAGIC_SPANNED: [u8; 4] = [0x50, 0x4B, 0x07, 0x08];
/// RFC 8878 §3.1.1 standard Zstandard frame magic (`0xFD2FB528` little-endian).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Identifies the upstream distribution format & naming policy for a kernel repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum KernelProviderKind {
    Camoufox,
    Apostate,
    AliasmodeChromium,
}

/// Supported kernel archive container formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum KernelArchiveFormat {
    #[default]
    Zip,
    TarZst,
}

impl KernelArchiveFormat {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::TarZst => "tar_zst",
        }
    }
}

/// Parsed upstream release asset filename metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKernelAsset {
    /// Raw version extracted from the archive filename (e.g. `155.0.8059.31` or `159.0-beta.43`).
    pub raw_version: String,
    /// Target OS + CPU architecture pair.
    pub platform: KernelPlatform,
    /// Archive container format (`.zip` or `.tar.zst`).
    pub format: KernelArchiveFormat,
}

/// Exact 9-key upstream Apostate `<asset_name>.manifest.json` sidecar schema verified by M1 spike.
///
/// `catalogue_version` is an unsigned integer (`u64`, e.g. `2`); all other 8 fields are strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ApostateAssetManifest {
    pub artifact: String,
    pub build_manifest_sha256: String,
    pub catalogue_version: u64,
    pub chromium_version: String,
    pub package_version: String,
    pub patch_series_sha256: String,
    pub platform: String,
    pub sha256: String,
    pub source_revision: String,
}

/// `EngineKind`-aware upstream kernel provider sharing `ReleaseClient` and `KernelDownloader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelProvider {
    kind: KernelProviderKind,
    repo: String,
}

impl KernelProvider {
    /// Builds a Camoufox provider targeting the specified `owner/repo`.
    pub fn camoufox(repo: impl Into<String>) -> Self {
        Self {
            kind: KernelProviderKind::Camoufox,
            repo: repo.into(),
        }
    }

    /// Builds an official Apostate Chromium provider (`heretic-tech/apostate` by default).
    pub fn apostate(repo: impl Into<String>) -> Self {
        Self {
            kind: KernelProviderKind::Apostate,
            repo: repo.into(),
        }
    }

    /// Builds an AliasMode Chromium provider (`aliasmode/aliasmode-chromium` by default).
    pub fn aliasmode(repo: impl Into<String>) -> Self {
        Self {
            kind: KernelProviderKind::AliasmodeChromium,
            repo: repo.into(),
        }
    }

    /// Resolves the appropriate [`KernelProvider`] from `brand.toml` defaults and an optional
    /// validated `owner/repo` override.
    pub fn for_engine(
        engine_kind: EngineKind,
        source_repo_override: Option<&str>,
    ) -> AppResult<Self> {
        let brand = BrandConfig::embedded();
        let override_trimmed = source_repo_override
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match engine_kind {
            EngineKind::Camoufox => {
                let repo = match override_trimmed {
                    Some(raw) => {
                        let validated = validate_github_repo(raw)?;
                        // Normalize renamed upstream names (`daijro/camoufox` -> `daijro/camoucat`)
                        // so we never depend on GitHub's 301 redirect for the old name.
                        if brand
                            .upstream_kernel_legacy_repos
                            .iter()
                            .any(|legacy| legacy.trim().eq_ignore_ascii_case(validated))
                        {
                            brand.upstream_kernel_repo.clone()
                        } else {
                            validated.to_string()
                        }
                    }
                    None => brand.upstream_kernel_repo.clone(),
                };
                Ok(Self::camoufox(repo))
            }
            EngineKind::Chromium => {
                let Some(raw) = override_trimmed else {
                    return Ok(Self::apostate(brand.upstream_chromium_repo.clone()));
                };
                let validated = validate_github_repo(raw)?;
                if validated.eq_ignore_ascii_case(&brand.upstream_chromium_alt_repo)
                    || validated.to_ascii_lowercase().contains("aliasmode")
                {
                    Ok(Self::aliasmode(validated.to_string()))
                } else {
                    Ok(Self::apostate(validated.to_string()))
                }
            }
        }
    }

    pub const fn kind(&self) -> KernelProviderKind {
        self.kind
    }

    pub const fn engine_kind(&self) -> EngineKind {
        match self.kind {
            KernelProviderKind::Camoufox => EngineKind::Camoufox,
            KernelProviderKind::Apostate | KernelProviderKind::AliasmodeChromium => {
                EngineKind::Chromium
            }
        }
    }

    pub const fn dialect(&self) -> Option<ChromiumDialect> {
        match self.kind {
            KernelProviderKind::Camoufox => None,
            KernelProviderKind::Apostate | KernelProviderKind::AliasmodeChromium => {
                Some(ChromiumDialect::Apostate)
            }
        }
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Returns `true` when this provider publishes exclusively as GitHub prereleases
    /// (`aliasmode/aliasmode-chromium`), so prerelease entries MUST NOT be filtered out.
    pub const fn requires_prereleases(&self) -> bool {
        matches!(self.kind, KernelProviderKind::AliasmodeChromium)
    }

    /// Validates whether a GitHub release `tag_name` is eligible for this provider.
    pub fn is_valid_tag(&self, tag: &str) -> bool {
        match self.kind {
            KernelProviderKind::Camoufox => is_valid_release_tag(tag),
            KernelProviderKind::Apostate => tag
                .strip_prefix('v')
                .is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit)),
            KernelProviderKind::AliasmodeChromium => {
                let trimmed = tag.trim();
                !trimmed.is_empty()
                    && (trimmed.strip_prefix('v').is_some_and(|rest| {
                        rest.as_bytes()
                            .first()
                            .is_some_and(u8::is_ascii_alphanumeric)
                    }) || trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit))
            }
        }
    }

    /// Parses a release asset filename belonging to this provider.
    pub fn parse_asset_name(&self, name: &str) -> Option<ParsedKernelAsset> {
        match self.kind {
            KernelProviderKind::Camoufox => {
                let (raw_version, platform) = parse_platform_asset_name(name)?;
                Some(ParsedKernelAsset {
                    raw_version,
                    platform,
                    format: KernelArchiveFormat::Zip,
                })
            }
            KernelProviderKind::Apostate => parse_apostate_asset_name(name),
            KernelProviderKind::AliasmodeChromium => parse_aliasmode_asset_name(name),
        }
    }

    /// Produces the unique SQLite `kernels.version` key for this provider.
    ///
    /// - `Camoufox`: `<version>` (e.g. `159.0-beta.43`)
    /// - `Apostate`: `apostate-<chromium_version>` (e.g. `apostate-155.0.8059.31`)
    /// - `AliasmodeChromium`: `aliasmode-<chromium_version>` (e.g. `aliasmode-155.0.8059.31`)
    pub fn namespace_version(&self, raw_version: &str) -> AppResult<String> {
        let trimmed = raw_version.trim();
        let namespaced = match self.kind {
            KernelProviderKind::Camoufox => trimmed.to_string(),
            KernelProviderKind::Apostate => {
                if trimmed.starts_with("apostate-") {
                    trimmed.to_string()
                } else {
                    format!("apostate-{trimmed}")
                }
            }
            KernelProviderKind::AliasmodeChromium => {
                if trimmed.starts_with("aliasmode-") {
                    trimmed.to_string()
                } else {
                    format!("aliasmode-{trimmed}")
                }
            }
        };
        validate_kernel_version(&namespaced)?;
        Ok(namespaced)
    }

    /// Produces the unique SQLite `kernels.version` key for an upstream GitHub release.
    ///
    /// Multiple Chromium upstream patch releases (e.g. `v0.5.1`, `v0.5.0`) frequently share the
    /// same `chromium_version` (`155.0.8059.31`). Appending the normalized `release_tag` keeps
    /// every release key unique:
    /// - `Apostate`: `apostate-155.0.8059.31-v0.5.1`
    /// - `AliasmodeChromium`: `aliasmode-155.0.8059.31-v0.5.1-am1` (or `aliasmode-155.0.8059.31-r2`
    ///   when the tag already begins with the Chromium version)
    /// - `Camoufox`: unchanged (`self.namespace_version(raw_version)`).
    pub fn namespace_release_version(
        &self,
        raw_version: &str,
        release_tag: Option<&str>,
    ) -> AppResult<String> {
        let base = self.namespace_version(raw_version)?;
        if matches!(self.kind, KernelProviderKind::Camoufox) {
            return Ok(base);
        }
        let Some(tag_raw) = release_tag.map(str::trim).filter(|t| !t.is_empty()) else {
            return Ok(base);
        };
        let raw_trim = raw_version.trim();
        let raw_bare = raw_trim
            .strip_prefix("apostate-")
            .or_else(|| raw_trim.strip_prefix("aliasmode-"))
            .unwrap_or(raw_trim);
        let tag_norm = match tag_raw.strip_prefix('V') {
            Some(rest) if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) => {
                format!("v{rest}")
            }
            _ => tag_raw.to_string(),
        };
        let tag_bare = tag_norm
            .strip_prefix('v')
            .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
            .unwrap_or(tag_norm.as_str());

        if tag_bare == raw_bare
            || base.ends_with(&format!("-{tag_norm}"))
            || base.ends_with(&format!("-{tag_bare}"))
        {
            return Ok(base);
        }

        let candidate = if let Some(suffix) = tag_bare.strip_prefix(raw_bare) {
            if suffix.starts_with(['-', '.', '_', '+']) {
                format!("{base}{suffix}")
            } else {
                format!("{base}-{tag_norm}")
            }
        } else {
            format!("{base}-{tag_norm}")
        };

        validate_kernel_version(&candidate)?;
        Ok(candidate)
    }

    /// Computes the managed installation directory name directly under `<DATA_ROOT>/kernels/`.
    pub fn install_dir_name(&self, version: &str) -> String {
        install_dir_name_for_engine(self.engine_kind(), version)
    }
}

/// Validates a GitHub `owner/repo` coordinate strictly to prevent API path injection.
pub fn validate_github_repo(raw: &str) -> AppResult<&str> {
    let invalid = || {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "source_repo")
            .with_param("reason", "invalid_repo")
    };
    let trimmed = raw.trim();
    if trimmed != raw || trimmed.is_empty() || trimmed.len() > 200 {
        return Err(invalid());
    }
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(invalid());
    };
    if repo.contains('/') {
        return Err(invalid());
    }
    for seg in [owner, repo] {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(invalid());
        }
    }
    Ok(trimmed)
}

/// Computes the directory name inside `<DATA_ROOT>/kernels/` for a managed kernel record.
///
/// - `Camoufox`: always `camoufox-<version>` (zero change from existing layout).
/// - `Chromium`: preserves `apostate-*`, `aliasmode-*`, and `chromium-*` prefixes without stutter,
///   and prefixes all other version keys with `chromium-`.
pub fn install_dir_name_for_engine(engine_kind: EngineKind, version: &str) -> String {
    match engine_kind {
        EngineKind::Camoufox => format!("camoufox-{version}"),
        EngineKind::Chromium => {
            if version.starts_with("apostate-")
                || version.starts_with("aliasmode-")
                || version.starts_with("chromium-")
            {
                version.to_string()
            } else {
                format!("chromium-{version}")
            }
        }
    }
}

fn strip_archive_extension(name: &str) -> Option<(&str, KernelArchiveFormat)> {
    if let Some(stem) = name.strip_suffix(".tar.zst") {
        Some((stem, KernelArchiveFormat::TarZst))
    } else if let Some(stem) = name.strip_suffix(".zip") {
        Some((stem, KernelArchiveFormat::Zip))
    } else {
        None
    }
}

fn strip_chromium_platform_suffix<'a>(
    stem: &'a str,
    allowed: &[(&str, TargetOs, KernelArch)],
) -> Option<(&'a str, KernelPlatform)> {
    for &(label, os, arch) in allowed {
        if let Some(before) = stem.strip_suffix(label) {
            if let Some(version) = before.strip_suffix('-') {
                return Some((version, KernelPlatform::new(os, arch)));
            }
        }
    }
    None
}

/// Official `heretic-tech/apostate` supported platforms.
const APOSTATE_PLATFORMS: &[(&str, TargetOs, KernelArch)] = &[
    ("windows-x64", TargetOs::Windows, KernelArch::X86_64),
    ("macos-arm64", TargetOs::Macos, KernelArch::Arm64),
    ("linux-x64", TargetOs::Linux, KernelArch::X86_64),
    ("linux-arm64", TargetOs::Linux, KernelArch::Arm64),
];

/// Optional `aliasmode/aliasmode-chromium` supported platforms.
const ALIASMODE_PLATFORMS: &[(&str, TargetOs, KernelArch)] = &[
    ("windows-x64", TargetOs::Windows, KernelArch::X86_64),
    ("macos-arm64", TargetOs::Macos, KernelArch::Arm64),
    ("macos-x64", TargetOs::Macos, KernelArch::X86_64),
    ("linux-x64", TargetOs::Linux, KernelArch::X86_64),
];

/// Parses an Apostate release archive filename matching
/// `^apostate-<ver>-(windows-x64|macos-arm64|linux-x64|linux-arm64)\.(zip|tar\.zst)$`.
pub fn parse_apostate_asset_name(name: &str) -> Option<ParsedKernelAsset> {
    let rest = name.strip_prefix("apostate-")?;
    let (stem, format) = strip_archive_extension(rest)?;
    let (version, platform) = strip_chromium_platform_suffix(stem, APOSTATE_PLATFORMS)?;
    validate_kernel_version(version).ok()?;
    Some(ParsedKernelAsset {
        raw_version: version.to_string(),
        platform,
        format,
    })
}

/// Parses an AliasMode Chromium release archive filename matching
/// `^aliasmode-chromium-<ver>-(windows-x64|macos-arm64|macos-x64|linux-x64)\.(zip|tar\.zst)$`.
pub fn parse_aliasmode_asset_name(name: &str) -> Option<ParsedKernelAsset> {
    let rest = name.strip_prefix("aliasmode-chromium-")?;
    let (stem, format) = strip_archive_extension(rest)?;
    let (version, platform) = strip_chromium_platform_suffix(stem, ALIASMODE_PLATFORMS)?;
    validate_kernel_version(version).ok()?;
    Some(ParsedKernelAsset {
        raw_version: version.to_string(),
        platform,
        format,
    })
}

/// Strictly parses and normalizes an Apostate `<asset>.manifest.json` payload.
///
/// Enforces that `catalogue_version` is a JSON unsigned integer (`u64`), all other 8 fields are
/// strings, `artifact` and `chromium_version` are non-empty, and `sha256` is a 64-hex digest.
pub fn parse_apostate_manifest(raw: &str) -> AppResult<ApostateAssetManifest> {
    let invalid = |reason: &'static str| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "manifest")
            .with_param("reason", reason)
    };

    let mut parsed: ApostateAssetManifest =
        serde_json::from_str(raw).map_err(|_| invalid("invalid_apostate_manifest_json"))?;

    if parsed.artifact.trim().is_empty() {
        return Err(invalid("empty_manifest_artifact"));
    }
    let chromium_ver = parsed.chromium_version.trim().to_string();
    validate_kernel_version(&chromium_ver).map_err(|_| invalid("invalid_chromium_version"))?;
    parsed.chromium_version = chromium_ver;

    let normalized_sha =
        normalize_sha256_hex(&parsed.sha256).ok_or_else(|| invalid("invalid_manifest_sha256"))?;
    parsed.sha256 = normalized_sha;

    Ok(parsed)
}

/// Returns `true` when `version` strictly matches `^\d+\.\d+\.\d+\.\d+$` (e.g. `155.0.8059.31`).
pub fn is_dotted_quad_version(version: &str) -> bool {
    let mut parts = 0usize;
    for seg in version.split('.') {
        if seg.is_empty() || seg.len() > 10 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    parts == 4
}

/// Extracts the first dotted-quad `X.Y.Z.W` version token bounded by non-digit ASCII delimiters.
pub fn extract_dotted_quad_version(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        let candidate = &text[start..i];
        let trimmed = candidate.trim_end_matches('.');
        if is_dotted_quad_version(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Extracts the Chromium major version number from raw or namespaced version strings.
///
/// Examples:
/// - `"155.0.8059.31"` -> `Some(155)`
/// - `"apostate-155.0.8059.31"` -> `Some(155)`
/// - `"aliasmode-155.0.8059.31"` -> `Some(155)`
/// - `"aliasmode-chromium-155.0.8059.31"` -> `Some(155)`
/// - `"chromium-155.0.8059.31"` -> `Some(155)`
/// - `"custom"` -> `None`
pub fn parse_chromium_major(version: &str) -> Option<u32> {
    let trimmed = version.trim();
    let unprefixed = trimmed
        .strip_prefix("aliasmode-chromium-")
        .or_else(|| trimmed.strip_prefix("aliasmode-"))
        .or_else(|| trimmed.strip_prefix("apostate-"))
        .or_else(|| trimmed.strip_prefix("chromium-"))
        .or_else(|| trimmed.strip_prefix("byo-"))
        .unwrap_or(trimmed);
    parse_firefox_major(unprefixed)
        .or_else(|| extract_dotted_quad_version(trimmed).and_then(|q| parse_firefox_major(&q)))
}

/// Detects whether a local archive file is `.zip` or `.tar.zst` via extension and magic bytes.
pub fn detect_archive_format(path: &Path) -> AppResult<KernelArchiveFormat> {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
            return Ok(KernelArchiveFormat::TarZst);
        }
        if lower.ends_with(".zip") {
            return Ok(KernelArchiveFormat::Zip);
        }
    }

    let mut file = File::open(path).map_err(|_| {
        AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "cannot_open_archive")
    })?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).map_err(|_| {
        AppError::new(ErrorCode::InvalidKernelArchive).with_param("reason", "cannot_read_archive")
    })?;
    if n < 4 {
        return Err(AppError::new(ErrorCode::InvalidKernelArchive)
            .with_param("reason", "unsupported_archive_format"));
    }

    if magic == ZIP_MAGIC_LOCAL || magic == ZIP_MAGIC_EMPTY || magic == ZIP_MAGIC_SPANNED {
        return Ok(KernelArchiveFormat::Zip);
    }
    if magic == ZSTD_MAGIC || is_zstd_skippable_magic(magic) {
        return Ok(KernelArchiveFormat::TarZst);
    }

    Err(AppError::new(ErrorCode::InvalidKernelArchive)
        .with_param("reason", "unsupported_archive_format"))
}

pub(crate) fn is_zstd_skippable_magic(magic: [u8; 4]) -> bool {
    let le = u32::from_le_bytes(magic);
    (0x184D_2A50..=0x184D_2A5F).contains(&le)
}

/// Ensures a Windows Side-by-Side (SxS) `<chromium_version>.manifest` file exists beside
/// `chrome.exe` inside `kernel_dir` when `chrome_elf.dll` is present.
///
/// Works around stock `heretic-tech/apostate` Windows x64 ZIPs omitting `<chromium_version>.manifest`
/// (which causes `CreateProcess` `WinError 14001` / `SideBySide` Event ID 33).
///
/// Cross-platform and unit-testable on any OS. Returns:
/// - `Ok(Some(path))` if the manifest was synthesized.
/// - `Ok(None)` if `chromium_version` does not match `^\d+\.\d+\.\d+\.\d+$`, if `chrome.exe` or
///   `chrome_elf.dll` is absent (or non-regular/symlink), or if the manifest already exists.
/// - `Err(ValidationFailed(outside_data_root))` if `<chromium_version>.manifest` is a symlink.
pub fn ensure_windows_sxs_manifest(
    kernel_dir: &Path,
    chromium_version: &str,
) -> AppResult<Option<PathBuf>> {
    if !is_dotted_quad_version(chromium_version) {
        return Ok(None);
    }

    if !is_direct_regular_file(kernel_dir, "chrome.exe")
        || !is_direct_regular_file(kernel_dir, "chrome_elf.dll")
    {
        return Ok(None);
    }

    let manifest_name = format!("{chromium_version}.manifest");
    let manifest_path = kernel_dir.join(&manifest_name);

    match fs::symlink_metadata(&manifest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(outside_data_root_error());
            }
            // Existing upstream manifest (e.g. `aliasmode/aliasmode-chromium`) is preserved untouched.
            return Ok(None);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(io_error("stat_sxs_manifest", &manifest_name)),
    }

    let xml = format!(
        "<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\n  \
         <assemblyIdentity\n      \
         name='{chromium_version}'\n      \
         version='{chromium_version}'\n      \
         type='win32'/>\n  \
         <file name='chrome_elf.dll'/>\n\
         </assembly>\n"
    );

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&manifest_path)
        .map_err(|_| io_error("create_sxs_manifest", &manifest_name))?;
    file.write_all(xml.as_bytes())
        .map_err(|_| io_error("write_sxs_manifest", &manifest_name))?;
    file.sync_all()
        .map_err(|_| io_error("sync_sxs_manifest", &manifest_name))?;

    Ok(Some(manifest_path))
}

fn is_direct_regular_file(dir: &Path, file_name: &str) -> bool {
    let path = dir.join(file_name);
    fs::symlink_metadata(&path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn read_bounded_utf8_file(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_LOCAL_META_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_LOCAL_META_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_LOCAL_META_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Parses `chromium_version = "155.0.8059.31"` from an Apostate `build/MANIFEST.lock` document.
pub fn parse_manifest_lock_chromium_version(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Stop once a TOML section header such as `[outputs]` starts.
        if trimmed.starts_with('[') {
            break;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        if key.trim() != "chromium_version" {
            continue;
        }
        let val = value.trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(val)
            .trim();
        if is_dotted_quad_version(unquoted) || validate_kernel_version(unquoted).is_ok() {
            return Some(unquoted.to_string());
        }
    }
    None
}

/// Parses `chromium <X.Y.Z.W>` from `chrome --fingerprint=... --fingerprint-explain` stdout.
pub fn parse_fingerprint_explain_chromium_version(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
            if key.eq_ignore_ascii_case("chromium") && is_dotted_quad_version(val) {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Result of offline/BYO Chromium version discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DetectedChromiumVersion {
    /// Raw detected version (e.g. `155.0.8059.31`) or `"custom"` when unknown.
    pub(crate) version: String,
    /// Inferred upstream family prefix when recognized (`"apostate"` or `"aliasmode"`).
    pub(crate) inferred_prefix: Option<&'static str>,
}

/// Detects Chromium version strictly WITHOUT invoking `--version` or `--product-version`
/// (which hang and open a browser window on Windows per M1 spike #156).
///
/// Order:
/// 1. `.manifest.json` sidecar (adjacent to `archive_path` or inside `kernel_dir`)
/// 2. `<X.Y.Z.W>.manifest` filename beside the Chromium binary
/// 3. `build/MANIFEST.lock` (`chromium_version = "X.Y.Z.W"`)
/// 4. Archive / directory filename pattern
/// 5. `--fingerprint=onigiri-probe --fingerprint-explain` (ONLY if `allow_exec && dialect == Some(Apostate)`,
///    bounded by <= 4s timeout)
/// 6. Fallback `"custom"`
pub(crate) fn detect_chromium_version(
    kernel_dir: &Path,
    binary_path: Option<&Path>,
    archive_path: Option<&Path>,
    dialect: Option<ChromiumDialect>,
    allow_exec: bool,
) -> DetectedChromiumVersion {
    let filename_prefix = archive_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .and_then(infer_chromium_prefix_from_filename);

    // 1. `.manifest.json` sidecar (archive-adjacent `<archive>.manifest.json` or inside `kernel_dir`).
    if let Some(arch_path) = archive_path {
        let mut sidecar_os = arch_path.as_os_str().to_os_string();
        sidecar_os.push(".manifest.json");
        let sidecar_path = PathBuf::from(sidecar_os);
        if let Some(raw) = read_bounded_utf8_file(&sidecar_path) {
            if let Ok(parsed) = parse_apostate_manifest(&raw) {
                let prefix = filename_prefix
                    .or_else(|| infer_chromium_prefix_from_filename(&parsed.artifact))
                    .or(Some("apostate"));
                return DetectedChromiumVersion {
                    version: parsed.chromium_version,
                    inferred_prefix: prefix,
                };
            }
        }
    }

    if let Some((ver, artifact)) = find_apostate_manifest_in_dir(kernel_dir) {
        let prefix = filename_prefix
            .or_else(|| infer_chromium_prefix_from_filename(&artifact))
            .or(Some("apostate"));
        return DetectedChromiumVersion {
            version: ver,
            inferred_prefix: prefix,
        };
    }

    // 2. `<X.Y.Z.W>.manifest` filename beside `chrome.exe` / binary (or directly in `kernel_dir`).
    let bin_dir = binary_path.and_then(Path::parent);
    for dir in [bin_dir, Some(kernel_dir)].into_iter().flatten() {
        if let Some(ver) = find_sxs_manifest_version_in_dir(dir) {
            return DetectedChromiumVersion {
                version: ver,
                inferred_prefix: filename_prefix,
            };
        }
    }

    // 3. `build/MANIFEST.lock`.
    let lock_candidates = [
        kernel_dir.join("build").join("MANIFEST.lock"),
        bin_dir
            .map(|d| d.join("build").join("MANIFEST.lock"))
            .unwrap_or_default(),
    ];
    for lock_path in lock_candidates {
        if lock_path.as_os_str().is_empty() {
            continue;
        }
        if let Some(raw) = read_bounded_utf8_file(&lock_path) {
            if let Some(ver) = parse_manifest_lock_chromium_version(&raw) {
                return DetectedChromiumVersion {
                    version: ver,
                    inferred_prefix: filename_prefix.or(Some("apostate")),
                };
            }
        }
    }

    // 4. Archive filename regex-equivalent (or parent dir name when no archive path).
    if let Some(file_name) = archive_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        if let Some(parsed) = parse_apostate_asset_name(file_name) {
            return DetectedChromiumVersion {
                version: parsed.raw_version,
                inferred_prefix: Some("apostate"),
            };
        }
        if let Some(parsed) = parse_aliasmode_asset_name(file_name) {
            return DetectedChromiumVersion {
                version: parsed.raw_version,
                inferred_prefix: Some("aliasmode"),
            };
        }
        if let Some(quad) = extract_dotted_quad_version(file_name) {
            return DetectedChromiumVersion {
                version: quad,
                inferred_prefix: filename_prefix,
            };
        }
    } else if let Some(dir_name) = kernel_dir.file_name().and_then(|n| n.to_str()) {
        if let Some(quad) = extract_dotted_quad_version(dir_name) {
            return DetectedChromiumVersion {
                version: quad,
                inferred_prefix: infer_chromium_prefix_from_filename(dir_name),
            };
        }
    }

    // 5. `--fingerprint-explain` ONLY for Apostate dialect with strict <= 4s timeout.
    //    NEVER call `--version` or `--product-version` (hangs and opens browser window on Windows).
    if allow_exec && dialect == Some(ChromiumDialect::Apostate) {
        if let Some(bin) = binary_path {
            if let Some(ver) = probe_apostate_fingerprint_explain(bin, FINGERPRINT_EXPLAIN_TIMEOUT)
            {
                return DetectedChromiumVersion {
                    version: ver,
                    inferred_prefix: filename_prefix.or(Some("apostate")),
                };
            }
        }
    }

    // 6. Fallback `"custom"`.
    DetectedChromiumVersion {
        version: "custom".to_string(),
        inferred_prefix: filename_prefix,
    }
}

/// Passive-only variant used during online download extraction when no `chromium_version` was passed.
pub(crate) fn detect_chromium_dotted_quad_passive(
    kernel_dir: &Path,
    binary_path: Option<&Path>,
) -> Option<String> {
    let detected = detect_chromium_version(kernel_dir, binary_path, None, None, false);
    if is_dotted_quad_version(&detected.version) {
        Some(detected.version)
    } else {
        extract_dotted_quad_version(&detected.version)
    }
}

fn infer_chromium_prefix_from_filename(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("aliasmode-chromium-") || lower.starts_with("aliasmode-") {
        Some("aliasmode")
    } else if lower.starts_with("apostate-") {
        Some("apostate")
    } else {
        None
    }
}

fn find_apostate_manifest_in_dir(dir: &Path) -> Option<(String, String)> {
    let read_dir = fs::read_dir(dir).ok()?;
    let mut candidates: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let s = name.to_str()?;
            let lower = s.to_ascii_lowercase();
            if lower == "manifest.json" || lower.ends_with(".manifest.json") {
                Some(entry.path())
            } else {
                None
            }
        })
        .collect();
    candidates.sort();

    for path in candidates {
        if let Some(raw) = read_bounded_utf8_file(&path) {
            if let Ok(parsed) = parse_apostate_manifest(&raw) {
                return Some((parsed.chromium_version, parsed.artifact));
            }
        }
    }
    None
}

fn find_sxs_manifest_version_in_dir(dir: &Path) -> Option<String> {
    let read_dir = fs::read_dir(dir).ok()?;
    let mut matches: Vec<([u64; 4], String)> = Vec::new();
    for entry in read_dir.filter_map(Result::ok) {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.len() <= ".manifest".len() {
            continue;
        }
        let split_at = s.len() - ".manifest".len();
        if !s.is_char_boundary(split_at) || !s[split_at..].eq_ignore_ascii_case(".manifest") {
            continue;
        }
        let stem = &s[..split_at];
        if !is_dotted_quad_version(stem) {
            continue;
        }
        let mut nums = [0u64; 4];
        let mut ok = true;
        for (idx, seg) in stem.split('.').enumerate() {
            if let Ok(v) = seg.parse::<u64>() {
                nums[idx] = v;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            matches.push((nums, stem.to_string()));
        }
    }
    matches.sort_by_key(|a| std::cmp::Reverse(a.0));
    matches.into_iter().next().map(|(_, s)| s)
}

fn probe_apostate_fingerprint_explain(binary_path: &Path, timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(binary_path);
    cmd.args(["--fingerprint=onigiri-probe", "--fingerprint-explain"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    // Drain stdout concurrently with a hard byte cap so the child can never deadlock on a full pipe.
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout
            .take(MAX_EXPLAIN_STDOUT_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader_handle.join().ok()?;
    let status = status?;
    if !status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes);
    parse_fingerprint_explain_chromium_version(&text)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    const SAMPLE_APOSTATE_MANIFEST: &str = r#"{"artifact":"apostate-155.0.8059.31-windows-x64.zip","build_manifest_sha256":"df68ada76489f53eb8d30d71d514ad2363deaa82e123cbcf4a0c2828814db00c","catalogue_version":2,"chromium_version":"155.0.8059.31","package_version":"0.5.1","patch_series_sha256":"f3bcb2c53a57f1c3a7da3b101fa4824ca20032a8a5b8cac93b6d51537ab7c7d7","platform":"windows-x64","sha256":"8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5","source_revision":"13c20998f1f0bdb257ea035bd4fadad37872ed2d"}"#;

    #[test]
    fn apostate_manifest_parses_integer_catalogue_version_and_rejects_string() {
        let parsed = parse_apostate_manifest(SAMPLE_APOSTATE_MANIFEST)
            .expect("exact M1 spike manifest must parse");
        assert_eq!(parsed.catalogue_version, 2u64);
        assert_eq!(parsed.chromium_version, "155.0.8059.31");
        assert_eq!(parsed.package_version, "0.5.1");
        assert_eq!(parsed.platform, "windows-x64");
        assert_eq!(parsed.artifact, "apostate-155.0.8059.31-windows-x64.zip");
        assert_eq!(
            parsed.sha256,
            "8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5"
        );
        assert_eq!(
            parsed.source_revision,
            "13c20998f1f0bdb257ea035bd4fadad37872ed2d"
        );

        // String catalogue_version must be rejected strictly (M1 spike verified u64 integer).
        let wrong_type = SAMPLE_APOSTATE_MANIFEST
            .replace(r#""catalogue_version":2"#, r#""catalogue_version":"2""#);
        let err = parse_apostate_manifest(&wrong_type)
            .expect_err("string catalogue_version must fail deserialization");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("invalid_apostate_manifest_json")
        );

        // Uppercase SHA-256 is normalized to lowercase; malformed digest is rejected.
        let upper = SAMPLE_APOSTATE_MANIFEST.replace(
            "8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5",
            "8E55E44FB7F58619461E1D42A947446DCC08A2B46493C420C8E62AE27AB9C7E5",
        );
        assert_eq!(
            parse_apostate_manifest(&upper).unwrap().sha256,
            "8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5"
        );

        let bad_sha = SAMPLE_APOSTATE_MANIFEST.replace(
            "8e55e44fb7f58619461e1d42a947446dcc08a2b46493c420c8e62ae27ab9c7e5",
            "not-a-sha",
        );
        assert_eq!(
            parse_apostate_manifest(&bad_sha).unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }

    #[test]
    fn asset_name_parsers_and_provider_resolution_cover_all_platforms() {
        let apostate = KernelProvider::for_engine(EngineKind::Chromium, None).unwrap();
        assert_eq!(apostate.kind(), KernelProviderKind::Apostate);
        assert_eq!(apostate.repo(), "heretic-tech/apostate");
        assert_eq!(apostate.dialect(), Some(ChromiumDialect::Apostate));
        assert!(!apostate.requires_prereleases());
        assert_eq!(
            apostate.namespace_version("155.0.8059.31").unwrap(),
            "apostate-155.0.8059.31"
        );
        assert_eq!(
            apostate
                .namespace_release_version("155.0.8059.31", Some("v0.5.1"))
                .unwrap(),
            "apostate-155.0.8059.31-v0.5.1"
        );
        assert_eq!(
            apostate
                .namespace_release_version("155.0.8059.31", Some("V0.5.0"))
                .unwrap(),
            "apostate-155.0.8059.31-v0.5.0"
        );
        assert_eq!(
            apostate
                .namespace_release_version("apostate-155.0.8059.31-v0.5.1", Some("v0.5.1"))
                .unwrap(),
            "apostate-155.0.8059.31-v0.5.1"
        );
        assert!(apostate
            .namespace_release_version("155.0.8059.31", Some("v0.5.1/bad"))
            .is_err());

        let aliasmode =
            KernelProvider::for_engine(EngineKind::Chromium, Some("aliasmode/aliasmode-chromium"))
                .unwrap();
        assert_eq!(aliasmode.kind(), KernelProviderKind::AliasmodeChromium);
        assert_eq!(aliasmode.repo(), "aliasmode/aliasmode-chromium");
        assert_eq!(aliasmode.dialect(), Some(ChromiumDialect::Apostate));
        assert!(aliasmode.requires_prereleases());
        assert_eq!(
            aliasmode.namespace_version("155.0.8059.31").unwrap(),
            "aliasmode-155.0.8059.31"
        );
        assert_eq!(
            aliasmode
                .namespace_release_version("155.0.8059.31", Some("v0.5.1-am1"))
                .unwrap(),
            "aliasmode-155.0.8059.31-v0.5.1-am1"
        );
        assert_eq!(
            aliasmode
                .namespace_release_version("155.0.8059.31", Some("v155.0.8059.31-r2"))
                .unwrap(),
            "aliasmode-155.0.8059.31-r2"
        );
        assert_eq!(
            aliasmode
                .namespace_release_version("155.0.8059.31", Some("v155.0.8059.31"))
                .unwrap(),
            "aliasmode-155.0.8059.31"
        );

        let camoufox = KernelProvider::for_engine(EngineKind::Camoufox, None).unwrap();
        assert_eq!(
            camoufox
                .namespace_release_version("159.0-beta.43", Some("v159.0-beta.43"))
                .unwrap(),
            "159.0-beta.43"
        );

        // Apostate valid platforms
        for (name, os, arch, fmt) in [
            (
                "apostate-155.0.8059.31-windows-x64.zip",
                TargetOs::Windows,
                KernelArch::X86_64,
                KernelArchiveFormat::Zip,
            ),
            (
                "apostate-155.0.8059.31-macos-arm64.tar.zst",
                TargetOs::Macos,
                KernelArch::Arm64,
                KernelArchiveFormat::TarZst,
            ),
            (
                "apostate-155.0.8059.31-linux-x64.tar.zst",
                TargetOs::Linux,
                KernelArch::X86_64,
                KernelArchiveFormat::TarZst,
            ),
            (
                "apostate-155.0.8059.31-linux-arm64.zip",
                TargetOs::Linux,
                KernelArch::Arm64,
                KernelArchiveFormat::Zip,
            ),
        ] {
            let parsed = parse_apostate_asset_name(name).expect(name);
            assert_eq!(parsed.raw_version, "155.0.8059.31");
            assert_eq!(parsed.platform, KernelPlatform::new(os, arch));
            assert_eq!(parsed.format, fmt);
        }
        assert_eq!(
            parse_apostate_asset_name("apostate-155.0.8059.31-macos-x64.zip"),
            None
        );
        assert_eq!(
            parse_apostate_asset_name("apostate-155.0.8059.31-windows-x64.zip.manifest.json"),
            None
        );

        // AliasMode valid platforms
        for (name, os, arch, fmt) in [
            (
                "aliasmode-chromium-155.0.8059.31-windows-x64.zip",
                TargetOs::Windows,
                KernelArch::X86_64,
                KernelArchiveFormat::Zip,
            ),
            (
                "aliasmode-chromium-155.0.8059.31-macos-arm64.tar.zst",
                TargetOs::Macos,
                KernelArch::Arm64,
                KernelArchiveFormat::TarZst,
            ),
            (
                "aliasmode-chromium-155.0.8059.31-macos-x64.tar.zst",
                TargetOs::Macos,
                KernelArch::X86_64,
                KernelArchiveFormat::TarZst,
            ),
            (
                "aliasmode-chromium-155.0.8059.31-linux-x64.tar.zst",
                TargetOs::Linux,
                KernelArch::X86_64,
                KernelArchiveFormat::TarZst,
            ),
        ] {
            let parsed = parse_aliasmode_asset_name(name).expect(name);
            assert_eq!(parsed.raw_version, "155.0.8059.31");
            assert_eq!(parsed.platform, KernelPlatform::new(os, arch));
            assert_eq!(parsed.format, fmt);
        }
        assert_eq!(
            parse_aliasmode_asset_name("aliasmode-chromium-155.0.8059.31-linux-arm64.tar.zst"),
            None
        );

        // Repo validation blocks API path injection
        for bad in [
            "../etc/passwd",
            "owner",
            "a/b/c",
            "owner/repo?x=1",
            "owner/..",
        ] {
            assert_eq!(
                KernelProvider::for_engine(EngineKind::Chromium, Some(bad))
                    .unwrap_err()
                    .code,
                ErrorCode::ValidationFailed
            );
        }
    }

    #[test]
    fn ensure_windows_sxs_manifest_synthesizes_exact_xml_and_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();

        // No chrome.exe / chrome_elf.dll -> no-op
        assert_eq!(
            ensure_windows_sxs_manifest(dir, "155.0.8059.31").unwrap(),
            None
        );

        // chrome.exe without chrome_elf.dll -> no-op
        fs::write(dir.join("chrome.exe"), b"MZ").unwrap();
        assert_eq!(
            ensure_windows_sxs_manifest(dir, "155.0.8059.31").unwrap(),
            None
        );

        // Invalid versions rejected without creating files
        fs::write(dir.join("chrome_elf.dll"), b"MZ").unwrap();
        for bad_ver in [
            "",
            "custom",
            "155.0.8059",
            "155.0.8059.31.1",
            "apostate-155.0.8059.31",
            "../155.0.8059.31",
            "155.0.8059.31-beta",
        ] {
            assert_eq!(ensure_windows_sxs_manifest(dir, bad_ver).unwrap(), None);
        }

        // First call synthesizes exact UTF-8 LF XML
        let created = ensure_windows_sxs_manifest(dir, "155.0.8059.31")
            .unwrap()
            .expect("manifest must be synthesized");
        assert_eq!(created, dir.join("155.0.8059.31.manifest"));
        let raw = fs::read_to_string(&created).unwrap();
        assert!(!raw.contains('\r'), "must be pure LF");
        assert_eq!(
            raw,
            "<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\n  <assemblyIdentity\n      name='155.0.8059.31'\n      version='155.0.8059.31'\n      type='win32'/>\n  <file name='chrome_elf.dll'/>\n</assembly>\n"
        );

        // Second call is idempotent and does NOT overwrite an existing custom manifest
        fs::write(&created, "<custom-upstream-manifest/>\n").unwrap();
        assert_eq!(
            ensure_windows_sxs_manifest(dir, "155.0.8059.31").unwrap(),
            None
        );
        assert_eq!(
            fs::read_to_string(&created).unwrap(),
            "<custom-upstream-manifest/>\n"
        );
    }

    #[test]
    fn chromium_version_detection_cascade_and_parsers() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("kernel");
        fs::create_dir_all(dir.join("build")).unwrap();
        let bin = dir.join("chrome.exe");
        fs::write(&bin, b"MZ").unwrap();

        // 6. Fallback "custom" when nothing matches (allow_exec = false)
        let d = detect_chromium_version(
            &dir,
            Some(&bin),
            None,
            Some(ChromiumDialect::Apostate),
            false,
        );
        assert_eq!(d.version, "custom");

        // 4. Archive filename
        let arch = tmp
            .path()
            .join("aliasmode-chromium-154.0.7000.12-windows-x64.zip");
        let d = detect_chromium_version(&dir, Some(&bin), Some(&arch), None, false);
        assert_eq!(d.version, "154.0.7000.12");
        assert_eq!(d.inferred_prefix, Some("aliasmode"));

        // 3. build/MANIFEST.lock takes precedence over filename
        fs::write(
            dir.join("build/MANIFEST.lock"),
            "# comment\nchromium_version     = \"155.0.8059.10\"\n[outputs]\n\"chrome.exe\" = \"abc\"\n",
        )
        .unwrap();
        let d = detect_chromium_version(&dir, Some(&bin), Some(&arch), None, false);
        assert_eq!(d.version, "155.0.8059.10");

        // 2. <X.Y.Z.W>.manifest takes precedence over build/MANIFEST.lock
        fs::write(dir.join("155.0.8059.20.manifest"), b"<assembly/>").unwrap();
        let d = detect_chromium_version(&dir, Some(&bin), Some(&arch), None, false);
        assert_eq!(d.version, "155.0.8059.20");

        // 1. Adjacent .manifest.json sidecar takes highest precedence
        let sidecar = tmp
            .path()
            .join("aliasmode-chromium-154.0.7000.12-windows-x64.zip.manifest.json");
        fs::write(&sidecar, SAMPLE_APOSTATE_MANIFEST).unwrap();
        let d = detect_chromium_version(&dir, Some(&bin), Some(&arch), None, false);
        assert_eq!(d.version, "155.0.8059.31");

        // --fingerprint-explain stdout parser (verbatim M1 spike format)
        let explain = "apostate fingerprint composition\n\n  chromium            155.0.8059.31\n  profile schema      3\n";
        assert_eq!(
            parse_fingerprint_explain_chromium_version(explain).as_deref(),
            Some("155.0.8059.31")
        );
        assert_eq!(
            parse_fingerprint_explain_chromium_version("chromium invalid"),
            None
        );

        assert_eq!(parse_chromium_major("apostate-155.0.8059.31"), Some(155));
        assert_eq!(parse_chromium_major("aliasmode-156.0.1.2"), Some(156));
        assert_eq!(parse_chromium_major("custom"), None);
    }
    #[test]
    fn camoufox_provider_targets_camoucat_and_normalizes_legacy_override() {
        let default = KernelProvider::for_engine(EngineKind::Camoufox, None).unwrap();
        assert_eq!(default.repo(), "daijro/camoucat");

        for legacy in ["daijro/camoufox", "Daijro/Camoufox", "  daijro/camoufox  "] {
            let provider = KernelProvider::for_engine(EngineKind::Camoufox, Some(legacy)).unwrap();
            assert_eq!(provider.repo(), "daijro/camoucat", "{legacy}");
        }

        let custom =
            KernelProvider::for_engine(EngineKind::Camoufox, Some("someone/camoufox-fork"))
                .unwrap();
        assert_eq!(custom.repo(), "someone/camoufox-fork");

        // Install dir naming stays `camoufox-<ver>` for both legacy and renamed kernels.
        assert_eq!(
            install_dir_name_for_engine(EngineKind::Camoufox, "159.0-beta.47"),
            "camoufox-159.0-beta.47"
        );
        assert_eq!(
            install_dir_name_for_engine(EngineKind::Camoufox, "159.0-beta.43"),
            "camoufox-159.0-beta.43"
        );
    }
}
