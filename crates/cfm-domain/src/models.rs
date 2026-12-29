use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use specta::Type;
use uuid::Uuid;

use crate::error::{AppError, ErrorCode};

// ============================================================================
// Core Enums
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    Installed,
    Portable,
}

/// Supported anti-detect browser engine families.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    #[default]
    Camoufox,
    Chromium,
}

impl EngineKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Camoufox => "camoufox",
            Self::Chromium => "chromium",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, AppError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "camoufox" => Ok(Self::Camoufox),
            "chromium" => Ok(Self::Chromium),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "engine_kind")
                .with_param("reason", "unsupported_engine_kind")),
        }
    }
}

impl FromStr for EngineKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// Pluggable CLI flag dialect for Chromium kernels (managed upstream or BYO local binary).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ChromiumDialect {
    #[default]
    Apostate,
    FingerprintChromium,
    Ovobrowser,
    Vanilla,
}

impl ChromiumDialect {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Apostate => "apostate",
            Self::FingerprintChromium => "fingerprint_chromium",
            Self::Ovobrowser => "ovobrowser",
            Self::Vanilla => "vanilla",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, AppError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "apostate" => Ok(Self::Apostate),
            "fingerprint_chromium" | "fingerprint-chromium" => Ok(Self::FingerprintChromium),
            "ovobrowser" => Ok(Self::Ovobrowser),
            "vanilla" => Ok(Self::Vanilla),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "dialect")
                .with_param("reason", "unsupported_chromium_dialect")),
        }
    }
}

impl FromStr for ChromiumDialect {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

/// Pure host hardware ceiling passed into `cfm-fingerprint` for safe Chromium flag clamping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct HostHardwareLimits {
    pub logical_cores: u32,
    pub total_memory_gb: u32,
}

/// Global `<DATA_ROOT>` disk usage breakdown across storage domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct StorageUsageReport {
    pub kernels_bytes: u64,
    pub trash_bytes: u64,
    pub extensions_bytes: u64,
    pub logs_bytes: u64,
    pub profiles_state_bytes: u64,
    pub profiles_safe_cache_bytes: u64,
    pub total_bytes: u64,
}

/// Per-profile disk usage separating durable browser state from strict allowlisted caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileDiskUsage {
    pub profile_id: Uuid,
    pub engine_kind: EngineKind,
    pub state_bytes: u64,
    pub safe_cache_bytes: u64,
    pub total_bytes: u64,
    pub estimated_entries_with_cache: u64,
    pub estimated_entries_without_cache: u64,
}

/// Result summary returned after cleaning strict allowlisted cache paths for an idle profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CleanCacheResult {
    pub profile_id: Uuid,
    pub engine_kind: EngineKind,
    pub freed_bytes: u64,
    pub removed_entries: u64,
    pub removed_paths: Vec<String>,
    pub skipped_paths: Vec<String>,
}

/// Integrity verification verdict for an installed extension's on-disk directory tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionIntegrityState {
    Verified,
    Mismatch,
    Unrecorded,
    Missing,
    Error,
}

/// Detailed on-disk `tree_sha256` integrity report for an installed extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ExtensionIntegrityStatus {
    pub extension_id: Uuid,
    pub state: ExtensionIntegrityState,
    pub expected_tree_sha256: Option<String>,
    pub actual_tree_sha256: Option<String>,
    pub xpi_sha256: Option<String>,
    pub strict_integrity: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum VaultMode {
    Seamless,
    MasterPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum VaultKeyStorage {
    OsKeyring,
    PortableFile,
    FileFallback,
    MasterPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ProfileRuntimeStatus {
    Idle,
    CheckingProxy,
    Starting,
    Running,
    ExternalRunning,
    Stopping,
    Crashed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Http,
    Https,
    Socks5,
}

impl ProxyProtocol {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
        }
    }
}

impl FromStr for ProxyProtocol {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            "socks5" | "socks5h" => Ok(Self::Socks5),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "protocol")
                .with_param("reason", "unsupported_proxy_protocol")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ProxyHealthStatus {
    Ok,
    Warn,
    Error,
    Unchecked,
}

impl ProxyHealthStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Unchecked => "unchecked",
        }
    }
}

impl FromStr for ProxyHealthStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" => Ok(Self::Ok),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "unchecked" => Ok(Self::Unchecked),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "health_status")
                .with_param("reason", "invalid_health_status")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Windows,
    Macos,
    Linux,
}

impl TargetOs {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Linux => "linux",
        }
    }

    pub const fn host() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

impl FromStr for TargetOs {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "macos" => Ok(Self::Macos),
            "linux" => Ok(Self::Linux),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "target_os")
                .with_param("reason", "unsupported_target_os")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum CookieFormat {
    Json,
    Netscape,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum CookieImportMode {
    Merge,
    Replace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

impl FromStr for TotpAlgorithm {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => Err(AppError::new(ErrorCode::InvalidTotpSecret)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum AppTheme {
    #[default]
    System,
    Light,
    Dark,
}

/// Strategy for sizing newly launched browser windows via Firefox's native `xulstore.json`
/// (without triggering Camoufox's 5-second `CAMOU_CONFIG` window lock).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum BrowserWindowSizeMode {
    #[default]
    QuarterScreen,
    HardwarePreset,
    Custom,
}

/// Single-source validation bounds and defaults for browser launch window dimensions (logical px).
pub const BROWSER_WINDOW_MIN_WIDTH: u32 = 480;
pub const BROWSER_WINDOW_MAX_WIDTH: u32 = 7680;
pub const BROWSER_WINDOW_MIN_HEIGHT: u32 = 360;
pub const BROWSER_WINDOW_MAX_HEIGHT: u32 = 4320;
pub const DEFAULT_BROWSER_WINDOW_WIDTH: u32 = 960;
pub const DEFAULT_BROWSER_WINDOW_HEIGHT: u32 = 540;
pub const QUARTER_SCREEN_MIN_WIDTH: u32 = 640;
pub const QUARTER_SCREEN_MIN_HEIGHT: u32 = 400;

/// Global browser launch window policy derived from [`AppSettings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct BrowserWindowPolicy {
    pub mode: BrowserWindowSizeMode,
    pub custom_width: u32,
    pub custom_height: u32,
    pub remember_geometry: bool,
}

impl Default for BrowserWindowPolicy {
    fn default() -> Self {
        Self {
            mode: BrowserWindowSizeMode::QuarterScreen,
            custom_width: DEFAULT_BROWSER_WINDOW_WIDTH,
            custom_height: DEFAULT_BROWSER_WINDOW_HEIGHT,
            remember_geometry: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum PreflightSeverity {
    Warning,
    Blocking,
}

// ============================================================================
// Core Entity & Supporting Structs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct VaultStatus {
    pub mode: VaultMode,
    pub unlocked: bool,
    pub key_storage: VaultKeyStorage,
    pub portable_unprotected: bool,
    pub idle_lock_minutes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u32,
    pub period: u32,
}

/// IPC DTO returned when parsing an `otpauth://totp/...` URI for form prefill.
/// Manual `Debug` redacts `secret_base32` so accidental `{:?}` logging never leaks TOTP keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ParsedOtpAuth {
    pub label: Option<String>,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub secret_base32: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
}

impl fmt::Debug for ParsedOtpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedOtpAuth")
            .field("label", &self.label)
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("secret_base32", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct GeoCoords {
    pub latitude: f64,
    pub longitude: f64,
    pub accuracy: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct PinnedHardware {
    pub preset_id: String,
    pub target_os: TargetOs,
    pub os_version: String,
    pub display_label: String,
    pub gpu_summary: String,
    pub memory_gb: u32,
    pub properties: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Type)]
pub struct NetworkPolicy {
    pub auto_proxy_align: bool,
    pub strict_proxy: Option<bool>,
    pub timezone_override: Option<String>,
    pub locale_language_override: Option<String>,
    pub locale_region_override: Option<String>,
    pub geolocation_override: Option<GeoCoords>,
    pub webrtc_ipv4_only: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            auto_proxy_align: true,
            strict_proxy: None,
            timezone_override: None,
            locale_language_override: None,
            locale_region_override: None,
            geolocation_override: None,
            webrtc_ipv4_only: true,
        }
    }
}

/// Custom `Deserialize` delegates to a `#[serde(default)]` mirror struct so partial JSON
/// overrides (e.g. `{"auto_proxy_align": false, "locale_language_override": "zh"}`)
/// deserialize cleanly while keeping `specta::Type` fields non-optional in `bindings.ts`.
impl<'de> Deserialize<'de> for NetworkPolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(default)]
        struct NetworkPolicyDe {
            auto_proxy_align: bool,
            strict_proxy: Option<bool>,
            timezone_override: Option<String>,
            locale_language_override: Option<String>,
            locale_region_override: Option<String>,
            geolocation_override: Option<GeoCoords>,
            webrtc_ipv4_only: bool,
        }

        impl Default for NetworkPolicyDe {
            fn default() -> Self {
                let d = NetworkPolicy::default();
                Self {
                    auto_proxy_align: d.auto_proxy_align,
                    strict_proxy: d.strict_proxy,
                    timezone_override: d.timezone_override,
                    locale_language_override: d.locale_language_override,
                    locale_region_override: d.locale_region_override,
                    geolocation_override: d.geolocation_override,
                    webrtc_ipv4_only: d.webrtc_ipv4_only,
                }
            }
        }

        let de = NetworkPolicyDe::deserialize(deserializer)?;
        Ok(Self {
            auto_proxy_align: de.auto_proxy_align,
            strict_proxy: de.strict_proxy,
            timezone_override: de.timezone_override,
            locale_language_override: de.locale_language_override,
            locale_region_override: de.locale_region_override,
            geolocation_override: de.geolocation_override,
            webrtc_ipv4_only: de.webrtc_ipv4_only,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ProfileFingerprint {
    pub profile_id: Uuid,
    pub engine_type: String,
    pub preset_id: String,
    pub target_os: TargetOs,
    pub hardware: PinnedHardware,
    pub network_policy: NetworkPolicy,
    pub custom_overrides: serde_json::Value,
    pub pinned_at: i64,
    pub revision: i64,
    pub updated_at: i64,
}

/// Independent, opt-in data categories for one browser profile.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(default)]
pub struct ClearOnExit {
    pub cookies: bool,
    pub history: bool,
    pub cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub group_id: Option<Uuid>,
    pub proxy_id: Option<Uuid>,
    pub kernel_version: Option<String>,
    pub startup_urls: Vec<String>,
    pub notes: String,
    pub status_badge: Option<String>,
    pub color: Option<String>,
    #[serde(default)]
    pub avatar_icon: Option<String>,
    #[serde(default)]
    pub browser_theme_color: Option<String>,
    #[serde(default)]
    pub clear_on_exit: ClearOnExit,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub cdp_enabled: bool,
    pub ubo_enabled: bool,
    pub launch_count: u64,
    pub last_used_at: Option<i64>,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

/// Only opaque sRGB is accepted. Never interpolate unchecked strings in browser CSS.
pub fn normalize_browser_theme_color(raw: Option<String>) -> Result<Option<String>, AppError> {
    raw.map(|value| {
        if value.len() == 7
            && value.starts_with('#')
            && value.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
        {
            Ok(value.to_ascii_uppercase())
        } else {
            Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "browser_theme_color")
                .with_param("reason", "expected_hex_rgb"))
        }
    })
    .transpose()
}

/// Validates and normalizes an optional manual profile `avatar_icon` token.
///
/// Supported token formats:
/// - `platform:<slug>` where `<slug>` is 1..=32 ASCII `[a-z0-9_-]`
/// - `icon:<slug>` where `<slug>` is 1..=32 ASCII `[a-z0-9_-]`
/// - `emoji:<glyph>` where `<glyph>` is 1..=32 UTF-8 bytes (<= 8 Unicode scalars),
///   containing no control chars, whitespace, or HTML delimiter characters.
pub fn normalize_avatar_icon(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64 {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "avatar_icon")
            .with_param("reason", "too_long"));
    }
    if let Some(slug) = trimmed
        .strip_prefix("platform:")
        .or_else(|| trimmed.strip_prefix("icon:"))
    {
        let valid_slug = !slug.is_empty()
            && slug.len() <= 32
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if valid_slug {
            return Ok(Some(trimmed.to_string()));
        }
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "avatar_icon")
            .with_param("reason", "invalid_slug"));
    }
    if let Some(glyph) = trimmed.strip_prefix("emoji:") {
        let scalar_count = glyph.chars().count();
        let valid_glyph = !glyph.is_empty()
            && glyph.len() <= 32
            && scalar_count <= 8
            && glyph.chars().all(|c| {
                !c.is_control()
                    && !c.is_whitespace()
                    && !matches!(c, '<' | '>' | '"' | '\'' | '&' | '\\')
            });
        if valid_glyph {
            return Ok(Some(trimmed.to_string()));
        }
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "avatar_icon")
            .with_param("reason", "invalid_emoji"));
    }
    Err(AppError::new(ErrorCode::ValidationFailed)
        .with_param("field", "avatar_icon")
        .with_param("reason", "unsupported_prefix"))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileFilter {
    pub search: Option<String>,
    pub group_id: Option<Uuid>,
    pub tag_id: Option<Uuid>,
    pub proxy_id: Option<Uuid>,
    pub include_deleted: bool,
    pub only_deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ProfileDetail {
    pub profile: Profile,
    pub fingerprint: ProfileFingerprint,
    pub proxy: Option<ProxyNode>,
    pub tags: Vec<Tag>,
    pub accounts: Vec<ProfileAccount>,
    pub extension_ids: Vec<Uuid>,
    pub runtime_status: ProfileRuntimeStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TrashProfileEntry {
    pub profile: Profile,
    pub deleted_at: i64,
    pub expires_at: i64,
    pub days_remaining: u32,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Group {
    pub id: Uuid,
    pub name: String,
    pub color: Option<String>,
    pub sort_order: i32,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct GroupWithCount {
    pub group: Group,
    pub profile_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct Tag {
    pub id: Uuid,
    pub name: String,
    pub color: Option<String>,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct TagWithCount {
    pub tag: Tag,
    pub profile_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ProxyNode {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub has_password: bool,
    pub last_exit_ip: Option<String>,
    pub last_country: Option<String>,
    pub last_city: Option<String>,
    pub last_timezone: Option<String>,
    pub last_latitude: Option<f64>,
    pub last_longitude: Option<f64>,
    pub last_latency_ms: Option<u32>,
    pub health_status: ProxyHealthStatus,
    pub last_checked_at: Option<i64>,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ProxyHealthReport {
    pub proxy_id: Uuid,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub latency_ms: Option<u32>,
    pub health_status: ProxyHealthStatus,
    pub checked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProxyUsage {
    pub proxy_id: Uuid,
    pub count: u32,
    pub profile_ids: Vec<Uuid>,
    pub profile_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileAccount {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub service_label: String,
    pub username_or_email: String,
    #[serde(default)]
    pub site_origin: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    pub has_secret_notes: bool,
    pub has_totp: bool,
    pub totp_digits: u8,
    pub totp_period: u32,
    pub totp_algorithm: TotpAlgorithm,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Validates and normalizes an account `site_origin` used to bind Blind Agent Autofill.
///
/// Security invariants:
/// - Accepts `https://<host>[:<port>]` (stripping path/query/fragment to pure origin).
/// - Accepts `http://` ONLY for loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) so
///   credentials are never blind-filled over plaintext remote HTTP.
/// - Rejects embedded credentials (`user:pass@`), non-HTTP(S) schemes, and control chars.
pub fn normalize_site_origin(raw: Option<String>) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 16_384 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "invalid_origin"));
    }

    let parsed = url::Url::parse(trimmed).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "invalid_url")
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "credentials_forbidden"));
    }

    let scheme = parsed.scheme();
    let host_raw = parsed.host_str().ok_or_else(|| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "missing_host")
    })?;
    let host_lower = host_raw.to_ascii_lowercase();
    let host_clean = host_lower.strip_suffix('.').unwrap_or(&host_lower);
    if host_clean.is_empty() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "missing_host"));
    }

    let is_loopback = matches!(host_clean, "localhost" | "127.0.0.1" | "[::1]");
    match scheme {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "site_origin")
                .with_param("reason", "https_required"));
        }
        _ => {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "site_origin")
                .with_param("reason", "unsupported_scheme"));
        }
    }

    let origin = match parsed.port() {
        Some(port) => format!("{scheme}://{host_clean}:{port}"),
        None => format!("{scheme}://{host_clean}"),
    };
    if origin.len() > 256 || origin.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "site_origin")
            .with_param("reason", "invalid_origin"));
    }
    Ok(Some(origin))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ExtensionRecord {
    pub id: Uuid,
    pub addon_id: String,
    pub name: String,
    pub version: String,
    pub icon_rel_path: Option<String>,
    pub dir_rel_path: String,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub xpi_sha256: Option<String>,
    #[serde(default)]
    pub tree_sha256: Option<String>,
    #[serde(default)]
    pub strict_integrity: bool,
    pub enabled_by_default: bool,
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileLease {
    pub profile_id: Uuid,
    pub pid: u32,
    pub process_start_time: u64,
    pub bridge_port: Option<u16>,
    #[serde(default)]
    pub cdp_port: Option<u16>,
    pub acquired_at: i64,
    pub heartbeat_at: i64,
    #[serde(default)]
    pub clear_on_exit: ClearOnExit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct KernelRecord {
    pub version: String,
    pub firefox_major: u32,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub dialect: Option<ChromiumDialect>,
    #[serde(default)]
    pub source_repo: Option<String>,
    #[serde(default)]
    pub binary_path_override: Option<String>,
    pub dir_rel_path: String,
    pub sha256: String,
    pub source: String,
    pub ubo_rel_path: Option<String>,
    pub is_active: bool,
    pub installed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct BackupInfo {
    pub file_name: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
pub struct AppSettings {
    pub language: String,
    pub theme: AppTheme,
    pub strict_proxy_mode: bool,
    pub idle_lock_minutes: Option<u32>,
    pub kernel_mirror_url: Option<String>,
    pub kernel_download_proxy_id: Option<Uuid>,
    pub trash_retention_days: u32,
    pub geoip_mmdb_rel_path: Option<String>,
    pub browser_window_mode: BrowserWindowSizeMode,
    pub browser_window_width: u32,
    pub browser_window_height: u32,
    pub remember_window_geometry: bool,
}

impl AppSettings {
    pub const fn browser_window_policy(&self) -> BrowserWindowPolicy {
        BrowserWindowPolicy {
            mode: self.browser_window_mode,
            custom_width: self.browser_window_width,
            custom_height: self.browser_window_height,
            remember_geometry: self.remember_window_geometry,
        }
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: "auto".to_string(),
            theme: AppTheme::System,
            strict_proxy_mode: false,
            idle_lock_minutes: None,
            kernel_mirror_url: None,
            kernel_download_proxy_id: None,
            trash_retention_days: 30,
            geoip_mmdb_rel_path: None,
            browser_window_mode: BrowserWindowSizeMode::QuarterScreen,
            browser_window_width: DEFAULT_BROWSER_WINDOW_WIDTH,
            browser_window_height: DEFAULT_BROWSER_WINDOW_HEIGHT,
            remember_window_geometry: true,
        }
    }
}

/// Custom `Deserialize` delegates to a `#[serde(default)]` mirror struct so legacy/partial
/// settings JSON payloads deserialize cleanly while keeping all `specta::Type` fields
/// strictly required in `bindings.ts` (`L-010`).
impl<'de> Deserialize<'de> for AppSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(default)]
        struct AppSettingsDe {
            language: String,
            theme: AppTheme,
            strict_proxy_mode: bool,
            idle_lock_minutes: Option<u32>,
            kernel_mirror_url: Option<String>,
            kernel_download_proxy_id: Option<Uuid>,
            trash_retention_days: u32,
            geoip_mmdb_rel_path: Option<String>,
            browser_window_mode: BrowserWindowSizeMode,
            browser_window_width: u32,
            browser_window_height: u32,
            remember_window_geometry: bool,
        }

        impl Default for AppSettingsDe {
            fn default() -> Self {
                let d = AppSettings::default();
                Self {
                    language: d.language,
                    theme: d.theme,
                    strict_proxy_mode: d.strict_proxy_mode,
                    idle_lock_minutes: d.idle_lock_minutes,
                    kernel_mirror_url: d.kernel_mirror_url,
                    kernel_download_proxy_id: d.kernel_download_proxy_id,
                    trash_retention_days: d.trash_retention_days,
                    geoip_mmdb_rel_path: d.geoip_mmdb_rel_path,
                    browser_window_mode: d.browser_window_mode,
                    browser_window_width: d.browser_window_width,
                    browser_window_height: d.browser_window_height,
                    remember_window_geometry: d.remember_window_geometry,
                }
            }
        }

        let de = AppSettingsDe::deserialize(deserializer)?;
        Ok(Self {
            language: de.language,
            theme: de.theme,
            strict_proxy_mode: de.strict_proxy_mode,
            idle_lock_minutes: de.idle_lock_minutes,
            kernel_mirror_url: de.kernel_mirror_url,
            kernel_download_proxy_id: de.kernel_download_proxy_id,
            trash_retention_days: de.trash_retention_days,
            geoip_mmdb_rel_path: de.geoip_mmdb_rel_path,
            browser_window_mode: de.browser_window_mode,
            browser_window_width: de.browser_window_width,
            browser_window_height: de.browser_window_height,
            remember_window_geometry: de.remember_window_geometry,
        })
    }
}

// ============================================================================
// Engine, Cookies, Preflight & Sync DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct PrepareLaunchRequest {
    #[serde(default)]
    pub browser_theme_color: Option<String>,
    pub profile_id: Uuid,
    pub kernel_binary_path: PathBuf,
    pub kernel_resources_dir: PathBuf,
    pub browser_data_dir: PathBuf,
    pub startup_urls: Vec<String>,
    pub bridge_port: Option<u16>,
    pub target_os: TargetOs,
    pub camou_config: serde_json::Value,
    pub camou_prefs: Option<serde_json::Value>,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub chromium_args: Vec<String>,
    #[serde(default)]
    pub extension_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub cdp_enabled: bool,
    #[serde(default)]
    pub window_size: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct LaunchPlan {
    pub profile_id: Uuid,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub browser_data_dir: PathBuf,
    pub bridge_port: Option<u16>,
    #[serde(default)]
    pub cdp_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RunningInstance {
    pub profile_id: Uuid,
    pub pid: u32,
    pub process_start_time: u64,
    pub bridge_port: Option<u16>,
    pub started_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProcessExitInfo {
    pub profile_id: Uuid,
    pub pid: u32,
    pub exit_code: Option<i32>,
    pub clean_stop: bool,
    pub exited_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CookieImportStats {
    pub added: u32,
    pub updated: u32,
    pub skipped: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct PreflightDiagnostic {
    pub severity: PreflightSeverity,
    pub error: AppError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct PreflightReport {
    pub passed: bool,
    pub diagnostics: Vec<PreflightDiagnostic>,
    pub filtered_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SyncSummary {
    pub pushed_count: u32,
    pub pulled_count: u32,
    pub latest_revision: i64,
    pub cursor: Option<String>,
}

// ============================================================================
// Non-IPC Sensitive / Storage-Mutation Helper Types (Redacted Debug, No Serde)
// ============================================================================

/// Update intent for AEAD-encrypted BLOB columns (`proxies.password_enc`,
/// `profile_accounts.secret_notes_enc`, `profile_accounts.totp_secret_enc`).
/// Prevents accidentally wiping an existing encrypted secret during metadata edits.
#[derive(Clone, PartialEq, Eq)]
pub enum SecretBlobUpdate {
    /// Leave existing BLOB untouched on update (writes NULL on insert).
    Keep,
    /// Explicitly clear BLOB to NULL.
    Clear,
    /// Replace BLOB with these AEAD ciphertext bytes.
    Set(Vec<u8>),
}

impl fmt::Debug for SecretBlobUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => f.write_str("Keep"),
            Self::Clear => f.write_str("Clear"),
            Self::Set(bytes) => write!(f, "Set([REDACTED {} bytes])", bytes.len()),
        }
    }
}

/// Encrypted account BLOBs retrieved from SQLite for in-memory decryption by `VaultManager`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountSecretsEnc {
    pub account_id: Uuid,
    pub profile_id: Uuid,
    pub password_enc: Option<Vec<u8>>,
    pub secret_notes_enc: Option<Vec<u8>>,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub totp_digits: u8,
    pub totp_period: u32,
    pub totp_algorithm: TotpAlgorithm,
}

impl fmt::Debug for AccountSecretsEnc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSecretsEnc")
            .field("account_id", &self.account_id)
            .field("profile_id", &self.profile_id)
            .field(
                "password_enc",
                &self
                    .password_enc
                    .as_ref()
                    .map(|b| format!("[REDACTED {} bytes]", b.len())),
            )
            .field(
                "secret_notes_enc",
                &self
                    .secret_notes_enc
                    .as_ref()
                    .map(|b| format!("[REDACTED {} bytes]", b.len())),
            )
            .field(
                "totp_secret_enc",
                &self
                    .totp_secret_enc
                    .as_ref()
                    .map(|b| format!("[REDACTED {} bytes]", b.len())),
            )
            .field("totp_digits", &self.totp_digits)
            .field("totp_period", &self.totp_period)
            .field("totp_algorithm", &self.totp_algorithm)
            .finish()
    }
}

// ============================================================================
// Zero-Trust Scoped Agent Keys, Security Audit Log & Human Takeover Models
// ============================================================================

pub const AGENT_SCOPE_PROFILES_READ: &str = "profiles:read";
pub const AGENT_SCOPE_PROFILES_LAUNCH: &str = "profiles:launch";
pub const AGENT_SCOPE_PROFILES_MANAGE: &str = "profiles:manage";
pub const AGENT_SCOPE_CDP_CONNECT: &str = "cdp:connect";
pub const AGENT_SCOPE_COOKIES_READ: &str = "cookies:read";
pub const AGENT_SCOPE_COOKIES_WRITE: &str = "cookies:write";
pub const AGENT_SCOPE_AUTOFILL_BLIND: &str = "autofill:blind";
pub const AGENT_SCOPE_PROXIES_READ: &str = "proxies:read";
pub const AGENT_SCOPE_PROXIES_CHECK: &str = "proxies:check";
pub const AGENT_SCOPE_AUDIT_READ: &str = "audit:read";

/// Exhaustive allowlist of valid scoped Agent Key permissions.
///
/// Note: No API/MCP scope returns raw Vault passwords, TOTP seeds, or vault keys.
/// `cdp:connect` is a high-privilege scope granting raw loopback DevTools WebSocket access
/// strictly to browser sessions launched by that agent key (callers holding CDP access can
/// inspect live page DOM and network traffic inside those sessions).
pub const ALL_AGENT_SCOPES: [&str; 10] = [
    AGENT_SCOPE_PROFILES_READ,
    AGENT_SCOPE_PROFILES_LAUNCH,
    AGENT_SCOPE_PROFILES_MANAGE,
    AGENT_SCOPE_CDP_CONNECT,
    AGENT_SCOPE_COOKIES_READ,
    AGENT_SCOPE_COOKIES_WRITE,
    AGENT_SCOPE_AUTOFILL_BLIND,
    AGENT_SCOPE_PROXIES_READ,
    AGENT_SCOPE_PROXIES_CHECK,
    AGENT_SCOPE_AUDIT_READ,
];

/// Public metadata for a scoped local AI Agent / Automation API key (never holds token or hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AgentKeyRecord {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub allowed_profile_ids: Vec<Uuid>,
    pub allowed_domains: Vec<String>,
    pub rate_limit_rpm: u32,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AgentKeyRecord {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn allows_profile(&self, profile_id: Uuid) -> bool {
        self.allowed_profile_ids.is_empty() || self.allowed_profile_ids.contains(&profile_id)
    }

    pub fn is_active_at(&self, now_ms: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|exp| exp > now_ms)
    }
}

/// Internal authentication record pairing [`AgentKeyRecord`] with its SHA-256 hash.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentKeyAuthRecord {
    pub record: AgentKeyRecord,
    pub key_hash_sha256: String,
}

impl fmt::Debug for AgentKeyAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentKeyAuthRecord")
            .field("record", &self.record)
            .field("key_hash_sha256", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    Human,
    Agent,
    System,
}

impl AuditActorType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::System => "system",
        }
    }
}

impl FromStr for AuditActorType {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "human" => Ok(Self::Human),
            "agent" => Ok(Self::Agent),
            "system" => Ok(Self::System),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "actor_type")
                .with_param("reason", "invalid_actor_type")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
    Warn,
}

impl AuditDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Warn => "warn",
        }
    }
}

impl FromStr for AuditDecision {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "warn" => Ok(Self::Warn),
            _ => Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "decision")
                .with_param("reason", "invalid_decision")),
        }
    }
}

/// Persisted security audit trail entry (never contains secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct SecurityAuditLogEntry {
    pub id: i64,
    pub created_at: i64,
    pub actor_type: AuditActorType,
    pub agent_key_id: Option<Uuid>,
    pub agent_name: Option<String>,
    pub profile_id: Option<Uuid>,
    pub action: String,
    pub decision: AuditDecision,
    pub target: Option<String>,
    pub reason: Option<String>,
}

/// Input payload for appending a new [`SecurityAuditLogEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSecurityAuditLog {
    pub created_at: i64,
    pub actor_type: AuditActorType,
    pub agent_key_id: Option<Uuid>,
    pub agent_name: Option<String>,
    pub profile_id: Option<Uuid>,
    pub action: String,
    pub decision: AuditDecision,
    pub target: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AuditLogFilter {
    #[serde(default)]
    pub decision: Option<AuditDecision>,
    #[serde(default)]
    pub profile_id: Option<Uuid>,
    #[serde(default)]
    pub agent_key_id: Option<Uuid>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum HumanTakeoverStatus {
    Pending,
    Resumed,
    Rejected,
}

/// Live human-in-the-loop (HITL) pause/takeover request raised by an AI agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct HumanTakeoverRequest {
    pub id: Uuid,
    pub profile_id: Uuid,
    pub profile_name: String,
    pub agent_key_id: Option<Uuid>,
    pub agent_name: Option<String>,
    pub reason: String,
    pub note: Option<String>,
    pub status: HumanTakeoverStatus,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

/// Decrypted upstream proxy coordinates passed strictly in memory to `ProxyTransport`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxyUpstream {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl fmt::Debug for ResolvedProxyUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedProxyUpstream")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_string_mappings_match_sqlite_constraints() {
        assert_eq!(ProxyProtocol::Http.as_str(), "http");
        assert_eq!(ProxyProtocol::Https.as_str(), "https");
        assert_eq!(ProxyProtocol::Socks5.as_str(), "socks5");
        assert_eq!(
            "HTTP".parse::<ProxyProtocol>().unwrap(),
            ProxyProtocol::Http
        );
        assert_eq!(
            "socks5h".parse::<ProxyProtocol>().unwrap(),
            ProxyProtocol::Socks5
        );
        assert!("ftp".parse::<ProxyProtocol>().is_err());

        assert_eq!(ProxyHealthStatus::Ok.as_str(), "ok");
        assert_eq!(ProxyHealthStatus::Warn.as_str(), "warn");
        assert_eq!(ProxyHealthStatus::Error.as_str(), "error");
        assert_eq!(ProxyHealthStatus::Unchecked.as_str(), "unchecked");
        assert_eq!(
            "warn".parse::<ProxyHealthStatus>().unwrap(),
            ProxyHealthStatus::Warn
        );

        assert_eq!(TargetOs::Windows.as_str(), "windows");
        assert_eq!(TargetOs::Macos.as_str(), "macos");
        assert_eq!(TargetOs::Linux.as_str(), "linux");
        assert_eq!("MACOS".parse::<TargetOs>().unwrap(), TargetOs::Macos);

        assert_eq!(TotpAlgorithm::Sha1.as_str(), "SHA1");
        assert_eq!(TotpAlgorithm::Sha256.as_str(), "SHA256");
        assert_eq!(TotpAlgorithm::Sha512.as_str(), "SHA512");
        assert_eq!(
            "sha-256".parse::<TotpAlgorithm>().unwrap(),
            TotpAlgorithm::Sha256
        );
        assert_eq!(
            "MD5".parse::<TotpAlgorithm>().unwrap_err().code,
            ErrorCode::InvalidTotpSecret
        );

        assert_eq!(EngineKind::default(), EngineKind::Camoufox);
        assert_eq!(EngineKind::Camoufox.as_str(), "camoufox");
        assert_eq!(EngineKind::Chromium.as_str(), "chromium");
        assert_eq!(
            EngineKind::parse_str("CAMOUFOX").unwrap(),
            EngineKind::Camoufox
        );
        assert_eq!(
            "chromium".parse::<EngineKind>().unwrap(),
            EngineKind::Chromium
        );
        assert_eq!(
            EngineKind::parse_str("webkit").unwrap_err().code,
            ErrorCode::ValidationFailed
        );

        assert_eq!(ChromiumDialect::default(), ChromiumDialect::Apostate);
        assert_eq!(ChromiumDialect::Apostate.as_str(), "apostate");
        assert_eq!(
            ChromiumDialect::FingerprintChromium.as_str(),
            "fingerprint_chromium"
        );
        assert_eq!(ChromiumDialect::Ovobrowser.as_str(), "ovobrowser");
        assert_eq!(ChromiumDialect::Vanilla.as_str(), "vanilla");
        assert_eq!(
            ChromiumDialect::parse_str("fingerprint-chromium").unwrap(),
            ChromiumDialect::FingerprintChromium
        );
        assert_eq!(
            "ovobrowser".parse::<ChromiumDialect>().unwrap(),
            ChromiumDialect::Ovobrowser
        );
        assert_eq!(
            "VANILLA".parse::<ChromiumDialect>().unwrap(),
            ChromiumDialect::Vanilla
        );
        assert_eq!(
            ChromiumDialect::parse_str("unknown").unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }

    #[test]
    fn core_models_json_round_trip() {
        let profile_id = Uuid::new_v4();
        let profile = Profile {
            id: profile_id,
            name: "Personal Gmail".into(),
            group_id: Some(Uuid::new_v4()),
            proxy_id: Some(Uuid::new_v4()),
            kernel_version: Some("159.0-beta.43".into()),
            startup_urls: vec!["https://mail.google.com".into()],
            notes: "Main account".into(),
            status_badge: Some("active".into()),
            color: Some("#2563eb".into()),
            avatar_icon: Some("platform:gmail".into()),
            browser_theme_color: None,
            clear_on_exit: Default::default(),
            engine_kind: EngineKind::Camoufox,
            cdp_enabled: false,
            ubo_enabled: true,
            launch_count: 5,
            last_used_at: Some(1_700_000_000_000),
            revision: 3,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_100,
            deleted_at: None,
        };
        let p_round: Profile =
            serde_json::from_str(&serde_json::to_string(&profile).unwrap()).unwrap();
        assert_eq!(p_round, profile);

        assert_eq!(normalize_avatar_icon(None).unwrap(), None);
        assert_eq!(normalize_avatar_icon(Some("   ".into())).unwrap(), None);
        assert_eq!(
            normalize_avatar_icon(Some(" platform:tiktok ".into())).unwrap(),
            Some("platform:tiktok".into())
        );
        assert_eq!(
            normalize_avatar_icon(Some("icon:shopping-bag".into())).unwrap(),
            Some("icon:shopping-bag".into())
        );
        assert_eq!(
            normalize_avatar_icon(Some("emoji:🛍️".into())).unwrap(),
            Some("emoji:🛍️".into())
        );
        assert_eq!(
            normalize_avatar_icon(Some("https://evil.test/x.png".into()))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            normalize_avatar_icon(Some("platform:UPPER".into()))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            normalize_avatar_icon(Some("emoji:<script>".into()))
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );

        let fp = ProfileFingerprint {
            profile_id,
            engine_type: "camoufox".into(),
            preset_id: "win11-rtx3060-16g".into(),
            target_os: TargetOs::Windows,
            hardware: PinnedHardware {
                preset_id: "win11-rtx3060-16g".into(),
                target_os: TargetOs::Windows,
                os_version: "10.0".into(),
                display_label: "Win 11 · RTX 3060".into(),
                gpu_summary: "RTX 3060".into(),
                memory_gb: 16,
                properties: serde_json::Map::new(),
            },
            network_policy: NetworkPolicy::default(),
            custom_overrides: serde_json::json!({}),
            pinned_at: 1_700_000_000_000,
            revision: 1,
            updated_at: 1_700_000_000_000,
        };
        let fp_round: ProfileFingerprint =
            serde_json::from_str(&serde_json::to_string(&fp).unwrap()).unwrap();
        assert_eq!(fp_round, fp);

        let vault = VaultStatus {
            mode: VaultMode::Seamless,
            unlocked: true,
            key_storage: VaultKeyStorage::PortableFile,
            portable_unprotected: true,
            idle_lock_minutes: Some(15),
        };
        let v_json = serde_json::to_value(&vault).unwrap();
        assert_eq!(v_json["mode"], "seamless");
        assert_eq!(v_json["key_storage"], "portable_file");
        let v_round: VaultStatus = serde_json::from_value(v_json).unwrap();
        assert_eq!(v_round, vault);

        let settings = AppSettings::default();
        let s_round: AppSettings =
            serde_json::from_str(&serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(s_round, settings);
        assert_eq!(s_round.trash_retention_days, 30);
        assert_eq!(
            s_round.browser_window_mode,
            BrowserWindowSizeMode::QuarterScreen
        );
        assert_eq!(s_round.browser_window_width, DEFAULT_BROWSER_WINDOW_WIDTH);
        assert_eq!(s_round.browser_window_height, DEFAULT_BROWSER_WINDOW_HEIGHT);
        assert!(s_round.remember_window_geometry);

        // Legacy partial AppSettings JSON (without browser_window_* fields) deserializes with defaults
        let legacy: AppSettings = serde_json::from_str(
            r#"{"language":"zh-CN","theme":"dark","strict_proxy_mode":true,"trash_retention_days":14}"#,
        )
        .unwrap();
        assert_eq!(legacy.language, "zh-CN");
        assert_eq!(legacy.theme, AppTheme::Dark);
        assert!(legacy.strict_proxy_mode);
        assert_eq!(legacy.trash_retention_days, 14);
        assert_eq!(
            legacy.browser_window_mode,
            BrowserWindowSizeMode::QuarterScreen
        );
        assert_eq!(legacy.browser_window_width, DEFAULT_BROWSER_WINDOW_WIDTH);
        assert_eq!(legacy.browser_window_height, DEFAULT_BROWSER_WINDOW_HEIGHT);
        assert!(legacy.remember_window_geometry);

        let preflight = PreflightReport {
            passed: false,
            diagnostics: vec![PreflightDiagnostic {
                severity: PreflightSeverity::Blocking,
                error: AppError::new(ErrorCode::TimezoneMismatch)
                    .with_param("proxy_tz", "America/New_York")
                    .with_param("profile_tz", "Asia/Tokyo"),
            }],
            filtered_keys: vec!["canvas:seed".into()],
        };
        let pf_round: PreflightReport =
            serde_json::from_str(&serde_json::to_string(&preflight).unwrap()).unwrap();
        assert_eq!(pf_round, preflight);

        let proxy = ProxyNode {
            id: Uuid::new_v4(),
            name: "US Residential #1".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.4".into(),
            port: 1080,
            username: Some("proxyuser".into()),
            has_password: true,
            last_exit_ip: Some("198.51.100.4".into()),
            last_country: Some("US".into()),
            last_city: Some("New York".into()),
            last_timezone: Some("America/New_York".into()),
            last_latitude: Some(40.7128),
            last_longitude: Some(-74.0060),
            last_latency_ms: Some(42),
            health_status: ProxyHealthStatus::Ok,
            last_checked_at: Some(1_700_000_000_500),
            revision: 2,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_500,
            deleted_at: None,
        };
        let proxy_round: ProxyNode =
            serde_json::from_str(&serde_json::to_string(&proxy).unwrap()).unwrap();
        assert_eq!(proxy_round, proxy);

        let account = ProfileAccount {
            id: Uuid::new_v4(),
            profile_id,
            service_label: "Google".into(),
            username_or_email: "alex@gmail.com".into(),
            site_origin: Some("https://accounts.google.com".into()),
            has_password: true,
            has_secret_notes: true,
            has_totp: true,
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
            revision: 1,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
        };
        let acct_round: ProfileAccount =
            serde_json::from_str(&serde_json::to_string(&account).unwrap()).unwrap();
        assert_eq!(acct_round, account);

        let extension = ExtensionRecord {
            id: Uuid::new_v4(),
            addon_id: "uBlock0@raymondhill.net".into(),
            name: "uBlock Origin".into(),
            version: "1.60.0".into(),
            icon_rel_path: Some("extensions/ubo/icon.png".into()),
            dir_rel_path: "extensions/ubo".into(),
            engine_kind: EngineKind::Camoufox,
            xpi_sha256: Some("deadbeef".into()),
            tree_sha256: Some("cafebabe".into()),
            strict_integrity: false,
            enabled_by_default: true,
            revision: 1,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_000_000,
            deleted_at: None,
        };
        let ext_round: ExtensionRecord =
            serde_json::from_str(&serde_json::to_string(&extension).unwrap()).unwrap();
        assert_eq!(ext_round, extension);

        let lease = ProfileLease {
            profile_id,
            pid: 4242,
            process_start_time: 1_700_000_000,
            bridge_port: Some(10801),
            cdp_port: Some(9222),
            acquired_at: 1_700_000_000_100,
            heartbeat_at: 1_700_000_000_200,
            clear_on_exit: Default::default(),
        };
        let lease_round: ProfileLease =
            serde_json::from_str(&serde_json::to_string(&lease).unwrap()).unwrap();
        assert_eq!(lease_round, lease);

        let kernel = KernelRecord {
            version: "159.0-beta.43".into(),
            firefox_major: 159,
            engine_kind: EngineKind::Camoufox,
            dialect: None,
            source_repo: Some("daijro/camoufox".into()),
            binary_path_override: None,
            dir_rel_path: "kernels/camoufox-159.0-beta.43".into(),
            sha256: "abcdef0123456789".into(),
            source: "github".into(),
            ubo_rel_path: Some("kernels/camoufox-159.0-beta.43/addons/UBO".into()),
            is_active: true,
            installed_at: 1_700_000_000_000,
        };
        let kernel_round: KernelRecord =
            serde_json::from_str(&serde_json::to_string(&kernel).unwrap()).unwrap();
        assert_eq!(kernel_round, kernel);

        let limits = HostHardwareLimits {
            logical_cores: 16,
            total_memory_gb: 32,
        };
        assert_eq!(
            serde_json::from_str::<HostHardwareLimits>(&serde_json::to_string(&limits).unwrap())
                .unwrap(),
            limits
        );

        let usage = StorageUsageReport {
            kernels_bytes: 100,
            trash_bytes: 20,
            extensions_bytes: 30,
            logs_bytes: 10,
            profiles_state_bytes: 400,
            profiles_safe_cache_bytes: 50,
            total_bytes: 610,
        };
        assert_eq!(
            serde_json::from_str::<StorageUsageReport>(&serde_json::to_string(&usage).unwrap())
                .unwrap(),
            usage
        );

        let prof_usage = ProfileDiskUsage {
            profile_id,
            engine_kind: EngineKind::Chromium,
            state_bytes: 400,
            safe_cache_bytes: 50,
            total_bytes: 450,
            estimated_entries_with_cache: 120,
            estimated_entries_without_cache: 40,
        };
        assert_eq!(
            serde_json::from_str::<ProfileDiskUsage>(&serde_json::to_string(&prof_usage).unwrap())
                .unwrap(),
            prof_usage
        );

        let clean = CleanCacheResult {
            profile_id,
            engine_kind: EngineKind::Chromium,
            freed_bytes: 50,
            removed_entries: 80,
            removed_paths: vec!["Default/Cache".into()],
            skipped_paths: vec![],
        };
        assert_eq!(
            serde_json::from_str::<CleanCacheResult>(&serde_json::to_string(&clean).unwrap())
                .unwrap(),
            clean
        );

        let integrity = ExtensionIntegrityStatus {
            extension_id: extension.id,
            state: ExtensionIntegrityState::Verified,
            expected_tree_sha256: Some("cafebabe".into()),
            actual_tree_sha256: Some("cafebabe".into()),
            xpi_sha256: Some("deadbeef".into()),
            strict_integrity: true,
            detail: None,
        };
        assert_eq!(
            serde_json::from_str::<ExtensionIntegrityStatus>(
                &serde_json::to_string(&integrity).unwrap()
            )
            .unwrap(),
            integrity
        );
    }

    #[test]
    fn sensitive_types_redact_debug_output() {
        let upstream = ResolvedProxyUpstream {
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.4".into(),
            port: 1080,
            username: Some("proxyuser".into()),
            password: Some("super-secret-proxy-pass".into()),
        };
        let up_dbg = format!("{upstream:?}");
        assert!(!up_dbg.contains("super-secret-proxy-pass"));
        assert!(up_dbg.contains("[REDACTED]"));

        let blob = SecretBlobUpdate::Set(b"raw-secret-ciphertext".to_vec());
        let blob_dbg = format!("{blob:?}");
        assert!(!blob_dbg.contains("raw-secret-ciphertext"));
        assert!(blob_dbg.contains("[REDACTED 21 bytes]"));

        let enc = AccountSecretsEnc {
            account_id: Uuid::new_v4(),
            profile_id: Uuid::new_v4(),
            password_enc: Some(b"blind-password-bytes".to_vec()),
            secret_notes_enc: Some(b"secret-note-bytes".to_vec()),
            totp_secret_enc: Some(b"totp-secret-bytes".to_vec()),
            totp_digits: 6,
            totp_period: 30,
            totp_algorithm: TotpAlgorithm::Sha1,
        };
        let enc_dbg = format!("{enc:?}");
        assert!(!enc_dbg.contains("blind-password-bytes"));
        assert!(!enc_dbg.contains("secret-note-bytes"));
        assert!(!enc_dbg.contains("totp-secret-bytes"));
        assert!(enc_dbg.contains("[REDACTED 20 bytes]"));
        assert!(enc_dbg.contains("[REDACTED 17 bytes]"));

        let otp = ParsedOtpAuth {
            label: Some("Google:alex@gmail.com".into()),
            issuer: Some("Google".into()),
            account_name: Some("alex@gmail.com".into()),
            secret_base32: "JBSWY3DPEHPK3PXP".into(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let otp_dbg = format!("{otp:?}");
        assert!(!otp_dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(otp_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn normalize_site_origin_strips_paths_and_rejects_remote_http_and_credentials() {
        assert_eq!(
            normalize_site_origin(Some("https://GitHub.com/login?next=1".into())).unwrap(),
            Some("https://github.com".into())
        );
        assert_eq!(
            normalize_site_origin(Some("https://admin.shopify.com:8443/store".into())).unwrap(),
            Some("https://admin.shopify.com:8443".into())
        );
        assert_eq!(
            normalize_site_origin(Some("http://127.0.0.1:8080/signin".into())).unwrap(),
            Some("http://127.0.0.1:8080".into())
        );
        assert!(normalize_site_origin(Some("http://example.com/login".into())).is_err());
        assert!(normalize_site_origin(Some("https://user:pass@github.com".into())).is_err());
        assert!(normalize_site_origin(Some("javascript:alert(1)".into())).is_err());
        assert!(normalize_site_origin(Some("https://github.com/\x00login".into())).is_err());
        assert!(normalize_site_origin(Some("https://git hub.com/login".into())).is_err());

        // Long OAuth/SSO URLs (> 256 bytes) and non-ASCII query params normalize cleanly
        let long_oauth = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&state=登录_{}&code_challenge={}",
            "日本語",
            "A".repeat(420)
        );
        assert!(long_oauth.len() > 450);
        assert_eq!(
            normalize_site_origin(Some(long_oauth)).unwrap(),
            Some("https://accounts.google.com".into())
        );

        // Overlong normalized origin host itself is still rejected (> 256 bytes)
        let huge_host = format!("https://{}.example.com/login", "a".repeat(250));
        assert!(normalize_site_origin(Some(huge_host)).is_err());
        // Absurd raw URL length (> 16 KiB) is rejected upfront
        let huge_query = format!("https://github.com/login?x={}", "z".repeat(17_000));
        assert!(normalize_site_origin(Some(huge_query)).is_err());
    }

    #[test]
    fn network_policy_partial_json_deserializes_with_defaults() {
        let partial: NetworkPolicy = serde_json::from_str(
            r#"{"auto_proxy_align": false, "locale_language_override": "zh"}"#,
        )
        .expect("partial NetworkPolicy JSON should deserialize");
        assert!(!partial.auto_proxy_align);
        assert_eq!(partial.locale_language_override.as_deref(), Some("zh"));
        assert!(partial.webrtc_ipv4_only);
        assert_eq!(partial.strict_proxy, None);
        assert_eq!(partial.timezone_override, None);
        assert_eq!(partial.locale_region_override, None);
        assert_eq!(partial.geolocation_override, None);

        let empty: NetworkPolicy =
            serde_json::from_str("{}").expect("empty NetworkPolicy JSON should deserialize");
        assert_eq!(empty, NetworkPolicy::default());
        assert!(empty.auto_proxy_align);
        assert!(empty.webrtc_ipv4_only);
    }
}
