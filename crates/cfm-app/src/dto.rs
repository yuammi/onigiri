//! Shared `specta::Type` request and response DTOs for `cfm-app` services, `cfm-cli`,
//! and `apps/desktop/src-tauri` IPC commands (`F036`).
//!
//! SECURITY INVARIANT: Every struct carrying raw passwords, TOTP secrets, or secret notes
//! implements manual redacted `Debug` so accidental `{:?}` formatting can never leak secrets.

use std::fmt;
use std::ops::{Deref, DerefMut};

use cfm_domain::models::{
    AgentKeyRecord, AppSettings, AppTheme, BrowserWindowSizeMode, EngineKind,
    ExtensionIntegrityStatus, KernelRecord, NetworkPolicy, PreflightDiagnostic, PreflightReport,
    Profile, ProfileDetail, ProfileFilter, ProfileRuntimeStatus, ProxyProtocol, ProxyUsage,
    RunningInstance, RuntimeMode, TargetOs, TotpAlgorithm, VaultStatus,
};
use cfm_domain::BrandConfig;
use cfm_fingerprint::{ClampingWarning, PreflightIssue, ResolvedNetworkAlignment, SchemaSource};
use cfm_proxy::GeoIpStatus;
use cfm_storage::CfmpExtensionRef;
use serde::{Deserialize, Deserializer, Serialize};
use specta::Type;
use uuid::Uuid;

/// Default loopback TCP port for the opt-in Local Automation API (`127.0.0.1:47321`).
pub const DEFAULT_LOCAL_API_PORT: u16 = 47_321;

fn default_true() -> bool {
    true
}

fn default_local_api_port() -> u16 {
    DEFAULT_LOCAL_API_PORT
}

/// Deserializer for tri-state JSON patch fields (`Option<Option<T>>`):
/// - omitted field -> `None` (leave unchanged)
/// - explicit `null` -> `Some(None)` (clear to `NULL`)
/// - explicit value -> `Some(Some(v))` (update to `v`)
pub fn deserialize_patch_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

// ============================================================================
// Bootstrap & Settings DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AppBootstrapCounts {
    pub profiles: u32,
    pub running_profiles: u32,
    pub trash_profiles: u32,
    pub groups: u32,
    pub tags: u32,
    pub proxies: u32,
    pub extensions: u32,
    pub kernels: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CapabilitySummary {
    pub max_local_profiles: Option<u32>,
    pub supports_cloud_sync: bool,
    pub supports_team_workspace: bool,
    pub telemetry_enabled: bool,
}

/// Application settings DTO flattening [`AppSettings`] with additive opt-in preferences
/// persisted in the `settings` SQLite table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct GeneralSettings {
    #[serde(flatten)]
    pub base: AppSettings,
    #[serde(default)]
    pub firefox_disable_extension_auto_updates: bool,
    #[serde(default)]
    pub local_api_enabled: bool,
    #[serde(default = "default_local_api_port")]
    pub local_api_port: u16,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            base: AppSettings::default(),
            firefox_disable_extension_auto_updates: false,
            local_api_enabled: false,
            local_api_port: DEFAULT_LOCAL_API_PORT,
        }
    }
}

impl Deref for GeneralSettings {
    type Target = AppSettings;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl DerefMut for GeneralSettings {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AppBootstrap {
    pub brand: BrandConfig,
    pub runtime_mode: RuntimeMode,
    pub data_root: String,
    pub vault_status: VaultStatus,
    pub active_kernel: Option<KernelRecord>,
    #[serde(default)]
    pub active_chromium_kernel: Option<KernelRecord>,
    pub settings: GeneralSettings,
    pub geoip_status: GeoIpStatus,
    pub counts: AppBootstrapCounts,
    pub capabilities: CapabilitySummary,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UpdateSettingsPatch {
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub theme: Option<AppTheme>,
    #[serde(default)]
    pub strict_proxy_mode: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<u32>)]
    pub idle_lock_minutes: Option<Option<u32>>,
    #[serde(
        default,
        alias = "custom_mirror",
        deserialize_with = "deserialize_patch_option"
    )]
    #[specta(type = Option<String>)]
    pub kernel_mirror_url: Option<Option<String>>,
    #[serde(
        default,
        alias = "kernel_download_proxy",
        deserialize_with = "deserialize_patch_option"
    )]
    #[specta(type = Option<Uuid>)]
    pub kernel_download_proxy_id: Option<Option<Uuid>>,
    #[serde(default)]
    pub trash_retention_days: Option<u32>,
    #[serde(default)]
    pub browser_window_mode: Option<BrowserWindowSizeMode>,
    #[serde(default)]
    pub browser_window_width: Option<u32>,
    #[serde(default)]
    pub browser_window_height: Option<u32>,
    #[serde(default)]
    pub remember_window_geometry: Option<bool>,
    #[serde(default)]
    pub firefox_disable_extension_auto_updates: Option<bool>,
    #[serde(default)]
    pub local_api_enabled: Option<bool>,
    #[serde(default)]
    pub local_api_port: Option<u16>,
}

// ============================================================================
// Trash & Extension DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CleanupTrashResult {
    pub purged_ids: Vec<Uuid>,
    pub purged_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileExtensionState {
    pub profile_id: Uuid,
    pub extension_ids: Vec<Uuid>,
    pub ubo_enabled: bool,
}

// ============================================================================
// Profile, Account, Preflight, Launch & Archive DTOs
// ============================================================================

/// Ergonomic profile filter with `#[serde(default)]` on every field (wraps `ProfileFilter`
/// so partial JSON objects like `{}` or `{"search":"x"}` deserialize cleanly).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ListProfilesFilter {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub group_id: Option<Uuid>,
    #[serde(default)]
    pub tag_id: Option<Uuid>,
    #[serde(default)]
    pub proxy_id: Option<Uuid>,
    #[serde(default)]
    pub runtime_status: Option<ProfileRuntimeStatus>,
    #[serde(default)]
    pub engine_kind: Option<EngineKind>,
    #[serde(default)]
    pub include_deleted: bool,
    #[serde(default)]
    pub only_deleted: bool,
}

impl ListProfilesFilter {
    pub fn to_domain_filter(&self) -> ProfileFilter {
        ProfileFilter {
            search: self.search.clone(),
            group_id: self.group_id,
            tag_id: self.tag_id,
            proxy_id: self.proxy_id,
            include_deleted: self.include_deleted,
            only_deleted: self.only_deleted,
        }
    }
}

/// Enriched row item returned by `list_profiles`, flattening all `Profile` fields at top level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ProfileListItem {
    #[serde(flatten)]
    pub profile: Profile,
    pub runtime_status: ProfileRuntimeStatus,
    pub preset_id: String,
    pub target_os: TargetOs,
    pub device_label: String,
    pub gpu_summary: String,
    pub primary_email: Option<String>,
    pub has_totp: bool,
    pub tag_ids: Vec<Uuid>,
    #[serde(default)]
    pub cdp_port: Option<u16>,
    #[serde(default)]
    pub cdp_ws_url: Option<String>,
    #[serde(default)]
    pub has_custom_addon_override: bool,
}

/// Enriched detail DTO flattening [`ProfileDetail`] alongside top-level dual-core & live
/// CDP metadata (`engine_kind`, `cdp_enabled`, `cdp_port`, `cdp_ws_url`,
/// `has_custom_addon_override`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ProfileDetailResponse {
    #[serde(flatten)]
    pub detail: ProfileDetail,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub cdp_enabled: bool,
    #[serde(default)]
    pub cdp_port: Option<u16>,
    #[serde(default)]
    pub cdp_ws_url: Option<String>,
    #[serde(default)]
    pub has_custom_addon_override: bool,
}

impl Deref for ProfileDetailResponse {
    type Target = ProfileDetail;

    fn deref(&self) -> &Self::Target {
        &self.detail
    }
}

impl DerefMut for ProfileDetailResponse {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.detail
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct CreateProfileRequest {
    pub name: String,
    #[serde(default)]
    pub group_id: Option<Uuid>,
    #[serde(default)]
    pub proxy_id: Option<Uuid>,
    #[serde(default)]
    pub kernel_version: Option<String>,
    #[serde(default)]
    pub startup_urls: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub status_badge: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub avatar_icon: Option<String>,
    #[serde(default)]
    pub browser_theme_color: Option<String>,
    #[serde(default)]
    pub clear_on_exit: cfm_domain::models::ClearOnExit,
    #[serde(default)]
    pub engine_kind: Option<EngineKind>,
    #[serde(default)]
    pub cdp_enabled: Option<bool>,
    #[serde(default = "default_true")]
    pub ubo_enabled: bool,
    #[serde(default)]
    pub target_os: Option<TargetOs>,
    #[serde(default)]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub network_policy: Option<NetworkPolicy>,
    #[serde(default)]
    pub custom_overrides: Option<serde_json::Value>,
    #[serde(default)]
    pub tag_ids: Vec<Uuid>,
    #[serde(default)]
    pub extension_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, Type)]
pub struct UpdateProfileRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<Uuid>)]
    pub group_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<Uuid>)]
    pub proxy_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub kernel_version: Option<Option<String>>,
    #[serde(default)]
    pub startup_urls: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub status_badge: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub color: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub avatar_icon: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub browser_theme_color: Option<Option<String>>,
    #[serde(default)]
    pub clear_on_exit: Option<cfm_domain::models::ClearOnExit>,
    #[serde(default)]
    pub cdp_enabled: Option<bool>,
    #[serde(default)]
    pub ubo_enabled: Option<bool>,
    #[serde(default)]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub network_policy: Option<NetworkPolicy>,
    #[serde(default)]
    pub custom_overrides: Option<serde_json::Value>,
    #[serde(default)]
    pub tag_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub extension_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CloneProfileOptions {
    #[serde(default)]
    pub new_name: Option<String>,
    #[serde(default)]
    pub copy_proxy: bool,
    #[serde(default = "default_true")]
    pub copy_extensions: bool,
    #[serde(default)]
    pub copy_cookies: bool,
    #[serde(default = "default_true")]
    pub copy_tags: bool,
}

impl Default for CloneProfileOptions {
    fn default() -> Self {
        Self {
            new_name: None,
            copy_proxy: false,
            copy_extensions: true,
            copy_cookies: false,
            copy_tags: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct LaunchOptions {
    #[serde(default)]
    pub force_ignore_warnings: bool,
}

/// `specta::Type` IPC wrapper around [`cfm_engine::LaunchProfileResult`], flattening
/// [`RunningInstance`] fields (`profile_id`, `pid`, `bridge_port`, `started_at`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct LaunchProfileResponse {
    #[serde(flatten)]
    pub instance: RunningInstance,
    pub preflight: PreflightReport,
    pub filtered_keys: Vec<String>,
    #[serde(default)]
    pub engine_kind: EngineKind,
    #[serde(default)]
    pub cdp_port: Option<u16>,
    #[serde(default)]
    pub cdp_ws_url: Option<String>,
    #[serde(default)]
    pub clamping_warnings: Vec<ClampingWarning>,
    #[serde(default)]
    pub extension_warnings: Vec<ExtensionIntegrityStatus>,
}

impl From<cfm_engine::LaunchProfileResult> for LaunchProfileResponse {
    fn from(res: cfm_engine::LaunchProfileResult) -> Self {
        Self {
            instance: res.instance,
            preflight: res.preflight,
            filtered_keys: res.filtered_keys,
            engine_kind: EngineKind::Camoufox,
            cdp_port: None,
            cdp_ws_url: None,
            clamping_warnings: Vec::new(),
            extension_warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AssignProxyResult {
    #[serde(flatten)]
    pub profile: Profile,
    pub proxy_usage: Option<ProxyUsage>,
    pub is_reused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct AccountTotpEntry {
    pub account_id: Uuid,
    pub profile_id: Uuid,
    pub code: String,
    pub remaining_seconds: u32,
    pub period: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct FingerprintPreflightPreview {
    pub passed: bool,
    pub can_force_ignore: bool,
    pub diagnostics: Vec<PreflightDiagnostic>,
    pub blocking_errors: Vec<PreflightIssue>,
    pub warnings: Vec<PreflightIssue>,
    pub filtered_keys: Vec<String>,
    pub resolved_network: ResolvedNetworkAlignment,
    pub schema_source: SchemaSource,
}

/// Options for `.onp` profile archive export (`skip_cache` defaults to `true`,
/// `include_cookie_snapshot` defaults to `false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ExportProfileArchiveOptions {
    #[serde(default = "default_true")]
    pub include_accounts: bool,
    #[serde(default = "default_true")]
    pub include_extensions: bool,
    #[serde(default)]
    pub skip_cache: Option<bool>,
    #[serde(default)]
    pub include_cookie_snapshot: Option<bool>,
}

impl ExportProfileArchiveOptions {
    pub fn effective_skip_cache(&self) -> bool {
        self.skip_cache.unwrap_or(true)
    }

    pub fn effective_include_cookie_snapshot(&self) -> bool {
        self.include_cookie_snapshot.unwrap_or(false)
    }
}

impl Default for ExportProfileArchiveOptions {
    fn default() -> Self {
        Self {
            include_accounts: true,
            include_extensions: true,
            skip_cache: Some(true),
            include_cookie_snapshot: Some(false),
        }
    }
}

/// Response returned by `import_profile_archive`, flattening [`ProfileDetailResponse`]
/// alongside archive import and optional Chromium cookie-snapshot restore metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ImportProfileArchiveResponse {
    #[serde(flatten)]
    pub detail: ProfileDetailResponse,
    pub was_encrypted: bool,
    pub accounts_imported: u32,
    pub extensions_bound: u32,
    pub missing_extensions: Vec<CfmpExtensionRef>,
    #[serde(default)]
    pub cookie_snapshot_restored: bool,
    #[serde(default)]
    pub cookie_snapshot_warning: Option<String>,
}

/// Request DTO for creating or updating a profile account.
/// Manual `Debug` strictly redacts `password`, `secret_notes`, and `totp_secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UpsertProfileAccountRequest {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub profile_id: Uuid,
    pub service_label: String,
    #[serde(default)]
    pub username_or_email: String,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub site_origin: Option<Option<String>>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub secret_notes: Option<String>,
    #[serde(default)]
    pub clear_secret_notes: bool,
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub clear_totp_secret: bool,
    #[serde(default)]
    pub totp_digits: Option<u8>,
    #[serde(default)]
    pub totp_period: Option<u32>,
    #[serde(default)]
    pub totp_algorithm: Option<TotpAlgorithm>,
}

impl fmt::Debug for UpsertProfileAccountRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertProfileAccountRequest")
            .field("id", &self.id)
            .field("profile_id", &self.profile_id)
            .field("service_label", &self.service_label)
            .field("username_or_email", &self.username_or_email)
            .field("site_origin", &self.site_origin)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("clear_password", &self.clear_password)
            .field(
                "secret_notes",
                &self.secret_notes.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_secret_notes", &self.clear_secret_notes)
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_totp_secret", &self.clear_totp_secret)
            .field("totp_digits", &self.totp_digits)
            .field("totp_period", &self.totp_period)
            .field("totp_algorithm", &self.totp_algorithm)
            .finish()
    }
}

// ============================================================================
// Groups, Tags & Proxies DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UpsertGroupRequest {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub color: Option<Option<String>>,
    #[serde(default)]
    pub sort_order: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UpsertTagRequest {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub color: Option<Option<String>>,
}

/// Request DTO for creating or updating a proxy node.
/// Manual `Debug` strictly redacts `password`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct UpsertProxyRequest {
    #[serde(default)]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub name: Option<String>,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default, deserialize_with = "deserialize_patch_option")]
    #[specta(type = Option<String>)]
    pub username: Option<Option<String>>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
}

impl fmt::Debug for UpsertProxyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertProxyRequest")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("clear_password", &self.clear_password)
            .finish()
    }
}

// ============================================================================
// Zero-Trust Agent Keys, Blind Autofill, Human Takeover & Local API DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CreateAgentKeyRequest {
    pub name: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_profile_ids: Vec<Uuid>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub rate_limit_rpm: Option<u32>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// Returned ONCE upon Agent Key creation. `plaintext_token` is never persisted or shown again.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct CreatedAgentKeyResponse {
    pub key: AgentKeyRecord,
    pub plaintext_token: String,
}

impl fmt::Debug for CreatedAgentKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedAgentKeyResponse")
            .field("key", &self.key)
            .field("plaintext_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct BlindFillAccountRequest {
    pub account_id: Uuid,
    #[serde(default)]
    pub fill_username: bool,
    #[serde(default)]
    pub fill_password: bool,
    #[serde(default)]
    pub fill_totp: bool,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub username_selector: Option<String>,
    #[serde(default)]
    pub password_selector: Option<String>,
    #[serde(default)]
    pub totp_selector: Option<String>,
}

/// Non-secret confirmation returned by Blind Vault autofill (never returns credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct BlindFillAccountResponse {
    pub verified_origin: String,
    pub filled_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct RequestHumanTakeoverInput {
    pub profile_id: Uuid,
    pub reason: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct KillAllAgentsResult {
    pub stopped_profiles: u32,
    pub rejected_takeovers: u32,
    pub revoked_keys: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct LocalApiStatusResponse {
    pub enabled: bool,
    pub configured_port: u16,
    pub running: bool,
    pub bound_port: Option<u16>,
    pub base_url: Option<String>,
    pub active_key_count: u32,
    pub pending_takeover_count: u32,
    pub active_agent_profile_count: u32,
    #[serde(default)]
    pub mcp_binary_path: Option<String>,
}
