use std::collections::BTreeMap;
use std::path::Path;

use uuid::Uuid;

use crate::error::AppError;
use crate::models::{
    AccountSecretsEnc, BackupInfo, CookieFormat, CookieImportMode, CookieImportStats, EngineKind,
    ExtensionRecord, Group, GroupWithCount, KernelRecord, LaunchPlan, PrepareLaunchRequest,
    ProcessExitInfo, Profile, ProfileAccount, ProfileFilter, ProfileFingerprint, ProfileLease,
    ProxyHealthReport, ProxyNode, ProxyUsage, ResolvedProxyUpstream, RunningInstance,
    SecretBlobUpdate, SyncSummary, Tag, TagWithCount,
};

/// Object-safe async duplex stream trait backed by `tokio::io::{AsyncRead, AsyncWrite}`
/// without pulling any runtime or OS I/O dependencies into `cfm-domain`.
pub trait AsyncReadWriteUnpin: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T> AsyncReadWriteUnpin for T where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}

pub type ExitCallback = Box<dyn FnOnce(ProcessExitInfo) + Send + 'static>;

/// Abstraction over underlying anti-detect browser engines (`CamoufoxEngine` in MVP).
#[async_trait::async_trait]
pub trait BrowserEngine: Send + Sync {
    fn engine_id(&self) -> &'static str;

    async fn prepare_launch(&self, req: PrepareLaunchRequest) -> Result<LaunchPlan, AppError>;

    async fn spawn(&self, plan: LaunchPlan) -> Result<RunningInstance, AppError>;

    async fn monitor(
        &self,
        instance: RunningInstance,
        on_exit: ExitCallback,
    ) -> Result<(), AppError>;

    async fn stop(&self, profile_id: Uuid) -> Result<(), AppError>;

    async fn import_cookies(
        &self,
        browser_data_dir: &Path,
        format: CookieFormat,
        mode: CookieImportMode,
        payload: &str,
    ) -> Result<CookieImportStats, AppError>;

    async fn export_cookies(
        &self,
        browser_data_dir: &Path,
        format: CookieFormat,
    ) -> Result<String, AppError>;
}

/// Pluggable upstream proxy dialer (`http`, `https`, `socks5` in MVP; WireGuard/VLESS in Pro).
#[async_trait::async_trait]
pub trait ProxyTransport: Send + Sync {
    fn scheme(&self) -> &'static str;

    async fn connect_tcp(
        &self,
        upstream: &ResolvedProxyUpstream,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, AppError>;
}

/// Primary persistence contract implemented by `cfm-storage::SqliteStorageRepo`.
pub trait StorageRepo: Send + Sync {
    // --- Profiles ---
    fn list_profiles(&self, filter: &ProfileFilter) -> Result<Vec<Profile>, AppError>;
    fn list_trashed_profiles(&self) -> Result<Vec<Profile>, AppError>;
    fn get_profile(&self, id: Uuid) -> Result<Option<Profile>, AppError>;
    fn upsert_profile(&self, profile: &Profile, fp: &ProfileFingerprint) -> Result<(), AppError>;
    fn update_profile(&self, profile: &Profile) -> Result<(), AppError>;
    fn soft_delete_profile(&self, id: Uuid, deleted_at: i64) -> Result<(), AppError>;
    fn restore_profile(&self, id: Uuid, updated_at: i64) -> Result<(), AppError>;
    fn purge_profile(&self, id: Uuid) -> Result<(), AppError>;
    fn list_expired_trash_profiles(&self, cutoff_ms: i64) -> Result<Vec<Profile>, AppError>;
    fn record_profile_launch(&self, id: Uuid, launched_at: i64) -> Result<(), AppError>;
    fn assign_profile_proxy(
        &self,
        profile_id: Uuid,
        proxy_id: Option<Uuid>,
        updated_at: i64,
    ) -> Result<(), AppError>;

    // --- Profile Fingerprints ---
    fn get_profile_fingerprint(
        &self,
        profile_id: Uuid,
    ) -> Result<Option<ProfileFingerprint>, AppError>;
    fn upsert_profile_fingerprint(&self, fp: &ProfileFingerprint) -> Result<(), AppError>;

    // --- Groups ---
    fn list_groups_with_counts(&self) -> Result<Vec<GroupWithCount>, AppError>;
    fn get_group(&self, id: Uuid) -> Result<Option<Group>, AppError>;
    fn upsert_group(&self, group: &Group) -> Result<(), AppError>;
    fn delete_group(&self, id: Uuid) -> Result<(), AppError>;

    // --- Tags & Profile-Tag Links ---
    fn list_tags_with_counts(&self) -> Result<Vec<TagWithCount>, AppError>;
    fn get_tag(&self, id: Uuid) -> Result<Option<Tag>, AppError>;
    fn upsert_tag(&self, tag: &Tag) -> Result<(), AppError>;
    fn delete_tag(&self, id: Uuid) -> Result<(), AppError>;
    fn list_profile_tags(&self, profile_id: Uuid) -> Result<Vec<Tag>, AppError>;
    fn set_profile_tags(&self, profile_id: Uuid, tag_ids: &[Uuid]) -> Result<(), AppError>;

    // --- Proxies & Anti-Correlation Occupancy ---
    fn list_proxies(&self) -> Result<Vec<ProxyNode>, AppError>;
    fn get_proxy(&self, id: Uuid) -> Result<Option<ProxyNode>, AppError>;
    fn get_proxy_password_enc(&self, id: Uuid) -> Result<Option<Vec<u8>>, AppError>;
    fn upsert_proxy(
        &self,
        proxy: &ProxyNode,
        password_enc: SecretBlobUpdate,
    ) -> Result<(), AppError>;
    fn update_proxy_health(&self, report: &ProxyHealthReport) -> Result<(), AppError>;
    fn delete_proxy(&self, id: Uuid) -> Result<(), AppError>;
    fn get_proxy_usage(&self, proxy_id: Uuid) -> Result<ProxyUsage, AppError>;
    fn list_all_proxy_usages(&self) -> Result<Vec<ProxyUsage>, AppError>;

    // --- Profile Accounts & Encrypted Blobs ---
    fn list_profile_accounts(&self, profile_id: Uuid) -> Result<Vec<ProfileAccount>, AppError>;
    fn get_profile_account(&self, account_id: Uuid) -> Result<Option<ProfileAccount>, AppError>;
    fn get_account_secrets_enc(
        &self,
        account_id: Uuid,
    ) -> Result<Option<AccountSecretsEnc>, AppError>;
    fn list_profile_totp_secrets_enc(
        &self,
        profile_ids: &[Uuid],
    ) -> Result<Vec<AccountSecretsEnc>, AppError>;
    fn upsert_profile_account(
        &self,
        account: &ProfileAccount,
        secret_notes_enc: SecretBlobUpdate,
        totp_secret_enc: SecretBlobUpdate,
    ) -> Result<(), AppError>;
    fn set_account_password_enc(
        &self,
        _account_id: Uuid,
        _password_enc: SecretBlobUpdate,
    ) -> Result<(), AppError> {
        Ok(())
    }
    fn delete_profile_account(&self, account_id: Uuid) -> Result<(), AppError>;

    // --- Extensions & Profile-Extension Links ---
    fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, AppError>;
    fn get_extension(&self, id: Uuid) -> Result<Option<ExtensionRecord>, AppError>;
    fn upsert_extension(&self, extension: &ExtensionRecord) -> Result<(), AppError>;
    fn set_extension_default(
        &self,
        id: Uuid,
        enabled_by_default: bool,
        updated_at: i64,
    ) -> Result<(), AppError>;
    fn set_extension_strict_integrity(
        &self,
        id: Uuid,
        strict_integrity: bool,
        updated_at: i64,
    ) -> Result<(), AppError>;
    /// Overwrites `xpi_sha256` and `tree_sha256` for an extension row (`None` clears to `NULL`).
    fn update_extension_hashes(
        &self,
        id: Uuid,
        xpi_sha256: Option<&str>,
        tree_sha256: Option<&str>,
        updated_at: i64,
    ) -> Result<(), AppError>;
    fn delete_extension(&self, id: Uuid) -> Result<(), AppError>;
    fn list_profile_extensions(&self, profile_id: Uuid) -> Result<Vec<ExtensionRecord>, AppError>;
    fn set_profile_extensions(
        &self,
        profile_id: Uuid,
        extension_ids: &[Uuid],
    ) -> Result<(), AppError>;

    // --- Profile Leases ---
    fn list_leases(&self) -> Result<Vec<ProfileLease>, AppError>;
    fn get_lease(&self, profile_id: Uuid) -> Result<Option<ProfileLease>, AppError>;
    fn try_acquire_lease(&self, lease: &ProfileLease) -> Result<bool, AppError>;
    fn replace_lease(&self, lease: &ProfileLease) -> Result<(), AppError>;
    fn update_lease_heartbeat(&self, profile_id: Uuid, heartbeat_at: i64) -> Result<(), AppError>;
    fn release_lease(&self, profile_id: Uuid) -> Result<(), AppError>;

    // --- Kernels ---
    fn list_kernels(&self) -> Result<Vec<KernelRecord>, AppError>;
    fn get_kernel(&self, version: &str) -> Result<Option<KernelRecord>, AppError>;
    fn get_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
    ) -> Result<Option<KernelRecord>, AppError>;
    fn get_active_kernel(&self) -> Result<Option<KernelRecord>, AppError> {
        self.get_active_kernel_for_engine(EngineKind::Camoufox)
    }
    fn upsert_kernel(&self, kernel: &KernelRecord) -> Result<(), AppError>;
    fn set_active_kernel_for_engine(
        &self,
        engine_kind: EngineKind,
        version: &str,
    ) -> Result<(), AppError>;
    fn set_active_kernel(&self, version: &str) -> Result<(), AppError> {
        self.set_active_kernel_for_engine(EngineKind::Camoufox, version)
    }
    fn delete_kernel(&self, version: &str) -> Result<(), AppError>;
    fn count_running_profiles_for_kernel_and_engine(
        &self,
        engine_kind: EngineKind,
        version: &str,
    ) -> Result<u32, AppError>;
    fn count_running_profiles_for_kernel(&self, version: &str) -> Result<u32, AppError> {
        self.count_running_profiles_for_kernel_and_engine(EngineKind::Camoufox, version)
    }

    // --- App Settings KV ---
    fn get_setting_raw(&self, key: &str) -> Result<Option<String>, AppError>;
    fn set_setting_raw(&self, key: &str, value_json: &str, updated_at: i64)
        -> Result<(), AppError>;
    fn list_settings_raw(&self) -> Result<BTreeMap<String, String>, AppError>;

    // --- Rolling Online DB Backups ---
    fn create_backup(&self) -> Result<BackupInfo, AppError>;
    fn list_backups(&self) -> Result<Vec<BackupInfo>, AppError>;
}

/// Reserved extension hook for future end-to-end encrypted cloud sync (Pro).
#[async_trait::async_trait]
pub trait SyncAdapter: Send + Sync {
    async fn push_changes(&self, since_revision: i64) -> Result<SyncSummary, AppError>;
    async fn pull_changes(&self, cursor: Option<String>) -> Result<SyncSummary, AppError>;
}

/// Reserved extension hook for future team workspace collaboration & distributed leases (Team).
#[async_trait::async_trait]
pub trait WorkspaceProvider: Send + Sync {
    fn workspace_id(&self) -> String;
    async fn acquire_distributed_lease(&self, profile_id: Uuid) -> Result<(), AppError>;
    async fn release_distributed_lease(&self, profile_id: Uuid) -> Result<(), AppError>;
}

/// Open-Core capability boundary enforcing community trust invariants.
pub trait CapabilityGate: Send + Sync {
    fn max_local_profiles(&self) -> Option<usize>;
    fn supports_cloud_sync(&self) -> bool;
    fn supports_team_workspace(&self) -> bool;
    fn telemetry_enabled(&self) -> bool;
}

/// Onigiri Community License 1.0 Community Edition gate: unlimited local profiles, zero telemetry, no mandatory cloud.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CommunityCapabilityGate;

impl CapabilityGate for CommunityCapabilityGate {
    fn max_local_profiles(&self) -> Option<usize> {
        None
    }

    fn supports_cloud_sync(&self) -> bool {
        false
    }

    fn supports_team_workspace(&self) -> bool {
        false
    }

    fn telemetry_enabled(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    fn assert_send_unpin<T: Send + Unpin + ?Sized>() {}

    #[test]
    fn community_capability_gate_enforces_open_core_red_line() {
        let gate = CommunityCapabilityGate;
        assert_eq!(gate.max_local_profiles(), None);
        assert!(!gate.supports_cloud_sync());
        assert!(!gate.supports_team_workspace());
        assert!(!gate.telemetry_enabled());
    }

    #[test]
    fn open_core_traits_are_object_safe_and_thread_safe() {
        assert_send_sync::<dyn BrowserEngine>();
        assert_send_sync::<dyn ProxyTransport>();
        assert_send_sync::<dyn StorageRepo>();
        assert_send_sync::<dyn SyncAdapter>();
        assert_send_sync::<dyn WorkspaceProvider>();
        assert_send_sync::<dyn CapabilityGate>();
        assert_send_unpin::<dyn AsyncReadWriteUnpin>();
    }
}
