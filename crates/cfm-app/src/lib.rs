//! Application orchestration crate (`cfm-app`) powering both `apps/desktop/src-tauri`
//! and the headless `cfm-cli` JSON driver (`F012`, `F031`, `F034`, `F036`).

pub mod dto;
pub mod event_bus;
pub mod logging;
pub mod services;
pub mod state;
pub mod work;

pub use cfm_engine::{lease::recovery_process_is_live, ScreenWorkArea};
pub use dto::{
    AccountTotpEntry, AppBootstrap, AppBootstrapCounts, AssignProxyResult, BlindFillAccountRequest,
    BlindFillAccountResponse, CapabilitySummary, CleanupTrashResult, CloneProfileOptions,
    CreateAgentKeyRequest, CreateProfileRequest, CreatedAgentKeyResponse,
    ExportProfileArchiveOptions, FingerprintPreflightPreview, GeneralSettings,
    ImportProfileArchiveResponse, KillAllAgentsResult, LaunchOptions, LaunchProfileResponse,
    ListProfilesFilter, LocalApiStatusResponse, ProfileDetailResponse, ProfileExtensionState,
    ProfileListItem, RequestHumanTakeoverInput, UpdateProfileRequest, UpdateSettingsPatch,
    UpsertGroupRequest, UpsertProfileAccountRequest, UpsertProxyRequest, UpsertTagRequest,
    DEFAULT_LOCAL_API_PORT,
};
pub use event_bus::{EventBus, EventSink};
pub use logging::{init_redacted_file_logger, redact_log_text, LoggingGuard};
pub use services::{
    AgentService, ExtensionService, KernelService, ProfileService, ProxyService, SettingsService,
    TrashService, VaultService, AGENT_KEY_TOKEN_PREFIX,
};
pub use state::{AppContext, AppInitOptions};

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::Path;
    use std::sync::Arc;

    use cfm_crypto::vault::{Argon2KdfParams, InMemoryDekStorage, VaultManager};
    use cfm_domain::events::AppEvent;
    use cfm_domain::models::{
        AppTheme, BrowserWindowSizeMode, ChromiumDialect, CookieFormat, CookieImportMode,
        EngineKind, ExtensionIntegrityState, NetworkPolicy, ProxyProtocol, TargetOs,
        VaultKeyStorage, VaultMode, BROWSER_WINDOW_MAX_HEIGHT, BROWSER_WINDOW_MAX_WIDTH,
        BROWSER_WINDOW_MIN_HEIGHT, BROWSER_WINDOW_MIN_WIDTH,
    };
    use cfm_domain::ErrorCode;
    use chrono::Utc;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    use super::*;

    fn fast_kdf() -> Argon2KdfParams {
        Argon2KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn open_test_ctx(tmp: &TempDir) -> Arc<AppContext> {
        let opts = AppInitOptions {
            cli_data_dir: Some(tmp.path().join("data")),
            exe_dir_override: None,
            enable_file_logging: false,
            log_to_stderr: false,
        };
        AppContext::open_with_vault(opts, |paths, mode, _brand| {
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                mode,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                fast_kdf(),
                Utc::now().timestamp_millis(),
            )
        })
        .expect("open test AppContext")
    }

    #[tokio::test]
    async fn work_import_retry_and_stale_edit_are_safe() {
        use crate::work::{MigrationRow, WorkHub, WorkItem};
        let temp = TempDir::new().unwrap();
        let ctx = open_test_ctx(&temp);
        let jobs = WorkHub::default();
        let id = uuid::Uuid::new_v4();
        let import = |name: &str| WorkItem::Import {
            row: MigrationRow {
                name: name.into(),
                external: "external_01".into(),
                source: "Sheet".into(),
                group: "Studio".into(),
                tags: vec!["Design".into()],
                engine: EngineKind::Camoufox,
                notes: "private note".into(),
                urls: vec![],
                proxy: None,
            },
        };
        let report = jobs
            .run(
                ctx.clone(),
                id,
                vec![import("One"), import("Two")],
                (None, None),
            )
            .await
            .unwrap();
        assert_eq!(report.failures, vec![(1, "duplicate".into())]);
        assert!(jobs
            .run(ctx.clone(), id, vec![import("Again")], (None, None))
            .await
            .is_err());
        let svc = ctx.profile_service();
        let list = svc.list_profiles(None).unwrap();
        assert_eq!(list.len(), 1);
        let p = &list[0].profile;
        let edit = |name: &str| WorkItem::Edit {
            id: p.id,
            revision: p.revision,
            patch: serde_json::json!({"name":name}),
        };
        let result = jobs
            .run(
                ctx.clone(),
                uuid::Uuid::new_v4(),
                vec![edit("Updated"), edit("Stale")],
                (None, None),
            )
            .await
            .unwrap();
        assert_eq!(result.failures.len(), 1);
        assert_eq!(
            svc.get_profile_detail(p.id).unwrap().detail.profile.name,
            "Updated"
        );
        let history = WorkHub::default().history(&ctx).unwrap();
        assert_eq!(history.len(), 2);
        assert!(!serde_json::to_string(&history)
            .unwrap()
            .contains("private note"));
    }

    fn write_sample_xpi(path: &Path, addon_id: &str, name: &str) {
        let file = File::create(path).expect("create xpi");
        let mut w = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let manifest = serde_json::json!({
            "manifest_version": 3,
            "name": name,
            "version": "1.0.0",
            "browser_specific_settings": { "gecko": { "id": addon_id } }
        });
        w.start_file("manifest.json", opts).expect("start");
        w.write_all(manifest.to_string().as_bytes()).expect("write");
        w.finish().expect("finish");
    }

    #[tokio::test]
    async fn browser_theme_is_validated_per_profile_and_resets_independently() {
        let tmp = TempDir::new().unwrap();
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let mut first = base_create_profile_req("First");
        first.browser_theme_color = Some("#123abc".into());
        first.color = Some("#789abc".into());
        let a = ps.create_profile(first).unwrap().profile.id;
        let mut second = base_create_profile_req("Second");
        second.browser_theme_color = Some("#445566".into());
        let b = ps.create_profile(second).unwrap().profile.id;

        let patch = |json| serde_json::from_value::<UpdateProfileRequest>(json).unwrap();
        let edited = ps
            .update_profile(a, patch(serde_json::json!({"name": "Renamed"})))
            .unwrap();
        assert_eq!(
            edited.profile.browser_theme_color.as_deref(),
            Some("#123ABC")
        );
        for invalid in ["red", "ABCDEF", "#FF112233", "#ff;{};", "#x12345"] {
            let bad = patch(serde_json::json!({"browser_theme_color": invalid}));
            assert_eq!(
                ps.update_profile(a, bad).unwrap_err().code,
                ErrorCode::ValidationFailed
            );
        }
        let reset = ps
            .update_profile(a, patch(serde_json::json!({"browser_theme_color": null})))
            .unwrap();
        assert_eq!(reset.profile.browser_theme_color, None);
        assert_eq!(reset.profile.color.as_deref(), Some("#789abc"));
        assert_eq!(
            ps.get_profile_detail(b)
                .unwrap()
                .profile
                .browser_theme_color
                .as_deref(),
            Some("#445566")
        );
    }

    #[tokio::test]
    async fn profile_edit_rolls_back_every_field_if_a_tag_or_extension_is_missing() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let tag = ps
            .upsert_tag(UpsertTagRequest {
                id: None,
                name: "Original tag".into(),
                color: None,
            })
            .expect("create tag");
        let xpi = tmp.path().join("original.xpi");
        write_sample_xpi(&xpi, "edit@example.org", "Original extension");
        let ext = ctx
            .extension_service()
            .import_extension_xpi(xpi.display().to_string())
            .await
            .expect("import extension");

        let mut req = base_create_profile_req("Original");
        req.tag_ids = vec![tag.id];
        req.extension_ids = Some(vec![ext.id]);
        let before = ps.create_profile(req).expect("create profile");
        let id = before.profile.id;
        let missing = uuid::Uuid::new_v4();
        let edit = |tag_ids, extension_ids| UpdateProfileRequest {
            name: Some("Edited".into()),
            ubo_enabled: Some(false),
            network_policy: Some(NetworkPolicy {
                auto_proxy_align: false,
                ..NetworkPolicy::default()
            }),
            tag_ids: Some(tag_ids),
            extension_ids: Some(extension_ids),
            ..UpdateProfileRequest::default()
        };
        for (tags, extensions, expected_error) in [
            (vec![missing], vec![], ErrorCode::TagNotFound),
            (vec![], vec![missing], ErrorCode::ExtensionNotFound),
        ] {
            let err = ps
                .update_profile(id, edit(tags, extensions))
                .expect_err("invalid link must fail the whole edit");
            assert_eq!(err.code, expected_error);
            let after = ps.get_profile_detail(id).expect("reread after error");
            assert_eq!(after.profile, before.profile);
            assert_eq!(after.fingerprint, before.fingerprint);
            assert_eq!(after.tags, before.tags);
            assert_eq!(after.extension_ids, before.extension_ids);
        }

        // Omitting a link set preserves it; an explicit empty set clears it.
        let kept = ps
            .update_profile(
                id,
                UpdateProfileRequest {
                    notes: Some("metadata only".into()),
                    ..UpdateProfileRequest::default()
                },
            )
            .expect("metadata-only edit");
        assert_eq!(kept.tags, before.tags);
        assert_eq!(kept.extension_ids, before.extension_ids);
        assert_eq!(kept.fingerprint, before.fingerprint);
        let saved = ps.update_profile(id, edit(vec![], vec![])).expect("edit");
        assert_eq!(saved.profile.name, "Edited");
        assert!(!saved.profile.ubo_enabled);
        assert_eq!(saved.profile.revision, kept.profile.revision + 1);
        assert!(!saved.fingerprint.network_policy.auto_proxy_align);
        assert_eq!(saved.fingerprint.revision, kept.fingerprint.revision + 1);
        assert!(saved.tags.is_empty());
        assert!(saved.extension_ids.is_empty());
    }

    #[tokio::test]
    async fn profile_clone_f034_guarantees_distinct_preset_and_copies_cookies_and_extensions() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let es = ctx.extension_service();

        let xpi = tmp.path().join("ext.xpi");
        write_sample_xpi(&xpi, "clone-ext@example.org", "Clone Ext");
        let ext = es
            .import_extension_xpi(xpi.display().to_string())
            .await
            .expect("import xpi");

        let created = ps
            .create_profile(CreateProfileRequest {
                name: "Source Profile".to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec!["https://example.com".to_string()],
                notes: "source notes".to_string(),
                status_badge: Some("A".to_string()),
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: Some(vec![ext.id]),
            })
            .expect("create profile");

        // Import cookie into source
        let sample_cookie_json = serde_json::json!([{
            "name": "sid",
            "value": "abc123",
            "domain": ".example.com",
            "path": "/",
            "secure": true,
            "httpOnly": true
        }])
        .to_string();
        ps.import_profile_cookies(
            created.profile.id,
            CookieFormat::Json,
            CookieImportMode::Replace,
            sample_cookie_json,
        )
        .await
        .expect("import cookies");

        let cloned = ps
            .clone_profile(
                created.profile.id,
                Some(CloneProfileOptions {
                    new_name: Some("Cloned Profile".to_string()),
                    copy_proxy: false,
                    copy_extensions: true,
                    copy_cookies: true,
                    copy_tags: true,
                }),
            )
            .await
            .expect("clone profile");

        assert_ne!(cloned.profile.id, created.profile.id);
        assert_eq!(cloned.profile.name, "Cloned Profile");
        assert_ne!(
            cloned.fingerprint.preset_id, created.fingerprint.preset_id,
            "F034: clone MUST pick a distinct hardware preset"
        );
        assert_eq!(cloned.fingerprint.target_os, created.fingerprint.target_os);
        assert_eq!(cloned.extension_ids, vec![ext.id]);

        let cloned_cookies = ps
            .export_profile_cookies(cloned.profile.id, CookieFormat::Json)
            .await
            .expect("export clone cookies");
        assert!(cloned_cookies.contains("abc123"));
    }

    #[tokio::test]
    async fn vault_passive_polls_do_not_reset_idle_timeout_and_emit_events() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let vs = ctx.vault_service();

        let status = vs
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp");
        assert_eq!(status.mode, VaultMode::MasterPassword);
        assert!(status.unlocked);

        let _ = vs.set_idle_lock_minutes(Some(1)).expect("set idle 1m");
        let _ = ctx.events().drain_buffered();

        // Simulate last activity 2 minutes ago via VaultManager::touch_activity
        let two_mins_ago = Utc::now().timestamp_millis() - 120_000;
        ctx.vault().touch_activity(two_mins_ago);

        // Passive poll get_vault_status MUST trigger idle lock and emit IdleTimeout event
        let polled = vs.get_vault_status();
        assert!(!polled.unlocked);

        let events = ctx.events().drain_buffered();
        assert!(events.iter().any(|e| matches!(
            e,
            AppEvent::VaultStatusChanged(v) if !v.unlocked
        )));

        // Passive get_profile_totp_codes on profile with TOTP while locked -> VaultLocked
        let p = ctx
            .profile_service()
            .create_profile(CreateProfileRequest {
                name: "Locked".to_string(),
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
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: None,
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create");
        // Unlock briefly to store TOTP, then lock again
        let _ = vs
            .unlock_vault("StrongPass123!".to_string())
            .expect("unlock");
        let _ = ctx
            .profile_service()
            .upsert_profile_account(UpsertProfileAccountRequest {
                id: None,
                profile_id: p.profile.id,
                service_label: "Mail".to_string(),
                username_or_email: "u@example.com".to_string(),
                site_origin: None,
                password: None,
                clear_password: false,
                secret_notes: Some("top secret".to_string()),
                clear_secret_notes: false,
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                clear_totp_secret: false,
                totp_digits: Some(6),
                totp_period: Some(30),
                totp_algorithm: None,
            })
            .expect("upsert acct");
        let _ = vs.lock_vault().expect("lock");
        let err = ctx
            .profile_service()
            .get_profile_totp_codes(vec![p.profile.id])
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultLocked);
    }

    #[tokio::test]
    async fn settings_bootstrap_backups_and_preflight_strict_proxy_work_end_to_end() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ss = ctx.settings_service();
        let ps = ctx.profile_service();

        // AppContext::open must NOT auto-create backups
        assert!(ss.list_db_backups().expect("list backups").is_empty());

        let updated = ss
            .update_settings(UpdateSettingsPatch {
                language: Some("zh-CN".to_string()),
                theme: Some(AppTheme::Dark),
                strict_proxy_mode: Some(true),
                idle_lock_minutes: None,
                kernel_mirror_url: Some(Some("https://mirror.example.com".to_string())),
                kernel_download_proxy_id: None,
                trash_retention_days: Some(15),
                browser_window_mode: Some(BrowserWindowSizeMode::Custom),
                browser_window_width: Some(1280),
                browser_window_height: Some(720),
                remember_window_geometry: Some(false),
                firefox_disable_extension_auto_updates: None,
                local_api_enabled: None,
                local_api_port: None,
            })
            .expect("update settings");
        assert_eq!(updated.language, "zh-CN");
        assert_eq!(updated.theme, AppTheme::Dark);
        assert!(updated.strict_proxy_mode);
        assert_eq!(updated.trash_retention_days, 15);
        assert_eq!(updated.browser_window_mode, BrowserWindowSizeMode::Custom);
        assert_eq!(updated.browser_window_width, 1280);
        assert_eq!(updated.browser_window_height, 720);
        assert!(!updated.remember_window_geometry);

        // Reject out-of-range browser window dimensions atomically without persisting sibling fields
        for bad_patch in [
            UpdateSettingsPatch {
                browser_window_mode: Some(BrowserWindowSizeMode::HardwarePreset),
                browser_window_width: Some(BROWSER_WINDOW_MIN_WIDTH - 1),
                ..UpdateSettingsPatch::default()
            },
            UpdateSettingsPatch {
                browser_window_mode: Some(BrowserWindowSizeMode::HardwarePreset),
                browser_window_width: Some(BROWSER_WINDOW_MAX_WIDTH + 1),
                ..UpdateSettingsPatch::default()
            },
            UpdateSettingsPatch {
                browser_window_mode: Some(BrowserWindowSizeMode::HardwarePreset),
                browser_window_height: Some(BROWSER_WINDOW_MIN_HEIGHT - 1),
                ..UpdateSettingsPatch::default()
            },
            UpdateSettingsPatch {
                browser_window_mode: Some(BrowserWindowSizeMode::HardwarePreset),
                browser_window_height: Some(BROWSER_WINDOW_MAX_HEIGHT + 1),
                ..UpdateSettingsPatch::default()
            },
        ] {
            let err = ss.update_settings(bad_patch).expect_err("must reject");
            assert_eq!(err.code, ErrorCode::ValidationFailed);
        }
        let still = ss.get_settings().expect("get settings after invalid patch");
        assert_eq!(still.browser_window_mode, BrowserWindowSizeMode::Custom);
        assert_eq!(still.browser_window_width, 1280);
        assert_eq!(still.browser_window_height, 720);
        assert!(!still.remember_window_geometry);

        let boot = ss.get_app_bootstrap().expect("bootstrap");
        assert_eq!(boot.brand.app_id, "app.onigiri.browser");
        assert_eq!(boot.capabilities.max_local_profiles, None);
        assert!(!boot.capabilities.telemetry_enabled);

        let bkp = ss.create_db_backup_now().await.expect("backup now");
        assert!(bkp.size_bytes > 0);
        assert_eq!(ss.list_db_backups().expect("list").len(), 1);

        // Strict proxy preflight blocks profile without proxy
        let prof = ps
            .create_profile(CreateProfileRequest {
                name: "Strict".to_string(),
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
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: None,
                preset_id: None,
                network_policy: Some(NetworkPolicy::default()),
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create");
        let preview = ps
            .preview_fingerprint_preflight(prof.profile.id)
            .expect("preflight preview");
        assert!(!preview.passed);
        assert!(preview.can_force_ignore);
        assert!(preview
            .blocking_errors
            .iter()
            .any(|i| i.error.code == ErrorCode::ProxyRequiredInStrictMode));

        // Upsert proxy & verify anti-correlation reuse advisory
        let proxy = ctx
            .proxy_service()
            .upsert_proxy(UpsertProxyRequest {
                id: None,
                name: Some("US Proxy".to_string()),
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: Some(Some("user".to_string())),
                password: Some("pass".to_string()),
                clear_password: false,
            })
            .expect("upsert proxy");
        let r1 = ps
            .assign_profile_proxy(prof.profile.id, Some(proxy.id))
            .expect("assign 1");
        assert!(!r1.is_reused);

        let prof2 = ps
            .create_profile(CreateProfileRequest {
                name: "Second".to_string(),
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
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: None,
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create 2");
        let r2 = ps
            .assign_profile_proxy(prof2.profile.id, Some(proxy.id))
            .expect("assign 2");
        assert!(r2.is_reused);

        // Export & import .onp through ProfileService (normalizing empty password on import)
        let onp_path = tmp.path().join("prof.onp");
        let sum = ps
            .export_profile_archive(prof.profile.id, onp_path.display().to_string(), None, None)
            .await
            .expect("export archive");
        assert!(!sum.encrypted);
        assert!(fs::metadata(&onp_path).is_ok());

        let imported = ps
            .import_profile_archive(onp_path.display().to_string(), Some(String::new()))
            .await
            .expect("import archive with empty password normalized to None");
        assert_ne!(imported.detail.profile.id, prof.profile.id);
        assert!(!imported.was_encrypted);
    }

    #[tokio::test]
    async fn kernel_ua_sync_preserves_hardware_and_tristate_patches_work() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let ks = ctx.kernel_service();
        let es = ctx.extension_service();

        // Build two fake offline kernel zip archives (158.0 & 159.0) for current platform
        let make_kernel_zip = |filename: &str, ver: &str| {
            let p = tmp.path().join(filename);
            let file = File::create(&p).expect("create zip");
            let mut w = zip::ZipWriter::new(file);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let bin_rel = cfm_kernel::KernelPlatform::current().binary_rel_path();
            w.start_file(bin_rel, opts).expect("start bin");
            w.write_all(b"#!/bin/sh\nexit 0\n").expect("write bin");
            w.start_file("version.json", opts).expect("start ver");
            w.write_all(serde_json::json!({ "version": ver }).to_string().as_bytes())
                .expect("write ver");
            w.finish().expect("finish");
            p
        };

        let k158_zip = make_kernel_zip("k158.zip", "158.0-beta.1");
        let k159_zip = make_kernel_zip("k159.zip", "159.0-beta.43");
        let k158 = ks
            .import_offline_kernel(k158_zip.display().to_string(), None, None, None)
            .await
            .expect("import 158");
        assert_eq!(k158.firefox_major, 158);
        assert!(k158.is_active);
        let k159 = ks
            .import_offline_kernel(k159_zip.display().to_string(), None, None, None)
            .await
            .expect("import 159");
        assert_eq!(k159.firefox_major, 159);

        // Create default-following profile & kernel-pinned profile
        let group = ps
            .upsert_group(UpsertGroupRequest {
                id: None,
                name: "Work".to_string(),
                color: Some(Some("#2563EB".to_string())),
                sort_order: Some(1),
            })
            .expect("group");
        let tag = ps
            .upsert_tag(UpsertTagRequest {
                id: None,
                name: "VIP".to_string(),
                color: None,
            })
            .expect("tag");

        let follower = ps
            .create_profile(CreateProfileRequest {
                name: "Follower".to_string(),
                group_id: Some(group.id),
                proxy_id: None,
                kernel_version: None,
                startup_urls: vec![],
                notes: String::new(),
                status_badge: Some("NEW".to_string()),
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![tag.id],
                extension_ids: None,
            })
            .expect("create follower");
        let pinned = ps
            .create_profile(CreateProfileRequest {
                name: "Pinned158".to_string(),
                group_id: None,
                proxy_id: None,
                kernel_version: Some("158.0-beta.1".to_string()),
                startup_urls: vec![],
                notes: String::new(),
                status_badge: None,
                color: None,
                avatar_icon: None,
                browser_theme_color: None,
                clear_on_exit: Default::default(),
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: Some(TargetOs::Windows),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create pinned");

        let orig_gpu = follower.fingerprint.hardware.gpu_summary.clone();
        let orig_renderer = follower
            .fingerprint
            .hardware
            .properties
            .get("webGl:renderer")
            .cloned();
        assert!(follower
            .fingerprint
            .hardware
            .properties
            .get("navigator.userAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("Firefox/158.0"));

        let _ = ctx.events().drain_buffered();
        let synced = ks
            .set_active_kernel("v159.0-beta.43".to_string(), None)
            .expect("switch to 159");
        assert_eq!(synced.new_version, "159.0-beta.43");
        assert_eq!(synced.affected_profiles, 1);

        let events = ctx.events().drain_buffered();
        assert!(events.iter().any(|e| matches!(
            e,
            AppEvent::KernelUaSynced(ev) if ev.new_version == "159.0-beta.43" && ev.affected_profiles == 1
        )));

        let follower_after = ps
            .get_profile_detail(follower.profile.id)
            .expect("follower after");
        assert!(follower_after
            .fingerprint
            .hardware
            .properties
            .get("navigator.userAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("Firefox/159.0"));
        assert_eq!(follower_after.fingerprint.hardware.gpu_summary, orig_gpu);
        assert_eq!(
            follower_after
                .fingerprint
                .hardware
                .properties
                .get("webGl:renderer"),
            orig_renderer.as_ref()
        );

        let pinned_after = ps
            .get_profile_detail(pinned.profile.id)
            .expect("pinned after");
        assert!(pinned_after
            .fingerprint
            .hardware
            .properties
            .get("navigator.userAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("Firefox/158.0"));

        // Tri-state patch: clear group_id with Some(None) while leaving status_badge (None) untouched
        let patched = ps
            .update_profile(
                follower.profile.id,
                UpdateProfileRequest {
                    group_id: Some(None),
                    ..UpdateProfileRequest::default()
                },
            )
            .expect("patch");
        assert_eq!(patched.profile.group_id, None);
        assert_eq!(patched.profile.status_badge.as_deref(), Some("NEW"));

        // ExtensionService::set_profile_extensions toggles ubo_enabled
        let ext_state = es
            .set_profile_extensions(follower.profile.id, vec![], Some(false))
            .expect("disable ubo");
        assert!(!ext_state.ubo_enabled);
        assert!(
            !ps.get_profile_detail(follower.profile.id)
                .expect("detail")
                .profile
                .ubo_enabled
        );
    }

    #[tokio::test]
    async fn idle_monitor_deferred_start_outside_tokio_is_idempotent_and_proactively_locks() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("deferred_idle_data");

        // Construct AppContext strictly OUTSIDE any Tokio runtime (matching Tauri main thread)
        let ctx = std::thread::spawn(move || {
            let opts = AppInitOptions {
                cli_data_dir: Some(data_dir),
                exe_dir_override: None,
                enable_file_logging: false,
                log_to_stderr: false,
            };
            AppContext::open_with_vault(opts, |paths, mode, _brand| {
                VaultManager::open_with_config(
                    paths.root().to_path_buf(),
                    mode,
                    Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                    None,
                    fast_kdf(),
                    Utc::now().timestamp_millis(),
                )
            })
            .expect("open AppContext on non-Tokio thread")
        })
        .join()
        .expect("join builder thread");

        assert!(
            !ctx.is_idle_monitor_started(),
            "monitor must stay unarmed when constructed outside a Tokio runtime"
        );

        let vs = ctx.vault_service();
        let enabled = vs
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp");
        assert!(enabled.unlocked);
        let _ = vs.set_idle_lock_minutes(Some(1)).expect("set 1 min");
        let _ = ctx.events().drain_buffered();

        // Rewind activity 2 minutes into the past so the next 5s background tick locks proactively
        ctx.vault()
            .touch_activity(Utc::now().timestamp_millis() - 120_000);

        // Call ensure_idle_monitor_started TWICE inside Tokio runtime (idempotent)
        ctx.ensure_idle_monitor_started();
        ctx.ensure_idle_monitor_started();
        assert!(ctx.is_idle_monitor_started());

        // Wait purely for the background monitor task (NEVER call check_vault_idle_timeout manually)
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(7);
        while ctx.vault().is_unlocked() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            !ctx.vault().is_unlocked(),
            "background idle monitor failed to auto-lock expired vault"
        );

        let events = ctx.events().drain_buffered();
        assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v)
                    if !v.unlocked
                        && v.reason == cfm_domain::events::VaultStatusChangeReason::IdleTimeout
            )),
            "expected proactive IdleTimeout event, got {events:?}"
        );
    }

    #[tokio::test]
    async fn vault_service_mutations_refresh_activity_without_self_locking_on_tightened_policy() {
        use cfm_domain::events::VaultStatusChangeReason;

        // Case 1: MasterPassword mode, idle 2m under 30m policy -> tighten to 1m stays unlocked
        let tmp1 = TempDir::new().expect("tempdir 1");
        let ctx1 = open_test_ctx(&tmp1);
        let vs1 = ctx1.vault_service();

        let _ = vs1
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp");
        let _ = vs1.set_idle_lock_minutes(Some(30)).expect("set 30m");
        let _ = ctx1.events().drain_buffered();

        ctx1.vault()
            .touch_activity(Utc::now().timestamp_millis() - 120_000);

        let tightened = vs1.set_idle_lock_minutes(Some(1)).expect("tighten to 1m");
        assert!(
            tightened.unlocked,
            "returned VaultStatus must remain unlocked"
        );
        assert!(
            ctx1.vault().is_unlocked(),
            "VaultManager must remain unlocked after tightening idle_lock_minutes"
        );
        assert_eq!(tightened.idle_lock_minutes, Some(1));

        let evs1 = ctx1.events().drain_buffered();
        assert!(
            !evs1.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v) if v.reason == VaultStatusChangeReason::IdleTimeout
            )),
            "spurious IdleTimeout emitted on set_idle_lock_minutes: {evs1:?}"
        );
        assert!(
            evs1.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v)
                    if v.unlocked && v.reason == VaultStatusChangeReason::ModeChanged
            )),
            "expected ModeChanged(unlocked: true), got {evs1:?}"
        );

        // Case 2: Seamless mode with idle_lock_minutes = Some(1) and 2m idle -> enable Master Password stays unlocked
        let tmp2 = TempDir::new().expect("tempdir 2");
        let ctx2 = open_test_ctx(&tmp2);
        let vs2 = ctx2.vault_service();

        let _ = vs2.set_idle_lock_minutes(Some(1)).expect("set 1m");
        let _ = ctx2.events().drain_buffered();

        ctx2.vault()
            .touch_activity(Utc::now().timestamp_millis() - 120_000);

        let enabled = vs2
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp after idle");
        assert_eq!(enabled.mode, VaultMode::MasterPassword);
        assert!(enabled.unlocked);
        assert!(
            ctx2.vault().is_unlocked(),
            "VaultManager must stay unlocked immediately after enabling Master Password"
        );

        let evs2 = ctx2.events().drain_buffered();
        assert!(
            !evs2.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v) if v.reason == VaultStatusChangeReason::IdleTimeout
            )),
            "spurious IdleTimeout emitted on enable_master_password: {evs2:?}"
        );
        assert!(
            evs2.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v)
                    if v.unlocked
                        && v.mode == VaultMode::MasterPassword
                        && v.reason == VaultStatusChangeReason::ModeChanged
            )),
            "expected ModeChanged(MasterPassword, unlocked: true), got {evs2:?}"
        );
    }

    #[tokio::test]
    async fn vault_set_idle_lock_minutes_concurrent_idle_polling_has_no_toctou_race() {
        use cfm_domain::events::VaultStatusChangeReason;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let vs = ctx.vault_service();

        let _ = vs
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp");
        let _ = vs.set_idle_lock_minutes(Some(30)).expect("set 30m");
        let _ = ctx.events().drain_buffered();

        let stop = Arc::new(AtomicBool::new(false));
        let poll_count = Arc::new(AtomicUsize::new(0));
        let bg_locks = Arc::new(AtomicUsize::new(0));

        let bg_ctx = Arc::clone(&ctx);
        let bg_stop = Arc::clone(&stop);
        let bg_polls = Arc::clone(&poll_count);
        let bg_locks_clone = Arc::clone(&bg_locks);
        let poller = std::thread::spawn(move || {
            while !bg_stop.load(Ordering::Relaxed) {
                bg_polls.fetch_add(1, Ordering::Relaxed);
                if bg_ctx.check_vault_idle_timeout() {
                    bg_locks_clone.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::yield_now();
            }
        });

        for iter in 0..200usize {
            // Rewind 2m ago (valid under 30m policy, expired if 1m raced before touch_activity)
            ctx.vault()
                .touch_activity(Utc::now().timestamp_millis() - 120_000);
            let tightened = vs
                .set_idle_lock_minutes(Some(1))
                .unwrap_or_else(|e| panic!("iter {iter}: set_idle_lock_minutes(1) failed: {e:?}"));
            assert!(
                tightened.unlocked,
                "iter {iter}: returned status must stay unlocked"
            );
            assert!(
                ctx.vault().is_unlocked(),
                "iter {iter}: live VaultManager must stay unlocked"
            );

            // Restore to 30m before next iteration
            let restored = vs
                .set_idle_lock_minutes(Some(30))
                .unwrap_or_else(|e| panic!("iter {iter}: restore 30m failed: {e:?}"));
            assert!(restored.unlocked);
        }

        stop.store(true, Ordering::SeqCst);
        poller.join().expect("join poller");

        assert!(
            poll_count.load(Ordering::Relaxed) > 0,
            "background poller must have executed"
        );
        assert_eq!(
            bg_locks.load(Ordering::SeqCst),
            0,
            "background idle poller must never lock vault during set_idle_lock_minutes"
        );
        let evs = ctx.events().drain_buffered();
        assert!(
            !evs.iter().any(|e| matches!(
                e,
                AppEvent::VaultStatusChanged(v) if v.reason == VaultStatusChangeReason::IdleTimeout
            )),
            "zero IdleTimeout events allowed across 200 concurrent tightenings: {evs:?}"
        );

        // Verify genuinely expired vault STILL locks against old policy and fails with VaultLocked
        let _ = vs.set_idle_lock_minutes(Some(1)).expect("set 1m");
        let _ = ctx.events().drain_buffered();
        ctx.vault()
            .touch_activity(Utc::now().timestamp_millis() - 120_000);
        let err = vs.set_idle_lock_minutes(Some(30)).unwrap_err();
        assert_eq!(err.code, ErrorCode::VaultLocked);
        assert!(!ctx.vault().is_unlocked());
        let expired_evs = ctx.events().drain_buffered();
        assert!(expired_evs.iter().any(|e| matches!(
            e,
            AppEvent::VaultStatusChanged(v)
                if !v.unlocked && v.reason == VaultStatusChangeReason::IdleTimeout
        )));
    }

    #[tokio::test]
    async fn vault_enable_master_password_concurrent_idle_polling_never_self_locks_during_kdf() {
        use cfm_domain::events::VaultStatusChangeReason;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let tmp = TempDir::new().expect("tempdir");
        let opts = AppInitOptions {
            cli_data_dir: Some(tmp.path().join("data")),
            exe_dir_override: None,
            enable_file_logging: false,
            log_to_stderr: false,
        };
        // Deliberately use moderate Argon2id cost so enable_master_password holds the lock
        // across many concurrent background check_vault_idle_timeout ticks.
        let moderate_kdf = Argon2KdfParams {
            m_kib: 16_384,
            t_cost: 2,
            p_cost: 1,
        };
        let ctx = AppContext::open_with_vault(opts, |paths, mode, _brand| {
            VaultManager::open_with_config(
                paths.root().to_path_buf(),
                mode,
                Box::new(InMemoryDekStorage::new(VaultKeyStorage::OsKeyring)),
                None,
                moderate_kdf,
                Utc::now().timestamp_millis(),
            )
        })
        .expect("open moderate-kdf AppContext");

        let ps = ctx.profile_service();
        let vs = ctx.vault_service();

        let prof = ps
            .create_profile(CreateProfileRequest {
                name: "RaceGuard".to_string(),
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
                engine_kind: None,
                cdp_enabled: None,
                ubo_enabled: true,
                target_os: None,
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create profile");
        let acct = ps
            .upsert_profile_account(UpsertProfileAccountRequest {
                id: None,
                profile_id: prof.profile.id,
                service_label: "Vault".to_string(),
                username_or_email: "alice@example.com".to_string(),
                site_origin: None,
                password: None,
                clear_password: false,
                secret_notes: Some("top-secret-note-after-kdf".to_string()),
                clear_secret_notes: false,
                totp_secret: None,
                clear_totp_secret: false,
                totp_digits: None,
                totp_period: None,
                totp_algorithm: None,
            })
            .expect("upsert account");

        // Seamless mode with idle_lock_minutes = Some(1), idle 2 minutes
        let _ = vs.set_idle_lock_minutes(Some(1)).expect("set 1m");
        let _ = ctx.events().drain_buffered();
        ctx.vault()
            .touch_activity(Utc::now().timestamp_millis() - 120_000);

        let stop = Arc::new(AtomicBool::new(false));
        let poll_count = Arc::new(AtomicUsize::new(0));
        let bg_locks = Arc::new(AtomicUsize::new(0));

        let bg_ctx = Arc::clone(&ctx);
        let bg_stop = Arc::clone(&stop);
        let bg_polls = Arc::clone(&poll_count);
        let bg_locks_clone = Arc::clone(&bg_locks);
        let poller = std::thread::spawn(move || {
            while !bg_stop.load(Ordering::Relaxed) {
                bg_polls.fetch_add(1, Ordering::Relaxed);
                if bg_ctx.check_vault_idle_timeout() {
                    bg_locks_clone.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::yield_now();
            }
        });

        let enabled = vs
            .enable_master_password("SeamlessTighten!99".to_string())
            .expect("enable master password");
        // Allow post-mutation background polls to execute too
        std::thread::sleep(std::time::Duration::from_millis(20));

        stop.store(true, Ordering::SeqCst);
        poller.join().expect("join poller");

        assert!(
            poll_count.load(Ordering::Relaxed) > 0,
            "background poller must contend during KDF"
        );
        assert_eq!(bg_locks.load(Ordering::SeqCst), 0);
        assert_eq!(enabled.mode, VaultMode::MasterPassword);
        assert!(enabled.unlocked);
        assert!(ctx.vault().is_unlocked());
        assert!(vs.get_vault_status().unlocked);

        let revealed = ps
            .reveal_account_secret_notes(acct.id)
            .expect("reveal secret notes must succeed while unlocked");
        assert_eq!(revealed.as_deref(), Some("top-secret-note-after-kdf"));

        let evs = ctx.events().drain_buffered();
        let vault_evs: Vec<_> = evs
            .iter()
            .filter_map(|e| match e {
                AppEvent::VaultStatusChanged(v) => Some((v.mode, v.unlocked, v.reason)),
                _ => None,
            })
            .collect();
        assert_eq!(
            vault_evs,
            vec![(
                VaultMode::MasterPassword,
                true,
                VaultStatusChangeReason::ModeChanged
            )],
            "expected ONLY ModeChanged(MasterPassword, unlocked: true) with zero IdleTimeout"
        );
    }

    #[tokio::test]
    async fn vault_expired_mutation_vs_concurrent_touch_activity_never_bypasses_lock() {
        use cfm_domain::events::VaultStatusChangeReason;
        use std::sync::Barrier;

        const ITERATIONS: usize = 500;

        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let vs = ctx.vault_service();

        let _ = vs
            .enable_master_password("StrongPass123!".to_string())
            .expect("enable mp");
        let _ = vs.set_idle_lock_minutes(Some(1)).expect("set 1m");

        let start_barrier = Arc::new(Barrier::new(2));
        let done_barrier = Arc::new(Barrier::new(2));

        let bg_ctx = Arc::clone(&ctx);
        let bg_start = Arc::clone(&start_barrier);
        let bg_done = Arc::clone(&done_barrier);
        let toucher = std::thread::spawn(move || {
            for _ in 0..ITERATIONS {
                bg_start.wait();
                bg_ctx.touch_vault_activity();
                bg_done.wait();
            }
        });

        let mut bypass_hits = 0usize;
        for iter in 0..ITERATIONS {
            if !ctx.vault().is_unlocked() {
                let unlocked = vs
                    .unlock_vault("StrongPass123!".to_string())
                    .unwrap_or_else(|e| panic!("iter {iter}: unlock failed: {e:?}"));
                assert!(unlocked.unlocked);
            }
            let _ = ctx.events().drain_buffered();

            // Rewind 2 minutes idle under the 1-minute policy so the vault is genuinely expired.
            ctx.vault()
                .touch_activity(Utc::now().timestamp_millis() - 120_000);

            start_barrier.wait();
            let mutation_res = vs.set_idle_lock_minutes(Some(30));
            done_barrier.wait();

            match mutation_res {
                Ok(_) => {
                    bypass_hits += 1;
                    // Restore 1m policy before continuing so we record exact bypass count.
                    let _ = vs.set_idle_lock_minutes(Some(1));
                }
                Err(err) => {
                    assert_eq!(
                        err.code,
                        ErrorCode::VaultLocked,
                        "iter {iter}: expected VaultLocked, got {err:?}"
                    );
                }
            }

            assert!(
                !ctx.vault().is_unlocked(),
                "iter {iter}: expired vault must be locked after race"
            );
            assert_eq!(
                ctx.vault().status().idle_lock_minutes,
                Some(1),
                "iter {iter}: expired vault must preserve 1m idle policy"
            );
            let evs = ctx.events().drain_buffered();
            assert!(
                evs.iter().any(|e| matches!(
                    e,
                    AppEvent::VaultStatusChanged(v)
                        if !v.unlocked && v.reason == VaultStatusChangeReason::IdleTimeout
                )),
                "iter {iter}: expected IdleTimeout lock event, got {evs:?}"
            );
        }

        toucher.join().expect("join toucher");
        assert_eq!(
            bypass_hits, 0,
            "expired vault must have 0/{ITERATIONS} bypasses against concurrent touch_vault_activity()"
        );
    }

    fn base_create_profile_req(name: &str) -> CreateProfileRequest {
        CreateProfileRequest {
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
            engine_kind: None,
            cdp_enabled: None,
            ubo_enabled: true,
            target_os: Some(TargetOs::Windows),
            preset_id: None,
            network_policy: None,
            custom_overrides: None,
            tag_ids: vec![],
            extension_ids: None,
        }
    }

    #[tokio::test]
    async fn preserved_browser_is_visible_but_not_adopted_on_reopen() {
        use cfm_domain::models::{LaunchPlan, ProfileRuntimeStatus};
        use cfm_engine::SpawnAttachments;
        use std::time::Duration;

        // Reuse the test binary as a harmless, cross-platform child. A marker releases it
        // without signalling a PID, and a timeout prevents leaks on a failed assertion.
        const FINISH: &str = "CFM_TEST_DETACHED_CHILD_FINISH";
        if let Some(marker) = std::env::var_os(FINISH) {
            for _ in 0..600 {
                if Path::new(&marker).exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            return;
        }

        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join("finish");
        fs::create_dir(tmp.path().join("data")).unwrap();
        let open = || {
            AppContext::open(AppInitOptions {
                exe_dir_override: Some(tmp.path().to_path_buf()),
                enable_file_logging: false,
                ..Default::default()
            })
            .unwrap()
        };
        let ctx = open();
        let id = ctx
            .profile_service()
            .create_profile(base_create_profile_req("preserved"))
            .unwrap()
            .profile
            .id;
        let lease = ctx.lease_manager().acquire(id).unwrap();
        ctx.supervisor()
            .spawn_with_attachments(
                LaunchPlan {
                    profile_id: id,
                    executable: std::env::current_exe().unwrap(),
                    args: vec![
                        "--exact".into(),
                        "tests::preserved_browser_is_visible_but_not_adopted_on_reopen".into(),
                    ],
                    env_vars: vec![(FINISH.into(), marker.display().to_string())],
                    browser_data_dir: ctx.paths().profile_browser_data_dir(id),
                    bridge_port: None,
                    cdp_port: None,
                },
                SpawnAttachments {
                    lease: Some(lease),
                    on_status: Some(ctx.events().profile_status_callback()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            ctx.profile_service().list_profiles(None).unwrap()[0].runtime_status,
            ProfileRuntimeStatus::Running
        );
        assert_eq!(ctx.running_profiles_for_close_guard(), ["preserved"]);
        ctx.set_kill_on_close_all(false).await.unwrap();
        ctx.detach_and_cancel_background().await.unwrap();
        drop(ctx);

        let reopened = open();
        reopened.run_startup_maintenance().await;
        let ps = reopened.profile_service();
        let external = ProfileRuntimeStatus::ExternalRunning;
        assert_eq!(
            serde_json::to_string(&external).unwrap(),
            "\"external_running\""
        );
        assert_eq!(
            ps.get_profile_detail(id).unwrap().detail.runtime_status,
            external
        );
        assert_eq!(
            ps.list_profiles(Some(ListProfilesFilter {
                runtime_status: Some(external),
                ..Default::default()
            }))
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            reopened
                .settings_service()
                .get_app_bootstrap()
                .unwrap()
                .counts
                .running_profiles,
            1
        );
        assert!(ps.get_running_profile_ids().await.is_empty());
        assert!(reopened.running_profiles_for_close_guard().is_empty());
        assert_eq!(
            ps.launch_profile(id, None).await.unwrap_err().code,
            ErrorCode::ProfileAlreadyRunning
        );
        let err = ps.stop_profile(id).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ProfileAlreadyRunning);
        assert_eq!(err.params["reason"], "external_running");
        assert_eq!(ps.shutdown_all_running_profiles().await.unwrap(), 0);
        assert_eq!(ps.list_profiles(None).unwrap()[0].runtime_status, external);

        fs::write(marker, b"done").unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while ps.list_profiles(None).unwrap()[0].runtime_status != ProfileRuntimeStatus::Idle {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("natural exit must be reflected without a manager restart");
        assert_eq!(
            reopened
                .settings_service()
                .get_app_bootstrap()
                .unwrap()
                .counts
                .running_profiles,
            0
        );
        // Status reads don't mutate rows: normal lock-aware stale recovery still owns cleanup.
        assert_eq!(reopened.recover_stale_leases(), 1);
        reopened
            .lease_manager()
            .acquire(id)
            .unwrap()
            .release()
            .unwrap();
    }

    fn write_sample_camoufox_zip(path: &Path, ver: &str) {
        let file = File::create(path).expect("create camoufox zip");
        let mut w = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let bin_rel = cfm_kernel::KernelPlatform::current().binary_rel_path();
        w.start_file(bin_rel, opts).expect("start bin");
        w.write_all(b"stub-camoufox").expect("write bin");
        w.start_file("version.json", opts).expect("start ver");
        w.write_all(serde_json::json!({ "version": ver }).to_string().as_bytes())
            .expect("write ver");
        w.finish().expect("finish");
    }

    fn write_sample_chromium_extension_dir(dir: &Path, name: &str, version: &str) {
        fs::create_dir_all(dir).expect("mkdir ext");
        let manifest = serde_json::json!({
            "manifest_version": 3,
            "name": name,
            "version": version,
        });
        fs::write(dir.join("manifest.json"), manifest.to_string()).expect("write manifest");
        fs::write(dir.join("bg.js"), b"console.log('ok');").expect("write bg.js");
    }

    #[tokio::test]
    async fn dual_core_profile_ua_isolation_cdp_clamping_and_byo_kernel_lifecycle() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();
        let ks = ctx.kernel_service();

        // Shared runtime wiring check: both engines reference the exact same LeaseManager & supervisor.
        assert!(Arc::ptr_eq(
            ctx.lease_manager(),
            ctx.engine().lease_manager()
        ));
        assert!(Arc::ptr_eq(
            ctx.lease_manager(),
            ctx.chromium_engine().lease_manager()
        ));
        assert!(Arc::ptr_eq(
            ctx.supervisor(),
            ctx.engine().shared_supervisor()
        ));
        assert!(Arc::ptr_eq(
            ctx.supervisor(),
            ctx.chromium_engine().supervisor()
        ));

        // Camoufox profile requesting cdp_enabled=true MUST be clamped to false on create & update.
        let mut fox_req = base_create_profile_req("Fox");
        fox_req.engine_kind = Some(EngineKind::Camoufox);
        fox_req.cdp_enabled = Some(true);
        let fox = ps.create_profile(fox_req).expect("create fox");
        assert_eq!(fox.engine_kind, EngineKind::Camoufox);
        assert_eq!(fox.profile.engine_kind, EngineKind::Camoufox);
        assert_eq!(fox.fingerprint.engine_type, "camoufox");
        assert!(!fox.cdp_enabled);
        assert!(!fox.profile.cdp_enabled);
        assert!(!fox.has_custom_addon_override);

        let fox_updated = ps
            .update_profile(
                fox.profile.id,
                UpdateProfileRequest {
                    cdp_enabled: Some(true),
                    ..UpdateProfileRequest::default()
                },
            )
            .expect("update fox");
        assert!(!fox_updated.cdp_enabled);
        assert!(!fox_updated.profile.cdp_enabled);

        // Chromium profile gets Chrome/155 fallback UA, cdp_enabled=true, and addon override flag.
        let mut chr_req = base_create_profile_req("Chr");
        chr_req.engine_kind = Some(EngineKind::Chromium);
        chr_req.cdp_enabled = Some(true);
        chr_req.custom_overrides = Some(serde_json::json!({ "addons": ["/custom/path"] }));
        let chr = ps.create_profile(chr_req).expect("create chr");
        assert_eq!(chr.engine_kind, EngineKind::Chromium);
        assert_eq!(chr.fingerprint.engine_type, "chromium");
        assert!(chr.cdp_enabled);
        assert!(chr.has_custom_addon_override);
        let chr_ua = chr
            .fingerprint
            .hardware
            .properties
            .get("navigator.userAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            chr_ua.contains("Chrome/155.0.0.0"),
            "expected Chrome/155 fallback UA, got {chr_ua}"
        );

        // Stale DevToolsActivePort while profile is Idle MUST NOT leak cdp_ws_url/cdp_port.
        let chr_bd = ctx.paths().profile_browser_data_dir(chr.profile.id);
        fs::write(
            chr_bd.join(cfm_engine::DEVTOOLS_ACTIVE_PORT_FILENAME),
            "9222\n/devtools/browser/test-id",
        )
        .expect("write stale DevToolsActivePort");
        let chr_idle = ps.get_profile_detail(chr.profile.id).expect("detail");
        assert_eq!(chr_idle.cdp_port, None);
        assert_eq!(chr_idle.cdp_ws_url, None);

        let listed_chr = ps
            .list_profiles(Some(ListProfilesFilter {
                engine_kind: Some(EngineKind::Chromium),
                ..ListProfilesFilter::default()
            }))
            .expect("list chromium profiles");
        assert_eq!(listed_chr.len(), 1);
        assert_eq!(listed_chr[0].profile.id, chr.profile.id);
        assert!(listed_chr[0].has_custom_addon_override);
        assert_eq!(listed_chr[0].cdp_ws_url, None);

        // Register BYO Chromium binary and import two Camoufox kernels; verify engine isolation.
        let byo_bin = tmp.path().join("custom-chrome.exe");
        fs::write(&byo_bin, b"stub-chromium-binary").expect("write byo bin");
        let byo = ks
            .register_custom_kernel(
                byo_bin.display().to_string(),
                ChromiumDialect::Apostate,
                Some("local-dev".to_string()),
            )
            .await
            .expect("register byo");
        assert_eq!(byo.engine_kind, EngineKind::Chromium);
        assert_eq!(byo.dialect, Some(ChromiumDialect::Apostate));
        assert!(byo.binary_path_override.is_some());

        let k158_zip = tmp.path().join("fox158.zip");
        let k159_zip = tmp.path().join("fox159.zip");
        write_sample_camoufox_zip(&k158_zip, "158.0-beta.1");
        write_sample_camoufox_zip(&k159_zip, "159.0-beta.43");
        let _ = ks
            .import_offline_kernel(k158_zip.display().to_string(), None, None, None)
            .await
            .expect("import 158");
        let _ = ks
            .import_offline_kernel(k159_zip.display().to_string(), None, None, None)
            .await
            .expect("import 159");

        // Mismatched engine_kind on set_active_kernel must fail with KernelNotFound.
        let mismatch = ks
            .set_active_kernel(byo.version.clone(), Some(EngineKind::Camoufox))
            .unwrap_err();
        assert_eq!(mismatch.code, ErrorCode::KernelNotFound);

        // Switching Camoufox active kernel syncs ONLY the Camoufox profile (affected=1).
        let synced = ks
            .set_active_kernel("159.0-beta.43".to_string(), Some(EngineKind::Camoufox))
            .expect("activate fox 159");
        assert_eq!(synced.affected_profiles, 1);
        let chr_after = ps.get_profile_detail(chr.profile.id).expect("chr after");
        assert_eq!(
            chr_after
                .fingerprint
                .hardware
                .properties
                .get("navigator.userAgent")
                .and_then(|v| v.as_str()),
            Some(chr_ua),
            "Camoufox kernel switch must NEVER overwrite Chromium profile UA"
        );

        // AppBootstrap exposes both upstream Chromium repo fields and active_chromium_kernel.
        let boot = ctx
            .settings_service()
            .get_app_bootstrap()
            .expect("bootstrap");
        assert_eq!(boot.brand.upstream_chromium_repo, "heretic-tech/apostate");
        assert_eq!(
            boot.brand.upstream_chromium_alt_repo,
            "aliasmode/aliasmode-chromium"
        );
        assert_eq!(
            boot.active_chromium_kernel
                .as_ref()
                .map(|k| k.version.as_str()),
            Some(byo.version.as_str())
        );

        // Deleting a BYO kernel removes only the DB row and keeps user's external binary intact.
        assert_eq!(
            ks.list_installed_kernels(Some(EngineKind::Chromium))
                .expect("list chr kernels")
                .len(),
            1
        );
        ks.delete_kernel(byo.version).expect("delete byo");
        assert!(byo_bin.is_file(), "external BYO binary must NOT be deleted");
    }

    #[tokio::test]
    async fn extension_integrity_strict_blocks_pre_launch_and_trust_hash_recovers() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let es = ctx.extension_service();
        let ps = ctx.profile_service();
        let ss = ctx.settings_service();

        // Unsupported file extension rejected cleanly with InvalidAddonManifest.
        let bad_file = tmp.path().join("readme.txt");
        fs::write(&bad_file, b"not an extension").expect("write txt");
        let bad_err = es
            .import_chromium_extension(bad_file.display().to_string())
            .await
            .unwrap_err();
        assert_eq!(bad_err.code, ErrorCode::InvalidAddonManifest);

        // Import unpacked Chromium extension dir -> Verified.
        let ext_src = tmp.path().join("my-chr-ext");
        write_sample_chromium_extension_dir(&ext_src, "WalletGuard", "1.2.3");
        let ext = es
            .import_chromium_extension(ext_src.display().to_string())
            .await
            .expect("import dir");
        assert_eq!(ext.engine_kind, EngineKind::Chromium);
        assert!(ext.tree_sha256.is_some());
        assert!(!ext.strict_integrity);

        let initial_status = es
            .verify_extension_integrity(ext.id)
            .await
            .expect("verify initial");
        assert_eq!(initial_status.state, ExtensionIntegrityState::Verified);

        // Tamper with installed file -> Mismatch.
        let installed_bg = ctx
            .paths()
            .resolve_relative_path(&ext.dir_rel_path)
            .expect("resolve ext dir")
            .join("bg.js");
        fs::write(&installed_bg, b"console.log('tampered');").expect("tamper");
        let tampered_status = es
            .verify_extension_integrity(ext.id)
            .await
            .expect("verify tampered");
        assert_eq!(tampered_status.state, ExtensionIntegrityState::Mismatch);

        // Strict integrity MUST block launch_profile BEFORE kernel spawn / lease acquisition.
        let strict_ext = es
            .set_extension_strict_integrity(ext.id, true)
            .expect("enable strict");
        assert!(strict_ext.strict_integrity);

        let mut req = base_create_profile_req("StrictChr");
        req.engine_kind = Some(EngineKind::Chromium);
        req.extension_ids = Some(vec![ext.id]);
        let prof = ps.create_profile(req).expect("create chr");

        let launch_err = ps.launch_profile(prof.profile.id, None).await.unwrap_err();
        assert_eq!(launch_err.code, ErrorCode::InvalidAddonManifest);
        assert_eq!(
            launch_err.params.get("reason").map(String::as_str),
            Some("extension_integrity_mismatch")
        );
        assert!(
            ctx.running_profile_ids().await.is_empty(),
            "blocked launch must leave zero active profiles"
        );

        // trust_extension_hash updates recorded tree_sha256 -> Verified again.
        let trusted = es.trust_extension_hash(ext.id).await.expect("trust hash");
        assert_ne!(trusted.tree_sha256, ext.tree_sha256);
        let recovered = es
            .verify_extension_integrity(ext.id)
            .await
            .expect("verify recovered");
        assert_eq!(recovered.state, ExtensionIntegrityState::Verified);

        // firefox_disable_extension_auto_updates defaults to false and persists cleanly.
        assert!(
            !ss.get_settings()
                .expect("get")
                .firefox_disable_extension_auto_updates
        );
        let updated = ss
            .update_settings(UpdateSettingsPatch {
                firefox_disable_extension_auto_updates: Some(true),
                ..UpdateSettingsPatch::default()
            })
            .expect("update setting");
        assert!(updated.firefox_disable_extension_auto_updates);
        assert!(
            ss.get_settings()
                .expect("re-get")
                .firefox_disable_extension_auto_updates
        );
    }

    #[tokio::test]
    async fn storage_cache_cleanup_avoids_double_lock_and_onp_snapshot_warns_without_rollback() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();

        let mut chr_req = base_create_profile_req("CacheChr");
        chr_req.engine_kind = Some(EngineKind::Chromium);
        let chr = ps.create_profile(chr_req).expect("create chr");
        let bd = ctx.paths().profile_browser_data_dir(chr.profile.id);

        // Seed durable state + allowlisted Chromium safe cache.
        let ext_settings = bd
            .join("Default")
            .join("Local Extension Settings")
            .join("abc");
        let cache_dir = bd.join("Default").join("Cache");
        fs::create_dir_all(&ext_settings).expect("mkdir state");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let state_file = ext_settings.join("000001.ldb");
        let cache_file = cache_dir.join("data_0");
        fs::write(&state_file, vec![0xAB; 512]).expect("write state");
        fs::write(&cache_file, vec![0xCD; 2048]).expect("write cache");

        let usage = ps
            .inspect_profile_disk_usage(chr.profile.id)
            .await
            .expect("profile disk usage");
        assert_eq!(usage.engine_kind, EngineKind::Chromium);
        assert_eq!(usage.state_bytes, 512);
        assert_eq!(usage.safe_cache_bytes, 2048);

        let global = ps.inspect_storage_usage().await.expect("global usage");
        assert!(global.profiles_state_bytes >= 512);
        assert!(global.profiles_safe_cache_bytes >= 2048);

        // While an active lease holds profile.lock, clean_profile_cache MUST return ProfileAlreadyRunning.
        {
            let _guard = ctx
                .lease_manager()
                .acquire(chr.profile.id)
                .expect("acquire lease");
            let busy_err = ps.clean_profile_cache(chr.profile.id).await.unwrap_err();
            assert_eq!(busy_err.code, ErrorCode::ProfileAlreadyRunning);
        }

        // Once idle, clean_profile_cache removes ONLY safe cache without double-locking profile.lock.
        let cleaned = ps
            .clean_profile_cache(chr.profile.id)
            .await
            .expect("clean cache");
        assert_eq!(cleaned.freed_bytes, 2048);
        assert!(!cache_file.exists());
        assert!(
            state_file.is_file(),
            "durable extension state MUST survive cache clean"
        );

        // Export Chromium .onp containing a serialized cookie snapshot, then import with NO Chromium kernel.
        let snapshot_bytes =
            cfm_engine::serialize_cookie_snapshot(&[cfm_engine::NormalizedCookie {
                name: "session".to_string(),
                value: "secret-cookie-val".to_string(),
                host: ".example.com".to_string(),
                path: "/".to_string(),
                expiry_secs: Utc::now().timestamp() + 3600,
                is_secure: true,
                is_http_only: true,
                same_site: cfm_engine::SAMESITE_LAX,
                origin_attributes: String::new(),
                is_partitioned: false,
            }])
            .expect("serialize snapshot");
        let onp_path = tmp.path().join("chr_with_snapshot.onp");
        ctx.archive_io()
            .export_profile(
                chr.profile.id,
                &onp_path,
                None,
                &cfm_storage::CfmpExportOptions {
                    include_accounts: false,
                    include_extensions: false,
                    skip_cache: true,
                    cookie_snapshot_json: Some(snapshot_bytes),
                },
            )
            .expect("export with snapshot");

        let imported = ps
            .import_profile_archive(onp_path.display().to_string(), None)
            .await
            .expect("import must keep profile even when Chromium kernel missing");
        assert_eq!(imported.detail.engine_kind, EngineKind::Chromium);
        assert!(!imported.cookie_snapshot_restored);
        assert_eq!(
            imported.cookie_snapshot_warning.as_deref(),
            Some("chromium_kernel_not_installed")
        );
        // Verify profile was NOT rolled back.
        assert!(ps.get_profile_detail(imported.detail.profile.id).is_ok());
    }

    #[tokio::test]
    async fn clone_chromium_profile_dispatches_to_cdp_and_preserves_engine_fields() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();

        let mut req = base_create_profile_req("ChrSrc");
        req.engine_kind = Some(EngineKind::Chromium);
        req.cdp_enabled = Some(true);
        let src = ps.create_profile(req).expect("create chr src");

        // Empty browser_data_dir clones cleanly, keeping engine_kind, cdp_enabled, and Chrome UA.
        let cloned_empty = ps
            .clone_profile(
                src.profile.id,
                Some(CloneProfileOptions {
                    new_name: Some("ChrCloneEmpty".to_string()),
                    copy_proxy: false,
                    copy_extensions: true,
                    copy_cookies: true,
                    copy_tags: true,
                }),
            )
            .await
            .expect("clone empty chromium profile");
        assert_eq!(cloned_empty.engine_kind, EngineKind::Chromium);
        assert_eq!(cloned_empty.fingerprint.engine_type, "chromium");
        assert!(cloned_empty.cdp_enabled);
        assert_ne!(
            cloned_empty.fingerprint.preset_id,
            src.fingerprint.preset_id
        );
        assert!(cloned_empty
            .fingerprint
            .hardware
            .properties
            .get("navigator.userAgent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("Chrome/155.0.0.0"));

        // Non-empty browser_data_dir with copy_cookies=true dispatches to Chromium CDP (NOT FirefoxCookieStore).
        let src_net = ctx
            .paths()
            .profile_browser_data_dir(src.profile.id)
            .join("Default")
            .join("Network");
        fs::create_dir_all(&src_net).expect("mkdir Network");
        fs::write(src_net.join("Cookies"), b"dpapi-blob").expect("write dummy cookies");

        let count_before = ps.list_profiles(None).expect("list").len();
        let err = ps
            .clone_profile(
                src.profile.id,
                Some(CloneProfileOptions {
                    new_name: Some("ChrCloneWithCookies".to_string()),
                    copy_proxy: false,
                    copy_extensions: false,
                    copy_cookies: true,
                    copy_tags: false,
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::KernelNotInstalled,
            "Chromium cookie clone must require Chromium kernel (CDP) instead of touching FirefoxCookieStore"
        );
        assert_eq!(
            ps.list_profiles(None).expect("list after rollback").len(),
            count_before,
            "failed Chromium clone must roll back created profile row"
        );
    }

    #[tokio::test]
    async fn agent_key_auth_blind_vault_origin_guard_and_kill_all_lifecycle() {
        use cfm_domain::models::{
            AuditLogFilter, HumanTakeoverStatus, AGENT_SCOPE_AUTOFILL_BLIND,
            AGENT_SCOPE_PROFILES_LAUNCH, AGENT_SCOPE_PROFILES_READ,
        };

        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ag = ctx.agent_service();
        let ps = ctx.profile_service();

        // 1. Scoped Agent Key creation, constant-time bearer auth, domain validation
        let created_key = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Claude Shopify Ops".to_string(),
                scopes: vec![
                    AGENT_SCOPE_PROFILES_READ.to_string(),
                    AGENT_SCOPE_PROFILES_LAUNCH.to_string(),
                    AGENT_SCOPE_AUTOFILL_BLIND.to_string(),
                ],
                allowed_profile_ids: vec![],
                allowed_domains: vec!["*.shopify.com".to_string(), "github.com".to_string()],
                rate_limit_rpm: Some(60),
                expires_at: None,
            })
            .expect("create agent key");
        assert!(created_key
            .plaintext_token
            .starts_with(AGENT_KEY_TOKEN_PREFIX));
        assert!(format!("{created_key:?}").contains("[REDACTED]"));
        assert!(!format!("{created_key:?}").contains(&created_key.plaintext_token));

        let authed = ag
            .authenticate_bearer_token(&created_key.plaintext_token)
            .expect("auth")
            .expect("must match");
        assert_eq!(authed.id, created_key.key.id);
        assert!(ag
            .authenticate_bearer_token(
                "oni_ak_0000000000000000000000000000000000000000000000000000000000000000"
            )
            .expect("wrong auth")
            .is_none());

        // Reject wildcard `*` domain allowlist
        let bad_dom = ag
            .create_agent_key(CreateAgentKeyRequest {
                name: "Too Broad".to_string(),
                scopes: vec![AGENT_SCOPE_PROFILES_READ.to_string()],
                allowed_profile_ids: vec![],
                allowed_domains: vec!["*".to_string()],
                rate_limit_rpm: None,
                expires_at: None,
            })
            .expect_err("must reject wildcard *");
        assert_eq!(bad_dom.code, ErrorCode::ValidationFailed);

        // 2. Blind Vault account: normalize site_origin, store encrypted password, deny blind fill if site_origin missing
        let prof = ps
            .create_profile(CreateProfileRequest {
                name: "Chromium Agent Profile".to_string(),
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
                engine_kind: Some(EngineKind::Chromium),
                cdp_enabled: Some(true),
                ubo_enabled: false,
                target_os: Some(TargetOs::Linux),
                preset_id: None,
                network_policy: None,
                custom_overrides: None,
                tag_ids: vec![],
                extension_ids: None,
            })
            .expect("create chromium profile");

        let no_origin_acct = ps
            .upsert_profile_account(UpsertProfileAccountRequest {
                id: None,
                profile_id: prof.profile.id,
                service_label: "NoOrigin".to_string(),
                username_or_email: "bot@example.com".to_string(),
                site_origin: None,
                password: Some("SuperSecret123!".to_string()),
                clear_password: false,
                secret_notes: None,
                clear_secret_notes: false,
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                clear_totp_secret: false,
                totp_digits: Some(6),
                totp_period: Some(30),
                totp_algorithm: None,
            })
            .expect("upsert account");
        assert!(no_origin_acct.has_password);
        assert!(no_origin_acct.has_totp);
        assert!(no_origin_acct.site_origin.is_none());

        // Attempting blind fill without site_origin MUST fail and emit blind_fill.denied audit row
        let err = ps
            .blind_fill_profile_account(
                prof.profile.id,
                BlindFillAccountRequest {
                    account_id: no_origin_acct.id,
                    fill_username: true,
                    fill_password: true,
                    fill_totp: false,
                    target_id: None,
                    username_selector: None,
                    password_selector: None,
                    totp_selector: None,
                },
                Some(&authed),
            )
            .await
            .expect_err("must reject blind fill without site_origin");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("site_origin_required")
        );

        // Update account with full login URL -> normalized to exact origin, clear_password clears blob
        let updated_acct = ps
            .upsert_profile_account(UpsertProfileAccountRequest {
                id: Some(no_origin_acct.id),
                profile_id: prof.profile.id,
                service_label: "GitHub".to_string(),
                username_or_email: "bot@example.com".to_string(),
                site_origin: Some(Some("https://GitHub.com/login?return_to=%2F".to_string())),
                password: None,
                clear_password: true,
                secret_notes: None,
                clear_secret_notes: false,
                totp_secret: None,
                clear_totp_secret: false,
                totp_digits: None,
                totp_period: None,
                totp_algorithm: None,
            })
            .expect("update account");
        assert_eq!(
            updated_acct.site_origin.as_deref(),
            Some("https://github.com")
        );
        assert!(!updated_acct.has_password);

        // 3. HITL takeover emits onigiri://human-takeover-updated on EventBus + Kill-All revokes
        //    active keys & rejects pending takeovers
        let mut takeover_rx = ctx.events().subscribe();
        let takeover = ag
            .request_human_takeover(
                RequestHumanTakeoverInput {
                    profile_id: prof.profile.id,
                    reason: "captcha_required".to_string(),
                    note: Some("Cloudflare Turnstile on checkout".to_string()),
                },
                Some(&authed),
            )
            .expect("request takeover");
        assert_eq!(takeover.status, HumanTakeoverStatus::Pending);
        let ev_req = takeover_rx
            .try_recv()
            .expect("must emit HumanTakeoverUpdated on request");
        assert_eq!(
            ev_req.channel(),
            cfm_domain::events::EVENT_HUMAN_TAKEOVER_UPDATED
        );

        let status_before = ag.get_local_api_status().expect("status before");
        assert_eq!(status_before.active_key_count, 1);
        assert_eq!(status_before.pending_takeover_count, 1);

        let kill_res = ag.kill_all_agents(true).await.expect("kill all");
        assert_eq!(kill_res.rejected_takeovers, 1);
        assert_eq!(kill_res.revoked_keys, 1);
        let ev_kill = takeover_rx
            .try_recv()
            .expect("must emit HumanTakeoverUpdated on kill_all");
        assert_eq!(
            ev_kill.channel(),
            cfm_domain::events::EVENT_HUMAN_TAKEOVER_UPDATED
        );

        let after_takeover = ag.get_human_takeover(takeover.id).expect("get takeover");
        assert_eq!(after_takeover.status, HumanTakeoverStatus::Rejected);
        assert!(ag
            .authenticate_bearer_token(&created_key.plaintext_token)
            .expect("auth after kill")
            .is_none());

        let logs = ag
            .list_security_audit_logs(Some(AuditLogFilter {
                limit: Some(50),
                ..AuditLogFilter::default()
            }))
            .expect("list audit logs");
        assert!(logs.iter().any(|l| l.action == "agent_key.created"));
        assert!(logs.iter().any(|l| l.action == "blind_fill.denied"));
        assert!(logs.iter().any(|l| l.action == "human_takeover.requested"));
        assert!(logs.iter().any(|l| l.action == "agent.kill_all"));
    }

    #[tokio::test]
    async fn bulk_profile_list_hydration_matches_individual_profile_metadata() {
        let tmp = TempDir::new().expect("tempdir");
        let ctx = open_test_ctx(&tmp);
        let ps = ctx.profile_service();

        let tag_a = ps
            .upsert_tag(UpsertTagRequest {
                id: None,
                name: "EU".to_string(),
                color: None,
            })
            .expect("tag a");

        let mut expected_ids = Vec::new();
        for i in 0..40 {
            let p = ps
                .create_profile(CreateProfileRequest {
                    name: format!("BulkProfile-{i:02}"),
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
                    engine_kind: Some(if i % 2 == 0 {
                        EngineKind::Camoufox
                    } else {
                        EngineKind::Chromium
                    }),
                    cdp_enabled: Some(i % 2 == 1),
                    ubo_enabled: true,
                    target_os: Some(TargetOs::Windows),
                    preset_id: None,
                    network_policy: None,
                    custom_overrides: None,
                    tag_ids: if i % 3 == 0 { vec![tag_a.id] } else { vec![] },
                    extension_ids: None,
                })
                .expect("create bulk profile");
            if i % 4 == 0 {
                let _ = ps
                    .upsert_profile_account(UpsertProfileAccountRequest {
                        id: None,
                        profile_id: p.profile.id,
                        service_label: "Store".to_string(),
                        username_or_email: format!("user{i}@example.com"),
                        site_origin: Some(Some("https://store.example.com".to_string())),
                        password: None,
                        clear_password: false,
                        secret_notes: None,
                        clear_secret_notes: false,
                        totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                        clear_totp_secret: false,
                        totp_digits: Some(6),
                        totp_period: Some(30),
                        totp_algorithm: None,
                    })
                    .expect("upsert acct");
            }
            expected_ids.push(p.profile.id);
        }

        let listed = ps.list_profiles(None).expect("list bulk profiles");
        assert_eq!(listed.len(), 40);
        for item in &listed {
            assert!(!item.preset_id.is_empty());
            assert!(!item.device_label.is_empty());
        }
        let with_totp = listed.iter().filter(|i| i.has_totp).count();
        assert_eq!(with_totp, 10);
        let with_tag = listed
            .iter()
            .filter(|i| i.tag_ids.contains(&tag_a.id))
            .count();
        assert_eq!(with_tag, 14);
    }
}
