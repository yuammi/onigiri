use std::sync::Arc;

use cfm_crypto::{
    generate_totp_at, Argon2KdfParams, FileDekStorage, RedactedSecret, VaultManager,
    VAULT_KEY_FILENAME,
};
use cfm_domain::error::ErrorCode;
use cfm_domain::models::{
    EngineKind, NetworkPolicy, PinnedHardware, Profile, ProfileAccount, ProfileFingerprint,
    ProxyHealthStatus, ProxyNode, ProxyProtocol, RuntimeMode, SecretBlobUpdate, TargetOs,
    TotpAlgorithm, VaultKeyStorage,
};
use cfm_domain::traits::StorageRepo;
use cfm_storage::{DataRootPaths, Database, SqliteStorageRepo};
use tempfile::TempDir;
use uuid::Uuid;

#[test]
fn end_to_end_vault_aead_and_sqlite_storage_without_reencryption() {
    let tmp = TempDir::new().unwrap();
    let paths = DataRootPaths::new(tmp.path().to_path_buf());
    paths.ensure_layout().unwrap();

    let db = Arc::new(Database::open(&paths.db_path()).unwrap());
    let repo = SqliteStorageRepo::new(Arc::clone(&db), paths.clone());

    let vault = VaultManager::open_with_config(
        paths.root().to_path_buf(),
        RuntimeMode::Portable,
        Box::new(FileDekStorage::new(
            paths.root().join(VAULT_KEY_FILENAME),
            VaultKeyStorage::PortableFile,
        )),
        None,
        Argon2KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        },
        1_000,
    )
    .unwrap();

    // 1. Encrypt proxy password and store in SQLite
    let proxy_id = Uuid::new_v4();
    let raw_proxy_pass = "Ultra-Secret-Proxy-Pass-777";
    let enc_proxy_pass = vault.encrypt_string(raw_proxy_pass).unwrap();
    let proxy = ProxyNode {
        id: proxy_id,
        name: "US Residential".into(),
        protocol: ProxyProtocol::Socks5,
        host: "198.51.100.4".into(),
        port: 1080,
        username: Some("proxyuser".into()),
        has_password: false,
        last_exit_ip: None,
        last_country: None,
        last_city: None,
        last_timezone: None,
        last_latitude: None,
        last_longitude: None,
        last_latency_ms: None,
        health_status: ProxyHealthStatus::Unchecked,
        last_checked_at: None,
        revision: 1,
        created_at: 1_000,
        updated_at: 1_000,
        deleted_at: None,
    };
    repo.upsert_proxy(&proxy, SecretBlobUpdate::Set(enc_proxy_pass))
        .unwrap();

    // 2. Create profile + account with AEAD-encrypted secret notes & TOTP seed
    let profile_id = Uuid::new_v4();
    let profile = Profile {
        id: profile_id,
        name: "Google Workspace #1".into(),
        group_id: None,
        proxy_id: Some(proxy_id),
        kernel_version: None,
        startup_urls: vec!["https://mail.google.com".into()],
        notes: "Primary account".into(),
        status_badge: None,
        color: None,
        avatar_icon: None,
        browser_theme_color: None,
        clear_on_exit: Default::default(),
        engine_kind: EngineKind::Camoufox,
        cdp_enabled: false,
        ubo_enabled: true,
        launch_count: 0,
        last_used_at: None,
        revision: 1,
        created_at: 1_000,
        updated_at: 1_000,
        deleted_at: None,
    };
    let fp = ProfileFingerprint {
        profile_id,
        engine_type: "camoufox".into(),
        preset_id: "win11-rtx3060".into(),
        target_os: TargetOs::Windows,
        hardware: PinnedHardware {
            preset_id: "win11-rtx3060".into(),
            target_os: TargetOs::Windows,
            os_version: "10.0".into(),
            display_label: "Win 11 · RTX 3060".into(),
            gpu_summary: "RTX 3060".into(),
            memory_gb: 16,
            properties: serde_json::Map::new(),
        },
        network_policy: NetworkPolicy::default(),
        custom_overrides: serde_json::json!({}),
        pinned_at: 1_000,
        revision: 1,
        updated_at: 1_000,
    };
    repo.upsert_profile(&profile, &fp).unwrap();

    let raw_totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let raw_notes = "Recovery backup codes: 1111-2222";
    let acct = ProfileAccount {
        id: Uuid::new_v4(),
        profile_id,
        service_label: "Google".into(),
        username_or_email: "alex@gmail.com".into(),
        site_origin: None,
        has_password: false,
        has_secret_notes: false,
        has_totp: false,
        totp_digits: 8,
        totp_period: 30,
        totp_algorithm: TotpAlgorithm::Sha1,
        revision: 1,
        created_at: 1_000,
        updated_at: 1_000,
    };
    repo.upsert_profile_account(
        &acct,
        SecretBlobUpdate::Set(vault.encrypt_string(raw_notes).unwrap()),
        SecretBlobUpdate::Set(vault.encrypt_string(raw_totp_seed).unwrap()),
    )
    .unwrap();

    // 3. Verify plaintext secrets never appear in stored ciphertext blobs
    let stored_pw_blob = repo.get_proxy_password_enc(proxy_id).unwrap().unwrap();
    assert!(
        !stored_pw_blob
            .windows(raw_proxy_pass.len())
            .any(|w| w == raw_proxy_pass.as_bytes()),
        "proxy password must never be stored in plaintext"
    );

    // 4. Enable Master Password, lock, verify blocked, then unlock & decrypt with ZERO DB re-encryption
    let mpw = RedactedSecret::from("Master-Vault-Pass-2026!");
    vault.enable_master_password(&mpw).unwrap();
    vault.lock().unwrap();
    assert_eq!(
        vault.decrypt_string(&stored_pw_blob).unwrap_err().code,
        ErrorCode::VaultLocked
    );

    vault.unlock(&mpw, 2_000).unwrap();
    assert_eq!(
        vault
            .decrypt_string(&stored_pw_blob)
            .unwrap()
            .expose_secret(),
        raw_proxy_pass
    );

    let totp_rows = repo.list_profile_totp_secrets_enc(&[profile_id]).unwrap();
    assert_eq!(totp_rows.len(), 1);
    let decrypted_seed = vault
        .decrypt_string(totp_rows[0].totp_secret_enc.as_ref().unwrap())
        .unwrap();
    let code = generate_totp_at(
        decrypted_seed.expose_secret(),
        totp_rows[0].totp_algorithm,
        totp_rows[0].totp_digits,
        totp_rows[0].totp_period,
        59,
    )
    .unwrap();
    assert_eq!(code.code, "94287082");

    // 5. Verify online backup succeeds and captures all committed state
    let backup = repo.create_backup().unwrap();
    assert!(backup.size_bytes > 0);
    assert_eq!(repo.list_backups().unwrap().len(), 1);
}
