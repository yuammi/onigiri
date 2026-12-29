-- Onigiri Initial Schema (Version 1)
-- Sync-ready: core business tables include UUID id, revision, created_at, updated_at, and deleted_at where applicable.

CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    color TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

CREATE TABLE tags (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    color TEXT,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

CREATE TABLE proxies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK(protocol IN ('http', 'https', 'socks5')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
    username TEXT,
    password_enc BLOB,
    last_exit_ip TEXT,
    last_country TEXT,
    last_city TEXT,
    last_timezone TEXT,
    last_latitude REAL,
    last_longitude REAL,
    last_latency_ms INTEGER,
    health_status TEXT NOT NULL DEFAULT 'unchecked' CHECK(health_status IN ('ok', 'warn', 'error', 'unchecked')),
    last_checked_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    group_id TEXT REFERENCES groups(id) ON DELETE SET NULL,
    proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
    kernel_version TEXT,
    startup_urls_json TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    status_badge TEXT,
    color TEXT,
    ubo_enabled INTEGER NOT NULL DEFAULT 1 CHECK(ubo_enabled IN (0, 1)),
    launch_count INTEGER NOT NULL DEFAULT 0 CHECK(launch_count >= 0),
    last_used_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

CREATE TABLE profile_fingerprints (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    engine_type TEXT NOT NULL DEFAULT 'camoufox',
    preset_id TEXT NOT NULL,
    target_os TEXT NOT NULL CHECK(target_os IN ('windows', 'macos', 'linux')),
    hardware_json TEXT NOT NULL,
    network_policy_json TEXT NOT NULL,
    custom_overrides_json TEXT NOT NULL DEFAULT '{}',
    pinned_at INTEGER NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);

CREATE TABLE profile_accounts (
    id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    service_label TEXT NOT NULL,
    username_or_email TEXT NOT NULL,
    secret_notes_enc BLOB,
    totp_secret_enc BLOB,
    totp_digits INTEGER NOT NULL DEFAULT 6 CHECK(totp_digits IN (6, 8)),
    totp_period INTEGER NOT NULL DEFAULT 30 CHECK(totp_period > 0),
    totp_algorithm TEXT NOT NULL DEFAULT 'SHA1' CHECK(totp_algorithm IN ('SHA1', 'SHA256', 'SHA512')),
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE profile_tags (
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (profile_id, tag_id)
);

CREATE TABLE extensions (
    id TEXT PRIMARY KEY,
    addon_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    icon_rel_path TEXT,
    dir_rel_path TEXT NOT NULL,
    enabled_by_default INTEGER NOT NULL DEFAULT 0 CHECK(enabled_by_default IN (0, 1)),
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
);

CREATE TABLE profile_extensions (
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    extension_id TEXT NOT NULL REFERENCES extensions(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    PRIMARY KEY (profile_id, extension_id)
);

CREATE TABLE profile_leases (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    pid INTEGER NOT NULL,
    process_start_time INTEGER NOT NULL,
    bridge_port INTEGER CHECK(bridge_port IS NULL OR (bridge_port BETWEEN 1 AND 65535)),
    acquired_at INTEGER NOT NULL,
    heartbeat_at INTEGER NOT NULL
);

CREATE TABLE kernels (
    version TEXT PRIMARY KEY,
    firefox_major INTEGER NOT NULL,
    dir_rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    ubo_rel_path TEXT,
    is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0, 1)),
    installed_at INTEGER NOT NULL
);

CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_profiles_group_id ON profiles(group_id);
CREATE INDEX idx_profiles_proxy_id ON profiles(proxy_id);
CREATE INDEX idx_profiles_deleted_at ON profiles(deleted_at);
CREATE INDEX idx_profile_accounts_profile_id ON profile_accounts(profile_id);
CREATE INDEX idx_proxies_deleted_at ON proxies(deleted_at);
CREATE INDEX idx_extensions_addon_id ON extensions(addon_id);
