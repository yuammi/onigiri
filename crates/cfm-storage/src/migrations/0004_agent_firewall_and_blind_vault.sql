-- Additive v4 migration: Zero-Trust Agent Firewall, Scoped Agent Keys,
-- Security Audit Logs, and Blind Vault Account Credentials (`site_origin`, `password_enc`).
-- Pure additive ALTER TABLEs + new tables (zero table rebuilds, 100% backwards-compatible).

ALTER TABLE profile_accounts ADD COLUMN site_origin TEXT;
ALTER TABLE profile_accounts ADD COLUMN password_enc BLOB;

CREATE TABLE agent_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash_sha256 TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    allowed_profile_ids_json TEXT NOT NULL DEFAULT '[]',
    allowed_domains_json TEXT NOT NULL DEFAULT '[]',
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120 CHECK(rate_limit_rpm BETWEEN 1 AND 10000),
    expires_at INTEGER,
    revoked_at INTEGER,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE security_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    actor_type TEXT NOT NULL CHECK(actor_type IN ('human', 'agent', 'system')),
    agent_key_id TEXT,
    agent_name TEXT,
    profile_id TEXT,
    action TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('allow', 'deny', 'warn')),
    target TEXT,
    reason TEXT
);

CREATE INDEX idx_agent_keys_revoked_at ON agent_keys(revoked_at);
CREATE INDEX idx_security_audit_logs_created_at ON security_audit_logs(created_at DESC);
CREATE INDEX idx_security_audit_logs_profile_id ON security_audit_logs(profile_id, created_at DESC);
CREATE INDEX idx_security_audit_logs_agent_key_id ON security_audit_logs(agent_key_id, created_at DESC);
