-- Only redacted receipts and hashed source identities are durable.
CREATE TABLE work_history (
    id TEXT PRIMARY KEY,
    receipt TEXT NOT NULL
);
CREATE TABLE migration_origins (
    source_key TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL
);
