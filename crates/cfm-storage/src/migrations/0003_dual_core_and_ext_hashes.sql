-- Additive v3 migration: dual-core engine support (Camoufox + Chromium) and extension integrity hashes.
-- Pure additive ALTER TABLEs + backfill from profile_fingerprints.engine_type (zero table rebuilds).

ALTER TABLE profiles ADD COLUMN engine_kind TEXT NOT NULL DEFAULT 'camoufox'
    CHECK(engine_kind IN ('camoufox', 'chromium'));
ALTER TABLE profiles ADD COLUMN cdp_enabled INTEGER NOT NULL DEFAULT 0
    CHECK(cdp_enabled IN (0, 1));

ALTER TABLE kernels ADD COLUMN engine_kind TEXT NOT NULL DEFAULT 'camoufox'
    CHECK(engine_kind IN ('camoufox', 'chromium'));
ALTER TABLE kernels ADD COLUMN dialect TEXT
    CHECK(dialect IS NULL OR dialect IN ('apostate', 'fingerprint_chromium', 'ovobrowser', 'vanilla'));
ALTER TABLE kernels ADD COLUMN source_repo TEXT;
ALTER TABLE kernels ADD COLUMN binary_path_override TEXT;

ALTER TABLE extensions ADD COLUMN engine_kind TEXT NOT NULL DEFAULT 'camoufox'
    CHECK(engine_kind IN ('camoufox', 'chromium'));
ALTER TABLE extensions ADD COLUMN xpi_sha256 TEXT;
ALTER TABLE extensions ADD COLUMN tree_sha256 TEXT;
ALTER TABLE extensions ADD COLUMN strict_integrity INTEGER NOT NULL DEFAULT 0
    CHECK(strict_integrity IN (0, 1));

ALTER TABLE profile_leases ADD COLUMN cdp_port INTEGER
    CHECK(cdp_port IS NULL OR (cdp_port BETWEEN 1 AND 65535));

UPDATE profiles
SET engine_kind = 'chromium'
WHERE id IN (
    SELECT profile_id
    FROM profile_fingerprints
    WHERE LOWER(TRIM(engine_type)) = 'chromium'
);
