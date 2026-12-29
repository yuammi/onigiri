ALTER TABLE profiles ADD COLUMN clear_on_exit_json TEXT NOT NULL DEFAULT '{}';
-- Only a bound browser lease carries a cleanup policy. Offline tools and
-- provisional launches must never trigger a cleanup during stale recovery.
ALTER TABLE profile_leases ADD COLUMN clear_on_exit_json TEXT NOT NULL DEFAULT '{}';
