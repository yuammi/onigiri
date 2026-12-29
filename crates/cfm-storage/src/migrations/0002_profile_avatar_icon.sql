-- Additive v2 migration: optional manual profile avatar token
-- Format validated in Rust domain layer: `platform:<slug>` | `icon:<slug>` | `emoji:<glyph>`
ALTER TABLE profiles ADD COLUMN avatar_icon TEXT;
