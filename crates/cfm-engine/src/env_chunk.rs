//! UTF-8 char-boundary safe `CAMOU_CONFIG_1..N` and pure-ASCII `CAMOU_PREFS_1..N`
//! environment variable chunking and inherited-environment sanitization (`F027`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use cfm_domain::{AppError, AppResult, ErrorCode};
use serde_json::Value;

/// Maximum UTF-8 bytes per env var on Windows (also guarantees `<= 2,047` UTF-16 code units).
pub const WINDOWS_MAX_CHUNK_BYTES: usize = 2_047;

/// Maximum UTF-8 bytes per env var on POSIX platforms (Linux / macOS).
pub const POSIX_MAX_CHUNK_BYTES: usize = 32_767;

pub const CAMOU_CONFIG_PREFIX: &str = "CAMOU_CONFIG_";
pub const CAMOU_CONFIG_LEGACY_KEY: &str = "CAMOU_CONFIG";
pub const CAMOU_PREFS_PREFIX: &str = "CAMOU_PREFS_";
pub const CAMOU_PREFS_LEGACY_KEY: &str = "CAMOU_PREFS";

/// Returns the chunk byte cap determined strictly by the **host OS** executing Camoufox
/// (never by the spoofed `TargetOs`: a Windows host spoofing Linux MUST still chunk at 2,047B).
pub const fn host_max_chunk_bytes() -> usize {
    if cfg!(windows) {
        WINDOWS_MAX_CHUNK_BYTES
    } else {
        POSIX_MAX_CHUNK_BYTES
    }
}

/// Splits `payload` into `<prefix>1`, `<prefix>2`, ... chunks strictly along UTF-8 scalar
/// boundaries such that every chunk is `<= max_chunk_bytes` bytes (and on Windows `<= 2,047`
/// UTF-16 code units with zero split surrogate pairs).
pub fn chunk_utf8_env_vars(
    prefix: &str,
    payload: &str,
    max_chunk_bytes: usize,
) -> AppResult<Vec<(String, String)>> {
    if prefix.is_empty() || prefix.contains('\0') || prefix.contains('=') {
        return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "invalid_env_prefix"));
    }
    if max_chunk_bytes < 4 {
        return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "chunk_size_too_small"));
    }
    if payload.contains('\0') {
        return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "nul_in_payload"));
    }
    if payload.is_empty() {
        return Ok(Vec::new());
    }

    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut index = 1usize;

    while start < payload.len() {
        let mut end = start;
        for (rel_idx, ch) in payload[start..].char_indices() {
            let next_end = start + rel_idx + ch.len_utf8();
            if next_end - start > max_chunk_bytes {
                break;
            }
            end = next_end;
        }
        if end == start {
            return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
                .with_param("reason", "chunk_progress_stalled"));
        }

        chunks.push((format!("{prefix}{index}"), payload[start..end].to_string()));
        start = end;
        index += 1;
    }

    Ok(chunks)
}

/// Serializes a JSON object `CAMOU_CONFIG` and chunks it into `CAMOU_CONFIG_1..N`.
pub fn chunk_camou_config(
    config: &Value,
    max_chunk_bytes: usize,
) -> AppResult<Vec<(String, String)>> {
    if !config.is_object() {
        return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "config_must_be_object"));
    }
    let serialized = serde_json::to_string(config).map_err(|_| {
        AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "json_serialize_failed")
    })?;
    chunk_utf8_env_vars(CAMOU_CONFIG_PREFIX, &serialized, max_chunk_bytes)
}

/// Host-OS convenience wrapper for [`chunk_camou_config`].
pub fn chunk_camou_config_for_host(config: &Value) -> AppResult<Vec<(String, String)>> {
    chunk_camou_config(config, host_max_chunk_bytes())
}

/// Validates a `CAMOU_PREFS` JSON object (`bool | i32 | string` values only) and encodes it
/// as pure printable ASCII JSON (`\uXXXX` escaping for every non-ASCII code point, including
/// UTF-16 surrogate pairs for `> U+FFFF`) so Gecko AutoConfig `getenv()` on Windows ANSI
/// code pages never corrupts characters or triggers `eForceQuit`.
///
/// Returns `Ok(None)` for an empty `{}` object so zero `CAMOU_PREFS_*` vars are emitted.
pub fn encode_camou_prefs_ascii(prefs: &Value) -> AppResult<Option<String>> {
    let Some(obj) = prefs.as_object() else {
        return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "prefs_must_be_object"));
    };
    if obj.is_empty() {
        return Ok(None);
    }

    for (key, value) in obj {
        if key.is_empty() || key.contains('\0') {
            return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
                .with_param("reason", "invalid_camou_pref_key"));
        }
        let valid_value = match value {
            Value::Bool(_) | Value::String(_) => true,
            Value::Number(num) => num.as_i64().and_then(|v| i32::try_from(v).ok()).is_some(),
            Value::Null | Value::Array(_) | Value::Object(_) => false,
        };
        if !valid_value {
            return Err(AppError::new(ErrorCode::ConfigSerializationFailed)
                .with_param("reason", "invalid_camou_pref_value"));
        }
    }

    let raw_json = serde_json::to_string(prefs).map_err(|_| {
        AppError::new(ErrorCode::ConfigSerializationFailed)
            .with_param("reason", "json_serialize_failed")
    })?;

    let mut ascii = String::with_capacity(raw_json.len());
    let mut utf16_buf = [0u16; 2];
    for ch in raw_json.chars() {
        if ch.is_ascii() && ch != '\x7f' {
            ascii.push(ch);
        } else {
            let units = ch.encode_utf16(&mut utf16_buf);
            for unit in units {
                let _ = write!(ascii, "\\u{unit:04x}");
            }
        }
    }

    Ok(Some(ascii))
}

/// Validates, pure-ASCII-escapes, and chunks `CAMOU_PREFS` into `CAMOU_PREFS_1..N`.
pub fn chunk_camou_prefs(
    prefs: &Value,
    max_chunk_bytes: usize,
) -> AppResult<Vec<(String, String)>> {
    let Some(encoded) = encode_camou_prefs_ascii(prefs)? else {
        return Ok(Vec::new());
    };
    chunk_utf8_env_vars(CAMOU_PREFS_PREFIX, &encoded, max_chunk_bytes)
}

/// Host-OS convenience wrapper for [`chunk_camou_prefs`].
pub fn chunk_camou_prefs_for_host(prefs: &Value) -> AppResult<Vec<(String, String)>> {
    chunk_camou_prefs(prefs, host_max_chunk_bytes())
}

/// Returns `true` for any case-insensitive `CAMOU_CONFIG`, `CAMOU_CONFIG_*`,
/// `CAMOU_PREFS`, or `CAMOU_PREFS_*` environment variable name.
pub fn is_camou_managed_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper == CAMOU_CONFIG_LEGACY_KEY
        || upper.starts_with(CAMOU_CONFIG_PREFIX)
        || upper == CAMOU_PREFS_LEGACY_KEY
        || upper.starts_with(CAMOU_PREFS_PREFIX)
}

/// Collects all Camoufox-managed keys from an iterator of environment variable names
/// (sorted and deduplicated) for deterministic stripping.
pub fn collect_camou_env_keys_to_remove<'a, I>(keys: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut to_remove = BTreeSet::new();
    for key in keys {
        if is_camou_managed_env_key(key) {
            to_remove.insert(key.to_string());
        }
    }
    to_remove.into_iter().collect()
}

/// Clears legacy `CAMOU_CONFIG` / `CAMOU_PREFS` and every inherited `CAMOU_CONFIG_*` /
/// `CAMOU_PREFS_*` variable from `cmd` prior to injecting fresh launch chunks.
pub fn sanitize_camou_env(cmd: &mut tokio::process::Command) {
    cmd.env_remove(CAMOU_CONFIG_LEGACY_KEY);
    cmd.env_remove(CAMOU_PREFS_LEGACY_KEY);

    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if is_camou_managed_env_key(&key_str) {
            cmd.env_remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn utf8_multibyte_and_emoji_chunking_at_windows_2047_boundary_never_panics_and_roundtrips() {
        // Place 3-byte CJK and 4-byte emoji right across byte offsets 2044..2048
        let prefix = "a".repeat(2_045);
        let payload = format!("{prefix}🦊中文测试e\u{0301}tail{}", "中".repeat(900));
        let chunks = chunk_utf8_env_vars(CAMOU_CONFIG_PREFIX, &payload, WINDOWS_MAX_CHUNK_BYTES)
            .expect("chunking must succeed");

        assert!(chunks.len() >= 2);
        let mut reassembled = String::new();
        for (idx, (k, v)) in chunks.iter().enumerate() {
            assert_eq!(k, &format!("CAMOU_CONFIG_{}", idx + 1));
            assert!(!v.is_empty());
            assert!(v.len() <= WINDOWS_MAX_CHUNK_BYTES);
            assert!(v.encode_utf16().count() <= WINDOWS_MAX_CHUNK_BYTES);
            reassembled.push_str(v);
        }
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn chunk_camou_config_respects_posix_and_windows_limits_and_rejects_non_object() {
        let err = chunk_camou_config(&json!(["not-an-object"]), WINDOWS_MAX_CHUNK_BYTES)
            .expect_err("array must fail");
        assert_eq!(err.code, ErrorCode::ConfigSerializationFailed);

        let err = chunk_utf8_env_vars(CAMOU_CONFIG_PREFIX, "abc", 3)
            .expect_err("chunk size < 4 must fail");
        assert_eq!(err.code, ErrorCode::ConfigSerializationFailed);

        let big = json!({
            "fonts": (0..2500).map(|i| format!("Font Family Name {i:04}")).collect::<Vec<_>>()
        });
        let posix_chunks = chunk_camou_config(&big, POSIX_MAX_CHUNK_BYTES).expect("posix chunks");
        assert!(posix_chunks.len() >= 2);
        for (_, v) in &posix_chunks {
            assert!(v.len() <= POSIX_MAX_CHUNK_BYTES);
        }
        let rejoined: String = posix_chunks.iter().map(|(_, v)| v.as_str()).collect();
        let parsed: Value = serde_json::from_str(&rejoined).expect("valid json");
        assert_eq!(parsed, big);
    }

    #[test]
    fn camou_prefs_escapes_bmp_and_surrogate_pairs_to_ascii_and_rejects_invalid_types() {
        // Empty object produces zero env vars
        assert_eq!(encode_camou_prefs_ascii(&json!({})).expect("empty"), None);
        assert!(chunk_camou_prefs(&json!({}), WINDOWS_MAX_CHUNK_BYTES)
            .expect("empty chunks")
            .is_empty());

        let prefs = json!({
            "intl.locale.requested": "zh-CN",
            "custom.unicode": "中文🦊",
            "network.trr.mode": 5,
            "network.trr.negative": -1,
            "privacy.resistFingerprinting": false
        });
        let encoded = encode_camou_prefs_ascii(&prefs)
            .expect("valid prefs")
            .expect("non-empty");
        assert!(encoded.is_ascii());
        assert!(encoded.bytes().all(|b| (0x20..=0x7E).contains(&b)));
        assert!(encoded.contains("\\u4e2d\\u6587"));
        assert!(encoded.contains("\\ud83e\\udd8a"));

        // Must roundtrip back to original Unicode via JSON parser
        let decoded: Value = serde_json::from_str(&encoded).expect("decoded json");
        assert_eq!(decoded, prefs);

        // Reject invalid value types that would trigger Camoufox eForceQuit
        for bad in [
            json!({"a": null}),
            json!({"a": 1.5}),
            json!({"a": 1.0}),
            json!({"a": [1, 2]}),
            json!({"a": {"nested": true}}),
            json!({"a": i64::MAX}),
            json!({"a": i64::MIN}),
        ] {
            let err = encode_camou_prefs_ascii(&bad).expect_err("invalid pref must fail");
            assert_eq!(err.code, ErrorCode::ConfigSerializationFailed);
        }
    }

    #[test]
    fn camou_env_key_matching_is_case_insensitive_and_preserves_unrelated_vars() {
        let keys = [
            "PATH",
            "HOME",
            "CAMOU_CONFIG",
            "CAMOU_CONFIG_1",
            "camou_config_2",
            "Camou_Config_99",
            "CAMOU_PREFS",
            "camou_prefs_1",
            "CAMOUFOX_OTHER",
        ];
        let removed = collect_camou_env_keys_to_remove(keys);
        assert_eq!(
            removed,
            vec![
                "CAMOU_CONFIG",
                "CAMOU_CONFIG_1",
                "CAMOU_PREFS",
                "Camou_Config_99",
                "camou_config_2",
                "camou_prefs_1",
            ]
        );
    }
}
