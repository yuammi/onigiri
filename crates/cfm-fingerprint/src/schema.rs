//! Dynamic Camoufox `properties.json` schema loader, embedded v159.0-beta.43 fallback,
//! and strict config / override filtering (`F025`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use cfm_domain::kernel_layout::CAMOUFOX_MACOS_APP_BUNDLE_NAMES;
use cfm_domain::{AppError, AppResult, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use specta::Type;

/// Exact upstream Camoufox `v159.0-beta.43` `browser/settings/properties.json` snapshot
/// (144 entries: 79 live keys + 65 removed keys).
pub const EMBEDDED_PROPERTIES_V159_JSON: &str = include_str!("../assets/properties_v159.json");

/// Upstream Camoufox release tag corresponding to [`EMBEDDED_PROPERTIES_V159_JSON`].
pub const EMBEDDED_SCHEMA_VERSION: &str = "159.0-beta.43";

/// Upper bound when loading a kernel's `properties.json` from disk (4 MiB).
const MAX_PROPERTIES_JSON_BYTES: u64 = 4 * 1024 * 1024;

static EMBEDDED_V159_SCHEMA: OnceLock<PropertiesSchema> = OnceLock::new();

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Type,
)]
#[serde(rename_all = "snake_case")]
pub enum PropertyType {
    Str,
    Uint,
    Int,
    Double,
    Bool,
    Array,
    Dict,
}

impl PropertyType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Uint => "uint",
            Self::Int => "int",
            Self::Double => "double",
            Self::Bool => "bool",
            Self::Array => "array",
            Self::Dict => "dict",
        }
    }

    fn from_schema_str(raw: &str) -> Option<Self> {
        match raw {
            "str" => Some(Self::Str),
            "uint" => Some(Self::Uint),
            "int" => Some(Self::Int),
            "double" => Some(Self::Double),
            "bool" => Some(Self::Bool),
            "array" => Some(Self::Array),
            "dict" => Some(Self::Dict),
            _ => None,
        }
    }

    /// Checks whether a JSON value satisfies the Camoufox `properties.json` type contract.
    pub fn matches_value(&self, value: &Value) -> bool {
        match self {
            Self::Str => value.is_string(),
            Self::Uint => value.as_u64().is_some(),
            Self::Int => value.as_i64().is_some(),
            Self::Double => value.as_f64().is_some_and(f64::is_finite),
            Self::Bool => value.is_boolean(),
            Self::Array => value.is_array(),
            Self::Dict => value.is_object(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum FilteredKeyReason {
    Unknown,
    Removed,
    TypeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct FilteredKeyDiagnostic {
    pub key: String,
    pub reason: FilteredKeyReason,
    pub removed_in: Option<String>,
    pub expected_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SchemaSource {
    KernelFile,
    EmbeddedFallback,
}

#[derive(Debug, Deserialize)]
struct RawPropertyEntry {
    property: String,
    #[serde(rename = "type")]
    prop_type: String,
    #[serde(default)]
    removed: Option<String>,
}

/// Validates that a `"voices"` JSON array consists strictly of Camoufox 5-field voice objects:
/// `{ lang: str, name: str, voiceUri: str, isDefault: bool, isLocalService: bool }`.
pub fn is_valid_voices_array(value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    items.iter().all(|item| {
        let Some(obj) = item.as_object() else {
            return false;
        };
        if obj.len() != 5 {
            return false;
        }
        let lang_ok = obj
            .get("lang")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let name_ok = obj
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let uri_ok = obj
            .get("voiceUri")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let default_ok = obj.get("isDefault").and_then(Value::as_bool).is_some();
        let local_ok = obj.get("isLocalService").and_then(Value::as_bool).is_some();
        lang_ok && name_ok && uri_ok && default_ok && local_ok
    })
}

/// Validates that an `"addons"` JSON array consists strictly of non-empty trimmed strings.
pub fn is_valid_addons_array(value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    items
        .iter()
        .all(|item| item.as_str().is_some_and(|s| !s.trim().is_empty()))
}

fn is_valid_special_property(key: &str, value: &Value) -> bool {
    match key {
        "voices" => is_valid_voices_array(value),
        "addons" => is_valid_addons_array(value),
        "geolocation:latitude" => value
            .as_f64()
            .is_some_and(|v| v.is_finite() && (-90.0..=90.0).contains(&v)),
        "geolocation:longitude" => value
            .as_f64()
            .is_some_and(|v| v.is_finite() && (-180.0..=180.0).contains(&v)),
        "geolocation:accuracy" => value.as_f64().is_some_and(|v| v.is_finite() && v > 0.0),
        _ => true,
    }
}

/// Parsed Camoufox `properties.json` schema separating live keys from removed keys.
#[derive(Debug, Clone)]
pub struct PropertiesSchema {
    live: BTreeMap<String, PropertyType>,
    removed: BTreeMap<String, (PropertyType, String)>,
    source: SchemaSource,
}

impl PropertiesSchema {
    /// Returns the cached embedded Camoufox `v159.0-beta.43` schema (79 live, 65 removed).
    pub fn embedded_v159() -> &'static Self {
        EMBEDDED_V159_SCHEMA.get_or_init(|| {
            match Self::from_json_str(
                EMBEDDED_PROPERTIES_V159_JSON,
                SchemaSource::EmbeddedFallback,
            ) {
                Ok(schema) => schema,
                Err(err) => {
                    tracing::error!(
                        error_code = err.code.as_str(),
                        "embedded properties_v159.json failed validation"
                    );
                    Self {
                        live: BTreeMap::new(),
                        removed: BTreeMap::new(),
                        source: SchemaSource::EmbeddedFallback,
                    }
                }
            }
        })
    }

    /// Parses a Camoufox `properties.json` document into a [`PropertiesSchema`].
    ///
    /// Rejects non-array payloads, unknown property type tags, empty property names,
    /// or schemas with zero live keys.
    pub fn from_json_str(raw: &str, source: SchemaSource) -> AppResult<Self> {
        let entries: Vec<RawPropertyEntry> = serde_json::from_str(raw).map_err(|_| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "properties_json")
                .with_param("reason", "invalid_json")
        })?;

        let mut live = BTreeMap::new();
        let mut removed = BTreeMap::new();

        for entry in entries {
            let key = entry.property.trim();
            if key.is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "properties_json")
                    .with_param("reason", "empty_property_key"));
            }

            let Some(prop_type) = PropertyType::from_schema_str(entry.prop_type.trim()) else {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "properties_json")
                    .with_param("reason", "unknown_property_type"));
            };

            if let Some(removed_ver) = entry
                .removed
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
            {
                live.remove(key);
                removed.insert(key.to_string(), (prop_type, removed_ver));
            } else {
                removed.remove(key);
                live.insert(key.to_string(), prop_type);
            }
        }

        if live.is_empty() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "properties_json")
                .with_param("reason", "empty_live_schema"));
        }

        Ok(Self {
            live,
            removed,
            source,
        })
    }

    /// Loads `<kernel_path>/properties.json` with automatic macOS app-bundle support:
    /// 1. `<kernel_path>/properties.json` (Windows/Linux root or already-resolved macOS Resources dir)
    /// 2. `<kernel_path>/{Camoucat,Camoufox}.app/Contents/Resources/properties.json` (macOS kernel
    ///    root dir; renamed `Camoucat.app` first, legacy `Camoufox.app` as fallback)
    ///
    /// Enforces a 4 MiB bounded regular-file read while walking every relative path component
    /// with `symlink_metadata` and verifying `canonicalize(candidate)` stays inside
    /// `canonicalize(kernel_path)`. On missing, unreadable, symlinked, oversized, or corrupt files,
    /// logs a warning and falls back cleanly to [`PropertiesSchema::embedded_v159()`].
    pub fn load_from_kernel_path(kernel_path: &Path) -> Self {
        let mut candidates: Vec<Vec<&str>> = vec![vec!["properties.json"]];
        for bundle in CAMOUFOX_MACOS_APP_BUNDLE_NAMES {
            candidates.push(vec![bundle, "Contents", "Resources", "properties.json"]);
        }

        for rel_components in &candidates {
            match read_bounded_regular_file_under(kernel_path, rel_components) {
                Ok(Some(raw)) => match Self::from_json_str(&raw, SchemaSource::KernelFile) {
                    Ok(schema) => {
                        tracing::debug!(
                            live_count = schema.live_count(),
                            removed_count = schema.removed_count(),
                            "loaded kernel properties.json schema"
                        );
                        return schema;
                    }
                    Err(err) => {
                        tracing::warn!(
                            error_code = err.code.as_str(),
                            "kernel properties.json failed schema parse; falling back to embedded v159"
                        );
                    }
                },
                Ok(None) => {}
                Err(reason) => {
                    tracing::warn!(
                        reason = reason,
                        "kernel properties.json rejected or unreadable; falling back to embedded v159"
                    );
                }
            }
        }

        Self::embedded_v159().clone()
    }

    /// Convenience wrapper returning the kernel schema when `kernel_path` is `Some`,
    /// or the embedded v159 fallback when `None`.
    pub fn load_or_embedded(kernel_path: Option<&Path>) -> Self {
        match kernel_path {
            Some(path) => Self::load_from_kernel_path(path),
            None => Self::embedded_v159().clone(),
        }
    }

    pub const fn source(&self) -> SchemaSource {
        self.source
    }

    pub fn live_count(&self) -> usize {
        self.live.len()
    }

    pub fn removed_count(&self) -> usize {
        self.removed.len()
    }

    pub fn live_type(&self, key: &str) -> Option<PropertyType> {
        self.live.get(key).copied()
    }

    pub fn removed_info(&self, key: &str) -> Option<(PropertyType, &str)> {
        self.removed
            .get(key)
            .map(|(ty, version)| (*ty, version.as_str()))
    }

    /// Filters a candidate `CAMOU_CONFIG` object against this schema:
    /// - Strips removed keys (`FilteredKeyReason::Removed`)
    /// - Strips unknown keys (`FilteredKeyReason::Unknown`)
    /// - Strips type-mismatched keys & malformed `voices` (`FilteredKeyReason::TypeMismatch`)
    ///
    /// Returns `(sanitized_map, diagnostics)` in deterministic sorted key order.
    pub fn filter_config(
        &self,
        candidate: Map<String, Value>,
    ) -> (Map<String, Value>, Vec<FilteredKeyDiagnostic>) {
        let mut sanitized = Map::new();
        let mut diagnostics = Vec::new();

        for (key, value) in candidate {
            if let Some((_, removed_ver)) = self.removed.get(&key) {
                tracing::warn!(
                    key = %key,
                    removed_in = %removed_ver,
                    "stripped removed Camoufox property key"
                );
                diagnostics.push(FilteredKeyDiagnostic {
                    key,
                    reason: FilteredKeyReason::Removed,
                    removed_in: Some(removed_ver.clone()),
                    expected_type: None,
                });
                continue;
            }

            if let Some(expected) = self.live.get(&key) {
                let valid =
                    expected.matches_value(&value) && is_valid_special_property(&key, &value);
                if valid {
                    sanitized.insert(key, value);
                } else {
                    tracing::warn!(
                        key = %key,
                        expected_type = expected.as_str(),
                        "stripped Camoufox property with mismatched JSON type"
                    );
                    diagnostics.push(FilteredKeyDiagnostic {
                        key,
                        reason: FilteredKeyReason::TypeMismatch,
                        removed_in: None,
                        expected_type: Some(expected.as_str().to_string()),
                    });
                }
                continue;
            }

            tracing::warn!(
                key = %key,
                "stripped unknown Camoufox property key not present in properties.json"
            );
            diagnostics.push(FilteredKeyDiagnostic {
                key,
                reason: FilteredKeyReason::Unknown,
                removed_in: None,
                expected_type: None,
            });
        }

        diagnostics.sort_by(|a, b| a.key.cmp(&b.key));
        (sanitized, diagnostics)
    }

    /// Validates and filters user-supplied `custom_overrides` JSON:
    /// - `Value::Null` -> empty map, zero diagnostics.
    /// - Non-object -> hard error `InvalidFingerprintOverride { key: "$root", expected_type: "dict" }`.
    /// - Removed keys -> stripped cleanly with `FilteredKeyReason::Removed`.
    /// - Unknown keys -> stripped cleanly with `FilteredKeyReason::Unknown`.
    /// - Live key with wrong JSON type (or malformed `voices` elements) -> hard error
    ///   `InvalidFingerprintOverride { key, expected_type }`.
    pub fn validate_and_filter_overrides(
        &self,
        overrides: &Value,
    ) -> AppResult<(Map<String, Value>, Vec<FilteredKeyDiagnostic>)> {
        if overrides.is_null() {
            return Ok((Map::new(), Vec::new()));
        }

        let Some(obj) = overrides.as_object() else {
            return Err(AppError::new(ErrorCode::InvalidFingerprintOverride)
                .with_param("key", "$root")
                .with_param("expected_type", PropertyType::Dict.as_str()));
        };

        let mut validated = Map::new();
        let mut diagnostics = Vec::new();

        for (key, value) in obj {
            if let Some((_, removed_ver)) = self.removed.get(key) {
                tracing::warn!(
                    key = %key,
                    removed_in = %removed_ver,
                    "stripped removed key from custom_overrides"
                );
                diagnostics.push(FilteredKeyDiagnostic {
                    key: key.clone(),
                    reason: FilteredKeyReason::Removed,
                    removed_in: Some(removed_ver.clone()),
                    expected_type: None,
                });
                continue;
            }

            if let Some(expected) = self.live.get(key) {
                if !expected.matches_value(value) || !is_valid_special_property(key, value) {
                    return Err(AppError::new(ErrorCode::InvalidFingerprintOverride)
                        .with_param("key", key.clone())
                        .with_param("expected_type", expected.as_str()));
                }
                validated.insert(key.clone(), value.clone());
                continue;
            }

            tracing::warn!(
                key = %key,
                "stripped unknown key from custom_overrides"
            );
            diagnostics.push(FilteredKeyDiagnostic {
                key: key.clone(),
                reason: FilteredKeyReason::Unknown,
                removed_in: None,
                expected_type: None,
            });
        }

        diagnostics.sort_by(|a, b| a.key.cmp(&b.key));
        Ok((validated, diagnostics))
    }
}

fn read_bounded_regular_file_under(
    root: &Path,
    rel_components: &[&str],
) -> Result<Option<String>, &'static str> {
    if rel_components.is_empty() {
        return Ok(None);
    }

    let canon_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("root_canonicalize_failed"),
    };

    let mut cur = root.to_path_buf();
    let last_idx = rel_components.len() - 1;
    let mut leaf_meta = None;

    for (idx, comp) in rel_components.iter().enumerate() {
        cur.push(comp);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("metadata_failed"),
        };

        if meta.file_type().is_symlink() {
            return Err("symlink_rejected");
        }

        if idx < last_idx {
            if !meta.file_type().is_dir() {
                return Err("non_dir_component");
            }
        } else {
            if !meta.file_type().is_file() {
                return Err("non_regular_file");
            }
            leaf_meta = Some(meta);
        }
    }

    let Some(meta) = leaf_meta else {
        return Ok(None);
    };

    let canon_candidate = fs::canonicalize(&cur).map_err(|_| "canonicalize_failed")?;
    if !canon_candidate.starts_with(&canon_root) {
        return Err("outside_kernel_root");
    }

    if meta.len() > MAX_PROPERTIES_JSON_BYTES {
        return Err("file_too_large");
    }

    let file = fs::File::open(&cur).map_err(|_| "open_failed")?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PROPERTIES_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read_failed")?;

    if (bytes.len() as u64) > MAX_PROPERTIES_JSON_BYTES {
        return Err("file_too_large");
    }

    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "invalid_utf8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn embedded_v159_matches_exact_upstream_counts_and_types() {
        // Defense-in-depth alongside root `.gitattributes` (`eol=lf`): normalize CRLF -> LF
        // so clones with local Git EOL overrides still validate the exact upstream snapshot.
        let normalized_lf = EMBEDDED_PROPERTIES_V159_JSON.replace("\r\n", "\n");
        assert_eq!(normalized_lf.len(), 10_217);
        assert_eq!(normalized_lf.lines().count(), 147);

        let raw_entries: Vec<RawPropertyEntry> =
            serde_json::from_str(&normalized_lf).expect("embedded JSON must parse as array");
        assert_eq!(raw_entries.len(), 144);

        let schema = PropertiesSchema::embedded_v159();
        assert_eq!(schema.source(), SchemaSource::EmbeddedFallback);
        assert_eq!(schema.live_count(), 79);
        assert_eq!(schema.removed_count(), 65);
        assert_eq!(schema.live_count() + schema.removed_count(), 144);

        let mut type_counts: BTreeMap<PropertyType, usize> = BTreeMap::new();
        for ty in schema.live.values() {
            *type_counts.entry(*ty).or_insert(0) += 1;
        }
        assert_eq!(type_counts.get(&PropertyType::Str), Some(&20));
        assert_eq!(type_counts.get(&PropertyType::Uint), Some(&19));
        assert_eq!(type_counts.get(&PropertyType::Bool), Some(&15));
        assert_eq!(type_counts.get(&PropertyType::Array), Some(&13));
        assert_eq!(type_counts.get(&PropertyType::Double), Some(&5));
        assert_eq!(type_counts.get(&PropertyType::Dict), Some(&5));
        assert_eq!(type_counts.get(&PropertyType::Int), Some(&2));
    }

    #[test]
    fn filter_config_strips_removed_and_unknown_and_keeps_live_keys() {
        let schema = PropertiesSchema::embedded_v159();
        let mut candidate = Map::new();
        // Live keys
        candidate.insert("webGl:renderer".into(), json!("ANGLE (NVIDIA, RTX 3060)"));
        candidate.insert("webGl2:parameters".into(), json!({"7936": "Mozilla"}));
        candidate.insert("cpu:manufacturer".into(), json!("GenuineIntel"));
        candidate.insert("locale:language".into(), json!("en"));
        candidate.insert("webrtc:ipv4".into(), json!("1.2.3.4"));
        candidate.insert("network:ipv4Only".into(), json!(true));
        candidate.insert("addons".into(), json!(["/tmp/ubo"]));
        // Removed keys across all removal eras
        candidate.insert("canvas:seed".into(), json!(12345));
        candidate.insert("audio:seed".into(), json!(67890));
        candidate.insert("webgl:renderer".into(), json!("legacy"));
        candidate.insert("webgl2:parameters".into(), json!({}));
        candidate.insert("navigator.languages".into(), json!(["en-US"]));
        candidate.insert("webrtc:proxied".into(), json!(true));
        candidate.insert("cpu:vendor".into(), json!("Intel"));
        candidate.insert("humanize".into(), json!(true));
        candidate.insert("battery:level".into(), json!(0.8));
        // Unknown keys
        candidate.insert("navigator.deviceMemory".into(), json!(8));
        candidate.insert("custom.unknown".into(), json!("foo"));

        let (sanitized, diags) = schema.filter_config(candidate);

        assert_eq!(sanitized.len(), 7);
        assert!(sanitized.contains_key("webGl:renderer"));
        assert!(sanitized.contains_key("webGl2:parameters"));
        assert!(sanitized.contains_key("cpu:manufacturer"));
        assert!(sanitized.contains_key("locale:language"));
        assert!(sanitized.contains_key("webrtc:ipv4"));
        assert!(sanitized.contains_key("network:ipv4Only"));
        assert!(sanitized.contains_key("addons"));

        assert_eq!(diags.len(), 11);
        for removed_key in [
            "canvas:seed",
            "audio:seed",
            "webgl:renderer",
            "webgl2:parameters",
            "navigator.languages",
            "webrtc:proxied",
            "cpu:vendor",
            "humanize",
            "battery:level",
        ] {
            let d = diags
                .iter()
                .find(|d| d.key == removed_key)
                .expect("removed key diagnostic must exist");
            assert_eq!(d.reason, FilteredKeyReason::Removed);
            assert!(d.removed_in.is_some());
        }
        for unknown_key in ["navigator.deviceMemory", "custom.unknown"] {
            let d = diags
                .iter()
                .find(|d| d.key == unknown_key)
                .expect("unknown key diagnostic must exist");
            assert_eq!(d.reason, FilteredKeyReason::Unknown);
            assert!(d.removed_in.is_none());
        }
    }

    #[test]
    fn property_type_matching_covers_all_seven_types_and_edge_cases() {
        assert!(PropertyType::Str.matches_value(&json!("UTC")));
        assert!(!PropertyType::Str.matches_value(&json!(123)));

        assert!(PropertyType::Uint.matches_value(&json!(0)));
        assert!(PropertyType::Uint.matches_value(&json!(48_000)));
        assert!(!PropertyType::Uint.matches_value(&json!(-1)));
        assert!(!PropertyType::Uint.matches_value(&json!(1.5)));
        assert!(!PropertyType::Uint.matches_value(&json!(24.0)));
        assert!(!PropertyType::Uint.matches_value(&json!("24")));

        assert!(PropertyType::Int.matches_value(&json!(-100)));
        assert!(PropertyType::Int.matches_value(&json!(0)));
        assert!(PropertyType::Int.matches_value(&json!(120)));
        assert!(!PropertyType::Int.matches_value(&json!(1.5)));
        assert!(!PropertyType::Int.matches_value(&json!(0.0)));
        assert!(!PropertyType::Int.matches_value(&json!(false)));

        assert!(PropertyType::Double.matches_value(&json!(1)));
        assert!(PropertyType::Double.matches_value(&json!(2)));
        assert!(PropertyType::Double.matches_value(&json!(1.25)));
        assert!(PropertyType::Double.matches_value(&json!(-74.006)));
        assert!(!PropertyType::Double.matches_value(&json!("1.25")));
        assert!(!PropertyType::Double.matches_value(&json!(true)));
        assert!(!PropertyType::Double.matches_value(&Value::Null));

        assert!(PropertyType::Bool.matches_value(&json!(true)));
        assert!(PropertyType::Bool.matches_value(&json!(false)));
        assert!(!PropertyType::Bool.matches_value(&json!(1)));
        assert!(!PropertyType::Bool.matches_value(&json!("true")));

        assert!(PropertyType::Array.matches_value(&json!([])));
        assert!(PropertyType::Array.matches_value(&json!(["Arial"])));
        assert!(!PropertyType::Array.matches_value(&json!({})));

        assert!(PropertyType::Dict.matches_value(&json!({})));
        assert!(PropertyType::Dict.matches_value(&json!({"7936": "Mozilla"})));
        assert!(!PropertyType::Dict.matches_value(&json!([])));
    }

    #[test]
    fn validate_and_filter_overrides_enforces_types_and_voices_shape() {
        let schema = PropertiesSchema::embedded_v159();

        // Null is accepted as empty
        let (map, diags) = schema
            .validate_and_filter_overrides(&Value::Null)
            .expect("null overrides should succeed");
        assert!(map.is_empty());
        assert!(diags.is_empty());

        // Non-object fails with $root -> dict
        let err = schema
            .validate_and_filter_overrides(&json!(["bad"]))
            .expect_err("array root must fail");
        assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
        assert_eq!(err.params.get("key").map(String::as_str), Some("$root"));
        assert_eq!(
            err.params.get("expected_type").map(String::as_str),
            Some("dict")
        );

        // Live key type mismatch fails fast
        let err = schema
            .validate_and_filter_overrides(&json!({
                "navigator.hardwareConcurrency": "eight"
            }))
            .expect_err("wrong type on live key must fail");
        assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
        assert_eq!(
            err.params.get("key").map(String::as_str),
            Some("navigator.hardwareConcurrency")
        );
        assert_eq!(
            err.params.get("expected_type").map(String::as_str),
            Some("uint")
        );

        // Bare strings in voices fail fast
        let err = schema
            .validate_and_filter_overrides(&json!({
                "voices": ["Microsoft David"]
            }))
            .expect_err("bare string voice must fail");
        assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
        assert_eq!(err.params.get("key").map(String::as_str), Some("voices"));
        assert_eq!(
            err.params.get("expected_type").map(String::as_str),
            Some("array")
        );

        // Valid live keys + removed/unknown keys pass while stripping unsupported keys
        let (validated, diags) = schema
            .validate_and_filter_overrides(&json!({
                "timezone": "Europe/Berlin",
                "voices": [{
                    "lang": "en-US",
                    "name": "Microsoft David",
                    "voiceUri": "urn:moz-tts:sapi:Microsoft David?en-US",
                    "isDefault": true,
                    "isLocalService": true
                }],
                "canvas:seed": 42,
                "future.unknown": true
            }))
            .expect("valid live overrides with removed/unknown keys should succeed");
        assert_eq!(validated.len(), 2);
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].key, "canvas:seed");
        assert_eq!(diags[0].reason, FilteredKeyReason::Removed);
        assert_eq!(diags[1].key, "future.unknown");
        assert_eq!(diags[1].reason, FilteredKeyReason::Unknown);
    }

    #[test]
    fn load_from_kernel_path_supports_flat_macos_and_embedded_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Missing -> fallback
        let fallback = PropertiesSchema::load_from_kernel_path(dir.path());
        assert_eq!(fallback.source(), SchemaSource::EmbeddedFallback);
        assert_eq!(fallback.live_count(), 79);

        // Flat properties.json -> KernelFile
        let custom_json = json!([
            {"property": "timezone", "type": "str"},
            {"property": "custom:v160Key", "type": "bool"},
            {"property": "legacy:old", "type": "str", "removed": "160.0"}
        ])
        .to_string();
        fs::write(dir.path().join("properties.json"), &custom_json).expect("write flat");
        let flat = PropertiesSchema::load_from_kernel_path(dir.path());
        assert_eq!(flat.source(), SchemaSource::KernelFile);
        assert_eq!(flat.live_count(), 2);
        assert_eq!(flat.removed_count(), 1);
        assert_eq!(flat.live_type("custom:v160Key"), Some(PropertyType::Bool));

        // Corrupt flat file -> fallback
        fs::write(dir.path().join("properties.json"), "{corrupt").expect("write corrupt");
        let recovered = PropertiesSchema::load_from_kernel_path(dir.path());
        assert_eq!(recovered.source(), SchemaSource::EmbeddedFallback);

        // macOS bundle path -> KernelFile
        let mac_dir = tempfile::tempdir().expect("mac tempdir");
        let res_dir = mac_dir
            .path()
            .join("Camoufox.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(&res_dir).expect("mkdir mac resources");
        fs::write(res_dir.join("properties.json"), &custom_json).expect("write mac props");
        let mac = PropertiesSchema::load_from_kernel_path(mac_dir.path());
        assert_eq!(mac.source(), SchemaSource::KernelFile);
        assert_eq!(mac.live_count(), 2);

        // Renamed upstream macOS bundle (`Camoucat.app`, >= v159.0-beta.45) -> KernelFile
        let cat_dir = tempfile::tempdir().expect("camoucat tempdir");
        let cat_res = cat_dir
            .path()
            .join("Camoucat.app")
            .join("Contents")
            .join("Resources");
        fs::create_dir_all(&cat_res).expect("mkdir camoucat resources");
        fs::write(cat_res.join("properties.json"), &custom_json).expect("write camoucat props");
        let cat = PropertiesSchema::load_from_kernel_path(cat_dir.path());
        assert_eq!(cat.source(), SchemaSource::KernelFile);
        assert_eq!(cat.live_count(), 2);
    }

    #[test]
    fn validate_and_filter_overrides_enforces_geolocation_bounds_and_addons_string_elements() {
        let schema = PropertiesSchema::embedded_v159();

        for (key, bad_val) in [
            ("geolocation:latitude", json!(90.1)),
            ("geolocation:latitude", json!(-90.1)),
            ("geolocation:latitude", json!(999.0)),
            ("geolocation:longitude", json!(180.1)),
            ("geolocation:longitude", json!(-180.1)),
            ("geolocation:longitude", json!(-500.0)),
            ("geolocation:accuracy", json!(0.0)),
            ("geolocation:accuracy", json!(-10.5)),
        ] {
            let mut obj = Map::new();
            obj.insert(key.to_string(), bad_val);
            let err = schema
                .validate_and_filter_overrides(&Value::Object(obj))
                .expect_err("out-of-range geolocation override must fail");
            assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
            assert_eq!(err.params.get("key").map(String::as_str), Some(key));
            assert_eq!(
                err.params.get("expected_type").map(String::as_str),
                Some("double")
            );
        }

        // Exact boundary coordinates & positive accuracy are valid
        let (ok_geo, diags) = schema
            .validate_and_filter_overrides(&json!({
                "geolocation:latitude": -90.0,
                "geolocation:longitude": 180.0,
                "geolocation:accuracy": 0.5
            }))
            .expect("boundary geolocation values must succeed");
        assert_eq!(ok_geo.len(), 3);
        assert!(diags.is_empty());

        // Non-string or blank elements in addons fail fast
        for bad_addons in [
            json!([123]),
            json!([true]),
            json!([null]),
            json!([{"evil": 1}]),
            json!([""]),
            json!(["   "]),
            json!(["/valid/ext", ""]),
        ] {
            let err = schema
                .validate_and_filter_overrides(&json!({ "addons": bad_addons }))
                .expect_err("malformed addons element must fail");
            assert_eq!(err.code, ErrorCode::InvalidFingerprintOverride);
            assert_eq!(err.params.get("key").map(String::as_str), Some("addons"));
            assert_eq!(
                err.params.get("expected_type").map(String::as_str),
                Some("array")
            );
        }

        // Empty array and non-empty string paths succeed
        let (ok_addons, _) = schema
            .validate_and_filter_overrides(&json!({ "addons": ["/tmp/ext-a"] }))
            .expect("valid addons must pass");
        assert_eq!(ok_addons.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn load_from_kernel_path_rejects_intermediate_macos_bundle_symlink() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().expect("outside tempdir");
        let custom_json = json!([
            {"property": "timezone", "type": "str"},
            {"property": "custom:escapedKey", "type": "bool"}
        ])
        .to_string();
        fs::write(outside.path().join("properties.json"), &custom_json).expect("write external");

        let kernel_dir = tempfile::tempdir().expect("kernel tempdir");
        let contents_dir = kernel_dir.path().join("Camoufox.app").join("Contents");
        fs::create_dir_all(&contents_dir).expect("mkdir contents");
        symlink(outside.path(), contents_dir.join("Resources")).expect("symlink Resources");

        let loaded = PropertiesSchema::load_from_kernel_path(kernel_dir.path());
        assert_eq!(loaded.source(), SchemaSource::EmbeddedFallback);
        assert!(loaded.live_type("custom:escapedKey").is_none());
    }
}
