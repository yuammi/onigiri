use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use specta::Type;

use crate::error::{AppError, AppResult, ErrorCode};

/// Compile-time embedded copy of the repository root `brand.toml`.
pub const EMBEDDED_BRAND_TOML: &str = include_str!("../../../brand.toml");

static EMBEDDED_BRAND: OnceLock<BrandConfig> = OnceLock::new();

pub const DEFAULT_UPSTREAM_CHROMIUM_REPO: &str = "heretic-tech/apostate";
pub const DEFAULT_UPSTREAM_CHROMIUM_ALT_REPO: &str = "aliasmode/aliasmode-chromium";

fn default_upstream_chromium_repo() -> String {
    DEFAULT_UPSTREAM_CHROMIUM_REPO.to_string()
}

fn default_upstream_chromium_alt_repo() -> String {
    DEFAULT_UPSTREAM_CHROMIUM_ALT_REPO.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct BrandConfig {
    pub app_name: String,
    pub app_id: String,
    pub product_slug: String,
    pub binary_name: String,
    pub data_dir_name: String,
    pub archive_ext: String,
    pub protocol_scheme: String,
    pub upstream_kernel_repo: String,
    /// Former upstream kernel repo names (e.g. `daijro/camoufox`, renamed to `daijro/camoucat`).
    /// Only used to normalize user-supplied source overrides to `upstream_kernel_repo`; never
    /// requested. Defaults to empty so older `brand.toml` files still parse.
    #[serde(default)]
    pub upstream_kernel_legacy_repos: Vec<String>,
    #[serde(default = "default_upstream_chromium_repo")]
    pub upstream_chromium_repo: String,
    #[serde(default = "default_upstream_chromium_alt_repo")]
    pub upstream_chromium_alt_repo: String,
    pub license: String,
    pub repository_url: String,
}

#[derive(Debug, Deserialize)]
struct BrandFile {
    brand: BrandConfig,
}

impl BrandConfig {
    /// Parses and validates a `brand.toml` document purely in memory.
    pub fn from_toml_str(raw: &str) -> AppResult<Self> {
        let parsed: BrandFile = toml::from_str(raw).map_err(|err| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "brand.toml")
                .with_param("reason", err.to_string())
        })?;

        let cfg = parsed.brand;
        let required_fields = [
            ("app_name", cfg.app_name.as_str()),
            ("app_id", cfg.app_id.as_str()),
            ("product_slug", cfg.product_slug.as_str()),
            ("binary_name", cfg.binary_name.as_str()),
            ("data_dir_name", cfg.data_dir_name.as_str()),
            ("archive_ext", cfg.archive_ext.as_str()),
            ("protocol_scheme", cfg.protocol_scheme.as_str()),
            ("upstream_kernel_repo", cfg.upstream_kernel_repo.as_str()),
            (
                "upstream_chromium_repo",
                cfg.upstream_chromium_repo.as_str(),
            ),
            (
                "upstream_chromium_alt_repo",
                cfg.upstream_chromium_alt_repo.as_str(),
            ),
            ("license", cfg.license.as_str()),
            ("repository_url", cfg.repository_url.as_str()),
        ];

        for (field, value) in required_fields {
            if value.trim().is_empty() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", field)
                    .with_param("reason", "empty"));
            }
        }

        for (field, value) in [
            ("data_dir_name", cfg.data_dir_name.as_str()),
            ("binary_name", cfg.binary_name.as_str()),
            ("product_slug", cfg.product_slug.as_str()),
        ] {
            if !is_safe_path_segment(value) {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", field)
                    .with_param("reason", "invalid_path_segment"));
            }
        }

        if !cfg
            .archive_ext
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "archive_ext")
                .with_param("reason", "invalid_chars"));
        }

        if !is_valid_rfc3986_scheme(&cfg.protocol_scheme) {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "protocol_scheme")
                .with_param("reason", "invalid_chars"));
        }

        Ok(cfg)
    }

    /// Returns the compile-time embedded brand configuration from root `brand.toml`.
    pub fn embedded() -> &'static Self {
        EMBEDDED_BRAND.get_or_init(|| {
            Self::from_toml_str(EMBEDDED_BRAND_TOML).expect("embedded brand.toml must be valid")
        })
    }

    /// Formats a protocol-prefixed event channel such as `onigiri://profile-status-changed`.
    pub fn event_channel(&self, suffix: &str) -> String {
        format!("{}://{}", self.protocol_scheme, suffix)
    }
}

/// Validates that a brand identifier used as a directory name, executable stem,
/// or product slug is a single safe cross-platform path segment.
fn is_safe_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value != "."
        && value != ".."
        && !value.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
            ) || c.is_control()
        })
}

/// Validates a URI scheme per RFC 3986 §3.1: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`.
fn is_valid_rfc3986_scheme(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_brand_matches_root_brand_toml() {
        let brand = BrandConfig::embedded();
        assert_eq!(brand.app_name, "Onigiri");
        assert_eq!(brand.app_id, "app.onigiri.browser");
        assert_eq!(brand.product_slug, "onigiri");
        assert_eq!(brand.binary_name, "onigiri");
        assert_eq!(brand.data_dir_name, "Onigiri");
        assert_eq!(brand.archive_ext, "onp");
        assert_eq!(brand.protocol_scheme, "onigiri");
        assert_eq!(brand.upstream_kernel_repo, "daijro/camoucat");
        assert_eq!(
            brand.upstream_kernel_legacy_repos,
            vec!["daijro/camoufox".to_string()]
        );
        assert_eq!(brand.upstream_chromium_repo, "heretic-tech/apostate");
        assert_eq!(
            brand.upstream_chromium_alt_repo,
            "aliasmode/aliasmode-chromium"
        );
        assert_eq!(brand.license, "Onigiri Community License 1.0");
        assert_eq!(brand.repository_url, "https://github.com/yuammi/onigiri");
        assert_eq!(
            brand.event_channel("profile-status-changed"),
            "onigiri://profile-status-changed"
        );
    }

    #[test]
    fn from_toml_str_rejects_invalid_toml() {
        let err = BrandConfig::from_toml_str("not valid toml [[[").unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("brand.toml")
        );
    }

    #[test]
    fn from_toml_str_rejects_missing_required_keys() {
        let raw = r#"
[brand]
app_name = "Test"
"#;
        let err = BrandConfig::from_toml_str(raw).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn from_toml_str_rejects_empty_field() {
        let raw = EMBEDDED_BRAND_TOML.replace(r#"app_name = "Onigiri""#, r#"app_name = "   ""#);
        let err = BrandConfig::from_toml_str(&raw).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("app_name")
        );
        assert_eq!(err.params.get("reason").map(String::as_str), Some("empty"));
    }

    #[test]
    fn from_toml_str_rejects_invalid_archive_ext_and_protocol_scheme() {
        let bad_ext =
            EMBEDDED_BRAND_TOML.replace(r#"archive_ext = "onp""#, r#"archive_ext = ".onp""#);
        let err = BrandConfig::from_toml_str(&bad_ext).unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("field").map(String::as_str),
            Some("archive_ext")
        );
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("invalid_chars")
        );

        for bad_scheme_val in [
            "onigiri://",
            "123",
            "-onigiri",
            "_onigiri",
            "---",
            "onigiri_v1",
        ] {
            let bad_scheme = EMBEDDED_BRAND_TOML.replace(
                r#"protocol_scheme = "onigiri""#,
                &format!(r#"protocol_scheme = "{bad_scheme_val}""#),
            );
            let err = BrandConfig::from_toml_str(&bad_scheme).unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert_eq!(
                err.params.get("field").map(String::as_str),
                Some("protocol_scheme")
            );
            assert_eq!(
                err.params.get("reason").map(String::as_str),
                Some("invalid_chars")
            );
        }

        // Valid RFC 3986 scheme with +, -, . is accepted
        let valid_scheme = EMBEDDED_BRAND_TOML.replace(
            r#"protocol_scheme = "onigiri""#,
            r#"protocol_scheme = "onigiri+app-1.0""#,
        );
        assert!(BrandConfig::from_toml_str(&valid_scheme).is_ok());
    }

    #[test]
    fn from_toml_str_rejects_unsafe_path_segments() {
        let unsafe_values = [
            "../escape",
            "..",
            ".",
            "/etc/passwd",
            "foo/bar",
            "foo\\bar",
            "dir\0evil",
            "C:drive",
            " leading",
            "trailing ",
            "bad<name>",
            "bad|name",
            "bad?name",
            "bad*name",
            "bad\"name",
            "ctrl\x07char",
        ];

        for bad in unsafe_values {
            let escaped = toml::Value::String(bad.to_string()).to_string();

            let raw_dir = EMBEDDED_BRAND_TOML.replace(
                r#"data_dir_name = "Onigiri""#,
                &format!("data_dir_name = {escaped}"),
            );
            let err = BrandConfig::from_toml_str(&raw_dir).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "expected data_dir_name={bad:?} to be rejected"
            );
            assert_eq!(
                err.params.get("field").map(String::as_str),
                Some("data_dir_name")
            );

            let raw_bin = EMBEDDED_BRAND_TOML.replace(
                r#"binary_name = "onigiri""#,
                &format!("binary_name = {escaped}"),
            );
            let err = BrandConfig::from_toml_str(&raw_bin).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "expected binary_name={bad:?} to be rejected"
            );
            assert_eq!(
                err.params.get("field").map(String::as_str),
                Some("binary_name")
            );

            let raw_slug = EMBEDDED_BRAND_TOML.replace(
                r#"product_slug = "onigiri""#,
                &format!("product_slug = {escaped}"),
            );
            let err = BrandConfig::from_toml_str(&raw_slug).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::ValidationFailed,
                "expected product_slug={bad:?} to be rejected"
            );
            assert_eq!(
                err.params.get("field").map(String::as_str),
                Some("product_slug")
            );
        }

        // Explicit binary_name examples from security review
        for bad_bin in ["../evil", "/bin/sh", "sub/bin"] {
            let raw = EMBEDDED_BRAND_TOML.replace(
                r#"binary_name = "onigiri""#,
                &format!(r#"binary_name = "{bad_bin}""#),
            );
            assert_eq!(
                BrandConfig::from_toml_str(&raw).unwrap_err().code,
                ErrorCode::ValidationFailed
            );
        }
        // Legacy brand.toml without Chromium repo keys falls back to serde defaults
        let legacy = EMBEDDED_BRAND_TOML
            .lines()
            .filter(|l| !l.starts_with("upstream_chromium_"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed_legacy = BrandConfig::from_toml_str(&legacy).unwrap();
        assert_eq!(
            parsed_legacy.upstream_chromium_repo,
            DEFAULT_UPSTREAM_CHROMIUM_REPO
        );
        assert_eq!(
            parsed_legacy.upstream_chromium_alt_repo,
            DEFAULT_UPSTREAM_CHROMIUM_ALT_REPO
        );
    }
}
