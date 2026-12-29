//! Per-profile browser chrome only. Applied under the profile lease, before spawn.
use std::fs;
use std::path::Path;

use cfm_domain::models::normalize_browser_theme_color;
use cfm_domain::{AppError, AppResult, ErrorCode};
use serde_json::{Map, Value};

use crate::user_js::{atomic_write_file, ensure_non_symlink_dir, read_bounded_utf8};

const CSS_BEGIN: &str = "/* ONIGIRI-BROWSER-THEME-BEGIN */";
const CSS_END: &str = "/* ONIGIRI-BROWSER-THEME-END */";
const BACKUP: &str = ".onigiri-theme-original.json";
const KEYS: [&str; 6] = [
    "user_color",
    "user_color2",
    "color_variant",
    "color_variant2",
    "is_grayscale",
    "is_grayscale2",
];

fn invalid_theme() -> AppError {
    AppError::new(ErrorCode::ValidationFailed).with_param("field", "browser_theme_color")
}

fn rgb(value: &str) -> AppResult<u32> {
    let hex = normalize_browser_theme_color(Some(value.to_owned()))?.ok_or_else(invalid_theme)?;
    u32::from_str_radix(&hex[1..], 16).map_err(|_| invalid_theme())
}

fn foreground(color: u32) -> &'static str {
    let linear = |channel: u32| {
        let c = f64::from(channel & 255) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let luma = 0.2126 * linear(color >> 16) + 0.7152 * linear(color >> 8) + 0.0722 * linear(color);
    if luma > 0.179 {
        "#000"
    } else {
        "#fff"
    }
}

/// Preserve other userChrome rules byte for byte, including @charset and @import.
/// The selector is limited to the main browser window, never web content.
pub(crate) fn firefox(root: &Path, color: Option<&str>) -> AppResult<()> {
    let color = color.map(rgb).transpose()?;
    ensure_non_symlink_dir(root)?;
    let chrome = root.join("chrome");
    if color.is_none() && !chrome.exists() {
        return Ok(());
    }
    ensure_non_symlink_dir(&chrome)?;
    let file = chrome.join("userChrome.css");
    let original = read_bounded_utf8(&file, 8 * 1024 * 1024)?.unwrap_or_default();
    let mut css = original.clone();
    if let Some(start) = css.find(CSS_BEGIN) {
        let end = css[start..].find(CSS_END).ok_or_else(invalid_theme)? + start + CSS_END.len();
        let start = if css[..start].ends_with('\n') {
            start - 1
        } else {
            start
        };
        css.replace_range(start..end, "");
    }
    if let Some(value) = color {
        let ink = foreground(value);
        css.push_str(&format!(
            r#"
{CSS_BEGIN}
@-moz-document url("chrome://browser/content/browser.xhtml") {{
  :root {{
    --lwt-accent-color: #{value:06X} !important;
    --lwt-text-color: {ink} !important;
    --toolbox-bgcolor: #{value:06X} !important;
    --toolbox-textcolor: {ink} !important;
    --toolbar-bgcolor: color-mix(in srgb, #{value:06X} 16%, Canvas) !important;
    --tab-selected-bgcolor: var(--toolbar-bgcolor) !important;
    --tab-selected-textcolor: CanvasText !important;
  }}
  #navigator-toolbox, #TabsToolbar {{
    background: #{value:06X} !important;
    color: {ink} !important;
  }}
  #nav-bar, #PersonalToolbar {{
    background-color: var(--toolbar-bgcolor) !important;
    color: CanvasText !important;
  }}
}}
{CSS_END}"#
        ));
    }
    if css != original {
        atomic_write_file(&file, css.as_bytes())?;
    }
    Ok(())
}

fn object<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> AppResult<&'a mut Map<String, Value>> {
    parent
        .entry(key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(invalid_theme)
}

fn json_bytes(values: &Map<String, Value>) -> AppResult<Vec<u8>> {
    serde_json::to_vec(values).map_err(|_| invalid_theme())
}

/// Chromium stores SkColor as a signed ARGB integer. Keep the legacy and
/// local (v2) preference families in sync across Chromium upgrades. Record
/// only the six keys we own, so resets keep any unrelated edits by Chromium.
pub(crate) fn chromium(root: &Path, color: Option<&str>) -> AppResult<()> {
    let color = color.map(rgb).transpose()?;
    let backup = root.join(BACKUP);
    if color.is_none() && !backup.exists() {
        return Ok(());
    }
    let default = root.join("Default");
    ensure_non_symlink_dir(&default)?;
    let file = default.join("Preferences");
    let raw = read_bounded_utf8(&file, 32 * 1024 * 1024)?;
    let mut prefs: Map<String, Value> =
        serde_json::from_str(raw.as_deref().unwrap_or("{}")).map_err(|_| invalid_theme())?;
    let theme = object(object(&mut prefs, "browser")?, "theme")?;
    let original = read_bounded_utf8(&backup, 64 * 1024)?;
    if let Some(value) = color {
        if original.is_none() {
            let previous = KEYS
                .iter()
                .filter_map(|key| theme.get(*key).map(|v| ((*key).to_owned(), v.clone())))
                .collect();
            atomic_write_file(&backup, &json_bytes(&previous)?)?;
        }
        let argb = (0xff00_0000 | value) as i32;
        for key in KEYS {
            let value = if key.starts_with("user_color") {
                Value::from(argb)
            } else if key.starts_with("color_variant") {
                Value::from(1)
            } else {
                Value::Bool(false)
            };
            theme.insert(key.to_owned(), value);
        }
    } else if let Some(raw) = original {
        let mut previous: Map<String, Value> =
            serde_json::from_str(&raw).map_err(|_| invalid_theme())?;
        for key in KEYS {
            if let Some(value) = previous.remove(key) {
                theme.insert(key.to_owned(), value);
            } else {
                theme.remove(key);
            }
        }
    }
    let bytes = json_bytes(&prefs)?;
    if raw.as_deref().map(str::as_bytes) != Some(&bytes) {
        atomic_write_file(&file, &bytes)?;
    }
    if color.is_none() {
        fs::remove_file(backup).map_err(|_| {
            AppError::new(ErrorCode::IoError).with_param("operation", "reset_theme")
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_replaces_only_its_block_and_preserves_existing_style() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        firefox(root, None).unwrap();
        assert!(!root.join("chrome").exists());
        fs::create_dir(root.join("chrome")).unwrap();
        let file = root.join("chrome/userChrome.css");
        let custom = "/* my theme */\r\n";
        fs::write(&file, custom).unwrap();
        firefox(root, Some("#deadbe")).unwrap();
        firefox(root, Some("#103040")).unwrap();
        let css = fs::read_to_string(&file).unwrap();
        assert_eq!(css.matches(CSS_BEGIN).count(), 1);
        assert!(css.contains("#103040"));
        assert_eq!(foreground(0x103040), "#fff");
        assert_eq!(foreground(0xeeeeee), "#000");
        firefox(root, None).unwrap();
        assert_eq!(fs::read_to_string(file).unwrap(), custom);
        assert!(firefox(root, Some("#123;{}")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_redirected_theme_directories() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        for subdir in ["Default", "chrome"] {
            symlink(victim.path(), dir.path().join(subdir)).unwrap();
        }
        assert!(firefox(dir.path(), Some("#004455")).is_err());
        assert!(chromium(dir.path(), Some("#004455")).is_err());
        assert_eq!(fs::read_dir(victim.path()).unwrap().count(), 0);
    }

    #[test]
    fn chromium_theme_reset_preserves_native_preferences_and_other_profiles() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let root = first.path();
        chromium(root, None).unwrap();
        assert!(!root.join("Default").exists());
        let file = root.join("Default/Preferences");
        fs::create_dir(root.join("Default")).unwrap();
        fs::write(
            &file,
            br#"{"browser":{"theme":{"user_color":-17,"other":4}}}"#,
        )
        .unwrap();
        chromium(root, Some("#ABCDEF")).unwrap();
        chromium(root, Some("#112233")).unwrap();
        chromium(second.path(), Some("#456789")).unwrap();
        let mut data: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            data["browser"]["theme"]["user_color2"],
            0xff112233u32 as i32
        );
        data["new"] = Value::Bool(true);
        fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
        chromium(root, None).unwrap();
        let reset: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            reset,
            serde_json::json!({"browser":{"theme":{"user_color":-17,"other":4}},"new":true})
        );
        assert!(!root.join(BACKUP).exists());
        assert!(second.path().join(BACKUP).exists());
        fs::write(&file, "malformed").unwrap();
        assert!(chromium(root, Some("#CCCCCC")).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "malformed");
    }
}
