//! Default browser launch window sizing and symlink-safe Firefox `xulstore.json`
//! persistence management.
//!
//! Instead of injecting `window.outerWidth`/`outerHeight`/`innerWidth`/`innerHeight`/`screenX`/`screenY`
//! into `CAMOU_CONFIG` (which triggers Camoufox's 5-second `CamoufoxWindow.sys.mjs` drag/resize lock),
//! Onigiri seeds or updates Firefox's native `xulstore.json` (`#main-window` under
//! `chrome://browser/content/browser.xhtml`) in logical DIP pixels.

use std::path::Path;

use cfm_domain::models::{
    BrowserWindowPolicy, BrowserWindowSizeMode, BROWSER_WINDOW_MAX_HEIGHT,
    BROWSER_WINDOW_MAX_WIDTH, BROWSER_WINDOW_MIN_HEIGHT, BROWSER_WINDOW_MIN_WIDTH,
    DEFAULT_BROWSER_WINDOW_HEIGHT, DEFAULT_BROWSER_WINDOW_WIDTH, QUARTER_SCREEN_MIN_HEIGHT,
    QUARTER_SCREEN_MIN_WIDTH,
};
use cfm_domain::{AppResult, ErrorCode};
use cfm_fingerprint::WINDOW_SIZE_OVERRIDE_KEYS;
use serde_json::{Map, Value};

use crate::platform::ScreenWorkArea;
use crate::user_js::{
    atomic_write_file, ensure_non_symlink_dir, read_bounded_utf8, reject_symlink_or_non_file,
};

pub const XULSTORE_FILENAME: &str = "xulstore.json";
pub const BROWSER_XHTML_URI: &str = "chrome://browser/content/browser.xhtml";
pub const MAIN_WINDOW_ID: &str = "main-window";

const MAX_XULSTORE_BYTES: u64 = 4 * 1024 * 1024;
const MIN_SAVED_DIMENSION: u32 = 100;

/// Resolved outer browser window dimensions in logical (DPI-scaled) pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSize {
    pub width: u32,
    pub height: u32,
}

/// Computes the target browser window dimensions for a profile launch, or returns `None`
/// when the user explicitly supplied any `window.{outer,inner}{Width,Height}` override in
/// `custom_overrides` (leaving sizing to `CamoufoxWindow.sys.mjs`).
///
/// Guarantees:
/// - `QuarterScreen`: computes 1/2 width × 1/2 height of the host primary monitor's logical
///   working area (falling back to `960 × 540` when headless/unknown), enforces a sensible
///   usable minimum floor (`640 × 400`, capped to the host working area when smaller), and
///   clamps so the window never exceeds the profile's spoofed `screen.availWidth × availHeight`.
/// - `HardwarePreset`: reads `window.outerWidth × window.outerHeight` from the profile's pinned
///   hardware preset (falling back to spoofed `screen.avail*`, then `960 × 540`), clamped to both
///   the host working area (if known) and spoofed `screen.avail*`.
/// - `Custom`: clamps configured dimensions to `[480..=7680] × [360..=4320]`, then clamps to
///   both the host working area (if known) and spoofed `screen.avail*`.
pub fn resolve_launch_window_size(
    policy: BrowserWindowPolicy,
    host_work_area: Option<ScreenWorkArea>,
    preset_hardware_props: &Map<String, Value>,
    assembled_camou_config: &Value,
) -> Option<WindowSize> {
    let cfg_obj = assembled_camou_config.as_object();
    if let Some(obj) = cfg_obj {
        if WINDOW_SIZE_OVERRIDE_KEYS
            .iter()
            .any(|k| obj.contains_key(*k))
        {
            return None;
        }
    }

    let valid_host = host_work_area.filter(|wa| wa.width > 0 && wa.height > 0);
    let (spoofed_avail_w, spoofed_avail_h) = extract_spoofed_avail_size(cfg_obj);

    let (mut width, mut height) = match policy.mode {
        BrowserWindowSizeMode::QuarterScreen => {
            if let Some(wa) = valid_host {
                let raw_w = ((wa.width as f64) / 2.0).round() as u32;
                let raw_h = ((wa.height as f64) / 2.0).round() as u32;
                let min_w = QUARTER_SCREEN_MIN_WIDTH.min(wa.width);
                let min_h = QUARTER_SCREEN_MIN_HEIGHT.min(wa.height);
                (raw_w.max(min_w).max(1), raw_h.max(min_h).max(1))
            } else {
                (DEFAULT_BROWSER_WINDOW_WIDTH, DEFAULT_BROWSER_WINDOW_HEIGHT)
            }
        }
        BrowserWindowSizeMode::HardwarePreset => {
            let preset_w = read_positive_u32(preset_hardware_props.get("window.outerWidth"))
                .or(spoofed_avail_w)
                .unwrap_or(DEFAULT_BROWSER_WINDOW_WIDTH);
            let preset_h = read_positive_u32(preset_hardware_props.get("window.outerHeight"))
                .or(spoofed_avail_h)
                .unwrap_or(DEFAULT_BROWSER_WINDOW_HEIGHT);
            let mut w = preset_w;
            let mut h = preset_h;
            if let Some(wa) = valid_host {
                w = w.min(wa.width).max(1);
                h = h.min(wa.height).max(1);
            }
            (w, h)
        }
        BrowserWindowSizeMode::Custom => {
            let mut w = policy
                .custom_width
                .clamp(BROWSER_WINDOW_MIN_WIDTH, BROWSER_WINDOW_MAX_WIDTH);
            let mut h = policy
                .custom_height
                .clamp(BROWSER_WINDOW_MIN_HEIGHT, BROWSER_WINDOW_MAX_HEIGHT);
            if let Some(wa) = valid_host {
                w = w.min(wa.width).max(1);
                h = h.min(wa.height).max(1);
            }
            (w, h)
        }
    };

    if let Some(avail_w) = spoofed_avail_w {
        width = width.min(avail_w).max(1);
    }
    if let Some(avail_h) = spoofed_avail_h {
        height = height.min(avail_h).max(1);
    }

    Some(WindowSize { width, height })
}

/// Seeds or updates `<browser_data_dir>/xulstore.json` atomically with strict symlink defense.
///
/// - When `remember_geometry == true` and `xulstore.json` already contains valid saved
///   `#main-window` `width` and `height` attributes (`>= 100`), leaves `xulstore.json` untouched
///   and returns `Ok(false)` so the profile reopens at the user's last size, position, and
///   sizemode.
/// - When `remember_geometry == false`, overwrites `#main-window` `width`, `height`, and
///   `sizemode = "normal"` and clears `screenX`/`screenY` on every launch so neither the prior
///   size nor position persists.
/// - Always preserves unrelated document URIs and sibling element entries (e.g. `sidebar-title`)
///   inside `chrome://browser/content/browser.xhtml`.
/// - Recovers gracefully if `xulstore.json` is empty, corrupted JSON, invalid UTF-8, or oversized
///   (`> 4 MiB`): logs a warning and re-seeds cleanly instead of blocking launch, while keeping
///   symlink / non-file (`outside_data_root`) errors strictly fatal.
pub fn sync_xulstore_window_geometry(
    browser_data_dir: &Path,
    size: WindowSize,
    remember_geometry: bool,
) -> AppResult<bool> {
    ensure_non_symlink_dir(browser_data_dir)?;

    let xulstore_path = browser_data_dir.join(XULSTORE_FILENAME);
    reject_symlink_or_non_file(&xulstore_path)?;

    let existing_raw = match read_bounded_utf8(&xulstore_path, MAX_XULSTORE_BYTES) {
        Ok(raw) => raw,
        Err(err)
            if err.code == ErrorCode::ValidationFailed
                && matches!(
                    err.params.get("reason").map(String::as_str),
                    Some("invalid_utf8" | "file_too_large")
                ) =>
        {
            tracing::warn!(
                path = %xulstore_path.display(),
                reason = err.params.get("reason").map(String::as_str).unwrap_or("unknown"),
                "ignoring unreadable xulstore.json and re-seeding default window geometry"
            );
            None
        }
        Err(err) => return Err(err),
    };
    let mut root: Map<String, Value> = match existing_raw.as_deref().map(str::trim) {
        None | Some("") => Map::new(),
        Some(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(map)) => map,
            _ => {
                tracing::warn!(
                    path = %xulstore_path.display(),
                    "ignoring malformed xulstore.json and re-seeding default window geometry"
                );
                Map::new()
            }
        },
    };

    if remember_geometry {
        let already_saved = root
            .get(BROWSER_XHTML_URI)
            .and_then(Value::as_object)
            .and_then(|doc| doc.get(MAIN_WINDOW_ID))
            .and_then(Value::as_object)
            .is_some_and(has_saved_window_geometry);
        if already_saved {
            return Ok(false);
        }
    }

    let doc_entry = root
        .entry(BROWSER_XHTML_URI.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !doc_entry.is_object() {
        *doc_entry = Value::Object(Map::new());
    }
    let doc_map = doc_entry
        .as_object_mut()
        .expect("doc_entry normalized to JSON object");

    let win_entry = doc_map
        .entry(MAIN_WINDOW_ID.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !win_entry.is_object() {
        *win_entry = Value::Object(Map::new());
    }
    let win_map = win_entry
        .as_object_mut()
        .expect("win_entry normalized to JSON object");

    win_map.insert("width".to_string(), Value::String(size.width.to_string()));
    win_map.insert("height".to_string(), Value::String(size.height.to_string()));
    win_map.insert("sizemode".to_string(), Value::String("normal".to_string()));
    if !remember_geometry {
        win_map.remove("screenX");
        win_map.remove("screenY");
    }

    let serialized = serde_json::to_string(&Value::Object(root)).unwrap_or_else(|_| "{}".into());
    if existing_raw.as_deref() == Some(serialized.as_str()) {
        return Ok(false);
    }

    atomic_write_file(&xulstore_path, serialized.as_bytes())?;
    Ok(true)
}

fn has_saved_window_geometry(main_window: &Map<String, Value>) -> bool {
    let w = read_xul_dimension(main_window.get("width"));
    let h = read_xul_dimension(main_window.get("height"));
    matches!((w, h), (Some(wv), Some(hv)) if wv >= MIN_SAVED_DIMENSION && hv >= MIN_SAVED_DIMENSION)
}

fn read_xul_dimension(val: Option<&Value>) -> Option<u32> {
    match val? {
        Value::String(s) => s.trim().parse::<u32>().ok(),
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        _ => None,
    }
}

fn extract_spoofed_avail_size(cfg_obj: Option<&Map<String, Value>>) -> (Option<u32>, Option<u32>) {
    let Some(obj) = cfg_obj else {
        return (None, None);
    };
    let w = read_positive_u32(obj.get("screen.availWidth"))
        .or_else(|| read_positive_u32(obj.get("screen.width")));
    let h = read_positive_u32(obj.get("screen.availHeight"))
        .or_else(|| read_positive_u32(obj.get("screen.height")));
    (w, h)
}

fn read_positive_u32(val: Option<&Value>) -> Option<u32> {
    let n = val?.as_u64()?;
    let v = u32::try_from(n).ok()?;
    (v > 0).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn sample_hw_props(outer_w: u32, outer_h: u32) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("window.outerWidth".into(), json!(outer_w));
        m.insert("window.outerHeight".into(), json!(outer_h));
        m
    }

    #[test]
    fn quarter_screen_scales_dynamically_with_floor_fallback_and_spoofed_clamp() {
        let policy = BrowserWindowPolicy::default();
        let hw = sample_hw_props(1920, 1032);
        let cfg = json!({
            "screen.width": 1920,
            "screen.height": 1080,
            "screen.availWidth": 1920,
            "screen.availHeight": 1032
        });

        // 1920x1080 logical (e.g. 4K @ 200% with auto-hide taskbar) -> 960x540
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 1920,
                    height: 1080
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 960,
                height: 540
            })
        );

        // 1920x1032 logical (1080p @ 100% with 48px taskbar) -> 960x516
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 1920,
                    height: 1032
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 960,
                height: 516
            })
        );

        // 1707x912 logical (1440p @ 150% with taskbar) -> 854x456 (above 640x400 floor)
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 1707,
                    height: 912
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 854,
                height: 456
            })
        );

        // Small monitor 1024x600 -> raw 512x300 raised to 640x400 minimum floor
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 1024,
                    height: 600
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 640,
                height: 400
            })
        );

        // Ultra-tiny monitor 500x350 -> floor capped to host work area itself
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 500,
                    height: 350
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 500,
                height: 350
            })
        );

        // Headless fallback (None / zero area) -> 960x540
        assert_eq!(
            resolve_launch_window_size(policy, None, &hw, &cfg),
            Some(WindowSize {
                width: 960,
                height: 540
            })
        );
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 0,
                    height: 0
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 960,
                height: 540
            })
        );

        // Clamp strictly to profile's spoofed screen.availWidth x screen.availHeight
        let small_spoof = json!({
            "screen.availWidth": 800,
            "screen.availHeight": 480
        });
        assert_eq!(
            resolve_launch_window_size(
                policy,
                Some(ScreenWorkArea {
                    width: 2560,
                    height: 1440
                }),
                &hw,
                &small_spoof
            ),
            Some(WindowSize {
                width: 800,
                height: 480
            })
        );
    }

    #[test]
    fn hardware_preset_custom_and_explicit_window_overrides_behave_correctly() {
        let hw = sample_hw_props(1600, 980);
        let cfg = json!({
            "screen.availWidth": 2048,
            "screen.availHeight": 1104
        });

        // HardwarePreset fits inside 1920x1080 host -> exact 1600x980
        let preset_policy = BrowserWindowPolicy {
            mode: BrowserWindowSizeMode::HardwarePreset,
            ..BrowserWindowPolicy::default()
        };
        assert_eq!(
            resolve_launch_window_size(
                preset_policy,
                Some(ScreenWorkArea {
                    width: 1920,
                    height: 1080
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 1600,
                height: 980
            })
        );

        // HardwarePreset on smaller 1366x728 host -> clamped to 1366x728
        assert_eq!(
            resolve_launch_window_size(
                preset_policy,
                Some(ScreenWorkArea {
                    width: 1366,
                    height: 728
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 1366,
                height: 728
            })
        );

        // Custom mode clamps out-of-range low values to min floor, and high values to host & spoofed avail
        let low_custom = BrowserWindowPolicy {
            mode: BrowserWindowSizeMode::Custom,
            custom_width: 100,
            custom_height: 50,
            remember_geometry: false,
        };
        assert_eq!(
            resolve_launch_window_size(low_custom, None, &hw, &cfg),
            Some(WindowSize {
                width: BROWSER_WINDOW_MIN_WIDTH,
                height: BROWSER_WINDOW_MIN_HEIGHT
            })
        );

        let high_custom = BrowserWindowPolicy {
            mode: BrowserWindowSizeMode::Custom,
            custom_width: 3000,
            custom_height: 2000,
            remember_geometry: false,
        };
        assert_eq!(
            resolve_launch_window_size(
                high_custom,
                Some(ScreenWorkArea {
                    width: 2560,
                    height: 1400
                }),
                &hw,
                &cfg
            ),
            Some(WindowSize {
                width: 2048,
                height: 1104
            })
        );

        // Explicit custom_overrides containing any window size key yields None (Camoufox handles it)
        let with_size_override = json!({
            "screen.availWidth": 1920,
            "screen.availHeight": 1032,
            "window.outerWidth": 1200
        });
        assert_eq!(
            resolve_launch_window_size(
                BrowserWindowPolicy::default(),
                Some(ScreenWorkArea {
                    width: 1920,
                    height: 1080
                }),
                &hw,
                &with_size_override
            ),
            None
        );

        // Position-only override (`window.screenX`) still resolves default window size
        let with_pos_override = json!({
            "screen.availWidth": 1920,
            "screen.availHeight": 1032,
            "window.screenX": 40
        });
        assert_eq!(
            resolve_launch_window_size(
                BrowserWindowPolicy::default(),
                Some(ScreenWorkArea {
                    width: 1920,
                    height: 1080
                }),
                &hw,
                &with_pos_override
            ),
            Some(WindowSize {
                width: 960,
                height: 540
            })
        );
    }

    #[test]
    fn xulstore_sync_seeds_once_when_remember_on_and_overwrites_when_remember_off() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bd = dir.path().join("browser_data");
        let xs = bd.join(XULSTORE_FILENAME);

        // First launch (no xulstore.json yet) with remember = true -> seeds 960x540 normal
        let wrote = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 960,
                height: 540,
            },
            true,
        )
        .expect("seed xulstore");
        assert!(wrote);
        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read xs")).expect("json");
        assert_eq!(parsed[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["width"], "960");
        assert_eq!(parsed[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["height"], "540");
        assert_eq!(
            parsed[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["sizemode"],
            "normal"
        );

        // Simulate Firefox saving user-dragged window geometry + sibling sidebar-title + another URI
        let user_saved = json!({
            BROWSER_XHTML_URI: {
                MAIN_WINDOW_ID: {
                    "screenX": "120",
                    "screenY": "84",
                    "width": "1280",
                    "height": "760",
                    "sizemode": "maximized"
                },
                "sidebar-title": { "value": "Bookmarks" }
            },
            "chrome://browser/content/places/places.xhtml": {
                "places": { "width": "700", "height": "500" }
            }
        });
        fs::write(&xs, user_saved.to_string()).expect("write user saved");

        // Second launch with remember = true -> MUST leave user geometry byte-for-byte untouched
        let wrote_again = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 800,
                height: 500,
            },
            true,
        )
        .expect("preserve saved geometry");
        assert!(!wrote_again);
        let preserved: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read xs")).expect("json");
        assert_eq!(preserved, user_saved);

        // Launch with remember = false -> updates width/height/sizemode, drops screenX/screenY,
        // and preserves sibling elements & other document URIs.
        let wrote_forced = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 1024,
                height: 640,
            },
            false,
        )
        .expect("force geometry");
        assert!(wrote_forced);
        let forced: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read xs")).expect("json");
        assert_eq!(forced[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["width"], "1024");
        assert_eq!(forced[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["height"], "640");
        assert_eq!(
            forced[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["sizemode"],
            "normal"
        );
        assert!(forced[BROWSER_XHTML_URI][MAIN_WINDOW_ID]
            .get("screenX")
            .is_none());
        assert!(forced[BROWSER_XHTML_URI][MAIN_WINDOW_ID]
            .get("screenY")
            .is_none());
        assert_eq!(
            forced[BROWSER_XHTML_URI]["sidebar-title"]["value"],
            "Bookmarks"
        );
        assert_eq!(
            forced["chrome://browser/content/places/places.xhtml"]["places"]["width"],
            "700"
        );

        // Re-running with same target and remember = false is a no-op (idempotent)
        assert!(!sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 1024,
                height: 640
            },
            false
        )
        .expect("idempotent"));

        // Corrupt JSON recovers cleanly instead of failing launch
        fs::write(&xs, "{truncated").expect("write corrupt");
        assert!(sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 960,
                height: 540
            },
            true
        )
        .expect("recover corrupt"));
        let recovered: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read xs")).expect("json");
        assert_eq!(recovered[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["width"], "960");
        assert_eq!(
            recovered[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["height"],
            "540"
        );
    }

    #[test]
    fn xulstore_sync_recovers_from_invalid_utf8_and_oversized_file_while_rejecting_non_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bd = dir.path().join("browser_data");
        fs::create_dir_all(&bd).expect("mkdir");
        let xs = bd.join(XULSTORE_FILENAME);

        // 1. Corrupt non-UTF-8 bytes (e.g. truncated after power loss) -> warn & re-seed
        fs::write(&xs, [0x7b_u8, 0xff, 0xfe, 0x80]).expect("write invalid utf8");
        let wrote_utf8 = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 900,
                height: 520,
            },
            true,
        )
        .expect("recover from invalid utf8");
        assert!(wrote_utf8);
        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read reseeded")).expect("json");
        assert_eq!(parsed[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["width"], "900");
        assert_eq!(parsed[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["height"], "520");

        // 2. Oversized (> 4 MiB) xulstore.json -> warn & re-seed
        let oversized = vec![b' '; (MAX_XULSTORE_BYTES as usize) + 1];
        fs::write(&xs, oversized).expect("write oversized");
        let wrote_big = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 1024,
                height: 600,
            },
            true,
        )
        .expect("recover from oversized file");
        assert!(wrote_big);
        let parsed_big: Value =
            serde_json::from_str(&fs::read_to_string(&xs).expect("read reseeded")).expect("json");
        assert_eq!(
            parsed_big[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["width"],
            "1024"
        );
        assert_eq!(
            parsed_big[BROWSER_XHTML_URI][MAIN_WINDOW_ID]["height"],
            "600"
        );

        // 3. Non-file (directory) remains strictly fatal with `outside_data_root`
        fs::remove_file(&xs).expect("remove file");
        fs::create_dir(&xs).expect("create dir named xulstore.json");
        let err = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 960,
                height: 540,
            },
            true,
        )
        .expect_err("directory at xulstore.json must fail fatally");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("outside_data_root")
        );
    }

    #[cfg(unix)]
    #[test]
    fn xulstore_sync_rejects_symlink_target() {
        use cfm_domain::ErrorCode;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("dir");
        let outside = dir.path().join("outside.json");
        fs::write(&outside, "secret").expect("write outside");
        let bd = dir.path().join("browser_data");
        fs::create_dir_all(&bd).expect("mkdir");
        symlink(&outside, bd.join(XULSTORE_FILENAME)).expect("symlink");

        let err = sync_xulstore_window_geometry(
            &bd,
            WindowSize {
                width: 960,
                height: 540,
            },
            true,
        )
        .expect_err("symlink xulstore must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(fs::read_to_string(&outside).expect("intact"), "secret");
    }
}
