//! Idempotent Manager-controlled `user.js` block writer and Linux `FONTCONFIG_FILE`
//! generator (`F028`).

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cfm_domain::kernel_layout::CAMOUFOX_MACOS_APP_BUNDLE_NAMES;
use cfm_domain::models::TargetOs;
use cfm_domain::{AppError, AppResult, ErrorCode};
use serde::Deserialize;
use uuid::Uuid;

pub const MANAGED_BLOCK_BEGIN: &str = "// === ONIGIRI-BEGIN ===";
pub const MANAGED_BLOCK_END: &str = "// === ONIGIRI-END ===";
pub const LEGACY_MANAGED_BLOCK_BEGIN: &str = "// === CAMOUFOX-MANAGER-BEGIN ===";
pub const LEGACY_MANAGED_BLOCK_END: &str = "// === CAMOUFOX-MANAGER-END ===";

const MAX_USER_JS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FONT_META_BYTES: u64 = 2 * 1024 * 1024;

/// Renders the Manager-controlled `user.js` preference block with default options
/// (leaves Firefox extension auto-update preferences untouched).
///
/// - `Some(port)`: routes HTTP, HTTPS, and SOCKS5 through `127.0.0.1:<port>` with remote DNS
///   (`network.proxy.socks_remote_dns = true`), `network.proxy.no_proxies_on = ""`,
///   `network.trr.mode = 5` (disables DoH proxy bypass), and disables telemetry/crash upload.
/// - `None`: sets `network.proxy.type = 0` (clearing prior proxied sessions) + DoH & telemetry off.
/// - **NEVER** sets `media.peerconnection.ice.no_host`, **NEVER** writes proxy passwords, and
///   **NEVER** writes `distribution/policies.json`.
pub fn render_managed_user_js_block(bridge_port: Option<u16>) -> AppResult<String> {
    render_managed_user_js_block_with_options(bridge_port, false)
}

/// Renders the Manager-controlled `user.js` preference block with optional opt-in disabling of
/// Firefox silent background extension auto-updates (`extensions.update.enabled = false`).
pub fn render_managed_user_js_block_with_options(
    bridge_port: Option<u16>,
    disable_extension_auto_updates: bool,
) -> AppResult<String> {
    if bridge_port == Some(0) {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "bridge_port")
            .with_param("reason", "port_zero"));
    }

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "{MANAGED_BLOCK_BEGIN}");

    if let Some(port) = bridge_port {
        let _ = writeln!(out, "user_pref(\"network.proxy.type\", 1);");
        let _ = writeln!(
            out,
            "user_pref(\"network.proxy.share_proxy_settings\", false);"
        );
        let _ = writeln!(out, "user_pref(\"network.proxy.http\", \"127.0.0.1\");");
        let _ = writeln!(out, "user_pref(\"network.proxy.http_port\", {port});");
        let _ = writeln!(out, "user_pref(\"network.proxy.ssl\", \"127.0.0.1\");");
        let _ = writeln!(out, "user_pref(\"network.proxy.ssl_port\", {port});");
        let _ = writeln!(out, "user_pref(\"network.proxy.socks\", \"127.0.0.1\");");
        let _ = writeln!(out, "user_pref(\"network.proxy.socks_port\", {port});");
        let _ = writeln!(out, "user_pref(\"network.proxy.socks_version\", 5);");
        let _ = writeln!(out, "user_pref(\"network.proxy.socks_remote_dns\", true);");
        let _ = writeln!(out, "user_pref(\"network.proxy.no_proxies_on\", \"\");");
        let _ = writeln!(
            out,
            "user_pref(\"network.proxy.allow_hijacking_localhost\", false);"
        );
    } else {
        let _ = writeln!(out, "user_pref(\"network.proxy.type\", 0);");
    }

    // Disable DoH proxy bypass + disable Mozilla telemetry & crash-report uploads
    let _ = writeln!(out, "user_pref(\"network.trr.mode\", 5);");
    let _ = writeln!(out, "user_pref(\"toolkit.telemetry.enabled\", false);");
    let _ = writeln!(out, "user_pref(\"toolkit.telemetry.unified\", false);");
    let _ = writeln!(
        out,
        "user_pref(\"toolkit.telemetry.archive.enabled\", false);"
    );
    let _ = writeln!(
        out,
        "user_pref(\"datareporting.healthreport.uploadEnabled\", false);"
    );
    let _ = writeln!(
        out,
        "user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);"
    );
    let _ = writeln!(out, "user_pref(\"breakpad.reportURL\", \"\");");
    let _ = writeln!(
        out,
        "user_pref(\"browser.crashReports.unsubmittedCheck.autoSubmit2\", false);"
    );
    if disable_extension_auto_updates {
        let _ = writeln!(out, "user_pref(\"extensions.update.enabled\", false);");
    }
    let _ = writeln!(out, "{MANAGED_BLOCK_END}");

    Ok(out)
}

fn find_managed_block_span(
    text: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Option<(usize, usize)> {
    let mut begin_start: Option<usize> = None;
    let mut offset = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let stripped = raw_line.trim_end_matches(['\r', '\n']);
        if stripped == begin_marker {
            begin_start = Some(offset);
        } else if let Some(b_start) = begin_start {
            if stripped == end_marker {
                return Some((b_start, offset + raw_line.len()));
            }
        }
        offset += raw_line.len();
    }

    None
}

fn strip_all_managed_blocks(text: &str, begin_marker: &str, end_marker: &str) -> String {
    let mut current = text.to_string();
    while let Some((b_start, e_after)) = find_managed_block_span(&current, begin_marker, end_marker)
    {
        current.replace_range(b_start..e_after, "");
    }
    current
}

/// Idempotently merges `managed_block` into `existing` `user.js` content, preserving all user
/// preferences outside `MANAGED_BLOCK_BEGIN`..`MANAGED_BLOCK_END` byte-for-byte.
///
/// Automatically migrates legacy `// === CAMOUFOX-MANAGER-BEGIN/END ===` blocks in place (and
/// strips any duplicate legacy block if both markers coexist) so upgraded profiles never keep
/// stale proxy settings.
///
/// If markers are missing or malformed (e.g. unclosed BEGIN or END before BEGIN), preserves
/// `existing` verbatim and appends `managed_block` at the end so user prefs are never lost.
pub fn merge_managed_user_js(existing: &str, managed_block: &str) -> String {
    let normalized_block = if managed_block.ends_with('\n') {
        managed_block.to_string()
    } else {
        format!("{managed_block}\n")
    };

    if let Some((b_start, e_after)) =
        find_managed_block_span(existing, MANAGED_BLOCK_BEGIN, MANAGED_BLOCK_END)
    {
        let prefix = strip_all_managed_blocks(
            &existing[..b_start],
            LEGACY_MANAGED_BLOCK_BEGIN,
            LEGACY_MANAGED_BLOCK_END,
        );
        let suffix_no_legacy = strip_all_managed_blocks(
            &existing[e_after..],
            LEGACY_MANAGED_BLOCK_BEGIN,
            LEGACY_MANAGED_BLOCK_END,
        );
        let suffix =
            strip_all_managed_blocks(&suffix_no_legacy, MANAGED_BLOCK_BEGIN, MANAGED_BLOCK_END);
        let mut out = String::with_capacity(prefix.len() + normalized_block.len() + suffix.len());
        out.push_str(&prefix);
        out.push_str(&normalized_block);
        out.push_str(&suffix);
        return out;
    }

    if let Some((b_start, e_after)) = find_managed_block_span(
        existing,
        LEGACY_MANAGED_BLOCK_BEGIN,
        LEGACY_MANAGED_BLOCK_END,
    ) {
        let prefix = &existing[..b_start];
        let suffix = strip_all_managed_blocks(
            &existing[e_after..],
            LEGACY_MANAGED_BLOCK_BEGIN,
            LEGACY_MANAGED_BLOCK_END,
        );
        let mut out = String::with_capacity(prefix.len() + normalized_block.len() + suffix.len());
        out.push_str(prefix);
        out.push_str(&normalized_block);
        out.push_str(&suffix);
        return out;
    }

    if existing.is_empty() {
        return normalized_block;
    }

    let mut out = String::with_capacity(existing.len() + normalized_block.len() + 2);
    out.push_str(existing);
    if !existing.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&normalized_block);
    out
}

/// Atomically writes or updates `<browser_data_dir>/user.js` with symlink defense.
pub fn write_controlled_user_js(
    browser_data_dir: &Path,
    bridge_port: Option<u16>,
) -> AppResult<PathBuf> {
    write_controlled_user_js_with_options(browser_data_dir, bridge_port, false)
}

/// Atomically writes or updates `<browser_data_dir>/user.js` with optional opt-in disabling of
/// Firefox silent background extension auto-updates (`extensions.update.enabled = false`).
pub fn write_controlled_user_js_with_options(
    browser_data_dir: &Path,
    bridge_port: Option<u16>,
    disable_extension_auto_updates: bool,
) -> AppResult<PathBuf> {
    write_launch_user_js(
        browser_data_dir,
        bridge_port,
        disable_extension_auto_updates,
        false,
    )
}

pub(crate) fn write_launch_user_js(
    browser_data_dir: &Path,
    bridge_port: Option<u16>,
    disable_extension_auto_updates: bool,
    theme_enabled: bool,
) -> AppResult<PathBuf> {
    ensure_non_symlink_dir(browser_data_dir)?;

    let user_js_path = browser_data_dir.join("user.js");
    reject_symlink_or_non_file(&user_js_path)?;

    let existing = read_bounded_utf8(&user_js_path, MAX_USER_JS_BYTES)?.unwrap_or_default();
    let mut block =
        render_managed_user_js_block_with_options(bridge_port, disable_extension_auto_updates)?;
    if theme_enabled {
        if let Some(end) = block.rfind(MANAGED_BLOCK_END) {
            block.insert_str(
                end,
                "user_pref(\"toolkit.legacyUserProfileCustomizations.stylesheets\", true);\n",
            );
        }
    }
    let merged = merge_managed_user_js(&existing, &block);

    atomic_write_file(&user_js_path, merged.as_bytes())?;
    Ok(user_js_path)
}

/// Escapes special XML characters (`&`, `<`, `>`, `"`, `'`) for safe Fontconfig `<dir>` entries.
pub fn xml_escape_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct FontGroupsManifest {
    #[serde(rename = "readBy", default)]
    read_by: std::collections::BTreeMap<String, Vec<String>>,
}

/// Generates a Linux runtime Fontconfig XML file referencing absolute paths ONLY to the
/// spoofed OS's font group directories (from `<kernel_resources>/fonts/groups.json` or
/// `<kernel_resources>/fonts/<os>/`).
///
/// **Anti-leak invariant**: NEVER adds the parent `fonts/` directory directly (which would
/// expose all OS font bundles via recursive scanning). Returns `Ok(None)` cleanly on minimal
/// mock kernels that ship neither font bundles nor Fontconfig templates.
pub fn write_linux_fontconfig(
    kernel_resources_dir: &Path,
    target_os: TargetOs,
    output_path: &Path,
) -> AppResult<Option<PathBuf>> {
    let resources_dir = resolve_resources_dir(kernel_resources_dir);
    let (os_dir, os_key) = match target_os {
        TargetOs::Windows => ("windows", "win"),
        TargetOs::Macos => ("macos", "mac"),
        TargetOs::Linux => ("linux", "lin"),
    };

    let fonts_dir = resources_dir.join("fonts");
    let scan_dirs = collect_os_font_scan_dirs(&fonts_dir, os_dir, os_key)?;

    let template = load_fontconfig_template(&resources_dir, os_dir)?;
    if scan_dirs.is_empty() && template.is_none() {
        return Ok(None);
    }

    let rendered_dirs = scan_dirs
        .iter()
        .map(|p| format!("<dir>{}</dir>", xml_escape_text(&p.to_string_lossy())))
        .collect::<Vec<_>>()
        .join("\n\t");

    let xml = if let Some(tpl) = template {
        if tpl.contains("<dir prefix=\"cwd\">fonts</dir>") {
            tpl.replace("<dir prefix=\"cwd\">fonts</dir>", &rendered_dirs)
        } else if !rendered_dirs.is_empty() {
            if let Some(pos) = tpl.rfind("</fontconfig>") {
                let mut patched = String::with_capacity(tpl.len() + rendered_dirs.len() + 4);
                patched.push_str(&tpl[..pos]);
                patched.push('\t');
                patched.push_str(&rendered_dirs);
                patched.push('\n');
                patched.push_str(&tpl[pos..]);
                patched
            } else {
                synthesize_fontconfig_xml(&rendered_dirs)
            }
        } else {
            tpl
        }
    } else {
        synthesize_fontconfig_xml(&rendered_dirs)
    };

    if let Some(parent) = output_path.parent() {
        ensure_non_symlink_dir(parent)?;
    }
    reject_symlink_or_non_file(output_path)?;
    atomic_write_file(output_path, xml.as_bytes())?;
    Ok(Some(output_path.to_path_buf()))
}

fn resolve_resources_dir(path: &Path) -> PathBuf {
    let Ok(canon_root) = fs::canonicalize(path) else {
        return path.to_path_buf();
    };
    // Renamed `Camoucat.app` first, legacy `Camoufox.app` as fallback.
    'bundles: for bundle in CAMOUFOX_MACOS_APP_BUNDLE_NAMES {
        let mut cur = path.to_path_buf();
        for comp in [bundle, "Contents", "Resources"] {
            cur.push(comp);
            let Ok(meta) = fs::symlink_metadata(&cur) else {
                continue 'bundles;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue 'bundles;
            }
        }
        if let Ok(canon) = fs::canonicalize(&cur) {
            if canon.starts_with(&canon_root) {
                return cur;
            }
        }
    }
    path.to_path_buf()
}

fn is_safe_single_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains(':')
        && !seg.contains('\0')
}

fn collect_os_font_scan_dirs(
    fonts_dir: &Path,
    os_dir: &str,
    os_key: &str,
) -> AppResult<Vec<PathBuf>> {
    let fonts_meta = match fs::symlink_metadata(fonts_dir) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => m,
        _ => return Ok(Vec::new()),
    };
    let _ = fonts_meta;
    let Ok(canonical_fonts) = fs::canonicalize(fonts_dir) else {
        return Ok(Vec::new());
    };

    let mut dirs = Vec::new();

    // Primary: v159+ deduplicated groups.json
    let groups_path = fonts_dir.join("groups.json");
    if let Ok(Some(raw)) = read_bounded_utf8(&groups_path, MAX_FONT_META_BYTES) {
        if let Ok(manifest) = serde_json::from_str::<FontGroupsManifest>(&raw) {
            if let Some(group_names) = manifest.read_by.get(os_key) {
                for group in group_names {
                    let trimmed = group.trim();
                    if !is_safe_single_segment(trimmed) {
                        tracing::warn!(
                            group = %trimmed,
                            "ignoring unsafe font group name in groups.json"
                        );
                        continue;
                    }
                    let candidate = fonts_dir.join(trimmed);
                    if let Ok(meta) = fs::symlink_metadata(&candidate) {
                        if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                            if let Ok(canon) = fs::canonicalize(&candidate) {
                                if canon.starts_with(&canonical_fonts) && canon != canonical_fonts {
                                    dirs.push(canon);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback: older bundle layout fonts/<os_dir>/ (NEVER parent fonts/)
    if dirs.is_empty() {
        let os_subdir = fonts_dir.join(os_dir);
        if let Ok(meta) = fs::symlink_metadata(&os_subdir) {
            if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                if let Ok(canon) = fs::canonicalize(&os_subdir) {
                    if canon.starts_with(&canonical_fonts) && canon != canonical_fonts {
                        dirs.push(canon);
                    }
                }
            }
        }
    }

    Ok(dirs)
}

fn load_fontconfig_template(resources_dir: &Path, os_dir: &str) -> AppResult<Option<String>> {
    let Ok(canonical_res) = fs::canonicalize(resources_dir) else {
        return Ok(None);
    };

    for parent_name in ["fontconfig", "fontconfigs"] {
        let parent_dir = resources_dir.join(parent_name);
        let Ok(parent_meta) = fs::symlink_metadata(&parent_dir) else {
            continue;
        };
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            tracing::warn!(
                dir = parent_name,
                "rejecting symlinked or non-directory fontconfig template root"
            );
            continue;
        }

        let os_subdir = parent_dir.join(os_dir);
        let Ok(os_meta) = fs::symlink_metadata(&os_subdir) else {
            continue;
        };
        if os_meta.file_type().is_symlink() || !os_meta.file_type().is_dir() {
            tracing::warn!(
                dir = os_dir,
                "rejecting symlinked or non-directory fontconfig OS directory"
            );
            continue;
        }

        let candidate = os_subdir.join("fonts.conf");
        let Ok(file_meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
            tracing::warn!("rejecting symlinked or non-regular fontconfig template file");
            continue;
        }

        let Ok(canon_candidate) = fs::canonicalize(&candidate) else {
            continue;
        };
        if !canon_candidate.starts_with(&canonical_res) {
            tracing::warn!("rejecting fontconfig template escaping kernel resources directory");
            continue;
        }

        if let Some(content) = read_bounded_utf8(&candidate, MAX_FONT_META_BYTES)? {
            return Ok(Some(content));
        }
    }
    Ok(None)
}

fn synthesize_fontconfig_xml(rendered_dirs: &str) -> String {
    let mut xml = String::with_capacity(rendered_dirs.len() + 256);
    xml.push_str("<?xml version=\"1.0\"?>\n");
    xml.push_str("<!DOCTYPE fontconfig SYSTEM \"fonts.dtd\">\n");
    xml.push_str("<fontconfig>\n");
    if !rendered_dirs.is_empty() {
        xml.push('\t');
        xml.push_str(rendered_dirs);
        xml.push('\n');
    }
    xml.push_str("\t<cachedir prefix=\"xdg\">fontconfig</cachedir>\n");
    xml.push_str("</fontconfig>\n");
    xml
}

pub(crate) fn ensure_non_symlink_dir(dir: &Path) -> AppResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|_| {
                AppError::new(ErrorCode::IoError)
                    .with_param("operation", "create_dir_all")
                    .with_param("path", dir.to_string_lossy().into_owned())
            })
        }
        Err(_) => Err(AppError::new(ErrorCode::IoError)
            .with_param("operation", "symlink_metadata")
            .with_param("path", dir.to_string_lossy().into_owned())),
    }
}

pub(crate) fn reject_symlink_or_non_file(path: &Path) -> AppResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "path")
                    .with_param("reason", "outside_data_root"));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(AppError::new(ErrorCode::IoError)
            .with_param("operation", "symlink_metadata")
            .with_param("path", path.to_string_lossy().into_owned())),
    }
}

pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: u64) -> AppResult<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(AppError::new(ErrorCode::IoError)
                .with_param("operation", "read_file")
                .with_param("path", path.to_string_lossy().into_owned()));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "path")
            .with_param("reason", "outside_data_root"));
    }
    if meta.len() > max_bytes {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "file_size")
            .with_param("reason", "file_too_large"));
    }

    let file = fs::File::open(path).map_err(|_| {
        AppError::new(ErrorCode::IoError)
            .with_param("operation", "open_file")
            .with_param("path", path.to_string_lossy().into_owned())
    })?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            AppError::new(ErrorCode::IoError)
                .with_param("operation", "read_file")
                .with_param("path", path.to_string_lossy().into_owned())
        })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "file_size")
            .with_param("reason", "file_too_large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "file_encoding")
            .with_param("reason", "invalid_utf8")
    })?;
    Ok(Some(text))
}

pub(crate) fn atomic_write_file(target: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = target.parent().ok_or_else(|| {
        AppError::new(ErrorCode::IoError)
            .with_param("operation", "atomic_write")
            .with_param("path", target.to_string_lossy().into_owned())
    })?;
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4().simple()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::new(ErrorCode::IoError)
            .with_param("operation", "atomic_write")
            .with_param("path", target.to_string_lossy().into_owned()));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controlled_user_js_preserves_user_prefs_and_transitions_proxied_direct_idempotently() {
        let dir = tempfile::tempdir().expect("tempdir");
        let user_js = dir.path().join("user.js");
        let initial =
            "// Custom header\nuser_pref(\"browser.startup.homepage\", \"https://example.com\");\n";
        fs::write(&user_js, initial).expect("seed user.js");

        // Proxied write
        write_controlled_user_js(dir.path(), Some(41234)).expect("proxied write");
        let after_proxied = fs::read_to_string(&user_js).expect("read proxied");
        assert!(after_proxied.contains("browser.startup.homepage"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.type\", 1);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.share_proxy_settings\", false);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.http_port\", 41234);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.ssl_port\", 41234);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.socks_port\", 41234);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.socks_version\", 5);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.socks_remote_dns\", true);"));
        assert!(after_proxied.contains("user_pref(\"network.proxy.no_proxies_on\", \"\");"));
        assert!(after_proxied.contains("user_pref(\"network.trr.mode\", 5);"));
        assert!(after_proxied.contains("user_pref(\"toolkit.telemetry.enabled\", false);"));
        // Hard negative invariants
        assert!(!after_proxied.contains("media.peerconnection.ice.no_host"));
        assert!(!dir
            .path()
            .join("distribution")
            .join("policies.json")
            .exists());

        // Append trailing user pref after managed block and test idempotent update + direct transition
        let with_footer = format!("{after_proxied}user_pref(\"ui.prefersReducedMotion\", 1);\n");
        fs::write(&user_js, &with_footer).expect("write footer");

        write_controlled_user_js(dir.path(), None).expect("direct write");
        let after_direct = fs::read_to_string(&user_js).expect("read direct");
        assert!(after_direct.starts_with(initial));
        assert!(after_direct.ends_with("user_pref(\"ui.prefersReducedMotion\", 1);\n"));
        assert!(after_direct.contains("user_pref(\"network.proxy.type\", 0);"));
        assert!(!after_direct.contains("network.proxy.http_port"));

        // Re-running direct write is 100% byte-for-byte idempotent
        write_controlled_user_js(dir.path(), None).expect("second direct write");
        let second_direct = fs::read_to_string(&user_js).expect("read second direct");
        assert_eq!(second_direct, after_direct);

        // Port 0 rejected
        let err = write_controlled_user_js(dir.path(), Some(0)).expect_err("port 0 must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn legacy_camoufox_manager_block_is_migrated_in_place_and_deduped() {
        let head = "user_pref(\"custom.head\", true);\n";
        let tail = "user_pref(\"custom.tail\", 42);\n";
        let legacy = format!(
            "{head}{LEGACY_MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 9999);\n{LEGACY_MANAGED_BLOCK_END}\n{tail}"
        );
        let block = render_managed_user_js_block(None).expect("render direct block");
        let migrated = merge_managed_user_js(&legacy, &block);

        assert!(migrated.starts_with(head));
        assert!(migrated.ends_with(tail));
        assert!(migrated.contains(MANAGED_BLOCK_BEGIN));
        assert!(migrated.contains(MANAGED_BLOCK_END));
        assert!(!migrated.contains(LEGACY_MANAGED_BLOCK_BEGIN));
        assert!(!migrated.contains(LEGACY_MANAGED_BLOCK_END));
        assert!(!migrated.contains("9999"));

        // Coexisting legacy + new blocks (both leading and trailing legacy): keep single updated ONIGIRI block
        let mixed = format!(
            "{head}{LEGACY_MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 8888);\n{LEGACY_MANAGED_BLOCK_END}\n{MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 7777);\n{MANAGED_BLOCK_END}\n{LEGACY_MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 6666);\n{LEGACY_MANAGED_BLOCK_END}\n{tail}"
        );
        let deduped = merge_managed_user_js(&mixed, &block);
        assert!(deduped.starts_with(head));
        assert!(deduped.ends_with(tail));
        assert!(!deduped.contains(LEGACY_MANAGED_BLOCK_BEGIN));
        assert!(!deduped.contains("8888"));
        assert!(!deduped.contains("7777"));
        assert!(!deduped.contains("6666"));
        assert_eq!(deduped.matches(MANAGED_BLOCK_BEGIN).count(), 1);

        // Duplicate ONIGIRI blocks must also collapse to a single block so trailing stale prefs never override
        let dup_onigiri = format!(
            "{head}{MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 1111);\n{MANAGED_BLOCK_END}\nuser_pref(\"custom.mid\", true);\n{MANAGED_BLOCK_BEGIN}\nuser_pref(\"network.proxy.http_port\", 2222);\n{MANAGED_BLOCK_END}\n{tail}"
        );
        let collapsed = merge_managed_user_js(&dup_onigiri, &block);
        assert!(collapsed.starts_with(head));
        assert!(collapsed.contains("user_pref(\"custom.mid\", true);\n"));
        assert!(collapsed.ends_with(tail));
        assert!(!collapsed.contains("1111"));
        assert!(!collapsed.contains("2222"));
        assert_eq!(collapsed.matches(MANAGED_BLOCK_BEGIN).count(), 1);
        assert_eq!(collapsed.matches(MANAGED_BLOCK_END).count(), 1);

        // CRLF legacy blocks without trailing newline at EOF migrate cleanly
        let crlf_legacy = format!(
            "{head}{LEGACY_MANAGED_BLOCK_BEGIN}\r\nuser_pref(\"network.proxy.http_port\", 5555);\r\n{LEGACY_MANAGED_BLOCK_END}\r\n{LEGACY_MANAGED_BLOCK_BEGIN}\r\nuser_pref(\"network.proxy.http_port\", 4444);\r\n{LEGACY_MANAGED_BLOCK_END}"
        );
        let migrated_crlf = merge_managed_user_js(&crlf_legacy, &block);
        assert!(migrated_crlf.starts_with(head));
        assert!(!migrated_crlf.contains(LEGACY_MANAGED_BLOCK_BEGIN));
        assert!(!migrated_crlf.contains("5555"));
        assert!(!migrated_crlf.contains("4444"));
        assert_eq!(migrated_crlf.matches(MANAGED_BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn linux_fontconfig_reads_groups_json_escapes_xml_and_never_adds_parent_fonts_dir() {
        assert_eq!(
            xml_escape_text("kernel & <v159> 'test' \"dir\""),
            "kernel &amp; &lt;v159&gt; &apos;test&apos; &quot;dir&quot;"
        );

        let root = tempfile::tempdir().expect("root");
        // Directory with XML metacharacters valid on the host filesystem
        #[cfg(unix)]
        let (dir_name, expected_escaped_dir) = (
            "kernel & <v159> 'test' \"dir\"",
            "&amp; &lt;v159&gt; &apos;test&apos; &quot;dir&quot;",
        );
        #[cfg(not(unix))]
        let (dir_name, expected_escaped_dir) =
            ("kernel & 'test' dir", "kernel &amp; &apos;test&apos; dir");

        let kernel_res = root.path().join(dir_name);
        let fonts_dir = kernel_res.join("fonts");
        fs::create_dir_all(fonts_dir.join("win-core")).expect("win-core");
        fs::create_dir_all(fonts_dir.join("shared-cjk")).expect("shared-cjk");
        fs::create_dir_all(fonts_dir.join("mac-only")).expect("mac-only");
        fs::write(
            fonts_dir.join("groups.json"),
            r#"{"readBy": {"win": ["win-core", "shared-cjk", "../escape"], "mac": ["mac-only"], "lin": ["shared-cjk"]}}"#,
        )
        .expect("write groups.json");

        let tpl_dir = kernel_res.join("fontconfig").join("windows");
        fs::create_dir_all(&tpl_dir).expect("tpl dir");
        fs::write(
            tpl_dir.join("fonts.conf"),
            "<?xml version=\"1.0\"?>\n<fontconfig>\n\t<dir prefix=\"cwd\">fonts</dir>\n</fontconfig>\n",
        )
        .expect("write template");

        let out_path = root.path().join("profile").join("fontconfig.conf");
        let written = write_linux_fontconfig(&kernel_res, TargetOs::Windows, &out_path)
            .expect("write fontconfig")
            .expect("should produce fontconfig");
        assert_eq!(written, out_path);

        let xml = fs::read_to_string(&out_path).expect("read xml");
        assert!(xml.contains(expected_escaped_dir));
        assert!(xml.contains("win-core</dir>"));
        assert!(xml.contains("shared-cjk</dir>"));
        assert!(!xml.contains("mac-only"));
        assert!(!xml.contains("<dir prefix=\"cwd\">fonts</dir>"));
        assert!(!xml.contains("fonts</dir>"));

        // Minimal mock kernel without fonts/template returns Ok(None)
        let empty_kernel = tempfile::tempdir().expect("empty kernel");
        let out_empty = root.path().join("profile2").join("fontconfig.conf");
        assert_eq!(
            write_linux_fontconfig(empty_kernel.path(), TargetOs::Linux, &out_empty)
                .expect("empty kernel ok"),
            None
        );

        // Legacy fonts/<os>/ fallback (no groups.json, no template)
        let legacy_kernel = tempfile::tempdir().expect("legacy kernel");
        fs::create_dir_all(legacy_kernel.path().join("fonts").join("macos")).expect("legacy mac");
        let out_legacy = root.path().join("profile3").join("fontconfig.conf");
        let legacy_written =
            write_linux_fontconfig(legacy_kernel.path(), TargetOs::Macos, &out_legacy)
                .expect("legacy fontconfig")
                .expect("should synthesize xml");
        let legacy_xml = fs::read_to_string(legacy_written).expect("read legacy xml");
        assert!(legacy_xml.contains("macos</dir>"));
        assert!(!legacy_xml.contains("fonts</dir>"));
    }

    #[cfg(unix)]
    #[test]
    fn controlled_user_js_rejects_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("dir");
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "secret").expect("write outside");
        let browser_data = dir.path().join("browser_data");
        fs::create_dir_all(&browser_data).expect("mkdir");
        symlink(&outside, browser_data.join("user.js")).expect("symlink");

        let err = write_controlled_user_js(&browser_data, Some(9999))
            .expect_err("symlink user.js must fail");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            fs::read_to_string(&outside).expect("outside intact"),
            "secret"
        );
    }

    #[test]
    fn merge_managed_user_js_handles_crlf_and_malformed_markers_without_losing_user_prefs() {
        let block = render_managed_user_js_block(Some(10800)).expect("block");

        // CRLF existing file with valid markers preserves CRLF outside managed block
        let crlf_existing = format!(
            "user_pref(\"a\", 1);\r\n{MANAGED_BLOCK_BEGIN}\r\nold\r\n{MANAGED_BLOCK_END}\r\nuser_pref(\"b\", 2);\r\n"
        );
        let merged = merge_managed_user_js(&crlf_existing, &block);
        assert!(merged.starts_with("user_pref(\"a\", 1);\r\n"));
        assert!(merged.ends_with("user_pref(\"b\", 2);\r\n"));
        assert!(!merged.contains("\nold\n"));

        // Unclosed BEGIN preserves entire original content across ARBITRARY repeated updates
        let unclosed = format!(
            "user_pref(\"keep\", true);\n{MANAGED_BLOCK_BEGIN}\nuser_pref(\"also_keep\", 1);"
        );
        let merged_1 = merge_managed_user_js(&unclosed, &block);
        assert!(merged_1.contains("user_pref(\"keep\", true);"));
        assert!(merged_1.contains("user_pref(\"also_keep\", 1);"));
        assert!(merged_1.contains("user_pref(\"network.proxy.socks_port\", 10800);"));

        let block_2 = render_managed_user_js_block(Some(10802)).expect("block 2");
        let merged_2 = merge_managed_user_js(&merged_1, &block_2);
        assert!(merged_2.contains("user_pref(\"keep\", true);"));
        assert!(merged_2.contains("user_pref(\"also_keep\", 1);"));
        assert!(merged_2.contains("user_pref(\"network.proxy.socks_port\", 10802);"));
        assert!(!merged_2.contains("10800"));

        let block_3 = render_managed_user_js_block(None).expect("block 3");
        let merged_3 = merge_managed_user_js(&merged_2, &block_3);
        assert!(merged_3.contains("user_pref(\"keep\", true);"));
        assert!(merged_3.contains("user_pref(\"also_keep\", 1);"));
        assert!(merged_3.contains("user_pref(\"network.proxy.type\", 0);"));
        assert!(!merged_3.contains("10802"));

        // Reversed END-before-BEGIN across repeated updates also preserves all user prefs
        let reversed = format!(
            "user_pref(\"pre\", 1);\n{MANAGED_BLOCK_END}\nuser_pref(\"mid\", 2);\n{MANAGED_BLOCK_BEGIN}\nuser_pref(\"post\", 3);\n"
        );
        let rev_1 = merge_managed_user_js(&reversed, &block);
        let rev_2 = merge_managed_user_js(&rev_1, &block_2);
        assert!(rev_2.contains("user_pref(\"pre\", 1);"));
        assert!(rev_2.contains("user_pref(\"mid\", 2);"));
        assert!(rev_2.contains("user_pref(\"post\", 3);"));
        assert!(rev_2.contains("user_pref(\"network.proxy.socks_port\", 10802);"));
    }

    #[cfg(unix)]
    #[test]
    fn linux_fontconfig_rejects_symlinked_template_intermediate_directories() {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir().expect("outside");
        let ext_win = outside.path().join("windows");
        fs::create_dir_all(&ext_win).expect("mkdir ext win");
        fs::write(ext_win.join("fonts.conf"), "<secret>EXFILTRATED</secret>")
            .expect("write secret template");

        // Case 1: symlinked fontconfig/ parent dir
        let kernel1 = tempfile::tempdir().expect("kernel1");
        symlink(outside.path(), kernel1.path().join("fontconfig")).expect("symlink fontconfig");
        let out1 = kernel1.path().join("out1.conf");
        assert_eq!(
            write_linux_fontconfig(kernel1.path(), TargetOs::Windows, &out1).expect("ok none"),
            None
        );
        assert!(!out1.exists());

        // Case 2: real fontconfig/ but symlinked windows/ os_dir
        let kernel2 = tempfile::tempdir().expect("kernel2");
        fs::create_dir_all(kernel2.path().join("fontconfig")).expect("mkdir fontconfig");
        symlink(&ext_win, kernel2.path().join("fontconfig").join("windows"))
            .expect("symlink windows");
        let out2 = kernel2.path().join("out2.conf");
        assert_eq!(
            write_linux_fontconfig(kernel2.path(), TargetOs::Windows, &out2).expect("ok none"),
            None
        );
        assert!(!out2.exists());
    }
}
