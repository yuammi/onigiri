//! Upstream Camoufox / Camoucat kernel naming and on-disk layout candidates (single source of truth).
//!
//! Upstream `daijro/camoufox` was renamed to `daijro/camoucat`. Starting with `v159.0-beta.45`
//! release archives are named `camoucat-<ver>-<os>.<arch>.zip` and the executables/app bundles are
//! renamed (`camoucat.exe`, `camoucat-bin`, `Camoucat.app`). Older releases (and kernels already
//! installed under `<DATA_ROOT>/kernels/`) keep the legacy `camoufox` names.
//!
//! Every candidate list below is ordered **new name first, legacy name as fallback**. Callers must
//! probe candidates in order with their own symlink-safe file checks; this module is pure data and
//! performs zero I/O.

use crate::models::TargetOs;

/// Accepted upstream release archive filename prefixes (`camoucat-` first, legacy `camoufox-`).
pub const CAMOUFOX_RELEASE_ASSET_PREFIXES: [&str; 2] = ["camoucat-", "camoufox-"];

/// Accepted macOS application bundle directory names (`Camoucat.app` first, legacy `Camoufox.app`).
pub const CAMOUFOX_MACOS_APP_BUNDLE_NAMES: [&str; 2] = ["Camoucat.app", "Camoufox.app"];

/// One candidate on-disk layout of an extracted kernel, relative (POSIX) to the kernel root dir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KernelLayout {
    /// Relative path to the executable (e.g. `camoucat.exe`).
    pub binary_rel_path: &'static str,
    /// Relative path to the resources dir (`""` means the kernel root itself).
    pub resources_rel_path: &'static str,
    /// Relative path to the bundled uBlock Origin addon dir (`""` when not applicable).
    pub ubo_rel_subpath: &'static str,
}

const CAMOUFOX_WINDOWS_LAYOUTS: [KernelLayout; 2] = [
    KernelLayout {
        binary_rel_path: "camoucat.exe",
        resources_rel_path: "",
        ubo_rel_subpath: "addons/UBO",
    },
    KernelLayout {
        binary_rel_path: "camoufox.exe",
        resources_rel_path: "",
        ubo_rel_subpath: "addons/UBO",
    },
];

const CAMOUFOX_LINUX_LAYOUTS: [KernelLayout; 2] = [
    KernelLayout {
        binary_rel_path: "camoucat-bin",
        resources_rel_path: "",
        ubo_rel_subpath: "addons/UBO",
    },
    KernelLayout {
        binary_rel_path: "camoufox-bin",
        resources_rel_path: "",
        ubo_rel_subpath: "addons/UBO",
    },
];

const CAMOUFOX_MACOS_LAYOUTS: [KernelLayout; 2] = [
    KernelLayout {
        binary_rel_path: "Camoucat.app/Contents/MacOS/camoucat",
        resources_rel_path: "Camoucat.app/Contents/Resources",
        ubo_rel_subpath: "Camoucat.app/Contents/Resources/addons/UBO",
    },
    KernelLayout {
        binary_rel_path: "Camoufox.app/Contents/MacOS/camoufox",
        resources_rel_path: "Camoufox.app/Contents/Resources",
        ubo_rel_subpath: "Camoufox.app/Contents/Resources/addons/UBO",
    },
];

/// Ordered Camoufox/Camoucat kernel layout candidates for `os` (new name first, legacy fallback).
pub const fn camoufox_layout_candidates(os: TargetOs) -> &'static [KernelLayout] {
    match os {
        TargetOs::Windows => &CAMOUFOX_WINDOWS_LAYOUTS,
        TargetOs::Linux => &CAMOUFOX_LINUX_LAYOUTS,
        TargetOs::Macos => &CAMOUFOX_MACOS_LAYOUTS,
    }
}

/// Legacy (pre-`v159.0-beta.45`) Camoufox layout for `os` (always the last candidate).
pub const fn camoufox_legacy_layout(os: TargetOs) -> KernelLayout {
    match os {
        TargetOs::Windows => CAMOUFOX_WINDOWS_LAYOUTS[1],
        TargetOs::Linux => CAMOUFOX_LINUX_LAYOUTS[1],
        TargetOs::Macos => CAMOUFOX_MACOS_LAYOUTS[1],
    }
}

/// Strips an accepted upstream release prefix (`camoucat-` or `camoufox-`) from `name`.
pub fn strip_camoufox_release_prefix(name: &str) -> Option<&str> {
    CAMOUFOX_RELEASE_ASSET_PREFIXES
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
}

/// Returns true when `name` is an accepted macOS kernel app bundle dir name (ASCII case-insensitive).
pub fn is_camoufox_macos_app_bundle_name(name: &str) -> bool {
    CAMOUFOX_MACOS_APP_BUNDLE_NAMES
        .iter()
        .any(|bundle| bundle.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_prefer_camoucat_then_fall_back_to_camoufox() {
        for (os, new_bin, old_bin) in [
            (TargetOs::Windows, "camoucat.exe", "camoufox.exe"),
            (TargetOs::Linux, "camoucat-bin", "camoufox-bin"),
            (
                TargetOs::Macos,
                "Camoucat.app/Contents/MacOS/camoucat",
                "Camoufox.app/Contents/MacOS/camoufox",
            ),
        ] {
            let candidates = camoufox_layout_candidates(os);
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].binary_rel_path, new_bin);
            assert_eq!(candidates[1].binary_rel_path, old_bin);
            assert_eq!(camoufox_legacy_layout(os), candidates[1]);
        }
    }

    #[test]
    fn macos_resources_and_ubo_follow_their_bundle() {
        for layout in camoufox_layout_candidates(TargetOs::Macos) {
            let bundle = layout.binary_rel_path.split('/').next().unwrap();
            assert!(is_camoufox_macos_app_bundle_name(bundle));
            assert_eq!(
                layout.resources_rel_path,
                format!("{bundle}/Contents/Resources")
            );
            assert_eq!(
                layout.ubo_rel_subpath,
                format!("{bundle}/Contents/Resources/addons/UBO")
            );
        }
    }

    #[test]
    fn release_prefix_accepts_both_names_only() {
        assert_eq!(
            strip_camoufox_release_prefix("camoucat-159.0-beta.47-win.x86_64.zip"),
            Some("159.0-beta.47-win.x86_64.zip")
        );
        assert_eq!(
            strip_camoufox_release_prefix("camoufox-159.0-beta.43-lin.x86_64.zip"),
            Some("159.0-beta.43-lin.x86_64.zip")
        );
        assert_eq!(
            strip_camoufox_release_prefix("fonts-bundle-v4.tar.xz"),
            None
        );
        assert_eq!(strip_camoufox_release_prefix("Camoucat-1.0.zip"), None);
    }

    #[test]
    fn app_bundle_name_is_case_insensitive() {
        assert!(is_camoufox_macos_app_bundle_name("camoucat.app"));
        assert!(is_camoufox_macos_app_bundle_name("CAMOUFOX.APP"));
        assert!(!is_camoufox_macos_app_bundle_name("Chromium.app"));
    }
}
