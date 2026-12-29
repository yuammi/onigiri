//! Curated real-device hardware preset catalog (`F024`) with host-OS defaults,
//! anti-detect coherence invariants, and clone-distinct preset selection.

use std::sync::OnceLock;

use cfm_domain::models::{PinnedHardware, TargetOs};
use cfm_domain::{AppError, AppResult, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use specta::Type;
use uuid::Uuid;

static GLOBAL_CATALOG: OnceLock<PresetCatalog> = OnceLock::new();

/// Compact IPC/UI summary returned by `list_device_presets(target_os?)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct DevicePresetSummary {
    pub preset_id: String,
    pub target_os: TargetOs,
    pub os_version: String,
    pub display_label: String,
    pub gpu_summary: String,
    pub cpu_cores: u32,
    pub memory_gb: u32,
    pub screen_width: u32,
    pub screen_height: u32,
    pub device_pixel_ratio: f64,
}

/// Curated library of coherent real-device hardware presets spanning Windows 10/11, macOS, and Linux.
#[derive(Debug, Clone)]
pub struct PresetCatalog {
    presets: Vec<PinnedHardware>,
}

impl PresetCatalog {
    /// Returns the lazily initialized global preset catalog.
    pub fn global() -> &'static Self {
        GLOBAL_CATALOG.get_or_init(Self::build_builtin)
    }

    /// Returns compact summaries of all presets, optionally filtered by `target_os`.
    pub fn list_presets(&self, target_os: Option<TargetOs>) -> Vec<DevicePresetSummary> {
        self.presets
            .iter()
            .filter(|p| target_os.is_none_or(|os| p.target_os == os))
            .map(Self::summarize)
            .collect()
    }

    /// Looks up a real-device preset by exact `preset_id`.
    pub fn get_preset(&self, preset_id: &str) -> AppResult<PinnedHardware> {
        self.presets
            .iter()
            .find(|p| p.preset_id == preset_id)
            .cloned()
            .ok_or_else(|| {
                AppError::new(ErrorCode::PresetNotFound)
                    .with_param("preset_id", preset_id.to_string())
            })
    }

    /// Returns the canonical default preset matching the current host OS (`TargetOs::host()`).
    pub fn default_for_host(&self) -> PinnedHardware {
        self.default_for_os(TargetOs::host())
    }

    /// Returns the canonical default preset for `target_os`.
    pub fn default_for_os(&self, target_os: TargetOs) -> PinnedHardware {
        if let Some(found) = self.presets.iter().find(|p| p.target_os == target_os) {
            return found.clone();
        }
        // Built-in catalog always contains presets for every TargetOs; fallback defensively.
        self.presets
            .first()
            .cloned()
            .unwrap_or_else(|| build_preset(&PRESET_SPECS[0]))
    }

    /// Picks a realistic device preset for `target_os` (defaulting to `TargetOs::host()`)
    /// using `Uuid::new_v4()` entropy so newly created profiles distribute naturally.
    pub fn select_random_for_os(&self, target_os: Option<TargetOs>) -> PinnedHardware {
        let os = target_os.unwrap_or_else(TargetOs::host);
        self.select_for_os_seeded(os, random_seed_u64())
    }

    /// Deterministic seeded preset selector for reproducible tests.
    pub fn select_for_os_seeded(&self, target_os: TargetOs, seed: u64) -> PinnedHardware {
        let candidates: Vec<&PinnedHardware> = self
            .presets
            .iter()
            .filter(|p| p.target_os == target_os)
            .collect();
        if candidates.is_empty() {
            return self.default_for_os(target_os);
        }
        let idx = (seed as usize) % candidates.len();
        candidates[idx].clone()
    }

    /// Selects a preset for `target_os` GUARANTEED to have `preset_id != exclude_preset_id`.
    /// Used by `clone_profile` (`F034`) so cloned profiles never share identical hardware identity.
    pub fn select_distinct_for_clone(
        &self,
        target_os: TargetOs,
        exclude_preset_id: &str,
    ) -> PinnedHardware {
        self.select_distinct_for_clone_seeded(target_os, exclude_preset_id, random_seed_u64())
    }

    /// Deterministic seeded clone-distinct selector for reproducible tests.
    pub fn select_distinct_for_clone_seeded(
        &self,
        target_os: TargetOs,
        exclude_preset_id: &str,
        seed: u64,
    ) -> PinnedHardware {
        let same_os: Vec<&PinnedHardware> = self
            .presets
            .iter()
            .filter(|p| p.target_os == target_os && p.preset_id != exclude_preset_id)
            .collect();
        if !same_os.is_empty() {
            let idx = (seed as usize) % same_os.len();
            return same_os[idx].clone();
        }

        let any_other: Vec<&PinnedHardware> = self
            .presets
            .iter()
            .filter(|p| p.preset_id != exclude_preset_id)
            .collect();
        if !any_other.is_empty() {
            let idx = (seed as usize) % any_other.len();
            return any_other[idx].clone();
        }

        self.default_for_os(target_os)
    }

    fn summarize(hw: &PinnedHardware) -> DevicePresetSummary {
        let cpu_cores = hw
            .properties
            .get("navigator.hardwareConcurrency")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(8);
        let screen_width = hw
            .properties
            .get("screen.width")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1920);
        let screen_height = hw
            .properties
            .get("screen.height")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1080);
        let device_pixel_ratio = hw
            .properties
            .get("window.devicePixelRatio")
            .and_then(Value::as_f64)
            .unwrap_or(1.0);

        DevicePresetSummary {
            preset_id: hw.preset_id.clone(),
            target_os: hw.target_os,
            os_version: hw.os_version.clone(),
            display_label: hw.display_label.clone(),
            gpu_summary: hw.gpu_summary.clone(),
            cpu_cores,
            memory_gb: hw.memory_gb,
            screen_width,
            screen_height,
            device_pixel_ratio,
        }
    }

    fn build_builtin() -> Self {
        Self {
            presets: PRESET_SPECS.iter().map(build_preset).collect(),
        }
    }
}

fn random_seed_u64() -> u64 {
    let bytes = *Uuid::new_v4().as_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    lo ^ hi
}

struct PresetSpec {
    preset_id: &'static str,
    target_os: TargetOs,
    os_version: &'static str,
    display_label: &'static str,
    gpu_summary: &'static str,
    cpu_cores: u32,
    cpu_arch: &'static str,
    cpu_manufacturer: &'static str,
    memory_gb: u32,
    screen_width: u32,
    screen_height: u32,
    avail_width: u32,
    avail_height: u32,
    avail_top: u32,
    avail_left: u32,
    outer_width: u32,
    outer_height: u32,
    inner_width: u32,
    inner_height: u32,
    screen_x: i32,
    screen_y: i32,
    dpr: f64,
    color_depth: u32,
    max_touch_points: u32,
    webgl_vendor: &'static str,
    webgl_renderer: &'static str,
    audio_sample_rate: u32,
    audio_latency: f64,
    audio_group_seed: &'static str,
}

const PRESET_SPECS: [PresetSpec; 14] = [
    // 1. Windows 11 · NVIDIA RTX 3060
    PresetSpec {
        preset_id: "win11-rtx3060-16g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · RTX 3060",
        gpu_summary: "NVIDIA GeForce RTX 3060",
        cpu_cores: 12,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 16,
        screen_width: 1920,
        screen_height: 1080,
        avail_width: 1920,
        avail_height: 1032,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1920,
        outer_height: 1032,
        inner_width: 1904,
        inner_height: 940,
        screen_x: 0,
        screen_y: 0,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (NVIDIA)",
        webgl_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.15.6614)",
        audio_sample_rate: 48_000,
        audio_latency: 0.01,
        audio_group_seed: "win11-rtx3060",
    },
    // 2. Windows 11 · NVIDIA RTX 4060
    PresetSpec {
        preset_id: "win11-rtx4060-16g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · RTX 4060",
        gpu_summary: "NVIDIA GeForce RTX 4060",
        cpu_cores: 12,
        cpu_arch: "x86_64",
        cpu_manufacturer: "AuthenticAMD",
        memory_gb: 16,
        screen_width: 2048,
        screen_height: 1152,
        avail_width: 2048,
        avail_height: 1104,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1600,
        outer_height: 980,
        inner_width: 1584,
        inner_height: 888,
        screen_x: 64,
        screen_y: 32,
        dpr: 1.25,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (NVIDIA)",
        webgl_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.15.6636)",
        audio_sample_rate: 48_000,
        audio_latency: 0.01,
        audio_group_seed: "win11-rtx4060",
    },
    // 3. Windows 11 · NVIDIA RTX 4070
    PresetSpec {
        preset_id: "win11-rtx4070-32g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · RTX 4070",
        gpu_summary: "NVIDIA GeForce RTX 4070",
        cpu_cores: 16,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 32,
        screen_width: 2560,
        screen_height: 1440,
        avail_width: 2560,
        avail_height: 1392,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1920,
        outer_height: 1080,
        inner_width: 1904,
        inner_height: 988,
        screen_x: 80,
        screen_y: 40,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (NVIDIA)",
        webgl_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.15.6636)",
        audio_sample_rate: 48_000,
        audio_latency: 0.01,
        audio_group_seed: "win11-rtx4070",
    },
    // 4. Windows 10 · AMD RX 6600
    PresetSpec {
        preset_id: "win10-rx6600-16g",
        target_os: TargetOs::Windows,
        os_version: "10",
        display_label: "Win 10 · RX 6600",
        gpu_summary: "AMD Radeon RX 6600",
        cpu_cores: 12,
        cpu_arch: "x86_64",
        cpu_manufacturer: "AuthenticAMD",
        memory_gb: 16,
        screen_width: 1920,
        screen_height: 1080,
        avail_width: 1920,
        avail_height: 1040,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1680,
        outer_height: 960,
        inner_width: 1664,
        inner_height: 868,
        screen_x: 60,
        screen_y: 28,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (AMD)",
        webgl_renderer: "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.12019.1028)",
        audio_sample_rate: 48_000,
        audio_latency: 0.015,
        audio_group_seed: "win10-rx6600",
    },
    // 5. Windows 11 · AMD RX 7600
    PresetSpec {
        preset_id: "win11-rx7600-16g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · RX 7600",
        gpu_summary: "AMD Radeon RX 7600",
        cpu_cores: 16,
        cpu_arch: "x86_64",
        cpu_manufacturer: "AuthenticAMD",
        memory_gb: 16,
        screen_width: 1536,
        screen_height: 864,
        avail_width: 1536,
        avail_height: 816,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1440,
        outer_height: 800,
        inner_width: 1424,
        inner_height: 708,
        screen_x: 48,
        screen_y: 8,
        dpr: 1.25,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (AMD)",
        webgl_renderer: "ANGLE (AMD, AMD Radeon RX 7600 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.12019.1028)",
        audio_sample_rate: 48_000,
        audio_latency: 0.01,
        audio_group_seed: "win11-rx7600",
    },
    // 6. Windows 11 · Intel Iris Xe (touch ultrabook)
    PresetSpec {
        preset_id: "win11-iris-xe-16g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · Intel Iris Xe",
        gpu_summary: "Intel Iris Xe Graphics",
        cpu_cores: 8,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 16,
        screen_width: 1280,
        screen_height: 720,
        avail_width: 1280,
        avail_height: 672,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1280,
        outer_height: 672,
        inner_width: 1264,
        inner_height: 580,
        screen_x: 0,
        screen_y: 0,
        dpr: 1.5,
        color_depth: 24,
        max_touch_points: 10,
        webgl_vendor: "Google Inc. (Intel)",
        webgl_renderer: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11-31.0.101.5522)",
        audio_sample_rate: 48_000,
        audio_latency: 0.015,
        audio_group_seed: "win11-iris-xe",
    },
    // 7. Windows 10 · Intel UHD 630
    PresetSpec {
        preset_id: "win10-uhd630-8g",
        target_os: TargetOs::Windows,
        os_version: "10",
        display_label: "Win 10 · Intel UHD 630",
        gpu_summary: "Intel UHD Graphics 630",
        cpu_cores: 8,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 8,
        screen_width: 1920,
        screen_height: 1080,
        avail_width: 1920,
        avail_height: 1040,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1536,
        outer_height: 900,
        inner_width: 1520,
        inner_height: 808,
        screen_x: 96,
        screen_y: 44,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (Intel)",
        webgl_renderer: "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11-31.0.101.2127)",
        audio_sample_rate: 48_000,
        audio_latency: 0.02,
        audio_group_seed: "win10-uhd630",
    },
    // 8. Windows 11 · Intel UHD 770
    PresetSpec {
        preset_id: "win11-uhd770-16g",
        target_os: TargetOs::Windows,
        os_version: "11",
        display_label: "Win 11 · Intel UHD 770",
        gpu_summary: "Intel UHD Graphics 770",
        cpu_cores: 12,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 16,
        screen_width: 1536,
        screen_height: 864,
        avail_width: 1536,
        avail_height: 816,
        avail_top: 0,
        avail_left: 0,
        outer_width: 1400,
        outer_height: 790,
        inner_width: 1384,
        inner_height: 698,
        screen_x: 52,
        screen_y: 12,
        dpr: 1.25,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Google Inc. (Intel)",
        webgl_renderer: "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11-32.0.101.5768)",
        audio_sample_rate: 48_000,
        audio_latency: 0.015,
        audio_group_seed: "win11-uhd770",
    },
    // 9. macOS 14 · Apple M2
    PresetSpec {
        preset_id: "macos-m2-16g",
        target_os: TargetOs::Macos,
        os_version: "14.6",
        display_label: "macOS 14 · Apple M2",
        gpu_summary: "Apple M2",
        cpu_cores: 8,
        cpu_arch: "aarch64",
        cpu_manufacturer: "Apple",
        memory_gb: 16,
        screen_width: 1440,
        screen_height: 900,
        avail_width: 1440,
        avail_height: 805,
        avail_top: 25,
        avail_left: 0,
        outer_width: 1360,
        outer_height: 780,
        inner_width: 1360,
        inner_height: 688,
        screen_x: 40,
        screen_y: 35,
        dpr: 2.0,
        color_depth: 30,
        max_touch_points: 0,
        webgl_vendor: "Apple",
        webgl_renderer: "Apple M2",
        audio_sample_rate: 48_000,
        audio_latency: 0.008,
        audio_group_seed: "macos-m2",
    },
    // 10. macOS 15 · Apple M3 Pro
    PresetSpec {
        preset_id: "macos-m3-pro-18g",
        target_os: TargetOs::Macos,
        os_version: "15.1",
        display_label: "macOS 15 · Apple M3 Pro",
        gpu_summary: "Apple M3 Pro",
        cpu_cores: 12,
        cpu_arch: "aarch64",
        cpu_manufacturer: "Apple",
        memory_gb: 18,
        screen_width: 1512,
        screen_height: 982,
        avail_width: 1512,
        avail_height: 875,
        avail_top: 37,
        avail_left: 0,
        outer_width: 1440,
        outer_height: 840,
        inner_width: 1440,
        inner_height: 748,
        screen_x: 36,
        screen_y: 45,
        dpr: 2.0,
        color_depth: 30,
        max_touch_points: 0,
        webgl_vendor: "Apple",
        webgl_renderer: "Apple M3 Pro",
        audio_sample_rate: 48_000,
        audio_latency: 0.006,
        audio_group_seed: "macos-m3-pro",
    },
    // 11. macOS 13 · Intel Iris Plus
    PresetSpec {
        preset_id: "macos-intel-iris-16g",
        target_os: TargetOs::Macos,
        os_version: "13.6",
        display_label: "macOS 13 · Intel Iris Plus",
        gpu_summary: "Intel Iris Plus Graphics",
        cpu_cores: 8,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 16,
        screen_width: 1680,
        screen_height: 1050,
        avail_width: 1680,
        avail_height: 955,
        avail_top: 25,
        avail_left: 0,
        outer_width: 1440,
        outer_height: 860,
        inner_width: 1440,
        inner_height: 768,
        screen_x: 60,
        screen_y: 40,
        dpr: 2.0,
        color_depth: 30,
        max_touch_points: 0,
        webgl_vendor: "Intel Inc.",
        webgl_renderer: "Intel(R) Iris(TM) Plus Graphics OpenGL Engine",
        audio_sample_rate: 44_100,
        audio_latency: 0.011,
        audio_group_seed: "macos-intel-iris",
    },
    // 12. Linux · NVIDIA RTX 3060
    PresetSpec {
        preset_id: "linux-rtx3060-16g",
        target_os: TargetOs::Linux,
        os_version: "Ubuntu 24.04",
        display_label: "Linux · RTX 3060",
        gpu_summary: "NVIDIA GeForce RTX 3060",
        cpu_cores: 16,
        cpu_arch: "x86_64",
        cpu_manufacturer: "AuthenticAMD",
        memory_gb: 16,
        screen_width: 1920,
        screen_height: 1080,
        avail_width: 1920,
        avail_height: 1053,
        avail_top: 27,
        avail_left: 0,
        outer_width: 1680,
        outer_height: 960,
        inner_width: 1664,
        inner_height: 868,
        screen_x: 72,
        screen_y: 48,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "NVIDIA Corporation",
        webgl_renderer: "NVIDIA GeForce RTX 3060/PCIe/SSE2",
        audio_sample_rate: 48_000,
        audio_latency: 0.012,
        audio_group_seed: "linux-rtx3060",
    },
    // 13. Linux · AMD RX 6700 XT
    PresetSpec {
        preset_id: "linux-rx6700xt-16g",
        target_os: TargetOs::Linux,
        os_version: "Ubuntu 24.04",
        display_label: "Linux · RX 6700 XT",
        gpu_summary: "AMD Radeon RX 6700 XT",
        cpu_cores: 12,
        cpu_arch: "x86_64",
        cpu_manufacturer: "AuthenticAMD",
        memory_gb: 16,
        screen_width: 2048,
        screen_height: 1152,
        avail_width: 2048,
        avail_height: 1125,
        avail_top: 27,
        avail_left: 0,
        outer_width: 1600,
        outer_height: 960,
        inner_width: 1584,
        inner_height: 868,
        screen_x: 84,
        screen_y: 52,
        dpr: 1.25,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "AMD",
        webgl_renderer: "AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 18.1.3, DRM 3.57, 6.8.0-49-generic)",
        audio_sample_rate: 48_000,
        audio_latency: 0.014,
        audio_group_seed: "linux-rx6700xt",
    },
    // 14. Linux · Mesa Intel UHD
    PresetSpec {
        preset_id: "linux-intel-uhd-16g",
        target_os: TargetOs::Linux,
        os_version: "Ubuntu 24.04",
        display_label: "Linux · Intel UHD",
        gpu_summary: "Mesa Intel UHD Graphics",
        cpu_cores: 8,
        cpu_arch: "x86_64",
        cpu_manufacturer: "GenuineIntel",
        memory_gb: 16,
        screen_width: 1920,
        screen_height: 1080,
        avail_width: 1920,
        avail_height: 1053,
        avail_top: 27,
        avail_left: 0,
        outer_width: 1536,
        outer_height: 900,
        inner_width: 1520,
        inner_height: 808,
        screen_x: 68,
        screen_y: 44,
        dpr: 1.0,
        color_depth: 24,
        max_touch_points: 0,
        webgl_vendor: "Intel",
        webgl_renderer: "Mesa Intel(R) UHD Graphics (TGL GT2)",
        audio_sample_rate: 48_000,
        audio_latency: 0.016,
        audio_group_seed: "linux-intel-uhd",
    },
];

fn build_preset(spec: &PresetSpec) -> PinnedHardware {
    let mut props = Map::new();

    // 1. Navigator & Headers
    let (ua, app_version, oscpu, platform) = match spec.target_os {
        TargetOs::Windows => (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
            "5.0 (Windows)",
            "Windows NT 10.0; Win64; x64",
            "Win32",
        ),
        TargetOs::Macos => (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0",
            "5.0 (Macintosh)",
            "Intel Mac OS X 10.15",
            "MacIntel",
        ),
        TargetOs::Linux => (
            "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
            "5.0 (X11)",
            "Linux x86_64",
            "Linux x86_64",
        ),
    };

    props.insert("navigator.userAgent".into(), json!(ua));
    props.insert("headers.User-Agent".into(), json!(ua));
    props.insert(
        "headers.Accept-Encoding".into(),
        json!("gzip, deflate, br, zstd"),
    );
    props.insert("navigator.appVersion".into(), json!(app_version));
    props.insert("navigator.oscpu".into(), json!(oscpu));
    props.insert("navigator.platform".into(), json!(platform));
    props.insert("navigator.doNotTrack".into(), json!("unspecified"));
    props.insert("navigator.globalPrivacyControl".into(), json!(false));
    props.insert(
        "navigator.hardwareConcurrency".into(),
        json!(spec.cpu_cores),
    );
    props.insert(
        "navigator.maxTouchPoints".into(),
        json!(spec.max_touch_points),
    );

    // 2. Screen & Window Geometry
    props.insert("screen.width".into(), json!(spec.screen_width));
    props.insert("screen.height".into(), json!(spec.screen_height));
    props.insert("screen.availWidth".into(), json!(spec.avail_width));
    props.insert("screen.availHeight".into(), json!(spec.avail_height));
    props.insert("screen.availTop".into(), json!(spec.avail_top));
    props.insert("screen.availLeft".into(), json!(spec.avail_left));
    props.insert("screen.colorDepth".into(), json!(spec.color_depth));
    props.insert("screen.pixelDepth".into(), json!(spec.color_depth));
    props.insert("window.outerWidth".into(), json!(spec.outer_width));
    props.insert("window.outerHeight".into(), json!(spec.outer_height));
    props.insert("window.innerWidth".into(), json!(spec.inner_width));
    props.insert("window.innerHeight".into(), json!(spec.inner_height));
    props.insert("window.screenX".into(), json!(spec.screen_x));
    props.insert("window.screenY".into(), json!(spec.screen_y));
    props.insert("window.devicePixelRatio".into(), json!(spec.dpr));

    // 3. CPU & Input
    props.insert("cpu:arch".into(), json!(spec.cpu_arch));
    props.insert("cpu:manufacturer".into(), json!(spec.cpu_manufacturer));
    props.insert(
        "input:windowsKeyboard".into(),
        json!(spec.target_os == TargetOs::Windows),
    );

    // 4. WebGL & WebGL2 (STRICT camelCase keys)
    props.insert("webGl:vendor".into(), json!(spec.webgl_vendor));
    props.insert("webGl:renderer".into(), json!(spec.webgl_renderer));
    props.insert(
        "webGl:supportedExtensions".into(),
        webgl1_extensions(spec.target_os),
    );
    props.insert(
        "webGl2:supportedExtensions".into(),
        webgl2_extensions(spec.target_os),
    );
    props.insert(
        "webGl:parameters".into(),
        webgl_parameters(spec.webgl_vendor, spec.webgl_renderer, false),
    );
    props.insert(
        "webGl2:parameters".into(),
        webgl_parameters(spec.webgl_vendor, spec.webgl_renderer, true),
    );
    props.insert(
        "webGl:shaderPrecisionFormats".into(),
        shader_precision_formats(),
    );
    props.insert(
        "webGl:shaderPrecisionFormats:blockIfNotDefined".into(),
        json!(false),
    );
    props.insert(
        "webGl2:shaderPrecisionFormats".into(),
        shader_precision_formats(),
    );
    props.insert(
        "webGl2:shaderPrecisionFormats:blockIfNotDefined".into(),
        json!(false),
    );

    // 5. Speech Synthesis Voices (strict 5-field objects + block host voices)
    props.insert("voices".into(), os_voices(spec.target_os));
    props.insert("voices:blockIfNotDefined".into(), json!(true));

    // 6. Fonts (OS-authentic)
    props.insert("fonts".into(), os_fonts(spec.target_os, spec.os_version));

    // 7. AudioContext
    props.insert(
        "AudioContext:sampleRate".into(),
        json!(spec.audio_sample_rate),
    );
    props.insert(
        "AudioContext:outputLatency".into(),
        json!(spec.audio_latency),
    );
    props.insert("AudioContext:maxChannelCount".into(), json!(2u32));

    // 8. MediaDevices & Media Codecs
    let (mic_label, cam_label, spk_label) = match spec.target_os {
        TargetOs::Windows => (
            "Microphone Array (Realtek(R) Audio)",
            "Integrated Webcam",
            "Speakers (Realtek(R) Audio)",
        ),
        TargetOs::Macos => (
            "MacBook Pro Microphone",
            "FaceTime HD Camera",
            "MacBook Pro Speakers",
        ),
        TargetOs::Linux => (
            "Built-in Audio Analog Stereo",
            "USB2.0 HD UVC WebCam",
            "Built-in Audio Analog Stereo",
        ),
    };
    props.insert("mediaDevices:enabled".into(), json!(true));
    props.insert("mediaDevices:micros".into(), json!(1u32));
    props.insert("mediaDevices:webcams".into(), json!(1u32));
    props.insert("mediaDevices:speakers".into(), json!(1u32));
    props.insert("mediaDevices:microphoneLabels".into(), json!([mic_label]));
    props.insert(
        "mediaDevices:microphoneGroups".into(),
        json!([format!("grp-audio-{}", spec.audio_group_seed)]),
    );
    props.insert("mediaDevices:webcamLabels".into(), json!([cam_label]));
    props.insert(
        "mediaDevices:webcamGroups".into(),
        json!([format!("grp-video-{}", spec.audio_group_seed)]),
    );
    props.insert("mediaDevices:speakerLabels".into(), json!([spk_label]));
    props.insert(
        "mediaDevices:speakerGroups".into(),
        json!([format!("grp-audio-{}", spec.audio_group_seed)]),
    );
    props.insert("media:spoof_codecs".into(), json!(true));

    PinnedHardware {
        preset_id: spec.preset_id.to_string(),
        target_os: spec.target_os,
        os_version: spec.os_version.to_string(),
        display_label: spec.display_label.to_string(),
        gpu_summary: spec.gpu_summary.to_string(),
        memory_gb: spec.memory_gb,
        properties: props,
    }
}

fn webgl1_extensions(target_os: TargetOs) -> Value {
    let mut exts = vec![
        "ANGLE_instanced_arrays",
        "EXT_blend_minmax",
        "EXT_color_buffer_half_float",
        "EXT_float_blend",
        "EXT_frag_depth",
        "EXT_shader_texture_lod",
        "EXT_sRGB",
        "EXT_texture_compression_bptc",
        "EXT_texture_compression_rgtc",
        "EXT_texture_filter_anisotropic",
        "OES_element_index_uint",
        "OES_fbo_render_mipmap",
        "OES_standard_derivatives",
        "OES_texture_float",
        "OES_texture_float_linear",
        "OES_texture_half_float",
        "OES_texture_half_float_linear",
        "OES_vertex_array_object",
        "WEBGL_color_buffer_float",
        "WEBGL_compressed_texture_s3tc",
        "WEBGL_compressed_texture_s3tc_srgb",
        "WEBGL_debug_renderer_info",
        "WEBGL_debug_shaders",
        "WEBGL_depth_texture",
        "WEBGL_draw_buffers",
        "WEBGL_lose_context",
    ];
    if target_os == TargetOs::Windows {
        exts.push("WEBGL_provoking_vertex");
    }
    json!(exts)
}

fn webgl2_extensions(target_os: TargetOs) -> Value {
    let mut exts = vec![
        "EXT_color_buffer_float",
        "EXT_float_blend",
        "EXT_texture_compression_bptc",
        "EXT_texture_compression_rgtc",
        "EXT_texture_filter_anisotropic",
        "OES_draw_buffers_indexed",
        "OES_texture_float_linear",
        "OVR_multiview2",
        "WEBGL_compressed_texture_s3tc",
        "WEBGL_compressed_texture_s3tc_srgb",
        "WEBGL_debug_renderer_info",
        "WEBGL_debug_shaders",
        "WEBGL_lose_context",
        "WEBGL_provoking_vertex",
    ];
    if target_os == TargetOs::Macos {
        exts.push("EXT_color_buffer_half_float");
    }
    json!(exts)
}

fn webgl_parameters(vendor: &str, renderer: &str, webgl2: bool) -> Value {
    let version = if webgl2 { "WebGL 2.0" } else { "WebGL 1.0" };
    let glsl = if webgl2 {
        "WebGL GLSL ES 3.00"
    } else {
        "WebGL GLSL ES 1.0"
    };
    json!({
        "7936": "Mozilla",
        "7937": "Mozilla",
        "7938": version,
        "35724": glsl,
        "37445": vendor,
        "37446": renderer,
        "3379": 16384,
        "34076": 16384,
        "34024": 16384,
        "34921": 16,
        "34930": 16,
        "35660": 16,
        "35661": 32,
        "36347": 4096,
        "36348": 30,
        "36349": 1024,
        "3386": [16384, 16384],
        "34047": 16
    })
}

fn shader_precision_formats() -> Value {
    json!({
        "35632,36336": {"rangeMin": 127, "rangeMax": 127, "precision": 23},
        "35632,36337": {"rangeMin": 127, "rangeMax": 127, "precision": 23},
        "35632,36338": {"rangeMin": 127, "rangeMax": 127, "precision": 23},
        "35633,36336": {"rangeMin": 127, "rangeMax": 127, "precision": 23},
        "35633,36337": {"rangeMin": 127, "rangeMax": 127, "precision": 23},
        "35633,36338": {"rangeMin": 127, "rangeMax": 127, "precision": 23}
    })
}

fn os_voices(target_os: TargetOs) -> Value {
    match target_os {
        TargetOs::Windows => json!([
            {
                "lang": "en-US",
                "name": "Microsoft David - English (United States)",
                "voiceUri": "urn:moz-tts:sapi:Microsoft David - English (United States)?en-US",
                "isDefault": true,
                "isLocalService": true
            },
            {
                "lang": "en-US",
                "name": "Microsoft Zira - English (United States)",
                "voiceUri": "urn:moz-tts:sapi:Microsoft Zira - English (United States)?en-US",
                "isDefault": false,
                "isLocalService": true
            },
            {
                "lang": "en-US",
                "name": "Microsoft Mark - English (United States)",
                "voiceUri": "urn:moz-tts:sapi:Microsoft Mark - English (United States)?en-US",
                "isDefault": false,
                "isLocalService": true
            }
        ]),
        TargetOs::Macos => json!([
            {
                "lang": "en-US",
                "name": "Samantha",
                "voiceUri": "com.apple.voice.compact.en-US.Samantha",
                "isDefault": true,
                "isLocalService": true
            },
            {
                "lang": "en-GB",
                "name": "Daniel",
                "voiceUri": "com.apple.voice.compact.en-GB.Daniel",
                "isDefault": false,
                "isLocalService": true
            },
            {
                "lang": "en-AU",
                "name": "Karen",
                "voiceUri": "com.apple.voice.compact.en-AU.Karen",
                "isDefault": false,
                "isLocalService": true
            },
            {
                "lang": "en-IE",
                "name": "Moira",
                "voiceUri": "com.apple.voice.compact.en-IE.Moira",
                "isDefault": false,
                "isLocalService": true
            }
        ]),
        TargetOs::Linux => json!([
            {
                "lang": "en-US",
                "name": "English (America)",
                "voiceUri": "urn:moz-tts:speechd:English (America)?en-US",
                "isDefault": true,
                "isLocalService": true
            },
            {
                "lang": "en-GB",
                "name": "English (Great Britain)",
                "voiceUri": "urn:moz-tts:speechd:English (Great Britain)?en-GB",
                "isDefault": false,
                "isLocalService": true
            }
        ]),
    }
}

fn os_fonts(target_os: TargetOs, os_version: &str) -> Value {
    match target_os {
        TargetOs::Windows => {
            let mut fonts = vec![
                "Arial",
                "Arial Black",
                "Bahnschrift",
                "Calibri",
                "Cambria",
                "Candara",
                "Comic Sans MS",
                "Consolas",
                "Constantia",
                "Corbel",
                "Courier New",
                "Ebrima",
                "Franklin Gothic Medium",
                "Gabriola",
                "Gadugi",
                "Georgia",
                "Impact",
                "Ink Free",
                "Javanese Text",
                "Leelawadee UI",
                "Lucida Console",
                "Lucida Sans Unicode",
                "Malgun Gothic",
                "Microsoft Himalaya",
                "Microsoft JhengHei",
                "Microsoft New Tai Lue",
                "Microsoft PhagsPa",
                "Microsoft Sans Serif",
                "Microsoft Tai Le",
                "Microsoft YaHei",
                "Microsoft Yi Baiti",
                "MingLiU-ExtB",
                "Mongolian Baiti",
                "MS Gothic",
                "MV Boli",
                "Myanmar Text",
                "Nirmala UI",
                "Palatino Linotype",
                "Segoe MDL2 Assets",
                "Segoe Print",
                "Segoe Script",
                "Segoe UI",
                "Segoe UI Emoji",
                "Segoe UI Historic",
                "Segoe UI Symbol",
                "SimSun",
                "Sitka Text",
                "Sylfaen",
                "Symbol",
                "Tahoma",
                "Times New Roman",
                "Trebuchet MS",
                "Verdana",
                "Webdings",
                "Wingdings",
                "Yu Gothic",
            ];
            if os_version == "11" {
                fonts.push("Segoe Fluent Icons");
                fonts.push("Segoe UI Variable");
            }
            json!(fonts)
        }
        TargetOs::Macos => json!([
            "American Typewriter",
            "Andale Mono",
            "Arial",
            "Arial Black",
            "Arial Narrow",
            "Avenir",
            "Avenir Next",
            "Baskerville",
            "Big Caslon",
            "Brush Script MT",
            "Chalkboard SE",
            "Chalkduster",
            "Charter",
            "Cochin",
            "Comic Sans MS",
            "Copperplate",
            "Courier New",
            "Didot",
            "Futura",
            "Geneva",
            "Georgia",
            "Gill Sans",
            "Helvetica",
            "Helvetica Neue",
            "Herculanum",
            "Hoefler Text",
            "Impact",
            "Lucida Grande",
            "Luminari",
            "Marker Felt",
            "Menlo",
            "Monaco",
            "Noteworthy",
            "Optima",
            "Palatino",
            "Papyrus",
            "Phosphate",
            "PingFang SC",
            "Rockwell",
            "SF Pro",
            "SF Mono",
            "SignPainter",
            "Skia",
            "Snell Roundhand",
            "Tahoma",
            "Times",
            "Times New Roman",
            "Trebuchet MS",
            "Verdana",
            "Zapfino"
        ]),
        TargetOs::Linux => json!([
            "Cantarell",
            "DejaVu Sans",
            "DejaVu Sans Mono",
            "DejaVu Serif",
            "Droid Sans",
            "FreeMono",
            "FreeSans",
            "FreeSerif",
            "Liberation Mono",
            "Liberation Sans",
            "Liberation Serif",
            "Noto Color Emoji",
            "Noto Mono",
            "Noto Sans",
            "Noto Sans CJK SC",
            "Noto Serif",
            "Ubuntu",
            "Ubuntu Mono",
            "Ubuntu Sans"
        ]),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::schema::{is_valid_voices_array, PropertiesSchema};

    #[test]
    fn catalog_has_14_unique_presets_covering_all_os_families() {
        let catalog = PresetCatalog::global();
        let all = catalog.list_presets(None);
        assert_eq!(all.len(), 14);

        let ids: BTreeSet<&str> = all.iter().map(|p| p.preset_id.as_str()).collect();
        assert_eq!(ids.len(), 14);

        let win = catalog.list_presets(Some(TargetOs::Windows));
        let mac = catalog.list_presets(Some(TargetOs::Macos));
        let lin = catalog.list_presets(Some(TargetOs::Linux));
        assert_eq!(win.len(), 8);
        assert_eq!(mac.len(), 3);
        assert_eq!(lin.len(), 3);
    }

    #[test]
    fn every_preset_passes_embedded_v159_schema_with_zero_filtered_keys_and_coherence_invariants() {
        let catalog = PresetCatalog::global();
        let schema = PropertiesSchema::embedded_v159();

        for summary in catalog.list_presets(None) {
            let hw = catalog
                .get_preset(&summary.preset_id)
                .expect("preset in catalog must resolve");

            let (sanitized, diags) = schema.filter_config(hw.properties.clone());
            assert!(
                diags.is_empty(),
                "preset {} had filtered keys: {:?}",
                hw.preset_id,
                diags
            );
            assert_eq!(sanitized.len(), hw.properties.len());

            // Voices 5-field object invariant
            let voices = hw.properties.get("voices").expect("voices key required");
            assert!(
                is_valid_voices_array(voices),
                "preset {} invalid voices",
                hw.preset_id
            );
            assert!(
                !voices.as_array().expect("voices array").is_empty(),
                "preset {} empty voices",
                hw.preset_id
            );
            assert_eq!(
                hw.properties
                    .get("voices:blockIfNotDefined")
                    .and_then(Value::as_bool),
                Some(true)
            );

            // Color/pixel depth: 24 (Win/Lin) or 30 (macOS), NEVER 32
            let color_depth = hw
                .properties
                .get("screen.colorDepth")
                .and_then(Value::as_u64)
                .expect("colorDepth");
            let pixel_depth = hw
                .properties
                .get("screen.pixelDepth")
                .and_then(Value::as_u64)
                .expect("pixelDepth");
            assert_eq!(color_depth, pixel_depth);
            assert_ne!(color_depth, 32);
            match hw.target_os {
                TargetOs::Windows | TargetOs::Linux => assert_eq!(color_depth, 24),
                TargetOs::Macos => assert_eq!(color_depth, 30),
            }

            // Window & screen geometry invariants
            let avail_w = hw.properties["screen.availWidth"].as_u64().expect("availW");
            let avail_h = hw.properties["screen.availHeight"]
                .as_u64()
                .expect("availH");
            let outer_w = hw.properties["window.outerWidth"].as_u64().expect("outerW");
            let outer_h = hw.properties["window.outerHeight"]
                .as_u64()
                .expect("outerH");
            let inner_h = hw.properties["window.innerHeight"]
                .as_u64()
                .expect("innerH");
            assert!(
                outer_w <= avail_w,
                "preset {} outerW > availW",
                hw.preset_id
            );
            assert!(
                outer_h <= avail_h,
                "preset {} outerH > availH",
                hw.preset_id
            );
            assert!(
                outer_h - inner_h >= 86,
                "preset {} chrome height < 86",
                hw.preset_id
            );

            // OS-valid DPR
            let dpr = hw.properties["window.devicePixelRatio"]
                .as_f64()
                .expect("dpr");
            let valid_dprs: &[f64] = match hw.target_os {
                TargetOs::Windows => &[1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0],
                TargetOs::Macos => &[1.0, 2.0],
                TargetOs::Linux => &[1.0, 1.25, 1.5, 1.75, 2.0],
            };
            assert!(
                valid_dprs.contains(&dpr),
                "preset {} invalid DPR {}",
                hw.preset_id,
                dpr
            );

            // Touch points
            let touch = hw.properties["navigator.maxTouchPoints"]
                .as_u64()
                .expect("touch");
            assert!(touch <= 10);
            if hw.target_os == TargetOs::Macos {
                assert_eq!(touch, 0);
            }

            // UA header parity
            assert_eq!(
                hw.properties["navigator.userAgent"],
                hw.properties["headers.User-Agent"]
            );

            // Windows keyboard flag
            assert_eq!(
                hw.properties["input:windowsKeyboard"].as_bool(),
                Some(hw.target_os == TargetOs::Windows)
            );

            // MediaDevices label/group parity
            let micros = hw.properties["mediaDevices:micros"].as_u64().expect("m") as usize;
            let webcams = hw.properties["mediaDevices:webcams"].as_u64().expect("w") as usize;
            let speakers = hw.properties["mediaDevices:speakers"].as_u64().expect("s") as usize;
            assert_eq!(
                hw.properties["mediaDevices:microphoneLabels"]
                    .as_array()
                    .expect("mic labels")
                    .len(),
                micros
            );
            assert_eq!(
                hw.properties["mediaDevices:microphoneGroups"]
                    .as_array()
                    .expect("mic groups")
                    .len(),
                micros
            );
            assert_eq!(
                hw.properties["mediaDevices:webcamLabels"]
                    .as_array()
                    .expect("cam labels")
                    .len(),
                webcams
            );
            assert_eq!(
                hw.properties["mediaDevices:webcamGroups"]
                    .as_array()
                    .expect("cam groups")
                    .len(),
                webcams
            );
            assert_eq!(
                hw.properties["mediaDevices:speakerLabels"]
                    .as_array()
                    .expect("spk labels")
                    .len(),
                speakers
            );
            assert_eq!(
                hw.properties["mediaDevices:speakerGroups"]
                    .as_array()
                    .expect("spk groups")
                    .len(),
                speakers
            );

            // WebGL parameter vendor/renderer coherence
            assert_eq!(
                hw.properties["webGl:parameters"]["37445"],
                hw.properties["webGl:vendor"]
            );
            assert_eq!(
                hw.properties["webGl:parameters"]["37446"],
                hw.properties["webGl:renderer"]
            );
            assert_eq!(
                hw.properties["webGl2:parameters"]["37445"],
                hw.properties["webGl:vendor"]
            );
            assert_eq!(
                hw.properties["webGl2:parameters"]["37446"],
                hw.properties["webGl:renderer"]
            );
        }
    }

    #[test]
    fn unknown_preset_returns_structured_preset_not_found() {
        let err = PresetCatalog::global()
            .get_preset("does-not-exist")
            .expect_err("unknown preset must fail");
        assert_eq!(err.code, ErrorCode::PresetNotFound);
        assert_eq!(
            err.params.get("preset_id").map(String::as_str),
            Some("does-not-exist")
        );
    }

    #[test]
    fn default_for_host_matches_target_os_host() {
        let host_preset = PresetCatalog::global().default_for_host();
        assert_eq!(host_preset.target_os, TargetOs::host());
    }

    #[test]
    fn select_distinct_for_clone_always_returns_different_preset_id() {
        let catalog = PresetCatalog::global();
        for summary in catalog.list_presets(None) {
            for seed in 0..16u64 {
                let cloned = catalog.select_distinct_for_clone_seeded(
                    summary.target_os,
                    &summary.preset_id,
                    seed,
                );
                assert_eq!(cloned.target_os, summary.target_os);
                assert_ne!(
                    cloned.preset_id, summary.preset_id,
                    "clone selector returned same preset {} for seed {}",
                    summary.preset_id, seed
                );
            }
        }
    }
}
